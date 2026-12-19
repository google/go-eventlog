// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

// Package eventlogfuzz provides helpers for fuzzing TCG and Confidential
// Computing event log replay and extraction.
package eventlogfuzz

import (
	"crypto"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"

	"github.com/google/go-eventlog/internal/replay"
	pb "github.com/google/go-eventlog/proto/state"
	"github.com/google/go-eventlog/register"
	"github.com/google/go-eventlog/tcg"
)

const (
	numPCRs  = 24
	numRTMRs = 4
)

var specIDSignature = [16]byte{'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ', 'E', 'v', 'e', 'n', 't', '0', '3', 0}

func newHash(alg register.HashAlg) hash.Hash {
	ch := alg.CryptoHash()
	if ch == 0 {
		panic(fmt.Sprintf("eventlogfuzz: unsupported hash algorithm %v", alg))
	}
	return ch.New()
}

func pbHashAlgo(alg register.HashAlg) pb.HashAlgo {
	switch alg {
	case register.HashSHA1:
		return pb.HashAlgo_SHA1
	case register.HashSHA256:
		return pb.HashAlgo_SHA256
	case register.HashSHA384:
		return pb.HashAlgo_SHA384
	default:
		panic(fmt.Sprintf("eventlogfuzz: unsupported hash algorithm %v", alg))
	}
}

// normalizeDigest keeps d when its length matches size and zero-fills otherwise
// so Encode and register replay agree on missing or wrong-length digests.
func normalizeDigest(d []byte, size int) []byte {
	if len(d) == size {
		return d
	}
	return make([]byte, size)
}

func extendRegister(h hash.Hash, cur []byte, ev tcg.Event, locality byte) []byte {
	if ev.Type == tcg.NoAction {
		return cur
	}
	digest := normalizeDigest(ev.Digest, h.Size())
	next, err := replay.Extend(h, cur, digest, locality, ev.Type == tcg.EFIHCRTMEvent)
	if err != nil {
		// Leave late HCRTM registers unchanged so tcg.ParseAndReplay rejects them.
		return cur
	}
	return next
}

// PCRBank replays events into PCRs 0..23 using the repository's shared replay
// rules. It panics if alg is unsupported.
func PCRBank(events []tcg.Event, alg register.HashAlg) register.PCRBank {
	h := newHash(alg)
	digestSize := h.Size()
	replayed := make([][]byte, numPCRs)
	var locality byte
	for _, ev := range events {
		if ev.Index < 0 || ev.Index >= numPCRs {
			continue
		}
		if ev.Type == tcg.NoAction {
			if loc, ok := replay.StartupLocality(ev.Data); ev.Index == 0 && ok {
				locality = loc
			}
			continue
		}
		var loc byte
		if ev.Index == 0 {
			loc = locality
		}
		replayed[ev.Index] = extendRegister(h, replayed[ev.Index], ev, loc)
	}

	ch := alg.CryptoHash()
	pcrs := make([]register.PCR, numPCRs)
	for i := 0; i < numPCRs; i++ {
		pcrs[i] = register.PCR{
			Index:     i,
			Digest:    normalizeDigest(replayed[i], digestSize),
			DigestAlg: ch,
		}
	}
	return register.PCRBank{
		TCGHashAlgo: pbHashAlgo(alg),
		PCRs:        pcrs,
	}
}

// ZeroPCRBank returns 24 zero-filled SHA-256 PCRs.
func ZeroPCRBank() register.PCRBank {
	return PCRBank(nil, register.HashSHA256)
}

// RTMRBank replays SHA-384 events mapping CC MR indices 1..4 to RTMRs 0..3.
func RTMRBank(events []tcg.Event) register.RTMRBank {
	h := sha512.New384()
	replayed := make([][]byte, numRTMRs)
	for _, ev := range events {
		// CC MR index 0 is MRTD; RTMR[0..3] map to CC MR indices 1..4.
		if ev.Index < 1 || ev.Index > numRTMRs {
			continue
		}
		idx := ev.Index - 1
		replayed[idx] = extendRegister(h, replayed[idx], ev, 0)
	}

	rtmrs := make([]register.RTMR, numRTMRs)
	for i := 0; i < numRTMRs; i++ {
		rtmrs[i] = register.RTMR{
			Index:  i,
			Digest: normalizeDigest(replayed[i], sha512.Size384),
		}
	}
	return register.RTMRBank{RTMRs: rtmrs}
}

// Encode serializes events as a TCG crypto-agile event log with a Spec ID
// Event03 header and a single digest of alg per event. It panics if alg is
// unsupported.
func Encode(events []tcg.Event, alg register.HashAlg) []byte {
	digestSize := newHash(alg).Size()

	// Spec ID Event03 body: 16B signature + 4B platformClass + 4B version/errata/uintn +
	// 4B numAlgs + 4B (algID, digestSize) + 1B vendorInfoSize.
	const specIDSize = 33
	size := 32 + specIDSize
	for _, ev := range events {
		// 4B PCRIndex + 4B Type + 4B NumDigests + 2B AlgID + digestSize + 4B EventSize + len(Data).
		size += 18 + digestSize + len(ev.Data)
	}
	out := make([]byte, 0, size)

	// Initial SHA-1 format EV_NO_ACTION header wrapping the Spec ID Event03 record.
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = binary.LittleEndian.AppendUint32(out, uint32(tcg.NoAction))
	out = append(out, make([]byte, crypto.SHA1.Size())...)
	out = binary.LittleEndian.AppendUint32(out, specIDSize)

	// TCG_EfiSpecIDEventStruct.
	out = append(out, specIDSignature[:]...)
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = append(out, 0, 2, 0, 2) // VersionMinor=0, VersionMajor=2, Errata=0, UintnSize=2
	out = binary.LittleEndian.AppendUint32(out, 1)
	out = binary.LittleEndian.AppendUint16(out, uint16(alg))
	out = binary.LittleEndian.AppendUint16(out, uint16(digestSize))
	out = append(out, 0) // VendorInfoSize

	for _, ev := range events {
		out = binary.LittleEndian.AppendUint32(out, uint32(ev.Index))
		out = binary.LittleEndian.AppendUint32(out, uint32(ev.Type))
		out = binary.LittleEndian.AppendUint32(out, 1)
		out = binary.LittleEndian.AppendUint16(out, uint16(alg))
		out = append(out, normalizeDigest(ev.Digest, digestSize)...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(ev.Data)))
		out = append(out, ev.Data...)
	}
	return out
}
