// Copyright 2024 Google LLC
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

package tcg

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-eventlog/testdata"
	"github.com/google/go-tpm/legacy/tpm2"
)

// unrecognizedType is a UEFI range event type that no spec assigns.
const unrecognizedType EventType = 0x800000FF

func TestUnrecognizedTypeIsNotNamed(t *testing.T) {
	if name, ok := unrecognizedType.KnownName(); ok {
		t.Fatalf("KnownName(%#x) = %q, true; the test needs a type that is not in EventTypeNames",
			uint32(unrecognizedType), name)
	}
}

// The parser stores whatever event type the log holds, so an event can carry a
// type that EventTypeNames does not name.
func TestParseRawEvent2KeepsUnrecognizedType(t *testing.T) {
	digest := bytes.Repeat([]byte{0xAA}, 32)
	data := []byte("event data")

	var log bytes.Buffer
	binary.Write(&log, binary.LittleEndian, uint32(14))
	binary.Write(&log, binary.LittleEndian, uint32(unrecognizedType))
	binary.Write(&log, binary.LittleEndian, uint32(1))
	binary.Write(&log, binary.LittleEndian, uint16(tpm2.AlgSHA256))
	log.Write(digest)
	binary.Write(&log, binary.LittleEndian, uint32(len(data)))
	log.Write(data)

	specID := &specIDEvent{algs: []specAlgSize{{ID: tpm2.AlgSHA256, Size: 32, Hash: crypto.SHA256}}}
	event, err := parseRawEvent2(bytes.NewBuffer(log.Bytes()), specID)
	if err != nil {
		t.Fatalf("parseRawEvent2() error = %v", err)
	}
	if event.typ != unrecognizedType {
		t.Errorf("parsed event type = %#x, want %#x", uint32(event.typ), uint32(unrecognizedType))
	}
	if event.index != 14 {
		t.Errorf("parsed event index = %d, want 14", event.index)
	}
	if !bytes.Equal(event.data, data) {
		t.Errorf("parsed event data = %q, want %q", event.data, data)
	}
}

func TestUntrustedTypeReturnsUnrecognizedType(t *testing.T) {
	event := Event{Type: unrecognizedType}
	if got := event.UntrustedType(); got != unrecognizedType {
		t.Errorf("UntrustedType() = %#x, want %#x", uint32(got), uint32(unrecognizedType))
	}
}

func TestConvertToPbEventsKeepsUnrecognizedType(t *testing.T) {
	data := []byte("event data")
	hasher := crypto.SHA256.New()
	hasher.Write(data)
	events := []Event{{Index: 14, Type: unrecognizedType, Data: data, Digest: hasher.Sum(nil)}}

	pbEvents := ConvertToPbEvents(crypto.SHA256, events)
	if len(pbEvents) != 1 {
		t.Fatalf("ConvertToPbEvents() returned %d events, want 1", len(pbEvents))
	}
	got := pbEvents[0]
	if got.GetUntrustedType() != uint32(unrecognizedType) {
		t.Errorf("UntrustedType = %#x, want %#x", got.GetUntrustedType(), uint32(unrecognizedType))
	}
	if got.GetPcrIndex() != 14 {
		t.Errorf("PcrIndex = %d, want 14", got.GetPcrIndex())
	}
	if !bytes.Equal(got.GetData(), data) {
		t.Errorf("Data = %q, want %q", got.GetData(), data)
	}
	if !got.GetDigestVerified() {
		t.Error("DigestVerified = false, want true")
	}
}

// signatureListBuffer encodes hdr followed by payloadLen zero bytes.
func signatureListBuffer(t *testing.T, hdr efiSignatureListHeader, payloadLen int) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, hdr); err != nil {
		t.Fatalf("binary.Write failed: %v", err)
	}
	buf.Write(make([]byte, payloadLen))
	return buf.Bytes()
}

// signatureList encodes a single EFI_SIGNATURE_LIST with the given type,
// signature header, signature size, and signature entries.
func signatureList(t *testing.T, sigType efiGUID, sigHeader []byte, sigSize uint32, entries ...[]byte) []byte {
	t.Helper()
	payload := new(bytes.Buffer)
	payload.Write(sigHeader)
	for _, e := range entries {
		payload.Write(e)
	}
	b := signatureListBuffer(t, efiSignatureListHeader{
		SignatureType:       sigType,
		SignatureListSize:   uint32(28 + payload.Len()),
		SignatureHeaderSize: uint32(len(sigHeader)),
		SignatureSize:       sigSize,
	}, 0)
	return append(b, payload.Bytes()...)
}

func TestParseEfiSignatureList_Empty(t *testing.T) {
	certs, hashes, err := parseEfiSignatureList(nil)
	if err != nil {
		t.Fatalf("parseEfiSignatureList(nil) failed: %v", err)
	}
	if len(certs) != 0 {
		t.Errorf("parseEfiSignatureList(nil) returned %d certs, want 0", len(certs))
	}
	if len(hashes) != 0 {
		t.Errorf("parseEfiSignatureList(nil) returned %d hashes, want 0", len(hashes))
	}
}

func TestParseEfiSignatureList_SkipsSignatureHeader(t *testing.T) {
	// Each EFI_SIGNATURE_DATA entry is a 16-byte zero owner GUID followed by a
	// 32-byte SHA256 hash.
	in := signatureList(t, hashSHA256SigGUID, bytes.Repeat([]byte{0xAA}, 8), 48,
		append(make([]byte, 16), bytes.Repeat([]byte{0x01}, 32)...),
		append(make([]byte, 16), bytes.Repeat([]byte{0x02}, 32)...),
	)
	want := [][]byte{
		bytes.Repeat([]byte{0x01}, 32),
		bytes.Repeat([]byte{0x02}, 32),
	}

	certs, got, err := parseEfiSignatureList(in)
	if err != nil {
		t.Fatalf("parseEfiSignatureList() failed: %v", err)
	}
	if len(certs) != 0 {
		t.Errorf("parseEfiSignatureList() returned %d certs, want 0", len(certs))
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("parseEfiSignatureList() hashes mismatch (-want +got):\n%s", diff)
	}
}

func TestParseEfiSignatureList_MultipleLists(t *testing.T) {
	in := append(
		signatureList(t, hashSHA256SigGUID, nil, 48,
			append(make([]byte, 16), bytes.Repeat([]byte{0x01}, 32)...)),
		signatureList(t, hashSHA256SigGUID, nil, 48,
			append(make([]byte, 16), bytes.Repeat([]byte{0x02}, 32)...))...,
	)
	want := [][]byte{
		bytes.Repeat([]byte{0x01}, 32),
		bytes.Repeat([]byte{0x02}, 32),
	}

	certs, got, err := parseEfiSignatureList(in)
	if err != nil {
		t.Fatalf("parseEfiSignatureList() failed: %v", err)
	}
	if len(certs) != 0 {
		t.Errorf("parseEfiSignatureList() returned %d certs, want 0", len(certs))
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("parseEfiSignatureList() hashes mismatch (-want +got):\n%s", diff)
	}
}

func TestParseEfiSignatureList_Invalid(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "truncated_buffer",
			input: make([]byte, 20),
		},
		{
			name: "truncated_second_list",
			input: append(
				signatureList(t, hashSHA256SigGUID, nil, 48,
					append(make([]byte, 16), bytes.Repeat([]byte{0x01}, 32)...)),
				make([]byte, 20)...,
			),
		},
		{
			name: "signature_size_too_small",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 44,
				SignatureSize:     0,
			}, 16),
		},
		{
			name: "signature_list_size_smaller_than_header",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 27,
				SignatureSize:     48,
			}, 48),
		},
		{
			name: "signature_size_exceeding_payload",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 44,
				SignatureSize:     48,
			}, 48),
		},
		{
			name: "payload_exceeding_buffer",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 100,
				SignatureSize:     48,
			}, 10),
		},
		{
			// List 1 claims a 20-byte payload but a 48-byte SignatureSize.
			// Follow with a valid empty SHA256 list so over-reading list 2's
			// 28-byte header would otherwise succeed.
			name: "cross_list_over_read",
			input: append(
				signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 48,
					SignatureSize:     48,
				}, 20),
				signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 28,
					SignatureSize:     48,
				}, 0)...,
			),
		},
		{
			name: "misaligned_payload",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 28 + 68,
				SignatureSize:     48,
			}, 68),
		},
		{
			name: "signature_header_exceeding_list",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:       hashSHA256SigGUID,
				SignatureListSize:   28 + 48,
				SignatureHeaderSize: 49,
				SignatureSize:       48,
			}, 48),
		},
		{
			name: "sha256_signature_size_16",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 28 + 16,
				SignatureSize:     16,
			}, 16),
		},
		{
			name: "sha256_signature_size_17",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 28 + 17,
				SignatureSize:     17,
			}, 17),
		},
		{
			name: "sha256_signature_size_32",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 28 + 32,
				SignatureSize:     32,
			}, 32),
		},
		{
			name: "sha256_signature_size_64",
			input: signatureListBuffer(t, efiSignatureListHeader{
				SignatureType:     hashSHA256SigGUID,
				SignatureListSize: 28 + 64,
				SignatureSize:     64,
			}, 64),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseEfiSignatureList(tc.input); err == nil {
				t.Errorf("parseEfiSignatureList(%x) = nil, want non-nil error", tc.input)
			}
		})
	}
}

// uefiVariableSeeds returns the raw data of every UEFI variable event found in
// the real-world event logs in testdata, so that fuzzing starts from valid
// EFI_SIGNATURE_LIST and authority payloads.
func uefiVariableSeeds(f *testing.F) [][]byte {
	logs := [][]byte{
		testdata.Ubuntu2404AmdSevSnpEventLog,
		testdata.Debian10EventLog,
		testdata.Rhel8EventLog,
		testdata.Cos85AmdSevEventLog,
		testdata.Cos101AmdSevEventLog,
		testdata.Cos121AmdSevEventLog,
		testdata.ArchLinuxWorkstationEventLog,
		testdata.GlinuxAlexEventLog,
	}
	var seeds [][]byte
	for _, raw := range logs {
		el, err := ParseEventLog(raw, ParseOpts{})
		if err != nil {
			f.Fatalf("ParseEventLog failed on seed log: %v", err)
		}
		if len(el.Algs) == 0 {
			f.Fatal("seed log has no digest algorithms")
		}
		for _, e := range el.Events(el.Algs[0]) {
			switch e.UntrustedType() {
			case EFIVariableDriverConfig, EFIVariableAuthority, EFIVariableBoot:
				seeds = append(seeds, e.RawData())
			}
		}
	}
	return seeds
}

func FuzzParseUEFIVariableData(f *testing.F) {
	for _, seed := range uefiVariableSeeds(f) {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := ParseUEFIVariableData(bytes.NewReader(data))
		if err != nil {
			return
		}
		_ = v.VarName()
		_, _, _ = v.SignatureData()
		_, _ = ParseUEFIVariableAuthority(v)

		encoded, err := v.Encode()
		if err != nil {
			t.Fatalf("Encode failed on successfully parsed data: %v", err)
		}
		reparsed, err := ParseUEFIVariableData(bytes.NewReader(encoded))
		if err != nil {
			t.Fatalf("ParseUEFIVariableData failed on re-encoded data: %v", err)
		}
		if diff := cmp.Diff(v, reparsed); diff != "" {
			t.Errorf("UEFIVariableData roundtrip mismatch (-want +got):\n%s", diff)
		}
	})
}
