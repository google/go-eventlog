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
	"strings"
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

	specID := &specIDEvent{algs: []specAlgSize{{ID: uint16(tpm2.AlgSHA256), Size: 32}}}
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

func TestParseEfiSignatureList(t *testing.T) {
	tests := []struct {
		name string
		// input builds the EFI signature list bytes to parse.
		input func(t *testing.T) []byte
		// wantErr is a substring of the expected error, or empty if no error is
		// expected.
		wantErr    string
		wantHashes [][]byte
	}{
		{
			name:  "empty",
			input: func(*testing.T) []byte { return nil },
		},
		{
			name: "skips_signature_header",
			input: func(t *testing.T) []byte {
				// Each EFI_SIGNATURE_DATA entry is a 16-byte zero owner GUID
				// followed by a 32-byte SHA256 hash.
				return append(
					signatureList(t, hashSHA256SigGUID, bytes.Repeat([]byte{0xAA}, 8), 48,
						append(make([]byte, 16), bytes.Repeat([]byte{0x01}, 32)...),
						append(make([]byte, 16), bytes.Repeat([]byte{0x02}, 32)...)),
					signatureList(t, hashSHA256SigGUID, nil, 48,
						append(make([]byte, 16), bytes.Repeat([]byte{0x03}, 32)...))...,
				)
			},
			wantHashes: [][]byte{
				bytes.Repeat([]byte{0x01}, 32),
				bytes.Repeat([]byte{0x02}, 32),
				bytes.Repeat([]byte{0x03}, 32),
			},
		},
		{
			name:    "truncated_buffer",
			input:   func(*testing.T) []byte { return make([]byte, 20) },
			wantErr: "buffer too small",
		},
		{
			name: "signature_size_too_small",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 44,
					SignatureSize:     0,
				}, 16)
			},
			wantErr: "signature size too small",
		},
		{
			name: "signature_list_size_smaller_than_header",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 27,
					SignatureSize:     48,
				}, 48)
			},
			wantErr: "signature list too small",
		},
		{
			name: "signature_size_exceeding_payload",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 44,
					SignatureSize:     48,
				}, 48)
			},
			wantErr: "exceeds signature list payload",
		},
		{
			name: "payload_exceeding_buffer",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 100,
					SignatureSize:     48,
				}, 10)
			},
			wantErr: "exceeds remaining buffer",
		},
		{
			// List 1 claims a 20-byte payload but a 48-byte SignatureSize.
			// Previously, this swallowed the header of the following (unhandled
			// SHA512) list.
			name: "cross_list_over_read",
			input: func(t *testing.T) []byte {
				return append(
					signatureListBuffer(t, efiSignatureListHeader{
						SignatureType:     hashSHA256SigGUID,
						SignatureListSize: 48,
						SignatureSize:     48,
					}, 20),
					signatureListBuffer(t, efiSignatureListHeader{
						SignatureType:     hashSHA512SigGUID,
						SignatureListSize: 28,
						SignatureSize:     80,
					}, 0)...,
				)
			},
			wantErr: "exceeds signature list payload",
		},
		{
			name: "misaligned_payload",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 28 + 68,
					SignatureSize:     48,
				}, 68)
			},
			wantErr: "not a multiple",
		},
		{
			name: "signature_header_exceeding_list",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:       hashSHA256SigGUID,
					SignatureListSize:   28 + 48,
					SignatureHeaderSize: 49,
					SignatureSize:       48,
				}, 48)
			},
			wantErr: "signature header size",
		},
		{
			name: "sha256_signature_size_16",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 28 + 16,
					SignatureSize:     16,
				}, 16)
			},
			wantErr: "signature size too small",
		},
		{
			name: "sha256_signature_size_17",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 28 + 17,
					SignatureSize:     17,
				}, 17)
			},
			wantErr: "invalid signature size for SHA256",
		},
		{
			name: "sha256_signature_size_32",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 28 + 32,
					SignatureSize:     32,
				}, 32)
			},
			wantErr: "invalid signature size for SHA256",
		},
		{
			name: "sha256_signature_size_64",
			input: func(t *testing.T) []byte {
				return signatureListBuffer(t, efiSignatureListHeader{
					SignatureType:     hashSHA256SigGUID,
					SignatureListSize: 28 + 64,
					SignatureSize:     64,
				}, 64)
			},
			wantErr: "invalid signature size for SHA256",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certs, hashes, err := parseEfiSignatureList(tc.input(t))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("parseEfiSignatureList() error = %v, want error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Errorf("parseEfiSignatureList() failed: %v", err)
			}
			if len(certs) != 0 {
				t.Errorf("parseEfiSignatureList() returned %d certs, want 0", len(certs))
			}
			if len(hashes) != len(tc.wantHashes) {
				t.Errorf("parseEfiSignatureList() returned %d hashes, want %d", len(hashes), len(tc.wantHashes))
			}
			for i := range tc.wantHashes {
				if !bytes.Equal(hashes[i], tc.wantHashes[i]) {
					t.Errorf("hashes[%d] = %x, want %x", i, hashes[i], tc.wantHashes[i])
				}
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
