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

package replay_test

import (
	"bytes"
	"crypto/sha256"
	"hash"
	"testing"

	"github.com/google/go-eventlog/internal/replay"
)

type badSizeHash struct {
	hash.Hash
	size int
}

func (h badSizeHash) Size() int { return h.size }

func hashPair(a, b []byte) []byte {
	h := sha256.New()
	h.Write(a)
	h.Write(b)
	return h.Sum(nil)
}

func TestStartupLocality(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantLoc byte
		wantOK  bool
	}{
		{
			name:    "ZeroLocality",
			data:    append([]byte("StartupLocality"), 0x00, 0x00),
			wantLoc: 0x00,
			wantOK:  true,
		},
		{
			name:    "NonZeroLocality",
			data:    append([]byte("StartupLocality"), 0x00, 0x03),
			wantLoc: 0x03,
			wantOK:  true,
		},
		{
			name:   "Empty",
			data:   nil,
			wantOK: false,
		},
		{
			name:   "TooShort",
			data:   append([]byte("StartupLocality"), 0x03),
			wantOK: false,
		},
		{
			name:   "TooLong",
			data:   append([]byte("StartupLocality"), 0x00, 0x03, 0x00),
			wantOK: false,
		},
		{
			name:   "WrongPrefix",
			data:   []byte("OtherPrefixData\x00\x03"),
			wantOK: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotLoc, gotOK := replay.StartupLocality(tc.data)
			if gotLoc != tc.wantLoc || gotOK != tc.wantOK {
				t.Errorf("StartupLocality(%q) = (%d, %v), want (%d, %v)", tc.data, gotLoc, gotOK, tc.wantLoc, tc.wantOK)
			}
		})
	}
}

func TestExtendInitialLocality(t *testing.T) {
	d := sha256.Sum256([]byte("first"))
	init := make([]byte, sha256.Size)
	init[sha256.Size-1] = 0x03

	got, err := replay.Extend(sha256.New(), nil, d[:], 0x03)
	if err != nil {
		t.Fatalf("Extend() failed: %v", err)
	}
	want := hashPair(init, d[:])
	if !bytes.Equal(got, want) {
		t.Errorf("Extend() = %x, want %x", got, want)
	}
}

func TestExtendChainedIgnoresLocality(t *testing.T) {
	d1 := sha256.Sum256([]byte("first"))
	d2 := sha256.Sum256([]byte("second"))
	init := make([]byte, sha256.Size)
	init[sha256.Size-1] = 0x03

	h := sha256.New()
	first, err := replay.Extend(h, nil, d1[:], 0x03)
	if err != nil {
		t.Fatalf("first Extend() failed: %v", err)
	}
	got, err := replay.Extend(h, first, d2[:], 0x05)
	if err != nil {
		t.Fatalf("second Extend() failed: %v", err)
	}
	want := hashPair(hashPair(init, d1[:]), d2[:])
	if !bytes.Equal(got, want) {
		t.Errorf("Extend() = %x, want %x", got, want)
	}
}

func TestExtendResetsHash(t *testing.T) {
	d := sha256.Sum256([]byte("first"))
	init := make([]byte, sha256.Size)

	h := sha256.New()
	h.Write([]byte("dirty"))
	got, err := replay.Extend(h, nil, d[:], 0)
	if err != nil {
		t.Fatalf("Extend() failed: %v", err)
	}
	want := hashPair(init, d[:])
	if !bytes.Equal(got, want) {
		t.Errorf("Extend() = %x, want %x", got, want)
	}
}

func TestExtendHCRTMChained(t *testing.T) {
	d1 := sha256.Sum256([]byte("HCRTM"))
	d2 := sha256.Sum256([]byte("after"))
	init := make([]byte, sha256.Size)
	init[sha256.Size-1] = 0x04

	h := sha256.New()
	first, err := replay.ExtendHCRTM(h, nil, d1[:])
	if err != nil {
		t.Fatalf("ExtendHCRTM() failed: %v", err)
	}
	got, err := replay.Extend(h, first, d2[:], 0x03)
	if err != nil {
		t.Fatalf("Extend() after HCRTM failed: %v", err)
	}
	want := hashPair(hashPair(init, d1[:]), d2[:])
	if !bytes.Equal(got, want) {
		t.Errorf("Extend() = %x, want %x", got, want)
	}
}

func TestExtendInvalidInput(t *testing.T) {
	d := sha256.Sum256([]byte("event"))
	existing := make([]byte, sha256.Size)

	tests := []struct {
		name string
		fn   func() ([]byte, error)
	}{
		{
			name: "ExtendNilHash",
			fn:   func() ([]byte, error) { return replay.Extend(nil, nil, d[:], 0) },
		},
		{
			name: "ExtendZeroHashSize",
			fn:   func() ([]byte, error) { return replay.Extend(badSizeHash{size: 0}, nil, d[:], 0) },
		},
		{
			name: "ExtendWrongRegisterLength",
			fn:   func() ([]byte, error) { return replay.Extend(sha256.New(), []byte{1, 2, 3}, d[:], 0) },
		},
		{
			name: "ExtendWrongDigestLength",
			fn:   func() ([]byte, error) { return replay.Extend(sha256.New(), nil, []byte{1, 2, 3}, 0) },
		},
		{
			name: "ExtendHCRTMNonEmptyRegister",
			fn:   func() ([]byte, error) { return replay.ExtendHCRTM(sha256.New(), existing, d[:]) },
		},
		{
			name: "ExtendHCRTMNilHash",
			fn:   func() ([]byte, error) { return replay.ExtendHCRTM(nil, nil, d[:]) },
		},
		{
			name: "ExtendHCRTMZeroHashSize",
			fn:   func() ([]byte, error) { return replay.ExtendHCRTM(badSizeHash{size: 0}, nil, d[:]) },
		},
		{
			name: "ExtendHCRTMWrongDigestLength",
			fn:   func() ([]byte, error) { return replay.ExtendHCRTM(sha256.New(), nil, []byte{1, 2, 3}) },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.fn(); err == nil {
				t.Errorf("%s succeeded, want error", tc.name)
			}
		})
	}
}
