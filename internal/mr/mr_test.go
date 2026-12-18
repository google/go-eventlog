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

package mr_test

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-eventlog/internal/mr"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q) error = %v", s, err)
	}
	return b
}

func TestStartupLocality(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want byte
	}{
		{name: "Zero", data: []byte("StartupLocality\x00\x00"), want: 0x00},
		{name: "NonZero", data: []byte("StartupLocality\x00\x03"), want: 0x03},
		{name: "NonNulByte15", data: []byte("StartupLocalityX\x03"), want: 0x03},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := mr.StartupLocality(tc.data)
			if diff := cmp.Diff(&tc.want, got); diff != "" {
				t.Errorf("StartupLocality(%q) mismatch (-want +got):\n%s", tc.data, diff)
			}
		})
	}
}

func TestStartupLocalityNonMatching(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "Empty", data: nil},
		{name: "TooShort", data: []byte("StartupLocality\x03")},
		{name: "TooLong", data: []byte("StartupLocality\x00\x03\x00")},
		{name: "WrongPrefix", data: []byte("OtherPrefixData\x00\x03")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := mr.StartupLocality(tc.data); got != nil {
				t.Errorf("StartupLocality(%q) = %d, want nil", tc.data, *got)
			}
		})
	}
}

func TestExtendInitialLocality(t *testing.T) {
	got, err := mr.Extend(crypto.SHA256, nil, bytes.Repeat([]byte{0x01}, 32), 0x03)
	if err != nil {
		t.Fatalf("Extend() error = %v", err)
	}
	want := mustDecodeHex(t, "c4b53db2451179ae484ec21b86db445789df9d50929e807e35edcf440c9277fe")
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Extend() mismatch (-want +got):\n%s", diff)
	}
}

func TestExtendExistingIgnoresLocality(t *testing.T) {
	got, err := mr.Extend(crypto.SHA256, bytes.Repeat([]byte{0x02}, 32), bytes.Repeat([]byte{0x01}, 32), 0x05)
	if err != nil {
		t.Fatalf("Extend() error = %v", err)
	}
	want := mustDecodeHex(t, "c57d4f59c961b13e406cd991b0f342ec79e571dc2c1415ff72c6550645a3b198")
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Extend() mismatch (-want +got):\n%s", diff)
	}
}

func TestExtendHCRTM(t *testing.T) {
	got, err := mr.ExtendHCRTM(crypto.SHA256, nil, bytes.Repeat([]byte{0x01}, 32))
	if err != nil {
		t.Fatalf("ExtendHCRTM() error = %v", err)
	}
	want := mustDecodeHex(t, "85aba9ac14799f654eb98fb15ba393a7f81283d8a2c16686b68ebbe981e5b19f")
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ExtendHCRTM() mismatch (-want +got):\n%s", diff)
	}
}

func TestExtendHCRTMLateEvent(t *testing.T) {
	if _, err := mr.ExtendHCRTM(crypto.SHA256, make([]byte, 32), make([]byte, 32)); err == nil {
		t.Error("ExtendHCRTM() with non-empty register succeeded, want error")
	}
}

func TestExtendUnavailableHash(t *testing.T) {
	if _, err := mr.Extend(0, nil, make([]byte, 32), 0); err == nil {
		t.Error("Extend(0, ...) succeeded, want error")
	}
}

func TestExtendWrongDigestLength(t *testing.T) {
	if _, err := mr.Extend(crypto.SHA256, nil, []byte{1, 2, 3}, 0); err == nil {
		t.Error("Extend() with 3-byte digest succeeded, want error")
	}
}

func TestExtendWrongRegisterLength(t *testing.T) {
	if _, err := mr.Extend(crypto.SHA256, []byte{1, 2, 3}, make([]byte, 32), 0); err == nil {
		t.Error("Extend() with 3-byte register succeeded, want error")
	}
}
