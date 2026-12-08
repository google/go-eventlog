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

package wellknown

import (
	"math"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// gceVersion returns the GCE SCRTM version string prefix followed by s
// encoded as little-endian UCS-2.
func gceVersion(s string) []byte {
	out := append([]byte(nil), GceVirtualFirmwarePrefix...)
	for _, b := range []byte(s) {
		out = append(out, b, 0)
	}
	return out
}

func TestConvertSCRTMVersionToGCEFirmwareVersion(t *testing.T) {
	tests := []struct {
		name    string
		version []byte
		want    uint32
	}{
		{name: "1", version: gceVersion("1\x00"), want: 1},
		{name: "9", version: gceVersion("9\x00"), want: 9},
		{name: "10", version: gceVersion("10\x00"), want: 10},
		{name: "12345", version: gceVersion("12345\x00"), want: 12345},
		{name: "max_uint32", version: gceVersion("4294967295\x00"), want: math.MaxUint32},
		{name: "no_terminator", version: gceVersion("2"), want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ConvertSCRTMVersionToGCEFirmwareVersion(tc.version)
			if err != nil {
				t.Fatalf("ConvertSCRTMVersionToGCEFirmwareVersion(%x) unexpected error: %v", tc.version, err)
			}
			if got != tc.want {
				t.Errorf("ConvertSCRTMVersionToGCEFirmwareVersion(%x) = %d, want %d", tc.version, got, tc.want)
			}
		})
	}
}

func TestConvertSCRTMVersionToGCEFirmwareVersion_Invalid(t *testing.T) {
	tests := []struct {
		name    string
		version []byte
	}{
		{name: "too_short", version: []byte{'1', 0, 0, 0}},
		{name: "missing_prefix", version: make([]byte, len(GceVirtualFirmwarePrefix)+2)},
		{name: "odd_length", version: append(gceVersion("1"), 0)},
		{name: "empty_version", version: gceVersion("\x00")},
		{name: "negative", version: gceVersion("-1\x00")},
		{name: "negative_wrap", version: gceVersion("-4294967295\x00")},
		{name: "plus_sign", version: gceVersion("+1\x00")},
		{name: "overflow", version: gceVersion("4294967297\x00")},
		{name: "embedded_null", version: gceVersion("1\x002\x00")},
		{name: "data_after_terminator", version: append(gceVersion("1\x00"), 0, 0)},
		{name: "non_null_high_byte", version: append(gceVersion("1"), '2', '3')},
		{name: "non_digit", version: gceVersion("1a\x00")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ConvertSCRTMVersionToGCEFirmwareVersion(tc.version); err == nil {
				t.Errorf("ConvertSCRTMVersionToGCEFirmwareVersion(%x) = %d, nil; want non-nil error", tc.version, got)
			}
		})
	}
}

func TestConvertGCEFirmwareVersionToSCRTMVersion(t *testing.T) {
	tests := []struct {
		name    string
		version uint32
		want    []byte
	}{
		{name: "zero", version: 0, want: []byte{}},
		{name: "1", version: 1, want: gceVersion("1\x00")},
		{name: "12345", version: 12345, want: gceVersion("12345\x00")},
		{name: "max_uint32", version: math.MaxUint32, want: gceVersion("4294967295\x00")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ConvertGCEFirmwareVersionToSCRTMVersion(tc.version)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ConvertGCEFirmwareVersionToSCRTMVersion(%d) mismatch (-want +got):\n%s", tc.version, diff)
			}
		})
	}
}

func FuzzConvertSCRTMVersionToGCEFirmwareVersion(f *testing.F) {
	f.Add(ConvertGCEFirmwareVersionToSCRTMVersion(1))
	f.Add(ConvertGCEFirmwareVersionToSCRTMVersion(math.MaxUint32))
	f.Add(gceVersion("0\x00"))
	f.Add(gceVersion("-1\x00"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		version, err := ConvertSCRTMVersionToGCEFirmwareVersion(data)
		if err != nil {
			return
		}
		encoded := ConvertGCEFirmwareVersionToSCRTMVersion(version)
		if version == 0 {
			if len(encoded) != 0 {
				t.Errorf("ConvertGCEFirmwareVersionToSCRTMVersion(0) = %x, want empty slice", encoded)
			}
			return
		}
		reparsed, err := ConvertSCRTMVersionToGCEFirmwareVersion(encoded)
		if err != nil {
			t.Fatalf("ConvertSCRTMVersionToGCEFirmwareVersion(%x) error = %v", encoded, err)
		}
		if reparsed != version {
			t.Errorf("roundtrip version = %d, want %d", reparsed, version)
		}
	})
}
