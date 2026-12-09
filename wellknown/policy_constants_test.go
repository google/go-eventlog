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
)

// gceVersion returns the GCE SCRTM version string prefix followed by s
// encoded as little-endian UCS-2.
func gceVersion(s string) []byte {
	out := append([]byte{}, GceVirtualFirmwarePrefix...)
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
		wantErr bool
	}{
		// Valid versions, including round trips through
		// ConvertGCEFirmwareVersionToSCRTMVersion.
		{name: "round_trip_1", version: ConvertGCEFirmwareVersionToSCRTMVersion(1), want: 1},
		{name: "round_trip_9", version: ConvertGCEFirmwareVersionToSCRTMVersion(9), want: 9},
		{name: "round_trip_10", version: ConvertGCEFirmwareVersionToSCRTMVersion(10), want: 10},
		{name: "round_trip_12345", version: ConvertGCEFirmwareVersionToSCRTMVersion(12345), want: 12345},
		{name: "round_trip_max_uint32", version: ConvertGCEFirmwareVersionToSCRTMVersion(math.MaxUint32), want: math.MaxUint32},
		{name: "no_terminator", version: gceVersion("2"), want: 2},
		// Invalid versions.
		{name: "missing_prefix", version: []byte{'1', 0, 0, 0}, wantErr: true},
		{name: "odd_length", version: append(gceVersion("1"), 0), wantErr: true},
		{name: "empty_version", version: gceVersion("\x00"), wantErr: true},
		{name: "negative", version: gceVersion("-1\x00"), wantErr: true},
		{name: "negative_wrap", version: gceVersion("-4294967295\x00"), wantErr: true},
		{name: "plus_sign", version: gceVersion("+1\x00"), wantErr: true},
		{name: "overflow", version: gceVersion("4294967297\x00"), wantErr: true},
		{name: "embedded_null", version: gceVersion("1\x002\x00"), wantErr: true},
		{name: "data_after_terminator", version: append(gceVersion("1\x00"), 0, 0), wantErr: true},
		{name: "non_null_high_byte", version: append(gceVersion("1"), '2', '3'), wantErr: true},
		{name: "non_digit", version: gceVersion("1a\x00"), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ConvertSCRTMVersionToGCEFirmwareVersion(tc.version)
			if (err != nil) != tc.wantErr {
				t.Errorf("ConvertSCRTMVersionToGCEFirmwareVersion(%x) error = %v, wantErr %t", tc.version, err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("ConvertSCRTMVersionToGCEFirmwareVersion(%x) = %d, want %d", tc.version, got, tc.want)
			}
		})
	}
}
