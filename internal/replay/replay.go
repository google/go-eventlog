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

// Package replay implements shared measurement register extension rules for
// TCG and Confidential Computing event logs.
package replay

import (
	"bytes"
	"errors"
	"fmt"
	"hash"
)

var startupLocalityPrefix = []byte("StartupLocality")

// ErrLateHCRTM reports an EFI H-CRTM event after a register was already extended.
var ErrLateHCRTM = errors.New("HCRTM event must be first in register")

// StartupLocality returns the TPM2_Startup locality byte from a 17-byte
// EV_NO_ACTION StartupLocality event payload.
func StartupLocality(data []byte) (byte, bool) {
	if len(data) == 17 && bytes.HasPrefix(data, startupLocalityPrefix) {
		return data[len(data)-1], true
	}
	return 0, false
}

// Extend extends cur with digest using h. When cur is empty, it initializes the
// register to {0, ..., 0, locality}, or {0, ..., 0, 0x04} when isHCRTM is true.
// It returns ErrLateHCRTM if isHCRTM is true and cur is already non-empty.
func Extend(h hash.Hash, cur, digest []byte, locality byte, isHCRTM bool) ([]byte, error) {
	size := h.Size()
	if len(digest) != size {
		return nil, fmt.Errorf("digest data length (%d) doesn't match hash size (%d)", len(digest), size)
	}
	if isHCRTM {
		if len(cur) != 0 {
			return nil, ErrLateHCRTM
		}
		cur = make([]byte, size)
		cur[size-1] = 0x04
	} else if len(cur) == 0 {
		cur = make([]byte, size)
		cur[size-1] = locality
	}
	h.Reset()
	h.Write(cur)
	h.Write(digest)
	return h.Sum(nil), nil
}
