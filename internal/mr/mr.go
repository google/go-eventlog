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

// Package mr implements shared measurement register extension rules for
// TCG and Confidential Computing event logs.
package mr

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
)

// StartupLocality returns the TPM2_Startup locality byte from a 17-byte
// EV_NO_ACTION payload starting with "StartupLocality" (leaving byte 15
// unchecked for compatibility with existing TCG parsing), or nil if data is
// not a StartupLocality payload.
func StartupLocality(data []byte) *byte {
	if len(data) == 17 && bytes.HasPrefix(data, []byte("StartupLocality")) {
		loc := data[len(data)-1]
		return &loc
	}
	return nil
}

// Extend extends cur with digest using h. When cur is empty, it initializes the
// register to {0, ..., 0, locality}.
func Extend(h crypto.Hash, cur, digest []byte, locality byte) ([]byte, error) {
	if !h.Available() {
		return nil, fmt.Errorf("unavailable hash algorithm: %v", h)
	}
	if len(cur) == 0 {
		cur = make([]byte, h.Size())
		cur[len(cur)-1] = locality
	}
	if len(cur) != h.Size() {
		return nil, fmt.Errorf("register length (%d) doesn't match hash size (%d)", len(cur), h.Size())
	}
	if len(digest) != h.Size() {
		return nil, fmt.Errorf("digest length (%d) doesn't match hash size (%d)", len(digest), h.Size())
	}
	hasher := h.New()
	hasher.Write(cur)
	hasher.Write(digest)
	return hasher.Sum(nil), nil
}

// ExtendHCRTM extends an empty register initialized to {0, ..., 0, 0x04} with
// digest using h. It returns an error if cur is non-empty.
func ExtendHCRTM(h crypto.Hash, cur, digest []byte) ([]byte, error) {
	if len(cur) != 0 {
		return nil, errors.New("HCRTM event must be first in register")
	}
	return Extend(h, nil, digest, 0x04)
}
