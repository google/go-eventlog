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

var (
	startupLocalityPrefix = []byte("StartupLocality")
	errLateHCRTM          = errors.New("HCRTM event must be first in register")
)

// StartupLocality returns the TPM2_Startup locality byte from a 17-byte
// EV_NO_ACTION payload starting with "StartupLocality".
func StartupLocality(data []byte) (byte, bool) {
	if len(data) == 17 && bytes.HasPrefix(data, startupLocalityPrefix) {
		return data[len(data)-1], true
	}
	return 0, false
}

// Extend resets h and extends cur with digest. When cur is empty, it
// initializes the register to {0, ..., 0, locality}. It returns an error if
// h is nil, h.Size() is not positive, or cur or digest has the wrong length.
func Extend(h hash.Hash, cur, digest []byte, locality byte) ([]byte, error) {
	if len(cur) == 0 && h != nil && h.Size() > 0 {
		cur = make([]byte, h.Size())
		cur[len(cur)-1] = locality
	}
	return extend(h, cur, digest)
}

// ExtendHCRTM resets h and extends an empty register initialized to
// {0, ..., 0, 0x04} with digest. It returns an error if cur is non-empty,
// h is nil, h.Size() is not positive, or digest has the wrong length.
func ExtendHCRTM(h hash.Hash, cur, digest []byte) ([]byte, error) {
	if len(cur) != 0 {
		return nil, errLateHCRTM
	}
	if h != nil && h.Size() > 0 {
		cur = make([]byte, h.Size())
		cur[len(cur)-1] = 0x04
	}
	return extend(h, cur, digest)
}

func extend(h hash.Hash, cur, digest []byte) ([]byte, error) {
	if h == nil {
		return nil, errors.New("nil hash")
	}
	size := h.Size()
	if size <= 0 {
		return nil, fmt.Errorf("invalid hash size (%d)", size)
	}
	if len(digest) != size {
		return nil, fmt.Errorf("digest data length (%d) doesn't match hash size (%d)", len(digest), size)
	}
	if len(cur) != size {
		return nil, fmt.Errorf("register length (%d) doesn't match hash size (%d)", len(cur), size)
	}
	h.Reset()
	h.Write(cur)
	h.Write(digest)
	return h.Sum(nil), nil
}
