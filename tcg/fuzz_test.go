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

package tcg_test

import (
	"testing"

	"github.com/google/go-eventlog/tcg"
	"github.com/google/go-eventlog/testdata"
)

func FuzzParseEventLog(f *testing.F) {
	f.Add(testdata.Ubuntu2404AmdSevSnpEventLog)
	f.Add(testdata.Debian10EventLog)
	f.Add(testdata.Rhel8EventLog)
	f.Add(testdata.Cos85AmdSevEventLog)
	f.Add(testdata.Cos93AmdSevEventLog)
	f.Add(testdata.Cos101AmdSevEventLog)
	f.Add(testdata.Cos121AmdSevEventLog)
	f.Add(testdata.ArchLinuxWorkstationEventLog)
	f.Add(testdata.GlinuxAlexEventLog)
	f.Add(testdata.GdcHost)
	f.Add(testdata.HostGMESEventLog)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, strictErr := tcg.ParseEventLog(data, tcg.ParseOpts{
			AllowPadding: false,
		})
		el, err := tcg.ParseEventLog(data, tcg.ParseOpts{
			AllowPadding: true,
		})
		if strictErr == nil && err != nil {
			t.Fatalf("ParseEventLog with AllowPadding: true failed (%v) when AllowPadding: false succeeded", err)
		}
		if err != nil {
			return
		}
		for _, alg := range el.Algs {
			for _, e := range el.Events(alg) {
				_ = e.UntrustedType()
				_ = e.ReplayedDigest()
				_ = e.RawData()
				_ = e.MRIndex()
				_ = e.Num()
			}
			if alg.CryptoHash().Available() {
				_ = tcg.ConvertToPbEvents(alg.CryptoHash(), el.Events(alg))
			}
		}
	})
}
