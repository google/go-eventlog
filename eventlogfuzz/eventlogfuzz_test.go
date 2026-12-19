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

package eventlogfuzz_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"testing"

	"github.com/google/go-eventlog/eventlogfuzz"
	"github.com/google/go-eventlog/register"
	"github.com/google/go-eventlog/tcg"
	"github.com/google/go-eventlog/testdata"
)

func TestEncodeAndPCRBankReplay(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		alg  register.HashAlg
	}{
		{"SHA1", testdata.Ubuntu2404AmdSevSnpEventLog, register.HashSHA1},
		{"SHA256", testdata.Ubuntu2404AmdSevSnpEventLog, register.HashSHA256},
		{"SHA384", testdata.Cos125IntelTdxSecureBootA4HighGpu8GEventLog, register.HashSHA384},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			el, err := tcg.ParseEventLog(tc.raw, tcg.ParseOpts{})
			if err != nil {
				t.Fatalf("ParseEventLog() failed: %v", err)
			}
			events := el.Events(tc.alg)
			encoded := eventlogfuzz.Encode(events, tc.alg)
			bank := eventlogfuzz.PCRBank(events, tc.alg)
			gotHash, err := bank.CryptoHash()
			if err != nil {
				t.Fatalf("bank.CryptoHash() failed: %v", err)
			}
			if gotHash != tc.alg.CryptoHash() {
				t.Fatalf("bank.CryptoHash() = %v, want %v", gotHash, tc.alg.CryptoHash())
			}
			replayed, err := tcg.ParseAndReplay(encoded, bank.MRs(), tcg.ParseOpts{})
			if err != nil {
				t.Fatalf("ParseAndReplay() failed: %v", err)
			}
			if len(replayed) == 0 {
				t.Fatal("ParseAndReplay() returned no events")
			}
		})
	}
}

func TestEncodeAndRTMRBankReplay(t *testing.T) {
	el, err := tcg.ParseEventLog(testdata.Cos113IntelTdxCCELEventLog, tcg.ParseOpts{AllowPadding: true})
	if err != nil {
		t.Fatalf("ParseEventLog() failed: %v", err)
	}
	events := el.Events(register.HashSHA384)
	encoded := eventlogfuzz.Encode(events, register.HashSHA384)
	bank := eventlogfuzz.RTMRBank(events)
	replayed, err := tcg.ParseAndReplay(encoded, bank.MRs(), tcg.ParseOpts{})
	if err != nil {
		t.Fatalf("ParseAndReplay() failed: %v", err)
	}
	if len(replayed) == 0 {
		t.Fatal("ParseAndReplay() returned no events")
	}
}

func TestPCRBankStartupLocalityAndHCRTM(t *testing.T) {
	d := sha256.Sum256([]byte("v1"))
	hcrtm := sha256.Sum256([]byte("HCRTM"))

	t.Run("StartupLocality", func(t *testing.T) {
		locData := append([]byte("StartupLocality"), 0x00, 0x03)
		events := []tcg.Event{
			{Index: 0, Type: tcg.NoAction, Data: locData},
			{Index: 0, Type: tcg.SCRTMVersion, Data: []byte("v1"), Digest: d[:]},
		}
		bank := eventlogfuzz.PCRBank(events, register.HashSHA256)
		if _, err := tcg.ParseAndReplay(eventlogfuzz.Encode(events, register.HashSHA256), bank.MRs(), tcg.ParseOpts{}); err != nil {
			t.Fatalf("ParseAndReplay() failed with StartupLocality: %v", err)
		}
	})

	t.Run("HCRTMFirstEvent", func(t *testing.T) {
		events := []tcg.Event{
			{Index: 0, Type: tcg.EFIHCRTMEvent, Data: []byte("HCRTM"), Digest: hcrtm[:]},
		}
		bank := eventlogfuzz.PCRBank(events, register.HashSHA256)
		if _, err := tcg.ParseAndReplay(eventlogfuzz.Encode(events, register.HashSHA256), bank.MRs(), tcg.ParseOpts{}); err != nil {
			t.Fatalf("ParseAndReplay() failed with leading EFIHCRTMEvent: %v", err)
		}
	})

	t.Run("LateHCRTMRejected", func(t *testing.T) {
		events := []tcg.Event{
			{Index: 0, Type: tcg.SCRTMVersion, Data: []byte("v1"), Digest: d[:]},
			{Index: 0, Type: tcg.EFIHCRTMEvent, Data: []byte("HCRTM"), Digest: hcrtm[:]},
		}
		bank := eventlogfuzz.PCRBank(events, register.HashSHA256)
		if _, err := tcg.ParseAndReplay(eventlogfuzz.Encode(events, register.HashSHA256), bank.MRs(), tcg.ParseOpts{}); err == nil {
			t.Fatal("ParseAndReplay() succeeded for late EFIHCRTMEvent, want replay error")
		}
	})
}

func TestEncodeAndBankZeroFillWrongLengthDigest(t *testing.T) {
	events := []tcg.Event{
		{Index: 1, Type: tcg.PostCode, Data: []byte("nil-digest")},
		{Index: 2, Type: tcg.PostCode, Data: []byte("short-digest"), Digest: []byte{1, 2, 3}},
	}
	t.Run("PCRBank", func(t *testing.T) {
		encoded := eventlogfuzz.Encode(events, register.HashSHA256)
		bank := eventlogfuzz.PCRBank(events, register.HashSHA256)
		replayed, err := tcg.ParseAndReplay(encoded, bank.MRs(), tcg.ParseOpts{})
		if err != nil {
			t.Fatalf("ParseAndReplay() failed: %v", err)
		}
		if len(replayed) != len(events) {
			t.Fatalf("ParseAndReplay() returned %d events, want %d", len(replayed), len(events))
		}
	})
	t.Run("RTMRBank", func(t *testing.T) {
		encoded := eventlogfuzz.Encode(events, register.HashSHA384)
		bank := eventlogfuzz.RTMRBank(events)
		replayed, err := tcg.ParseAndReplay(encoded, bank.MRs(), tcg.ParseOpts{})
		if err != nil {
			t.Fatalf("ParseAndReplay() failed: %v", err)
		}
		if len(replayed) != len(events) {
			t.Fatalf("ParseAndReplay() returned %d events, want %d", len(replayed), len(events))
		}
	})
}

func TestZeroPCRBankMismatch(t *testing.T) {
	if _, err := tcg.ParseAndReplay(testdata.Ubuntu2404AmdSevSnpEventLog, eventlogfuzz.ZeroPCRBank().MRs(), tcg.ParseOpts{}); err == nil {
		t.Fatal("ParseAndReplay() succeeded with ZeroPCRBank, want replay error")
	}
}

func TestRTMRBankHCRTM(t *testing.T) {
	d := sha512.Sum384([]byte("v1"))
	hcrtm := sha512.Sum384([]byte("HCRTM"))

	t.Run("FirstEvent", func(t *testing.T) {
		events := []tcg.Event{
			{Index: 1, Type: tcg.EFIHCRTMEvent, Data: []byte("HCRTM"), Digest: hcrtm[:]},
		}
		bank := eventlogfuzz.RTMRBank(events)
		if _, err := tcg.ParseAndReplay(eventlogfuzz.Encode(events, register.HashSHA384), bank.MRs(), tcg.ParseOpts{}); err != nil {
			t.Fatalf("ParseAndReplay() failed with leading EFIHCRTMEvent: %v", err)
		}
	})

	t.Run("LateRejected", func(t *testing.T) {
		events := []tcg.Event{
			{Index: 1, Type: tcg.SCRTMVersion, Data: []byte("v1"), Digest: d[:]},
			{Index: 1, Type: tcg.EFIHCRTMEvent, Data: []byte("HCRTM"), Digest: hcrtm[:]},
		}
		bank := eventlogfuzz.RTMRBank(events)
		if _, err := tcg.ParseAndReplay(eventlogfuzz.Encode(events, register.HashSHA384), bank.MRs(), tcg.ParseOpts{}); err == nil {
			t.Fatal("ParseAndReplay() succeeded for late EFIHCRTMEvent, want replay error")
		}
	})
}

func TestUnsupportedHashAlgPanics(t *testing.T) {
	unsupported := register.HashAlg(0xff)
	tests := []struct {
		name string
		fn   func()
	}{
		{"PCRBank", func() { eventlogfuzz.PCRBank(nil, unsupported) }},
		{"Encode", func() { eventlogfuzz.Encode(nil, unsupported) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s(%v) did not panic", tc.name, unsupported)
				}
			}()
			tc.fn()
		})
	}
}
