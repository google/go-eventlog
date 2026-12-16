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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/go-eventlog/internal/testutil"
	"github.com/google/go-eventlog/register"
	"github.com/google/go-eventlog/testdata"
	"github.com/google/go-tpm/legacy/tpm2"
)

func TestParseEventLogWindows(t *testing.T) {
	testParseEventLog(t, "../testdata/legacydata/windows_gcp_shielded_vm.json")
}

func TestParseEventLogLinux(t *testing.T) {
	testParseEventLog(t, "../testdata/legacydata/linux_tpm12.json")
}

func testParseEventLog(t *testing.T, testdata string) {
	data, err := os.ReadFile(testdata)
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	var dump testutil.Dump
	if err := json.Unmarshal(data, &dump); err != nil {
		t.Fatalf("parsing test data: %v", err)
	}
	if _, err := ParseEventLog(dump.Log.Raw, ParseOpts{}); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseCryptoAgileEventLog(t *testing.T) {
	data, err := os.ReadFile("../testdata/legacydata/crypto_agile_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	if _, err := ParseEventLog(data, ParseOpts{}); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestEventLogLinux(t *testing.T) {
	testEventLog(t, "../testdata/legacydata/linux_tpm12.json")
}

func TestEventLog(t *testing.T) {
	testEventLog(t, "../testdata/legacydata/windows_gcp_shielded_vm.json")
}

func testEventLog(t *testing.T, testdata string) {
	data, err := os.ReadFile(testdata)
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	var dump testutil.Dump
	if err := json.Unmarshal(data, &dump); err != nil {
		t.Fatalf("parsing test data: %v", err)
	}

	el, err := ParseEventLog(dump.Log.Raw, ParseOpts{})
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	events, err := el.Verify(convertToMRs(dump.Log.PCRs))
	if err != nil {
		t.Fatalf("validating event log: %v", err)
	}

	for i, e := range events {
		if e.sequence != i {
			t.Errorf("event out of order: events[%d].sequence = %d, want %d", i, e.sequence, i)
		}
	}
}

func TestReplay(t *testing.T) {
	for _, testdata := range []string{
		"../testdata/legacydata/linux_tpm12.json",
		"../testdata/legacydata/windows_gcp_shielded_vm.json",
	} {
		t.Run(testdata, func(t *testing.T) {
			data, err := os.ReadFile(testdata)
			if err != nil {
				t.Fatalf("reading test data: %v", err)
			}
			var dump testutil.Dump
			if err := json.Unmarshal(data, &dump); err != nil {
				t.Fatalf("parsing test data: %v", err)
			}
			el, err := ParseEventLog(dump.Log.Raw, ParseOpts{})
			if err != nil {
				t.Fatalf("parsing event log: %v", err)
			}
			for _, alg := range el.Algs {
				got, err := el.Replay(alg)
				if err != nil {
					t.Fatalf("Replay(%v) failed: %v", alg, err)
				}
				if len(got) == 0 {
					t.Fatalf("Replay(%v) returned no PCRs", alg)
				}
				want := map[int][]byte{}
				for _, pcr := range dump.Log.PCRs {
					if pcr.DigestAlg == alg.CryptoHash() {
						want[pcr.Index] = pcr.Digest
					}
				}
				wantIdx := map[int]bool{}
				for _, re := range el.rawEvents {
					if re.typ != eventTypeNoAction {
						wantIdx[re.index] = true
					}
				}
				gotIdx := map[int]bool{}
				for _, pcr := range got {
					gotIdx[pcr.Index] = true
					if !bytes.Equal(pcr.Digest, want[pcr.Index]) {
						t.Errorf("Replay(%v) PCR %d = %x, want %x", alg, pcr.Index, pcr.Digest, want[pcr.Index])
					}
				}
				if diff := cmp.Diff(wantIdx, gotIdx); diff != "" {
					t.Errorf("Replay(%v) PCR indices mismatch (-want +got):\n%s", alg, diff)
				}
				if _, err := el.Verify(convertToMRs(got)); err != nil {
					t.Errorf("Verify(Replay(%v)) failed: %v", alg, err)
				}
			}
		})
	}
}

func TestReplayCCEL(t *testing.T) {
	data, err := os.ReadFile("../testdata/eventlogs/ccel/cos-113-intel-tdx.bin")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	el, err := ParseEventLog(data, ParseOpts{AllowPadding: true})
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	got, err := el.Replay(register.HashSHA384)
	if err != nil {
		t.Fatalf("Replay(SHA384) failed: %v", err)
	}
	want := []string{
		"3fa2f61f395b7f5feefb4ec2df61297f109ad8abcd6410c1b7df60f21f37b19297fc35e544039c7e1edece752afd17f6",
		"f62dbc072bd5d3f3438b7b35c39a727f5aea2ffc2473f43723953f530daf62504f0a7944aa62c41a86e8a878c2b122c1",
		"4969684dc87381fc3b3134176c8d8806eaf0a901859f5f70cfae8d17714b46c10a8de219048c9fc09f11f381a6fbe7c1",
	}
	if len(got) != len(want) {
		t.Fatalf("Replay(SHA384) returned %d registers, want %d", len(got), len(want))
	}
	for i, mr := range got {
		if mr.Index != i+1 || hex.EncodeToString(mr.Digest) != want[i] {
			t.Errorf("Replay(SHA384)[%d] = {Index: %d, Digest: %x}, want {Index: %d, Digest: %s}", i, mr.Index, mr.Digest, i+1, want[i])
		}
	}
}

func TestReplayErrors(t *testing.T) {
	data, err := os.ReadFile("../testdata/legacydata/crypto_agile_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	el, err := ParseEventLog(data, ParseOpts{})
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	for _, alg := range []register.HashAlg{
		// Unsupported algorithm.
		register.HashAlg(0),
		// The log has no SHA384 digests.
		register.HashSHA384,
	} {
		if _, err := el.Replay(alg); err == nil {
			t.Errorf("Replay(%v) succeeded, want error", alg)
		}
	}
}

func TestReplayStartupLocality(t *testing.T) {
	d := bytes.Repeat([]byte{0xab}, crypto.SHA256.Size())
	el := &EventLog{rawEvents: []rawEvent{
		{index: 0, typ: eventTypeNoAction, data: append([]byte("StartupLocality\x00"), 3)},
		{index: 0, typ: EFIEventBase, digests: []digest{{crypto.SHA256, d}}},
		// An index with only NoAction events is not extended.
		{index: 1, typ: eventTypeNoAction},
	}}
	got, err := el.Replay(register.HashSHA256)
	if err != nil {
		t.Fatalf("Replay(SHA256) failed: %v", err)
	}

	sum := sha256.Sum256(append(append(make([]byte, sha256.Size-1), 3), d...))
	want := []register.PCR{{Index: 0, Digest: sum[:], DigestAlg: crypto.SHA256}}
	if diff := cmp.Diff(want, got, cmpopts.IgnoreUnexported(register.PCR{})); diff != "" {
		t.Errorf("Replay(SHA256) mismatch (-want +got):\n%s", diff)
	}
}

func convertToMRs(pcrs []register.PCR) []register.MR {
	mrs := make([]register.MR, len(pcrs))
	for i, v := range pcrs {
		mrs[i] = v
	}
	return mrs
}
func TestParseEventLogEventSizeTooLarge(t *testing.T) {
	data := []byte{
		// PCR index
		0x30, 0x34, 0x39, 0x33,
		// type
		0x36, 0x30, 0x30, 0x32,

		// Digest
		0x31, 0x39, 0x36, 0x33, 0x39, 0x34, 0x34, 0x37, 0x39, 0x32,
		0x31, 0x32, 0x32, 0x37, 0x39, 0x30, 0x34, 0x30, 0x31, 0x6d,

		// Event size (3.183 GB)
		0xbd, 0xbf, 0xef, 0x47,

		// "event data"
		0x00, 0x00, 0x00, 0x00,
	}

	// If this doesn't panic, the test passed
	// TODO(ericchiang): use errors.As once go-attestation switches to Go 1.13.
	_, err := ParseEventLog(data, ParseOpts{})
	if err == nil {
		t.Fatalf("expected parsing invalid event log to fail")
	}
}

func TestParseEventLogEventSizeZero(t *testing.T) {
	data := []byte{
		// PCR index
		0x4, 0x0, 0x0, 0x0,

		// type
		0xd, 0x0, 0x0, 0x0,

		// Digest
		0x94, 0x2d, 0xb7, 0x4a, 0xa7, 0x37, 0x5b, 0x23, 0xea, 0x23,
		0x58, 0xeb, 0x3b, 0x31, 0x59, 0x88, 0x60, 0xf6, 0x90, 0x59,

		// Event size (0 B)
		0x0, 0x0, 0x0, 0x0,

		// no "event data"
	}

	if _, err := parseRawEvent(bytes.NewBuffer(data), nil); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseEventLog2EventSizeZero(t *testing.T) {
	data := []byte{
		// PCR index
		0x0, 0x0, 0x0, 0x0,

		// type
		0x7, 0x0, 0x0, 0x0,

		// number of digests
		0x1, 0x0, 0x0, 0x0,

		// algorithm
		0xb, 0x0,

		// Digest
		0xc8, 0xe3, 0x88, 0xb4, 0x79, 0x12, 0x86, 0x0c,
		0x66, 0xa1, 0x5d, 0xad, 0xc4, 0x34, 0xf5, 0xdf,
		0x73, 0x6c, 0x3a, 0xb4, 0xbe, 0x52, 0x07, 0x08,
		0xdf, 0xac, 0x48, 0x2d, 0x71, 0xce, 0xa0, 0x73,

		// Event size (0 B)
		0x0, 0x0, 0x0, 0x0,

		// no "event data"
	}

	specID := &specIDEvent{
		algs: []specAlgSize{
			{ID: uint16(tpm2.AlgSHA256), Size: 32},
		},
	}

	if _, err := parseRawEvent2(bytes.NewBuffer(data), specID); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseShortNoAction(t *testing.T) {
	// https://trustedcomputinggroup.org/wp-content/uploads/TCG_PCClientSpecPlat_TPM_2p0_1p04_pub.pdf#page=110
	// says: "For EV_NO_ACTION events other than the EFI Specification ID event
	// (Section 9.4.5.1) the log will ...". Thus it is concluded other
	// than "EFI Specification ID" events are also valid as NO_ACTION events.
	//
	// Currently we just assume that such events will have Data shorter than
	// "EFI Specification ID" field.

	data, err := os.ReadFile("../testdata/legacydata/short_no_action_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	if _, err := ParseEventLog(data, ParseOpts{}); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseSpecIDEvent(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    []uint16
		wantErr bool
	}{
		{
			name: "sha1",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x1, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			want: []uint16{0x0004},
		},
		{
			name: "sha1_and_sha256",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x0B, 0x0, // SHA256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			want: []uint16{0x0004, 0x000B},
		},
		{
			name: "invalid_version",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x2,                // version minor
				0x1,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x0B, 0x0, // SHA256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "malicious_number_of_algs",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                    // version minor
				0x2,                    // version major
				0x0,                    // errata
				0x8,                    // uintn size
				0xff, 0xff, 0xff, 0xff, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "duplicate_algs",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x0B, 0x0, // SHA256
				0x20, 0x0, // size
				0x0B, 0x0, // SHA256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "invalid_sha256_size",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x1, 0x0, 0x0, 0x0, // num algs
				0x0B, 0x0, // SHA256
				0xff, 0xff, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "alg_id_exceeds_uint8",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x1, 0x0, 0x0, 0x0, // num algs
				0x0B, 0x01, // 0x010B, truncates to SHA256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "zero_size_unknown_alg",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x1, 0x0, 0x0, 0x0, // num algs
				0x12, 0x0, // SM3_256
				0x0, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "sha256_and_unknown_alg",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x0B, 0x0, // SHA256
				0x20, 0x0, // size
				0x12, 0x0, // SM3_256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			want: []uint16{0x000B, 0x0012},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec, err := parseSpecIDEvent(test.data)
			var algs []uint16
			if (err != nil) != test.wantErr {
				t.Fatalf("parsing spec, wantErr=%t, got=%v", test.wantErr, err)
			}
			if err != nil {
				return
			}
			algsEq := func(want, got []uint16) bool {
				if len(got) != len(want) {
					return false
				}
				for i, alg := range got {
					if want[i] != alg {
						return false
					}
				}
				return true
			}

			for _, alg := range spec.algs {
				algs = append(algs, alg.ID)
			}

			if !algsEq(test.want, algs) {
				t.Errorf("algorithms, got=%x, want=%x", spec.algs, test.want)
			}
		})
	}
}

func TestEBSVerifyWorkaround(t *testing.T) {
	pcr5 := []register.MR{
		register.PCR{
			Index: 5,
			Digest: []byte{
				0x31, 0x24, 0x58, 0x08, 0xd6, 0xd3, 0x58, 0x49, 0xbc, 0x39,
				0x4f, 0x63, 0x43, 0xf2, 0xb3, 0xff, 0x90, 0x8e, 0xd5, 0xe3,
			},
			DigestAlg: register.HashSHA1.CryptoHash(),
		},
		register.PCR{
			Index: 5,
			Digest: []byte{
				0x6c, 0xae, 0xa1, 0x23, 0xfa, 0x61, 0x11, 0x30, 0x5e, 0xe6, 0x24,
				0xe4, 0x52, 0xe2, 0x69, 0xad, 0x14, 0xac, 0x52, 0x2a, 0xb8, 0xbf,
				0x0c, 0x88, 0xe1, 0x16, 0x16, 0xde, 0x4c, 0x22, 0x2f, 0x7d,
			},
			DigestAlg: register.HashSHA256.CryptoHash(),
		},
	}

	elr, err := os.ReadFile("../testdata/legacydata/ebs_event_missing_eventlog")
	if err != nil {
		t.Fatal(err)
	}
	el, err := ParseEventLog(elr, ParseOpts{})
	if err != nil {
		t.Fatalf("ParseEventLog() failed: %v", err)
	}
	if _, err := el.Verify(pcr5); err != nil {
		t.Errorf("Verify() failed: %v", err)
	}
}

func TestInjectEmptyEventLog(t *testing.T) {
	el := &EventLog{Algs: []register.HashAlg{register.HashSHA256}}
	for _, wkrd := range EventlogWorkarounds {
		if err := wkrd.apply(el.clone()); err == nil {
			t.Errorf("workaround %q on empty event log succeeded, want error", wkrd.id)
		}
	}
}

func TestDigestVerifiedUnreplayedEvent(t *testing.T) {
	elr, err := os.ReadFile("../testdata/legacydata/ebs_event_missing_eventlog")
	if err != nil {
		t.Fatal(err)
	}
	el, err := ParseEventLog(elr, ParseOpts{})
	if err != nil {
		t.Fatalf("ParseEventLog() failed: %v", err)
	}
	events := el.Events(register.HashSHA256)
	if len(events) == 0 {
		t.Fatal("Events() returned no events")
	}
	for _, e := range events {
		// Unreplayed events have no hash algorithm and must not panic.
		if e.DigestVerified() {
			t.Errorf("DigestVerified() = true for unreplayed event %d, want false", e.Num())
		}
	}
}

func TestAppendEvents(t *testing.T) {
	base, err := os.ReadFile("../testdata/legacydata/ubuntu_2104_shielded_vm_no_secure_boot_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}

	extraLog, err := base64.StdEncoding.DecodeString(`AAAAAAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACUAAABTcGVjIElEIEV2ZW50MDMAAAAAAAACAAEC
AAAABAAUAAsAIAAACAAAAAYAAAACAAAABACX3UqVWDMNeg2Hkxyy6Q35wO4yBwsAVXbW4fKD8+xm
Kv75L4ecBpvSR4d6bz+A7z1prUcKPuMrAQAACAISpgJpbWFfaGFzaD1zaGEyNTYgYXBwYXJtb3I9
MSBwY2k9bm9hZXIsbm9hdHMgcHJpbnRrLmRldmttc2c9b24gc2xhYl9ub21lcmdlIGNvbnNvbGU9
dHR5UzAsMTE1MjAwbjggY29uc29sZT10dHkwIGdsaW51eC1ib290LWltYWdlPTIwMjExMDI3LjAy
LjAzIHF1aWV0IHNwbGFzaCBwbHltb3V0aC5pZ25vcmUtc2VyaWFsLWNvbnNvbGVzIGxzbT1sb2Nr
ZG93bix5YW1hLGxvYWRwaW4sc2FmZXNldGlkLGludGVncml0eSxhcHBhcm1vcixzZWxpbnV4LHNt
YWNrLHRvbW95byxicGYgcGFuaWM9MzAgaTkxNS5lbmFibGVfcHNyPTA=`)
	if err != nil {
		t.Fatal(err)
	}

	combined, err := AppendEvents(base, extraLog)
	if err != nil {
		t.Fatalf("CombineEventLogs() failed: %v", err)
	}

	// Make sure the combined log parses successfully and has one more
	// event than the base log.
	parsedBase, err := ParseEventLog(base, ParseOpts{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEventLog(combined, ParseOpts{})
	if err != nil {
		t.Fatalf("ParseEventLog(combined_log) failed: %v", err)
	}

	if got, want := len(parsed.rawEvents), len(parsedBase.rawEvents)+1; got != want {
		t.Errorf("unexpected number of events in combined log: got %d, want %d", got, want)
		for i, e := range parsed.rawEvents {
			t.Logf("logs[%d] = %+v", i, e)
		}
	}
}

func TestReplayPCRSWithHCRTM(t *testing.T) {
	decodeHex := func(input string) []byte {
		decoded, err := hex.DecodeString(input)
		if err != nil {
			t.Fatalf("Failed to hex decode %q: %v", input, err)
		}

		return decoded
	}

	testDigest := "806fcb3c4d6ee3afc8eca3d420a48c206fb23803fcbd593eebba2b1df20c322c"
	testMR := register.PCR{
		Index:     0,
		DigestAlg: crypto.SHA256,
		Digest:    decodeHex(testDigest),
	}

	hcrtmEvent := rawEvent{
		sequence: 1,
		index:    0,
		typ:      EFIHCRTMEvent,
		data:     []byte("HCRTM"),
		digests: []digest{
			{crypto.SHA256, decodeHex("abababababababababababababababababababababababababababababababab")},
		},
	}

	testcases := []struct {
		events        []rawEvent
		expectSuccess bool
	}{
		{
			events:        []rawEvent{hcrtmEvent},
			expectSuccess: true,
		},
		{
			events: []rawEvent{
				{
					// Dummy event.
					sequence: 0,
					index:    0,
					typ:      EFIEventBase,
					data:     []byte("testevent"),
					digests: []digest{
						{crypto.SHA256, decodeHex("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd")},
					},
				},
				hcrtmEvent,
			},
			expectSuccess: false,
		},
	}

	for _, tc := range testcases {
		_, ok := replayPCR(tc.events, testMR)
		if ok != tc.expectSuccess {
			t.Errorf("replayPCR(%v, %v) returned %v, want %v", tc, testMR, ok, tc.expectSuccess)
		}
	}
}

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
		_, strictErr := ParseEventLog(data, ParseOpts{
			AllowPadding: false,
		})
		el, err := ParseEventLog(data, ParseOpts{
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
				_ = ConvertToPbEvents(alg.CryptoHash(), el.Events(alg))
			}
		}
	})
}
