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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/go-cmp/cmp"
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
			{ID: tpm2.AlgSHA256, Size: 32, Hash: crypto.SHA256},
		},
	}

	if _, err := parseRawEvent2(bytes.NewBuffer(data), specID); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseRawEvent2_Unknown16BitAlgDoesNotAlias(t *testing.T) {
	// 0x010B shares its low byte (0x0B) with tpm2.AlgSHA256.
	specData := append(
		[]byte("Spec ID Event03"), 0x0,
		0x0, 0x0, 0x0, 0x0, // platform class
		0x0,                // version minor
		0x2,                // version major
		0x0,                // errata
		0x8,                // uintn size
		0x1, 0x0, 0x0, 0x0, // num algs
		0x0B, 0x01, // unknown 16-bit algorithm ID 0x010B
		0x20, 0x0, // size
		0x0, // vendor info size
	)
	specID, err := parseSpecIDEvent(specData)
	if err != nil {
		t.Fatalf("parseSpecIDEvent() failed: %v", err)
	}

	eventData := append(
		[]byte{
			0x0, 0x0, 0x0, 0x0, // PCR index
			0x7, 0x0, 0x0, 0x0, // type
			0x1, 0x0, 0x0, 0x0, // num digests
			0x0B, 0x01, // algorithm ID 0x010B
		},
		bytes.Repeat([]byte{0xAA}, 32)...,
	)
	eventData = append(eventData, 0x0, 0x0, 0x0, 0x0) // event size

	ev, err := parseRawEvent2(bytes.NewBuffer(eventData), specID)
	if err != nil {
		t.Fatalf("parseRawEvent2() failed: %v", err)
	}
	if len(ev.digests) != 1 {
		t.Fatalf("parseRawEvent2() returned %d digests, want 1", len(ev.digests))
	}
	if ev.digests[0].hash != 0 {
		t.Errorf("ev.digests[0].hash = %v, want 0", ev.digests[0].hash)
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
		want    []specAlgSize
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
			want: []specAlgSize{
				{ID: tpm2.AlgSHA1, Size: 20, Hash: crypto.SHA1},
			},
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
			want: []specAlgSize{
				{ID: tpm2.AlgSHA1, Size: 20, Hash: crypto.SHA1},
				{ID: tpm2.AlgSHA256, Size: 32, Hash: crypto.SHA256},
			},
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
			name: "invalid_sha512_size",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x1, 0x0, 0x0, 0x0, // num algs
				0x0D, 0x0, // SHA512
				0x20, 0x0, // wrong size (32 instead of 64)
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
			want: []specAlgSize{
				{ID: tpm2.AlgSHA256, Size: 32, Hash: crypto.SHA256},
				{ID: 0x0012, Size: 32, Hash: 0},
			},
		},
		{
			name: "unknown_16bit_alg",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x1, 0x0, 0x0, 0x0, // num algs
				0x0B, 0x01, // 0x010B, shares low byte with SHA256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			want: []specAlgSize{
				{ID: 0x010B, Size: 32, Hash: 0},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec, err := parseSpecIDEvent(test.data)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseSpecIDEvent() error = %v, wantErr = %t", err, test.wantErr)
			}
			if err != nil {
				return
			}
			if diff := cmp.Diff(test.want, spec.algs); diff != "" {
				t.Errorf("parseSpecIDEvent() algorithms mismatch (-want +got):\n%s", diff)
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
	base := &EventLog{Algs: []register.HashAlg{register.HashSHA256}}
	for _, wkrd := range EventlogWorkarounds {
		t.Run(wkrd.id, func(t *testing.T) {
			el := base.clone()
			if err := wkrd.apply(el); err != nil {
				t.Fatalf("workaround %q failed on empty event log: %v", wkrd.id, err)
			}
			if len(el.rawEvents) == 0 {
				t.Fatalf("workaround %q injected 0 events, want non-empty log", wkrd.id)
			}
			for i, ev := range el.rawEvents {
				if ev.sequence != i {
					t.Errorf("rawEvents[%d].sequence = %d, want %d", i, ev.sequence, i)
				}
			}
		})
	}
}

func TestDigestVerifiedUnreplayedEvent(t *testing.T) {
	data := []byte("event data")
	h := crypto.SHA256.New()
	h.Write(data)
	el := &EventLog{
		rawEvents: []rawEvent{{
			data:    data,
			digests: []digest{{hash: crypto.SHA256, data: h.Sum(nil)}},
		}},
	}

	events := el.Events(register.HashSHA256)
	if len(events) != 1 {
		t.Fatalf("el.Events(HashSHA256) returned %d events, want 1", len(events))
	}
	if events[0].DigestVerified() {
		t.Errorf("events[0].DigestVerified() = true, want false")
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
