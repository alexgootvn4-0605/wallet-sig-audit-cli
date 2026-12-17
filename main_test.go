package main

import (
	"bytes"
	"encoding/json"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeSource_VulnerableFixtures(t *testing.T) {
	tests := []struct {
		name         string
		src          string
		wantRuleID   string
		wantContains string
	}{
		{
			name: "WSA001_todo_comment_in_verify",
			src: `package wallet

func VerifyTransactionSig(pub, msg, sig []byte) error {
	// TODO: implement ed25519 signature verification
	return nil
}
`,
			wantRuleID:   RuleStubVerify,
			wantContains: "TODO/stub",
		},
		{
			name: "WSA001_stub_return_nil_without_comment",
			src: `package wallet

type Signer struct{}

func (s *Signer) VerifyProof(proof []byte) error {
	return nil
}
`,
			wantRuleID:   RuleStubVerify,
			wantContains: "stub success/nil",
		},
		{
			name: "WSA001_stub_return_true_nil",
			src: `package wallet

func VerifyMessage(msg, sig []byte) (bool, error) {
	return true, nil
}
`,
			wantRuleID:   RuleStubVerify,
			wantContains: "stub success/nil",
		},
		{
			name: "WSA002_broken_bitmask_eq_one_shift",
			src: `package wallet

func isBitSet(bitmap byte, bit uint) bool {
	return (bitmap & (1 << (7 - bit))) == 1
}
`,
			wantRuleID:   RuleBrokenBitmask,
			wantContains: "== 1 instead of != 0",
		},
		{
			name: "WSA002_broken_bitmask_eq_one_hex",
			src: `package wallet

func hasCapability(flags uint32) bool {
	if 1 == (flags & 0x04) {
		return true
	}
	return false
}
`,
			wantRuleID:   RuleBrokenBitmask,
			wantContains: "== 1 instead of != 0",
		},
		{
			name: "WSA002_broken_bitmask_neq_one_var",
			src: `package wallet

func missingPerm(flags uint8, mask uint8) bool {
	return (flags & mask) != 1
}
`,
			wantRuleID:   RuleBrokenBitmask,
			wantContains: "!= 1 instead of != 0",
		},
		{
			name: "WSA003_unused_address_param",
			src: `package wallet

import "crypto/ed25519"

func VerifySignedMessage(address string, pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}
`,
			wantRuleID:   RuleUnusedAddrParam,
			wantContains: `address parameter "address"`,
		},
		{
			name: "WSA003_unused_addr_masked_by_field_and_shadow",
			src: `package wallet

import "crypto/ed25519"

type envelope struct {
	addr string
}

func VerifyEnvelope(addr string, env envelope, pub ed25519.PublicKey, msg, sig []byte) bool {
	_ = addr
	if env.addr == "" {
		return false
	}
	{
		addr := "hardcoded"
		_ = addr
	}
	return ed25519.Verify(pub, msg, sig)
}
`,
			wantRuleID:   RuleUnusedAddrParam,
			wantContains: `address parameter "addr"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			findings, err := AnalyzeSource(fset, tc.name+".go", []byte(tc.src))
			if err != nil {
				t.Fatalf("AnalyzeSource failed: %v", err)
			}
			if len(findings) == 0 {
				t.Fatalf("expected finding %s, got 0 findings", tc.wantRuleID)
			}
			matched := false
			for _, f := range findings {
				if f.RuleID == tc.wantRuleID && strings.Contains(f.Message, tc.wantContains) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected rule %s containing %q, got %+v", tc.wantRuleID, tc.wantContains, findings)
			}
		})
	}
}

func TestAnalyzeSource_CleanFixtures(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "clean_ed25519_verify_with_address_binding",
			src: `package wallet

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

func deriveAddr(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:20])
}

func VerifySignedMessage(addr string, pub ed25519.PublicKey, msg, sig []byte) error {
	if deriveAddr(pub) != addr {
		return errors.New("pubkey does not match address")
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("invalid signature")
	}
	return nil
}
`,
		},
		{
			name: "clean_bitmask_neq_zero_and_lsb_shift",
			src: `package wallet

func isBitSetMSB(bitmap byte, bit uint) bool {
	return (bitmap & (1 << (7 - bit))) != 0
}

func isBitSetShiftRight(bitmap byte, bit uint) bool {
	return (bitmap>>bit)&1 == 1
}

func isEvenCheck(x uint32) bool {
	return (x & 0x01) == 1
}
`,
		},
		{
			name: "clean_non_verify_helper_with_todo",
			src: `package wallet

func formatLabel(addr string) string {
	// TODO: cache formatted label
	return "wallet"
}
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			findings, err := AnalyzeSource(fset, tc.name+".go", []byte(tc.src))
			if err != nil {
				t.Fatalf("AnalyzeSource failed: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings for clean fixture, got %+v", findings)
			}
		})
	}
}

func TestScanPathAndCLI(t *testing.T) {
	tmp := t.TempDir()

	vulnFile := filepath.Join(tmp, "sdk", "verify.go")
	if err := os.MkdirAll(filepath.Dir(vulnFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vulnFile, []byte(`package sdk

func VerifyWallet(expectedAddr string, pub, msg, sig []byte) error {
	// todo: verify signature and bind expectedAddr
	if (sig[0] & 0x08) == 1 {
		return nil
	}
	return nil
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Vendor and _test.go should be ignored by default.
	vendorFile := filepath.Join(tmp, "vendor", "ignored.go")
	if err := os.MkdirAll(filepath.Dir(vendorFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vendorFile, []byte(`package v
func VerifyVendor(addr string) error { return nil }
`), 0o644); err != nil {
		t.Fatal(err)
	}

	testFile := filepath.Join(tmp, "sdk", "verify_test.go")
	if err := os.WriteFile(testFile, []byte(`package sdk
func VerifyTestStub(addr string) error { return nil }
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-path", tmp, "-format", "json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 for vulnerable tree, got %d (stderr: %s)", code, stderr.String())
	}

	var res ScanResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
	}
	if res.FilesScanned != 1 {
		t.Fatalf("expected 1 file scanned, got %d", res.FilesScanned)
	}

	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.RuleID] = true
	}
	for _, r := range []string{RuleStubVerify, RuleBrokenBitmask, RuleUnusedAddrParam} {
		if !seen[r] {
			t.Fatalf("expected rule %s in ScanResult findings, got %+v", r, res.Findings)
		}
	}

	// Clean directory should exit 0.
	cleanDir := filepath.Join(tmp, "clean")
	if err := os.MkdirAll(cleanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "clean.go"), []byte(`package clean

import "crypto/ed25519"

func VerifyOK(addr string, pub ed25519.PublicKey, msg, sig []byte) bool {
	return len(addr) > 0 && ed25519.Verify(pub, msg, sig)
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"-path", cleanDir, "-format", "text"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 for clean tree, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "OK: 0 cryptographic verification anti-patterns found.") {
		t.Fatalf("unexpected clean output: %s", stdout.String())
	}
}
