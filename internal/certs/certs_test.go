package certs

// Tests for the cert self-healing that the JS version kept getting wrong:
// first sign, idempotent reuse, re-sign on host change, and CA never re-signed.
// Runs in a temp dir so it never touches the real ./ca.

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

// EnsureCerts uses caDir() which is cwd-relative, so isolate via Chdir to a temp.
func withTempCwd(t *testing.T) {
	t.Helper()
	orig, _ := os.Getwd()
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { os.Chdir(orig) })
}

func leafSAN(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read leaf: %v", err)
	}
	blk, _ := pem.Decode(b)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return cert.DNSNames
}

func TestEnsureCerts_FirstSign(t *testing.T) {
	withTempCwd(t)
	p, err := EnsureCerts("k40.example.com")
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	if !p.Resigned {
		t.Fatal("expected first sign to report Resigned=true")
	}
	if got := leafSAN(t, p.LeafCert); len(got) != 1 || got[0] != "k40.example.com" {
		t.Fatalf("leaf SAN = %v, want [k40.example.com]", got)
	}
}

func TestEnsureCerts_Idempotent(t *testing.T) {
	withTempCwd(t)
	if _, err := EnsureCerts("k40.example.com"); err != nil {
		t.Fatal(err)
	}
	p2, err := EnsureCerts("k40.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if p2.Resigned {
		t.Fatal("same host should not re-sign")
	}
}

func TestEnsureCerts_ResignOnHostChange(t *testing.T) {
	withTempCwd(t)
	p1, _ := EnsureCerts("old-relay.example.com")
	caBefore, _ := os.ReadFile(p1.CACert)

	p2, err := EnsureCerts("new-relay.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !p2.Resigned {
		t.Fatal("host change should re-sign the leaf")
	}
	if got := leafSAN(t, p2.LeafCert); got[0] != "new-relay.example.com" {
		t.Fatalf("leaf SAN = %v, want new-relay.example.com", got)
	}
	// CA must be reused, not regenerated.
	caAfter, _ := os.ReadFile(p2.CACert)
	if string(caBefore) != string(caAfter) {
		t.Fatal("CA cert changed across a leaf re-sign; it must be stable")
	}
}
