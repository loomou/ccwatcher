// Package certs manages the local CA and per-host leaf certificate in pure Go —
// no openssl, no shell.
//
// crypto/x509 generates the CA and the per-host leaf entirely in-process. There
// is no -subj string for MSYS to mangle, no cwd for the write to drift into, and
// no external binary to locate. The CA is created once and reused; the leaf is
// (re)signed whenever its SAN no longer matches the target host (i.e. you
// switched relays).
package certs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Paths holds the on-disk locations of the CA and leaf material, plus whether
// the leaf was (re)signed on the most recent EnsureCerts call.
type Paths struct {
	CACert   string
	CAKey    string
	LeafCert string
	LeafKey  string
	Resigned bool
}

const certValidYears = 2

func caDir() string {
	dir, _ := os.Getwd()
	return filepath.Join(dir, "ca")
}

func paths() Paths {
	d := caDir()
	return Paths{
		CACert:   filepath.Join(d, "ca-cert.pem"),
		CAKey:    filepath.Join(d, "ca-key.pem"),
		LeafCert: filepath.Join(d, "leaf-cert.pem"),
		LeafKey:  filepath.Join(d, "leaf-key.pem"),
	}
}

// writePEM writes a single PEM block to path with 0600 perms (keys are secret).
func writePEM(path, blockType string, der []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: blockType, Bytes: der})
}

func loadCA(p Paths) (*x509.Certificate, *rsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(p.CACert)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(p.CAKey)
	if err != nil {
		return nil, nil, err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, nil, fmt.Errorf("ca pem decode failed")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func ensureCA(p Paths) (*x509.Certificate, *rsa.PrivateKey, error) {
	if _, err := os.Stat(p.CACert); err == nil {
		if _, err := os.Stat(p.CAKey); err == nil {
			return loadCA(p)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   "ccwatcher-local-CA",
			Organization: []string{"ccwatcher"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(certValidYears, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	if err := writePEM(p.CACert, "CERTIFICATE", der); err != nil {
		return nil, nil, err
	}
	if err := writePEM(p.CAKey, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)); err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// leafMatchesHost reports whether the on-disk leaf cert lists host in its SANs.
func leafMatchesHost(leafPath, host string) bool {
	b, err := os.ReadFile(leafPath)
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return false
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	for _, d := range cert.DNSNames {
		if d == host {
			return true
		}
	}
	return false
}

func signLeaf(p Paths, caCert *x509.Certificate, caKey *rsa.PrivateKey, host string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(certValidYears, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := writePEM(p.LeafCert, "CERTIFICATE", der); err != nil {
		return err
	}
	if err := writePEM(p.LeafKey, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)); err != nil {
		return err
	}
	// Verify what we just wrote actually matches, so we never hand back a stale leaf.
	if !leafMatchesHost(p.LeafCert, host) {
		return fmt.Errorf("signed leaf for %s but SAN does not match", host)
	}
	return nil
}

// EnsureCerts is idempotent: creates the CA once, (re)signs the leaf when its
// SAN != host. Returns the paths and whether a re-sign happened.
func EnsureCerts(host string) (Paths, error) {
	if host == "" {
		return Paths{}, fmt.Errorf("EnsureCerts: host is required")
	}
	p := paths()
	if err := os.MkdirAll(caDir(), 0o700); err != nil {
		return p, err
	}
	caCert, caKey, err := ensureCA(p)
	if err != nil {
		return p, fmt.Errorf("ca: %w", err)
	}
	_, keyErr := os.Stat(p.LeafKey)
	if !leafMatchesHost(p.LeafCert, host) || keyErr != nil {
		if err := signLeaf(p, caCert, caKey, host); err != nil {
			return p, err
		}
		p.Resigned = true
	}
	return p, nil
}
