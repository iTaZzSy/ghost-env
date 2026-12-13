package certs

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestEphemeralCAAndHostCert(t *testing.T) {
	ca, err := NewEphemeralCA()
	if err != nil {
		t.Fatalf("NewEphemeralCA error: %v", err)
	}

	c1, err := ca.CertForHost("api.openai.com:443")
	if err != nil {
		t.Fatalf("CertForHost error: %v", err)
	}
	c2, err := ca.CertForHost("api.openai.com")
	if err != nil {
		t.Fatalf("CertForHost cache hit error: %v", err)
	}
	if c1 != c2 {
		t.Fatal("expected cached certificate pointer reuse")
	}

	leaf, err := x509.ParseCertificate(c1.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: "api.openai.com",
		Roots:   ca.CertPool(),
	}); err != nil {
		t.Fatalf("leaf cert verification failed: %v", err)
	}

	ipCert, err := ca.CertForHost("127.0.0.1:8443")
	if err != nil {
		t.Fatalf("CertForHost IP error: %v", err)
	}
	ipLeaf, err := x509.ParseCertificate(ipCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ipLeaf.Verify(x509.VerifyOptions{
		DNSName: "127.0.0.1",
		Roots:   ca.CertPool(),
	}); err != nil {
		t.Fatalf("IP leaf verification failed: %v", err)
	}

	if len(ca.PEM()) == 0 {
		t.Fatal("expected non-empty CA PEM")
	}
	_ = tls.Certificate{}
}
