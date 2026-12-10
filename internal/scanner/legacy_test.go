package scanner

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func generateRSATestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: parsed}, pool
}

// Servers that only speak legacy suites (no longer offered by Go's defaults)
// must be measured as legacy TLS, not reported as unreachable.
func TestScanOne_LegacyOnlyServerIsMeasured(t *testing.T) {
	// The ECDHE group a server picks depends on its Go version, so any
	// classical group is accepted for the 3DES case.
	classicalGroups := []string{"X25519", "P-256", "P-384", "P-521"}
	cases := []struct {
		name     string
		suite    uint16
		wantKexs []string
	}{
		{"rsa_key_exchange", tls.TLS_RSA_WITH_AES_128_GCM_SHA256, []string{"RSA/Static"}},
		{"3des", tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, classicalGroups},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, pool := generateRSATestCert(t)
			addr, stop := startTLSServer(t, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{tc.suite},
			})
			defer stop()

			_, port, _ := net.SplitHostPort(addr)
			sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
			res := sc.ScanOne(context.Background(), "localhost:"+port)

			if res.ClassicalProbe == nil || !res.ClassicalProbe.Succeeded {
				t.Fatalf("classical probe did not succeed: %+v (error=%q)", res.ClassicalProbe, res.Error)
			}
			if res.Status != StatusLegacyTLS {
				t.Errorf("Status = %q, want %q", res.Status, StatusLegacyTLS)
			}
			if res.TLSVersion != "TLS 1.2" {
				t.Errorf("TLSVersion = %q, want TLS 1.2", res.TLSVersion)
			}
			if !slices.Contains(tc.wantKexs, res.KeyExchange) {
				t.Errorf("KeyExchange = %q, want one of %q", res.KeyExchange, tc.wantKexs)
			}
			if res.CipherSuite != tls.CipherSuiteName(tc.suite) {
				t.Errorf("CipherSuite = %q, want %q", res.CipherSuite, tls.CipherSuiteName(tc.suite))
			}
		})
	}
}

func TestClassicalCipherSuitesExcludeTLS13Only(t *testing.T) {
	tls13 := map[uint16]bool{}
	for _, cs := range tls.CipherSuites() {
		if len(cs.SupportedVersions) == 1 && cs.SupportedVersions[0] == tls.VersionTLS13 {
			tls13[cs.ID] = true
		}
	}
	got := classicalCipherSuites()
	if len(got) == 0 {
		t.Fatal("classicalCipherSuites returned nothing")
	}
	for _, id := range got {
		if tls13[id] {
			t.Errorf("TLS 1.3-only suite %s should not be configured", tls.CipherSuiteName(id))
		}
	}
}
