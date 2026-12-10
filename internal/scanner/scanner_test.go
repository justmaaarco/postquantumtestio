package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, notBefore, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"PostQuantumTest.io Test CA"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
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

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}
	return tlsCert, pool
}

func startTLSServer(t *testing.T, cfg *tls.Config) (string, func()) {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		raw      string
		wantHost string
		wantPort string
		wantAddr string
	}{
		{"example.com", "example.com", "443", "example.com:443"},
		{"https://api.example.com/v1/health", "api.example.com", "443", "api.example.com:443"},
		{"https://example.com:8443/foo", "example.com", "8443", "example.com:8443"},
		{"example.com:9443", "example.com", "9443", "example.com:9443"},
		{"example.com/path", "example.com", "443", "example.com:443"},
	}

	for _, tc := range tests {
		h, p, a, err := NormalizeTarget(tc.raw, "443")
		if err != nil {
			t.Fatalf("NormalizeTarget(%q) unexpected error: %v", tc.raw, err)
		}
		if h != tc.wantHost || p != tc.wantPort || a != tc.wantAddr {
			t.Errorf("NormalizeTarget(%q) = (%q,%q,%q), want (%q,%q,%q)",
				tc.raw, h, p, a, tc.wantHost, tc.wantPort, tc.wantAddr)
		}
	}
}

func TestScanOne_PQCReady(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	addr, stop := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	defer stop()

	_, port, _ := net.SplitHostPort(addr)
	sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
	res := sc.ScanOne(context.Background(), "localhost:"+port)

	if !res.PQCReady {
		t.Fatalf("expected PQCReady=true, got false (error=%q, probe=%+v)", res.Error, res.PQCProbe)
	}
	if res.Status != StatusPQCReady {
		t.Errorf("Status = %q, want %q", res.Status, StatusPQCReady)
	}
	if res.KeyExchange != "X25519MLKEM768" {
		t.Errorf("KeyExchange = %q, want X25519MLKEM768", res.KeyExchange)
	}
	if res.Grade != "A" {
		t.Errorf("Grade = %q, want A (findings=%+v)", res.Grade, res.Findings)
	}
	if res.Certificate == nil || !res.Certificate.ChainValid || res.Certificate.IsExpired {
		t.Errorf("expected valid non-expired certificate, got %+v", res.Certificate)
	}
}

func TestScanOne_AdditionalPQCCurves(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	cases := []struct {
		name     string
		curve    tls.CurveID
		wantName string
	}{
		{"SecP256r1MLKEM768", tls.SecP256r1MLKEM768, "SecP256r1MLKEM768"},
		{"SecP384r1MLKEM1024", tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, stop := startTLSServer(t, &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.curve},
			})
			defer stop()

			_, port, _ := net.SplitHostPort(addr)
			sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
			res := sc.ScanOne(context.Background(), "localhost:"+port)

			if !res.PQCReady {
				t.Fatalf("expected PQCReady=true for %s, got false (err=%q, probe=%+v)", tc.name, res.Error, res.PQCProbe)
			}
			if res.KeyExchange != tc.wantName {
				t.Errorf("KeyExchange = %q, want %q", res.KeyExchange, tc.wantName)
			}
			if res.Grade != "A" {
				t.Errorf("Grade = %q, want A", res.Grade)
			}
		})
	}
}

func TestScanOne_ExpiredCertStillCapturesCurveID(t *testing.T) {
	now := time.Now().UTC()
	// Expired 10 days ago
	cert, pool := generateTestCert(t, now.Add(-100*24*time.Hour), now.Add(-10*24*time.Hour))

	addr, stop := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	defer stop()

	_, port, _ := net.SplitHostPort(addr)
	sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
	res := sc.ScanOne(context.Background(), "localhost:"+port)

	if !res.PQCReady || res.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("expected CurveID X25519MLKEM768 even with expired cert, got PQCReady=%v KeyExchange=%q", res.PQCReady, res.KeyExchange)
	}
	if res.Certificate == nil || !res.Certificate.IsExpired {
		t.Fatalf("expected IsExpired=true, got %+v", res.Certificate)
	}
	if res.Grade == "A" {
		t.Errorf("expected downgraded grade for expired cert, got A")
	}
}

func TestScanOne_ClassicalOnlyCleanAlert(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	addr, stop := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stop()

	_, port, _ := net.SplitHostPort(addr)
	sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
	res := sc.ScanOne(context.Background(), "localhost:"+port)

	if res.PQCReady {
		t.Fatalf("expected PQCReady=false on classical-only server")
	}
	if res.PQCProbe.FailureKind != FailureCleanTLSAlert {
		t.Errorf("PQCProbe.FailureKind = %q, want %q (err=%q)", res.PQCProbe.FailureKind, FailureCleanTLSAlert, res.PQCProbe.Error)
	}
	if res.HybridClientHelloIntolerant {
		t.Errorf("expected HybridClientHelloIntolerant=false for clean TLS alert")
	}
	if res.KeyExchange != "X25519" {
		t.Errorf("KeyExchange = %q, want X25519", res.KeyExchange)
	}
	if res.Status != StatusClassicalOnly {
		t.Errorf("Status = %q, want %q", res.Status, StatusClassicalOnly)
	}
}

func TestScanOne_MiddleboxHybridClientHelloReset(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	classicalTLS := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}

	// Simulate an intolerant middlebox: inspect first TLS record length;
	// if ClientHello > 1000 bytes (~1.2 KB hybrid ML-KEM), drop/close connection abruptly!
	// Otherwise forward into normal classical TLS 1.3 handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				header := make([]byte, 5)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(header[3:5]))
				if recLen > 1000 {
					// Simulate intolerant firewall closing connection immediately (EOF/RST)
					return
				}
				pc := &prefixConn{Conn: c, prefix: header}
				tlsConn := tls.Server(pc, classicalTLS)
				_ = tlsConn.Handshake()
			}(conn)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
	res := sc.ScanOne(context.Background(), "localhost:"+port)

	if res.PQCReady {
		t.Fatalf("expected PQCReady=false")
	}
	if !res.HybridClientHelloIntolerant {
		t.Fatalf("expected HybridClientHelloIntolerant=true, got false (probe=%+v)", res.PQCProbe)
	}
	if res.PQCProbe.FailureKind != FailureMiddleboxReset {
		t.Errorf("PQCProbe.FailureKind = %q, want %q", res.PQCProbe.FailureKind, FailureMiddleboxReset)
	}
	if res.Status != StatusIntolerant {
		t.Errorf("Status = %q, want %q", res.Status, StatusIntolerant)
	}
	if res.KeyExchange != "X25519" {
		t.Errorf("KeyExchange = %q, want X25519", res.KeyExchange)
	}
}

func TestScanOne_PQCForced(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	// Server chooses classical X25519 when offered both hybrid ML-KEM and classical curves,
	// and only negotiates X25519MLKEM768 when the client offers strictly PQ groups.
	addr, stop := startTLSServer(t, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			curves := []tls.CurveID{tls.X25519MLKEM768}
			if slices.Contains(chi.SupportedCurves, tls.X25519) {
				curves = []tls.CurveID{tls.X25519}
			}
			return &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: curves,
			}, nil
		},
	})
	defer stop()

	_, port, _ := net.SplitHostPort(addr)
	sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
	res := sc.ScanOne(context.Background(), "localhost:"+port)

	if res.PQCReady {
		t.Fatalf("expected PQCReady=false when server only uses ML-KEM when forced")
	}
	if res.PQCPreferred {
		t.Errorf("expected PQCPreferred=false")
	}
	if !res.PQCSupportedWhenForced {
		t.Fatalf("expected PQCSupportedWhenForced=true, got false (probe=%+v)", res.PQCProbe)
	}
	if res.ForcedPQCKeyExchange != "X25519MLKEM768" {
		t.Errorf("ForcedPQCKeyExchange = %q, want X25519MLKEM768", res.ForcedPQCKeyExchange)
	}
	if res.KeyExchange != "X25519" {
		t.Errorf("KeyExchange = %q, want X25519 (browser-negotiated group)", res.KeyExchange)
	}
	if res.Status != StatusPQCForced {
		t.Errorf("Status = %q, want %q", res.Status, StatusPQCForced)
	}
	if !res.PQCProbe.Succeeded {
		t.Errorf("expected PQCProbe.Succeeded=true for forced PQ handshake")
	}
	if len(res.Findings) == 0 || res.Findings[0].Code != "PQC_NOT_PREFERRED" {
		t.Errorf("expected PQC_NOT_PREFERRED finding, got %+v", res.Findings)
	}
	if res.Grade != "B" {
		t.Errorf("Grade = %q, want B for pqc_forced", res.Grade)
	}
}

func TestSameParentDomain(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"ca.gov", "www.ca.gov", true},
		{"irs.gov", "apps.irs.gov", true},
		{"barclays.co.uk", "www.barclays.co.uk", true},
		{"example.com", "evil.org", false},
		{"a.co.uk", "b.co.uk", false},
		{"portal.a.gov.au", "www.a.gov.au", true},
		{"a.gov.au", "b.gov.au", false},
	}
	for _, tc := range cases {
		if got := sameParentDomain(tc.a, tc.b); got != tc.want {
			t.Errorf("sameParentDomain(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestScanOne_FollowRedirectsDisabledByDefault(t *testing.T) {
	now := time.Now().UTC()
	cert, pool := generateTestCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	addr, stop := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	defer stop()

	_, port, _ := net.SplitHostPort(addr)
	sc := New(Options{Timeout: 3 * time.Second, RootCAs: pool})
	if sc.opts.FollowRedirects {
		t.Fatal("expected FollowRedirects=false by default")
	}
	res := sc.ScanOne(context.Background(), "localhost:"+port)
	if res.LandingHost != "" {
		t.Errorf("expected empty LandingHost when FollowRedirects=false, got %q", res.LandingHost)
	}
	if res.Host != "localhost" {
		t.Errorf("Host = %q, want localhost", res.Host)
	}
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}
