package scanner

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"
)

// inspectCertificates extracts leaf certificate metadata and performs manual X.509
// chain verification against roots (system pool when roots is nil).
// Doing verification manually after an InsecureSkipVerify handshake ensures expired
// or misconfigured certificates never prevent capturing ConnectionState().CurveID.
func inspectCertificates(certs []*x509.Certificate, host string, roots *x509.CertPool, now time.Time) *CertInfo {
	if len(certs) == 0 {
		return nil
	}

	leaf := certs[0]
	keyAlgo, keyBits := extractPublicKeyInfo(leaf)

	sum := sha256.Sum256(leaf.Raw)
	fingerprint := strings.ToUpper(hex.EncodeToString(sum[:]))

	daysUntil := int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24.0))
	isExpired := now.After(leaf.NotAfter) || now.Before(leaf.NotBefore)

	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}

	verifyOpts := x509.VerifyOptions{
		DNSName:       host,
		Intermediates: intermediates,
		Roots:         roots,
		CurrentTime:   now,
	}

	info := &CertInfo{
		Subject:            leaf.Subject.CommonName,
		Issuer:             leaf.Issuer.CommonName,
		DNSNames:           leaf.DNSNames,
		PublicKeyAlgorithm: keyAlgo,
		KeySizeBits:        keyBits,
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		NotBefore:          leaf.NotBefore.UTC(),
		NotAfter:           leaf.NotAfter.UTC(),
		DaysUntilExpiry:    daysUntil,
		IsExpired:          isExpired,
		ChainLength:        len(certs),
		SerialNumber:       leaf.SerialNumber.Text(16),
		SHA256Fingerprint:  fingerprint,
	}

	if info.Subject == "" && len(leaf.DNSNames) > 0 {
		info.Subject = leaf.DNSNames[0]
	}
	if info.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		info.Issuer = leaf.Issuer.Organization[0]
	}

	if _, err := leaf.Verify(verifyOpts); err != nil {
		info.ChainValid = false
		info.VerifyError = err.Error()
	} else {
		info.ChainValid = true
	}

	return info
}

func extractPublicKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA (%s)", pub.Curve.Params().Name), pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}
