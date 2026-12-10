package checker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestBuildCertStatusCertificateDetails(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}

	tests := []struct {
		name          string
		key           any
		signatureAlg  x509.SignatureAlgorithm
		keyUsage      x509.KeyUsage
		wantKeyType   string
		wantKeyBits   int
		wantKeyUsages []string
	}{
		{
			name:         "RSA",
			key:          rsaKey,
			signatureAlg: x509.SHA256WithRSA,
			keyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
			wantKeyType:  "RSA",
			wantKeyBits:  2048,
			wantKeyUsages: []string{
				"DigitalSignature", "KeyEncipherment", "CertSign",
			},
		},
		{
			name:         "ECDSA",
			key:          ecdsaKey,
			signatureAlg: x509.ECDSAWithSHA256,
			keyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			wantKeyType:  "ECDSA",
			wantKeyBits:  256,
			wantKeyUsages: []string{
				"DigitalSignature", "CertSign",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			certPEM := testSelfSignedCertificate(t, test.key, test.signatureAlg, test.keyUsage)
			cert, err := ParseCertPEM(string(certPEM))
			if err != nil {
				t.Fatalf("ParseCertPEM() error = %v", err)
			}
			status, err := BuildCertStatus(cert, "example.com")
			if err != nil {
				t.Fatalf("BuildCertStatus() error = %v", err)
			}

			if status.SignatureAlgorithm != test.signatureAlg.String() {
				t.Errorf("SignatureAlgorithm = %q, want %q",
					status.SignatureAlgorithm, test.signatureAlg.String())
			}
			if status.PublicKeyType != test.wantKeyType {
				t.Errorf("PublicKeyType = %q, want %q", status.PublicKeyType, test.wantKeyType)
			}
			if status.PublicKeyBits != test.wantKeyBits {
				t.Errorf("PublicKeyBits = %d, want %d", status.PublicKeyBits, test.wantKeyBits)
			}
			if strings.Join(status.KeyUsage, ",") != strings.Join(test.wantKeyUsages, ",") {
				t.Errorf("KeyUsage = %v, want %v", status.KeyUsage, test.wantKeyUsages)
			}
			if len(status.ExtKeyUsage) != 1 || status.ExtKeyUsage[0] != "ServerAuth" {
				t.Errorf("ExtKeyUsage = %v, want [ServerAuth]", status.ExtKeyUsage)
			}
			if !status.IsCA {
				t.Error("IsCA = false, want true")
			}
			if !status.SelfSigned {
				t.Error("SelfSigned = false, want true")
			}
			if len(status.SubjectOrganization) != 1 ||
				status.SubjectOrganization[0] != "Example Organization" {
				t.Errorf("SubjectOrganization = %v", status.SubjectOrganization)
			}
		})
	}
}

func TestFloorDaysRemainingBoundary(t *testing.T) {
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		remaining time.Duration
		want      int
	}{
		{
			name:      "partial day is floored",
			remaining: 70*24*time.Hour + 23*time.Hour + 59*time.Minute + 59*time.Second,
			want:      70,
		},
		{
			name:      "exactly 71 whole days",
			remaining: 71 * 24 * time.Hour,
			want:      71,
		},
		{
			name:      "one nanosecond below exactly 71 whole days",
			remaining: 71*24*time.Hour - time.Nanosecond,
			want:      70,
		},
		{
			name:      "one nanosecond above exactly 71 whole days",
			remaining: 71*24*time.Hour + time.Nanosecond,
			want:      71,
		},
		{
			name:      "negative duration floors toward negative infinity",
			remaining: -6 * time.Hour,
			want:      -1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := floorDaysRemaining(now.Add(test.remaining), now); got != test.want {
				t.Fatalf("floorDaysRemaining() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestValidateCertificateForDomain(t *testing.T) {
	now := time.Now()
	crtPEM, keyPEM := testCertificatePair(t, "example.com", now.Add(-time.Hour), now.Add(2*time.Hour))
	_, otherKeyPEM := testCertificatePair(t, "example.com", now.Add(-time.Hour), now.Add(2*time.Hour))
	wrongDomainPEM, wrongDomainKeyPEM := testCertificatePair(
		t, "other.example.com", now.Add(-time.Hour), now.Add(2*time.Hour))
	expiredPEM, expiredKeyPEM := testCertificatePair(
		t, "example.com", now.Add(-2*time.Hour), now.Add(-time.Minute))
	wildcardPEM, wildcardKeyPEM := testCertificatePair(
		t, "*.example.com", now.Add(-time.Hour), now.Add(2*time.Hour))

	tests := []struct {
		name        string
		crtPEM      []byte
		keyPEM      []byte
		domain      string
		wantErrText string
	}{
		{
			name: "matching certificate and key", crtPEM: crtPEM, keyPEM: keyPEM,
			domain: "example.com",
		},
		{
			name: "private key mismatch", crtPEM: crtPEM, keyPEM: otherKeyPEM,
			domain: "example.com", wantErrText: "证书与私钥不匹配",
		},
		{
			name: "domain mismatch", crtPEM: wrongDomainPEM, keyPEM: wrongDomainKeyPEM,
			domain: "example.com", wantErrText: "证书域名不匹配",
		},
		{
			name: "certificate expired", crtPEM: expiredPEM, keyPEM: expiredKeyPEM,
			domain: "example.com", wantErrText: "证书已过期或即将过期",
		},
		{
			name: "wildcard certificate exact target", crtPEM: wildcardPEM, keyPEM: wildcardKeyPEM,
			domain: "*.example.com",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateCertificateForDomain(test.crtPEM, test.keyPEM, test.domain)
			if test.wantErrText == "" {
				if err != nil {
					t.Fatalf("ValidateCertificateForDomain() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErrText) {
				t.Fatalf("ValidateCertificateForDomain() error = %v, want %q", err, test.wantErrText)
			}
		})
	}
}

func testCertificatePair(t *testing.T, domain string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return crtPEM, keyPEM
}

func testSelfSignedCertificate(
	t *testing.T, key any, signatureAlg x509.SignatureAlgorithm, keyUsage x509.KeyUsage,
) []byte {
	t.Helper()
	var publicKey any
	switch privateKey := key.(type) {
	case *rsa.PrivateKey:
		publicKey = &privateKey.PublicKey
	case *ecdsa.PrivateKey:
		publicKey = &privateKey.PublicKey
	default:
		t.Fatalf("unsupported private key type %T", key)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "example.com", Organization: []string{"Example Organization"}},
		DNSNames:              []string{"example.com"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    signatureAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, key)
	if err != nil {
		t.Fatalf("create self-signed certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
