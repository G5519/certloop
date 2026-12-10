package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/G5519/certloop/internal/config"
	"github.com/G5519/certloop/internal/k8s"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type conditionalDiscoverySource struct {
	stores          []k8s.TLSStoreInfo
	ingresses       []k8s.IngressTLSInfo
	certPEM         string
	secretErrs      map[string]error
	secrets         []k8s.TLSSecretInfo
	secretListErr   error
	secretListCalls int
}

func (source *conditionalDiscoverySource) ListTLSStores(context.Context) ([]k8s.TLSStoreInfo, string, error) {
	return source.stores, "traefik.io", nil
}

func (source *conditionalDiscoverySource) ListIngressTLS(context.Context) ([]k8s.IngressTLSInfo, error) {
	return source.ingresses, nil
}

func (source *conditionalDiscoverySource) GetSecretPEM(_ context.Context, name, namespace string) (string, error) {
	if err := source.secretErrs[namespace+"/"+name]; err != nil {
		return "", err
	}
	return source.certPEM, nil
}

func (source *conditionalDiscoverySource) ListTLSSecrets(context.Context) ([]k8s.TLSSecretInfo, error) {
	source.secretListCalls++
	return source.secrets, source.secretListErr
}

func TestCollectCandidatesSkipsEnumerationWhenReferencesComplete(t *testing.T) {
	source := &conditionalDiscoverySource{
		stores: []k8s.TLSStoreInfo{{
			Name: "default", Namespace: "kube-system",
			SecretName: "default-ssl-cert", APIGroup: "traefik.io",
		}},
		ingresses: []k8s.IngressTLSInfo{{
			IngressName: "app", Namespace: "apps",
			Hosts: []string{"app.example.com"}, SecretName: "app-tls",
		}},
		certPEM:       testCertificatePEM(t, "cp.example.com"),
		secretListErr: errors.New("Secret enumeration must not run"),
	}

	collected, err := collectCandidates(
		context.Background(), &config.Config{}, source, nil)
	if err != nil {
		t.Fatalf("collectCandidates() error = %v; complete references must skip enumeration", err)
	}
	sources := make(map[string]bool)
	for _, candidate := range collected.candidates {
		sources[candidate.Source] = true
	}
	if !sources[SourceTLSStore] || !sources[SourceIngress] {
		t.Fatalf("candidate sources = %v, want TLSStore and Ingress", sources)
	}
	if source.secretListCalls != 0 {
		t.Fatalf("ListTLSSecrets calls = %d, want 0", source.secretListCalls)
	}
	if len(collected.degraded) != 0 {
		t.Fatalf("degraded = %v, want none when enumeration is skipped", collected.degraded)
	}
}

func TestCollectCandidatesEnumeratesWhenReferencesAreEmpty(t *testing.T) {
	const domain = "enum.example.com"
	source := &conditionalDiscoverySource{
		secrets: []k8s.TLSSecretInfo{{
			Name: "enum-secret", Namespace: "apps", CertPEM: testCertificatePEM(t, domain),
		}},
	}

	collected, err := collectCandidates(
		context.Background(), &config.Config{}, source, nil)
	if err != nil {
		t.Fatalf("collectCandidates() error = %v", err)
	}
	if source.secretListCalls != 1 {
		t.Fatalf("ListTLSSecrets calls = %d, want 1", source.secretListCalls)
	}
	if len(collected.candidates) != 1 ||
		collected.candidates[0].Source != SourceSecret ||
		collected.candidates[0].Domain != domain {
		t.Fatalf("candidates = %+v, want enumerated %s", collected.candidates, domain)
	}
}

func TestCollectCandidatesEnumeratesAfterTransientReferenceReadFailure(t *testing.T) {
	source := &conditionalDiscoverySource{
		stores: []k8s.TLSStoreInfo{{
			Name: "default", Namespace: "kube-system", SecretName: "default-ssl-cert",
		}},
		ingresses: []k8s.IngressTLSInfo{{
			IngressName: "app", Namespace: "apps",
			Hosts: []string{"app.example.com"}, SecretName: "app-tls",
		}},
		secretErrs: map[string]error{
			"kube-system/default-ssl-cert": errors.New("temporary API failure"),
		},
	}

	collected, err := collectCandidates(
		context.Background(), &config.Config{}, source, nil)
	if err != nil {
		t.Fatalf("collectCandidates() error = %v", err)
	}
	if source.secretListCalls != 1 {
		t.Fatalf("ListTLSSecrets calls = %d, want 1", source.secretListCalls)
	}
	if len(collected.degraded) == 0 {
		t.Fatal("transient reference failure must remain visible as degraded")
	}
}

func TestCollectCandidatesSkipsEnumerationForForbiddenReference(t *testing.T) {
	forbidden := k8serrors.NewForbidden(
		schema.GroupResource{Resource: "secrets"}, "default-ssl-cert",
		errors.New("whitelist"))
	source := &conditionalDiscoverySource{
		stores: []k8s.TLSStoreInfo{{
			Name: "default", Namespace: "kube-system", SecretName: "default-ssl-cert",
		}},
		secretErrs:    map[string]error{"kube-system/default-ssl-cert": forbidden},
		secretListErr: errors.New("Secret enumeration must not run"),
	}

	collected, err := collectCandidates(
		context.Background(), &config.Config{}, source, nil)
	if err != nil {
		t.Fatalf("collectCandidates() error = %v; forbidden references are deterministic skips", err)
	}
	if source.secretListCalls != 0 {
		t.Fatalf("ListTLSSecrets calls = %d, want 0", source.secretListCalls)
	}
	if len(collected.degraded) != 0 {
		t.Fatalf("degraded = %v, want none for forbidden reference", collected.degraded)
	}
	if len(collected.candidates) != 0 {
		t.Fatalf("candidates = %+v, want forbidden reference skipped", collected.candidates)
	}
}

func testCertificatePEM(t *testing.T, domains ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
