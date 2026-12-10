package discovery

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/G5519/certloop/internal/certd"
	"github.com/G5519/certloop/internal/config"
	"github.com/G5519/certloop/internal/k8s"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type testDiscoverySource struct {
	certPEM           string
	secretErr         error
	secretListErr     error
	secretListCalls   *int
	withoutReferences bool
}

func (source testDiscoverySource) ListTLSStores(context.Context) ([]k8s.TLSStoreInfo, string, error) {
	if source.withoutReferences {
		return []k8s.TLSStoreInfo{}, "", nil
	}
	return []k8s.TLSStoreInfo{{
		Name: "default", Namespace: "kube-system",
		SecretName: "default-ssl-cert", APIGroup: "traefik.io",
	}}, "traefik.io", nil
}

func (source testDiscoverySource) ListIngressTLS(context.Context) ([]k8s.IngressTLSInfo, error) {
	return []k8s.IngressTLSInfo{}, nil
}

func (source testDiscoverySource) GetSecretPEM(context.Context, string, string) (string, error) {
	if source.secretErr != nil {
		return "", source.secretErr
	}
	return source.certPEM, nil
}

func (source testDiscoverySource) ListTLSSecrets(context.Context) ([]k8s.TLSSecretInfo, error) {
	if source.secretListCalls != nil {
		*source.secretListCalls = *source.secretListCalls + 1
	}
	if source.secretListErr != nil {
		return nil, source.secretListErr
	}
	return []k8s.TLSSecretInfo{}, nil
}

type testCertificateLookup struct {
	err error
}

func (lookup testCertificateLookup) GetCertificate(context.Context, string) (*certd.CertData, error) {
	if lookup.err != nil {
		return nil, lookup.err
	}
	return &certd.CertData{}, nil
}

func TestDiscoveryRetainsPreviousMemberWhenCertDQueryFails(t *testing.T) {
	const domain = "kept.example.com"
	cfg := &config.Config{Discovery: config.DiscoveryConfig{Mode: "auto"}}
	source := testDiscoverySource{certPEM: testCertificatePEM(t, domain)}
	previous := []config.DomainConfig{{
		Domain: domain, SecretName: "default-ssl-cert",
		SecretNamespace: "kube-system", Source: SourceTLSStore,
	}}

	result, err := runDiscovery(context.Background(), cfg, source,
		testCertificateLookup{err: errors.New("connection timeout")},
		previous, newResult(cfg))
	if err != nil {
		t.Fatalf("runDiscovery() error = %v", err)
	}
	if !result.Summary.Degraded || result.Summary.Error == "" {
		t.Fatalf("summary = %+v, want degraded with error", result.Summary)
	}
	if len(result.Diff.Removed) != 0 {
		t.Fatalf("removed = %v, want no removed domains", result.Diff.Removed)
	}
	if !containsDomain(result.Managed, domain) {
		t.Fatalf("managed = %+v, want retained %s", result.Managed, domain)
	}
	if len(result.Undetermined) != 1 || result.Undetermined[0].Domain != domain {
		t.Fatalf("undetermined = %+v, want %s", result.Undetermined, domain)
	}
}

func TestDiscoverySkipsSecretEnumerationWithoutDegradation(t *testing.T) {
	const domain = "cp.example.com"
	cfg := &config.Config{Discovery: config.DiscoveryConfig{Mode: "auto"}}
	secretListCalls := 0
	source := testDiscoverySource{
		certPEM:         testCertificatePEM(t, domain),
		secretListErr:   errors.New("Secret enumeration must not run"),
		secretListCalls: &secretListCalls,
	}

	result, err := runDiscovery(context.Background(), cfg, source,
		testCertificateLookup{}, nil, newResult(cfg))
	if err != nil {
		t.Fatalf("runDiscovery() error = %v", err)
	}
	if secretListCalls != 0 {
		t.Fatalf("ListTLSSecrets calls = %d, want 0", secretListCalls)
	}
	if result.Summary.Degraded || result.Summary.Error != "" {
		t.Fatalf("summary = %+v, want non-degraded without error when enumeration is skipped",
			result.Summary)
	}
}

func TestDiscoveryRemovesDeterministicCertDNotFound(t *testing.T) {
	const domain = "gone.example.com"
	cfg := &config.Config{Discovery: config.DiscoveryConfig{Mode: "auto"}}
	source := testDiscoverySource{certPEM: testCertificatePEM(t, domain)}
	previous := []config.DomainConfig{{
		Domain: domain, SecretName: "default-ssl-cert",
		SecretNamespace: "kube-system", Source: SourceTLSStore,
	}}

	result, err := runDiscovery(context.Background(), cfg, source,
		testCertificateLookup{err: &certd.CertNotFoundError{Domains: domain, Code: 20011}},
		previous, newResult(cfg))
	if err != nil {
		t.Fatalf("runDiscovery() error = %v", err)
	}
	if result.Summary.Degraded {
		t.Fatalf("summary = %+v, want definitive exclusion without degraded", result.Summary)
	}
	if len(result.Diff.Removed) != 1 || result.Diff.Removed[0] != domain {
		t.Fatalf("removed = %v, want [%s]", result.Diff.Removed, domain)
	}
	if containsDomain(result.Managed, domain) {
		t.Fatalf("managed = %+v, must not contain %s", result.Managed, domain)
	}
}

func TestDiscoveryConfigExclusionRemainsDeterministicDuringQueryFailure(t *testing.T) {
	const domain = "excluded.example.com"
	cfg := &config.Config{Discovery: config.DiscoveryConfig{
		Mode: "auto", ExcludeDomains: []string{domain},
	}}
	source := testDiscoverySource{certPEM: testCertificatePEM(t, domain)}
	previous := []config.DomainConfig{{
		Domain: domain, SecretName: "default-ssl-cert",
		SecretNamespace: "kube-system", Source: SourceTLSStore,
	}}

	result, err := runDiscovery(context.Background(), cfg, source,
		testCertificateLookup{err: errors.New("connection timeout")},
		previous, newResult(cfg))
	if err != nil {
		t.Fatalf("runDiscovery() error = %v", err)
	}
	if len(result.Diff.Removed) != 1 || result.Diff.Removed[0] != domain {
		t.Fatalf("removed = %v, want deterministic config exclusion [%s]", result.Diff.Removed, domain)
	}
	if result.Summary.Degraded {
		t.Fatalf("summary = %+v, excluded domain must not degrade managed set", result.Summary)
	}
}

func TestDiscoverySecretReadFailuresPreserveOnlyUndeterminedMembership(t *testing.T) {
	const domain = "retained.example.com"
	cfg := &config.Config{Discovery: config.DiscoveryConfig{Mode: "auto"}}
	previous := []config.DomainConfig{{
		Domain: domain, SecretName: "default-ssl-cert",
		SecretNamespace: "kube-system", Source: SourceTLSStore,
	}}

	t.Run("non-403 is undetermined", func(t *testing.T) {
		result, err := runDiscovery(context.Background(), cfg,
			testDiscoverySource{secretErr: errors.New("temporary API failure")},
			testCertificateLookup{}, previous, newResult(cfg))
		if err != nil {
			t.Fatalf("runDiscovery() error = %v", err)
		}
		if !result.Summary.Degraded || len(result.Diff.Removed) != 0 ||
			!containsDomain(result.Managed, domain) {
			t.Fatalf("result = %+v, want retained degraded membership", result)
		}
	})

	t.Run("403 is deterministic skip", func(t *testing.T) {
		forbidden := k8serrors.NewForbidden(
			schema.GroupResource{Resource: "secrets"}, "default-ssl-cert", errors.New("denied"))
		result, err := runDiscovery(context.Background(), cfg,
			testDiscoverySource{secretErr: forbidden},
			testCertificateLookup{}, previous, newResult(cfg))
		if err != nil {
			t.Fatalf("runDiscovery() error = %v", err)
		}
		if len(result.Diff.Removed) != 1 || result.Diff.Removed[0] != domain {
			t.Fatalf("removed = %v, want [%s]", result.Diff.Removed, domain)
		}
		if containsDomain(result.Managed, domain) {
			t.Fatalf("managed = %+v, must not contain %s", result.Managed, domain)
		}
	})
}

func TestDiscoverySummaryExposesForbiddenSecretEnumeration(t *testing.T) {
	cfg := &config.Config{Discovery: config.DiscoveryConfig{Mode: "auto"}}
	forbidden := k8serrors.NewForbidden(
		schema.GroupResource{Resource: "secrets"}, "", errors.New("denied"))
	source := testDiscoverySource{
		withoutReferences: true, secretListErr: forbidden,
	}

	result, err := runDiscovery(context.Background(), cfg, source,
		testCertificateLookup{}, nil, newResult(cfg))
	if err != nil {
		t.Fatalf("runDiscovery() error = %v", err)
	}
	if !result.Summary.Degraded ||
		!strings.Contains(result.Summary.Error, "全量 Secret 枚举") {
		t.Fatalf("summary = %+v, want forbidden enumeration degradation", result.Summary)
	}
}

func containsDomain(targets []config.DomainConfig, domain string) bool {
	for _, target := range targets {
		if target.Domain == domain {
			return true
		}
	}
	return false
}
