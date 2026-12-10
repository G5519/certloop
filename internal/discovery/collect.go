package discovery

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/G5519/certloop/internal/config"
	"github.com/G5519/certloop/internal/k8s"
	"github.com/G5519/certloop/internal/util"
)

var log = util.NewComponentLogger("discovery")

var (
	degradationLogMu    sync.Mutex
	degradationLogState = make(map[string]dailyNoticeState)
)

type dailyNoticeState struct {
	day   string
	count int
}

type candidateSource interface {
	ListTLSStores(context.Context) ([]k8s.TLSStoreInfo, string, error)
	ListIngressTLS(context.Context) ([]k8s.IngressTLSInfo, error)
	GetSecretPEM(context.Context, string, string) (string, error)
	ListTLSSecrets(context.Context) ([]k8s.TLSSecretInfo, error)
}

type collectionResult struct {
	candidates   []Candidate
	undetermined []UndeterminedCandidate
	degraded     []string
	uncertain    int
}

func collectCandidates(ctx context.Context, cfg *config.Config, cluster candidateSource,
	previousAuto []config.DomainConfig) (*collectionResult, error) {
	result := &collectionResult{
		candidates:   []Candidate{},
		undetermined: []UndeterminedCandidate{},
		degraded:     []string{},
	}
	byDomain := make(map[string]Candidate)
	referenceReadFailed := false
	referenceForbidden := false
	stores, group, err := cluster.ListTLSStores(ctx)
	if err != nil {
		return result, err
	}
	log.Debug("TLSStore candidates collected", "group", group, "count", len(stores))
	for _, store := range stores {
		certPEM, err := cluster.GetSecretPEM(ctx, store.SecretName, store.Namespace)
		if err != nil {
			if k8s.IsForbidden(err) {
				referenceForbidden = true
				logDegradation("tlsstore_secret_forbidden", "skip TLSStore certificate Secret",
					"tlsStore", store.Name, "namespace", store.Namespace,
					"secretName", store.SecretName, "reason", "secret 不在 RBAC 白名单",
					"error", err)
			} else {
				referenceReadFailed = true
				reason := fmt.Sprintf("读取 TLSStore 引用的 Secret %s/%s 失败: %v",
					store.Namespace, store.SecretName, err)
				result.degraded = append(result.degraded, reason)
				result.uncertain++
				result.undetermined = append(result.undetermined,
					previousSecretCandidates(previousAuto, store.Namespace, store.SecretName,
						SourceTLSStore, reason)...)
				logDegradation("tlsstore_secret_read_failed",
					"TLSStore certificate Secret read failed; membership uncertain",
					"tlsStore", store.Name, "namespace", store.Namespace,
					"secretName", store.SecretName, "reason", "secret_read_failed",
					"error", err)
			}
			continue
		}
		for _, domain := range certificateDomains(certPEM) {
			addCandidate(byDomain, Candidate{
				Domain: domain, SecretName: store.SecretName,
				SecretNamespace: store.Namespace, Source: SourceTLSStore,
				Reference: store.Name,
			})
		}
	}

	ingresses, err := cluster.ListIngressTLS(ctx)
	if err != nil {
		return result, err
	}
	log.Debug("Ingress TLS candidates collected", "count", len(ingresses))
	for _, ingressTLS := range ingresses {
		if ingressTLS.SecretName == "" {
			continue
		}
		if len(ingressTLS.Hosts) == 0 || containsHostStar(ingressTLS.Hosts) {
			certPEM, err := cluster.GetSecretPEM(ctx, ingressTLS.SecretName, ingressTLS.Namespace)
			if err != nil {
				if k8s.IsForbidden(err) {
					referenceForbidden = true
					logDegradation("ingress_secret_forbidden", "skip Ingress certificate Secret",
						"ingress", ingressTLS.IngressName, "namespace", ingressTLS.Namespace,
						"secretName", ingressTLS.SecretName, "reason", "secret 不在 RBAC 白名单",
						"error", err)
				} else {
					referenceReadFailed = true
					reason := fmt.Sprintf("读取 Ingress 引用的 Secret %s/%s 失败: %v",
						ingressTLS.Namespace, ingressTLS.SecretName, err)
					result.degraded = append(result.degraded, reason)
					result.uncertain++
					result.undetermined = append(result.undetermined,
						previousSecretCandidates(previousAuto, ingressTLS.Namespace,
							ingressTLS.SecretName, SourceIngress, reason)...)
					logDegradation("ingress_secret_read_failed",
						"Ingress certificate Secret read failed; membership uncertain",
						"ingress", ingressTLS.IngressName, "namespace", ingressTLS.Namespace,
						"secretName", ingressTLS.SecretName, "reason", "secret_read_failed",
						"error", err)
				}
				continue
			}
			for _, domain := range certificateDomains(certPEM) {
				addCandidate(byDomain, Candidate{
					Domain: domain, SecretName: ingressTLS.SecretName,
					SecretNamespace: ingressTLS.Namespace, Source: SourceIngress,
					Reference: ingressTLS.IngressName,
				})
			}
			continue
		}
		for _, host := range ingressTLS.Hosts {
			domain := normalizeDomain(host)
			if !validDomain(domain) {
				log.Debug("skip invalid Ingress host", "ingress", ingressTLS.IngressName,
					"namespace", ingressTLS.Namespace, "host", host)
				continue
			}
			addCandidate(byDomain, Candidate{
				Domain: domain, SecretName: ingressTLS.SecretName,
				SecretNamespace: ingressTLS.Namespace, Source: SourceIngress,
				Reference: ingressTLS.IngressName,
			})
		}
	}

	referenceCandidates := len(byDomain)
	shouldEnumerate := referenceReadFailed ||
		(referenceCandidates == 0 && !referenceForbidden)
	if !shouldEnumerate {
		log.Debug("skip TLS Secret enumeration; reference discovery is complete",
			"candidates", referenceCandidates, "forbiddenReferences", referenceForbidden)
	} else {
		secrets, err := cluster.ListTLSSecrets(ctx)
		if err != nil {
			if k8s.IsForbidden(err) {
				reason := "RBAC 白名单未授权全量 Secret 枚举，已降级为引用发现"
				result.degraded = append(result.degraded, reason)
				for _, target := range previousAuto {
					if target.Source != SourceSecret {
						continue
					}
					result.uncertain++
					result.undetermined = append(result.undetermined, UndeterminedCandidate{
						Domain: target.Domain, SecretName: target.SecretName,
						SecretNamespace: target.SecretNamespace, Source: target.Source,
						Reason: reason,
					})
				}
				logDegradation("secret_enumeration_forbidden", "全量 Secret 枚举未授权，降级为引用发现",
					"reason", "secret_enumeration_forbidden", "error", err)
			} else {
				return result, err
			}
		} else {
			log.Debug("TLS Secret candidates collected", "count", len(secrets))
			for _, secret := range secrets {
				for _, domain := range certificateDomains(secret.CertPEM) {
					addCandidate(byDomain, Candidate{
						Domain: domain, SecretName: secret.Name,
						SecretNamespace: secret.Namespace, Source: SourceSecret,
						Reference: secret.Name,
					})
				}
			}
		}
	}

	candidates := make([]Candidate, 0, len(byDomain))
	for _, candidate := range byDomain {
		candidates = append(candidates, candidate)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Domain < candidates[j].Domain })
	collected := &collectionResult{
		candidates:   candidates,
		undetermined: result.undetermined,
		degraded:     result.degraded,
		uncertain:    result.uncertain,
	}
	return collected, nil
}

func logDegradation(key, message string, attrs ...any) {
	day := time.Now().Format("2006-01-02")
	degradationLogMu.Lock()
	state := degradationLogState[key]
	if state.day != day {
		state = dailyNoticeState{day: day}
	}
	state.count++
	degradationLogState[key] = state
	degradationLogMu.Unlock()

	fields := append([]any(nil), attrs...)
	fields = append(fields, "count", state.count)
	if state.count == 1 {
		log.Info(message, fields...)
		return
	}
	log.Debug(message, fields...)
}

func previousSecretCandidates(previous []config.DomainConfig, namespace, name,
	source, reason string) []UndeterminedCandidate {
	result := make([]UndeterminedCandidate, 0)
	for _, target := range previous {
		if target.SecretNamespace != namespace || target.SecretName != name {
			continue
		}
		result = append(result, UndeterminedCandidate{
			Domain: target.Domain, SecretName: target.SecretName,
			SecretNamespace: target.SecretNamespace, Source: source, Reason: reason,
		})
	}
	return result
}

func addCandidate(candidates map[string]Candidate, candidate Candidate) {
	current, exists := candidates[candidate.Domain]
	if !exists || candidatePriority(candidate.Source) > candidatePriority(current.Source) ||
		(candidatePriority(candidate.Source) == candidatePriority(current.Source) &&
			candidateReference(candidate) < candidateReference(current)) {
		candidates[candidate.Domain] = candidate
	}
}

func candidatePriority(source string) int {
	switch source {
	case SourceTLSStore:
		return 3
	case SourceIngress:
		return 2
	case SourceSecret:
		return 1
	default:
		return 0
	}
}

func candidateReference(candidate Candidate) string {
	return candidate.SecretNamespace + "/" + candidate.SecretName + "/" + candidate.Reference
}

func containsHostStar(hosts []string) bool {
	for _, host := range hosts {
		if strings.TrimSpace(host) == "*" {
			return true
		}
	}
	return false
}
