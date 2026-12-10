package discovery

import (
	"context"
	"errors"
	"fmt"

	"github.com/G5519/certloop/internal/certd"
	"github.com/G5519/certloop/internal/config"
)

type certificateLookup interface {
	GetCertificate(context.Context, string) (*certd.CertData, error)
}

func filterCandidates(ctx context.Context, cfg *config.Config, candidates []Candidate,
	client certificateLookup) ([]Candidate, []ExcludedCandidate, []UndeterminedCandidate, error) {
	accepted := make([]Candidate, 0, len(candidates))
	excluded := make([]ExcludedCandidate, 0)
	undetermined := make([]UndeterminedCandidate, 0)

	for _, candidate := range candidates {
		secretRef := candidate.SecretNamespace + "/" + candidate.SecretName
		if matchesAny(cfg.Discovery.ExcludeSecrets, secretRef, false) {
			excluded = append(excluded, excludedCandidate(candidate, "excludeSecrets matched "+secretRef))
			continue
		}
		if matchesAny(cfg.Discovery.ExcludeDomains, candidate.Domain, true) {
			excluded = append(excluded, excludedCandidate(candidate, "excludeDomains matched "+candidate.Domain))
			continue
		}

		_, err := client.GetCertificate(ctx, candidate.Domain)
		if err == nil {
			accepted = append(accepted, candidate)
			log.Debug("candidate accepted by CertD", "domain", candidate.Domain,
				"secret", secretRef, "source", candidate.Source)
			continue
		}
		if ctx.Err() != nil {
			return accepted, excluded, undetermined, fmt.Errorf("discovery cancelled: %w", ctx.Err())
		}
		var notFound *certd.CertNotFoundError
		if errors.As(err, &notFound) {
			reason := fmt.Sprintf("CertD CertNotFoundError code=%d", notFound.Code)
			excluded = append(excluded, excludedCandidate(candidate, reason))
			log.Debug("candidate rejected by CertD", "domain", candidate.Domain,
				"secret", secretRef, "reason", reason)
			continue
		}
		reason := "CertD 查询失败: " + err.Error()
		undetermined = append(undetermined, UndeterminedCandidate{
			Domain: candidate.Domain, SecretName: candidate.SecretName,
			SecretNamespace: candidate.SecretNamespace, Source: candidate.Source,
			Reason: reason,
		})
		logDegradation("certd_candidate_query_failed",
			"candidate query failed; retaining previous membership if present",
			"domain", candidate.Domain, "secret", secretRef,
			"reason", "certd_query_failed", "error", err)
	}
	return accepted, excluded, undetermined, nil
}

func excludedCandidate(candidate Candidate, reason string) ExcludedCandidate {
	return ExcludedCandidate{
		Domain: candidate.Domain, SecretName: candidate.SecretName,
		SecretNamespace: candidate.SecretNamespace, Source: candidate.Source,
		Reason: reason,
	}
}
