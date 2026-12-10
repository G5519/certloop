package discovery

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/G5519/certloop/internal/certd"
	"github.com/G5519/certloop/internal/config"
	"github.com/G5519/certloop/internal/k8s"
	"github.com/G5519/certloop/internal/util"
)

// Run 执行一次只读发现。previousAuto 仅用于计算 diff，不会被修改。
func Run(ctx context.Context, cfg *config.Config, cluster *k8s.Manager, client *certd.Client,
	previousAuto []config.DomainConfig) (*Result, error) {
	result := newResult(cfg)

	if cfg.Discovery.Mode == "manual" {
		result.Managed = mergeTargets(nil, cfg.Domains, result.Summary.DiscoveredAt)
		result.Summary.Managed = len(result.Managed)
		return result, nil
	}
	if cluster == nil {
		return result, fmt.Errorf("Kubernetes is unavailable for certificate discovery")
	}
	if client == nil {
		return result, fmt.Errorf("CertD client is unavailable for certificate discovery")
	}
	return runDiscovery(ctx, cfg, cluster, client, previousAuto, result)
}

func runDiscovery(ctx context.Context, cfg *config.Config, cluster candidateSource,
	client certificateLookup, previousAuto []config.DomainConfig, result *Result) (*Result, error) {
	collected, err := collectCandidates(ctx, cfg, cluster, previousAuto)
	if err != nil {
		return result, fmt.Errorf("collect discovery candidates: %w", err)
	}
	result.Candidates = collected.candidates
	result.Summary.Candidates = len(collected.candidates)

	accepted, excluded, undetermined, err := filterCandidates(
		ctx, cfg, collected.candidates, client)
	result.Excluded = excluded
	result.Summary.Excluded = len(excluded)
	if err != nil {
		return result, err
	}

	undetermined = append(undetermined, collected.undetermined...)
	result.Undetermined = filterUndeterminedByConfig(
		cfg, deduplicateUndetermined(undetermined))
	result.AcceptedAutomatic = retainUndeterminedTargets(
		previousAuto, candidateTargets(accepted, result.Summary.DiscoveredAt),
		result.Undetermined, result.Excluded)
	result.Managed = mergeAutomaticTargets(cfg.Domains, result.AcceptedAutomatic)
	result.Summary.Managed = len(result.Managed)
	result.Diff = buildDiff(previousAuto, result.AcceptedAutomatic, result.Summary.DiscoveredAt)
	result.Summary.Undetermined = len(result.Undetermined)
	if collected.uncertain > result.Summary.Undetermined {
		result.Summary.Undetermined = collected.uncertain
	}
	result.Summary.Degraded = len(collected.degraded) > 0 ||
		len(result.Undetermined) > 0 || collected.uncertain > 0
	result.Summary.Error = discoveryErrorSummary(collected.degraded, result.Undetermined)

	log.Info("certificate discovery complete",
		"mode", cfg.Discovery.Mode, "candidates", len(collected.candidates),
		"excluded", len(excluded), "managed", len(result.Managed),
		"undetermined", result.Summary.Undetermined, "degraded", result.Summary.Degraded,
		"added", len(result.Diff.Added), "removed", len(result.Diff.Removed))
	return result, nil
}

func newResult(cfg *config.Config) *Result {
	now := time.Now().UTC().Format(time.RFC3339)
	return &Result{
		Candidates:        []Candidate{},
		Excluded:          []ExcludedCandidate{},
		Undetermined:      []UndeterminedCandidate{},
		AcceptedAutomatic: []config.DomainConfig{},
		Managed:           []config.DomainConfig{},
		Diff:              Diff{Added: []string{}, Removed: []string{}},
		Summary:           Summary{Mode: cfg.Discovery.Mode, DiscoveredAt: now},
	}
}

func mergeTargets(discovered []Candidate, explicit []config.DomainConfig, discoveredAt string) []config.DomainConfig {
	return mergeAutomaticTargets(explicit, candidateTargets(discovered, discoveredAt))
}

func candidateTargets(discovered []Candidate, discoveredAt string) []config.DomainConfig {
	automatic := make([]config.DomainConfig, 0, len(discovered))
	for _, candidate := range discovered {
		automatic = append(automatic, config.DomainConfig{
			Domain: candidate.Domain, SecretName: candidate.SecretName,
			SecretNamespace: candidate.SecretNamespace, Source: candidate.Source,
			DiscoveredAt: discoveredAt,
		})
	}
	sort.Slice(automatic, func(i, j int) bool { return automatic[i].Domain < automatic[j].Domain })
	return automatic
}

func mergeAutomaticTargets(explicit, automatic []config.DomainConfig) []config.DomainConfig {
	byDomain := make(map[string]config.DomainConfig, len(automatic)+len(explicit))
	for _, target := range automatic {
		byDomain[target.Domain] = target
	}
	for _, target := range explicit {
		target.Source = SourceManual
		byDomain[target.Domain] = target
	}

	ordered := make([]config.DomainConfig, 0, len(byDomain))
	seen := make(map[string]struct{}, len(explicit))
	for _, target := range explicit {
		if _, ok := seen[target.Domain]; ok {
			continue
		}
		ordered = append(ordered, byDomain[target.Domain])
		seen[target.Domain] = struct{}{}
	}
	autoDomains := make([]string, 0, len(byDomain)-len(seen))
	for domain, target := range byDomain {
		if _, ok := seen[domain]; !ok && strings.HasPrefix(target.Source, "auto:") {
			autoDomains = append(autoDomains, domain)
		}
	}
	sort.Strings(autoDomains)
	for _, domain := range autoDomains {
		ordered = append(ordered, byDomain[domain])
	}
	return ordered
}

func retainUndeterminedTargets(previous, accepted []config.DomainConfig,
	undetermined []UndeterminedCandidate, excluded []ExcludedCandidate) []config.DomainConfig {
	acceptedDomains := autoDomainSet(accepted)
	excludedDomains := make(map[string]struct{}, len(excluded))
	for _, candidate := range excluded {
		excludedDomains[candidate.Domain] = struct{}{}
	}
	previousByDomain := make(map[string]config.DomainConfig, len(previous))
	for _, target := range previous {
		if strings.HasPrefix(target.Source, "auto:") {
			previousByDomain[target.Domain] = target
		}
	}

	retained := append([]config.DomainConfig(nil), accepted...)
	for _, candidate := range undetermined {
		if _, ok := acceptedDomains[candidate.Domain]; ok {
			continue
		}
		if _, ok := excludedDomains[candidate.Domain]; ok {
			continue
		}
		target, ok := previousByDomain[candidate.Domain]
		if !ok {
			continue
		}
		retained = append(retained, target)
		acceptedDomains[candidate.Domain] = struct{}{}
	}
	sort.Slice(retained, func(i, j int) bool { return retained[i].Domain < retained[j].Domain })
	return retained
}

func deduplicateUndetermined(candidates []UndeterminedCandidate) []UndeterminedCandidate {
	byDomain := make(map[string]UndeterminedCandidate, len(candidates))
	for _, candidate := range candidates {
		if candidate.Domain == "" {
			continue
		}
		if current, exists := byDomain[candidate.Domain]; !exists ||
			candidate.Reason < current.Reason {
			byDomain[candidate.Domain] = candidate
		}
	}
	result := make([]UndeterminedCandidate, 0, len(byDomain))
	for _, candidate := range byDomain {
		result = append(result, candidate)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Domain < result[j].Domain })
	return result
}

func filterUndeterminedByConfig(cfg *config.Config,
	candidates []UndeterminedCandidate) []UndeterminedCandidate {
	result := make([]UndeterminedCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		secretRef := candidate.SecretNamespace + "/" + candidate.SecretName
		if matchesAny(cfg.Discovery.ExcludeSecrets, secretRef, false) ||
			matchesAny(cfg.Discovery.ExcludeDomains, candidate.Domain, true) {
			continue
		}
		result = append(result, candidate)
	}
	return result
}

func discoveryErrorSummary(degraded []string, undetermined []UndeterminedCandidate) string {
	reasons := append([]string(nil), degraded...)
	for _, candidate := range undetermined {
		reasons = append(reasons, candidate.Domain+": "+candidate.Reason)
	}
	if len(reasons) == 0 {
		return ""
	}
	return util.Truncate(strings.Join(reasons, "；"), 240)
}

func buildDiff(previous []config.DomainConfig, current []config.DomainConfig, discoveredAt string) Diff {
	oldSet := autoDomainSet(previous)
	newSet := make(map[string]struct{}, len(current))
	for _, candidate := range current {
		newSet[candidate.Domain] = struct{}{}
	}
	diff := Diff{Added: []string{}, Removed: []string{}}
	for domain := range newSet {
		if _, ok := oldSet[domain]; !ok {
			diff.Added = append(diff.Added, domain)
		}
	}
	for domain := range oldSet {
		if _, ok := newSet[domain]; !ok {
			diff.Removed = append(diff.Removed, domain)
		}
	}
	sort.Strings(diff.Added)
	sort.Strings(diff.Removed)
	log.Debug("certificate discovery diff", "discoveredAt", discoveredAt,
		"added", diff.Added, "removed", diff.Removed)
	return diff
}

func autoDomainSet(targets []config.DomainConfig) map[string]struct{} {
	result := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if strings.HasPrefix(target.Source, "auto:") {
			result[target.Domain] = struct{}{}
		}
	}
	return result
}
