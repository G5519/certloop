package discovery

import (
	"sort"
	"strings"

	"github.com/G5519/certloop/internal/checker"
)

func certificateDomains(certPEM string) []string {
	cert, err := checker.ParseCertPEM(certPEM)
	if err != nil {
		log.Debug("skip certificate with invalid PEM", "error", err)
		return nil
	}
	seen := make(map[string]struct{}, len(cert.DNSNames)+1)
	for _, name := range cert.DNSNames {
		domain := normalizeDomain(name)
		if validDomain(domain) {
			seen[domain] = struct{}{}
		}
	}
	if commonName := normalizeDomain(cert.Subject.CommonName); validDomain(commonName) {
		seen[commonName] = struct{}{}
	}
	result := make([]string, 0, len(seen))
	for domain := range seen {
		result = append(result, domain)
	}
	sort.Strings(result)
	return result
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func validDomain(domain string) bool {
	return domain != "" && domain != "*" &&
		!strings.ContainsAny(domain, `/\`) &&
		!strings.ContainsAny(domain, " \t\r\n")
}

// globMatch 支持 * 与 ?；* 可跨越命名空间分隔符，便于 excludeSecrets 使用单个 *。
func globMatch(pattern, value string) bool {
	patternRunes := []rune(pattern)
	valueRunes := []rune(value)
	p, v := 0, 0
	star, mark := -1, 0
	for v < len(valueRunes) {
		if p < len(patternRunes) && (patternRunes[p] == '?' || patternRunes[p] == valueRunes[v]) {
			p++
			v++
			continue
		}
		if p < len(patternRunes) && patternRunes[p] == '*' {
			star = p
			p++
			mark = v
			continue
		}
		if star >= 0 {
			p = star + 1
			mark++
			v = mark
			continue
		}
		return false
	}
	for p < len(patternRunes) && patternRunes[p] == '*' {
		p++
	}
	return p == len(patternRunes)
}

func matchesAny(patterns []string, value string, fold bool) bool {
	for _, pattern := range patterns {
		candidate := pattern
		if fold {
			candidate = strings.ToLower(candidate)
			value = strings.ToLower(value)
		}
		if globMatch(candidate, value) {
			return true
		}
	}
	return false
}
