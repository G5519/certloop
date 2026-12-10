package store

// DomainMetricsSnapshot 是按域名聚合的 counter 快照。
type DomainMetricsSnapshot struct {
	RenewalTotal   map[string]int64
	RenewalSuccess map[string]int64
	RenewalFailed  map[string]int64
	ChecksTotal    map[string]int64
	ChecksFailed   map[string]int64
}

// SnapshotDomainMetrics 返回可安全读取的 counter 副本。
func SnapshotDomainMetrics() DomainMetricsSnapshot {
	domainMetrics.Lock()
	defer domainMetrics.Unlock()
	return DomainMetricsSnapshot{
		RenewalTotal:   cloneDomainMetrics(domainMetrics.renewalTotal),
		RenewalSuccess: cloneDomainMetrics(domainMetrics.renewalSuccess),
		RenewalFailed:  cloneDomainMetrics(domainMetrics.renewalFailed),
		ChecksTotal:    cloneDomainMetrics(domainMetrics.checksTotal),
		ChecksFailed:   cloneDomainMetrics(domainMetrics.checksFailed),
	}
}

func cloneDomainMetrics(source map[string]int64) map[string]int64 {
	result := make(map[string]int64, len(source))
	for domain, value := range source {
		result[domain] = value
	}
	return result
}
