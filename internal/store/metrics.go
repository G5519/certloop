package store

import "sync"

var domainMetrics = struct {
	sync.Mutex
	renewalTotal   map[string]int64
	renewalSuccess map[string]int64
	renewalFailed  map[string]int64
	checksTotal    map[string]int64
	checksFailed   map[string]int64
}{
	renewalTotal:   make(map[string]int64),
	renewalSuccess: make(map[string]int64),
	renewalFailed:  make(map[string]int64),
	checksTotal:    make(map[string]int64),
	checksFailed:   make(map[string]int64),
}

func initializeDomainMetrics(domains []string) {
	domainMetrics.Lock()
	defer domainMetrics.Unlock()
	for _, domain := range domains {
		ensureMetricDomainLocked(domainMetrics.renewalTotal, domain)
		ensureMetricDomainLocked(domainMetrics.renewalSuccess, domain)
		ensureMetricDomainLocked(domainMetrics.renewalFailed, domain)
		ensureMetricDomainLocked(domainMetrics.checksTotal, domain)
		ensureMetricDomainLocked(domainMetrics.checksFailed, domain)
	}
}

func ensureMetricDomainLocked(values map[string]int64, domain string) {
	if _, exists := values[domain]; !exists {
		values[domain] = 0
	}
}

// RecordDomainRenewal 记录一次域名续期结果。
func RecordDomainRenewal(domain string, success bool) {
	domainMetrics.Lock()
	defer domainMetrics.Unlock()
	domainMetrics.renewalTotal[domain]++
	if success {
		domainMetrics.renewalSuccess[domain]++
	} else {
		domainMetrics.renewalFailed[domain]++
	}
}

// RecordDomainCheck 记录一次域名检查结果。
func RecordDomainCheck(domain string, failed bool) {
	domainMetrics.Lock()
	defer domainMetrics.Unlock()
	domainMetrics.checksTotal[domain]++
	if failed {
		domainMetrics.checksFailed[domain]++
	}
}

// PruneDomainMetrics 只保留当前纳管域名的 counter 样本。
func PruneDomainMetrics(domains []string) {
	keep := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		keep[domain] = struct{}{}
	}
	domainMetrics.Lock()
	defer domainMetrics.Unlock()
	for _, values := range []map[string]int64{
		domainMetrics.renewalTotal, domainMetrics.renewalSuccess,
		domainMetrics.renewalFailed, domainMetrics.checksTotal,
		domainMetrics.checksFailed,
	} {
		for domain := range values {
			if _, ok := keep[domain]; !ok {
				delete(values, domain)
			}
		}
	}
}
