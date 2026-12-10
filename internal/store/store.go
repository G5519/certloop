// Package store 提供按域名隔离的线程安全状态、PEM 缓存和环形历史。
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MaxHistory 是保留的最大历史条目数。
const MaxHistory = 100

const (
	OutboundStateOK            = "ok"
	OutboundStateUnavailable   = "unavailable"
	OutboundStateNotConfigured = "not_configured"
	OutboundStatePending       = "pending"
)

// CertStatus 保存证书信息。
type CertStatus struct {
	Domain              string             `json:"domain"`
	Subject             string             `json:"subject"`
	Issuer              string             `json:"issuer"`
	SubjectFull         map[string]string  `json:"subject_full,omitempty"`
	IssuerFull          map[string]string  `json:"issuer_full,omitempty"`
	NotBefore           string             `json:"not_before"`
	NotBeforeDisplay    string             `json:"not_before_display"`
	NotAfter            string             `json:"not_after"`
	NotAfterDisplay     string             `json:"not_after_display"`
	DaysRemaining       int                `json:"days_remaining"`
	HoursRemaining      int                `json:"hours_remaining"`
	TotalDays           int                `json:"total_days"`
	ElapsedPct          float64            `json:"elapsed_pct"`
	FingerprintSHA256   string             `json:"fingerprint_sha256"`
	FingerprintSHA1     string             `json:"fingerprint_sha1"`
	SerialNumber        string             `json:"serial_number"`
	Version             int                `json:"version"`
	SignatureAlgorithm  string             `json:"signature_algorithm,omitempty"`
	PublicKeyType       string             `json:"public_key_type,omitempty"`
	PublicKeyBits       int                `json:"public_key_bits,omitempty"`
	KeyUsage            []string           `json:"key_usage,omitempty"`
	ExtKeyUsage         []string           `json:"ext_key_usage,omitempty"`
	IsCA                bool               `json:"is_ca"`
	SelfSigned          bool               `json:"self_signed"`
	SubjectOrganization []string           `json:"subject_organization,omitempty"`
	SANList             []SANEntry         `json:"san_list,omitempty"`
	CertPEM             string             `json:"-"`
	CAIssuersURL        string             `json:"ca_issuers_url,omitempty"`
	CRLURL              string             `json:"crl_url,omitempty"`
	IntermediateCerts   []IntermediateCert `json:"intermediate_certs,omitempty"`
}

// IntermediateCert 表示中间 CA 证书摘要。
type IntermediateCert struct {
	Subject  string `json:"subject"`
	Issuer   string `json:"issuer"`
	NotAfter string `json:"notAfter"`
	PEM      string `json:"pem,omitempty"`
}

// SANEntry 表示一个 SAN 条目。
type SANEntry struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// RenewalRecord 记录一次更新尝试。
type RenewalRecord struct {
	Time       time.Time `json:"time"`
	Success    bool      `json:"success"`
	Detail     string    `json:"detail"`
	DurationMs int64     `json:"duration_ms,omitempty"`
}

// OutboundTargetStatus 保存单个外部依赖最近一次主动探测的结果。
// Up 不使用 omitempty，确保未探测/失败时仍显式输出 false。
type OutboundTargetStatus struct {
	Up        bool                   `json:"up"`
	State     string                 `json:"state"`
	Message   string                 `json:"message"`
	LastProbe string                 `json:"last_probe"`
	LatencyMs int64                  `json:"latency_ms"`
	Domains   []OutboundDomainResult `json:"domains,omitempty"`
	Matched   int                    `json:"matched"`
	Total     int                    `json:"total"`
}

// OutboundDomainResult 保存单个域名边缘 TLS 实测结果。
type OutboundDomainResult struct {
	Domain   string `json:"domain"`
	Match    bool   `json:"match"`
	ServedFP string `json:"served_fp,omitempty"`
	Error    string `json:"error,omitempty"`
}

// OutboundStatus 保存外联链路最近一次周期探测快照。
type OutboundStatus struct {
	CertD    OutboundTargetStatus `json:"certd"`
	DingTalk OutboundTargetStatus `json:"dingtalk"`
	Traefik  OutboundTargetStatus `json:"traefik"`
}

// HistoryEntry 表示一条操作历史记录。
type HistoryEntry struct {
	Time       string `json:"time"`
	Action     string `json:"action"`
	Result     string `json:"result"`
	Detail     string `json:"detail"`
	DurationMs int64  `json:"duration_ms,omitempty"`
}

// DomainStatus 是单个域名的状态快照。
type DomainStatus struct {
	Domain            string         `json:"domain"`
	Certificate       *CertStatus    `json:"certificate"`
	LastCheck         string         `json:"last_check"`
	LastRenewal       *RenewalRecord `json:"last_renewal"`
	Error             string         `json:"error"`
	History           []HistoryEntry `json:"history"`
	RenewDays         int            `json:"renew_days"`
	Source            string         `json:"source"`
	SecretName        string         `json:"secret_name"`
	SecretNamespace   string         `json:"secret_namespace"`
	CertificateSource string         `json:"certificate_source,omitempty"`
	DiscoveredAt      string         `json:"discovered_at,omitempty"`
}

// DiscoveryStatus 是最近一轮自动发现的摘要。
type DiscoveryStatus struct {
	Mode                   string                     `json:"mode"`
	Candidates             int                        `json:"candidates"`
	Managed                int                        `json:"managed"`
	Excluded               int                        `json:"excluded"`
	Undetermined           int                        `json:"undetermined"`
	DiscoveredAt           string                     `json:"discovered_at,omitempty"`
	Degraded               bool                       `json:"degraded"`
	Error                  string                     `json:"error,omitempty"`
	ExcludedCandidates     []DiscoveryCandidateDetail `json:"excluded_candidates,omitempty"`
	UndeterminedCandidates []DiscoveryCandidateDetail `json:"undetermined_candidates,omitempty"`
	History                []HistoryEntry             `json:"history,omitempty"`
}

// DiscoveryCandidateDetail 是排除/待判定候选的只读明细。
type DiscoveryCandidateDetail struct {
	Domain          string `json:"domain"`
	SecretName      string `json:"secretName"`
	SecretNamespace string `json:"secretNamespace"`
	Source          string `json:"source"`
	Reason          string `json:"reason"`
}

// RuntimeConfigSummary 是运行时接口暴露的非敏感配置摘要。
type RuntimeConfigSummary struct {
	CheckHour     int    `json:"checkHour"`
	CheckTZ       string `json:"checkTZ"`
	RenewDays     int    `json:"renewDays"`
	Port          int    `json:"port"`
	DeployType    string `json:"deployType"`
	DiscoveryMode string `json:"discoveryMode"`
}

// PhaseDurations 保存最近一轮各阶段耗时，单位毫秒。
type PhaseDurations struct {
	Discovery int64 `json:"discovery"`
	Check     int64 `json:"check"`
	Fetch     int64 `json:"fetch"`
	Update    int64 `json:"update"`
	Verify    int64 `json:"verify"`
}

// CacheFile 保存 PEM 缓存文件的非敏感元数据。
type CacheFile struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
}

// CacheState 是当前 PEM 缓存目录快照。
type CacheState struct {
	CacheDir string      `json:"cache_dir"`
	Files    []CacheFile `json:"files"`
}

// RuntimeStatus 是进程版本、计时和脱敏配置的运行时摘要。
type RuntimeStatus struct {
	Version             string               `json:"version"`
	StartTime           string               `json:"start_time"`
	UptimeSeconds       int64                `json:"uptime_seconds"`
	LastCycleDurationMs int64                `json:"last_cycle_duration_ms"`
	PhaseDurationsMs    PhaseDurations       `json:"phase_durations_ms"`
	ConfigSummary       RuntimeConfigSummary `json:"config_summary"`
	CacheState          CacheState           `json:"cache_state"`
}

// Status 是所有域名及 CertD 连接的完整快照。
type Status struct {
	Domains        []DomainStatus  `json:"domains"`
	CertDConnected *bool           `json:"certd_connected"`
	CertDMessage   string          `json:"certd_message"`
	NextCheck      string          `json:"next_check"`
	Outbound       OutboundStatus  `json:"outbound"`
	Discovery      DiscoveryStatus `json:"discovery"`
	Runtime        RuntimeStatus   `json:"runtime"`
}

// Target 是 Store 展示所需的纳管目标元数据。
type Target struct {
	Domain          string
	Source          string
	SecretName      string
	SecretNamespace string
	DiscoveredAt    string
}

// Store 是线程安全的内存状态存储。
type Store struct {
	mu               sync.RWMutex
	renewDays        int
	cacheDir         string
	startedAt        time.Time
	runtime          RuntimeStatus
	nextCheck        string
	certDOK          *bool
	certDMsg         string
	outbound         OutboundStatus
	discovery        DiscoveryStatus
	discoveryHistory []HistoryEntry
	order            []string
	domains          map[string]*domainState
}

type domainState struct {
	cert         *CertStatus
	lastCheck    string
	lastRenew    *RenewalRecord
	errMsg       string
	history      [MaxHistory]HistoryEntry
	historyAt    int
	historyLen   int
	source       string
	secretName   string
	secretNS     string
	certSource   string
	discoveredAt string
	cachePEM     string
}

// New 创建一个新的 Store。cacheDir 为空时仅使用内存缓存。
func New(renewDays int, cacheDir string) *Store {
	startedAt := time.Now().UTC()
	return &Store{
		renewDays: renewDays,
		cacheDir:  cacheDir,
		startedAt: startedAt,
		runtime: RuntimeStatus{
			StartTime: startedAt.Format(time.RFC3339),
			CacheState: CacheState{
				CacheDir: cacheDir,
				Files:    []CacheFile{},
			},
		},
		domains: make(map[string]*domainState),
	}
}

// Configure 应用可热更新的阈值、缓存目录和域名列表。
func (s *Store) Configure(renewDays int, cacheDir string, domains []string) {
	targets := make([]Target, len(domains))
	for i, domain := range domains {
		targets[i] = Target{Domain: domain, Source: "manual"}
	}
	s.ConfigureEntries(renewDays, cacheDir, targets)
}

// ConfigureEntries 应用可热更新的阈值、缓存目录和带来源的域名列表。
func (s *Store) ConfigureEntries(renewDays int, cacheDir string, targets []Target) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewDays = renewDays
	s.cacheDir = cacheDir
	next := make(map[string]*domainState, len(targets))
	order := make([]string, 0, len(targets))
	for _, target := range targets {
		if _, exists := next[target.Domain]; exists {
			continue
		}
		state, ok := s.domains[target.Domain]
		if ok {
			next[target.Domain] = state
		} else {
			state = &domainState{}
			next[target.Domain] = state
		}
		if target.Source == "" {
			target.Source = "manual"
		}
		state.source = target.Source
		state.secretName = target.SecretName
		state.secretNS = target.SecretNamespace
		state.discoveredAt = target.DiscoveredAt
		order = append(order, target.Domain)
	}
	s.domains = next
	s.order = order
	initializeDomainMetrics(order)
}

func (s *Store) GetStatus() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	status := Status{
		Domains:        make([]DomainStatus, 0, len(s.order)),
		CertDConnected: copyBool(s.certDOK),
		CertDMessage:   s.certDMsg,
		NextCheck:      s.nextCheck,
		Outbound:       copyOutboundStatus(s.outbound),
		Discovery:      copyDiscoveryStatus(s.discovery),
	}
	status.Runtime = s.runtime
	status.Runtime.UptimeSeconds = int64(time.Since(s.startedAt).Seconds())
	status.Runtime.CacheState = snapshotCacheState(s.cacheDir)
	status.Discovery.History = reverseHistory(s.discoveryHistory)
	for _, domain := range s.order {
		state := s.domains[domain]
		status.Domains = append(status.Domains, DomainStatus{
			Domain:            domain,
			Certificate:       copyCert(state.cert),
			LastCheck:         state.lastCheck,
			LastRenewal:       state.lastRenew,
			Error:             state.errMsg,
			History:           state.historyNewestFirst(),
			RenewDays:         s.renewDays,
			Source:            state.source,
			SecretName:        state.secretName,
			SecretNamespace:   state.secretNS,
			CertificateSource: state.certSource,
			DiscoveredAt:      state.discoveredAt,
		})
	}
	return status
}

func (s *Store) UpdateCertificate(domain string, info *CertStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.ensureLocked(domain)
	state.cert = info
	state.lastCheck = time.Now().Format(time.RFC3339)
	state.errMsg = ""
}

func (s *Store) UpdateError(domain, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.ensureLocked(domain)
	state.errMsg = msg
	state.lastCheck = time.Now().Format(time.RFC3339)
}

func (s *Store) SetCertDStatus(connected bool, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setCertDStatusLocked(connected, msg)
}

// SetOutboundStatus 保存一次外联探测结果；目标支持 certd 与 dingtalk。
func (s *Store) SetOutboundStatus(target string, up bool, message string, latency time.Duration) {
	state := OutboundStateUnavailable
	if up {
		state = OutboundStateOK
	}
	s.SetOutboundStatusWithState(target, state, up, message, latency)
}

// SetOutboundStatusWithState 保存外联探测结果及显式状态。
func (s *Store) SetOutboundStatusWithState(
	target, state string, up bool, message string, latency time.Duration,
) {
	s.SetOutboundStatusDetails(target, state, up, message, latency, nil, 0, 0)
}

// SetOutboundStatusDetails 保存外联探测结果及逐域名边缘 TLS 明细。
func (s *Store) SetOutboundStatusDetails(
	target, state string, up bool, message string, latency time.Duration,
	domains []OutboundDomainResult, matched, total int,
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state == "" {
		state = OutboundStateUnavailable
		if up {
			state = OutboundStateOK
		}
	}
	status := OutboundTargetStatus{
		Up:        up,
		State:     state,
		Message:   message,
		LastProbe: time.Now().UTC().Format(time.RFC3339),
		LatencyMs: latency.Milliseconds(),
		Domains:   append([]OutboundDomainResult(nil), domains...),
		Matched:   matched,
		Total:     total,
	}
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "certd":
		s.outbound.CertD = status
		s.setCertDStatusLocked(up, message)
	case "dingtalk":
		s.outbound.DingTalk = status
	case "traefik":
		s.outbound.Traefik = status
	}
}

func copyOutboundStatus(status OutboundStatus) OutboundStatus {
	status.CertD.Domains = append([]OutboundDomainResult(nil), status.CertD.Domains...)
	status.DingTalk.Domains = append([]OutboundDomainResult(nil), status.DingTalk.Domains...)
	status.Traefik.Domains = append([]OutboundDomainResult(nil), status.Traefik.Domains...)
	return status
}

func (s *Store) setCertDStatusLocked(connected bool, msg string) {
	s.certDOK = &connected
	s.certDMsg = msg
}

func (s *Store) SetNextCheck(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextCheck = t.Format(time.RFC3339)
}

func (s *Store) MarkRenewal(domain string, success bool, detail string) {
	s.MarkRenewalWithDuration(domain, success, detail, 0)
}

// MarkRenewalWithDuration 记录一次更新尝试及其处理耗时。
func (s *Store) MarkRenewalWithDuration(
	domain string, success bool, detail string, duration time.Duration,
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLocked(domain).lastRenew = &RenewalRecord{
		Time:       time.Now(),
		Success:    success,
		Detail:     detail,
		DurationMs: duration.Milliseconds(),
	}
}

func (s *Store) AddHistory(domain, action, result, detail string) {
	s.addHistory(domain, action, result, detail, 0)
}

// AddHistoryWithDuration 记录操作历史及处理耗时；零时长仍兼容旧调用。
func (s *Store) AddHistoryWithDuration(
	domain, action, result, detail string, duration time.Duration,
) {
	s.addHistory(domain, action, result, detail, duration.Milliseconds())
}

func (s *Store) addHistory(domain, action, result, detail string, durationMs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.ensureLocked(domain)
	entry := HistoryEntry{
		Time:       time.Now().Format(time.RFC3339),
		Action:     action,
		Result:     result,
		Detail:     detail,
		DurationMs: durationMs,
	}
	if state.historyLen < MaxHistory {
		index := (state.historyAt + state.historyLen) % MaxHistory
		state.history[index] = entry
		state.historyLen++
		return
	}
	state.history[state.historyAt] = entry
	state.historyAt = (state.historyAt + 1) % MaxHistory
}

// ConfigureRuntime 更新版本和非敏感运行配置摘要。
func (s *Store) ConfigureRuntime(version string, summary RuntimeConfigSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runtime.Version = version
	s.runtime.ConfigSummary = summary
}

// SetCycleTiming 保存最近一轮总耗时和各阶段耗时。
func (s *Store) SetCycleTiming(total time.Duration, phases PhaseDurations) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runtime.LastCycleDurationMs = total.Milliseconds()
	s.runtime.PhaseDurationsMs = phases
}

func (s *Store) GetHistory(domain string) []HistoryEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state, ok := s.domains[domain]
	if !ok {
		return []HistoryEntry{}
	}
	return state.historyNewestFirst()
}

// GetTarget 返回已纳管域名的只读目标元数据。
func (s *Store) GetTarget(domain string) (Target, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state, ok := s.domains[domain]
	if !ok {
		return Target{}, false
	}
	return Target{
		Domain:          domain,
		Source:          state.source,
		SecretName:      state.secretName,
		SecretNamespace: state.secretNS,
		DiscoveredAt:    state.discoveredAt,
	}, true
}

func (s *Store) SetSource(domain, source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLocked(domain).source = source
}

// SetCertificateSource 记录证书内容来自实时 Secret 还是本地缓存。
func (s *Store) SetCertificateSource(domain, source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLocked(domain).certSource = source
}

// SetDiscovery 更新最近一轮发现摘要。
func (s *Store) SetDiscovery(status DiscoveryStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status.History = nil
	s.discovery = copyDiscoveryStatus(status)
}

// AddDiscoveryHistory 记录新增/移除等发现事件，移除域名后仍可从顶层摘要审计。
func (s *Store) AddDiscoveryHistory(domain, result, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.discoveryHistory = append(s.discoveryHistory, HistoryEntry{
		Time: time.Now().Format(time.RFC3339), Action: "discovery",
		Result: result, Detail: domain + ": " + detail,
	})
	if len(s.discoveryHistory) > MaxHistory {
		s.discoveryHistory = append([]HistoryEntry(nil), s.discoveryHistory[len(s.discoveryHistory)-MaxHistory:]...)
	}
}

func (s *Store) SaveCertPEM(domain, pem string) error {
	s.mu.Lock()
	state := s.ensureLocked(domain)
	state.cachePEM = pem
	cacheDir := s.cacheDir
	s.mu.Unlock()

	if cacheDir == "" {
		return nil
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}
	path := filepath.Join(cacheDir, cacheFilename(domain))
	tmp, err := os.CreateTemp(cacheDir, ".cert-*.tmp")
	if err != nil {
		return fmt.Errorf("create cache temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod cache temp: %w", err)
	}
	if _, err := tmp.WriteString(pem); err != nil {
		tmp.Close()
		return fmt.Errorf("write cache temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close cache temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace cache file: %w", err)
	}
	return nil
}

func (s *Store) LoadCertPEM(domain string) (string, error) {
	s.mu.RLock()
	state, ok := s.domains[domain]
	cacheDir := s.cacheDir
	if ok && state.cachePEM != "" {
		pem := state.cachePEM
		s.mu.RUnlock()
		return pem, nil
	}
	s.mu.RUnlock()
	if cacheDir == "" {
		return "", os.ErrNotExist
	}

	data, err := os.ReadFile(filepath.Join(cacheDir, cacheFilename(domain)))
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.ensureLocked(domain).cachePEM = string(data)
	s.mu.Unlock()
	return string(data), nil
}

func (s *Store) ensureLocked(domain string) *domainState {
	state, ok := s.domains[domain]
	if !ok {
		state = &domainState{source: "manual"}
		s.domains[domain] = state
		s.order = append(s.order, domain)
	}
	return state
}

func (state *domainState) historyNewestFirst() []HistoryEntry {
	if state.historyLen == 0 {
		return []HistoryEntry{}
	}
	result := make([]HistoryEntry, state.historyLen)
	for i := 0; i < state.historyLen; i++ {
		index := (state.historyAt + state.historyLen - 1 - i) % MaxHistory
		result[i] = state.history[index]
	}
	return result
}

func copyBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	cp := *value
	return &cp
}

func reverseHistory(entries []HistoryEntry) []HistoryEntry {
	if len(entries) == 0 {
		return nil
	}
	result := make([]HistoryEntry, len(entries))
	for i := range entries {
		result[i] = entries[len(entries)-1-i]
	}
	return result
}

func copyDiscoveryStatus(status DiscoveryStatus) DiscoveryStatus {
	status.History = append([]HistoryEntry(nil), status.History...)
	status.ExcludedCandidates = append(
		[]DiscoveryCandidateDetail(nil), status.ExcludedCandidates...)
	status.UndeterminedCandidates = append(
		[]DiscoveryCandidateDetail(nil), status.UndeterminedCandidates...)
	return status
}

func copyCert(cert *CertStatus) *CertStatus {
	if cert == nil {
		return nil
	}
	cp := *cert
	if cert.SubjectFull != nil {
		cp.SubjectFull = make(map[string]string, len(cert.SubjectFull))
		for k, v := range cert.SubjectFull {
			cp.SubjectFull[k] = v
		}
	}
	if cert.IssuerFull != nil {
		cp.IssuerFull = make(map[string]string, len(cert.IssuerFull))
		for k, v := range cert.IssuerFull {
			cp.IssuerFull[k] = v
		}
	}
	if cert.SANList != nil {
		cp.SANList = append([]SANEntry(nil), cert.SANList...)
	}
	cp.KeyUsage = append([]string(nil), cert.KeyUsage...)
	cp.ExtKeyUsage = append([]string(nil), cert.ExtKeyUsage...)
	cp.SubjectOrganization = append([]string(nil), cert.SubjectOrganization...)
	if cert.IntermediateCerts != nil {
		cp.IntermediateCerts = append([]IntermediateCert(nil), cert.IntermediateCerts...)
	}
	return &cp
}

func snapshotCacheState(cacheDir string) CacheState {
	state := CacheState{CacheDir: cacheDir, Files: []CacheFile{}}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return state
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pem") {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		state.Files = append(state.Files, CacheFile{
			Name:      entry.Name(),
			SizeBytes: info.Size(),
		})
	}
	return state
}

func cacheFilename(domain string) string {
	sum := sha256.Sum256([]byte(domain))
	return hex.EncodeToString(sum[:16]) + ".pem"
}
