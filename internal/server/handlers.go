package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/G5519/certloop/internal/store"
	"github.com/G5519/certloop/internal/util"
)

//go:embed dashboard.html
var dashboardHTML string

var (
	metricsMu          sync.Mutex
	metricHTTPRequests int64
)

const discoverWriteTimeout = 5 * time.Minute
const probeWriteTimeout = 90 * time.Second

// ErrProbeBusy 表示已有手动或周期外联探测正在执行。
var ErrProbeBusy = errors.New("probe already in progress")

// RecordRenewal 记录更新尝试。
func RecordRenewal(domain string, success bool) {
	store.RecordDomainRenewal(domain, success)
}

// RecordCheck 记录证书检查。
func RecordCheck(domain string, failed bool) {
	store.RecordDomainCheck(domain, failed)
}

// PruneDomainMetrics 删除已不再纳管域名的指标，避免进程常驻时 map 只增不减。
func PruneDomainMetrics(domains []string) {
	store.PruneDomainMetrics(domains)
}

// RecordRequest 记录 HTTP 请求。
func RecordRequest() {
	metricsMu.Lock()
	metricHTTPRequests++
	metricsMu.Unlock()
}

var log = util.NewComponentLogger("server")

// Handler 包含 HTTP 处理器所需的依赖。
type Handler struct {
	Store         *store.Store
	Version       string
	RenewFunc     func(domain string) error
	DiscoverFunc  func(ctx context.Context) (interface{}, error)
	VerifyFunc    func(ctx context.Context, domain string) (VerifyResponse, error)
	ProbeFunc     func(ctx context.Context) (interface{}, error)
	VerifyTimeout time.Duration
}

// ── 路由 ─────────────────────────────────────────────────────────────

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
		target := strings.TrimRight(r.URL.Path, "/")
		if target == "" {
			target = "/"
		}
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
		return
	}
	path := r.URL.Path
	// /verify 的语义边界稳定：其请求不计入通用 HTTP requests counter。
	if path != "/verify" {
		RecordRequest()
	}

	switch {
	case path == "/health" && r.Method == http.MethodGet:
		h.handleHealth(w, r)
	case path == "/status" && r.Method == http.MethodGet:
		h.handleStatus(w, r)
	case path == "/metrics" && r.Method == http.MethodGet:
		h.handleMetrics(w, r)
	case path == "/ui" && r.Method == http.MethodGet:
		h.handleDashboard(w, r)
	case path == "/renew" && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		h.handleRenew(w, r)
	case path == "/probe" && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		h.handleProbe(w, r)
	case path == "/discover" && r.Method == http.MethodPost:
		h.handleDiscover(w, r)
	case path == "/verify" && r.Method == http.MethodGet:
		h.handleVerify(w, r)
	default:
		h.writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

// ── API: Probe ────────────────────────────────────────────────────────

func (h *Handler) handleProbe(w http.ResponseWriter, r *http.Request) {
	if err := http.NewResponseController(w).SetWriteDeadline(
		time.Now().Add(probeWriteTimeout),
	); err != nil {
		log.Debug("probe write deadline extension unavailable", "error", err)
	}
	if h.ProbeFunc == nil {
		h.writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
			"success": false, "message": "probe function not configured",
		})
		return
	}
	summary, err := h.ProbeFunc(r.Context())
	if errors.Is(err, ErrProbeBusy) {
		h.writeJSON(w, http.StatusConflict, map[string]interface{}{
			"success": false, "message": "探测进行中",
		})
		return
	}
	if err != nil {
		h.writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"success": false, "message": err.Error(),
		})
		return
	}
	if summary == nil {
		summary = map[string]interface{}{"success": true}
	}
	h.writeJSON(w, http.StatusOK, summary)
}

// ── Dashboard ─────────────────────────────────────────────────────────

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(dashboardHTML))
}

// ── API: Health ──────────────────────────────────────────────────────

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	h.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if h.Store == nil {
		h.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not configured"})
		return
	}
	h.writeJSON(w, http.StatusOK, h.Store.GetStatus())
}

// ── API: Metrics (Prometheus text format) ─────────────────────────────

func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	snapshot := store.Status{}
	if h.Store != nil {
		snapshot = h.Store.GetStatus()
	}
	daysRemaining := make(map[string]int64)
	certExpires := make(map[string]float64)
	lastCheck := make(map[string]float64)
	renewalDuration := make(map[string]float64)
	discoveredEntries := 0
	for _, domain := range snapshot.Domains {
		if strings.HasPrefix(domain.Source, "auto:") {
			discoveredEntries++
		}
		if domain.Certificate != nil {
			daysRemaining[domain.Domain] = int64(domain.Certificate.DaysRemaining)
			if expires, ok := parseMetricTimestamp(domain.Certificate.NotAfter); ok {
				certExpires[domain.Domain] = expires
			}
		}
		if checked, ok := parseMetricTimestamp(domain.LastCheck); ok {
			lastCheck[domain.Domain] = checked
		}
		if domain.LastRenewal != nil {
			renewalDuration[domain.Domain] = float64(domain.LastRenewal.DurationMs) / 1000
		}
	}
	buildVersion := h.Version
	if buildVersion == "" {
		buildVersion = snapshot.Runtime.Version
	}
	if buildVersion == "" {
		buildVersion = "dev"
	}

	domainCounters := store.SnapshotDomainMetrics()
	metricsMu.Lock()
	httpRequests := metricHTTPRequests
	metricsMu.Unlock()

	var sb strings.Builder
	sb.WriteString("# HELP certloop_renewal_total Total renewal attempts\n")
	sb.WriteString("# TYPE certloop_renewal_total counter\n")
	writeDomainMetric(&sb, "certloop_renewal_total", domainCounters.RenewalTotal)
	sb.WriteString("# HELP certloop_renewal_success Successful renewals\n")
	sb.WriteString("# TYPE certloop_renewal_success counter\n")
	writeDomainMetric(&sb, "certloop_renewal_success", domainCounters.RenewalSuccess)
	sb.WriteString("# HELP certloop_renewal_failed Failed renewals\n")
	sb.WriteString("# TYPE certloop_renewal_failed counter\n")
	writeDomainMetric(&sb, "certloop_renewal_failed", domainCounters.RenewalFailed)
	sb.WriteString("# HELP certloop_checks_total Total certificate checks\n")
	sb.WriteString("# TYPE certloop_checks_total counter\n")
	writeDomainMetric(&sb, "certloop_checks_total", domainCounters.ChecksTotal)
	sb.WriteString("# HELP certloop_checks_failed Failed certificate checks\n")
	sb.WriteString("# TYPE certloop_checks_failed counter\n")
	writeDomainMetric(&sb, "certloop_checks_failed", domainCounters.ChecksFailed)
	sb.WriteString("# HELP certloop_http_requests_total Total HTTP requests excluding /verify (fixed semantics)\n")
	sb.WriteString("# TYPE certloop_http_requests_total counter\n")
	sb.WriteString("certloop_http_requests_total " + strconv.FormatInt(httpRequests, 10) + "\n")
	sb.WriteString("# HELP certloop_days_remaining Days remaining until certificate expiration\n")
	sb.WriteString("# TYPE certloop_days_remaining gauge\n")
	writeDomainMetric(&sb, "certloop_days_remaining", daysRemaining)
	sb.WriteString("# HELP certloop_cert_expires_timestamp_seconds Certificate expiration Unix timestamp\n")
	sb.WriteString("# TYPE certloop_cert_expires_timestamp_seconds gauge\n")
	writeDomainFloatMetric(&sb, "certloop_cert_expires_timestamp_seconds", certExpires)
	sb.WriteString("# HELP certloop_last_check_timestamp_seconds Last certificate check Unix timestamp\n")
	sb.WriteString("# TYPE certloop_last_check_timestamp_seconds gauge\n")
	writeDomainFloatMetric(&sb, "certloop_last_check_timestamp_seconds", lastCheck)
	certdUp := 0
	if snapshot.Outbound.CertD.Up {
		certdUp = 1
	}
	certdConfigured := outboundConfigured(snapshot.Outbound.CertD)
	sb.WriteString("# HELP certloop_certd_configured Whether certificate management platform outbound probing is configured (1 configured, 0 not configured)\n")
	sb.WriteString("# TYPE certloop_certd_configured gauge\n")
	sb.WriteString("certloop_certd_configured " + gaugeBool(certdConfigured) + "\n")
	sb.WriteString("# HELP certloop_certd_up Certificate management platform connectivity (1 connected, 0 unavailable or not configured)\n")
	sb.WriteString("# TYPE certloop_certd_up gauge\n")
	sb.WriteString("certloop_certd_up " + strconv.Itoa(certdUp) + "\n")
	dingtalkConfigured := outboundConfigured(snapshot.Outbound.DingTalk)
	sb.WriteString("# HELP certloop_dingtalk_configured Whether DingTalk outbound probing is configured (1 configured, 0 not configured)\n")
	sb.WriteString("# TYPE certloop_dingtalk_configured gauge\n")
	sb.WriteString("certloop_dingtalk_configured " + gaugeBool(dingtalkConfigured) + "\n")
	dingtalkUp := 0
	if snapshot.Outbound.DingTalk.Up {
		dingtalkUp = 1
	}
	sb.WriteString("# HELP certloop_dingtalk_up DingTalk webhook connectivity (1 available, 0 unavailable or not configured)\n")
	sb.WriteString("# TYPE certloop_dingtalk_up gauge\n")
	sb.WriteString("certloop_dingtalk_up " + strconv.Itoa(dingtalkUp) + "\n")
	traefikUp := 0
	if snapshot.Outbound.Traefik.Up {
		traefikUp = 1
	}
	sb.WriteString("# HELP certloop_traefik_up Traefik edge TLS certificates match managed Secrets (1 all matched)\n")
	sb.WriteString("# TYPE certloop_traefik_up gauge\n")
	sb.WriteString("certloop_traefik_up " + strconv.Itoa(traefikUp) + "\n")
	sb.WriteString("# HELP certloop_traefik_matched Whether the edge TLS certificate matches the managed Secret by domain\n")
	sb.WriteString("# TYPE certloop_traefik_matched gauge\n")
	writeTraefikMatchedMetric(&sb, snapshot.Outbound.Traefik.Domains)
	sb.WriteString("# HELP certloop_outbound_probe_duration_seconds Duration of the latest outbound probe\n")
	sb.WriteString("# TYPE certloop_outbound_probe_duration_seconds gauge\n")
	sb.WriteString(`certloop_outbound_probe_duration_seconds{target="certd"} `)
	sb.WriteString(strconv.FormatFloat(
		float64(snapshot.Outbound.CertD.LatencyMs)/1000, 'f', -1, 64))
	sb.WriteByte('\n')
	sb.WriteString(`certloop_outbound_probe_duration_seconds{target="dingtalk"} `)
	sb.WriteString(strconv.FormatFloat(
		float64(snapshot.Outbound.DingTalk.LatencyMs)/1000, 'f', -1, 64))
	sb.WriteByte('\n')
	sb.WriteString(`certloop_outbound_probe_duration_seconds{target="traefik"} `)
	sb.WriteString(strconv.FormatFloat(
		float64(snapshot.Outbound.Traefik.LatencyMs)/1000, 'f', -1, 64))
	sb.WriteByte('\n')
	sb.WriteString("# HELP certloop_renewal_duration_seconds Duration of the latest renewal attempt\n")
	sb.WriteString("# TYPE certloop_renewal_duration_seconds gauge\n")
	writeDomainFloatMetric(&sb, "certloop_renewal_duration_seconds", renewalDuration)
	discoveryDegraded := 0
	if snapshot.Discovery.Degraded {
		discoveryDegraded = 1
	}
	sb.WriteString("# HELP certloop_discovery_degraded Discovery is running in degraded mode (1 degraded)\n")
	sb.WriteString("# TYPE certloop_discovery_degraded gauge\n")
	sb.WriteString("certloop_discovery_degraded " + strconv.Itoa(discoveryDegraded) + "\n")
	sb.WriteString("# HELP certloop_managed_entries Number of entries managed by discovery\n")
	sb.WriteString("# TYPE certloop_managed_entries gauge\n")
	sb.WriteString("certloop_managed_entries " + strconv.Itoa(snapshot.Discovery.Managed) + "\n")
	sb.WriteString("# HELP certloop_candidates Number of discovery candidates\n")
	sb.WriteString("# TYPE certloop_candidates gauge\n")
	sb.WriteString("certloop_candidates " + strconv.Itoa(snapshot.Discovery.Candidates) + "\n")
	sb.WriteString("# HELP certloop_build_info Build information\n")
	sb.WriteString("# TYPE certloop_build_info gauge\n")
	sb.WriteString(`certloop_build_info{version="`)
	sb.WriteString(escapeLabelValue(buildVersion))
	sb.WriteString(`"} 1` + "\n")
	sb.WriteString("# HELP certloop_discovered_entries Number of managed entries discovered automatically\n")
	sb.WriteString("# TYPE certloop_discovered_entries gauge\n")
	sb.WriteString("certloop_discovered_entries " + strconv.Itoa(discoveredEntries) + "\n")

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(sb.String()))
}

func outboundConfigured(status store.OutboundTargetStatus) bool {
	return status.State == store.OutboundStateOK ||
		status.State == store.OutboundStateUnavailable
}

func gaugeBool(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func writeDomainMetric(sb *strings.Builder, name string, values map[string]int64) {
	domains := make([]string, 0, len(values))
	for domain := range values {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	for _, domain := range domains {
		sb.WriteString(name)
		sb.WriteString(`{domain="`)
		sb.WriteString(escapeLabelValue(domain))
		sb.WriteString(`"} `)
		sb.WriteString(strconv.FormatInt(values[domain], 10))
		sb.WriteByte('\n')
	}
}

func writeDomainFloatMetric(sb *strings.Builder, name string, values map[string]float64) {
	domains := make([]string, 0, len(values))
	for domain := range values {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	for _, domain := range domains {
		sb.WriteString(name)
		sb.WriteString(`{domain="`)
		sb.WriteString(escapeLabelValue(domain))
		sb.WriteString(`"} `)
		sb.WriteString(strconv.FormatFloat(values[domain], 'f', -1, 64))
		sb.WriteByte('\n')
	}
}

func writeTraefikMatchedMetric(sb *strings.Builder, domains []store.OutboundDomainResult) {
	results := append([]store.OutboundDomainResult(nil), domains...)
	sort.Slice(results, func(i, j int) bool { return results[i].Domain < results[j].Domain })
	for _, result := range results {
		value := 0
		if result.Match {
			value = 1
		}
		sb.WriteString(`certloop_traefik_matched{domain="`)
		sb.WriteString(escapeLabelValue(result.Domain))
		sb.WriteString(`"} `)
		sb.WriteString(strconv.Itoa(value))
		sb.WriteByte('\n')
	}
}

func escapeLabelValue(value string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(value)
}

func parseMetricTimestamp(value string) (float64, bool) {
	if value == "" {
		return 0, false
	}
	timestamp, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return 0, false
	}
	return float64(timestamp.Unix()), true
}

// ── API: Discovery dry-run ───────────────────────────────────────────

func (h *Handler) handleDiscover(w http.ResponseWriter, r *http.Request) {
	if err := http.NewResponseController(w).SetWriteDeadline(
		time.Now().Add(discoverWriteTimeout),
	); err != nil {
		log.Debug("discover write deadline extension unavailable", "error", err)
	}
	if h.DiscoverFunc == nil {
		h.writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
			"success": false, "error": "discovery function not configured",
		})
		return
	}
	report, err := h.DiscoverFunc(r.Context())
	response := map[string]interface{}{"success": err == nil, "report": report}
	if err != nil {
		response["error"] = err.Error()
		log.Warn("discovery dry-run failed", "error", err)
		h.writeJSON(w, http.StatusBadGateway, response)
		return
	}
	log.Info("discovery dry-run completed")
	h.writeJSON(w, http.StatusOK, response)
}

// ── API: Renew ────────────────────────────────────────────────────────

func (h *Handler) handleRenew(w http.ResponseWriter, r *http.Request) {
	if h.RenewFunc == nil {
		h.writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"success": "false", "message": "renewal function not configured",
		})
		return
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	log.Info("manual renewal requested", "domain", domain)
	if err := h.RenewFunc(domain); err != nil {
		h.writeJSON(w, http.StatusConflict, map[string]interface{}{
			"success": false, "message": err.Error(),
		})
		return
	}
	message := "renewal triggered"
	if domain != "" {
		message += " for " + domain
	}
	h.writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"success": true, "message": message,
	})
}

// ── JSON 响应 ─────────────────────────────────────────────────────────

func (h *Handler) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	body, err := json.Marshal(data)
	if err != nil {
		http.Error(w, "json marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body)
}
