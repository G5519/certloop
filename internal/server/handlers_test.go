package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/G5519/certloop/internal/store"
)

func TestDashboardUI(t *testing.T) {
	handler := &Handler{Store: store.New(15, "")}
	req := httptest.NewRequest(http.MethodGet, "/ui", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/html; charset=utf-8") {
		t.Fatalf("Content-Type = %q, want text/html", contentType)
	}
	if body := rec.Body.String(); body == "" || !strings.Contains(body, `id="domain-grid"`) {
		t.Fatalf("body does not contain dashboard markup")
	}

	req = httptest.NewRequest(http.MethodGet, "/ui/?tab=history", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("/ui/ status = %d, want 308", rec.Code)
	}
	if location := rec.Header().Get("Location"); location != "/ui?tab=history" {
		t.Fatalf("/ui/ Location = %q, want /ui?tab=history", location)
	}
	if strings.Contains(rec.Body.String(), `id="domain-grid"`) {
		t.Fatal("/ui/ redirect must not render the dashboard")
	}
}

func TestExistingAPIRoutes(t *testing.T) {
	statusStore := store.New(15, "")
	statusStore.Configure(15, "", []string{"example.com"})
	renewedDomain := ""
	discoverCalls := 0
	probeCalls := 0
	handler := &Handler{
		Store: statusStore,
		RenewFunc: func(domain string) error {
			renewedDomain = domain
			return nil
		},
		DiscoverFunc: func(context.Context) (interface{}, error) {
			discoverCalls++
			return map[string]interface{}{"candidates": 2}, nil
		},
		VerifyFunc: func(context.Context, string) (VerifyResponse, error) {
			return VerifyResponse{Domain: "example.com", Match: true}, nil
		},
		ProbeFunc: func(context.Context) (interface{}, error) {
			probeCalls++
			return map[string]interface{}{"success": true}, nil
		},
	}

	tests := []struct {
		name        string
		method      string
		path        string
		wantStatus  int
		wantContent string
	}{
		{name: "health", method: http.MethodGet, path: "/health", wantStatus: http.StatusOK, wantContent: "application/json"},
		{name: "status", method: http.MethodGet, path: "/status", wantStatus: http.StatusOK, wantContent: "application/json"},
		{name: "metrics", method: http.MethodGet, path: "/metrics", wantStatus: http.StatusOK, wantContent: "text/plain"},
		{name: "renew", method: http.MethodPost, path: "/renew?domain=example.com", wantStatus: http.StatusAccepted, wantContent: "application/json"},
		{name: "probe", method: http.MethodPost, path: "/probe", wantStatus: http.StatusOK, wantContent: "application/json"},
		{name: "discover", method: http.MethodPost, path: "/discover", wantStatus: http.StatusOK, wantContent: "application/json"},
		{name: "verify", method: http.MethodGet, path: "/verify?domain=example.com", wantStatus: http.StatusOK, wantContent: "application/json"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, test.path, nil)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, test.wantStatus, rec.Body.String())
			}
			if contentType := rec.Header().Get("Content-Type"); !strings.Contains(contentType, test.wantContent) {
				t.Fatalf("Content-Type = %q, want %q", contentType, test.wantContent)
			}
		})
	}

	if renewedDomain != "example.com" {
		t.Fatalf("RenewFunc domain = %q, want example.com", renewedDomain)
	}
	if discoverCalls != 1 {
		t.Fatalf("DiscoverFunc calls = %d, want 1", discoverCalls)
	}
	if probeCalls != 1 {
		t.Fatalf("ProbeFunc calls = %d, want 1", probeCalls)
	}
}

func TestServerWriteTimeoutAndDiscoverDeadlineExtension(t *testing.T) {
	srv := NewServer(":0", http.NotFoundHandler())
	if srv.WriteTimeout != 60*time.Second {
		t.Fatalf("WriteTimeout = %s, want 60s", srv.WriteTimeout)
	}

	handler := &Handler{
		DiscoverFunc: func(context.Context) (interface{}, error) {
			return map[string]interface{}{"candidates": 0}, nil
		},
	}
	req := httptest.NewRequest(http.MethodPost, "/discover", nil)
	recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	handler.ServeHTTP(recorder, req)

	if recorder.deadline.IsZero() {
		t.Fatal("/discover did not set a write deadline")
	}
	if recorder.deadline.Before(before.Add(discoverWriteTimeout - time.Second)) {
		t.Fatalf("discover write deadline = %s, want at least %s from now",
			recorder.deadline, discoverWriteTimeout)
	}
}

func TestProbeRouteBusyAndDeadlineExtension(t *testing.T) {
	handler := &Handler{
		ProbeFunc: func(context.Context) (interface{}, error) {
			return nil, ErrProbeBusy
		},
	}
	req := httptest.NewRequest(http.MethodPost, "/probe", strings.NewReader("{}"))
	recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body = %s", recorder.Code, recorder.Body.String())
	}
	var response map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode probe busy response: %v", err)
	}
	if response["message"] != "探测进行中" {
		t.Fatalf("probe busy response = %+v", response)
	}
	if recorder.deadline.IsZero() ||
		recorder.deadline.Before(before.Add(probeWriteTimeout-time.Second)) {
		t.Fatalf("probe write deadline = %s, want at least %s from now",
			recorder.deadline, probeWriteTimeout)
	}

	handler.ProbeFunc = nil
	req = httptest.NewRequest(http.MethodPost, "/probe", nil)
	recorder = &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil ProbeFunc status = %d, want 503", recorder.Code)
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (r *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadline = deadline
	return nil
}

func TestVerifyRouteErrorSemanticsAndSkipsMetrics(t *testing.T) {
	metricsMu.Lock()
	before := metricHTTPRequests
	metricsMu.Unlock()

	tests := []struct {
		name       string
		status     int
		message    string
		wantStatus int
	}{
		{name: "secret read failure", status: http.StatusBadGateway, message: "读取集群 Secret 失败", wantStatus: http.StatusBadGateway},
		{name: "证书管理平台 timeout", status: http.StatusGatewayTimeout, message: "拉取证书管理平台证书超时", wantStatus: http.StatusGatewayTimeout},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := &Handler{
				VerifyFunc: func(context.Context, string) (VerifyResponse, error) {
					return VerifyResponse{Domain: "example.com"}, NewVerifyError(test.status, test.message)
				},
			}
			req := httptest.NewRequest(http.MethodGet, "/verify?domain=example.com", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, test.wantStatus, rec.Body.String())
			}
			var response VerifyResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if response.Match || response.Error != test.message {
				t.Fatalf("response = %+v, want match=false and error %q", response, test.message)
			}
		})
	}

	metricsMu.Lock()
	after := metricHTTPRequests
	metricsMu.Unlock()
	if after != before {
		t.Fatalf("verify changed HTTP metric from %d to %d", before, after)
	}
}

func TestVerifyRouteEnforcesTimeoutBound(t *testing.T) {
	handler := &Handler{
		VerifyTimeout: 20 * time.Millisecond,
		VerifyFunc: func(ctx context.Context, _ string) (VerifyResponse, error) {
			<-ctx.Done()
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("verify context error = %v, want deadline exceeded", ctx.Err())
			}
			return VerifyResponse{}, NewVerifyError(http.StatusGatewayTimeout, "拉取证书管理平台证书超时")
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/verify?domain=example.com", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504; body = %s", rec.Code, rec.Body.String())
	}
}

func TestPruneDomainMetricsRemovesOnlyUnmanagedDomains(t *testing.T) {
	PruneDomainMetrics(nil)
	t.Cleanup(func() { PruneDomainMetrics(nil) })
	RecordRenewal("kept.example.com", true)
	RecordRenewal("kept.example.com", false)
	RecordRenewal("removed.example.com", false)
	RecordCheck("kept.example.com", false)
	RecordCheck("kept.example.com", true)
	RecordCheck("removed.example.com", true)

	PruneDomainMetrics([]string{"kept.example.com"})

	snapshot := store.SnapshotDomainMetrics()
	for name, values := range map[string]map[string]int64{
		"renewal_total":   snapshot.RenewalTotal,
		"renewal_success": snapshot.RenewalSuccess,
		"renewal_failed":  snapshot.RenewalFailed,
		"check_total":     snapshot.ChecksTotal,
		"check_failed":    snapshot.ChecksFailed,
	} {
		if _, ok := values["removed.example.com"]; ok {
			t.Fatalf("%s still contains removed domain", name)
		}
		if values["kept.example.com"] == 0 {
			t.Fatalf("%s lost kept domain", name)
		}
	}
}

func TestMetricsInitializesZeroCounterRowsForManagedDomains(t *testing.T) {
	PruneDomainMetrics(nil)
	t.Cleanup(func() { PruneDomainMetrics(nil) })

	statusStore := store.New(15, "")
	statusStore.ConfigureEntries(15, "", []store.Target{
		{Domain: "idle.example.com", Source: "auto:secret"},
	})
	handler := &Handler{Store: statusStore}
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	for _, line := range []string{
		`certloop_renewal_total{domain="idle.example.com"} 0`,
		`certloop_renewal_success{domain="idle.example.com"} 0`,
		`certloop_renewal_failed{domain="idle.example.com"} 0`,
		`certloop_checks_total{domain="idle.example.com"} 0`,
		`certloop_checks_failed{domain="idle.example.com"} 0`,
	} {
		if !strings.Contains(rec.Body.String(), line+"\n") {
			t.Errorf("metrics output missing zero sample %q", line)
		}
	}
}

func TestMetricsEnrichedRowsAndFormat(t *testing.T) {
	PruneDomainMetrics(nil)
	t.Cleanup(func() { PruneDomainMetrics(nil) })

	connected := true
	now := time.Now().UTC().Truncate(time.Second)
	notAfter := now.Add(48 * time.Hour)
	statusStore := store.New(15, "")
	statusStore.Configure(15, "", []string{"example.com"})
	statusStore.UpdateCertificate("example.com", &store.CertStatus{
		Domain:        "example.com",
		DaysRemaining: 2,
		NotAfter:      notAfter.Format(time.RFC3339),
	})
	statusStore.SetCertDStatus(connected, "connected")
	statusStore.SetOutboundStatus("certd", connected, "connected", 250*time.Millisecond)
	statusStore.SetOutboundStatus("dingtalk", true, "心跳发送成功", 125*time.Millisecond)
	statusStore.SetOutboundStatusDetails(
		"traefik", store.OutboundStateOK, true, "边缘 TLS 全部匹配", 175*time.Millisecond,
		[]store.OutboundDomainResult{{
			Domain: "example.com", Match: true, ServedFP: "served",
		}}, 1, 1)
	statusStore.SetDiscovery(store.DiscoveryStatus{
		Mode: "auto", Candidates: 7, Managed: 3, Degraded: true,
	})
	statusStore.MarkRenewalWithDuration(
		"example.com", true, "done", 1500*time.Millisecond)

	handler := &Handler{Store: statusStore, Version: "v1.0.5"}
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()

	metricTypes := map[string]string{
		"certloop_days_remaining":                  "gauge",
		"certloop_cert_expires_timestamp_seconds":  "gauge",
		"certloop_last_check_timestamp_seconds":    "gauge",
		"certloop_certd_configured":                "gauge",
		"certloop_certd_up":                        "gauge",
		"certloop_dingtalk_configured":             "gauge",
		"certloop_dingtalk_up":                     "gauge",
		"certloop_traefik_up":                      "gauge",
		"certloop_traefik_matched":                 "gauge",
		"certloop_outbound_probe_duration_seconds": "gauge",
		"certloop_renewal_duration_seconds":        "gauge",
		"certloop_discovery_degraded":              "gauge",
		"certloop_managed_entries":                 "gauge",
		"certloop_candidates":                      "gauge",
		"certloop_build_info":                      "gauge",
	}
	for name, metricType := range metricTypes {
		if !strings.Contains(body, "# HELP "+name+" ") {
			t.Errorf("missing HELP for %s", name)
		}
		if !strings.Contains(body, "# TYPE "+name+" "+metricType+"\n") {
			t.Errorf("missing TYPE %s %s", name, metricType)
		}
	}

	wantLines := []string{
		`certloop_days_remaining{domain="example.com"} 2`,
		`certloop_cert_expires_timestamp_seconds{domain="example.com"} ` +
			strconv.FormatInt(notAfter.Unix(), 10),
		`certloop_certd_configured 1`,
		`certloop_certd_up 1`,
		`certloop_dingtalk_configured 1`,
		`certloop_dingtalk_up 1`,
		`certloop_traefik_up 1`,
		`certloop_traefik_matched{domain="example.com"} 1`,
		`certloop_outbound_probe_duration_seconds{target="certd"} 0.25`,
		`certloop_outbound_probe_duration_seconds{target="dingtalk"} 0.125`,
		`certloop_outbound_probe_duration_seconds{target="traefik"} 0.175`,
		`certloop_renewal_duration_seconds{domain="example.com"} 1.5`,
		`certloop_discovery_degraded 1`,
		`certloop_managed_entries 3`,
		`certloop_candidates 7`,
		`certloop_build_info{version="v1.0.5"} 1`,
	}
	for _, line := range wantLines {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("metrics output missing %q", line)
		}
	}
	if !regexp.MustCompile(
		`(?m)^certloop_last_check_timestamp_seconds\{domain="example\.com"\} ` +
			`[0-9]+(?:\.[0-9]+)?$`,
	).MatchString(body) {
		t.Errorf("last check timestamp row is missing or malformed:\n%s", body)
	}

	linePattern := regexp.MustCompile(
		`^[a-zA-Z_:][a-zA-Z0-9_:]*(?:\{.*\})? ` +
			`-?(?:[0-9]+(?:\.[0-9]+)?|NaN|[+-]Inf)$`)
	for _, line := range strings.Split(body, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !linePattern.MatchString(line) {
			t.Errorf("invalid Prometheus sample line %q", line)
		}
	}

	statusStore.Configure(15, "", []string{"replacement.example.com"})
	statusStore.SetOutboundStatusDetails(
		"traefik", store.OutboundStateOK, true, "边缘 TLS 全部匹配", 10*time.Millisecond,
		[]store.OutboundDomainResult{{
			Domain: "replacement.example.com", Match: true, ServedFP: "served",
		}}, 1, 1)
	PruneDomainMetrics([]string{"replacement.example.com"})
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), `{domain="example.com"}`) {
		t.Errorf("removed domain still appears in domain gauges:\n%s", rec.Body.String())
	}
}

func TestMetricsDistinguishNotConfiguredOutbound(t *testing.T) {
	statusStore := store.New(15, "")
	statusStore.SetOutboundStatusWithState(
		"certd", store.OutboundStateNotConfigured, false, "未配置", 0)
	statusStore.SetOutboundStatusWithState(
		"dingtalk", store.OutboundStateNotConfigured, false, "未配置", 0)
	handler := &Handler{Store: statusStore}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	for _, line := range []string{
		"certloop_certd_configured 0\n",
		"certloop_certd_up 0\n",
		"certloop_dingtalk_configured 0\n",
		"certloop_dingtalk_up 0\n",
	} {
		if !strings.Contains(body, line) {
			t.Errorf("metrics output missing %q", line)
		}
	}
	if !strings.Contains(body, "excluding /verify") {
		t.Error("HTTP request metric HELP does not document /verify exclusion")
	}
}

func TestDashboardFieldConsistency(t *testing.T) {
	connected := true
	now := time.Now().UTC().Truncate(time.Second)
	fixture := store.Status{
		Domains: []store.DomainStatus{
			{
				Domain: "example.com",
				Certificate: &store.CertStatus{
					Domain:              "example.com",
					Subject:             "CN=example.com",
					Issuer:              "Example CA",
					SubjectFull:         map[string]string{"organizationName": "Example Corp"},
					IssuerFull:          map[string]string{"organizationName": "Example Certificate Authority"},
					NotBefore:           now.Add(-48 * 24 * time.Hour).Format(time.RFC3339),
					NotBeforeDisplay:    now.Add(-48 * 24 * time.Hour).Format("2006-01-02 15:04:05"),
					NotAfter:            now.Add(42 * 24 * time.Hour).Format(time.RFC3339),
					NotAfterDisplay:     now.Add(42 * 24 * time.Hour).Format("2006-01-02 15:04:05"),
					DaysRemaining:       42,
					HoursRemaining:      1008,
					TotalDays:           90,
					ElapsedPct:          53.3,
					FingerprintSHA256:   "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
					FingerprintSHA1:     "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55",
					SerialNumber:        "01AB23CD",
					Version:             3,
					SignatureAlgorithm:  "SHA256-RSA",
					PublicKeyType:       "RSA",
					PublicKeyBits:       2048,
					KeyUsage:            []string{"digitalSignature", "keyEncipherment"},
					ExtKeyUsage:         []string{"serverAuth"},
					IsCA:                false,
					SelfSigned:          false,
					SubjectOrganization: []string{"Example Corp"},
					SANList: []store.SANEntry{
						{Type: "dns", Value: "example.com"},
						{Type: "dns", Value: "www.example.com"},
					},
					CAIssuersURL: "https://ca.example.com/issuer.crt",
					CRLURL:       "https://ca.example.com/root.crl",
					IntermediateCerts: []store.IntermediateCert{
						{
							Subject:  "CN=Example Intermediate",
							Issuer:   "CN=Example Root",
							NotAfter: now.Add(365 * 24 * time.Hour).Format(time.RFC3339),
						},
					},
				},
				LastCheck: now.Add(-time.Minute).Format(time.RFC3339),
				LastRenewal: &store.RenewalRecord{
					Time:       now.Add(-24 * time.Hour),
					Success:    true,
					Detail:     "Secret 指纹已回读一致",
					DurationMs: 1500,
				},
				Error:             "",
				RenewDays:         15,
				Source:            "auto:tlsstore",
				SecretName:        "example-tls",
				SecretNamespace:   "apps",
				CertificateSource: "live",
				DiscoveredAt:      now.Add(-72 * time.Hour).Format(time.RFC3339),
				History: []store.HistoryEntry{
					{
						Time:       now.Format(time.RFC3339),
						Action:     "check",
						Result:     "success",
						Detail:     "42 天剩余",
						DurationMs: 220,
					},
				},
			},
			{
				Domain:            "manual.example.com",
				Error:             "certificate unavailable",
				CertificateSource: "cache",
				DiscoveredAt:      now.Add(-96 * time.Hour).Format(time.RFC3339),
				History: []store.HistoryEntry{
					{
						Time:   now.Add(-time.Hour).Format(time.RFC3339),
						Action: "check",
						Result: "failed",
						Detail: "read failed",
					},
				},
				RenewDays: 30,
				Source:    "manual",
				LastCheck: now.Add(-time.Hour).Format(time.RFC3339),
				LastRenewal: &store.RenewalRecord{
					Time:    now.Add(-2 * time.Hour),
					Success: false,
					Detail:  "CertD unavailable",
				},
			},
		},
		CertDConnected: &connected,
		CertDMessage:   "connected",
		NextCheck:      now.Add(6 * time.Hour).Format(time.RFC3339),
		Outbound: store.OutboundStatus{
			CertD: store.OutboundTargetStatus{
				Up: true, State: store.OutboundStateOK,
				Message: "connected", LastProbe: now.Format(time.RFC3339),
				LatencyMs: 240,
			},
			DingTalk: store.OutboundTargetStatus{
				Up: true, State: store.OutboundStateOK,
				Message: "心跳发送成功", LastProbe: now.Format(time.RFC3339),
				LatencyMs: 120,
			},
			Traefik: store.OutboundTargetStatus{
				Up: true, State: store.OutboundStateOK,
				Message: "边缘 TLS 全部匹配", LastProbe: now.Format(time.RFC3339),
				LatencyMs: 90, Matched: 1, Total: 1,
				Domains: []store.OutboundDomainResult{{
					Domain: "example.com", Match: true, ServedFP: "served-fingerprint",
				}},
			},
		},
		Discovery: store.DiscoveryStatus{
			Mode:         "auto",
			Candidates:   4,
			Managed:      2,
			Excluded:     2,
			Undetermined: 1,
			DiscoveredAt: now.Add(-time.Minute).Format(time.RFC3339),
			Degraded:     true,
			Error:        "partial discovery",
			ExcludedCandidates: []store.DiscoveryCandidateDetail{{
				Domain: "ignored.example.com", Reason: "excludeDomains matched",
				Source: "auto:ingress", SecretName: "ignored-tls", SecretNamespace: "apps",
			}},
			UndeterminedCandidates: []store.DiscoveryCandidateDetail{{
				Domain: "unknown.example.com", Reason: "TLSStore Secret 读取失败",
				Source: "auto:tlsstore", SecretName: "unknown-tls", SecretNamespace: "apps",
			}},
			History: []store.HistoryEntry{
				{
					Time:   now.Format(time.RFC3339),
					Action: "discovery",
					Result: "success",
					Detail: "example.com: discovered",
				},
			},
		},
		Runtime: store.RuntimeStatus{
			Version:             "v1.0.7",
			StartTime:           now.Add(-time.Hour).Format(time.RFC3339),
			UptimeSeconds:       3600,
			LastCycleDurationMs: 4200,
			PhaseDurationsMs: store.PhaseDurations{
				Discovery: 500,
				Check:     900,
				Fetch:     1200,
				Update:    1100,
				Verify:    500,
			},
			ConfigSummary: store.RuntimeConfigSummary{
				CheckHour:     3,
				CheckTZ:       "Asia/Shanghai",
				RenewDays:     15,
				Port:          8080,
				DeployType:    "k3s",
				DiscoveryMode: "auto",
			},
			CacheState: store.CacheState{
				CacheDir: "/var/lib/certloop",
				Files: []store.CacheFile{
					{Name: "example.com.pem", SizeBytes: 2048},
				},
			},
		},
	}

	body, err := json.Marshal(fixture)
	if err != nil {
		t.Fatalf("json.Marshal(Status) error = %v", err)
	}
	var decoded interface{}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Status) error = %v", err)
	}

	fields := []struct {
		jsonPath string
		pageRef  string
	}{
		{"domains", "data.domains"},
		{"certd_connected", "data.certd_connected"},
		{"certd_message", "data.certd_message"},
		{"next_check", "data.next_check"},
		{"outbound", "data.outbound"},
		{"outbound/certd", "outbound.certd"},
		{"outbound/certd/up", "item.up"},
		{"outbound/certd/state", "item.state"},
		{"outbound/certd/message", "item.message"},
		{"outbound/certd/last_probe", "item.last_probe"},
		{"outbound/certd/latency_ms", "item.latency_ms"},
		{"outbound/dingtalk", "outbound.dingtalk"},
		{"outbound/dingtalk/up", "item.up"},
		{"outbound/dingtalk/state", "item.state"},
		{"outbound/dingtalk/message", "item.message"},
		{"outbound/dingtalk/last_probe", "item.last_probe"},
		{"outbound/dingtalk/latency_ms", "item.latency_ms"},
		{"outbound/traefik", "outbound.traefik"},
		{"outbound/traefik/up", "traefikTarget.up"},
		{"outbound/traefik/state", "traefikTarget.state"},
		{"outbound/traefik/message", "traefikTarget.message"},
		{"outbound/traefik/last_probe", "traefikTarget.last_probe"},
		{"outbound/traefik/latency_ms", "traefikTarget.latency_ms"},
		{"outbound/traefik/domains", "traefikTarget.domains"},
		{"outbound/traefik/domains/0/domain", "result.domain"},
		{"outbound/traefik/domains/0/match", "result.match"},
		{"outbound/traefik/domains/0/served_fp", "result.served_fp"},
		{"outbound/traefik/matched", "traefikTarget.matched"},
		{"outbound/traefik/total", "traefikTarget.total"},
		{"discovery", "data.discovery"},
		{"runtime", "data.runtime"},

		{"domains/0/domain", "item.domain"},
		{"domains/0/certificate", "item.certificate"},
		{"domains/0/certificate/domain", "cert.domain"},
		{"domains/0/certificate/subject", "cert.subject"},
		{"domains/0/certificate/subject_full/organizationName", "cert.subject_full"},
		{"domains/0/certificate/issuer", "cert.issuer"},
		{"domains/0/certificate/issuer_full/organizationName", "cert.issuer_full"},
		{"domains/0/certificate/not_before", "cert.not_before"},
		{"domains/0/certificate/not_before_display", "cert.not_before_display"},
		{"domains/0/certificate/not_after", "cert.not_after"},
		{"domains/0/certificate/not_after_display", "cert.not_after_display"},
		{"domains/0/certificate/days_remaining", "cert.days_remaining"},
		{"domains/0/certificate/hours_remaining", "cert.hours_remaining"},
		{"domains/0/certificate/total_days", "cert.total_days"},
		{"domains/0/certificate/elapsed_pct", "cert.elapsed_pct"},
		{"domains/0/certificate/fingerprint_sha256", "cert.fingerprint_sha256"},
		{"domains/0/certificate/fingerprint_sha1", "cert.fingerprint_sha1"},
		{"domains/0/certificate/serial_number", "cert.serial_number"},
		{"domains/0/certificate/version", "cert.version"},
		{"domains/0/certificate/signature_algorithm", "cert.signature_algorithm"},
		{"domains/0/certificate/public_key_type", "cert.public_key_type"},
		{"domains/0/certificate/public_key_bits", "cert.public_key_bits"},
		{"domains/0/certificate/key_usage/0", "cert.key_usage"},
		{"domains/0/certificate/ext_key_usage/0", "cert.ext_key_usage"},
		{"domains/0/certificate/is_ca", "cert.is_ca"},
		{"domains/0/certificate/self_signed", "cert.self_signed"},
		{"domains/0/certificate/subject_organization/0", "cert.subject_organization"},
		{"domains/0/certificate/san_list/0/type", "san.type"},
		{"domains/0/certificate/san_list/0/value", "san.value"},
		{"domains/0/certificate/ca_issuers_url", "cert.ca_issuers_url"},
		{"domains/0/certificate/crl_url", "cert.crl_url"},
		{"domains/0/certificate/intermediate_certs/0/subject", "intermediate.subject"},
		{"domains/0/certificate/intermediate_certs/0/issuer", "intermediate.issuer"},
		{"domains/0/certificate/intermediate_certs/0/notAfter", "intermediate.notAfter"},

		{"domains/0/source", "item.source"},
		{"domains/0/secret_name", "item.secret_name"},
		{"domains/0/secret_namespace", "item.secret_namespace"},
		{"domains/0/certificate_source", "item.certificate_source"},
		{"domains/0/discovered_at", "item.discovered_at"},
		{"domains/0/error", "item.error"},
		{"domains/0/history", "item.history"},
		{"domains/0/history/0/duration_ms", "entry.duration_ms"},
		{"domains/0/history/0/time", "entry.time"},
		{"domains/0/history/0/action", "entry.action"},
		{"domains/0/history/0/result", "entry.result"},
		{"domains/0/history/0/detail", "entry.detail"},
		{"domains/0/last_renewal", "item.last_renewal"},
		{"domains/0/last_renewal/time", "renewal.time"},
		{"domains/0/last_renewal/success", "renewal.success"},
		{"domains/0/last_renewal/detail", "renewal.detail"},
		{"domains/0/last_renewal/duration_ms", "renewal.duration_ms"},
		{"domains/0/last_check", "item.last_check"},
		{"domains/0/renew_days", "item.renew_days"},

		{"discovery/mode", "discovery.mode"},
		{"discovery/candidates", "discovery.candidates"},
		{"discovery/managed", "discovery.managed"},
		{"discovery/excluded", "discovery.excluded"},
		{"discovery/undetermined", "discovery.undetermined"},
		{"discovery/degraded", "discovery.degraded"},
		{"discovery/discovered_at", "discovery.discovered_at"},
		{"discovery/error", "discovery.error"},
		{"discovery/excluded_candidates", "discovery.excluded_candidates"},
		{"discovery/excluded_candidates/0/domain", "item.domain"},
		{"discovery/excluded_candidates/0/reason", "item.reason"},
		{"discovery/excluded_candidates/0/source", "item.source"},
		{"discovery/excluded_candidates/0/secretName", "item.secretName"},
		{"discovery/excluded_candidates/0/secretNamespace", "item.secretNamespace"},
		{"discovery/undetermined_candidates", "discovery.undetermined_candidates"},
		{"discovery/undetermined_candidates/0/domain", "item.domain"},
		{"discovery/undetermined_candidates/0/reason", "item.reason"},
		{"discovery/undetermined_candidates/0/source", "item.source"},
		{"discovery/undetermined_candidates/0/secretName", "item.secretName"},
		{"discovery/undetermined_candidates/0/secretNamespace", "item.secretNamespace"},
		{"discovery/history", "discovery.history"},
		{"discovery/history/0/time", "entry.time"},
		{"discovery/history/0/action", "entry.action"},
		{"discovery/history/0/result", "entry.result"},
		{"discovery/history/0/detail", "entry.detail"},

		{"runtime/version", "runtime.version"},
		{"runtime/start_time", "runtime.start_time"},
		{"runtime/uptime_seconds", "runtime.uptime_seconds"},
		{"runtime/last_cycle_duration_ms", "runtime.last_cycle_duration_ms"},
		{"runtime/phase_durations_ms", "runtime.phase_durations_ms"},
		{"runtime/phase_durations_ms/discovery", "phases.discovery"},
		{"runtime/phase_durations_ms/check", "phases.check"},
		{"runtime/phase_durations_ms/fetch", "phases.fetch"},
		{"runtime/phase_durations_ms/update", "phases.update"},
		{"runtime/phase_durations_ms/verify", "phases.verify"},
		{"runtime/config_summary", "runtime.config_summary"},
		{"runtime/config_summary/checkHour", "config.checkHour"},
		{"runtime/config_summary/checkTZ", "config.checkTZ"},
		{"runtime/config_summary/renewDays", "config.renewDays"},
		{"runtime/config_summary/port", "config.port"},
		{"runtime/config_summary/deployType", "config.deployType"},
		{"runtime/config_summary/discoveryMode", "config.discoveryMode"},
		{"runtime/cache_state", "runtime.cache_state"},
		{"runtime/cache_state/cache_dir", "cache.cache_dir"},
		{"runtime/cache_state/files", "cache.files"},
		{"runtime/cache_state/files/0/name", "file.name"},
		{"runtime/cache_state/files/0/size_bytes", "file.size_bytes"},
	}

	for _, field := range fields {
		if !jsonFieldExists(decoded, field.jsonPath) {
			t.Errorf("fixture JSON missing dashboard field %s", field.jsonPath)
		}
		if !strings.Contains(dashboardHTML, field.pageRef) {
			t.Errorf("dashboard.html missing API reference %s for %s", field.pageRef, field.jsonPath)
		}
	}

	for _, required := range []string{
		// 页面使用相对路径，由浏览器按 /certloop/ui 或 /ui 自动解析。
		`fetch("status"`,
		"`" + `renew?domain=${encodeURIComponent(domain)}` + "`",
		`method: "POST"`,
		`response.status !== 202`,
		`skip: "跳过"`,
		`failed: "失败"`,
		`renewed: "已续期"`,
		`check: "检查"`,
		`added: "纳管"`,
		`removed: "移除"`,
		`域名证书矩阵`,
		`证书技术画像`,
		`上次续期`,
		`function displayStatus(value)`,
		`id="outbound-panel"`,
		`function renderOutbound(data)`,
		`data-verify-domain`,
		"`verify?domain=${encodeURIComponent(domain)}`",
		`payload.cluster_fingerprint`,
		`payload.certd_fingerprint`,
		`payload.cluster_days_remaining`,
		`payload.match`,
		`function certificateHealthScore(cert)`,
		`function renderReconciliationStats(data)`,
		`function renderDurationChart(data)`,
		`近期对账统计`,
		`来自进程内存 history（重启清零）`,
		`来自进程内存 history.duration_ms（重启清零）`,
		`excluded_candidates`,
		`undetermined_candidates`,
		`id="metrics-details"`,
		`fetch("metrics"`,
		`id="copy-status"`,
		`id="download-status"`,
		`id="copy-metrics"`,
		`esc(displayStatus(entry.action))`,
		`formatAbsolute(state.data.next_check)`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing required renewal/status integration %q", required)
		}
	}
	for _, forbidden := range []string{
		"API_BASE",
		`fetch("/`,
		"fetch(`/",
		`剩余天数走势`,
		`trend-grid`,
		`deriveHistoryDays`,
		`近 30 天`,
	} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("dashboard.html must use relative fetch paths, found %q", forbidden)
		}
	}

	for _, forbidden := range []string{
		"API_HISTORY",
		"API_TOKEN",
		"Authorization",
		"CERTD_KEY_SECRET",
		"DINGTALK_WEBHOOK",
		"X-Certd",
	} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("dashboard.html contains forbidden credential/legacy reference %q", forbidden)
		}
	}
}

func TestRenewRequiresTwoStepConfirmation(t *testing.T) {
	for _, required := range []string{
		`<button class="renew-button`,
		`>${esc(busyLabel)}</button>`,
		`: armed ? "等待确认" : "立即续期"`,
		`与证书管理平台证书比对，一致自动跳过，不一致才更新集群`,
		`id="renew-modal"`,
		`id="renew-domain"`,
		`id="confirm-renew"`,
		`>取消</button>`,
		`>确认执行</button>`,
		`if (state.renew.armed)`,
		`state.renew.armed = true`,
		`function confirmRenew()`,
		`$("confirm-renew").addEventListener("click", confirmRenew);`,
		`if (event.key === "Escape")`,
		`if (event.target.closest("[data-close-modal]"))`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing two-step renewal contract %q", required)
		}
	}

	for _, forbidden := range []string{
		`触发强制续期`,
		`确认续期`,
		`submitRenew(renewButton`,
		`submitRenew(event.target`,
	} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("dashboard.html contains legacy direct-renew behavior %q", forbidden)
		}
	}

	clickStart := strings.Index(
		dashboardHTML, `const renewButton = event.target.closest("[data-renew-domain]");`)
	if clickStart < 0 {
		t.Fatal("dashboard.html missing renew button click handler")
	}
	clickTail := dashboardHTML[clickStart:]
	clickEnd := strings.Index(
		clickTail, `const verifyButton = event.target.closest("[data-verify-domain]");`)
	if clickEnd < 0 {
		t.Fatal("dashboard.html missing verify handler boundary")
	}
	renewClick := clickTail[:clickEnd]
	if !strings.Contains(renewClick, `openRenewModal(renewButton.dataset.renewDomain || "");`) {
		t.Error("renew button click must open the confirmation layer")
	}
	if strings.Contains(renewClick, `submitRenew(`) {
		t.Error("renew button click must not submit POST directly")
	}

	confirmStart := strings.Index(dashboardHTML, `function confirmRenew()`)
	if confirmStart < 0 {
		t.Fatal("dashboard.html missing confirmRenew function")
	}
	confirmEnd := strings.Index(dashboardHTML[confirmStart:], `function finishRenew`)
	if confirmEnd < 0 {
		t.Fatal("dashboard.html missing confirmRenew function boundary")
	}
	confirmFlow := dashboardHTML[confirmStart : confirmStart+confirmEnd]
	if !strings.Contains(confirmFlow, `if (!state.renew.armed || !domain)`) ||
		!strings.Contains(confirmFlow, `submitRenew(domain);`) {
		t.Error("only an armed confirmation may submit the renewal request")
	}
}

func TestPreviewScenariosContract(t *testing.T) {
	body, err := os.ReadFile("preview-scenarios.json")
	if err != nil {
		t.Fatalf("read preview-scenarios.json: %v", err)
	}
	var scenarios []struct {
		Name   string          `json:"name"`
		Status json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal(body, &scenarios); err != nil {
		t.Fatalf("decode preview-scenarios.json: %v", err)
	}
	expectedNames := []string{
		"S0 常态全绿", "S1 黄色预警", "S2 红色告警", "S3 续期成功瞬间",
		"S4 证书管理平台断链", "S5 钉钉未配置", "S6 发现降级", "S7 边界态",
	}
	if len(scenarios) != len(expectedNames) {
		t.Fatalf("preview scenarios = %d, want %d", len(scenarios), len(expectedNames))
	}

	sources := make(map[string]bool)
	certSources := make(map[string]bool)
	actions := make(map[string]bool)
	results := make(map[string]bool)
	decoded := make(map[string]map[string]interface{}, len(scenarios))
	topLevelKeys := []string{
		"domains", "certd_connected", "certd_message", "next_check",
		"outbound", "discovery", "runtime",
	}
	domainKeys := []string{
		"domain", "certificate", "last_check", "last_renewal", "error", "history",
		"renew_days", "source", "secret_name", "secret_namespace",
		"certificate_source", "discovered_at",
	}
	runtimeKeys := []string{
		"version", "start_time", "uptime_seconds", "last_cycle_duration_ms",
		"phase_durations_ms", "config_summary", "cache_state",
	}
	phaseKeys := []string{"discovery", "check", "fetch", "update", "verify"}
	configKeys := []string{"checkHour", "checkTZ", "renewDays", "port", "deployType", "discoveryMode"}
	targetKeys := []string{"up", "state", "message", "last_probe", "latency_ms"}

	for index, scenario := range scenarios {
		if scenario.Name != expectedNames[index] {
			t.Errorf("scenario[%d].name = %q, want %q", index, scenario.Name, expectedNames[index])
		}
		var status interface{}
		if err := json.Unmarshal(scenario.Status, &status); err != nil {
			t.Fatalf("decode %s status: %v", scenario.Name, err)
		}
		for _, key := range topLevelKeys {
			if !jsonFieldExists(status, key) {
				t.Errorf("%s status missing %s", scenario.Name, key)
			}
		}
		statusMap := status.(map[string]interface{})
		decoded[scenario.Name] = statusMap
		domains, _ := statusMap["domains"].([]interface{})
		for domainIndex, domainValue := range domains {
			domain, ok := domainValue.(map[string]interface{})
			if !ok {
				t.Fatalf("%s domains[%d] is not an object", scenario.Name, domainIndex)
			}
			for _, key := range domainKeys {
				if _, exists := domain[key]; !exists {
					t.Errorf("%s domains[%d] missing %s", scenario.Name, domainIndex, key)
				}
			}
			sources[asTestString(domain["source"])] = true
			certSources[asTestString(domain["certificate_source"])] = true
			history, _ := domain["history"].([]interface{})
			for _, historyValue := range history {
				entry, _ := historyValue.(map[string]interface{})
				actions[asTestString(entry["action"])] = true
				results[asTestString(entry["result"])] = true
			}
		}
		discovery, _ := statusMap["discovery"].(map[string]interface{})
		discoveryHistory, _ := discovery["history"].([]interface{})
		for _, historyValue := range discoveryHistory {
			entry, _ := historyValue.(map[string]interface{})
			actions[asTestString(entry["action"])] = true
			results[asTestString(entry["result"])] = true
		}
		runtime, _ := statusMap["runtime"].(map[string]interface{})
		for _, key := range runtimeKeys {
			if _, exists := runtime[key]; !exists {
				t.Errorf("%s runtime missing %s", scenario.Name, key)
			}
		}
		for _, key := range phaseKeys {
			if !jsonFieldExists(runtime, "phase_durations_ms/"+key) {
				t.Errorf("%s runtime.phase_durations_ms missing %s", scenario.Name, key)
			}
		}
		for _, key := range configKeys {
			if !jsonFieldExists(runtime, "config_summary/"+key) {
				t.Errorf("%s runtime.config_summary missing %s", scenario.Name, key)
			}
		}
		if !jsonFieldExists(runtime, "cache_state/files") {
			t.Errorf("%s runtime.cache_state missing files", scenario.Name)
		}
		for _, target := range []string{"certd", "dingtalk", "traefik"} {
			for _, key := range targetKeys {
				if !jsonFieldExists(statusMap, "outbound/"+target+"/"+key) {
					t.Errorf("%s outbound.%s missing %s", scenario.Name, target, key)
				}
			}
			if target == "traefik" {
				for _, key := range []string{"domains", "matched", "total"} {
					if !jsonFieldExists(statusMap, "outbound/traefik/"+key) {
						t.Errorf("%s outbound.traefik missing %s", scenario.Name, key)
					}
				}
			}
		}
	}

	for _, source := range []string{"auto:tlsstore", "auto:ingress", "auto:secret", "manual"} {
		if !sources[source] {
			t.Errorf("preview scenarios missing source %q", source)
		}
	}
	for _, source := range []string{"live", "cache"} {
		if !certSources[source] {
			t.Errorf("preview scenarios missing certificate_source %q", source)
		}
	}
	for _, action := range []string{"check", "renew", "verify", "discovery", "outbound"} {
		if !actions[action] {
			t.Errorf("preview scenarios missing history action %q", action)
		}
	}
	for _, result := range []string{"success", "failed", "skip"} {
		if !results[result] {
			t.Errorf("preview scenarios missing history result %q", result)
		}
	}

	s3Domains, _ := decoded["S3 续期成功瞬间"]["domains"].([]interface{})
	renewalSuccesses, renewalFailures := 0, 0
	freshRenewal := false
	for _, domainValue := range s3Domains {
		domain := domainValue.(map[string]interface{})
		renewal, _ := domain["last_renewal"].(map[string]interface{})
		if renewal["success"] == true {
			renewalSuccesses++
			certificate, _ := domain["certificate"].(map[string]interface{})
			if asTestNumber(renewal["duration_ms"]) <= 0 ||
				asTestNumber(certificate["days_remaining"]) <= 15 {
				continue
			}
			if asTestString(certificate["fingerprint_sha256"]) == "" {
				t.Errorf("S3 fresh certificate must include fingerprint")
			} else {
				freshRenewal = true
			}
		} else {
			renewalFailures++
		}
	}
	if renewalSuccesses == 0 || renewalFailures == 0 || !freshRenewal {
		t.Fatalf("S3 renewal success/failure/fresh = %d/%d/%v, want all", renewalSuccesses, renewalFailures, freshRenewal)
	}

	s4 := decoded["S4 证书管理平台断链"]["outbound"].(map[string]interface{})
	if s4["certd"].(map[string]interface{})["state"] != "unavailable" ||
		s4["dingtalk"].(map[string]interface{})["state"] != "ok" ||
		s4["traefik"].(map[string]interface{})["state"] != "ok" {
		t.Error("S4 must model CertD unavailable with DingTalk and Traefik still ok")
	}
	s5 := decoded["S5 钉钉未配置"]["outbound"].(map[string]interface{})
	if s5["dingtalk"].(map[string]interface{})["state"] != "not_configured" ||
		s5["certd"].(map[string]interface{})["state"] != "ok" {
		t.Error("S5 must model DingTalk not_configured without marking CertD down")
	}
	s6 := decoded["S6 发现降级"]
	if s6["discovery"].(map[string]interface{})["degraded"] != true ||
		len(s6["domains"].([]interface{})) == 0 {
		t.Error("S6 must preserve domains and mark discovery degraded")
	}
	s6Traefik := s6["outbound"].(map[string]interface{})["traefik"].(map[string]interface{})
	if s6Traefik["state"] != "pending" ||
		asTestNumber(s6Traefik["matched"]) != 2 || asTestNumber(s6Traefik["total"]) != 3 {
		t.Error("S6 must model Traefik pending with 2/3 matching domains")
	}
	s6RBAC := false
	for _, domainValue := range s6["domains"].([]interface{}) {
		domain := domainValue.(map[string]interface{})
		if strings.Contains(asTestString(domain["error"]), "rbac_denied") &&
			asTestString(domain["secret_namespace"]) != "" &&
			asTestString(domain["secret_name"]) != "" {
			s6RBAC = true
		}
	}
	if !s6RBAC {
		t.Error("S6 must include rbac_denied with structured Secret metadata")
	}
	s7 := decoded["S7 边界态"]
	if len(s7["domains"].([]interface{})) != 0 || s7["next_check"] != "" {
		t.Error("S7 must model empty domains and missing next_check")
	}
	for _, target := range []string{"certd", "dingtalk", "traefik"} {
		if s7["outbound"].(map[string]interface{})[target].(map[string]interface{})["state"] != "not_configured" {
			t.Errorf("S7 outbound.%s must be not_configured", target)
		}
	}

	for _, required := range []string{
		`window.location.protocol === "http:"`,
		`window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1"`,
		`fetch("./preview-scenarios.json"`,
		`document.addEventListener("visibilitychange", handleVisibilityChange);`,
		`reduceMotion.addEventListener("change", handleReducedMotionChange);`,
		`const PREVIEW_SCENE_SECONDS = 12;`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing preview/motion contract %q", required)
		}
	}
	handlerSource, err := os.ReadFile("handlers.go")
	if err != nil {
		t.Fatalf("read handlers.go: %v", err)
	}
	if strings.Contains(string(handlerSource), "preview-scenarios.json") {
		t.Error("preview-scenarios.json must not be embedded in the Go binary")
	}
	if strings.Contains(dashboardHTML, "S0 常态全绿") {
		t.Error("preview scenario data must not be embedded in dashboard.html")
	}
}

func TestUXInteractionContract(t *testing.T) {
	for _, required := range []string{
		`id="density-toggle"`,
		`#domain=`,
		`function cardHistoryMarkup(item)`,
		`function setDensity(density, persist = true)`,
		`function toggleCardDetails(domain)`,
		`function toggleCardHistory(domain)`,
		`function revealHashDomain(force = false)`,
		`card.classList.toggle("details-expanded", detailsExpanded)`,
		`card.classList.toggle("history-expanded", historyExpanded)`,
		`data-toggle-details=`,
		`data-toggle-history=`,
		`class="domain-history-body"`,
		`.domain-card:not(.details-expanded) .details-column { display: none; }`,
		`.domain-card:not(.details-expanded) .compact-secondary { display: none; }`,
		`window.localStorage.setItem("certloop-density", state.density)`,
		`id="domain-search"`,
		`id="abnormal-toggle"`,
		`id="domain-sort"`,
		`function applyDomainView()`,
		`card.classList.remove("is-filtered-out")`,
		`card.style.order = String(rank)`,
		`function itemIsAbnormal(item)`,
		`make grant SECRET=`,
		`function copyRbacCommand(domain)`,
		`copyText(command, "已复制")`,
		`id="export-ics"`,
		`const content = expiryICS(state.data)`,
		`"BEGIN:VCALENDAR"`,
		`"VERSION:2.0"`,
		`"PRODID:-//certloop//Expiry Reminders//ZH-CN"`,
		`DTSTART;VALUE=DATE:`,
		`证书到期提醒：`,
		`link.download = "certloop-expiry.ics"`,
		`id="freshness-age"`,
		`id="pause-toggle"`,
		`state.manuallyPaused`,
		`if (!state.manuallyPaused) await resumeRuntime();`,
		`state.renew.deadlineAt = Date.now() + 180000`,
		`未收到完成信号`,
		`state.renew.accepted = true`,
		`class="reconcile-badge"`,
		"checkRenewCompletion();\n        renderDashboard(payload);",
		`function queuePreviewRenewal(domain)`,
		`completePreviewRenewals();`,
		`event.key === "/"`,
		`moveDomainFocus(key === "j" ? 1 : -1)`,
		`const card = focusedDomainCard();`,
		`toggleCardDetails(card.dataset.domain)`,
		`openRenewModal(card.dataset.domain)`,
		`id="shortcut-modal"`,
		`if (isEditingTarget(event.target)) return;`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing UX interaction contract %q", required)
		}
	}
	for _, forbidden := range []string{
		`grid.innerHTML = domains.map(domainCardMarkup)`,
		`submitRenew(renewButton`,
		`submitRenew(event.target`,
		`domain-drawer`,
		`openDomainDrawer`,
		`renderDomainDrawer`,
		`drawerHistoryMarkup`,
	} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("dashboard.html regressed keyed interaction contract %q", forbidden)
		}
	}
}

func TestColorLayeringContract(t *testing.T) {
	tierCases := []struct {
		days float64
		want string
	}{
		{days: 30.0001, want: "emerald"},
		{days: 30, want: "lime"},
		{days: 15, want: "lime"},
		{days: 14.99, want: "amber"},
		{days: 3, want: "amber"},
		{days: 2.99, want: "orange"},
		{days: 1, want: "orange"},
		{days: 0.99, want: "red"},
	}
	for _, test := range tierCases {
		if got := testCertificateTier(test.days); got != test.want {
			t.Errorf("certificateTier(%v) = %s, want %s", test.days, got, test.want)
		}
	}

	curated := []int{190, 212, 245, 272, 300}
	for _, hue := range curated {
		if (hue <= 25 || hue >= 335) || (hue >= 30 && hue <= 70) || (hue >= 90 && hue <= 150) {
			t.Errorf("identity hue %d enters a semantic color range", hue)
		}
	}
	wantHues := map[string]int{
		"billing.example.com":  212,
		"portal.example.com":   272,
		"api.example.com":      300,
		"critical.example.com": 300,
	}
	for domain, want := range wantHues {
		if first := testIdentityHue(domain); first != want {
			t.Errorf("identity hue for %s = %d, want stable %d", domain, first, want)
		}
		if second := testIdentityHue(domain); second != want {
			t.Errorf("identity hue for %s changed between calls: %d != %d", domain, second, want)
		}
	}
	assigned := testAssignIdentityHues([]string{"api.example.com", "critical.example.com"})
	if assigned["api.example.com"] == assigned["critical.example.com"] {
		t.Errorf("same-base-hue domains were not advanced: %+v", assigned)
	}
	reassigned := testAssignIdentityHues([]string{"api.example.com", "critical.example.com"})
	if assigned["api.example.com"] != reassigned["api.example.com"] ||
		assigned["critical.example.com"] != reassigned["critical.example.com"] {
		t.Errorf("identity assignment is not stable: %+v != %+v", assigned, reassigned)
	}

	for _, required := range []string{
		`const CERTIFICATE_TIERS = Object.freeze([`,
		`{ key: "emerald", min: 30, color: "var(--tier-emerald)" }`,
		`{ key: "lime", min: 15, color: "var(--tier-lime)" }`,
		`{ key: "amber", min: 3, color: "var(--tier-amber)" }`,
		`{ key: "orange", min: 1, color: "var(--tier-orange)" }`,
		`{ key: "red", min: Number.NEGATIVE_INFINITY, color: "var(--tier-red)" }`,
		`const IDENTITY_HUES = Object.freeze([190, 212, 245, 272, 300]);`,
		`function identityHueIndex(domain)`,
		`function assignIdentityHues(domains)`,
		`function countdownTier(remainingRatio)`,
		`class="ambient-aurora"`,
		`--aurora-blue: rgba(28, 82, 190, 0.055)`,
		`@keyframes aurora-drift-blue`,
		`.topology-domain-chip`,
		`class="domain-title-text"`,
		`id="countdown-ring-gradient"`,
		`stop-color:var(--identity-color);stop-opacity:0.18`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing color layering contract %q", required)
		}
	}
	for _, forbidden := range []string{
		`--identity-hue: 0`,
		`IDENTITY_HUES = Object.freeze([0,`,
		`IDENTITY_HUES = Object.freeze([30,`,
		`IDENTITY_HUES = Object.freeze([90,`,
	} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("identity palette enters semantic hue range %q", forbidden)
		}
	}
}

func TestTopologyMotionAndThemeContract(t *testing.T) {
	for _, required := range []string{
		`offset-path: var(--flow-path);`,
		`animation: topology-travel var(--flow-duration, 4s) ease-in-out var(--flow-delay, 0s) infinite;`,
		`@keyframes topology-travel`,
		`@keyframes topology-ripple`,
		`.topology-link.unavailable.failure-entering .topology-ripple-ring`,
		`animation: topology-ripple 1.05s cubic-bezier(.2,.7,.25,1) 1;`,
		`M 177 115 C 198 115 219 111 240 115`,
		`M 412 115 C 435 115 470 119 500 115`,
		`M 682 115 C 704 115 742 111 770 115`,
		`M 327 156 C 327 174 326 188 326 205`,
		`class="flow-trail"`,
		`--flow-accent:`,
		`topology-healthy-gradient`,
		`topology-degraded-gradient`,
		`topology-branch-gradient`,
		`transition: fill 450ms ease, stroke 450ms ease, stroke-width 450ms ease, filter 450ms ease;`,
		`--topology-certd-tint: #56c7d8;`,
		`--topology-sync-tint: #5f9de8;`,
		`--topology-secret-tint: #4abf9e;`,
		`--topology-traefik-tint: #8aa4ca;`,
		`--topology-certd-tint: #16879a;`,
		`--topology-flow-cyan: #13889a;`,
		`--topology-flow-purple: #7753a5;`,
		`--topology-blueprint-vignette: rgba(58, 157, 173, 0.12);`,
		`--topology-blueprint-grid: rgba(20, 120, 139, 0.1);`,
		`.topology-link.degraded .topology-wire`,
		`.topology-wrap {`,
		`linear-gradient(var(--topology-blueprint-grid) 1px, transparent 1px)`,
		`kind: "certd"`,
		`kind: "sync"`,
		`kind: "secret"`,
		`kind: "traefik"`,
		`kind: "dingtalk"`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing topology motion/theme contract %q", required)
		}
	}
	if calls := strings.Count(dashboardHTML, "topologyFlowMarkup({"); calls < 4 {
		t.Errorf("topology flow calls = %d, want one per 4 link segments", calls)
	}
	for _, forbidden := range []string{
		`<animate`,
		`<animateTransform`,
		`topology-flow-y`,
		`@keyframes topology-failure`,
		`animation: topology-flow `,
	} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("dashboard.html contains forbidden topology animation %q", forbidden)
		}
	}
}

func TestTopologyOverflowContract(t *testing.T) {
	for _, required := range []string{
		`function fitTopologyNodes(scope)`,
		`textElement.getComputedTextLength()`,
		`contentWidth = Math.max(contentWidth, text.getComputedTextLength() + 40);`,
		`const fittedWidth = clamp(Math.ceil(contentWidth), minWidth, maxWidth);`,
		`rect.setAttribute("width", String(fittedWidth));`,
		`data-min-width="${width}" data-max-width="${maxWidth}"`,
		`.replace(/connected \(credentials valid\)/gi, "凭据有效，连接正常")`,
		`"凭据有效，连接正常"`,
		`fitTopologyNodes(target);`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing topology overflow contract %q", required)
		}
	}
}

func TestTraefikEdgeDashboardContract(t *testing.T) {
	for _, required := range []string{
		`traefikTarget.domains`,
		`traefikTarget.matched`,
		`traefikTarget.total`,
		`${traefikMatched}/${traefikTotal} 匹配`,
		`result.served_fp`,
		`flow: traefikState.className === "healthy"`,
		`strokeStyle: traefikState.className === "healthy"`,
		`traefikTarget.state === "not_configured"`,
		`traefikTarget.state === "pending"`,
		`label: "待就绪"`,
		`Traefik 边缘 TLS：`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing Traefik edge contract %q", required)
		}
	}
}

func TestPlatformDisplayNameContract(t *testing.T) {
	for _, required := range []string{
		`证书管理平台连接`,
		`label: "证书管理平台"`,
		`outboundCardMarkup("证书管理平台"`,
		`证书管理平台主动探测`,
		`证书管理平台证书指纹`,
		`与证书管理平台证书比对`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing platform display text %q", required)
		}
	}
	for _, forbidden := range []string{
		`CertD 连接`,
		`label: "CertD"`,
		`outboundCardMarkup("CertD"`,
		`CertD 主动探测`,
		`CertD 证书指纹`,
		`与 CertD 平台证书比对`,
	} {
		if strings.Contains(dashboardHTML, forbidden) {
			t.Errorf("dashboard.html contains legacy display text %q", forbidden)
		}
	}
}

func TestProbeButtonContract(t *testing.T) {
	for _, required := range []string{
		`id="probe-now"`,
		`async function runProbeNow()`,
		`const response = await fetch("probe", {`,
		`method: "POST"`,
		`button.disabled = running`,
		`button.textContent = running ? "探测中…" : "立即探测"`,
		`if (response.status === 409)`,
		`toast(payload.message || "探测进行中", "warning")`,
		`await fetchStatus("probe-complete")`,
		`simulatePreviewProbe();`,
		`$("probe-now").addEventListener("click", runProbeNow);`,
	} {
		if !strings.Contains(dashboardHTML, required) {
			t.Errorf("dashboard.html missing manual probe contract %q", required)
		}
	}
}

func testCertificateTier(days float64) string {
	switch {
	case days > 30:
		return "emerald"
	case days >= 15:
		return "lime"
	case days >= 3:
		return "amber"
	case days >= 1:
		return "orange"
	default:
		return "red"
	}
}

func testIdentityHue(domain string) int {
	hues := []int{190, 212, 245, 272, 300}
	var hash uint32
	for _, char := range domain {
		hash = hash*31 + uint32(char)
	}
	return hues[int(hash%uint32(len(hues)))]
}

func testAssignIdentityHues(domains []string) map[string]int {
	hues := []int{190, 212, 245, 272, 300}
	used := make(map[int]bool)
	result := make(map[string]int, len(domains))
	for _, domain := range domains {
		base := testIdentityHue(domain)
		index := 0
		for hues[index] != base {
			index++
		}
		for attempts := 0; used[hues[index]] && attempts < len(hues)-1; attempts++ {
			index = (index + 1) % len(hues)
		}
		result[domain] = hues[index]
		used[hues[index]] = true
	}
	return result
}

func asTestString(value interface{}) string {
	text, _ := value.(string)
	return text
}

func asTestNumber(value interface{}) float64 {
	number, _ := value.(float64)
	return number
}

func jsonFieldExists(value interface{}, path string) bool {
	current := value
	for _, part := range strings.Split(path, "/") {
		switch node := current.(type) {
		case map[string]interface{}:
			next, ok := node[part]
			if !ok {
				return false
			}
			current = next
		case []interface{}:
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(node) {
				return false
			}
			current = node[index]
		default:
			return false
		}
	}
	return true
}
