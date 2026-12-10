package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewStore(t *testing.T) {
	s := New(7, "")
	if s == nil {
		t.Fatal("New returned nil")
	}
	s.Configure(7, "", []string{"example.com"})
	status := s.GetStatus()
	if len(status.Domains) != 1 || status.Domains[0].RenewDays != 7 {
		t.Errorf("RenewDays = %+v, want 7", status.Domains)
	}
}

func TestConfigureEntriesExposesReadOnlyTargetMetadata(t *testing.T) {
	s := New(7, "")
	s.ConfigureEntries(7, "", []Target{{
		Domain: "example.com", Source: "auto:secret",
		SecretName: "example-tls", SecretNamespace: "apps",
	}})

	target, ok := s.GetTarget("example.com")
	if !ok {
		t.Fatal("GetTarget() not found")
	}
	if target.SecretName != "example-tls" || target.SecretNamespace != "apps" {
		t.Fatalf("target = %+v, want Secret metadata", target)
	}
	status := s.GetStatus()
	if status.Domains[0].SecretName != "example-tls" ||
		status.Domains[0].SecretNamespace != "apps" {
		t.Fatalf("domain status = %+v, want Secret metadata", status.Domains[0])
	}
}

func TestUpdateCertificate(t *testing.T) {
	s := New(3, "")
	cert := &CertStatus{
		Domain:        "example.com",
		Subject:       "example.com",
		Issuer:        "R3",
		DaysRemaining: 45,
	}
	s.UpdateCertificate("example.com", cert)

	status := s.GetStatus()
	if len(status.Domains) != 1 || status.Domains[0].Certificate == nil {
		t.Fatal("Certificate is nil")
	}
	if status.Domains[0].Certificate.Domain != "example.com" {
		t.Errorf("Domain = %s, want example.com", status.Domains[0].Certificate.Domain)
	}
	if status.Domains[0].LastCheck == "" {
		t.Error("LastCheck not set")
	}
	if status.Domains[0].Error != "" {
		t.Errorf("Error = %s, want empty", status.Domains[0].Error)
	}
}

func TestUpdateError(t *testing.T) {
	s := New(3, "")
	s.UpdateError("example.com", "something went wrong")

	status := s.GetStatus()
	if len(status.Domains) != 1 || status.Domains[0].Error != "something went wrong" {
		t.Errorf("Error = %+v, want 'something went wrong'", status.Domains)
	}
}

func TestSetCertDStatus(t *testing.T) {
	s := New(3, "")
	s.SetCertDStatus(true, "connected")

	status := s.GetStatus()
	if status.CertDConnected == nil {
		t.Fatal("CertDConnected is nil")
	}
	if !*status.CertDConnected {
		t.Error("CertDConnected should be true")
	}
	if status.CertDMessage != "connected" {
		t.Errorf("CertDMessage = %s, want 'connected'", status.CertDMessage)
	}

	// Update to disconnected.
	s.SetCertDStatus(false, "timeout")
	status = s.GetStatus()
	if *status.CertDConnected {
		t.Error("CertDConnected should be false")
	}
}

func TestOutboundStatusStorageAndJSONShape(t *testing.T) {
	s := New(3, "")
	s.SetOutboundStatus("certd", false, "timeout", 1250*time.Millisecond)
	s.SetOutboundStatus("dingtalk", true, "心跳发送成功", 80*time.Millisecond)

	status := s.GetStatus()
	if status.Outbound.CertD.Up {
		t.Fatal("CertD outbound up = true, want false")
	}
	if status.Outbound.CertD.State != OutboundStateUnavailable {
		t.Fatalf("CertD state = %q, want unavailable", status.Outbound.CertD.State)
	}
	if status.Outbound.CertD.LatencyMs != 1250 {
		t.Fatalf("CertD latency = %d, want 1250", status.Outbound.CertD.LatencyMs)
	}
	if status.Outbound.CertD.LastProbe == "" {
		t.Fatal("CertD LastProbe is empty")
	}
	if !status.Outbound.DingTalk.Up || status.Outbound.DingTalk.Message != "心跳发送成功" {
		t.Fatalf("DingTalk outbound = %+v", status.Outbound.DingTalk)
	}
	if status.Outbound.DingTalk.State != OutboundStateOK {
		t.Fatalf("DingTalk state = %q, want ok", status.Outbound.DingTalk.State)
	}
	if status.CertDConnected == nil || *status.CertDConnected {
		t.Fatal("legacy certd_connected was not synchronized")
	}

	body, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("json.Marshal(Status) error = %v", err)
	}
	var decoded struct {
		Outbound struct {
			CertD struct {
				Up    *bool  `json:"up"`
				State string `json:"state"`
			} `json:"certd"`
		} `json:"outbound"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Status) error = %v", err)
	}
	if decoded.Outbound.CertD.Up == nil {
		t.Fatal("outbound.certd.up is missing from JSON")
	}
	if *decoded.Outbound.CertD.Up {
		t.Fatal("outbound.certd.up = true, want false")
	}
	if decoded.Outbound.CertD.State != OutboundStateUnavailable {
		t.Fatalf("outbound.certd.state = %q, want unavailable",
			decoded.Outbound.CertD.State)
	}
}

func TestOutboundNotConfiguredStateIsExplicit(t *testing.T) {
	s := New(3, "")
	s.SetOutboundStatusWithState(
		"certd", OutboundStateNotConfigured, false, "未配置", 0)

	status := s.GetStatus()
	if status.Outbound.CertD.Up {
		t.Fatal("not configured CertD up = true, want false")
	}
	if status.Outbound.CertD.State != OutboundStateNotConfigured ||
		status.Outbound.CertD.Message != "未配置" {
		t.Fatalf("CertD outbound = %+v, want explicit not_configured state",
			status.Outbound.CertD)
	}
}

func TestTraefikOutboundDetailsAreStoredAndCopied(t *testing.T) {
	s := New(3, "")
	domains := []OutboundDomainResult{
		{Domain: "b.example.com", Match: true, ServedFP: "bbb"},
		{Domain: "a.example.com", Match: false, ServedFP: "aaa", Error: "mismatch"},
	}
	s.SetOutboundStatusDetails(
		"traefik", OutboundStateUnavailable, false, "边缘 TLS 匹配 1/2",
		150*time.Millisecond, domains, 1, 2)

	status := s.GetStatus()
	target := status.Outbound.Traefik
	if target.State != OutboundStateUnavailable || target.Up ||
		target.Matched != 1 || target.Total != 2 ||
		len(target.Domains) != 2 || target.LatencyMs != 150 {
		t.Fatalf("traefik outbound = %+v", target)
	}
	domains[0].Match = false
	if !status.Outbound.Traefik.Domains[0].Match {
		t.Fatal("stored traefik domains alias the caller slice")
	}
	status.Outbound.Traefik.Domains[0].Match = false
	if !s.GetStatus().Outbound.Traefik.Domains[0].Match {
		t.Fatal("GetStatus exposed the internal traefik domains slice")
	}
}

func TestMarkRenewal(t *testing.T) {
	s := New(3, "")
	s.MarkRenewal("example.com", true, "新有效期 90 天")

	status := s.GetStatus()
	if len(status.Domains) != 1 || status.Domains[0].LastRenewal == nil {
		t.Fatal("LastRenewal is nil")
	}
	if !status.Domains[0].LastRenewal.Success {
		t.Error("LastRenewal.Success should be true")
	}
	if status.Domains[0].LastRenewal.Detail != "新有效期 90 天" {
		t.Errorf("Detail = %s", status.Domains[0].LastRenewal.Detail)
	}
}

func TestAddHistory(t *testing.T) {
	s := New(3, "")

	// Add within limit.
	s.AddHistory("example.com", "check", "skip", "74天剩余")
	s.AddHistory("example.com", "renew", "started", "手动触发")
	s.AddHistory("example.com", "renew", "renewed", "更新成功")

	history := s.GetHistory("example.com")
	if len(history) != 3 {
		t.Fatalf("len(history) = %d, want 3", len(history))
	}
	// Most recent first.
	if history[0].Action != "renew" || history[0].Result != "renewed" {
		t.Errorf("history[0] = %s/%s, want renew/renewed", history[0].Action, history[0].Result)
	}
	if history[2].Action != "check" || history[2].Result != "skip" {
		t.Errorf("history[2] = %s/%s, want check/skip", history[2].Action, history[2].Result)
	}
}

func TestAddHistoryFull(t *testing.T) {
	s := New(3, "")

	// Fill to max.
	for i := 0; i < MaxHistory; i++ {
		s.AddHistory("example.com", "check", "ok", "test")
	}

	history := s.GetHistory("example.com")
	if len(history) != MaxHistory {
		t.Fatalf("len(history) = %d, want %d", len(history), MaxHistory)
	}

	// Add one more — oldest should be dropped, new entry at head.
	s.AddHistory("example.com", "renew", "renewed", "force")

	history = s.GetHistory("example.com")
	if len(history) != MaxHistory {
		t.Fatalf("len(history) = %d, want %d after overflow", len(history), MaxHistory)
	}
	if history[0].Action != "renew" || history[0].Result != "renewed" {
		t.Errorf("history[0] = %s/%s, want renew/renewed", history[0].Action, history[0].Result)
	}
	// Last entry should be index 1 of original (oldest dropped).
	if history[MaxHistory-1].Action != "check" {
		t.Errorf("history[last] = %s, want check", history[MaxHistory-1].Action)
	}
}

func TestConcurrentAccess(t *testing.T) {
	s := New(3, "")
	done := make(chan bool)

	// Writer goroutine.
	go func() {
		for i := 0; i < 100; i++ {
			s.AddHistory("example.com", "check", "ok", "concurrent")
			s.UpdateCertificate("example.com", &CertStatus{Domain: "example.com", DaysRemaining: i})
		}
		done <- true
	}()

	// Reader goroutine.
	go func() {
		for i := 0; i < 100; i++ {
			_ = s.GetStatus()
			_ = s.GetHistory("example.com")
		}
		done <- true
	}()

	<-done
	<-done
	// No race detector panic = PASS.
}

func TestDeepCopy(t *testing.T) {
	s := New(3, "")
	cert := &CertStatus{
		Domain:      "example.com",
		SubjectFull: map[string]string{"commonName": "example.com"},
		SANList:     []SANEntry{{Type: "DNS", Value: "example.com"}},
	}
	s.UpdateCertificate("example.com", cert)

	// Get a copy and modify it.
	status := s.GetStatus()
	status.Domains[0].Certificate.Domain = "modified.com"
	status.Domains[0].Certificate.SubjectFull["commonName"] = "modified.com"
	status.Domains[0].Certificate.SANList[0].Value = "modified.com"

	// Original should be unchanged.
	status2 := s.GetStatus()
	if status2.Domains[0].Certificate.Domain != "example.com" {
		t.Errorf("Domain = %s, want example.com (copy not deep)", status2.Domains[0].Certificate.Domain)
	}
	if status2.Domains[0].Certificate.SubjectFull["commonName"] != "example.com" {
		t.Error("SubjectFull modified via shallow copy")
	}
}

func TestSetNextCheck(t *testing.T) {
	s := New(3, "")
	next := time.Now().Add(24 * time.Hour).UTC()
	s.SetNextCheck(next)

	status := s.GetStatus()
	if status.NextCheck == "" {
		t.Error("NextCheck not set")
	}
}

func TestEmptyHistory(t *testing.T) {
	s := New(3, "")
	history := s.GetHistory("example.com")
	if len(history) != 0 {
		t.Errorf("len(history) = %d, want 0", len(history))
	}
	// Should return non-nil slice (JSON serialization friendly).
	if history == nil {
		t.Error("GetHistory returned nil for empty history")
	}
}

func TestRuntimeCycleTimingAndCacheState(t *testing.T) {
	cacheDir := t.TempDir()
	s := New(15, cacheDir)
	s.ConfigureRuntime("v1.0.5", RuntimeConfigSummary{
		CheckHour: 3, CheckTZ: "Asia/Shanghai", RenewDays: 15,
		Port: 8080, DeployType: "k3s", DiscoveryMode: "auto",
	})
	s.SetCycleTiming(2500*time.Millisecond, PhaseDurations{
		Discovery: 300, Check: 500, Fetch: 700, Update: 400, Verify: 600,
	})
	if err := s.SaveCertPEM("example.com", "certificate-pem"); err != nil {
		t.Fatalf("SaveCertPEM() error = %v", err)
	}

	status := s.GetStatus()
	runtime := status.Runtime
	if runtime.Version != "v1.0.5" {
		t.Errorf("Version = %q, want v1.0.5", runtime.Version)
	}
	if _, err := time.Parse(time.RFC3339, runtime.StartTime); err != nil {
		t.Errorf("StartTime = %q: %v", runtime.StartTime, err)
	}
	if runtime.UptimeSeconds < 0 {
		t.Errorf("UptimeSeconds = %d, want non-negative", runtime.UptimeSeconds)
	}
	if runtime.LastCycleDurationMs != 2500 {
		t.Errorf("LastCycleDurationMs = %d, want 2500", runtime.LastCycleDurationMs)
	}
	if runtime.PhaseDurationsMs != (PhaseDurations{
		Discovery: 300, Check: 500, Fetch: 700, Update: 400, Verify: 600,
	}) {
		t.Errorf("PhaseDurationsMs = %+v", runtime.PhaseDurationsMs)
	}
	if runtime.ConfigSummary.CheckHour != 3 ||
		runtime.ConfigSummary.DiscoveryMode != "auto" {
		t.Errorf("ConfigSummary = %+v", runtime.ConfigSummary)
	}
	if runtime.CacheState.CacheDir != cacheDir {
		t.Errorf("CacheState.CacheDir = %q, want %q", runtime.CacheState.CacheDir, cacheDir)
	}
	if len(runtime.CacheState.Files) != 1 {
		t.Fatalf("CacheState.Files = %+v, want one file", runtime.CacheState.Files)
	}
	file := runtime.CacheState.Files[0]
	if !strings.HasSuffix(file.Name, ".pem") || file.SizeBytes != int64(len("certificate-pem")) {
		t.Errorf("CacheState.Files[0] = %+v", file)
	}
	info, err := os.Stat(filepath.Join(cacheDir, file.Name))
	if err != nil {
		t.Fatalf("stat cache file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("cache file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestHistoryAndRenewalDuration(t *testing.T) {
	s := New(15, "")
	s.AddHistoryWithDuration(
		"example.com", "renew", "renewed", "done", 1500*time.Millisecond)
	s.AddHistory("example.com", "check", "skip", "old caller")
	s.MarkRenewalWithDuration(
		"example.com", true, "done", 1500*time.Millisecond)

	history := s.GetHistory("example.com")
	if len(history) != 2 {
		t.Fatalf("len(history) = %d, want 2", len(history))
	}
	if history[1].DurationMs != 1500 {
		t.Errorf("renew history duration = %d, want 1500", history[1].DurationMs)
	}
	if history[0].DurationMs != 0 {
		t.Errorf("check history duration = %d, want 0", history[0].DurationMs)
	}
	body, err := json.Marshal(history)
	if err != nil {
		t.Fatalf("json.Marshal(history) error = %v", err)
	}
	if !strings.Contains(string(body), `"duration_ms":1500`) {
		t.Errorf("history JSON lacks renewal duration: %s", body)
	}
	if strings.Count(string(body), `"duration_ms"`) != 1 {
		t.Errorf("zero duration should be omitted by omitempty: %s", body)
	}

	status := s.GetStatus()
	if status.Domains[0].LastRenewal == nil ||
		status.Domains[0].LastRenewal.DurationMs != 1500 {
		t.Errorf("LastRenewal = %+v, want duration 1500", status.Domains[0].LastRenewal)
	}
}
