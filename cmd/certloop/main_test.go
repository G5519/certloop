package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/G5519/certloop/internal/certd"
	"github.com/G5519/certloop/internal/config"
	"github.com/G5519/certloop/internal/discovery"
	"github.com/G5519/certloop/internal/notify"
	"github.com/G5519/certloop/internal/server"
	"github.com/G5519/certloop/internal/store"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type forbiddenSecretReader struct{}

func (forbiddenSecretReader) GetSecretPEM(context.Context, string, string) (string, error) {
	return "", k8serrors.NewForbidden(
		schema.GroupResource{Resource: "secrets"}, "default-ssl-cert", errors.New("denied"))
}

type staticPEMReader struct {
	pem string
}

func (reader staticPEMReader) GetSecretPEM(context.Context, string, string) (string, error) {
	return reader.pem, nil
}

func TestPhaseCheckCertificateDetailsParity(t *testing.T) {
	domain := "example.com"
	certPEM := testSelfSignedPEM(t, domain)
	cfg := &config.Config{RenewDays: 15}
	target := config.DomainConfig{
		Domain: domain, SecretName: "example-tls", SecretNamespace: "default",
	}

	type details struct {
		SignatureAlgorithm  string
		PublicKeyType       string
		PublicKeyBits       int
		KeyUsage            []string
		ExtKeyUsage         []string
		IsCA                bool
		SelfSigned          bool
		SubjectOrganization []string
	}
	check := func(name string, reader secretPEMReader, cache bool) details {
		t.Helper()
		statusStore := store.New(15, "")
		statusStore.Configure(15, "", []string{domain})
		if cache {
			if err := statusStore.SaveCertPEM(domain, certPEM); err != nil {
				t.Fatalf("%s SaveCertPEM() error = %v", name, err)
			}
		}
		status, proceed, err := phaseCheck(
			context.Background(), statusStore, cfg, target, reader, true)
		if err != nil {
			t.Fatalf("%s phaseCheck() error = %v", name, err)
		}
		if !proceed || status == nil {
			t.Fatalf("%s phaseCheck() returned status=%v proceed=%v", name, status, proceed)
		}
		return details{
			SignatureAlgorithm:  status.SignatureAlgorithm,
			PublicKeyType:       status.PublicKeyType,
			PublicKeyBits:       status.PublicKeyBits,
			KeyUsage:            status.KeyUsage,
			ExtKeyUsage:         status.ExtKeyUsage,
			IsCA:                status.IsCA,
			SelfSigned:          status.SelfSigned,
			SubjectOrganization: status.SubjectOrganization,
		}
	}

	live := check("live", staticPEMReader{pem: certPEM}, false)
	cached := check("cache", nil, true)
	if !reflect.DeepEqual(live, cached) {
		t.Fatalf("live details = %+v, cache details = %+v", live, cached)
	}
	if live.PublicKeyType != "ECDSA" || live.PublicKeyBits != 256 ||
		!live.IsCA || !live.SelfSigned {
		t.Fatalf("unexpected certificate details: %+v", live)
	}
}

func TestPhaseCheckForbiddenShortCircuitsCache(t *testing.T) {
	const domain = "certops.example.com"
	statusStore := store.New(15, "")
	statusStore.ConfigureEntries(15, "", []store.Target{{Domain: domain, Source: "manual"}})
	if err := statusStore.SaveCertPEM(domain, "cached certificate"); err != nil {
		t.Fatalf("SaveCertPEM() error = %v", err)
	}
	cfg := &config.Config{RenewDays: 15}
	target := config.DomainConfig{
		Domain: domain, SecretName: "default-ssl-cert", SecretNamespace: "kube-system",
	}

	certStatus, proceed, err := phaseCheck(
		context.Background(), statusStore, cfg, target, forbiddenSecretReader{}, true)
	if !errors.Is(err, errRBACDenied) {
		t.Fatalf("phaseCheck error = %v, want errRBACDenied", err)
	}
	if !strings.HasPrefix(err.Error(), "rbac_denied:") {
		t.Fatalf("phaseCheck error = %q, want rbac_denied prefix", err)
	}
	if !strings.Contains(err.Error(), "ClusterRole certloop-target") ||
		!strings.Contains(err.Error(), "resourceNames") {
		t.Fatalf("phaseCheck error lacks remediation guidance: %q", err)
	}
	if certStatus != nil || proceed {
		t.Fatalf("phaseCheck returned status=%v proceed=%v, want nil,false", certStatus, proceed)
	}

	var domainStatus store.DomainStatus
	found := false
	for _, item := range statusStore.GetStatus().Domains {
		if item.Domain == domain {
			domainStatus, found = item, true
			break
		}
	}
	if !found {
		t.Fatal("domain status not found")
	}
	if !strings.HasPrefix(domainStatus.Error, "rbac_denied:") {
		t.Fatalf("domain error = %q, want rbac_denied prefix", domainStatus.Error)
	}
	if domainStatus.LastRenewal == nil || domainStatus.LastRenewal.Success {
		t.Fatalf("LastRenewal = %+v, want failed renewal", domainStatus.LastRenewal)
	}
	if len(domainStatus.History) == 0 ||
		!strings.HasPrefix(domainStatus.History[0].Detail, "rbac_denied:") {
		t.Fatalf("latest history = %+v, want rbac_denied detail", domainStatus.History)
	}
}

func TestFetchFailureStageClassifiesErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "certificate missing",
			err:  &certd.CertNotFoundError{Domains: "example.com", Code: 20011},
			want: "证书不存在",
		},
		{
			name: "network failure",
			err:  fmt.Errorf("connection failed: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}),
			want: "证书管理平台连接异常",
		},
		{
			name: "other failure",
			err:  errors.New("unexpected response"),
			want: "证书管理平台请求失败",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := fetchFailureStage(test.err); got != test.want {
				t.Fatalf("fetchFailureStage() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAcceptedAutomaticSurvivesExplicitOverride(t *testing.T) {
	automaticDomain := config.DomainConfig{
		Domain: "shared.example.com", SecretName: "auto-secret",
		SecretNamespace: "apps", Source: discovery.SourceIngress,
	}
	explicitDomain := config.DomainConfig{
		Domain: "shared.example.com", SecretName: "explicit-secret",
		SecretNamespace: "apps",
	}
	result := &discovery.Result{
		AcceptedAutomatic: []config.DomainConfig{automaticDomain},
		Managed:           []config.DomainConfig{explicitDomain},
	}

	lastAuto := automaticTargets(result.AcceptedAutomatic)
	if len(lastAuto) != 1 || lastAuto[0].Domain != automaticDomain.Domain {
		t.Fatalf("automatic targets = %+v, want accepted automatic candidate", lastAuto)
	}
	merged := mergeTargets([]config.DomainConfig{explicitDomain}, lastAuto)
	if len(merged) != 1 {
		t.Fatalf("merged targets = %+v, want explicit override without duplicate", merged)
	}
	if merged[0].SecretName != "explicit-secret" {
		t.Fatalf("merged SecretName = %q, want explicit override", merged[0].SecretName)
	}
}

func TestDiscoveryDiffNotificationSuppressesInitialStateRebuild(t *testing.T) {
	originalSender := dingTalkSend
	t.Cleanup(func() { dingTalkSend = originalSender })
	requests := 0
	dingTalkSend = func(context.Context, string, string, notify.CertAlert) error {
		requests++
		return nil
	}

	cfg := &config.Config{DingTalkWebhook: "https://dingtalk.invalid/robot"}
	r := &runner{store: store.New(15, "")}
	first := &discovery.Result{
		Managed: []config.DomainConfig{{Domain: "first.example.com", Source: discovery.SourceSecret}},
		Diff:    discovery.Diff{Added: []string{"first.example.com"}},
	}
	r.applyDiscoveryResult(context.Background(), cfg, first)
	if requests != 0 {
		t.Fatalf("first discovery diff notifications = %d, want 0", requests)
	}
	history := r.store.GetHistory("first.example.com")
	if len(history) != 1 || history[0].Result != "added" {
		t.Fatalf("first discovery history = %+v, want added entry", history)
	}

	second := &discovery.Result{
		Managed: []config.DomainConfig{
			{Domain: "first.example.com", Source: discovery.SourceSecret},
			{Domain: "second.example.com", Source: discovery.SourceSecret},
		},
		Diff: discovery.Diff{Added: []string{"second.example.com"}},
	}
	r.applyDiscoveryResult(context.Background(), cfg, second)
	if requests != 1 {
		t.Fatalf("second discovery diff notifications = %d, want 1", requests)
	}
	history = r.store.GetHistory("second.example.com")
	if len(history) != 1 || history[0].Result != "added" {
		t.Fatalf("second discovery history = %+v, want added entry", history)
	}
}

func TestOutboundProbeFailureWritesHistoryWithoutDingTalkAlert(t *testing.T) {
	originalHeartbeat := dingTalkHeartbeatSend
	originalSender := dingTalkSend
	t.Cleanup(func() {
		dingTalkHeartbeatSend = originalHeartbeat
		dingTalkSend = originalSender
	})

	heartbeatCalls := 0
	alertCalls := 0
	dingTalkHeartbeatSend = func(context.Context, string, string, string, string) error {
		heartbeatCalls++
		return errors.New("heartbeat timeout")
	}
	dingTalkSend = func(context.Context, string, string, notify.CertAlert) error {
		alertCalls++
		return nil
	}

	const domain = "example.com"
	statusStore := store.New(15, "")
	statusStore.Configure(15, "", []string{domain})
	r := &runner{store: statusStore}
	cfg := &config.Config{
		CheckTZ: "Asia/Shanghai", DingTalkWebhook: "https://dingtalk.invalid/robot",
	}
	r.probeOutbound(context.Background(), cfg, []config.DomainConfig{{Domain: domain}})

	status := statusStore.GetStatus()
	if status.Outbound.CertD.Up || status.Outbound.DingTalk.Up {
		t.Fatalf("outbound = %+v, want both unavailable", status.Outbound)
	}
	if status.Outbound.CertD.State != store.OutboundStateNotConfigured {
		t.Fatalf("CertD state = %q, want not_configured", status.Outbound.CertD.State)
	}
	if status.Outbound.DingTalk.State != store.OutboundStateUnavailable {
		t.Fatalf("DingTalk state = %q, want unavailable", status.Outbound.DingTalk.State)
	}
	if heartbeatCalls != 1 {
		t.Fatalf("heartbeat calls = %d, want 1", heartbeatCalls)
	}
	if alertCalls != 0 {
		t.Fatalf("DingTalk alert calls = %d, want 0 for probe failure", alertCalls)
	}
	history := statusStore.GetHistory(domain)
	probeFailures := 0
	for _, entry := range history {
		if entry.Result == "probe_failed" {
			probeFailures++
		}
	}
	if probeFailures != 1 {
		t.Fatalf("probe_failed history entries = %d, want 1; history = %+v", probeFailures, history)
	}
}

func TestOutboundNotConfiguredDoesNotWriteHistory(t *testing.T) {
	const domain = "example.com"
	statusStore := store.New(15, "")
	statusStore.Configure(15, "", []string{domain})
	r := &runner{store: statusStore}

	r.probeOutbound(
		context.Background(), &config.Config{CheckTZ: "Asia/Shanghai"},
		[]config.DomainConfig{{Domain: domain}})

	status := statusStore.GetStatus()
	if status.Outbound.CertD.State != store.OutboundStateNotConfigured ||
		status.Outbound.CertD.Message != "证书管理平台未配置" {
		t.Fatalf("证书管理平台 outbound = %+v, want explicit not configured", status.Outbound.CertD)
	}
	if status.Outbound.DingTalk.State != store.OutboundStateNotConfigured ||
		status.Outbound.DingTalk.Message != "未配置" {
		t.Fatalf("DingTalk outbound = %+v, want explicit not configured", status.Outbound.DingTalk)
	}
	if history := statusStore.GetHistory(domain); len(history) != 0 {
		t.Fatalf("not configured wrote history: %+v", history)
	}
}

func TestTraefikTLSProbeFiveStates(t *testing.T) {
	const domain = "managed.example.com"
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(tlsServer.Close)
	servedFingerprint := certificateFingerprint(tlsServer.Certificate())

	newRunner := func(fingerprint string) *runner {
		statusStore := store.New(15, "")
		statusStore.Configure(15, "", []string{domain})
		statusStore.UpdateCertificate(domain, &store.CertStatus{
			Domain:            domain,
			FingerprintSHA256: fingerprint,
		})
		return &runner{store: statusStore}
	}
	probeServer := func(ctx context.Context, _ string, timeout time.Duration) (string, error) {
		return probeTraefikTLSAddress(
			ctx, domain, tlsServer.Listener.Addr().String(), timeout)
	}
	targets := []config.DomainConfig{{Domain: domain}}

	t.Run("match", func(t *testing.T) {
		r := newRunner(servedFingerprint)
		r.probeTraefikOutboundWith(
			context.Background(), targets, time.Second, 2*time.Second, probeServer)
		target := r.store.GetStatus().Outbound.Traefik
		if !target.Up || target.State != store.OutboundStateOK ||
			target.Matched != 1 || target.Total != 1 ||
			len(target.Domains) != 1 || !target.Domains[0].Match ||
			normalizeFingerprint(target.Domains[0].ServedFP) != servedFingerprint {
			t.Fatalf("traefik match status = %+v", target)
		}
	})

	t.Run("mismatch", func(t *testing.T) {
		r := newRunner(strings.Repeat("0", 64))
		r.probeTraefikOutboundWith(
			context.Background(), targets, time.Second, 2*time.Second, probeServer)
		target := r.store.GetStatus().Outbound.Traefik
		if target.Up || target.State != store.OutboundStateUnavailable ||
			target.Matched != 0 || target.Total != 1 ||
			len(target.Domains) != 1 || target.Domains[0].Match ||
			normalizeFingerprint(target.Domains[0].ServedFP) != servedFingerprint {
			t.Fatalf("traefik mismatch status = %+v", target)
		}
	})

	t.Run("fingerprint pending", func(t *testing.T) {
		statusStore := store.New(15, "")
		statusStore.Configure(15, "", []string{domain})
		r := &runner{store: statusStore}
		probeCalled := false
		r.probeTraefikOutboundWith(
			context.Background(), targets, time.Second, 2*time.Second,
			func(context.Context, string, time.Duration) (string, error) {
				probeCalled = true
				return servedFingerprint, nil
			})
		target := r.store.GetStatus().Outbound.Traefik
		if probeCalled || target.Up || target.State != store.OutboundStatePending ||
			target.Message != "指纹待就绪，检查完成后可探测" ||
			target.Matched != 0 || target.Total != 1 ||
			len(target.Domains) != 1 || target.Domains[0].Error != "证书指纹待就绪" {
			t.Fatalf("traefik pending status = %+v, probeCalled=%v", target, probeCalled)
		}
	})

	t.Run("dial failure", func(t *testing.T) {
		closedServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		address := closedServer.Listener.Addr().String()
		closedServer.Close()
		r := newRunner(servedFingerprint)
		r.probeTraefikOutboundWith(
			context.Background(), targets, 100*time.Millisecond, time.Second,
			func(ctx context.Context, _ string, timeout time.Duration) (string, error) {
				return probeTraefikTLSAddress(ctx, domain, address, timeout)
			})
		target := r.store.GetStatus().Outbound.Traefik
		if target.Up || target.State != store.OutboundStateUnavailable ||
			target.Matched != 0 || target.Total != 1 ||
			len(target.Domains) != 1 || target.Domains[0].Error == "" {
			t.Fatalf("traefik dial failure status = %+v", target)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		accepted := make(chan net.Conn, 1)
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr == nil {
				accepted <- conn
			}
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			select {
			case conn := <-accepted:
				_ = conn.Close()
			default:
			}
		})
		r := newRunner(servedFingerprint)
		r.probeTraefikOutboundWith(
			context.Background(), targets, 40*time.Millisecond, time.Second,
			func(ctx context.Context, _ string, timeout time.Duration) (string, error) {
				return probeTraefikTLSAddress(ctx, domain, listener.Addr().String(), timeout)
			})
		target := r.store.GetStatus().Outbound.Traefik
		if target.Up || target.State != store.OutboundStateUnavailable ||
			target.Matched != 0 || target.Total != 1 ||
			len(target.Domains) != 1 || target.Domains[0].Error != "TLS 探测超时" {
			t.Fatalf("traefik timeout status = %+v", target)
		}
	})

	t.Run("no domains", func(t *testing.T) {
		r := &runner{store: store.New(15, "")}
		r.probeTraefikOutboundWith(
			context.Background(), nil, time.Second, time.Second, probeServer)
		target := r.store.GetStatus().Outbound.Traefik
		if target.Up || target.State != store.OutboundStateNotConfigured ||
			target.Matched != 0 || target.Total != 0 || len(target.Domains) != 0 {
			t.Fatalf("traefik no-domain status = %+v", target)
		}
	})

	t.Run("current managed targets only", func(t *testing.T) {
		statusStore := store.New(15, "")
		statusStore.Configure(15, "", []string{domain, "unmanaged.example.com"})
		statusStore.UpdateCertificate(domain, &store.CertStatus{
			Domain: domain, FingerprintSHA256: servedFingerprint,
		})
		statusStore.UpdateCertificate("unmanaged.example.com", &store.CertStatus{
			Domain: "unmanaged.example.com", FingerprintSHA256: servedFingerprint,
		})
		r := &runner{store: statusStore}
		calls := []string{}
		r.probeTraefikOutboundWith(
			context.Background(), targets, time.Second, 2*time.Second,
			func(ctx context.Context, probedDomain string, timeout time.Duration) (string, error) {
				calls = append(calls, probedDomain)
				return probeTraefikTLSAddress(
					ctx, probedDomain, tlsServer.Listener.Addr().String(), timeout)
			})
		target := r.store.GetStatus().Outbound.Traefik
		if !reflect.DeepEqual(calls, []string{domain}) ||
			target.Total != 1 || len(target.Domains) != 1 ||
			target.Domains[0].Domain != domain {
			t.Fatalf("probed domains = %v, traefik status = %+v", calls, target)
		}
	})
}

func TestProbeMuSerializesAndReportsBusy(t *testing.T) {
	r := &runner{store: store.New(15, "")}
	r.probeMu.Lock()
	cycleDone := make(chan struct{})
	go func() {
		r.probeOutboundCycle(context.Background(), &config.Config{}, nil)
		close(cycleDone)
	}()

	select {
	case <-cycleDone:
		t.Fatal("probeOutboundCycle did not wait for probeMu")
	case <-time.After(30 * time.Millisecond):
	}
	if _, err := r.probeNow(context.Background()); !errors.Is(err, server.ErrProbeBusy) {
		t.Fatalf("probeNow while locked error = %v, want ErrProbeBusy", err)
	}
	r.probeMu.Unlock()
	select {
	case <-cycleDone:
	case <-time.After(time.Second):
		t.Fatal("probeOutboundCycle did not resume after unlock")
	}
}

func TestOutboundHistoryOnlyRecordsStateTransitions(t *testing.T) {
	const domain = "example.com"
	statusStore := store.New(15, "")
	statusStore.Configure(15, "", []string{domain})
	r := &runner{store: statusStore}
	targets := []config.DomainConfig{{Domain: domain}}

	r.applyOutboundProbeResult(
		"certd", store.OutboundStateUnavailable, false, "timeout", time.Millisecond, targets)
	r.applyOutboundProbeResult(
		"certd", store.OutboundStateUnavailable, false, "still timeout", time.Millisecond, targets)
	history := statusStore.GetHistory(domain)
	if len(history) != 1 || history[0].Result != "probe_failed" {
		t.Fatalf("history after persistent failure = %+v, want one probe_failed", history)
	}

	r.applyOutboundProbeResult(
		"certd", store.OutboundStateOK, true, "connected", time.Millisecond, targets)
	r.applyOutboundProbeResult(
		"certd", store.OutboundStateOK, true, "connected again", time.Millisecond, targets)
	history = statusStore.GetHistory(domain)
	if len(history) != 2 {
		t.Fatalf("history after recovery = %+v, want failure and recovery only", history)
	}
	if history[0].Result != "probe_recovered" || history[1].Result != "probe_failed" {
		t.Fatalf("history = %+v, want recovery then failure", history)
	}
}

func TestReconcileDoesNotProbeOutbound(t *testing.T) {
	originalHeartbeat := dingTalkHeartbeatSend
	t.Cleanup(func() { dingTalkHeartbeatSend = originalHeartbeat })
	heartbeatCalls := 0
	dingTalkHeartbeatSend = func(context.Context, string, string, string, string) error {
		heartbeatCalls++
		return nil
	}

	r := &runner{store: store.New(15, "")}
	cfg := &config.Config{
		CheckTZ: "Asia/Shanghai", DingTalkWebhook: "https://dingtalk.invalid/robot",
	}
	r.reconcile(context.Background(), cfg, "", true, nil, &cycleTimings{})
	if heartbeatCalls != 0 {
		t.Fatalf("manual reconcile heartbeat calls = %d, want 0", heartbeatCalls)
	}
}

func TestScheduledWaitRecomputesAfterConfigChange(t *testing.T) {
	originalInterval := schedulerConfigPollInterval
	schedulerConfigPollInterval = 5 * time.Millisecond
	t.Cleanup(func() { schedulerConfigPollInterval = originalInterval })

	path := filepath.Join(t.TempDir(), "config.yaml")
	writeSchedulerConfig(t, path, 3, time.Now().Add(-time.Minute))
	loader, err := config.NewLoader(path)
	if err != nil {
		t.Fatalf("NewLoader() error = %v", err)
	}
	before := scheduledCheckTime(loader.Current())

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan scheduleWakeReason, 1)
	errs := make(chan error, 1)
	go func() {
		reason, waitErr := waitForScheduledCheck(ctx, loader, time.Hour)
		result <- reason
		errs <- waitErr
	}()

	select {
	case reason := <-result:
		t.Fatalf("wait returned %v before config changed", reason)
	case <-time.After(20 * time.Millisecond):
	}

	writeSchedulerConfig(t, path, 4, time.Now().Add(time.Second))
	select {
	case reason := <-result:
		if err := <-errs; err != nil {
			t.Fatalf("waitForScheduledCheck() error = %v", err)
		}
		if reason != scheduleWakeConfigChanged {
			t.Fatalf("wake reason = %v, want config changed", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("waitForScheduledCheck() did not detect config mtime change")
	}

	cfg, changed, err := loader.Reload()
	if err != nil {
		t.Fatalf("Reload() error = %v", err)
	}
	if !changed || cfg.CheckHour != 4 {
		t.Fatalf("Reload() changed=%v checkHour=%d, want changed checkHour 4",
			changed, cfg.CheckHour)
	}
	after := scheduledCheckTime(cfg)
	if after.Hour() != 4 || before.Equal(after) {
		t.Fatalf("next check before=%s after=%s, want recomputed hour 4",
			before.Format(time.RFC3339), after.Format(time.RFC3339))
	}
}

func TestScheduledWaitWithoutConfigChangeUsesOriginalDeadline(t *testing.T) {
	originalInterval := schedulerConfigPollInterval
	schedulerConfigPollInterval = 5 * time.Millisecond
	t.Cleanup(func() { schedulerConfigPollInterval = originalInterval })

	path := filepath.Join(t.TempDir(), "config.yaml")
	writeSchedulerConfig(t, path, 3, time.Now().Add(-time.Minute))
	loader, err := config.NewLoader(path)
	if err != nil {
		t.Fatalf("NewLoader() error = %v", err)
	}

	reason, err := waitForScheduledCheck(context.Background(), loader, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("waitForScheduledCheck() error = %v", err)
	}
	if reason != scheduleWakeDue {
		t.Fatalf("wake reason = %v, want due", reason)
	}
	changed, err := loader.HasChanged()
	if err != nil {
		t.Fatalf("HasChanged() error = %v", err)
	}
	if changed {
		t.Fatal("HasChanged() = true without a config update")
	}
	if got := loader.Current().CheckHour; got != 3 {
		t.Fatalf("checkHour = %d, want original 3", got)
	}
}

func TestScheduledWaitExitsOnContextCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeSchedulerConfig(t, path, 3, time.Now().Add(-time.Minute))
	loader, err := config.NewLoader(path)
	if err != nil {
		t.Fatalf("NewLoader() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	reason, err := waitForScheduledCheck(ctx, loader, time.Hour)
	if err != nil {
		t.Fatalf("waitForScheduledCheck() error = %v", err)
	}
	if reason != scheduleWakeCanceled {
		t.Fatalf("wake reason = %v, want canceled", reason)
	}
}

func TestCertDPoolCachesCAFileByPathModTimeAndSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	modTime := time.Now().Add(-time.Minute).Truncate(time.Second)
	if err := os.WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("set CA mtime: %v", err)
	}

	pool := &certdPool{}
	first, err := pool.loadCACertLocked(path)
	if err != nil || string(first) != "one" {
		t.Fatalf("first CA load = %q/%v, want one", first, err)
	}

	if err := os.WriteFile(path, []byte("two"), 0o600); err != nil {
		t.Fatalf("rewrite CA file: %v", err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("restore CA mtime: %v", err)
	}
	cached, err := pool.loadCACertLocked(path)
	if err != nil || string(cached) != "one" {
		t.Fatalf("same-stat CA load = %q/%v, want cached one", cached, err)
	}

	if err := os.Chtimes(path, modTime.Add(time.Second), modTime.Add(time.Second)); err != nil {
		t.Fatalf("advance CA mtime: %v", err)
	}
	refreshed, err := pool.loadCACertLocked(path)
	if err != nil || string(refreshed) != "two" {
		t.Fatalf("mtime-changed CA load = %q/%v, want two", refreshed, err)
	}

	if err := os.WriteFile(path, []byte("three"), 0o600); err != nil {
		t.Fatalf("resize CA file: %v", err)
	}
	if err := os.Chtimes(path, modTime.Add(time.Second), modTime.Add(time.Second)); err != nil {
		t.Fatalf("restore advanced CA mtime: %v", err)
	}
	resized, err := pool.loadCACertLocked(path)
	if err != nil || string(resized) != "three" {
		t.Fatalf("size-changed CA load = %q/%v, want three", resized, err)
	}
}

func writeSchedulerConfig(t *testing.T, path string, hour int, modTime time.Time) {
	t.Helper()
	content := fmt.Sprintf(`
checkHour: %d
checkTZ: Asia/Shanghai
renewDays: 15
verifyWait: 30
port: 8080
deployType: k3s
cacheDir: /tmp/certd-scheduler-test
domains:
  - domain: example.com
    secretName: example-tls
    secretNamespace: default
discovery:
  mode: manual
`, hour)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write scheduler config: %v", err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("set scheduler config mtime: %v", err)
	}
}

func testSelfSignedPEM(t *testing.T, domain string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: domain, Organization: []string{"Example Organization"},
		},
		DNSNames:              []string{domain},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
