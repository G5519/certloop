package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/G5519/certloop/internal/certd"
	"github.com/G5519/certloop/internal/checker"
	"github.com/G5519/certloop/internal/config"
	"github.com/G5519/certloop/internal/discovery"
	"github.com/G5519/certloop/internal/k8s"
	"github.com/G5519/certloop/internal/notify"
	"github.com/G5519/certloop/internal/server"
	"github.com/G5519/certloop/internal/store"
	"github.com/G5519/certloop/internal/util"
)

var version = "dev"

var (
	errBusy               = errors.New("reconciliation already in progress")
	errRBACDenied         = errors.New("rbac_denied")
	dingTalkSend          = notify.SendDingTalk
	dingTalkHeartbeatSend = notify.SendDingTalkMarkdown

	schedulerConfigPollInterval = 45 * time.Second
)

type runner struct {
	ctx                      context.Context
	loader                   *config.Loader
	store                    *store.Store
	cluster                  *k8s.Manager
	verifySecretReader       secretPEMReader
	version                  string
	mu                       sync.Mutex
	probeMu                  sync.Mutex
	clients                  certdPool
	lastAuto                 []config.DomainConfig
	lastDiscoveryAt          string
	discoveryDiffInitialized bool
	outboundStates           outboundProbeStates
}

type outboundProbeStates struct {
	CertD    string
	DingTalk string
	Traefik  string
}

type cycleTimings struct {
	discovery time.Duration
	check     time.Duration
	fetch     time.Duration
	update    time.Duration
	verify    time.Duration
}

func (timings cycleTimings) phaseDurations() store.PhaseDurations {
	return store.PhaseDurations{
		Discovery: timings.discovery.Milliseconds(),
		Check:     timings.check.Milliseconds(),
		Fetch:     timings.fetch.Milliseconds(),
		Update:    timings.update.Milliseconds(),
		Verify:    timings.verify.Milliseconds(),
	}
}

type certdPool struct {
	mu        sync.Mutex
	key       string
	client    *certd.Client
	caPath    string
	caModTime time.Time
	caSize    int64
	caData    []byte
}

type secretPEMReader interface {
	GetSecretPEM(ctx context.Context, name, namespace string) (string, error)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	_ = util.SetupLogger()
	log := slog.With("app", "certloop")
	log.Info("CertD certificate sync starting", "version", version)

	loader, err := config.NewLoader(os.Getenv("CONFIG_FILE"))
	if err != nil {
		log.Error("load config failed", "error", err)
		os.Exit(1)
	}
	cfg := loader.Current()
	statusStore := store.New(cfg.RenewDays, cfg.CacheDir)
	statusStore.Configure(cfg.RenewDays, cfg.CacheDir, domainNames(cfg.Domains))
	statusStore.ConfigureRuntime(version, runtimeConfigSummary(cfg))
	server.PruneDomainMetrics(domainNames(cfg.Domains))

	cluster := connectCluster(cfg)
	r := &runner{
		ctx: ctx, loader: loader, store: statusStore, cluster: cluster, version: version,
	}

	log.Info("configuration loaded",
		"file", cfg.ConfigFile,
		"domains", len(cfg.Domains),
		"renewDays", cfg.RenewDays,
		"verifyWait", cfg.VerifyWait,
		"deployType", cfg.DeployType,
		"discoveryMode", cfg.Discovery.Mode,
		"certdConfigured", cfg.CertDConfigured(),
	)
	if !cfg.CertDConfigured() {
		log.Warn("CertD credentials are incomplete; running in check-only mode")
	}

	go r.initialCycle(ctx)
	go schedulerLoop(ctx, r)

	handler := &server.Handler{
		Store: statusStore, Version: version,
		RenewFunc: r.startManual, DiscoverFunc: r.dryRunDiscovery,
		VerifyFunc: r.verifyDomain, ProbeFunc: r.probeNow,
	}
	srv := server.NewServer(fmt.Sprintf(":%d", cfg.Port), handler)
	log.Info("HTTP API listening", "addr", srv.Addr)
	log.Info("endpoints", "health", "GET /health", "status", "GET /status",
		"metrics", "GET /metrics", "ui", "GET /ui",
		"renew", "POST /renew?domain=",
		"discover", "POST /discover", "verify", "GET /verify?domain=",
		"probe", "POST /probe")
	if err := server.ListenAndServe(ctx, srv); err != nil {
		log.Error("HTTP server failed", "error", err)
		os.Exit(1)
	}
	log.Info("certloop stopped")
}

func connectCluster(cfg *config.Config) *k8s.Manager {
	var (
		mgr  *k8s.Manager
		info *k8s.ClusterInfo
		err  error
	)
	if cfg.Kubeconfig != "" {
		mgr, info, err = k8s.NewManager(cfg.Kubeconfig)
	} else {
		mgr, info, err = k8s.NewInClusterManager()
	}
	if err != nil {
		slog.Warn("Kubernetes unavailable; renewal updates are disabled", "error", err)
		return nil
	}
	slog.Info("Kubernetes connected", "name", info.Name, "server", info.Server)
	return mgr
}

func (r *runner) startManual(domain string) error {
	if !r.mu.TryLock() {
		return errBusy
	}
	cfg := r.reloadConfig()
	targets := mergeTargets(cfg.Domains, r.lastAuto)
	if domain != "" && findDomain(targets, domain) == nil {
		r.mu.Unlock()
		return fmt.Errorf("domain %q is not configured", domain)
	}
	go func() {
		defer r.mu.Unlock()
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("manual reconciliation panicked", "panic", recovered)
			}
		}()
		startedAt := time.Now()
		timings := &cycleTimings{}
		defer func() {
			r.store.SetCycleTiming(time.Since(startedAt), timings.phaseDurations())
		}()
		r.reconcile(r.ctx, cfg, domain, true, targets, timings)
	}()
	return nil
}

func (r *runner) reloadConfig() *config.Config {
	current := r.loader.Current()
	cfg, changed, err := r.loader.Reload()
	if err != nil {
		slog.Error("config reload failed; keeping last valid configuration", "error", err)
		return current
	}
	if cfg == nil {
		return current
	}
	if changed {
		slog.Info("configuration reloaded", "file", cfg.ConfigFile, "domains", len(cfg.Domains))
		r.store.ConfigureRuntime(r.version, runtimeConfigSummary(cfg))
	}
	return cfg
}

func (r *runner) prepareTargets(ctx context.Context, cfg *config.Config) []config.DomainConfig {
	var client *certd.Client
	if cfg.Discovery.Mode == "auto" {
		var err error
		client, err = r.clients.get(cfg)
		if err != nil {
			slog.Error("CertD client unavailable for discovery", "error", err)
		}
	}

	result, err := discovery.Run(ctx, cfg, r.cluster, client, r.lastAuto)
	if err != nil {
		return r.handleDiscoveryFailure(cfg, result, err)
	}
	r.lastAuto = automaticTargets(result.AcceptedAutomatic)
	r.lastDiscoveryAt = result.Summary.DiscoveredAt
	r.applyDiscoveryResult(ctx, cfg, result)
	return result.Managed
}

func (r *runner) handleDiscoveryFailure(cfg *config.Config, result *discovery.Result,
	cause error) []config.DomainConfig {
	slog.Error("certificate discovery failed; keeping previous discovered targets", "error", cause)
	targets := mergeTargets(cfg.Domains, r.lastAuto)
	targets = withDiscoveredAt(targets, r.lastDiscoveryAt)
	r.store.ConfigureEntries(cfg.RenewDays, cfg.CacheDir, storeTargets(targets))
	status := store.DiscoveryStatus{
		Mode: cfg.Discovery.Mode, Managed: len(targets),
		DiscoveredAt: r.lastDiscoveryAt, Degraded: true, Error: util.Truncate(cause.Error(), 240),
	}
	if result != nil {
		status.Candidates = result.Summary.Candidates
		status.Excluded = result.Summary.Excluded
		status.Undetermined = result.Summary.Undetermined
		status.ExcludedCandidates = excludedDiscoveryDetails(result.Excluded)
		status.UndeterminedCandidates = undeterminedDiscoveryDetails(result.Undetermined)
		if result.Summary.Error != "" {
			status.Error = util.Truncate(cause.Error()+"；"+result.Summary.Error, 240)
		}
	}
	r.store.SetDiscovery(status)
	server.PruneDomainMetrics(domainNames(targets))
	return targets
}

func (r *runner) applyDiscoveryResult(ctx context.Context, cfg *config.Config,
	result *discovery.Result) {
	shouldNotify := r.discoveryDiffInitialized
	r.discoveryDiffInitialized = true
	for _, domain := range result.Diff.Removed {
		r.store.AddHistory(domain, "discovery", "removed", "自动发现候选已移除")
		r.store.AddDiscoveryHistory(domain, "removed", "自动发现候选已移除")
	}
	server.PruneDomainMetrics(domainNames(result.Managed))
	r.store.ConfigureEntries(cfg.RenewDays, cfg.CacheDir, storeTargets(result.Managed))
	for _, domain := range result.Diff.Added {
		r.store.AddHistory(domain, "discovery", "added", "自动发现候选已纳管")
		r.store.AddDiscoveryHistory(domain, "added", "自动发现候选已纳管")
	}
	r.store.SetDiscovery(store.DiscoveryStatus{
		Mode: result.Summary.Mode, Candidates: result.Summary.Candidates,
		Managed: result.Summary.Managed, Excluded: result.Summary.Excluded,
		Undetermined:           result.Summary.Undetermined,
		ExcludedCandidates:     excludedDiscoveryDetails(result.Excluded),
		UndeterminedCandidates: undeterminedDiscoveryDetails(result.Undetermined),
		DiscoveredAt:           result.Summary.DiscoveredAt,
		Degraded:               result.Summary.Degraded, Error: result.Summary.Error,
	})
	if shouldNotify && cfg.Discovery.NotifyDiscoveryDiff() &&
		(len(result.Diff.Added) > 0 || len(result.Diff.Removed) > 0) {
		detail := discoveryDiffDetail(result.Diff)
		sendNotification(ctx, cfg, "自动发现", "discovery_diff", detail, 0)
	}
}

func excludedDiscoveryDetails(
	candidates []discovery.ExcludedCandidate,
) []store.DiscoveryCandidateDetail {
	details := make([]store.DiscoveryCandidateDetail, len(candidates))
	for i, candidate := range candidates {
		details[i] = store.DiscoveryCandidateDetail{
			Domain: candidate.Domain, SecretName: candidate.SecretName,
			SecretNamespace: candidate.SecretNamespace, Source: candidate.Source,
			Reason: candidate.Reason,
		}
	}
	return details
}

func undeterminedDiscoveryDetails(
	candidates []discovery.UndeterminedCandidate,
) []store.DiscoveryCandidateDetail {
	details := make([]store.DiscoveryCandidateDetail, len(candidates))
	for i, candidate := range candidates {
		details[i] = store.DiscoveryCandidateDetail{
			Domain: candidate.Domain, SecretName: candidate.SecretName,
			SecretNamespace: candidate.SecretNamespace, Source: candidate.Source,
			Reason: candidate.Reason,
		}
	}
	return details
}

func (r *runner) dryRunDiscovery(ctx context.Context) (interface{}, error) {
	if !r.mu.TryLock() {
		return nil, errBusy
	}
	defer r.mu.Unlock()

	cfg := r.reloadConfig()
	var client *certd.Client
	if cfg.Discovery.Mode == "auto" {
		var err error
		client, err = r.clients.get(cfg)
		if err != nil {
			slog.Warn("CertD client unavailable for discovery dry-run", "error", err)
		}
	}
	return discovery.Run(ctx, cfg, r.cluster, client, r.lastAuto)
}

func mergeTargets(explicit, automatic []config.DomainConfig) []config.DomainConfig {
	result := make([]config.DomainConfig, 0, len(explicit)+len(automatic))
	seen := make(map[string]struct{}, len(explicit))
	for _, target := range explicit {
		if _, exists := seen[target.Domain]; exists {
			continue
		}
		if target.Source == "" {
			target.Source = discovery.SourceManual
		}
		result = append(result, target)
		seen[target.Domain] = struct{}{}
	}
	for _, target := range automatic {
		if _, exists := seen[target.Domain]; exists {
			continue
		}
		result = append(result, target)
		seen[target.Domain] = struct{}{}
	}
	return result
}

func automaticTargets(targets []config.DomainConfig) []config.DomainConfig {
	result := make([]config.DomainConfig, 0)
	for _, target := range targets {
		if strings.HasPrefix(target.Source, "auto:") {
			result = append(result, target)
		}
	}
	return result
}

func withDiscoveredAt(targets []config.DomainConfig, discoveredAt string) []config.DomainConfig {
	for i := range targets {
		if targets[i].DiscoveredAt == "" {
			targets[i].DiscoveredAt = discoveredAt
		}
	}
	return targets
}

func storeTargets(targets []config.DomainConfig) []store.Target {
	result := make([]store.Target, len(targets))
	for i, target := range targets {
		result[i] = store.Target{
			Domain: target.Domain, Source: target.Source,
			SecretName: target.SecretName, SecretNamespace: target.SecretNamespace,
			DiscoveredAt: target.DiscoveredAt,
		}
	}
	return result
}

func discoveryDiffDetail(diff discovery.Diff) string {
	detail := "自动发现纳管集合发生变化"
	if len(diff.Added) > 0 {
		detail += "\n- 新增: " + strings.Join(diff.Added, ", ")
	}
	if len(diff.Removed) > 0 {
		detail += "\n- 移除: " + strings.Join(diff.Removed, ", ")
	}
	return detail
}

func (r *runner) initialCycle(ctx context.Context) {
	r.runScheduled(ctx)
}

func schedulerLoop(ctx context.Context, r *runner) {
	for {
		cfg := r.loader.Current()
		next := scheduledCheckTime(cfg)
		r.store.SetNextCheck(next)
		slog.Info("next scheduled check", "time", next.Format(time.RFC3339), "timezone", cfg.CheckTZ)

		reason, err := waitForScheduledCheck(ctx, r.loader, time.Until(next))
		if err != nil {
			slog.Error("checking config mtime for schedule failed", "error", err)
			if !sleepSchedulerRetry(ctx) {
				return
			}
			continue
		}
		switch reason {
		case scheduleWakeCanceled:
			return
		case scheduleWakeConfigChanged:
			previous := cfg
			cfg = r.reloadConfig()
			if cfg == nil {
				continue
			}
			if cfg.CheckHour != previous.CheckHour || cfg.CheckTZ != previous.CheckTZ {
				next = scheduledCheckTime(cfg)
				r.store.SetNextCheck(next)
				slog.Info("下次检查时间已因配置变更重排",
					"time", next.Format(time.RFC3339),
					"checkHour", cfg.CheckHour,
					"timezone", cfg.CheckTZ)
			}
			// 配置变化只重排时间；再次进入等待，不提前触发对账。
			continue
		case scheduleWakeDue:
			r.runScheduled(ctx)
		}
	}
}

type scheduleWakeReason int

const (
	scheduleWakeDue scheduleWakeReason = iota
	scheduleWakeConfigChanged
	scheduleWakeCanceled
)

func waitForScheduledCheck(
	ctx context.Context, loader *config.Loader, duration time.Duration,
) (scheduleWakeReason, error) {
	if duration <= 0 {
		return scheduleWakeDue, nil
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	ticker := time.NewTicker(schedulerConfigPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return scheduleWakeCanceled, nil
		case <-timer.C:
			return scheduleWakeDue, nil
		case <-ticker.C:
			changed, err := loader.HasChanged()
			if err != nil {
				return scheduleWakeCanceled, err
			}
			if changed {
				return scheduleWakeConfigChanged, nil
			}
		}
	}
}

func sleepSchedulerRetry(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(schedulerConfigPollInterval):
		return true
	}
}

func scheduledCheckTime(cfg *config.Config) time.Time {
	loc, err := time.LoadLocation(cfg.CheckTZ)
	if err != nil {
		slog.Error("invalid timezone after validation; falling back to UTC",
			"timezone", cfg.CheckTZ, "error", err)
		loc = time.UTC
	}
	return nextCheckTime(cfg.CheckHour, loc)
}

func (r *runner) runScheduled(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	startedAt := time.Now()
	timings := &cycleTimings{}
	defer func() {
		r.store.SetCycleTiming(time.Since(startedAt), timings.phaseDurations())
	}()
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Error("scheduled reconciliation panicked", "panic", recovered)
		}
	}()
	if ctx.Err() != nil {
		return
	}
	cfg := r.reloadConfig()
	discoveryStartedAt := time.Now()
	targets := r.prepareTargets(ctx, cfg)
	timings.discovery += time.Since(discoveryStartedAt)
	r.reconcile(ctx, cfg, "", false, targets, timings)
	if ctx.Err() == nil {
		// 证书检查已写入最新指纹后再探测边缘 TLS，避免冷启动空窗。
		r.probeOutboundCycle(ctx, cfg, targets)
	}
}

func (r *runner) reconcile(ctx context.Context, cfg *config.Config, domain string, force bool,
	targets []config.DomainConfig, timings *cycleTimings) {
	if timings == nil {
		timings = &cycleTimings{}
	}
	if len(targets) == 0 {
		targets = mergeTargets(cfg.Domains, r.lastAuto)
	}
	if domain != "" {
		if target := findDomain(targets, domain); target != nil {
			r.runDomain(ctx, cfg, *target, force, timings)
		}
		return
	}
	for i, target := range targets {
		if ctx.Err() != nil {
			return
		}
		if err := r.runDomain(ctx, cfg, target, force, timings); err != nil {
			slog.Error("domain reconciliation failed", "domain", target.Domain, "error", err)
		}
		if i < len(targets)-1 && !waitJitter(ctx) {
			return
		}
	}
}

func (r *runner) runDomain(
	ctx context.Context, cfg *config.Config, domain config.DomainConfig,
	force bool, timings *cycleTimings,
) error {
	log := slog.With("domain", domain.Domain)
	var reader secretPEMReader
	if r.cluster != nil {
		reader = r.cluster
	}
	checkStartedAt := time.Now()
	certStatus, proceed, err := phaseCheck(ctx, r.store, cfg, domain, reader, force)
	timings.check += time.Since(checkStartedAt)
	if err != nil {
		log.Error("certificate check failed", "error", err)
		return err
	}
	if !proceed {
		return nil
	}
	renewalStartedAt := time.Now()
	if !force && certStatus != nil {
		sendNotification(ctx, cfg, domain.Domain, "expiring",
			fmt.Sprintf("证书仅剩 %d 天，自动触发续期", certStatus.DaysRemaining),
			certStatus.DaysRemaining)
	}
	if r.cluster == nil {
		err := fmt.Errorf("Kubernetes is unavailable")
		renewalDuration := time.Since(renewalStartedAt)
		r.store.UpdateError(domain.Domain, err.Error())
		r.store.AddHistoryWithDuration(
			domain.Domain, "renew", "failed", err.Error(), renewalDuration)
		r.store.MarkRenewalWithDuration(domain.Domain, false, err.Error(), renewalDuration)
		server.RecordRenewal(domain.Domain, false)
		sendNotification(ctx, cfg, domain.Domain, "renew_failed", err.Error(), daysOf(certStatus))
		return err
	}

	client, err := r.clients.get(cfg)
	if err != nil {
		r.recordFailureWithDuration(
			ctx, cfg, domain.Domain, "证书管理平台连接异常", err, daysOf(certStatus),
			time.Since(renewalStartedAt))
		return err
	}
	fetchStartedAt := time.Now()
	crtPEM, keyPEM, err := phaseFetch(ctx, r.store, domain.Domain, client)
	timings.fetch += time.Since(fetchStartedAt)
	if err != nil {
		r.recordFailureWithDuration(
			ctx, cfg, domain.Domain, fetchFailureStage(err), err, daysOf(certStatus),
			time.Since(renewalStartedAt))
		return err
	}
	if err := checker.ValidateCertificateForDomain(
		[]byte(crtPEM), []byte(keyPEM), domain.Domain); err != nil {
		r.recordFailureWithDuration(
			ctx, cfg, domain.Domain, "证书校验失败", err, daysOf(certStatus),
			time.Since(renewalStartedAt))
		return err
	}

	oldFP := ""
	if certStatus != nil {
		oldFP = certStatus.FingerprintSHA256
	}
	newFP, err := checker.ComputeFingerprintSHA256(crtPEM)
	if err != nil {
		r.recordFailureWithDuration(
			ctx, cfg, domain.Domain, "验证失败", err, daysOf(certStatus),
			time.Since(renewalStartedAt))
		return err
	}
	if oldFP != "" && oldFP == newFP {
		detail := "证书管理平台返回证书与在役证书一致，无需更新"
		renewalDuration := time.Since(renewalStartedAt)
		slog.Info("certificate unchanged; renewal skipped", "domain", domain.Domain,
			"fingerprint", shortFP(newFP))
		r.store.AddHistoryWithDuration(domain.Domain, "renew", "skip", detail, renewalDuration)
		r.store.MarkRenewalWithDuration(domain.Domain, true, detail, renewalDuration)
		server.RecordRenewal(domain.Domain, true)
		return nil
	}

	updateStartedAt := time.Now()
	if err := phaseUpdate(ctx, cfg, domain, r.cluster, crtPEM, keyPEM); err != nil {
		timings.update += time.Since(updateStartedAt)
		r.recordFailureWithDuration(
			ctx, cfg, domain.Domain, "K8s 更新失败", err, daysOf(certStatus),
			time.Since(renewalStartedAt))
		return err
	}
	timings.update += time.Since(updateStartedAt)
	verifyStartedAt := time.Now()
	if err := phaseVerify(ctx, r.store, cfg, domain, r.cluster, oldFP, crtPEM); err != nil {
		timings.verify += time.Since(verifyStartedAt)
		renewalDuration := time.Since(renewalStartedAt)
		detail := "验证失败: " + util.Truncate(err.Error(), 180)
		r.store.AddHistoryWithDuration(
			domain.Domain, "renew", "failed", detail, renewalDuration)
		r.store.MarkRenewalWithDuration(domain.Domain, false, detail, renewalDuration)
		server.RecordRenewal(domain.Domain, false)
		sendNotification(ctx, cfg, domain.Domain, "renew_failed", detail, daysOf(certStatus))
		return err
	}
	timings.verify += time.Since(verifyStartedAt)

	if err := r.store.SaveCertPEM(domain.Domain, crtPEM); err != nil {
		slog.Warn("save PEM cache failed", "domain", domain.Domain, "error", err)
	}
	renewalDuration := time.Since(renewalStartedAt)
	server.RecordRenewal(domain.Domain, true)
	r.store.AddHistoryWithDuration(
		domain.Domain, "renew", "renewed", "指纹验证通过", renewalDuration)
	r.store.MarkRenewalWithDuration(
		domain.Domain, true, "证书指纹验证通过", renewalDuration)
	sendNotification(ctx, cfg, domain.Domain, "renewed", "证书已写入 Secret 并通过指纹验证", 0)
	return nil
}

func (r *runner) recordFailure(ctx context.Context, cfg *config.Config, domain, stage string, err error, days int) {
	r.recordFailureWithDuration(ctx, cfg, domain, stage, err, days, 0)
}

func (r *runner) recordFailureWithDuration(
	ctx context.Context, cfg *config.Config, domain, stage string, err error, days int,
	duration time.Duration,
) {
	detail := stage + ": " + util.Truncate(err.Error(), 200)
	slog.Error("renewal failed", "domain", domain, "stage", stage, "error", err)
	r.store.UpdateError(domain, detail)
	truncated := util.Truncate(detail, 180)
	r.store.AddHistoryWithDuration(domain, "renew", "failed", truncated, duration)
	r.store.MarkRenewalWithDuration(domain, false, truncated, duration)
	server.RecordRenewal(domain, false)
	sendNotification(ctx, cfg, domain, "renew_failed", detail, days)
}

func phaseCheck(ctx context.Context, st *store.Store, cfg *config.Config,
	target config.DomainConfig, cluster secretPEMReader, force bool) (*store.CertStatus, bool, error) {
	phaseStartedAt := time.Now()
	var (
		pemData   string
		fromCache bool
	)
	if cluster != nil {
		livePEM, err := cluster.GetSecretPEM(ctx, target.SecretName, target.SecretNamespace)
		if err == nil {
			pemData = livePEM
		} else {
			if k8s.IsForbidden(err) {
				return handleRBACDenied(
					ctx, st, cfg, target, time.Since(phaseStartedAt))
			}
			slog.Warn("read Secret failed; trying cache", "domain", target.Domain, "error", err)
			pemData, err = st.LoadCertPEM(target.Domain)
			fromCache = err == nil
			if err != nil {
				return handleCheckFailure(
					st, target.Domain, "Secret 和缓存均不可用", err, force,
					time.Since(phaseStartedAt))
			}
		}
	} else {
		var err error
		pemData, err = st.LoadCertPEM(target.Domain)
		fromCache = err == nil
		if err != nil {
			return handleCheckFailure(
				st, target.Domain, "Kubernetes 和缓存均不可用", err, force,
				time.Since(phaseStartedAt))
		}
	}

	cert, err := checker.ParseCertPEM(pemData)
	if err != nil {
		return handleCheckFailure(
			st, target.Domain, "解析证书失败", err, force,
			time.Since(phaseStartedAt))
	}
	certStatus, err := checker.BuildCertStatus(cert, target.Domain)
	if err != nil {
		st.UpdateError(target.Domain, err.Error())
		st.AddHistoryWithDuration(
			target.Domain, "check", "failed", util.Truncate(err.Error(), 160),
			time.Since(phaseStartedAt))
		server.RecordCheck(target.Domain, true)
		return nil, false, err
	}

	server.RecordCheck(target.Domain, false)
	st.UpdateCertificate(target.Domain, certStatus)
	if fromCache {
		st.SetCertificateSource(target.Domain, "cache")
	} else {
		st.SetCertificateSource(target.Domain, "live")
	}
	if !force && certStatus.DaysRemaining > cfg.RenewDays {
		st.AddHistoryWithDuration(target.Domain, "check", "skip",
			fmt.Sprintf("%d 天剩余，无需更新", certStatus.DaysRemaining),
			time.Since(phaseStartedAt))
		return certStatus, false, nil
	}
	st.AddHistoryWithDuration(target.Domain, "renew", "started",
		fmt.Sprintf("%d 天剩余，准备更新", certStatus.DaysRemaining),
		time.Since(phaseStartedAt))
	return certStatus, true, nil
}

func handleRBACDenied(ctx context.Context, st *store.Store, cfg *config.Config,
	target config.DomainConfig, duration time.Duration) (*store.CertStatus, bool, error) {
	ref := target.SecretNamespace + "/" + target.SecretName
	err := fmt.Errorf(
		"%w: 无法读取 Secret %s；将 Secret %s 加入 ClusterRole certloop-target 的 resourceNames 后重新 apply",
		errRBACDenied, ref, ref)
	detail := err.Error()
	st.UpdateError(target.Domain, detail)
	st.AddHistoryWithDuration(target.Domain, "check", "failed", detail, duration)
	st.MarkRenewal(target.Domain, false, detail)
	server.RecordCheck(target.Domain, true)
	server.RecordRenewal(target.Domain, false)
	sendNotification(ctx, cfg, target.Domain, "renew_failed", detail, 0)
	slog.Error("Secret access denied by RBAC whitelist", "domain", target.Domain,
		"secret", ref)
	return nil, false, err
}

func handleCheckFailure(
	st *store.Store, domain, stage string, cause error, force bool,
	duration time.Duration,
) (*store.CertStatus, bool, error) {
	detail := fmt.Sprintf("%s: %v", stage, cause)
	st.UpdateError(domain, detail)
	st.AddHistoryWithDuration(
		domain, "check", "failed", util.Truncate(detail, 160), duration)
	server.RecordCheck(domain, true)
	if force {
		slog.Warn("forced renewal continues after check failure", "domain", domain, "error", cause)
		return nil, true, nil
	}
	return nil, false, fmt.Errorf("%s: %w", stage, cause)
}

func phaseFetch(ctx context.Context, st *store.Store, domain string, cli *certd.Client) (string, string, error) {
	if cli == nil {
		return "", "", fmt.Errorf("证书管理平台客户端未配置")
	}
	certData, err := cli.GetCertificate(ctx, domain)
	if err != nil {
		var notFound *certd.CertNotFoundError
		if errors.As(err, &notFound) {
			st.SetCertDStatus(true, "已连接")
		} else {
			st.SetCertDStatus(false, util.Truncate(err.Error(), 160))
		}
		return "", "", err
	}
	st.SetCertDStatus(true, "已连接")
	if certData.Detail.NotAfter > 0 {
		slog.Info("new certificate received",
			"domain", domain, "notAfter", time.Unix(certData.Detail.NotAfter, 0).UTC().Format(time.RFC3339))
	}
	return certData.Crt, certData.Key, nil
}

func fetchFailureStage(err error) string {
	var notFound *certd.CertNotFoundError
	if errors.As(err, &notFound) {
		return "证书不存在"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "证书管理平台连接异常"
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) {
		return "证书管理平台连接异常"
	}
	return "证书管理平台请求失败"
}

func phaseUpdate(ctx context.Context, cfg *config.Config, target config.DomainConfig,
	cluster *k8s.Manager, crtPEM, keyPEM string) error {
	if err := cluster.UpdateTLSSecret(ctx, target.SecretName, target.SecretNamespace, crtPEM, keyPEM); err != nil {
		return fmt.Errorf("TLS Secret: %w", err)
	}
	switch target.EffectiveDeployType(cfg.DeployType) {
	case "k3s":
		name := target.EffectiveTLSStoreName()
		if name != "" {
			if err := cluster.ApplyTLSStore(ctx, name, target.SecretNamespace, target.SecretName); err != nil {
				return fmt.Errorf("TLSStore: %w", err)
			}
		}
	case "k8s":
		if target.IngressName != "" {
			if err := cluster.UpdateIngressTLS(ctx, target.IngressName, target.SecretNamespace,
				target.SecretName, target.Domain); err != nil {
				return fmt.Errorf("Ingress: %w", err)
			}
		}
	}
	return nil
}

func phaseVerify(ctx context.Context, st *store.Store, cfg *config.Config, target config.DomainConfig,
	cluster *k8s.Manager, oldFP, newPEM string) error {
	newFP, err := checker.ComputeFingerprintSHA256(newPEM)
	if err != nil {
		return fmt.Errorf("compute new fingerprint: %w", err)
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	deadline := time.NewTimer(time.Duration(cfg.VerifyWait) * time.Second)
	defer deadline.Stop()

	var lastErr error
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			detail := "验证窗口内 Secret 指纹未更新"
			if lastErr != nil {
				detail += ": " + lastErr.Error()
			}
			st.AddHistory(target.Domain, "verify", "failed", util.Truncate(detail, 180))
			st.MarkRenewal(target.Domain, false, util.Truncate(detail, 180))
			return errors.New(detail)
		case <-ticker.C:
			deployedPEM, err := cluster.GetSecretPEM(ctx, target.SecretName, target.SecretNamespace)
			if err != nil {
				lastErr = err
				slog.Warn("verify Secret read failed; retrying", "domain", target.Domain, "error", err)
				continue
			}
			deployedFP, err := checker.ComputeFingerprintSHA256(deployedPEM)
			if err != nil {
				lastErr = err
				continue
			}
			if deployedFP != newFP {
				lastErr = fmt.Errorf("deployed fingerprint %s does not match expected %s",
					shortFP(deployedFP), shortFP(newFP))
				continue
			}
			if oldFP == deployedFP {
				lastErr = fmt.Errorf("Secret fingerprint did not change")
				continue
			}
			cert, err := checker.ParseCertPEM(deployedPEM)
			if err == nil {
				if status, buildErr := checker.BuildCertStatus(cert, target.Domain); buildErr == nil {
					st.UpdateCertificate(target.Domain, status)
				}
			}
			st.SetCertificateSource(target.Domain, "live")
			return nil
		}
	}
}

func (p *certdPool) get(cfg *config.Config) (*certd.Client, error) {
	if !cfg.CertDConfigured() {
		return nil, fmt.Errorf("证书管理平台凭据未配置")
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	caCert, err := p.loadCACertLocked(cfg.CertDCACert)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(cfg.CertDAPIURL + "\x00" + cfg.CertDKeyID +
		"\x00" + cfg.CertDKeySecret + "\x00" + string(caCert)))
	key := hex.EncodeToString(sum[:])
	if p.client != nil && p.key == key {
		return p.client, nil
	}
	client, err := certd.NewClient(cfg.CertDAPIURL, cfg.CertDKeyID, cfg.CertDKeySecret, caCert)
	if err != nil {
		return nil, err
	}
	p.client = client
	p.key = key
	return client, nil
}

func (p *certdPool) loadCACertLocked(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat CERTD_CA_CERT: %w", err)
	}
	if p.caPath == path && p.caModTime.Equal(info.ModTime()) && p.caSize == info.Size() {
		return append([]byte(nil), p.caData...), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CERTD_CA_CERT: %w", err)
	}
	p.caPath = path
	p.caModTime = info.ModTime()
	p.caSize = info.Size()
	p.caData = append(p.caData[:0], data...)
	return append([]byte(nil), data...), nil
}

func loadCACert(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CERTD_CA_CERT: %w", err)
	}
	return data, nil
}

func (r *runner) probeOutbound(ctx context.Context, cfg *config.Config,
	targets []config.DomainConfig) {
	if ctx.Err() != nil {
		return
	}
	r.probeCertDOutbound(ctx, cfg, targets)
	if ctx.Err() != nil {
		return
	}
	r.probeDingTalkOutbound(ctx, cfg, targets)
	if ctx.Err() != nil {
		return
	}
	r.probeTraefikOutbound(ctx, targets)
}

func (r *runner) probeOutboundCycle(
	ctx context.Context, cfg *config.Config, targets []config.DomainConfig,
) {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	r.probeOutbound(ctx, cfg, targets)
}

func (r *runner) probeNow(ctx context.Context) (interface{}, error) {
	if !r.probeMu.TryLock() {
		return nil, server.ErrProbeBusy
	}
	defer r.probeMu.Unlock()

	cfg := r.loader.Current()
	status := r.store.GetStatus()
	targets := make([]config.DomainConfig, 0, len(status.Domains))
	for _, item := range status.Domains {
		targets = append(targets, config.DomainConfig{
			Domain:          item.Domain,
			SecretName:      item.SecretName,
			SecretNamespace: item.SecretNamespace,
			Source:          item.Source,
			DiscoveredAt:    item.DiscoveredAt,
		})
	}
	probeCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	r.probeOutbound(probeCtx, cfg, targets)
	return map[string]interface{}{
		"success":   true,
		"completed": probeCtx.Err() == nil,
		"outbound":  r.store.GetStatus().Outbound,
	}, nil
}

const (
	traefikPerDomainTimeout = 5 * time.Second
	traefikTotalTimeout     = 20 * time.Second
)

type traefikTLSProbeFunc func(ctx context.Context, domain string, timeout time.Duration) (string, error)

func (r *runner) probeTraefikOutbound(ctx context.Context, targets []config.DomainConfig) {
	r.probeTraefikOutboundWith(
		ctx, targets, traefikPerDomainTimeout, traefikTotalTimeout, probeTraefikTLSDomain)
}

func (r *runner) probeTraefikOutboundWith(
	ctx context.Context,
	targets []config.DomainConfig,
	perDomainTimeout, totalTimeout time.Duration,
	probe traefikTLSProbeFunc,
) {
	startedAt := time.Now()
	status := r.store.GetStatus()
	stored := make(map[string]string, len(status.Domains))
	for _, item := range status.Domains {
		if item.Certificate == nil {
			continue
		}
		stored[item.Domain] = normalizeFingerprint(item.Certificate.FingerprintSHA256)
	}

	domains := make([]string, 0, len(targets))
	seen := make(map[string]bool, len(targets))
	for _, target := range targets {
		domain := strings.TrimSpace(target.Domain)
		if domain == "" || seen[domain] {
			continue
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		r.applyOutboundProbeDetails(
			"traefik", store.OutboundStateNotConfigured, false,
			"未配置：无受管域名", time.Since(startedAt), nil, 0, 0, targets)
		return
	}

	totalCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	results := make([]store.OutboundDomainResult, 0, len(domains))
	matched := 0
	probed := 0
	pendingCount := 0
	trueFailure := false
	for _, domain := range domains {
		result := store.OutboundDomainResult{Domain: domain}
		expected := stored[domain]
		if expected == "" {
			pendingCount++
			result.Error = "证书指纹待就绪"
			results = append(results, result)
			continue
		}
		if totalCtx.Err() != nil {
			result.Error = "总探测超时"
			results = append(results, result)
			trueFailure = true
			continue
		}
		probed++
		served, err := probe(totalCtx, domain, perDomainTimeout)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(totalCtx.Err(), context.DeadlineExceeded) {
				result.Error = "TLS 探测超时"
			} else {
				result.Error = util.Truncate(err.Error(), 160)
			}
			results = append(results, result)
			trueFailure = true
			continue
		}
		result.ServedFP = normalizeFingerprint(served)
		result.Match = result.ServedFP != "" && result.ServedFP == expected
		if result.Match {
			matched++
		}
		if !result.Match {
			trueFailure = true
		}
		results = append(results, result)
	}

	state := store.OutboundStatePending
	up := false
	message := "指纹待就绪，检查完成后可探测"
	switch {
	case trueFailure:
		state = store.OutboundStateUnavailable
		message = fmt.Sprintf("边缘 TLS 匹配 %d/%d", matched, len(domains))
	case matched == len(domains):
		state = store.OutboundStateOK
		up = true
		message = "边缘 TLS 全部匹配"
	}
	historyTargets := targets
	if state == store.OutboundStatePending || (probed == 0 && pendingCount > 0) {
		// 指纹尚未就绪时只更新遥测，不把待就绪记成链路故障历史。
		historyTargets = nil
	}
	r.applyOutboundProbeDetails(
		"traefik", state, up, message, time.Since(startedAt),
		results, matched, len(domains), historyTargets)
}

func probeTraefikTLSDomain(
	ctx context.Context, domain string, timeout time.Duration,
) (string, error) {
	return probeTraefikTLSAddress(ctx, domain, net.JoinHostPort(domain, "443"), timeout)
}

func probeTraefikTLSAddress(
	ctx context.Context, serverName, address string, timeout time.Duration,
) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{}
	rawConn, err := dialer.DialContext(probeCtx, "tcp", address)
	if err != nil {
		return "", err
	}
	defer rawConn.Close()
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
		// 探针只读取线上实际下发的叶子证书指纹，不作为信任链校验入口。
		InsecureSkipVerify: true, //nolint:gosec
	})
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return "", err
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("TLS 服务未返回证书")
	}
	return certificateFingerprint(certs[0]), nil
}

func certificateFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func normalizeFingerprint(value string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "sha256:")
}

func (r *runner) probeCertDOutbound(ctx context.Context, cfg *config.Config,
	targets []config.DomainConfig) {
	startedAt := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	up := false
	state := store.OutboundStateNotConfigured
	message := "证书管理平台未配置"
	if cfg.CertDConfigured() {
		state = store.OutboundStateUnavailable
		client, err := r.clients.get(cfg)
		if err != nil {
			message = util.Truncate(err.Error(), 160)
		} else {
			up, message = certd.TestConnectivity(probeCtx, client)
			message = util.Truncate(message, 160)
			if up {
				state = store.OutboundStateOK
			}
		}
	}
	r.applyOutboundProbeResult(
		"certd", state, up, message, time.Since(startedAt), targets)
}

func (r *runner) probeDingTalkOutbound(ctx context.Context, cfg *config.Config,
	targets []config.DomainConfig) {
	startedAt := time.Now()
	up := false
	state := store.OutboundStateNotConfigured
	message := "未配置"
	if cfg.DingTalkWebhook != "" {
		state = store.OutboundStateUnavailable
		loc, err := time.LoadLocation(cfg.CheckTZ)
		if err != nil {
			loc = time.Local
		}
		stamp := time.Now().In(loc).Format("2006-01-02 15:04:05 MST")
		title := "⛓️ 外联链路心跳 · " + stamp
		text := "## " + title + "\n\n> 证书管理平台证书续期控制平面周期外联检测。"
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = dingTalkHeartbeatSend(
			probeCtx, cfg.DingTalkWebhook, cfg.DingTalkSecret, title, text)
		cancel()
		if err == nil {
			up = true
			state = store.OutboundStateOK
			message = "心跳发送成功"
		} else {
			message = util.Truncate(err.Error(), 160)
		}
	}
	r.applyOutboundProbeResult(
		"dingtalk", state, up, message, time.Since(startedAt), targets)
}

func (r *runner) applyOutboundProbeResult(
	target, state string, up bool, message string, latency time.Duration,
	targets []config.DomainConfig,
) {
	r.applyOutboundProbeDetails(target, state, up, message, latency, nil, 0, 0, targets)
}

func (r *runner) applyOutboundProbeDetails(
	target, state string, up bool, message string, latency time.Duration,
	domains []store.OutboundDomainResult, matched, total int,
	targets []config.DomainConfig,
) {
	previous := r.previousOutboundState(target)
	r.store.SetOutboundStatusDetails(
		target, state, up, message, latency, domains, matched, total)
	r.setPreviousOutboundState(target, state)

	if state == store.OutboundStateNotConfigured {
		return
	}

	result := ""
	detail := ""
	switch {
	case state == store.OutboundStateUnavailable && previous != store.OutboundStateUnavailable:
		result = "probe_failed"
		detail = "外联探测失败 · " + outboundTargetLabel(target) + ": " +
			util.Truncate(message, 140)
	case state == store.OutboundStateOK && previous == store.OutboundStateUnavailable:
		result = "probe_recovered"
		detail = "外联探测恢复 · " + outboundTargetLabel(target) + ": " +
			util.Truncate(message, 140)
	default:
		return
	}
	for _, item := range targets {
		r.store.AddHistory(item.Domain, "outbound", result, detail)
	}
}

func (r *runner) previousOutboundState(target string) string {
	switch target {
	case "certd":
		return r.outboundStates.CertD
	case "traefik":
		return r.outboundStates.Traefik
	default:
		return r.outboundStates.DingTalk
	}
}

func (r *runner) setPreviousOutboundState(target, state string) {
	switch target {
	case "certd":
		r.outboundStates.CertD = state
	case "traefik":
		r.outboundStates.Traefik = state
	default:
		r.outboundStates.DingTalk = state
	}
}

func outboundTargetLabel(target string) string {
	if target == "certd" {
		return "证书管理平台"
	}
	if target == "traefik" {
		return "Traefik"
	}
	return "钉钉"
}

func sendNotification(ctx context.Context, cfg *config.Config, domain, action, detail string, days int) {
	if cfg.DingTalkWebhook == "" {
		return
	}
	notifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := dingTalkSend(notifyCtx, cfg.DingTalkWebhook, cfg.DingTalkSecret, notify.CertAlert{
		Domain: domain, DaysRemaining: days, Action: action, Detail: detail,
	})
	if err != nil {
		slog.Warn("DingTalk notification failed", "domain", domain, "error", err)
	}
}

func nextCheckTime(hour int, loc *time.Location) time.Time {
	now := time.Now().In(loc)
	next := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, loc)
	if !now.Before(next) {
		next = next.Add(24 * time.Hour)
	}
	return next
}

func waitJitter(ctx context.Context) bool {
	delay := time.Duration(rand.IntN(4000)+1000) * time.Millisecond
	slog.Debug("waiting before next domain", "delay", delay)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

func domainNames(domains []config.DomainConfig) []string {
	names := make([]string, len(domains))
	for i := range domains {
		names[i] = domains[i].Domain
	}
	return names
}

func runtimeConfigSummary(cfg *config.Config) store.RuntimeConfigSummary {
	return store.RuntimeConfigSummary{
		CheckHour:     cfg.CheckHour,
		CheckTZ:       cfg.CheckTZ,
		RenewDays:     cfg.RenewDays,
		Port:          cfg.Port,
		DeployType:    cfg.DeployType,
		DiscoveryMode: cfg.Discovery.Mode,
	}
}

func findDomain(domains []config.DomainConfig, domain string) *config.DomainConfig {
	for i := range domains {
		if domains[i].Domain == domain {
			return &domains[i]
		}
	}
	return nil
}

func daysOf(status *store.CertStatus) int {
	if status == nil {
		return 0
	}
	return status.DaysRemaining
}

func shortFP(fingerprint string) string {
	if len(fingerprint) <= 16 {
		return fingerprint
	}
	return fingerprint[:16]
}
