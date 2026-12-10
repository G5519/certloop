// Package config 从 ConfigMap 挂载的 YAML 文件加载非敏感配置。
package config

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/G5519/certloop/internal/util"
	"gopkg.in/yaml.v3"
)

const DefaultPath = "/etc/certloop/config.yaml"

// DomainConfig 描述一个需要同步的证书目标。
type DomainConfig struct {
	Domain          string `yaml:"domain" json:"domain"`
	SecretName      string `yaml:"secretName" json:"secretName"`
	SecretNamespace string `yaml:"secretNamespace" json:"secretNamespace"`
	IngressName     string `yaml:"ingressName,omitempty" json:"ingressName,omitempty"`
	DeployType      string `yaml:"deployType,omitempty" json:"deployType,omitempty"`
	TLSStoreName    string `yaml:"tlsStoreName,omitempty" json:"tlsStoreName,omitempty"`
	Source          string `yaml:"-" json:"source"`
	DiscoveredAt    string `yaml:"-" json:"discovered_at,omitempty"`
}

// DiscoveryConfig 控制基于集群现有 TLS 引用的自动发现。
type DiscoveryConfig struct {
	Mode           string   `yaml:"mode,omitempty"`
	ExcludeSecrets []string `yaml:"excludeSecrets,omitempty"`
	ExcludeDomains []string `yaml:"excludeDomains,omitempty"`
	NotifyDiff     *bool    `yaml:"notifyDiff,omitempty"`
}

// Config 保存配置文件和环境变量合并后的运行配置。
type Config struct {
	CheckHour  int             `yaml:"checkHour"`
	CheckTZ    string          `yaml:"checkTZ"`
	RenewDays  int             `yaml:"renewDays"`
	VerifyWait int             `yaml:"verifyWait"`
	Port       int             `yaml:"port"`
	DeployType string          `yaml:"deployType"`
	CacheDir   string          `yaml:"cacheDir,omitempty"`
	Domains    []DomainConfig  `yaml:"domains"`
	Discovery  DiscoveryConfig `yaml:"discovery,omitempty"`

	ConfigFile      string `yaml:"-"`
	CertDAPIURL     string `yaml:"-"`
	CertDKeyID      string `yaml:"-"`
	CertDKeySecret  string `yaml:"-"`
	CertDCACert     string `yaml:"-"`
	Kubeconfig      string `yaml:"-"`
	DingTalkWebhook string `yaml:"-"`
	DingTalkSecret  string `yaml:"-"`
}

// Loader 在文件 mtime 变化时重新解析配置，并保留最后一次有效配置。
type Loader struct {
	mu      sync.Mutex
	path    string
	cfg     *Config
	modTime time.Time
}

func NewLoader(path string) (*Loader, error) {
	if path == "" {
		path = os.Getenv("CONFIG_FILE")
	}
	if path == "" {
		path = DefaultPath
	}
	cfg, modTime, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	return &Loader{path: path, cfg: cfg, modTime: modTime}, nil
}

// Reload 仅在配置文件 mtime 变化时重新解析。解析失败时保留旧配置。
func (l *Loader) Reload() (*Config, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	info, err := os.Stat(l.path)
	if err != nil {
		return nil, false, fmt.Errorf("stat config: %w", err)
	}
	if !info.ModTime().After(l.modTime) {
		return l.cfg, false, nil
	}

	cfg, err := loadFileAt(l.path)
	if err != nil {
		return l.cfg, false, err
	}
	l.cfg = cfg
	l.modTime = info.ModTime()
	return cfg, true, nil
}

func (l *Loader) Current() *Config {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cfg
}

// HasChanged 只读探测配置文件 mtime 是否晚于最后一次成功加载。
func (l *Loader) HasChanged() (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	info, err := os.Stat(l.path)
	if err != nil {
		return false, fmt.Errorf("stat config: %w", err)
	}
	return info.ModTime().After(l.modTime), nil
}

func loadFile(path string) (*Config, time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("stat config %s: %w", path, err)
	}
	cfg, err := loadFileAt(path)
	return cfg, info.ModTime(), err
}

func loadFileAt(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := &Config{
		CheckHour:  3,
		CheckTZ:    "Asia/Shanghai",
		RenewDays:  15,
		VerifyWait: 30,
		Port:       8080,
		DeployType: "k3s",
		CacheDir:   "/var/lib/certloop",
		ConfigFile: path,
		Discovery: DiscoveryConfig{
			Mode: "manual",
		},
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	cfg.CertDAPIURL = util.NormalizeURL(os.Getenv("CERTD_API_URL"))
	cfg.CertDKeyID = strings.TrimSpace(os.Getenv("CERTD_KEY_ID"))
	cfg.CertDKeySecret = os.Getenv("CERTD_KEY_SECRET")
	cfg.CertDCACert = strings.TrimSpace(os.Getenv("CERTD_CA_CERT"))
	cfg.Kubeconfig = strings.TrimSpace(os.Getenv("KUBECONFIG"))
	cfg.DingTalkWebhook = strings.TrimSpace(os.Getenv("DINGTALK_WEBHOOK"))
	cfg.DingTalkSecret = os.Getenv("DINGTALK_SECRET")
	normalize(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func normalize(cfg *Config) {
	cfg.CheckTZ = strings.TrimSpace(cfg.CheckTZ)
	cfg.DeployType = strings.ToLower(strings.TrimSpace(cfg.DeployType))
	cfg.CacheDir = strings.TrimSpace(cfg.CacheDir)
	cfg.Discovery.Mode = strings.ToLower(strings.TrimSpace(cfg.Discovery.Mode))
	if cfg.Discovery.Mode == "" {
		cfg.Discovery.Mode = "manual"
	}
	cfg.Discovery.ExcludeSecrets = normalizePatterns(cfg.Discovery.ExcludeSecrets)
	cfg.Discovery.ExcludeDomains = normalizePatterns(cfg.Discovery.ExcludeDomains)
	for i := range cfg.Domains {
		d := &cfg.Domains[i]
		d.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d.Domain)), ".")
		d.SecretName = strings.TrimSpace(d.SecretName)
		d.SecretNamespace = strings.TrimSpace(d.SecretNamespace)
		d.IngressName = strings.TrimSpace(d.IngressName)
		d.DeployType = strings.ToLower(strings.TrimSpace(d.DeployType))
		d.TLSStoreName = strings.TrimSpace(d.TLSStoreName)
	}
}

// CertDConfigured 表示是否可以执行 CertD 获取和 K8s 更新。
func (c *Config) CertDConfigured() bool {
	return c.CertDAPIURL != "" &&
		c.CertDKeyID != "" && c.CertDKeySecret != "" &&
		!util.IsPlaceholder(c.CertDKeyID) &&
		!util.IsPlaceholder(c.CertDKeySecret)
}

func (c *Config) Validate() error {
	if c.Discovery.Mode != "auto" && c.Discovery.Mode != "manual" {
		return fmt.Errorf("discovery.mode must be auto or manual")
	}
	if c.Discovery.Mode == "manual" && len(c.Domains) == 0 {
		return fmt.Errorf("domains must not be empty when discovery.mode is manual")
	}
	if c.CheckHour < 0 || c.CheckHour > 23 {
		return fmt.Errorf("checkHour must be in [0,23]")
	}
	if c.RenewDays < 1 || c.RenewDays > 365 {
		return fmt.Errorf("renewDays must be in [1,365]")
	}
	if c.VerifyWait < 2 || c.VerifyWait > 600 {
		return fmt.Errorf("verifyWait must be in [2,600]")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port must be in [1,65535]")
	}
	if _, err := time.LoadLocation(c.CheckTZ); err != nil {
		return fmt.Errorf("invalid checkTZ %q: %w", c.CheckTZ, err)
	}
	if c.DeployType != "k3s" && c.DeployType != "k8s" {
		return fmt.Errorf("deployType must be k3s or k8s")
	}
	if c.CacheDir == "" {
		return fmt.Errorf("cacheDir must not be empty")
	}
	seen := make(map[string]struct{}, len(c.Domains))
	for i, d := range c.Domains {
		if d.Domain == "" || d.SecretName == "" || d.SecretNamespace == "" {
			return fmt.Errorf("domains[%d]: domain, secretName and secretNamespace are required", i)
		}
		if strings.ContainsAny(d.Domain, `/\`) {
			return fmt.Errorf("domains[%d]: invalid domain %q", i, d.Domain)
		}
		if _, ok := seen[d.Domain]; ok {
			return fmt.Errorf("domains[%d]: duplicate domain %q", i, d.Domain)
		}
		seen[d.Domain] = struct{}{}
		if d.DeployType != "" && d.DeployType != "k3s" && d.DeployType != "k8s" {
			return fmt.Errorf("domains[%d]: deployType must be k3s or k8s", i)
		}
	}
	if c.CertDAPIURL != "" {
		u, err := url.Parse(c.CertDAPIURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("invalid CERTD_API_URL %q", c.CertDAPIURL)
		}
	}
	return nil
}

func (d DomainConfig) EffectiveDeployType(global string) string {
	if d.DeployType != "" {
		return d.DeployType
	}
	return global
}

// EffectiveTLSStoreName 仅返回域名条目显式配置的 TLSStore。
// 全局默认值会在多域名场景下改写平台共享绑定，因此不再支持。
func (d DomainConfig) EffectiveTLSStoreName() string {
	return d.TLSStoreName
}

// NotifyDiscoveryDiff 返回是否发送发现集合变更通知，默认开启。
func (c DiscoveryConfig) NotifyDiscoveryDiff() bool {
	return c.NotifyDiff == nil || *c.NotifyDiff
}

func normalizePatterns(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			result = append(result, value)
		}
	}
	return result
}
