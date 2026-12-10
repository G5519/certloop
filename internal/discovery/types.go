// Package discovery 从集群现有 TLS 引用中发现可由 CertD 管理的证书目标。
package discovery

import "github.com/G5519/certloop/internal/config"

const (
	SourceTLSStore = "auto:tlsstore"
	SourceIngress  = "auto:ingress"
	SourceSecret   = "auto:secret"
	SourceManual   = "manual"
)

// Candidate 是某个来源给出的域名、Secret 引用。
type Candidate struct {
	Domain          string `json:"domain"`
	SecretName      string `json:"secretName"`
	SecretNamespace string `json:"secretNamespace"`
	Source          string `json:"source"`
	Reference       string `json:"reference,omitempty"`
}

// ExcludedCandidate 保存候选被过滤的原因，供 dry-run 审计。
type ExcludedCandidate struct {
	Domain          string `json:"domain"`
	SecretName      string `json:"secretName"`
	SecretNamespace string `json:"secretNamespace"`
	Source          string `json:"source"`
	Reason          string `json:"reason"`
}

// UndeterminedCandidate 保存查询失败、无法本轮确认是否应继续纳管的候选。
type UndeterminedCandidate struct {
	Domain          string `json:"domain"`
	SecretName      string `json:"secretName"`
	SecretNamespace string `json:"secretNamespace"`
	Source          string `json:"source"`
	Reason          string `json:"reason"`
}

// Diff 是相对上一轮自动发现集合的域名变化。
type Diff struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

// Summary 是 /status 与 /metrics 使用的发现摘要。
type Summary struct {
	Mode         string `json:"mode"`
	Candidates   int    `json:"candidates"`
	Managed      int    `json:"managed"`
	Excluded     int    `json:"excluded"`
	Undetermined int    `json:"undetermined"`
	DiscoveredAt string `json:"discovered_at,omitempty"`
	Degraded     bool   `json:"degraded"`
	Error        string `json:"error,omitempty"`
}

// Result 是一次发现运行的完整 dry-run 报告。
type Result struct {
	Candidates        []Candidate             `json:"candidates"`
	Excluded          []ExcludedCandidate     `json:"excluded"`
	Undetermined      []UndeterminedCandidate `json:"undetermined"`
	AcceptedAutomatic []config.DomainConfig   `json:"accepted_automatic"`
	Managed           []config.DomainConfig   `json:"managed"`
	Diff              Diff                    `json:"diff"`
	Summary           Summary                 `json:"summary"`
}
