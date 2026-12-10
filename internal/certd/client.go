package certd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/G5519/certloop/internal/util"
)

const (
	defaultTimeout   = 30 * time.Second
	maxRetries       = 3
	retryBackoffBase = 2       // 秒, 退避: 2, 4, 6 (线性递增)
	maxResponseBytes = 2 << 20 // 2 MiB 响应体上限，防止 OOM

	codeSuccess       = 0
	codeCertNotFound1 = 20011
	codeCertNotFound2 = 20013
)

var log = util.NewComponentLogger("certd")

// CertData 包含从 CertD 获取的证书和私钥 (PEM 格式)。
type CertData struct {
	Crt    string     `json:"crt"`
	Key    string     `json:"key"`
	Detail CertDetail `json:"detail"`
}

// CertDetail 包含证书元数据。
type CertDetail struct {
	NotAfter  int64  `json:"notAfter"`
	NotBefore int64  `json:"notBefore"`
	Domains   string `json:"domains"`
}

// CertNotFoundError 表示证书在 CertD 中不存在。
type CertNotFoundError struct {
	Domains string
	Code    int
}

func (e *CertNotFoundError) Error() string {
	return fmt.Sprintf("certificate not found for domains %s (code=%d)", e.Domains, e.Code)
}

// Client 是 CertD API 客户端（只读操作）。
// 线程安全，应在启动时创建一次并复用以利用连接池。
type Client struct {
	apiURL     string
	keyID      string
	keySecret  string
	caCert     []byte // PEM 编码的自定义 CA 证书
	httpClient *http.Client
}

// NewClient 创建一个新的 CertD API 客户端。
func NewClient(apiURL, keyID, keySecret string, caCert []byte) (*Client, error) {
	// 去除尾部斜杠，防止后续拼接 /api/v1/... 时产生双斜杠。
	cleanURL := strings.TrimRight(apiURL, "/")
	c := &Client{
		apiURL:    cleanURL,
		keyID:     keyID,
		keySecret: keySecret,
		caCert:    caCert,
	}
	if err := c.buildHTTPClient(); err != nil {
		return nil, fmt.Errorf("certd client: %w", err)
	}
	return c, nil
}

func (c *Client) buildHTTPClient() error {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(c.caCert) > 0 {
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(c.caCert) {
			return fmt.Errorf("failed to parse CA certificate")
		}
		tlsConfig.RootCAs = caCertPool
	}
	c.httpClient = &http.Client{
		Timeout: defaultTimeout,
		Transport: &http.Transport{
			TLSClientConfig:   tlsConfig,
			MaxIdleConns:      4,
			IdleConnTimeout:   90 * time.Second,
			MaxConnsPerHost:   8,
			DisableKeepAlives: false,
			// 修复 P1 #9: 支持 HTTP_PROXY/HTTPS_PROXY 环境变量。
			Proxy: http.ProxyFromEnvironment,
		},
	}
	return nil
}

// GetCertificate 从 CertD 获取已存在的 SSL 证书（只读，不触发申请）。
func (c *Client) GetCertificate(ctx context.Context, domains string) (*CertData, error) {
	log.Info("fetching certificate from CertD", "domains", domains)

	body := map[string]interface{}{
		"domains":   domains,
		"format":    "pem",
		"autoApply": false,
	}
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	var lastErr error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		// 检查 Context 是否已取消。
		if ctx.Err() != nil {
			return nil, fmt.Errorf("context cancelled: %w", ctx.Err())
		}

		token := BuildTokenNow(c.keyID, c.keySecret)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			c.apiURL+"/api/v1/cert/get", bytes.NewReader(bodyJSON))
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("x-certd-token", token)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("connection failed: %w", err)
			if attempt < maxRetries {
				wait := time.Duration(retryBackoffBase*attempt) * time.Second
				log.Debug("request failed, retrying", "attempt", attempt, "wait", wait, "error", err)
				if !sleepContext(ctx, wait) {
					return nil, fmt.Errorf("context cancelled during retry: %w", ctx.Err())
				}
				continue
			}
			return nil, lastErr
		}

		// 限制响应体大小防止 OOM。
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("read response: %w", err)
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode >= 500 {
			if attempt < maxRetries {
				wait := retryWait(attempt, resp.Header, time.Now())
				log.Debug("server error, retrying", "status", resp.StatusCode, "attempt", attempt, "wait", wait)
				lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, util.Truncate(string(respBody), 500))
				if !sleepContext(ctx, wait) {
					return nil, fmt.Errorf("context cancelled during retry: %w", ctx.Err())
				}
				continue
			}
			return nil, fmt.Errorf("request failed after %d retries (HTTP %d): %s",
				maxRetries, resp.StatusCode, util.Truncate(string(respBody), 500))
		}

		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("authentication failed (HTTP %d): %s",
				resp.StatusCode, util.Truncate(string(respBody), 500))
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("unexpected HTTP %d: %s",
				resp.StatusCode, util.Truncate(string(respBody), 500))
		}

		return parseResponse(respBody, domains)
	}

	return nil, lastErr
}

func retryWait(attempt int, header http.Header, now time.Time) time.Duration {
	if retryAfter, ok := util.ParseRetryAfter(header.Get("Retry-After"), now); ok {
		return retryAfter
	}
	return time.Duration(retryBackoffBase*attempt) * time.Second
}

// TestConnectivity 测试 CertD API 连通性。
// 使用不存在的域名测试凭据有效性。
// 修复 P1 #10: 添加重试机制避免偶发网络抖动导致误报。
func TestConnectivity(ctx context.Context, cli *Client) (bool, string) {
	const testRetries = 2

	for attempt := 1; attempt <= testRetries; attempt++ {
		result := testConnectivityResultOnce(ctx, cli)
		if result.connected {
			return true, result.message
		}
		// 只在网络错误时重试，认证错误直接返回。
		if attempt < testRetries && result.retryable {
			slog.Debug("connectivity test retrying", "attempt", attempt, "error", result.message)
			select {
			case <-ctx.Done():
				return false, "探测已取消"
			case <-time.After(time.Duration(attempt) * time.Second):
			}
			continue
		}
		return result.connected, result.message
	}
	return false, "连通性测试重试后失败"
}

func testConnectivityOnce(ctx context.Context, cli *Client) (bool, string) {
	result := testConnectivityResultOnce(ctx, cli)
	return result.connected, result.message
}

type connectivityResult struct {
	connected bool
	retryable bool
	message   string
}

func testConnectivityResultOnce(ctx context.Context, cli *Client) connectivityResult {
	body := map[string]interface{}{
		"domains":   "connectivity-test.invalid",
		"format":    "pem",
		"autoApply": false,
	}
	bodyJSON, _ := json.Marshal(body)

	token := BuildTokenNow(cli.keyID, cli.keySecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		cli.apiURL+"/api/v1/cert/get", bytes.NewReader(bodyJSON))
	if err != nil {
		return connectivityResult{message: fmt.Sprintf("create request: %v", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-certd-token", token)

	resp, err := cli.httpClient.Do(req)
	if err != nil {
		return connectivityResult{
			retryable: true,
			message:   fmt.Sprintf("network unreachable: %v", err),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return connectivityResult{
			retryable: resp.StatusCode == http.StatusTooManyRequests ||
				resp.StatusCode >= http.StatusInternalServerError,
			message: fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return connectivityResult{
			retryable: true,
			message:   fmt.Sprintf("read response: %v", err),
		}
	}
	var raw struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(respBody, &raw); err != nil || raw.Code == nil {
		return connectivityResult{message: "invalid response format"}
	}
	if *raw.Code == codeCertNotFound1 || *raw.Code == codeCertNotFound2 {
		return connectivityResult{connected: true, message: "凭据有效，连接正常"}
	}
	if *raw.Code == codeSuccess {
		return connectivityResult{connected: true, message: "连接正常"}
	}
	if *raw.Code == 1 {
		return connectivityResult{
			message: fmt.Sprintf("凭据无效: %s", raw.Message),
		}
	}
	return connectivityResult{
		connected: true,
		message:   fmt.Sprintf("连接正常（code=%d）", *raw.Code),
	}
}

// ── 内部辅助 ──────────────────────────────────────────────────────────────

// sleepContext 类似 time.Sleep 但可被 context 取消中断。
func sleepContext(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

type rawResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    *struct {
		Crt    string `json:"crt"`
		Key    string `json:"key"`
		Detail *struct {
			NotAfter  interface{} `json:"notAfter"`
			NotBefore interface{} `json:"notBefore"`
			Domains   interface{} `json:"domains"` // API 可能返回 string 或 []string
		} `json:"detail"`
	} `json:"data"`
}

func parseResponse(body []byte, domains string) (*CertData, error) {
	var raw rawResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	if raw.Code == codeCertNotFound1 || raw.Code == codeCertNotFound2 {
		return nil, &CertNotFoundError{Domains: domains, Code: raw.Code}
	}
	if raw.Code != codeSuccess {
		return nil, fmt.Errorf("API error code=%d: %s", raw.Code, raw.Message)
	}
	if raw.Data == nil || raw.Data.Crt == "" || raw.Data.Key == "" {
		return nil, fmt.Errorf("incomplete response: crt or key is empty")
	}

	certData := &CertData{
		Crt: raw.Data.Crt,
		Key: raw.Data.Key,
	}
	if raw.Data.Detail != nil {
		certData.Detail = CertDetail{
			Domains:   parseDomains(raw.Data.Detail.Domains),
			NotAfter:  parseTimestamp(raw.Data.Detail.NotAfter),
			NotBefore: parseTimestamp(raw.Data.Detail.NotBefore),
		}
	}
	log.Info("certificate fetched", "domains", domains,
		"crtLen", len(certData.Crt), "keyLen", len(certData.Key))
	return certData, nil
}

func parseTimestamp(v interface{}) int64 {
	switch val := v.(type) {
	case float64:
		if val > 1e12 {
			return int64(val / 1000)
		}
		return int64(val)
	case json.Number:
		f, err := val.Float64()
		if err != nil {
			return 0
		}
		if f > 1e12 {
			return int64(f / 1000)
		}
		return int64(f)
	case string:
		// CertD API 可能以字符串返回时间戳。
		s := strings.TrimSpace(val)
		if s == "" {
			return 0
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0
		}
		if n > 1e12 {
			return n / 1000
		}
		return n
	}
	return 0
}

// parseDomains 解析 API 返回的 domains 字段，兼容 string 和 []string。
func parseDomains(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case []interface{}:
		parts := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}
