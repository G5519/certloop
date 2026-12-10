// Package k8s 提供 Kubernetes Secret / TLSStore / Ingress 管理。
//
// 标准资源 (Secret, Ingress) 使用 client-go 类型化客户端。
// CRD 资源 (TLSStore) 使用 REST 客户端，避免为单一 CRD 引入类型化额外依赖。
//
// 采用 GET → 检查 → UPDATE → 冲突重试的 TryUpdate 模式，避免 GET-then-PUT 竞态:
// 使用 TryUpdate 模式 (GET → 检查 → UPDATE → 冲突重试)。
package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/G5519/certloop/internal/util"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Sentinel errors for REST resource operations.
var (
	ErrNotFound  = errors.New("resource not found")
	ErrConflict  = errors.New("conflict")
	ErrForbidden = errors.New("forbidden")
)

type httpStatusError struct {
	code          int
	body          string
	retryAfter    time.Duration
	hasRetryAfter bool
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.code, e.body)
}

// IsForbidden 统一识别 typed client 的 APIStatus 403 与 REST 客户端的 403 哨兵。
func IsForbidden(err error) bool {
	return errors.Is(err, ErrForbidden) || k8serrors.IsForbidden(err)
}

// AuthMethod 定义连接到 CloudPods 集群的认证方式。
type AuthMethod string

const (
	AuthKubeconfig     AuthMethod = "kubeconfig"     // 通过 kubeconfig 文件连接
	AuthServiceAccount AuthMethod = "serviceaccount" // 通过 ServiceAccount Token 连接
)

// pinJSONContentType 显式钉 JSON 线格式。
// client-go v0.37 起，未显式设置 ContentType 的 typed 客户端默认协商
// protobuf（gentype prefersProtobuf）。本工具对象小、QPS 极低，protobuf
// 无收益；显式钉 JSON 保持线格式确定性，并与自建 TLSStore REST 路径、
// 测试 fake transport 的 JSON 契约一致。生产路径与测试助手必须同用，
// 否则测试将重新暴露 'k8s\0' 魔数导致的 JSON 解码失败。
func pinJSONContentType(conf *rest.Config) {
	if conf.ContentType == "" {
		conf.ContentType = "application/json"
	}
}

// newManagerFromConfig 从 rest.Config 初始化 Manager (公共初始化逻辑)。
func newManagerFromConfig(restConf *rest.Config, source string) (*Manager, *ClusterInfo, error) {
	pinJSONContentType(restConf)
	clientset, err := kubernetes.NewForConfig(restConf)
	if err != nil {
		return nil, nil, fmt.Errorf("create clientset: %w", err)
	}

	transport, err := buildTransport(restConf)
	if err != nil {
		return nil, nil, fmt.Errorf("build transport: %w", err)
	}

	restClient := &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
	}

	info := &ClusterInfo{
		Name:   source,
		Server: restConf.Host,
	}

	m := &Manager{
		client:     clientset,
		restConf:   restConf,
		transport:  transport,
		restClient: restClient,
	}
	m.detectTraefikAPIGroup()

	log.Info("K8s connected", "source", source, "server", restConf.Host)
	if m.traefikAPIGroup != "" {
		log.Info("Traefik API group detected", "group", m.traefikAPIGroup)
	}
	return m, info, nil
}

var log = util.NewComponentLogger("k8s")

// Manager 管理 K8s 集群连接和资源操作。
type Manager struct {
	client          kubernetes.Interface
	restConf        *rest.Config
	transport       *http.Transport
	restClient      *http.Client // 复用 HTTP 连接池
	traefikAPIGroup string       // "traefik.io" 或 "traefik.containo.us"
}

// ClusterInfo 包含集群连接概要。
type ClusterInfo struct {
	Name       string
	Server     string
	DeployType string
}

// NewManager 通过 kubeconfig 创建 K8s Manager。
// 只连接指定的 kubeconfig 目标集群，不回退到 in-cluster。
func NewManager(kubeconfigPath string) (*Manager, *ClusterInfo, error) {
	if kubeconfigPath == "" {
		return nil, nil, fmt.Errorf("kubeconfig path is required")
	}
	if _, err := os.Stat(kubeconfigPath); err != nil {
		return nil, nil, fmt.Errorf("kubeconfig %q not found: %w", kubeconfigPath, err)
	}

	restConf, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, nil, fmt.Errorf("build config from kubeconfig %q: %w", kubeconfigPath, err)
	}

	return newManagerFromConfig(restConf, "kubeconfig")
}

// NewInClusterManager 使用 Pod 的 ServiceAccount 连接当前集群。
func NewInClusterManager() (*Manager, *ClusterInfo, error) {
	restConf, err := rest.InClusterConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("build in-cluster config: %w", err)
	}
	return newManagerFromConfig(restConf, "in-cluster")
}

// knownTraefikAPIGroups 按优先顺序列出已知的 Traefik CRD API 组。
var knownTraefikAPIGroups = []string{"traefik.io", "traefik.containo.us"}

// detectTraefikAPIGroup 探测集群中可用的 Traefik API 组。
// 优先匹配新版 traefik.io，回退到旧版 traefik.containo.us。
func (m *Manager) detectTraefikAPIGroup() {
	for _, g := range knownTraefikAPIGroups {
		_, err := m.client.Discovery().ServerResourcesForGroupVersion(g + "/v1alpha1")
		if err == nil {
			m.traefikAPIGroup = g
			return
		}
	}
	m.traefikAPIGroup = ""
}

// Client 返回底层的 Kubernetes clientset。
func (m *Manager) Client() kubernetes.Interface { return m.client }

// TraefikAPIGroup 返回探测到的 Traefik API 组。
func (m *Manager) TraefikAPIGroup() string { return m.traefikAPIGroup }

// GetSecretPEM 读取 TLS Secret 并返回 tls.crt 的 PEM 内容。
func (m *Manager) GetSecretPEM(ctx context.Context, name, namespace string) (string, error) {
	secret, err := m.client.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("get Secret %s/%s: %w", namespace, name, err)
	}
	crtPEM, ok := secret.Data[corev1.TLSCertKey]
	if !ok || len(crtPEM) == 0 {
		return "", fmt.Errorf("Secret %s/%s has no tls.crt data", namespace, name)
	}
	return string(crtPEM), nil
}

// DetectDeployType 探测集群类型。
// 返回 "k3s" (有 Traefik CRD) 或 "k8s" (无)。
func (m *Manager) DetectDeployType(ctx context.Context) string {
	if m.traefikAPIGroup != "" {
		return "k3s"
	}
	return "k8s"
}

// ── TLS Secret ────────────────────────────────────────────────────────────

// UpdateTLSSecret 创建或更新 TLS Secret。
// 使用 GET-then-UPDATE 模式，409 冲突时重试一次。
func (m *Manager) UpdateTLSSecret(ctx context.Context, name, namespace, crtPEM, keyPEM string) error {
	log.Info("updating TLS Secret", "namespace", namespace, "name", name)

	data := map[string][]byte{
		corev1.TLSCertKey:       []byte(crtPEM),
		corev1.TLSPrivateKeyKey: []byte(keyPEM),
	}

	// 尝试 UPDATE。
	existing, err := m.client.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if IsForbidden(err) {
			return rbacDeniedError("get", namespace, name, err)
		}
		if !k8serrors.IsNotFound(err) {
			return fmt.Errorf("get TLS Secret %s/%s: %w", namespace, name, err)
		}
		// 仅 API 明确返回不存在时创建，避免查询失败误走创建分支。
		created := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Type:       corev1.SecretTypeTLS,
			Data:       data,
		}
		_, err = m.client.CoreV1().Secrets(namespace).Create(ctx, created, metav1.CreateOptions{})
		if err != nil {
			if IsForbidden(err) {
				return fmt.Errorf(
					"rbac_denied: create TLS Secret %s/%s 白名单未授权且 Secret 需预建: %w",
					namespace, name, err)
			}
			return fmt.Errorf("create TLS Secret %s/%s: %w", namespace, name, err)
		}
		log.Info("TLS Secret created", "namespace", namespace, "name", name)
		return nil
	}

	updated := tlsSecretWithData(existing, data)
	_, err = m.client.CoreV1().Secrets(namespace).Update(ctx, updated, metav1.UpdateOptions{})
	if err != nil {
		if IsForbidden(err) {
			return rbacDeniedError("update", namespace, name, err)
		}
		// 409 冲突 → 重试一次。
		if k8serrors.IsConflict(err) {
			log.Debug("resourceVersion conflict, retrying once")
			existing2, err2 := m.client.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
			if err2 != nil {
				if IsForbidden(err2) {
					return rbacDeniedError("get", namespace, name, err2)
				}
				return fmt.Errorf("retry get TLS Secret %s/%s: %w", namespace, name, err2)
			}
			updated = tlsSecretWithData(existing2, data)
			_, err = m.client.CoreV1().Secrets(namespace).Update(ctx, updated, metav1.UpdateOptions{})
			if err != nil {
				if IsForbidden(err) {
					return rbacDeniedError("update", namespace, name, err)
				}
				return fmt.Errorf("update TLS Secret %s/%s after conflict: %w", namespace, name, err)
			}
		} else {
			return fmt.Errorf("update TLS Secret %s/%s: %w", namespace, name, err)
		}
	}
	log.Info("TLS Secret updated", "namespace", namespace, "name", name)
	return nil
}

func tlsSecretWithData(existing *corev1.Secret, data map[string][]byte) *corev1.Secret {
	updated := existing.DeepCopy()
	updated.Type = corev1.SecretTypeTLS
	if updated.Data == nil {
		updated.Data = make(map[string][]byte, len(data))
	}
	for key, value := range data {
		updated.Data[key] = value
	}
	return updated
}

func rbacDeniedError(action, namespace, name string, cause error) error {
	return fmt.Errorf("rbac_denied: %s TLS Secret %s/%s: %w",
		action, namespace, name, cause)
}

// ApplyTLSStore 创建或更新 Traefik TLSStore。
func (m *Manager) ApplyTLSStore(ctx context.Context, name, namespace, secretName string) error {
	if m.traefikAPIGroup == "" {
		return fmt.Errorf("Traefik API is not available")
	}
	log.Warn("正在修改平台 TLS 绑定",
		"namespace", namespace, "tlsStore", name, "secretName", secretName)
	apiVersion := m.traefikAPIGroup + "/v1alpha1"
	basePath := fmt.Sprintf("/apis/%s/namespaces/%s/tlsstores", apiVersion,
		url.PathEscape(namespace))
	path := basePath + "/" + url.PathEscape(name)
	existing, err := m.restRequest(ctx, http.MethodGet, path, nil)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("get TLSStore %s/%s: %w", namespace, name, err)
	}
	if existing == nil {
		created := tlsStoreWithDefaultCertificate(map[string]interface{}{
			"apiVersion": apiVersion,
			"kind":       "TLSStore",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
		}, secretName)
		_, err = m.restRequest(ctx, http.MethodPost, basePath, created)
		if err != nil {
			return fmt.Errorf("create TLSStore %s/%s: %w", namespace, name, err)
		}
		log.Info("TLSStore created", "namespace", namespace, "name", name)
		return nil
	}

	updated := tlsStoreWithDefaultCertificate(existing, secretName)
	_, err = m.restRequest(ctx, http.MethodPut, path, updated)
	if errors.Is(err, ErrConflict) {
		existing, getErr := m.restRequest(ctx, http.MethodGet, path, nil)
		if getErr != nil {
			return fmt.Errorf("retry get TLSStore %s/%s: %w", namespace, name, getErr)
		}
		if existing == nil {
			return fmt.Errorf("retry get TLSStore %s/%s: resource not found", namespace, name)
		}
		updated = tlsStoreWithDefaultCertificate(existing, secretName)
		_, err = m.restRequest(ctx, http.MethodPut, path, updated)
	}
	if err != nil {
		return fmt.Errorf("update TLSStore %s/%s: %w", namespace, name, err)
	}
	log.Info("TLSStore updated", "namespace", namespace, "name", name)
	return nil
}

func tlsStoreWithDefaultCertificate(
	store map[string]interface{}, secretName string,
) map[string]interface{} {
	spec, _ := store["spec"].(map[string]interface{})
	if spec == nil {
		spec = make(map[string]interface{})
		store["spec"] = spec
	}
	spec["defaultCertificate"] = map[string]interface{}{"secretName": secretName}
	return store
}

// ── Ingress ───────────────────────────────────────────────────────────────

// UpdateIngressTLS 更新 Ingress 的 TLS secretName (仅 K8s 非 K3s)。
// primaryDomain 用于匹配正确的 TLS 条目。
func (m *Manager) UpdateIngressTLS(ctx context.Context, name, namespace, secretName, primaryDomain string) error {
	log.Info("updating Ingress TLS", "namespace", namespace, "name", name,
		"secretName", secretName, "host", primaryDomain)

	ingress, err := m.client.NetworkingV1().Ingresses(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get Ingress %s/%s: %w", namespace, name, err)
	}

	if err := setIngressTLSSecret(ingress, secretName, primaryDomain); err != nil {
		return err
	}

	_, err = m.client.NetworkingV1().Ingresses(namespace).Update(ctx, ingress, metav1.UpdateOptions{})
	if err != nil {
		if k8serrors.IsConflict(err) {
			log.Debug("resourceVersion conflict, retrying once")
			ingress2, err2 := m.client.NetworkingV1().Ingresses(namespace).Get(ctx, name, metav1.GetOptions{})
			if err2 != nil {
				return fmt.Errorf("retry get Ingress %s/%s: %w", namespace, name, err2)
			}
			if err := setIngressTLSSecret(ingress2, secretName, primaryDomain); err != nil {
				return err
			}
			_, err = m.client.NetworkingV1().Ingresses(namespace).Update(ctx, ingress2, metav1.UpdateOptions{})
			if err != nil {
				return fmt.Errorf("update Ingress TLS %s/%s after conflict: %w", namespace, name, err)
			}
		} else {
			return fmt.Errorf("update Ingress TLS %s/%s: %w", namespace, name, err)
		}
	}
	log.Info("Ingress TLS updated", "namespace", namespace, "name", name)
	return nil
}

func setIngressTLSSecret(
	ingress *networkingv1.Ingress, secretName, primaryDomain string,
) error {
	for i := range ingress.Spec.TLS {
		for _, host := range ingress.Spec.TLS[i].Hosts {
			if host == primaryDomain {
				ingress.Spec.TLS[i].SecretName = secretName
				return nil
			}
		}
	}
	return fmt.Errorf("Ingress %s/%s has no TLS entry for host %q",
		ingress.Namespace, ingress.Name, primaryDomain)
}

// ── REST 客户端 (用于 CRD 操作) ────────────────────────────────────────────

func (m *Manager) restRequest(ctx context.Context, method, path string, body interface{}) (map[string]interface{}, error) {
	return m.restRequestWithRetry(ctx, method, path, body, 2)
}

// restRequestWithRetry 发送 REST 请求，仅对网络错误、429 和 5xx 重试。
func (m *Manager) restRequestWithRetry(ctx context.Context, method, path string, body interface{}, retries int) (map[string]interface{}, error) {
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		result, err := m.restRequestOnce(ctx, method, path, body)
		if err == nil {
			return result, nil
		}
		lastErr = err
		if !isRetryableRESTError(err) {
			return nil, err
		}
		if attempt < retries {
			wait := time.Duration(attempt+1) * time.Second
			var statusErr *httpStatusError
			if errors.As(err, &statusErr) && statusErr.hasRetryAfter {
				wait = statusErr.retryAfter
			}
			log.Debug("rest request retrying", "method", method, "path", path, "attempt", attempt+1, "wait", wait)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return nil, fmt.Errorf("rest request failed after %d retries: %w", retries, lastErr)
}

func isRetryableRESTError(err error) bool {
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.code == http.StatusTooManyRequests || statusErr.code >= 500
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr)
}

func (m *Manager) restRequestOnce(ctx context.Context, method, path string, body interface{}) (map[string]interface{}, error) {
	url := m.restConf.Host + path

	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal body: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if m.restConf.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+m.restConf.BearerToken)
	}

	resp, err := m.restClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode == http.StatusConflict {
		return nil, ErrConflict
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, ErrForbidden
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryAfter, hasRetryAfter := util.ParseRetryAfter(
			resp.Header.Get("Retry-After"), time.Now())
		return nil, &httpStatusError{
			code:          resp.StatusCode,
			body:          util.Truncate(string(respBody), 500),
			retryAfter:    retryAfter,
			hasRetryAfter: hasRetryAfter,
		}
	}
	if len(respBody) == 0 {
		return nil, nil
	}
	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	return result, nil
}

// ── 辅助函数 ──────────────────────────────────────────────────────────────

func buildTransport(restConf *rest.Config) (*http.Transport, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}

	if restConf.TLSClientConfig.CAData != nil {
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(restConf.TLSClientConfig.CAData) {
			return nil, fmt.Errorf("failed to parse K8s CA certificate")
		}
		tlsConfig.RootCAs = caCertPool
	} else if restConf.TLSClientConfig.CAFile != "" {
		caData, err := os.ReadFile(restConf.TLSClientConfig.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caData) {
			return nil, fmt.Errorf("failed to parse K8s CA certificate from file")
		}
		tlsConfig.RootCAs = caCertPool
	} else {
		tlsConfig.InsecureSkipVerify = restConf.TLSClientConfig.Insecure
	}

	// 客户端证书 (mTLS) — 可选支持。
	if restConf.TLSClientConfig.CertData != nil {
		cert, err := tls.X509KeyPair(restConf.TLSClientConfig.CertData, restConf.TLSClientConfig.KeyData)
		if err != nil {
			return nil, fmt.Errorf("parse client cert: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	return &http.Transport{
		TLSClientConfig: tlsConfig,
		MaxIdleConns:    4,
		IdleConnTimeout: 90 * time.Second,
	}, nil
}
