package k8s

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TLSStoreInfo 是自动发现所需的 Traefik TLSStore 默认证书引用。
type TLSStoreInfo struct {
	Name       string
	Namespace  string
	APIGroup   string
	SecretName string
}

// IngressTLSInfo 是 Ingress.spec.tls 的只读摘要。
type IngressTLSInfo struct {
	IngressName string
	Namespace   string
	Hosts       []string
	SecretName  string
}

// TLSSecretInfo 是 type=kubernetes.io/tls 的 Secret 及其证书内容。
type TLSSecretInfo struct {
	Name      string
	Namespace string
	CertPEM   string
}

// ListTLSStores 按 traefik.io、traefik.containo.us 的优先级读取 TLSStore。
// 只有前一组不存在或为空时才读取后备组，避免同一逻辑 Store 的旧副本覆盖新版本。
func (m *Manager) ListTLSStores(ctx context.Context) ([]TLSStoreInfo, string, error) {
	selectedGroup := ""
	for _, group := range knownTraefikAPIGroups {
		path := fmt.Sprintf("/apis/%s/v1alpha1/tlsstores", group)
		result, err := m.restRequest(ctx, http.MethodGet, path, nil)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, selectedGroup, fmt.Errorf("list TLSStore group %s: %w", group, err)
		}
		selectedGroup = group
		items, _ := result["items"].([]interface{})
		stores := make([]TLSStoreInfo, 0, len(items))
		for _, item := range items {
			obj, _ := item.(map[string]interface{})
			info, ok := parseTLSStoreInfo(obj, group)
			if ok {
				stores = append(stores, info)
			}
		}
		if len(stores) > 0 {
			return stores, group, nil
		}
	}
	return []TLSStoreInfo{}, selectedGroup, nil
}

func parseTLSStoreInfo(obj map[string]interface{}, group string) (TLSStoreInfo, bool) {
	metadata, _ := obj["metadata"].(map[string]interface{})
	name, _ := metadata["name"].(string)
	namespace, _ := metadata["namespace"].(string)
	spec, _ := obj["spec"].(map[string]interface{})
	defaultCert, _ := spec["defaultCertificate"].(map[string]interface{})
	secretName, _ := defaultCert["secretName"].(string)
	if name == "" || namespace == "" || secretName == "" {
		return TLSStoreInfo{}, false
	}
	return TLSStoreInfo{
		Name: name, Namespace: namespace, APIGroup: group, SecretName: secretName,
	}, true
}

// ListIngressTLS 读取所有命名空间的 Ingress TLS 引用。
func (m *Manager) ListIngressTLS(ctx context.Context) ([]IngressTLSInfo, error) {
	list, err := m.client.NetworkingV1().Ingresses("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list Ingresses: %w", err)
	}
	result := make([]IngressTLSInfo, 0)
	for i := range list.Items {
		ingress := &list.Items[i]
		for _, tlsSpec := range ingress.Spec.TLS {
			result = append(result, IngressTLSInfo{
				IngressName: ingress.Name,
				Namespace:   ingress.Namespace,
				Hosts:       append([]string(nil), tlsSpec.Hosts...),
				SecretName:  tlsSpec.SecretName,
			})
		}
	}
	return result, nil
}

// ListTLSSecrets 读取所有命名空间的 kubernetes.io/tls Secret。
func (m *Manager) ListTLSSecrets(ctx context.Context) ([]TLSSecretInfo, error) {
	list, err := m.client.CoreV1().Secrets("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list Secrets: %w", err)
	}
	result := make([]TLSSecretInfo, 0)
	for i := range list.Items {
		secret := &list.Items[i]
		if secret.Type != corev1.SecretTypeTLS {
			continue
		}
		certPEM := secret.Data[corev1.TLSCertKey]
		if len(certPEM) == 0 {
			continue
		}
		result = append(result, TLSSecretInfo{
			Name: secret.Name, Namespace: secret.Namespace, CertPEM: string(certPEM),
		})
	}
	return result, nil
}
