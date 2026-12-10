package k8s

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestUpdateTLSSecretPreservesExistingMetadata(t *testing.T) {
	existing := &corev1.Secret{
		TypeMeta: metav1.TypeMeta{Kind: "Secret", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            "default-ssl-cert",
			Namespace:       "kube-system",
			ResourceVersion: "42",
			Labels:          map[string]string{"app": "ingress"},
			Annotations:     map[string]string{"owner": "platform"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "traefik",
			}},
			Finalizers: []string{"example.com/keep"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       []byte("old-cert"),
			corev1.TLSPrivateKeyKey: []byte("old-key"),
			"ca.crt":                []byte("existing-ca"),
		},
	}

	var updated corev1.Secret
	manager := newManagerWithTransport(t, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.Method {
		case http.MethodGet:
			return testHTTPResponse(http.StatusOK, existing), nil
		case http.MethodPut:
			if err := json.NewDecoder(request.Body).Decode(&updated); err != nil {
				t.Fatalf("decode update request: %v", err)
			}
			return testHTTPResponse(http.StatusOK, &updated), nil
		default:
			t.Fatalf("unexpected method %s", request.Method)
			return nil, nil
		}
	}))

	if err := manager.UpdateTLSSecret(context.Background(),
		"default-ssl-cert", "kube-system", "new-cert", "new-key"); err != nil {
		t.Fatalf("UpdateTLSSecret() error = %v", err)
	}

	if got := updated.Labels["app"]; got != "ingress" {
		t.Fatalf("label app = %q, want ingress", got)
	}
	if got := updated.Annotations["owner"]; got != "platform" {
		t.Fatalf("annotation owner = %q, want platform", got)
	}
	if len(updated.OwnerReferences) != 1 || updated.OwnerReferences[0].Name != "traefik" {
		t.Fatalf("ownerReferences = %+v, want preserved traefik reference", updated.OwnerReferences)
	}
	if len(updated.Finalizers) != 1 || updated.Finalizers[0] != "example.com/keep" {
		t.Fatalf("finalizers = %v, want preserved", updated.Finalizers)
	}
	if string(updated.Data[corev1.TLSCertKey]) != "new-cert" ||
		string(updated.Data[corev1.TLSPrivateKeyKey]) != "new-key" {
		t.Fatalf("data = %q/%q, want updated TLS data",
			updated.Data[corev1.TLSCertKey], updated.Data[corev1.TLSPrivateKeyKey])
	}
	if got := string(updated.Data["ca.crt"]); got != "existing-ca" {
		t.Fatalf("ca.crt = %q, want existing CA preserved", got)
	}
}

func TestUpdateTLSSecretDoesNotCreateAfterGetServerError(t *testing.T) {
	requests := 0
	manager := newManagerWithTransport(t, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Method != http.MethodGet {
			t.Fatalf("unexpected method %s after GET failure", request.Method)
		}
		return testHTTPResponse(http.StatusInternalServerError, &metav1.Status{
			TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
			Status:   metav1.StatusFailure,
			Code:     http.StatusInternalServerError,
		}), nil
	}))

	err := manager.UpdateTLSSecret(context.Background(),
		"default-ssl-cert", "kube-system", "new-cert", "new-key")
	if err == nil {
		t.Fatal("UpdateTLSSecret() error = nil, want GET error")
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want only GET", requests)
	}
}
