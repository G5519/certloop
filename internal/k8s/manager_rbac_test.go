package k8s

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestUpdateTLSSecretForbiddenClassification(t *testing.T) {
	tests := []struct {
		name       string
		respond    roundTripFunc
		wantDetail string
	}{
		{
			name: "get forbidden",
			respond: func(*http.Request) (*http.Response, error) {
				return forbiddenTestResponse(), nil
			},
			wantDetail: "get TLS Secret kube-system/default-ssl-cert",
		},
		{
			name: "update forbidden",
			respond: func(request *http.Request) (*http.Response, error) {
				if request.Method == http.MethodGet {
					return testHTTPResponse(http.StatusOK, &corev1.Secret{
						TypeMeta: metav1.TypeMeta{Kind: "Secret", APIVersion: "v1"},
						ObjectMeta: metav1.ObjectMeta{
							Name: "default-ssl-cert", Namespace: "kube-system",
							ResourceVersion: "1",
						},
					}), nil
				}
				return forbiddenTestResponse(), nil
			},
			wantDetail: "update TLS Secret kube-system/default-ssl-cert",
		},
		{
			name: "create forbidden",
			respond: func(request *http.Request) (*http.Response, error) {
				if request.Method == http.MethodGet {
					return testHTTPResponse(http.StatusNotFound, &metav1.Status{
						TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
						Status:   metav1.StatusFailure,
						Reason:   metav1.StatusReasonNotFound,
						Code:     http.StatusNotFound,
					}), nil
				}
				return forbiddenTestResponse(), nil
			},
			wantDetail: "白名单未授权且 Secret 需预建",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manager := newManagerWithTransport(t, test.respond)
			err := manager.UpdateTLSSecret(
				context.Background(), "default-ssl-cert", "kube-system", "cert", "key")
			if err == nil {
				t.Fatal("UpdateTLSSecret returned nil error")
			}
			if !strings.Contains(err.Error(), "rbac_denied") ||
				!strings.Contains(err.Error(), test.wantDetail) {
				t.Fatalf("error = %q, want rbac_denied and %q", err, test.wantDetail)
			}
			if !IsForbidden(err) {
				t.Fatalf("IsForbidden(%v) = false, want true", err)
			}
		})
	}
}
