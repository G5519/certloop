package k8s

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

func TestApplyTLSStoreOnlyChangesDefaultCertificate(t *testing.T) {
	existing := map[string]interface{}{
		"apiVersion": "traefik.io/v1alpha1",
		"kind":       "TLSStore",
		"metadata": map[string]interface{}{
			"name":            "default",
			"namespace":       "apps",
			"resourceVersion": "42",
			"labels":          map[string]interface{}{"owner": "platform"},
			"annotations":     map[string]interface{}{"keep": "true"},
			"ownerReferences": []interface{}{map[string]interface{}{
				"apiVersion": "apps/v1", "kind": "Deployment", "name": "traefik",
			}},
		},
		"spec": map[string]interface{}{
			"defaultCertificate": map[string]interface{}{"secretName": "old-cert"},
			"certificates":       []interface{}{"keep-cert"},
		},
	}

	var updated map[string]interface{}
	manager := &Manager{
		traefikAPIGroup: "traefik.io",
		restConf:        &rest.Config{Host: "https://test.invalid"},
		restClient: &http.Client{Transport: roundTripFunc(
			func(request *http.Request) (*http.Response, error) {
				switch request.Method {
				case http.MethodGet:
					return testHTTPResponse(http.StatusOK, existing), nil
				case http.MethodPut:
					if err := json.NewDecoder(request.Body).Decode(&updated); err != nil {
						t.Fatalf("decode TLSStore PUT: %v", err)
					}
					return testHTTPResponse(http.StatusOK, updated), nil
				default:
					t.Fatalf("unexpected method %s", request.Method)
					return nil, nil
				}
			}),
		},
	}

	if err := manager.ApplyTLSStore(
		context.Background(), "default", "apps", "new-cert"); err != nil {
		t.Fatalf("ApplyTLSStore() error = %v", err)
	}
	metadata := updated["metadata"].(map[string]interface{})
	if metadata["resourceVersion"] != "42" {
		t.Fatalf("resourceVersion = %v, want preserved 42", metadata["resourceVersion"])
	}
	if !reflect.DeepEqual(metadata["labels"], map[string]interface{}{"owner": "platform"}) {
		t.Fatalf("labels = %#v, want preserved", metadata["labels"])
	}
	if !reflect.DeepEqual(metadata["annotations"], map[string]interface{}{"keep": "true"}) {
		t.Fatalf("annotations = %#v, want preserved", metadata["annotations"])
	}
	ownerRefs, ok := metadata["ownerReferences"].([]interface{})
	if !ok || len(ownerRefs) != 1 {
		t.Fatalf("ownerReferences = %#v, want preserved", metadata["ownerReferences"])
	}
	spec := updated["spec"].(map[string]interface{})
	if !reflect.DeepEqual(spec["certificates"], []interface{}{"keep-cert"}) {
		t.Fatalf("spec.certificates = %#v, want preserved", spec["certificates"])
	}
	defaultCert := spec["defaultCertificate"].(map[string]interface{})
	if defaultCert["secretName"] != "new-cert" {
		t.Fatalf("defaultCertificate = %#v, want new-cert", defaultCert)
	}
}

func TestUpdateIngressTLSRejectsMissingHostWithoutWrite(t *testing.T) {
	putCalls := 0
	ingress := &networkingv1.Ingress{
		TypeMeta: metav1.TypeMeta{Kind: "Ingress", APIVersion: "networking.k8s.io/v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "example", Namespace: "apps", ResourceVersion: "9",
		},
		Spec: networkingv1.IngressSpec{
			TLS: []networkingv1.IngressTLS{{
				Hosts: []string{"other.example.com"}, SecretName: "other-cert",
			}},
		},
	}
	manager := newManagerWithTransport(t, roundTripFunc(
		func(request *http.Request) (*http.Response, error) {
			switch request.Method {
			case http.MethodGet:
				return testHTTPResponse(http.StatusOK, ingress), nil
			case http.MethodPut:
				putCalls++
				return testHTTPResponse(http.StatusOK, ingress), nil
			default:
				t.Fatalf("unexpected method %s", request.Method)
				return nil, nil
			}
		}),
	)

	err := manager.UpdateIngressTLS(
		context.Background(), "example", "apps", "new-cert", "missing.example.com")
	if err == nil || !strings.Contains(err.Error(), "no TLS entry for host") {
		t.Fatalf("UpdateIngressTLS() error = %v, want strict host match error", err)
	}
	if putCalls != 0 {
		t.Fatalf("PUT calls = %d, want 0 when host does not match", putCalls)
	}
}

func TestSetIngressTLSSecretUpdatesOnlyMatchingHost(t *testing.T) {
	ingress := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "example", Namespace: "apps"},
		Spec: networkingv1.IngressSpec{
			TLS: []networkingv1.IngressTLS{
				{Hosts: []string{"first.example.com"}, SecretName: "first-cert"},
				{Hosts: []string{"target.example.com"}, SecretName: "old-cert"},
			},
		},
	}
	if err := setIngressTLSSecret(ingress, "new-cert", "target.example.com"); err != nil {
		t.Fatalf("setIngressTLSSecret() error = %v", err)
	}
	if ingress.Spec.TLS[0].SecretName != "first-cert" ||
		ingress.Spec.TLS[1].SecretName != "new-cert" {
		t.Fatalf("TLS entries = %+v, want only matching host updated", ingress.Spec.TLS)
	}
}
