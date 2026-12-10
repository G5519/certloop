package k8s

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func testHTTPResponse(status int, value interface{}) *http.Response {
	body, _ := json.Marshal(value)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func forbiddenTestResponse() *http.Response {
	return testHTTPResponse(http.StatusForbidden, &metav1.Status{
		TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   metav1.StatusFailure,
		Message:  "secrets is forbidden",
		Reason:   metav1.StatusReasonForbidden,
		Code:     http.StatusForbidden,
	})
}

func newManagerWithTransport(t *testing.T, transport http.RoundTripper) *Manager {
	t.Helper()
	conf := &rest.Config{Host: "https://test.invalid", Transport: transport}
	// 与生产路径 newManagerFromConfig 同源钉定 JSON，见 pinJSONContentType。
	pinJSONContentType(conf)
	client, err := kubernetes.NewForConfig(conf)
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig() error = %v", err)
	}
	return &Manager{client: client}
}
