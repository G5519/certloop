package k8s

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

func TestRESTForbiddenSentinelIsNotRetried(t *testing.T) {
	requests := 0
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests++
		return forbiddenTestResponse(), nil
	})

	manager := &Manager{
		restConf:   &rest.Config{Host: "https://test.invalid"},
		restClient: &http.Client{Transport: transport},
	}
	_, err := manager.restRequest(context.Background(), http.MethodGet, "/forbidden", nil)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("restRequest error = %v, want ErrForbidden", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1 (403 must not be retried)", requests)
	}
}

func TestRESTRetryClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "rate limited", err: &httpStatusError{code: http.StatusTooManyRequests}, want: true},
		{name: "server error", err: &httpStatusError{code: http.StatusBadGateway}, want: true},
		{name: "client error", err: &httpStatusError{code: http.StatusBadRequest}, want: false},
		{name: "unauthorized", err: &httpStatusError{code: http.StatusUnauthorized}, want: false},
		{name: "network", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}, want: true},
		{name: "truncated response", err: io.ErrUnexpectedEOF, want: true},
		{name: "not found sentinel", err: ErrNotFound, want: false},
		{name: "generic", err: errors.New("decode failed"), want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isRetryableRESTError(test.err); got != test.want {
				t.Fatalf("isRetryableRESTError(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

func TestRESTClientErrorIsNotRetried(t *testing.T) {
	requests := 0
	manager := &Manager{
		restConf: &rest.Config{Host: "https://test.invalid"},
		restClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			requests++
			return testHTTPResponse(http.StatusBadRequest, map[string]string{"error": "bad request"}), nil
		})},
	}
	_, err := manager.restRequest(context.Background(), http.MethodGet, "/bad-request", nil)
	if err == nil {
		t.Fatal("restRequest() error = nil, want HTTP 400")
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1 (4xx must not be retried)", requests)
	}
}

func TestRESTStatusErrorCapturesRetryAfter(t *testing.T) {
	manager := &Manager{
		restConf: &rest.Config{Host: "https://test.invalid"},
		restClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			response := testHTTPResponse(
				http.StatusTooManyRequests, map[string]string{"error": "slow down"})
			response.Header.Set("Retry-After", "5")
			return response, nil
		})},
	}

	_, err := manager.restRequestOnce(context.Background(), http.MethodGet, "/limited", nil)
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("error = %v, want httpStatusError", err)
	}
	if !statusErr.hasRetryAfter || statusErr.retryAfter != 5*time.Second {
		t.Fatalf("Retry-After = %s/%v, want 5s/true",
			statusErr.retryAfter, statusErr.hasRetryAfter)
	}
}

func TestRESTRetryUsesRetryAfterHeader(t *testing.T) {
	requests := 0
	manager := &Manager{
		restConf: &rest.Config{Host: "https://test.invalid"},
		restClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			requests++
			if requests == 1 {
				response := testHTTPResponse(
					http.StatusTooManyRequests, map[string]string{"error": "slow down"})
				response.Header.Set("Retry-After", "0")
				return response, nil
			}
			return testHTTPResponse(http.StatusOK, map[string]string{"status": "ok"}), nil
		})},
	}

	startedAt := time.Now()
	if _, err := manager.restRequestWithRetry(
		context.Background(), http.MethodGet, "/limited", nil, 1); err != nil {
		t.Fatalf("restRequestWithRetry() error = %v", err)
	}
	if elapsed := time.Since(startedAt); elapsed >= 900*time.Millisecond {
		t.Fatalf("retry took %s, Retry-After: 0 was not honored", elapsed)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want one retry", requests)
	}
}
