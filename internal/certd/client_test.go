package certd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseDomains_String(t *testing.T) {
	result := parseDomains("example.com")
	if result != "example.com" {
		t.Errorf("got %q, want %q", result, "example.com")
	}
}

func TestParseDomains_Array(t *testing.T) {
	result := parseDomains([]interface{}{"example.com", "www.example.com"})
	if result != "example.com,www.example.com" {
		t.Errorf("got %q, want %q", result, "example.com,www.example.com")
	}
}

func TestParseDomains_Empty(t *testing.T) {
	if parseDomains(nil) != "" {
		t.Error("expected empty string for nil")
	}
	if parseDomains(42) != "" {
		t.Error("expected empty string for int")
	}
}

func TestParseDomains_ArrayWithNonString(t *testing.T) {
	result := parseDomains([]interface{}{"a.com", 123, "b.com"})
	if result != "a.com,b.com" {
		t.Errorf("got %q, want %q", result, "a.com,b.com")
	}
}

func TestParseTimestamp_Float64(t *testing.T) {
	// Millisecond timestamp (value > 1e12, should divide by 1000).
	ms := int64(parseTimestamp(float64(1735689600000)))
	if ms != 1735689600 {
		t.Errorf("ms timestamp: got %d, want 1735689600", ms)
	}

	// Second timestamp (value < 1e12, keep as-is).
	sec := int64(parseTimestamp(float64(1735689600)))
	if sec != 1735689600 {
		t.Errorf("sec timestamp: got %d, want 1735689600", sec)
	}
}

func TestParseTimestamp_JSONNumber(t *testing.T) {
	ms := int64(parseTimestamp(json.Number("1735689600000")))
	if ms != 1735689600 {
		t.Errorf("json.Number ms: got %d, want 1735689600", ms)
	}

	sec := int64(parseTimestamp(json.Number("1735689600")))
	if sec != 1735689600 {
		t.Errorf("json.Number sec: got %d, want 1735689600", sec)
	}
}

func TestParseTimestamp_String(t *testing.T) {
	ms := int64(parseTimestamp("1735689600000"))
	if ms != 1735689600 {
		t.Errorf("string ms: got %d, want 1735689600", ms)
	}

	sec := int64(parseTimestamp("1735689600"))
	if sec != 1735689600 {
		t.Errorf("string sec: got %d, want 1735689600", sec)
	}
}

func TestParseTimestamp_Invalid(t *testing.T) {
	if parseTimestamp("not-a-number") != 0 {
		t.Error("expected 0 for invalid string")
	}
	if parseTimestamp(nil) != 0 {
		t.Error("expected 0 for nil")
	}
}

func TestParseTimestamp_InvalidJSONNumber(t *testing.T) {
	if parseTimestamp(json.Number("abc")) != 0 {
		t.Error("expected 0 for invalid json.Number")
	}
}

func TestParseResponse_DomainsArray(t *testing.T) {
	body := []byte(`{
		"code": 0,
		"message": "success",
		"data": {
			"crt": "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----",
			"key": "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----",
			"detail": {
				"notAfter": 1735689600,
				"notBefore": 1704153600,
				"domains": ["example.com"]
			}
		}
	}`)

	certData, err := parseResponse(body, "example.com")
	if err != nil {
		t.Fatalf("parseResponse failed: %v", err)
	}
	if certData.Detail.Domains != "example.com" {
		t.Errorf("Domains = %s, want example.com", certData.Detail.Domains)
	}
	if certData.Detail.NotAfter != 1735689600 {
		t.Errorf("NotAfter = %d, want 1735689600", certData.Detail.NotAfter)
	}
}

func TestParseResponse_DomainsString(t *testing.T) {
	body := []byte(`{
		"code": 0,
		"message": "success",
		"data": {
			"crt": "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----",
			"key": "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----",
			"detail": {
				"notAfter": 1735689600,
				"notBefore": 1704153600,
				"domains": "example.com"
			}
		}
	}`)

	certData, err := parseResponse(body, "example.com")
	if err != nil {
		t.Fatalf("parseResponse failed: %v", err)
	}
	if certData.Detail.Domains != "example.com" {
		t.Errorf("Domains = %s, want example.com", certData.Detail.Domains)
	}
}

func TestParseResponse_CertNotFound(t *testing.T) {
	body := []byte(`{"code": 20011, "message": "cert not found"}`)
	_, err := parseResponse(body, "unknown.com")
	if err == nil {
		t.Fatal("expected error for cert not found")
	}
	if _, ok := err.(*CertNotFoundError); !ok {
		t.Errorf("expected CertNotFoundError, got %T", err)
	}
}

func TestParseResponse_EmptyData(t *testing.T) {
	body := []byte(`{"code": 0, "message": "success", "data": null}`)
	_, err := parseResponse(body, "example.com")
	if err == nil {
		t.Fatal("expected error for empty data")
	}
}

func TestCertNotFoundError(t *testing.T) {
	e := &CertNotFoundError{Domains: "test.com", Code: 20011}
	if e.Error() == "" {
		t.Error("Error() returned empty string")
	}
}

func TestSleepContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepContext(ctx, time.Second) {
		t.Error("sleepContext should return false when context cancelled")
	}
}

func TestBuildToken(t *testing.T) {
	token := BuildToken("key123", "secret456", 1735689600)
	if token == "" {
		t.Error("BuildToken returned empty string")
	}
	// Token format: base64(header).base64(signature)
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		t.Errorf("token should have exactly 2 parts separated by '.', got %d", len(parts))
	}
}

func TestConnectivityProbeHTTPAndBusinessSemantics(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		body          string
		wantConnected bool
		wantRetryable bool
		wantMessage   string
	}{
		{
			name: "success code", status: http.StatusOK, body: `{"code":0}`,
			wantConnected: true, wantMessage: "连接正常",
		},
		{
			name: "certificate not found code", status: http.StatusOK,
			body: `{"code":20011}`, wantConnected: true,
			wantMessage: "凭据有效，连接正常",
		},
		{
			name: "alternate not found code", status: http.StatusOK,
			body: `{"code":20013}`, wantConnected: true,
			wantMessage: "凭据有效，连接正常",
		},
		{
			name: "credential error", status: http.StatusOK,
			body: `{"code":1,"message":"bad credentials"}`, wantMessage: "凭据无效: bad credentials",
		},
		{
			name: "unknown business code remains tolerated", status: http.StatusOK,
			body: `{"code":98765}`, wantConnected: true, wantMessage: "连接正常（code=98765）",
		},
		{
			name: "missing code", status: http.StatusOK, body: `{}`,
			wantMessage: "invalid response format",
		},
		{
			name: "invalid json", status: http.StatusOK, body: `not-json`,
			wantMessage: "invalid response format",
		},
		{
			name: "http failure", status: http.StatusInternalServerError,
			body: `{"code":0}`, wantRetryable: true, wantMessage: "HTTP 500",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := connectivityTestClient(t, test.status, test.body, nil)
			result := testConnectivityResultOnce(context.Background(), client)
			if result.connected != test.wantConnected {
				t.Fatalf("connected = %v, want %v; message = %q",
					result.connected, test.wantConnected, result.message)
			}
			if result.retryable != test.wantRetryable {
				t.Fatalf("retryable = %v, want %v", result.retryable, test.wantRetryable)
			}
			if !strings.Contains(result.message, test.wantMessage) {
				t.Fatalf("message = %q, want %q", result.message, test.wantMessage)
			}
		})
	}
}

func TestConnectivityDoesNotRetryCredentialError(t *testing.T) {
	requests := 0
	client := connectivityTestClient(
		t, http.StatusOK, `{"code":1,"message":"bad credentials"}`, &requests)
	connected, message := TestConnectivity(context.Background(), client)
	if connected || !strings.Contains(message, "凭据无效") {
		t.Fatalf("TestConnectivity() = %v/%q, want credential failure", connected, message)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1 without retry", requests)
	}
}

func TestRetryWaitPrefersRetryAfterHeader(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		header http.Header
		want   time.Duration
	}{
		{
			name:   "seconds",
			header: http.Header{"Retry-After": []string{"9"}},
			want:   9 * time.Second,
		},
		{
			name: "http date",
			header: http.Header{
				"Retry-After": []string{now.Add(45 * time.Second).Format(http.TimeFormat)},
			},
			want: 45 * time.Second,
		},
		{
			name:   "fallback",
			header: http.Header{},
			want:   4 * time.Second,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := retryWait(2, test.header, now); got != test.want {
				t.Fatalf("retryWait() = %s, want %s", got, test.want)
			}
		})
	}
}

type certdRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn certdRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func connectivityTestClient(
	t *testing.T, status int, body string, requests *int,
) *Client {
	t.Helper()
	client, err := NewClient("https://certd.invalid", "key-id", "key-secret", nil)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	client.httpClient = &http.Client{Transport: certdRoundTripFunc(
		func(*http.Request) (*http.Response, error) {
			if requests != nil {
				*requests++
			}
			return &http.Response{
				StatusCode: status,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}
	return client
}
