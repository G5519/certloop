package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSendDingTalkErrorsDoNotExposeCredentials(t *testing.T) {
	const (
		accessToken = "top-secret-access-token"
		signingKey  = "top-secret-signing-key"
	)

	webhook := "https://oapi.dingtalk.com/robot/send?access_token=" + accessToken
	withDingTalkTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Header:     make(http.Header),
			Body:       http.NoBody,
		}, nil
	}))

	err := SendDingTalk(context.Background(), webhook, signingKey, CertAlert{
		Domain: "example.com", Action: "renewed",
	})
	if err == nil {
		t.Fatal("SendDingTalk() error = nil, want HTTP error")
	}
	assertDingTalkErrorSanitized(t, err.Error(), webhook, accessToken, signingKey)
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("error = %q, want HTTP status classification", err)
	}
}

func TestSendDingTalkNetworkErrorIsSanitized(t *testing.T) {
	const (
		accessToken = "network-secret-token"
		signingKey  = "network-secret-signing-key"
	)

	webhook := "https://oapi.dingtalk.com/robot/send?access_token=" + accessToken
	withDingTalkTransport(t, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed for " + request.URL.String() + " with " + signingKey)
	}))

	err := SendDingTalk(context.Background(), webhook, signingKey, CertAlert{
		Domain: "example.com", Action: "renewed",
	})
	if err == nil {
		t.Fatal("SendDingTalk() error = nil, want network error")
	}
	assertDingTalkErrorSanitized(t, err.Error(), webhook, accessToken, signingKey)
}

func TestSendDingTalkMarkdownHeartbeatPayload(t *testing.T) {
	var payload DingTalkMessage
	withDingTalkTransport(t, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatalf("read request body: %v", err)
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body: io.NopCloser(strings.NewReader(
				`{"errcode":0,"errmsg":"ok"}`)),
		}, nil
	}))

	const title = "⛓️ 外联链路心跳 · 2026-12-09 12:00:00 CST"
	if err := SendDingTalkMarkdown(
		context.Background(), "https://oapi.dingtalk.com/robot/send", "", title,
		"## "+title+"\n\n> 周期外联检测。"); err != nil {
		t.Fatalf("SendDingTalkMarkdown() error = %v", err)
	}
	if payload.MsgType != "markdown" || payload.Markdown.Title != title {
		t.Fatalf("payload = %+v, want markdown heartbeat title", payload)
	}
	if !strings.Contains(payload.Markdown.Text, title) {
		t.Fatalf("markdown text = %q, want heartbeat title", payload.Markdown.Text)
	}
}

func TestSendDingTalkRejectsBusinessError(t *testing.T) {
	withDingTalkHandler(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":310000,"errmsg":"invalid access token"}`))
	}))

	err := SendDingTalkMarkdown(
		context.Background(), "https://oapi.dingtalk.com/robot/send", "", "heartbeat", "heartbeat")
	if err == nil {
		t.Fatal("SendDingTalkMarkdown() error = nil, want business error")
	}
	if !strings.Contains(err.Error(), "dingtalk errcode=310000: invalid access token") {
		t.Fatalf("error = %q, want errcode classification", err)
	}
}

func TestSendDingTalkAcceptsSuccessResponse(t *testing.T) {
	withDingTalkHandler(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))

	if err := SendDingTalkMarkdown(
		context.Background(), "https://oapi.dingtalk.com/robot/send", "", "heartbeat", "heartbeat"); err != nil {
		t.Fatalf("SendDingTalkMarkdown() error = %v", err)
	}
}

func TestSendDingTalkRejectsInvalidJSONResponse(t *testing.T) {
	withDingTalkHandler(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`not-json`))
	}))

	err := SendDingTalkMarkdown(
		context.Background(), "https://oapi.dingtalk.com/robot/send", "", "heartbeat", "heartbeat")
	if err == nil || !strings.Contains(err.Error(), "invalid response format") {
		t.Fatalf("error = %v, want invalid response format", err)
	}
}

func TestSendDingTalkRejectsHTTPError(t *testing.T) {
	withDingTalkHandler(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))

	err := SendDingTalkMarkdown(
		context.Background(), "https://oapi.dingtalk.com/robot/send", "", "heartbeat", "heartbeat")
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("error = %v, want HTTP 500", err)
	}
}

func TestSendDingTalkRetriesNetworkErrorOnce(t *testing.T) {
	attempts := 0
	withDingTalkTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		return nil, errors.New("temporary transport failure")
	}))

	err := SendDingTalkMarkdown(
		context.Background(), "https://oapi.dingtalk.com/robot/send", "", "heartbeat", "heartbeat")
	if err == nil {
		t.Fatal("SendDingTalkMarkdown() error = nil, want network failure")
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want exactly one retry", attempts)
	}
}

func assertDingTalkErrorSanitized(t *testing.T, message, fullURL, accessToken, signingKey string) {
	t.Helper()
	for _, forbidden := range []string{
		accessToken, signingKey, "token", "access_token", "sign=", "http://", fullURL,
	} {
		if forbidden != "" && strings.Contains(message, forbidden) {
			t.Fatalf("error = %q, must not contain %q", message, forbidden)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func withDingTalkTransport(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	original := dingTalkHTTPClient
	dingTalkHTTPClient = &http.Client{Transport: transport}
	t.Cleanup(func() {
		dingTalkHTTPClient = original
	})
}

func withDingTalkHandler(t *testing.T, handler http.Handler) {
	t.Helper()
	withDingTalkTransport(t, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder.Result(), nil
	}))
}
