package util

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestTruncatePreservesUTF8(t *testing.T) {
	const input = "证书续期失败"
	if got := Truncate(input, 4); got != "证书续期" {
		t.Fatalf("Truncate() = %q, want %q", got, "证书续期")
	}
	if got := Truncate(input, 20); got != input {
		t.Fatalf("Truncate() = %q, want unchanged input", got)
	}
	if got := Truncate(input, 0); got != "" {
		t.Fatalf("Truncate() = %q, want empty", got)
	}
}

func TestSetupLoggerWritesJSONToStderr(t *testing.T) {
	t.Setenv("LOG_LEVEL", "INFO")
	oldStderr := os.Stderr
	oldDefault := slog.Default()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error = %v", err)
	}
	os.Stderr = writer
	t.Cleanup(func() {
		os.Stderr = oldStderr
		slog.SetDefault(oldDefault)
		_ = reader.Close()
	})

	logger := SetupLogger()
	logger.Info("json log test", "key", "value")
	if err := writer.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}

	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stderr pipe: %v", err)
	}
	var entry map[string]interface{}
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("log output %q is not JSON: %v", data, err)
	}
	if entry["level"] != "INFO" || entry["msg"] != "json log test" || entry["key"] != "value" {
		t.Fatalf("log entry = %#v, want level/msg/key fields", entry)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		value string
		want  time.Duration
		ok    bool
	}{
		{name: "seconds", value: "7", want: 7 * time.Second, ok: true},
		{name: "zero seconds", value: "0", want: 0, ok: true},
		{name: "http date", value: now.Add(90 * time.Second).Format(http.TimeFormat), want: 90 * time.Second, ok: true},
		{name: "past date", value: now.Add(-time.Minute).Format(http.TimeFormat), want: 0, ok: true},
		{name: "invalid", value: "later", ok: false},
		{name: "negative", value: "-1", ok: false},
		{name: "empty", value: "", ok: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := ParseRetryAfter(test.value, now)
			if got != test.want || ok != test.ok {
				t.Fatalf("ParseRetryAfter(%q) = %s/%v, want %s/%v",
					test.value, got, ok, test.want, test.ok)
			}
		})
	}
}
