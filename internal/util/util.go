// Package util 提供跨包共享的通用工具函数。
package util

import (
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// IsPlaceholder 检测字符串是否为占位符（未填写真实值）。
func IsPlaceholder(s string) bool {
	lower := strings.ToLower(s)
	patterns := []string{"your_", "change_me", "placeholder", "xxxx", "todo", "改这里", "<"}
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// NormalizeURL 规范化 URL：去除空白和尾部斜杠，缺少 scheme 时自动添加 https://。
func NormalizeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return s
	}
	s = strings.TrimRight(s, "/")
	if strings.Contains(s, "://") {
		return s
	}
	return "https://" + s
}

// SetupLogger 初始化 JSON 全局 logger，日志写入 stderr 并支持 LOG_LEVEL。
// 返回配置好的 logger 实例。
func SetupLogger() *slog.Logger {
	levelStr := os.Getenv("LOG_LEVEL")
	if levelStr == "" {
		levelStr = "INFO"
	}
	var lvl slog.Level
	switch levelStr {
	case "DEBUG":
		lvl = slog.LevelDebug
	case "WARN":
		lvl = slog.LevelWarn
	case "ERROR":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	handler := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})
	logger := slog.New(handler)
	slog.SetDefault(logger)
	return logger
}

// ComponentLogger 是按组件标签延迟解析默认 logger 的日志包装。
// 包级变量若在 init 阶段直接捕获 slog.With(...)，会固化 SetupLogger
// 之前的默认 handler（转发 std log 的文本格式），导致日志被 JSON 包装
// 后出现 "INFO msg k=v" 的扁平形态；改为调用时解析即可随 SetupLogger
// 切换到 JSON handler。
type ComponentLogger struct {
	component string
	attrs     []any
}

// NewComponentLogger 创建带组件标签的延迟解析日志包装。
func NewComponentLogger(component string) ComponentLogger {
	return ComponentLogger{component: component}
}

// With 追加属性并返回新实例（不修改原实例）。
func (l ComponentLogger) With(args ...any) ComponentLogger {
	merged := make([]any, 0, len(l.attrs)+len(args))
	merged = append(merged, l.attrs...)
	merged = append(merged, args...)
	return ComponentLogger{component: l.component, attrs: merged}
}

func (l ComponentLogger) logger() *slog.Logger {
	return slog.Default().With("component", l.component).With(l.attrs...)
}

// Info 记录 INFO 级别日志。
func (l ComponentLogger) Info(msg string, args ...any) { l.logger().Info(msg, args...) }

// Warn 记录 WARN 级别日志。
func (l ComponentLogger) Warn(msg string, args ...any) { l.logger().Warn(msg, args...) }

// Error 记录 ERROR 级别日志。
func (l ComponentLogger) Error(msg string, args ...any) { l.logger().Error(msg, args...) }

// Debug 记录 DEBUG 级别日志。
func (l ComponentLogger) Debug(msg string, args ...any) { l.logger().Debug(msg, args...) }

// Truncate 按 rune 截断字符串到 n 个字符，避免切出无效 UTF-8。
func Truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}

// ParseRetryAfter 解析 Retry-After 的秒数或 HTTP-date 格式。
func ParseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds < 0 {
			return 0, false
		}
		const maxRetryAfter = time.Duration(1<<63 - 1)
		if seconds > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter, true
		}
		return time.Duration(seconds) * time.Second, true
	}
	if when, err := http.ParseTime(value); err == nil {
		wait := when.Sub(now)
		if wait < 0 {
			wait = 0
		}
		return wait, true
	}
	return 0, false
}
