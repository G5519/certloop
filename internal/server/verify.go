package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

const defaultVerifyTimeout = 15 * time.Second

// VerifyResponse 是只读证书校验的稳定 API 契约。
type VerifyResponse struct {
	Domain               string `json:"domain"`
	Match                bool   `json:"match"`
	ClusterFingerprint   string `json:"cluster_fingerprint"`
	CertDFingerprint     string `json:"certd_fingerprint"`
	ClusterDaysRemaining int    `json:"cluster_days_remaining"`
	Error                string `json:"error"`
}

// VerifyError 为校验失败携带明确的 HTTP 状态语义。
type VerifyError struct {
	Status  int
	Message string
}

func (e *VerifyError) Error() string {
	return e.Message
}

// NewVerifyError 创建可映射为 HTTP 响应的校验错误。
func NewVerifyError(status int, message string) error {
	return &VerifyError{Status: status, Message: message}
}

func (h *Handler) handleVerify(w http.ResponseWriter, r *http.Request) {
	if h.VerifyFunc == nil {
		h.writeJSON(w, http.StatusServiceUnavailable,
			VerifyResponse{Domain: strings.TrimSpace(r.URL.Query().Get("domain")), Error: "校验功能未配置"})
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))), ".")
	if domain == "" {
		h.writeJSON(w, http.StatusBadRequest, VerifyResponse{Error: "domain 参数不能为空"})
		return
	}

	timeout := h.VerifyTimeout
	if timeout <= 0 {
		timeout = defaultVerifyTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	response, err := h.VerifyFunc(ctx, domain)
	if response.Domain == "" {
		response.Domain = domain
	}
	if err != nil {
		var verifyErr *VerifyError
		status := http.StatusBadGateway
		message := "证书校验失败"
		if errors.As(err, &verifyErr) {
			status = verifyErr.Status
			message = verifyErr.Message
		}
		response.Match = false
		response.Error = message
		h.writeJSON(w, status, response)
		return
	}
	h.writeJSON(w, http.StatusOK, response)
}
