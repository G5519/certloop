// Package notify 提供钉钉机器人 Webhook 告警通知。
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/G5519/certloop/internal/util"
)

const dingtalkTimeout = 10 * time.Second

const dingtalkResponseLimit = 4 << 10

var log = util.NewComponentLogger("notify")

var dingTalkHTTPClient = &http.Client{Timeout: dingtalkTimeout}

// DingTalkMessage 钉钉 Markdown 消息结构。
type DingTalkMessage struct {
	MsgType  string           `json:"msgtype"`
	Markdown DingTalkMarkdown `json:"markdown"`
	At       *DingTalkAt      `json:"at,omitempty"`
}

// DingTalkMarkdown 钉钉 Markdown 内容。
type DingTalkMarkdown struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

// DingTalkAt @提醒配置。
type DingTalkAt struct {
	AtMobiles []string `json:"atMobiles,omitempty"`
	IsAtAll   bool     `json:"isAtAll"`
}

// CertAlert 证书告警上下文。
type CertAlert struct {
	Domain        string
	DaysRemaining int
	Action        string // "expiring", "renewed", "renew_failed"
	Detail        string
}

// SendDingTalk 发送钉钉机器人 Webhook 消息。
func SendDingTalk(ctx context.Context, webhookURL, secret string, alert CertAlert) error {
	title, text := formatAlert(alert)

	msg := DingTalkMessage{
		MsgType: "markdown",
		Markdown: DingTalkMarkdown{
			Title: title,
			Text:  text,
		},
	}

	// 证书即将过期时 @所有人。
	if alert.Action == "expiring" {
		msg.At = &DingTalkAt{IsAtAll: true}
	}
	return sendDingTalkMessage(ctx, webhookURL, secret, msg)
}

// SendDingTalkMarkdown 发送调用方提供的 Markdown，用于外联链路心跳等非证书通知。
func SendDingTalkMarkdown(ctx context.Context, webhookURL, secret, title, text string) error {
	return sendDingTalkMessage(ctx, webhookURL, secret, DingTalkMessage{
		MsgType: "markdown",
		Markdown: DingTalkMarkdown{
			Title: title,
			Text:  text,
		},
	})
}

func sendDingTalkMessage(ctx context.Context, webhookURL, secret string, msg DingTalkMessage) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal dingtalk message: %w", err)
	}

	url := webhookURL
	if secret != "" {
		url = signURL(webhookURL, secret)
	}

	for attempt := 1; attempt <= 2; attempt++ {
		retryable, err := sendDingTalkAttempt(ctx, url, body, webhookURL)
		if err == nil {
			log.Info("dingtalk notification sent", "title", msg.Markdown.Title)
			return nil
		}
		if !retryable || attempt == 2 || ctx.Err() != nil {
			return err
		}
		log.Debug("dingtalk transport failed, retrying once",
			"endpoint", safeDingTalkHost(webhookURL))
	}

	return fmt.Errorf("send dingtalk to %s failed", safeDingTalkHost(webhookURL))
}

func sendDingTalkAttempt(ctx context.Context, signedURL string, body []byte, webhookURL string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, signedURL, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("create dingtalk request for %s: invalid webhook",
			safeDingTalkHost(webhookURL))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := dingTalkHTTPClient.Do(req)
	if err != nil {
		return true, fmt.Errorf("send dingtalk to %s failed: %s",
			safeDingTalkHost(webhookURL), classifyDingTalkNetworkError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("dingtalk endpoint %s returned HTTP %d",
			safeDingTalkHost(webhookURL), resp.StatusCode)
	}

	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, dingtalkResponseLimit+1))
	if err != nil {
		return true, fmt.Errorf("read dingtalk response from %s failed: %s",
			safeDingTalkHost(webhookURL), classifyDingTalkNetworkError(err))
	}
	if len(responseBody) > dingtalkResponseLimit {
		return false, fmt.Errorf("dingtalk endpoint %s returned an oversized response",
			safeDingTalkHost(webhookURL))
	}

	var result struct {
		ErrCode *int   `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(responseBody, &result); err != nil || result.ErrCode == nil {
		return false, fmt.Errorf("dingtalk endpoint %s returned invalid response format",
			safeDingTalkHost(webhookURL))
	}
	if *result.ErrCode != 0 {
		return false, fmt.Errorf("dingtalk errcode=%d: %s",
			*result.ErrCode, util.Truncate(result.ErrMsg, 160))
	}
	return false, nil
}

func safeDingTalkHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return "configured endpoint"
	}
	return parsed.Host
}

func classifyDingTalkNetworkError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "network error"
	}
}

func formatAlert(alert CertAlert) (title, text string) {
	switch alert.Action {
	case "expiring":
		title = fmt.Sprintf("⚠️ SSL 证书即将过期 — %s", alert.Domain)
		text = fmt.Sprintf(
			"## ⚠️ SSL 证书即将过期\n\n"+
				"- **域名**: %s\n"+
				"- **剩余天数**: %d 天\n"+
				"- **详情**: %s\n\n"+
				"> 请检查 certloop 是否正常运行，或手动触发更新。",
			alert.Domain, alert.DaysRemaining, alert.Detail,
		)
	case "renewed":
		title = fmt.Sprintf("✅ SSL 证书已更新 — %s", alert.Domain)
		text = fmt.Sprintf(
			"## ✅ SSL 证书已更新\n\n"+
				"- **域名**: %s\n"+
				"- **操作**: 自动续期成功\n"+
				"- **详情**: %s\n\n"+
				"> 新证书已写入 K8s Secret 并生效。",
			alert.Domain, alert.Detail,
		)
	case "renew_failed":
		title = fmt.Sprintf("❌ SSL 证书续期失败 — %s", alert.Domain)
		text = fmt.Sprintf(
			"## ❌ SSL 证书续期失败\n\n"+
				"- **域名**: %s\n"+
				"- **剩余天数**: %d 天\n"+
				"- **失败原因**: %s\n\n"+
				"> 请检查证书管理平台和 K8s 集群状态，必要时手动处理。",
			alert.Domain, alert.DaysRemaining, alert.Detail,
		)
	case "discovery_diff":
		title = "🔎 证书自动发现变更"
		text = fmt.Sprintf(
			"## 🔎 证书自动发现变更\n\n"+
				"%s\n\n"+
				"> 新目标将在下一轮证书检查中处理。",
			alert.Detail,
		)
	default:
		title = "证书管理平台 SSL 通知"
		text = alert.Detail
	}
	return
}
