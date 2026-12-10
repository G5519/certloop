// Package certd 提供 CertD 证书管理平台 API 客户端（只读操作）。
//
// 认证: x-certd-token = base64(content) + "." + base64(sign)
//
//	sign = hex(md5(content + keySecret))
package certd

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"
)

// BuildToken 构建 x-certd-token 认证头。
// 使用 MD5 签名以匹配上游 CertD API 要求。
// 支持 ±5 分钟时钟偏差容错。
func BuildToken(keyID, keySecret string, t int64) string {
	content := fmt.Sprintf(
		`{"keyId":"%s","t":%d,"encrypt":false,"signType":"md5"}`,
		keyID, t,
	)
	hash := md5.Sum([]byte(content + keySecret))
	sign := hex.EncodeToString(hash[:])
	return base64.StdEncoding.EncodeToString([]byte(content)) + "." +
		base64.StdEncoding.EncodeToString([]byte(sign))
}

// BuildTokenNow 使用当前时间戳构建 token。
func BuildTokenNow(keyID, keySecret string) string {
	return BuildToken(keyID, keySecret, time.Now().Unix())
}
