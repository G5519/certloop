// Package checker 提供 SSL/TLS 证书过期检查。
// 直连目标域名，读取完整证书信息（叶证书 + 中间 CA 证书）。
//
// 超时通过 net.Dialer{Timeout} 和 tls.DialWithDialer 局部控制，
// 避免修改全局默认超时带来的副作用。
package checker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/G5519/certloop/internal/store"
	"github.com/G5519/certloop/internal/util"
)

var log = util.NewComponentLogger("checker")

const minimumCertificateValidity = time.Hour

// ValidateCertificateForDomain 校验 CertD 返回的证书是否可以安全写入目标 Secret。
// 只有私钥匹配、SAN 覆盖域名且至少剩余一小时有效期时才允许写入。
func ValidateCertificateForDomain(crtPEM, keyPEM []byte, domain string) error {
	pair, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return fmt.Errorf("证书与私钥不匹配")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("证书与私钥不匹配: %w", err)
	}

	target := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if target == "" || (len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0) ||
		!certificateCoversDomain(leaf, target) {
		return fmt.Errorf("证书域名不匹配: %s/%s", certificateCommonName(leaf), certificateSANSummary(leaf))
	}

	now := time.Now()
	if !leaf.NotAfter.After(now.Add(minimumCertificateValidity)) {
		return fmt.Errorf("证书已过期或即将过期: %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func certificateCoversDomain(cert *x509.Certificate, target string) bool {
	for _, name := range cert.DNSNames {
		if strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".") == target {
			return true
		}
	}
	return cert.VerifyHostname(target) == nil
}

func certificateCommonName(cert *x509.Certificate) string {
	if cert.Subject.CommonName == "" {
		return "<empty>"
	}
	return cert.Subject.CommonName
}

func certificateSANSummary(cert *x509.Certificate) string {
	sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	if len(sans) == 0 {
		return "<empty>"
	}
	const maxSANSummary = 8
	if len(sans) > maxSANSummary {
		return fmt.Sprintf("%s 等 %d 项", strings.Join(sans[:maxSANSummary], ", "), len(sans))
	}
	return strings.Join(sans, ", ")
}

// ParseCertPEM 解析 PEM 编码的证书并返回 x509.Certificate。
func ParseCertPEM(pemData string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ComputeFingerprintSHA256 计算 PEM 证书的 SHA-256 指纹。
func ComputeFingerprintSHA256(certPEM string) (string, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", fmt.Errorf("failed to decode PEM certificate")
	}
	hash := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(hash[:]), nil
}

// BuildCertStatus 从已解析的 x509 证书构建 CertStatus。
// 导出版本供外部使用（如从 K8s Secret PEM 解析）。
func BuildCertStatus(cert *x509.Certificate, domain string) (*store.CertStatus, error) {
	return buildCertStatus(cert, domain)
}

func buildCertStatus(cert *x509.Certificate, domain string) (*store.CertStatus, error) {
	now := time.Now().UTC()

	daysRemaining := floorDaysRemaining(cert.NotAfter, now)
	hoursRemaining := int(cert.NotAfter.Sub(now).Hours())
	totalDuration := cert.NotAfter.Sub(cert.NotBefore)
	totalDays := int(totalDuration.Hours() / 24)
	if totalDays < 1 {
		totalDays = 1
	}

	elapsed := now.Sub(cert.NotBefore).Seconds()
	totalSecs := totalDuration.Seconds()
	elapsedPct := 0.0
	if totalSecs > 0 {
		elapsedPct = elapsed / totalSecs * 100
		if elapsedPct < 0 {
			elapsedPct = 0
		}
		if elapsedPct > 100 {
			elapsedPct = 100
		}
	}

	sha256FP := sha256Hex(cert.Raw)
	sha1FP := sha1Hex(cert.Raw)

	certPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}))

	sans := buildSANList(cert)
	subjectMap := x509NameToMap(cert.Subject)
	issuerMap := x509NameToMap(cert.Issuer)
	publicKeyType, publicKeyBits := certificatePublicKeyInfo(cert)
	selfSigned := bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
		cert.CheckSignatureFrom(cert) == nil

	caIssuers := ""
	if len(cert.IssuingCertificateURL) > 0 {
		caIssuers = cert.IssuingCertificateURL[0]
	}
	crlURL := ""
	if len(cert.CRLDistributionPoints) > 0 {
		crlURL = cert.CRLDistributionPoints[0]
	}

	status := &store.CertStatus{
		Domain:              domain,
		Subject:             cert.Subject.CommonName,
		Issuer:              cert.Issuer.CommonName,
		SubjectFull:         subjectMap,
		IssuerFull:          issuerMap,
		NotBefore:           cert.NotBefore.UTC().Format(time.RFC3339),
		NotBeforeDisplay:    cert.NotBefore.UTC().Format("2006-01-02"),
		NotAfter:            cert.NotAfter.UTC().Format(time.RFC3339),
		NotAfterDisplay:     cert.NotAfter.UTC().Format("2006-01-02 15:04:05"),
		DaysRemaining:       daysRemaining,
		HoursRemaining:      hoursRemaining,
		TotalDays:           totalDays,
		ElapsedPct:          elapsedPct,
		FingerprintSHA256:   sha256FP,
		FingerprintSHA1:     sha1FP,
		SerialNumber:        fmt.Sprintf("%x", cert.SerialNumber),
		Version:             cert.Version,
		SignatureAlgorithm:  cert.SignatureAlgorithm.String(),
		PublicKeyType:       publicKeyType,
		PublicKeyBits:       publicKeyBits,
		KeyUsage:            certificateKeyUsages(cert.KeyUsage),
		ExtKeyUsage:         certificateExtKeyUsages(cert.ExtKeyUsage),
		IsCA:                cert.IsCA,
		SelfSigned:          selfSigned,
		SubjectOrganization: append([]string(nil), cert.Subject.Organization...),
		SANList:             sans,
		CertPEM:             certPEM,
		CAIssuersURL:        caIssuers,
		CRLURL:              crlURL,
	}

	log.Info("certificate check complete",
		"domain", domain,
		"subject", status.Subject,
		"issuer", status.Issuer,
		"daysRemaining", daysRemaining,
		"sanCount", len(sans),
	)
	return status, nil
}

// floorDaysRemaining 使用整数时长运算向下取整，避免恰满整天时被浮点误差提前减一天。
func floorDaysRemaining(notAfter, now time.Time) int {
	const day = 24 * time.Hour
	remaining := notAfter.Sub(now)
	days := remaining / day
	if remaining%day < 0 {
		days--
	}
	return int(days)
}

func certificatePublicKeyInfo(cert *x509.Certificate) (string, int) {
	switch publicKey := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", publicKey.N.BitLen()
	case *ecdsa.PublicKey:
		if publicKey.Curve == nil || publicKey.Curve.Params() == nil {
			return "ECDSA", 0
		}
		return "ECDSA", publicKey.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", len(publicKey) * 8
	default:
		return "", 0
	}
}

func certificateKeyUsages(usage x509.KeyUsage) []string {
	known := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	result := make([]string, 0, len(known))
	for _, item := range known {
		if usage&item.bit != 0 {
			result = append(result, item.name)
		}
	}
	return result
}

func certificateExtKeyUsages(usages []x509.ExtKeyUsage) []string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny:                            "Any",
		x509.ExtKeyUsageServerAuth:                     "ServerAuth",
		x509.ExtKeyUsageClientAuth:                     "ClientAuth",
		x509.ExtKeyUsageCodeSigning:                    "CodeSigning",
		x509.ExtKeyUsageEmailProtection:                "EmailProtection",
		x509.ExtKeyUsageIPSECEndSystem:                 "IPSECEndSystem",
		x509.ExtKeyUsageIPSECTunnel:                    "IPSECTunnel",
		x509.ExtKeyUsageIPSECUser:                      "IPSECUser",
		x509.ExtKeyUsageTimeStamping:                   "TimeStamping",
		x509.ExtKeyUsageOCSPSigning:                    "OCSPSigning",
		x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "MicrosoftServerGatedCrypto",
		x509.ExtKeyUsageNetscapeServerGatedCrypto:      "NetscapeServerGatedCrypto",
		x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "MicrosoftCommercialCodeSigning",
		x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "MicrosoftKernelCodeSigning",
	}
	result := make([]string, 0, len(usages))
	for _, usage := range usages {
		if name, ok := names[usage]; ok {
			result = append(result, name)
		}
	}
	return result
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func sha1Hex(data []byte) string {
	h := sha1.Sum(data)
	return hex.EncodeToString(h[:])
}

func buildSANList(cert *x509.Certificate) []store.SANEntry {
	var sans []store.SANEntry
	for _, name := range cert.DNSNames {
		sans = append(sans, store.SANEntry{Type: "DNS", Value: name})
	}
	for _, ip := range cert.IPAddresses {
		sans = append(sans, store.SANEntry{Type: "IP", Value: ip.String()})
	}
	for _, email := range cert.EmailAddresses {
		sans = append(sans, store.SANEntry{Type: "EMAIL", Value: email})
	}
	for _, uri := range cert.URIs {
		sans = append(sans, store.SANEntry{Type: "URI", Value: uri.String()})
	}
	return sans
}

// x509NameToMap 将 X.509 Name 转换为 map。
// 多值字段使用逗号拼接，避免最后值覆盖问题。
func x509NameToMap(name pkix.Name) map[string]string {
	m := make(map[string]string)
	if name.CommonName != "" {
		m["commonName"] = name.CommonName
	}
	if name.SerialNumber != "" {
		m["serialNumber"] = name.SerialNumber
	}
	if len(name.Organization) > 0 {
		m["organizationName"] = strings.Join(name.Organization, ", ")
	}
	if len(name.Country) > 0 {
		m["countryName"] = strings.Join(name.Country, ", ")
	}
	if len(name.OrganizationalUnit) > 0 {
		m["organizationalUnitName"] = strings.Join(name.OrganizationalUnit, ", ")
	}
	if len(name.Locality) > 0 {
		m["localityName"] = strings.Join(name.Locality, ", ")
	}
	if len(name.Province) > 0 {
		m["stateOrProvinceName"] = strings.Join(name.Province, ", ")
	}
	return m
}
