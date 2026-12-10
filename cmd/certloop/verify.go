package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/G5519/certloop/internal/certd"
	"github.com/G5519/certloop/internal/checker"
	"github.com/G5519/certloop/internal/server"
	"github.com/G5519/certloop/internal/util"
)

type verifyCertificateSource interface {
	GetCertificate(context.Context, string) (*certd.CertData, error)
}

func (r *runner) verifyDomain(ctx context.Context, domain string) (server.VerifyResponse, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	response := server.VerifyResponse{Domain: domain}
	target, ok := r.store.GetTarget(domain)
	if !ok || target.SecretName == "" || target.SecretNamespace == "" {
		return response, server.NewVerifyError(http.StatusNotFound, "域名未纳管或缺少 Secret 目标")
	}
	reader := r.verifySecretReader
	if reader == nil {
		reader = r.cluster
	}
	if reader == nil {
		return response, server.NewVerifyError(http.StatusBadGateway, "Kubernetes 集群不可用")
	}
	if r.loader == nil {
		return response, server.NewVerifyError(http.StatusBadGateway, "运行时配置不可用")
	}
	cfg := r.loader.Current()
	if cfg == nil {
		return response, server.NewVerifyError(http.StatusBadGateway, "运行时配置不可用")
	}
	client, err := r.clients.get(cfg)
	if err != nil {
		return response, server.NewVerifyError(
			http.StatusBadGateway, "证书管理平台客户端不可用: "+util.Truncate(err.Error(), 180))
	}
	response, status, err := verifyCertificate(
		ctx, domain, target.SecretName, target.SecretNamespace, reader, client)
	if err != nil {
		return response, server.NewVerifyError(status, response.Error)
	}
	return response, nil
}

func verifyCertificate(ctx context.Context, domain, secretName, secretNamespace string,
	reader secretPEMReader, source verifyCertificateSource) (server.VerifyResponse, int, error) {
	response := server.VerifyResponse{Domain: domain}
	clusterPEM, err := reader.GetSecretPEM(ctx, secretName, secretNamespace)
	if err != nil {
		response.Error = "读取集群 Secret 失败: " + util.Truncate(err.Error(), 200)
		return response, http.StatusBadGateway, err
	}
	response.ClusterFingerprint, response.ClusterDaysRemaining, err = inspectCertificatePEM(clusterPEM, domain)
	if err != nil {
		response.Error = "解析集群 Secret 证书失败: " + util.Truncate(err.Error(), 200)
		return response, http.StatusBadGateway, err
	}

	certData, err := source.GetCertificate(ctx, domain)
	if err != nil {
		var notFound *certd.CertNotFoundError
		if errors.As(err, &notFound) {
			response.Error = "证书管理平台中不存在该域名证书"
			return response, http.StatusOK, nil
		}
		if isVerifyTimeout(err) {
			response.Error = "拉取证书管理平台证书超时"
			return response, http.StatusGatewayTimeout, err
		}
		response.Error = "拉取证书管理平台证书失败: " + util.Truncate(err.Error(), 200)
		return response, http.StatusBadGateway, err
	}
	response.CertDFingerprint, _, err = inspectCertificatePEM(certData.Crt, domain)
	if err != nil {
		response.Error = "解析证书管理平台证书失败: " + util.Truncate(err.Error(), 200)
		return response, http.StatusBadGateway, err
	}
	response.Match = response.ClusterFingerprint == response.CertDFingerprint
	return response, http.StatusOK, nil
}

func inspectCertificatePEM(certPEM, domain string) (string, int, error) {
	fingerprint, err := checker.ComputeFingerprintSHA256(certPEM)
	if err != nil {
		return "", 0, err
	}
	cert, err := checker.ParseCertPEM(certPEM)
	if err != nil {
		return "", 0, err
	}
	certStatus, err := checker.BuildCertStatus(cert, domain)
	if err != nil {
		return "", 0, err
	}
	if !strings.HasPrefix(fingerprint, "sha256:") {
		fingerprint = "sha256:" + fingerprint
	}
	return fingerprint, certStatus.DaysRemaining, nil
}

func isVerifyTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && networkErr.Timeout()
}
