package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/G5519/certloop/internal/certd"
)

type verifyPEMReader struct {
	secretName      string
	secretNamespace string
	pem             string
	err             error
}

func (reader *verifyPEMReader) GetSecretPEM(_ context.Context, name, namespace string) (string, error) {
	reader.secretName = name
	reader.secretNamespace = namespace
	return reader.pem, reader.err
}

type verifyCertDSource struct {
	data *certd.CertData
	err  error
	wait bool
}

func (source verifyCertDSource) GetCertificate(ctx context.Context, _ string) (*certd.CertData, error) {
	if source.wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return source.data, source.err
}

func TestVerifyCertificateCases(t *testing.T) {
	const domain = "example.com"
	clusterPEM := testSelfSignedPEM(t, domain)
	certDPEM := testSelfSignedPEM(t, domain)

	t.Run("match", func(t *testing.T) {
		reader := &verifyPEMReader{pem: clusterPEM}
		response, status, err := verifyCertificate(
			context.Background(), domain, "example-tls", "apps", reader,
			verifyCertDSource{data: &certd.CertData{Crt: clusterPEM}})
		if err != nil || status != http.StatusOK {
			t.Fatalf("verify error = %v status = %d", err, status)
		}
		if !response.Match || response.ClusterFingerprint != response.CertDFingerprint {
			t.Fatalf("response = %+v, want matching fingerprints", response)
		}
		if !strings.HasPrefix(response.ClusterFingerprint, "sha256:") ||
			response.ClusterDaysRemaining <= 0 {
			t.Fatalf("response = %+v, want prefixed fingerprint and days remaining", response)
		}
		if reader.secretName != "example-tls" || reader.secretNamespace != "apps" {
			t.Fatalf("read Secret %s/%s, want names from managed target", reader.secretNamespace, reader.secretName)
		}
	})

	t.Run("fingerprint mismatch", func(t *testing.T) {
		response, status, err := verifyCertificate(
			context.Background(), domain, "example-tls", "apps",
			&verifyPEMReader{pem: clusterPEM},
			verifyCertDSource{data: &certd.CertData{Crt: certDPEM}})
		if err != nil || status != http.StatusOK {
			t.Fatalf("verify error = %v status = %d", err, status)
		}
		if response.Match || response.ClusterFingerprint == response.CertDFingerprint {
			t.Fatalf("response = %+v, want mismatching fingerprints", response)
		}
	})

	t.Run("CertD certificate missing", func(t *testing.T) {
		response, status, err := verifyCertificate(
			context.Background(), domain, "example-tls", "apps",
			&verifyPEMReader{pem: clusterPEM}, verifyCertDSource{
				err: &certd.CertNotFoundError{Domains: domain, Code: 20011},
			})
		if err != nil || status != http.StatusOK {
			t.Fatalf("verify error = %v status = %d", err, status)
		}
		if response.Match || !strings.Contains(response.Error, "不存在") {
			t.Fatalf("response = %+v, want match=false with missing certificate error", response)
		}
		if response.ClusterFingerprint == "" {
			t.Fatal("cluster fingerprint is empty")
		}
	})

	t.Run("CertD timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		response, status, err := verifyCertificate(
			ctx, domain, "example-tls", "apps", &verifyPEMReader{pem: clusterPEM},
			verifyCertDSource{wait: true})
		if err == nil || status != http.StatusGatewayTimeout {
			t.Fatalf("verify error = %v status = %d, want timeout and 504", err, status)
		}
		if response.Match || !strings.Contains(response.Error, "超时") {
			t.Fatalf("response = %+v, want timeout error", response)
		}
	})
}

func TestVerifyCertificateSecretReadFailure(t *testing.T) {
	response, status, err := verifyCertificate(
		context.Background(), "example.com", "example-tls", "apps",
		&verifyPEMReader{err: fmt.Errorf("forbidden")},
		verifyCertDSource{data: &certd.CertData{Crt: testSelfSignedPEM(t, "example.com")}})
	if err == nil || status != http.StatusBadGateway {
		t.Fatalf("verify error = %v status = %d, want 502", err, status)
	}
	if !strings.Contains(response.Error, "读取集群 Secret 失败") {
		t.Fatalf("response = %+v, want Secret read error", response)
	}
}
