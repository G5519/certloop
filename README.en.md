# certloop

**A Kubernetes certificate edge reconciler for CertD** — discovers TLS
references across the cluster, pulls certificates from
[CertD](https://github.com/certd/certd) when they approach expiry, updates
Secrets and platform bindings, then closes the loop with **fingerprint
read-back and edge TLS verification**.

Repository: [github.com/G5519/certloop](https://github.com/G5519/certloop)

> UI display name: 证书管理平台 (Certificate Management Platform).
> Single binary, zero external dependencies (no database, no control plane),
> one instance per cluster.

[![version](https://img.shields.io/badge/version-v1.3.2-blue)](CHANGELOG.md)
[![go](https://img.shields.io/badge/go-1.27+-00ADD8?logo=go)](go.mod)
[![license](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

## Features

- **Auto-discovery** of TLS references (Traefik TLSStore, Ingress `spec.tls[]`,
  TLS Secrets) cross-checked against the CertD API
- **Threshold renewal** with pre-write validation (key match, domain, validity)
- **Safe Secret updates** preserving metadata and extra Data keys (`ca.crt`),
  409-conflict retry
- **Fingerprint read-back** every 2s until the deployed Secret matches
- **Edge TLS verification**: TLS-dials every managed domain on `:443`, reads the
  certificate **actually served at the edge**, and compares it against the
  cluster Secret fingerprint (`N/M matched`)
- **Observability**: Prometheus metrics, three-target outbound probes (CertD /
  DingTalk / edge TLS), DingTalk alerts with response-body `errcode` validation
- **Command-center dashboard** in a single embedded HTML file: link-coverage
  topology with edge match rate, renewal ceremony, edge alerts, shortcuts,
  dark/light themes — zero build chain
- **Local preview mode**: `make preview` cycles through 8 mock scenarios; the
  preview query parameter is inert on any non-localhost origin

![certloop dashboard — dark](docs/screenshots/dashboard-dark.png)

![certloop dashboard — light](docs/screenshots/dashboard-light.png)

## Quick start

### Container

```bash
docker run -d --name certloop \
  -v ./config.yaml:/etc/certloop/config.yaml:ro \
  -e CERTD_API_URL=https://certd.example.com \
  -e CERTD_KEY_ID=<KEY_ID> -e CERTD_KEY_SECRET=<KEY_SECRET> \
  -p 8080:8080 ghcr.io/G5519/certloop:v1.3.2
```

### Kubernetes

```bash
kubectl apply -f deploy/certloop.yaml   # edit image/host placeholders first
kubectl -n certloop create secret generic certloop-secrets \
  --from-literal=CERTD_API_URL=https://certd.example.com \
  --from-literal=CERTD_KEY_ID=<KEY_ID> \
  --from-literal=CERTD_KEY_SECRET=<KEY_SECRET>
make grant SECRET=<namespace>/<secret-name>
```

RBAC is **whitelist-mode**: only Secrets listed in `resourceNames` can be
`get`/`update`; Ingress and TLSStore are read-only.

## Configuration / API / Metrics

Configuration and environment variables match the Chinese
[README.md](README.md). HTTP endpoints:

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | GET | Liveness check |
| `/status` | GET | Full domain, discovery, outbound, runtime, and history snapshot |
| `/metrics` | GET | Prometheus text metrics |
| `/ui` | GET | Embedded command-center dashboard |
| `/renew?domain=` | POST | Asynchronous renewal request (`202`) |
| `/discover` | POST | Read-only discovery dry-run |
| `/verify?domain=` | GET | Compare cluster and platform fingerprints |
| `/probe` | POST | Run all three outbound probes |

Metrics expose certificate expiry/check data, renewal counters and durations,
CertD/DingTalk/Traefik probe state, edge TLS match results, discovery state,
HTTP request count, and build information under the `certloop_*` namespace.

## Development

```bash
make check    # go vet
make test     # go test -race -count=1
make build    # single binary
make preview  # local dashboard preview with mock scenarios
```

## License

[Apache-2.0](LICENSE)
