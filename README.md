# certloop

**CertD 的 Kubernetes 证书边缘对账器** —— 自动发现集群 TLS 引用、按阈值从
[CertD](https://github.com/certd/certd) 拉取证书、更新 Secret 及必要的平台引用，
最后以**指纹回读 + 边缘 TLS 实测**完成全链路闭环验证。

仓库：[github.com/G5519/certloop](https://github.com/G5519/certloop)

> UI 显示名：证书管理平台。单二进制、零外部依赖（无数据库/管控台），
> 每集群部署一个实例。

[![version](https://img.shields.io/badge/version-v1.3.2-blue)](CHANGELOG.md)
[![go](https://img.shields.io/badge/go-1.27+-00ADD8?logo=go)](go.mod)
[![license](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

## 特性

- **自动发现**：从 Traefik TLSStore、Ingress `spec.tls[]` 与 TLS Secret 收集
  候选，经证书管理平台 `cert/get` 交叉验证后纳管；显式域名条目优先
- **阈值续期**：剩余天数低于 `renewDays` 自动拉取新证书，写前校验
  私钥匹配/域名/有效期
- **安全更新**：Secret 更新保留既有 metadata 与附加 Data 键（如 `ca.crt`），
  409 冲突重试；平台绑定写操作（TLSStore/Ingress）默认 RBAC 不授予
- **指纹回读**：每 2 秒回读 Secret 指纹直至与证书管理平台返回一致
- **边缘 TLS 实测**：对每个纳管域名向 `:443` 发起 TLS 拨号，读取线上实际下发
  的证书指纹并与集群 Secret 比对——验证 Traefik 真的把部署的证书服务出去了
- **可观测**：Prometheus 指标、三目标外联探测（证书管理平台/钉钉/边缘 TLS）、
  钉钉通知（响应体 `errcode` 校验，杜绝 200-but-failed 假成功）
- **指挥台大屏**：链路覆盖拓扑（含边缘实测匹配率）、对账时间轴、续期仪式
  动画、边缘告警、快捷键、亮暗双主题——零构建链单文件内嵌
- **本地预览模式**：`make preview` + 8 场景 JSON 轮播，公网域名下参数无效

![certloop 暗色指挥台](docs/screenshots/dashboard-dark.png)

![certloop 亮色指挥台](docs/screenshots/dashboard-light.png)

## 架构

```text
证书管理平台(CertD) ──> certloop ──> K8s Secret ──> Traefik ──> 边缘 TLS 实测
        ▲                   │              │
        └── 钉钉通知/心跳     └─ PEM 缓存     └─ 指纹回读（2s 间隔直至一致）
```

每个环节都有数据与探针背书：证书管理平台连通性、钉钉 webhook 可用性、
Secret 指纹一致性、边缘下发证书指纹匹配（`N/M 匹配`）。

## 环境适用性

本项目**为 k3s + Traefik 环境设计并在该环境生产验证**。

| 环境 | 支持程度 | 说明 |
|---|---|---|
| k3s + Traefik（v2/v3） | ✅ 完整功能 | TLSStore 更新、三源自动发现、链路覆盖含 Traefik 边缘实测 |
| 标准 Kubernetes + Ingress | ⚠️ 降级可用 | `deployType: k8s` 走 Ingress TLS 更新；TLSStore 更新与 Traefik 边缘实测不可用（节点显式标"未探测"） |
| 其他 Ingress（nginx 等） | ❌ 不适用 | 发现源与链路覆盖的 Traefik 语义缺失 |

**注意事项**：

1. Traefik API group 自动适配：`traefik.io/v1alpha1`（v3）优先，回退
   `traefik.containo.us/v1alpha1`（v2），k3s 内置 Traefik 两代均覆盖；
2. **与 cert-manager 互斥**：两者同时管理同一 Secret 会互相覆盖——cert-manager
   管理的 Secret 应加入 `discovery.excludeSecrets`；
3. **边缘 TLS 实测前置条件**：纳管域名需公网可解析，且 Pod 内可访问该域名
   `:443`（生产环境实测可达；内网-only 域名该探针将显示待就绪/不匹配）；
4. **平台绑定写操作显式启用**：仅当域名条目显式配置 `tlsStoreName` 才修改
   TLSStore，默认 RBAC 不授予写权限——防误写平台绑定；
5. 部署清单中的 IngressRoute/Middleware 为 Traefik 原生 CRD，使用其他
   Ingress Controller 时需自行转换为对应 Ingress 资源。

## 快速开始

### 容器

```bash
docker run -d --name certloop \
  -v ./config.yaml:/etc/certloop/config.yaml:ro \
  -e CERTD_API_URL=https://certd.example.com \
  -e CERTD_KEY_ID=<KEY_ID> -e CERTD_KEY_SECRET=<KEY_SECRET> \
  -p 8080:8080 ghcr.io/G5519/certloop:v1.3.2
```

### Kubernetes

```bash
# 1. 编辑 deploy/certloop.yaml（镜像地址、IngressRoute Host、域名发现配置）
kubectl apply -f deploy/certloop.yaml
kubectl -n certloop rollout status deployment/certloop
# 2. 手工创建凭据 Secret（清单有意不携带，防误覆盖）
kubectl -n certloop create secret generic certloop-secrets \
  --from-literal=CERTD_API_URL=https://certd.example.com \
  --from-literal=CERTD_KEY_ID=<KEY_ID> \
  --from-literal=CERTD_KEY_SECRET=<KEY_SECRET>
# 3. 新域名的 Secret 加入白名单
make grant SECRET=<namespace>/<secret-name>
```

RBAC 为**白名单模式**：仅 `resourceNames` 名单内的 Secret 可 `get/update`，
Ingress 与 TLSStore 只读——名单外对象在 API 层不可达。

### 本地预览

```bash
make preview    # http://localhost:8099/dashboard.html?preview=1
```

8 个场景 JSON 轮播（常态/预警/告警/续期/断链/未配置/降级/边界），预览守卫
仅 localhost 生效。

## 配置

配置文件路径由 `CONFIG_FILE` 指定，检查 mtime 热加载，新配置无效时沿用上一份。

```yaml
checkHour: 3          # 每日检查时刻（checkTZ 时区）
checkTZ: Asia/Shanghai
renewDays: 15         # 剩余天数阈值
verifyWait: 30        # Secret 指纹回读窗口（秒）
port: 8080
deployType: k3s       # k3s(TLSStore) / k8s(Ingress)
discovery:
  mode: auto          # auto / manual
  excludeSecrets: ["kube-system/k3s-serving"]
  excludeDomains: ["*.internal"]
  notifyDiff: true
domains: []           # auto 模式可空；显式条目优先
```

环境变量（敏感值只走环境变量）：`CERTD_API_URL`、`CERTD_KEY_ID`、
`CERTD_KEY_SECRET`、`CERTD_CA_CERT`（可选自签 CA）、`DINGTALK_WEBHOOK`、
`DINGTALK_SECRET`、`KUBECONFIG`、`CONFIG_FILE`、`TZ`。

## HTTP API

| 端点 | 方法 | 说明 |
|---|---|---|
| `/health` | GET | 存活检查 |
| `/status` | GET | 全量状态（域名/发现/外联/运行时/history） |
| `/metrics` | GET | Prometheus 文本指标 |
| `/ui` | GET | 指挥台大屏 |
| `/renew?domain=` | POST | 强制续期（异步 202，指纹一致自动跳过） |
| `/discover` | POST | 发现 dry-run（不写任何对象） |
| `/verify?domain=` | GET | 集群 vs 证书管理平台双指纹校验 |
| `/probe` | POST | 手动触发三目标外联探测 |

## 指标

`certloop_days_remaining`、`certloop_cert_expires_timestamp_seconds`、
`certloop_last_check_timestamp_seconds`、`certloop_renewal_total/success/failed`、
`certloop_renewal_duration_seconds`、`certloop_checks_total/failed`、
`certloop_http_requests_total`、`certloop_certd_configured`、
`certloop_certd_up`、`certloop_dingtalk_configured`、
`certloop_dingtalk_up`、`certloop_traefik_up`、
`certloop_traefik_matched`、`certloop_outbound_probe_duration_seconds`、
`certloop_discovery_degraded`、`certloop_managed_entries`、
`certloop_candidates`、`certloop_discovered_entries`、
`certloop_build_info`（`GET /metrics` 为完整清单）。

## 开发

```bash
make check        # go vet
make test         # go test -race -count=1
make build        # 单二进制（内嵌 tzdata 与 dashboard）
make podman-build # 容器（scratch 运行时，非 root 65532）
```

模块路径为 `github.com/G5519/certloop`。

## Roadmap

- [ ] Traefik 节点多集群拓扑聚合
- [ ] 证书透明度日志（CT log）监控
- [ ] 通知渠道扩展（企业微信/飞书）

## License

[Apache-2.0](LICENSE)
