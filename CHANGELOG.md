# certloop Changelog

格式参考 [Keep a Changelog](https://keepachangelog.com/)；日期为发版日。

> certloop 首个公开版本，metrics 前缀由 `certd_sync_` 更名 `certloop_`
> （破坏性变更）。

## [v1.3.2] — 2026-12-10

### 修复
- 探针时序：周期探测移到证书检查完成后，消除重启首轮"指纹不可用"冷启动空窗
- 边缘 TLS 探针"指纹不可用"改判 `pending` 待就绪（灰色），不再误标红色故障

### 新增
- `POST /probe` 手动探测接口（独立轻量互斥，409 防重入，网关路由同步）
- 拓扑面板「立即探测」按钮（探测中禁用态，完成后即时刷新）

## [v1.3.1] — 2026-12-10

### 新增
- **边缘 TLS 实测**：对每个纳管域名向 `:443` TLS 拨号，读取线上实际下发的证书
  指纹并与集群 Secret 比对（`N/M 匹配`）——全链路（证书管理平台→Secret→Traefik
  →边缘）端到端闭环
- `certd_sync_traefik_up` / `certd_sync_traefik_matched` 指标

### 修复
- 拓扑节点文本自适应宽度，长探针文案不再溢出节点框
- 展示名统一"证书管理平台"（UI 展示层；指标名/项目名保持 certd-sync）

## [v1.3.0] — 2026-12-10

### 新增
- 指挥台动效与交互批次：动效性能底座（keyed 增量更新、统一动效控制器）、
  调度倒计时环、链路覆盖拓扑、续期一次性仪式、边缘告警、快捷键、
  本地预览模式（8 场景 JSON 轮播）
- 卡片渐进披露（紧凑/完整密度切换）
- 色彩丰富化：数据色温五档、面板身份色、极光氛围、双主题独立变量组
- PEM 缓存 PVC 持久化

### 变更
- Docker 加固：基础镜像 golang:1.27.5、TARGETOS/TARGETARCH 多架构参数、
  `GOTOOLCHAIN=local`、缓存挂载、USER 65532、移除冗余 STOPSIGNAL
- 依赖升级：k8s.io v0.28.5→v0.37.4、protobuf v1.36.12、golang.org/x 全家最新
- 工具链 go1.27.5（与基础镜像精确对齐）

## [v1.2.0] — 2026-12-10

### 修复
- 钉钉通知解析响应体 `errcode`——杜绝 HTTP 200 但业务失败的假成功
- Secret 更新保留附加 Data 键（ca.crt 等），3b0038a 元数据保留的补全
- 发现降级不再误删纳管域名；探针失败按域名扇出改为状态翻转记史

### 新增
- 发布流程原子化（清单+tag 同版本提交 → ssh apply，回滚命令打印）
- 调度器配置变更唤醒（checkHour/checkTZ 当天生效）
- 探测语义：ok/unavailable/not_configured 三态、configured gauges

## [v1.1.x] — 2026-12-09

- v1.1.1 天数口径统一 floor、续期按钮双重确认
- v1.1.0 外联链路探测（CertD/钉钉）、只读校验端点 /verify、指挥台大屏丰富

## [v1.0.x] — 2026-12-09

- 自动发现（TLSStore/Ingress/Secret 三源 + 证书管理平台交叉验证）
- RBAC 白名单模式（resourceNames 显式 Secret 名单）
- Grafana 风指挥台大屏、Redis 兼容弃用、单二进制化
