# 任务书：边缘 TLS 实测 + 拓扑细节修复 + 展示名更名

> 执行者：Codex（resume --last 续接指挥台批次会话）
> 基线：main @ 40359e2（工作树干净）
> 来源：用户生产页实测反馈（2026-12-10 DOM 级证据）+ 用户裁决（溢出修复 / Traefik
> 真实探测 / 展示名更名，更名采用用户建议名"证书管理平台"）
> **提交纪律：中文 commit，任务书随首个提交归档；不 push。**
> **发版：v1.3.1，验收通过后由验收阶段执行 make release。**

## 0. 决策依据（生产 DOM 实测）

1. 拓扑节点文本溢出：CertD 节点 `connected (credentials valid)` 文本 343px 在
   157–182px 框内溢出 115px；Traefik 节点 `引用已发现 / 未探测` 溢出 14px。
   根因：节点框固定宽 + SVG 文本无截断 + 后端原始英文探针文案直出。
2. Traefik 节点纯装饰：outbound 探测仅 certd/dingtalk 两目标，Traefik 无任何
   真实探测，却显示活动光点——语义矛盾。
3. 用户裁决：UI 展示名 CertD → **证书管理平台**。

## 1. 工作包 P1：拓扑溢出修复（前端）

1. 节点宽度自适应：渲染时按节点内最长文本行测量，重设 rect width（或文本
   超宽截断加省略号——两种取其一，以自适应为准）。
2. CertD 探针文案本地化（与 P3 更名联动）：`connected (credentials valid)` →
   "凭据有效，连接正常"。

## 2. 工作包 P2：Traefik 边缘 TLS 实测（后端 + 前端）

### 后端

1. 新增 `probeTraefikOutbound`：对每个纳管域名向 `https://<域名>:443` TLS 拨号，
   读取**线上实际下发**的叶子证书指纹，与集群 Secret 指纹（store 内
   fingerprint_sha256）比对；域名级结果 {domain, match, served_fp}。
2. `store.OutboundStatus` 新增 traefik 目标：`{up, message, last_probe,
   latency_ms, domains: [{domain, match}], matched, total}`——**只增不删**。
3. 探测时机：复用 probeOutbound 周期（certd/dingtalk/traefik 三目标串行）；
   单域名拨号超时 5s、总超时 20s；失败/超时不阻塞主流程；无纳管域名 →
   state=not_configured（灰，不算故障）。
4. metrics 新增：`certloop_traefik_up` gauge、`certloop_traefik_matched`
   gauge（带 domain 标签）——既有指标名不变红线仅约束存量。
5. 测试：TLS 探针测试（httptest + 自签 TLS 证书，覆盖匹配/不匹配/拨号失败/
   超时/无域名五态）。

### 前端

1. Traefik 节点显示 **"N/M 匹配"**：全匹配绿、有偏差红、未探测蓝灰、无域名灰；
   hover 显示逐域名匹配明细（域名/匹配/下发指纹前 16 位）。
2. **探测数据缺位时该段不跑光点**（修复语义矛盾）；全匹配时段光点恢复流动。

## 3. 工作包 P3：展示名更名 CertD → 证书管理平台

1. **前端全部展示文本**：拓扑节点、统计卡（CERTD 连接）、外联链路面板标题、
   hover 文案、按钮上下文——统一"证书管理平台"。
2. **后端探针与状态 message 同步中文化**："CertD 未配置"→"证书管理平台未配
   置"、"CertD API 响应正常"→"证书管理平台 API 响应正常"、"CertD 连接异常"→
   "证书管理平台连接异常"、心跳文案等（P1 的探针文案本地化一并落地）。
3. **保持不变**：metrics 既有指标名（certloop_certd_up 等红线）、binary/模块
   /日志 component 命名（certloop、component=certd）、README 产品引用（可加
   一句"UI 显示名：证书管理平台"）。
4. 历史 history 旧条目含 CertD 字样属历史事实，不做改写。

## 4. 红线

1. API 只增不删；既有 metrics 指标名不变；零新依赖。
2. 单文件 dashboard 零构建链；keyed 更新/动效控制器/origin 守卫等既有约束不
   回归；色温/动效/拓扑合同测试不回归。
3. 中文 commit；不 push；不动生产集群（发版由验收阶段执行）。
4. 探针失败/超时绝不阻塞主对账流程；探针域名列表仅取当前纳管域名。

## 5. 验收标准

1. `go vet ./...` 与 `go test -race -count=1 ./...` 全绿；P2 五态探针测试齐备。
2. 预览走查：343px 长文案场景溢出消失；Traefik 节点 N/M 匹配三态与 hover
   明细；全页面（含 history 面板外的展示层）无 CertD 字样残留（metrics 指标
   名与项目名除外）；暗亮双主题。
3. 完成后输出报告：实现要点、测试清单、vet/test 结果、git log（应含中文提交）。

## 6. 修订一（v1.3.2 热修，用户裁决 2026-12-10）：探测时序修复 + 手动探测接口

生产实测缺陷：探针位于对账周期开头，而指纹由检查阶段写入——重启后首轮
traefik 探针必然"证书指纹不可用"（红色故障态），要等下一轮定时才自愈；且无
手动触发接口，无法立刻补跑。三件套修复：

### 6.1 探针移到检查阶段之后

`runScheduled` 中 `probeOutbound` 调用点移至域名对账循环完成之后（检查阶段
已写入指纹）；仍只在 runScheduled（启动首轮+定时轮）触发，手动 renew 不探测
的红线保持。

### 6.2 新增 `POST /probe` 手动探测接口

1. handlers.go 新路由：POST /probe → Handler.ProbeFunc；请求体上限同 renew。
2. runner 新增 probeNow：**独立轻量 probeMu 互斥**（不与 30 分钟对账锁争用），
   串行执行三目标探测（certd/钉钉/traefik，超时上限 ~50s），完成后从 store
   读三目标状态返回 JSON 摘要；探测中重复调用返回 409 busy。
3. WriteTimeout 用 http.NewResponseController 按 /discover 先例延长。
4. **网关清单**：IngressRoute 新增 `Path(\`/certloop/probe\`)` 规则（POST 动作
   端点，与 /renew 同免验证语义）；manifest_test 同步断言。

### 6.3 "指纹不可用"改判灰色待就绪

1. traefik 探针遇指纹缺失：state 新增值 **`pending`（待就绪）**，message
   "指纹待就绪，检查完成后可探测"——不再标红色 unavailable。
2. 前端：pending 与 not_configured 同为灰色无光点；hover 提示待就绪原因。
3. 既有 ok/unavailable/not_configured 三态语义不变。

### 6.4 拓扑「立即探测」按钮

链路覆盖面板标题栏新增按钮 → POST `/probe`（相对路径 fetch）→ 期间面板显示
"探测中…"（按钮禁用 + 呼吸态）→ 完成后立即刷新 /status 并解除；409 时提示
"探测进行中"。

### 验收

1. vet/test 全绿；新增测试：/probe 路由与 409、probeMu 串行、pending 状态
   映射、manifest probe 路由断言、前端合同（按钮/相对路径/禁用态）。
2. 预览走查：重启模拟（清 store）后手动 /probe → traefik 立即出匹配结果；
   按钮禁用态与恢复；暗亮双主题。
3. 完成后输出报告（要点/测试/vet+test/git log，中文提交，不 push）。