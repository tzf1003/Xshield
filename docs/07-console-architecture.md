# 07 控制台与请求追溯：技术方案

版本 4.1｜2026-11-01｜状态：主体已实现。2026-12-14 核对：§7.10.2 的目录已按实际文件更新，其余章节未逐条核对。界面见 [06 控制台界面设计](06-console-ui.md)，可点击原型在 [design/console-v4](../design/console-v4/README.md)。本章取代 [03.4](03-admin-config-audit.md#34-判定日志) 中判定日志的字段清单和 [03.5](03-admin-config-audit.md#35-控制台范围) 的控制台范围，并定义 [03.2](03-admin-config-audit.md#32-站点配置) 新增的 `advanced` 段。判定规则本身（[01](01-request-flow.md)、[02](02-jev.md)）不变。

## 7.1 目标与约束

### 7.1.1 四项要求的技术含义

| 要求 | 技术含义 |
|---|---|
| 保留高级配置 | 站点的全部字段都能在界面上改，包括会话凭证用请求头、`bypass`、`on_jev_unavailable`；可以直接编辑 YAML/JSON；每次修改有版本号、差异和回滚；新增站点级判定参数 `advanced`（Jev 超时、调用限额、放行缓存时长、追加脱敏字段、同义词，[7.6](#76-站点级判定参数advanced)）；其余运行参数只读展示网关的实际值 |
| 兼顾便捷性 | 常用操作不进表单：从一条请求直接“登记为入口 / 加入绕过”，保存前给出影响预估；观察模式下自动汇总调优建议，建议可以一键应用（包括调整判定参数）；按请求 ID、会话、路径一个搜索框直达；批量粘贴请求 ID 对照结论 |
| 每个请求都可追溯 | 网关处理的**每个**请求都有一条记录，包括目前不记录的绕过、未知站点（第四轮试跑里有两个探针因为命中 `/assets/*` 绕过而查不到记录，[04.5.4](04-deployment-testing.md#454-第四轮548-条记录)）；记录之间可以跳转：值从哪个响应学到（来源请求 ID）、缓存放行复用了哪次 Jev 结论、会话由哪个登录请求签发、判定时用的是哪个配置版本；网关队列拥堵时先丢绕过的简记录并计数，缺口在控制台如实显示（[7.4.1](#741-每个请求一条)） |
| Jev 调用可查看详细上下文 | 同步判定保存脱敏的 `state`、指令版本、概率、耗时、超时、裁剪级别和失败码。逐次判定另记操作依据和模型引用状态，事后分析只回填审计摘要 |

### 7.1.2 不变的约束

- 单管理员，口令登录，没有角色和审批（[03.1](03-admin-config-audit.md#31-单管理员)）。
- 站点省略 `business_ai` 时沿用原判定和 Jev 协议。逐次判定单独扩展 [模型输入](#752-state-与追溯信息的对齐)，追溯数据与判定输入分别构造。
- 会话凭证、口令类字段不落日志，不发给 Jev；判定日志不作为授权依据（AGENTS.md）。
- 存储只用 PostgreSQL，不引入 ClickHouse、消息队列或对象存储。
- 不新增环境变量、角色或 crate。

### 7.1.3 新增项必要性审查

AGENTS.md 要求新增配置项、表、依赖之前先确认现有机制不够用。本方案的新增项：

| 新增 | 为什么现有机制不够 |
|---|---|
| 站点配置 `advanced` 段 | 管理员 2026-11-01 决定把 Jev 超时、调用限额、放行缓存时长、追加脱敏字段、同义词做成站点可选项：慢链路（第一轮 83 次超时）、未登录轮询耗尽地址限额（第二轮）、同义词（`paymentId` ↔ `/api/Cards`，第三轮）此前都只能改环境变量或代码 |
| `decision_log` 新增列和 `trace` JSON | 现有行只有路径、结论和 Jev 状态，快速放行的请求看不出“凭什么放行”，也无法跳到来源请求 |
| 表 `edge_status`（网关心跳） | 控制台要回答“网关在线吗、新配置生效了吗、日志有没有丢”。这些只在网关进程内存和 stderr 里，控制面读不到；[03.5](03-admin-config-audit.md#35-控制台范围) 要求的 Jev 连通状态也需要它 |
| 表 `jev_prompts`（指令版本） | 指令文本随版本发布、每次调用都一样，每行重复存约 3 KiB 浪费；不存又无法还原 Jev 看到的完整请求 |
| `site_config_history` 按版本号存全文 | PR #73 只存修改前后，判定记录引用的“配置版本 N”无法直接打开 |
| `decision_log` 按天分区 | 绕过请求也要记录后行数会增加一个数量级，7 天保留用删分区代替大批量 `DELETE` |
| 前端依赖 `yaml`、`@codemirror/*`（懒加载） | YAML 编辑需要解析器和带行号、错误标记的编辑器；见 [7.10.1](#7101-技术栈与依赖) |
| 后端依赖 `rust-embed`（或等价方案） | 控制面同端口提供控制台静态文件，部署少一个服务、少一组 CORS 配置；见 [7.2.3](#723-部署) |
| `objects.learning` 段（学习开关、阈值、代理上限） | 学习要按站点调：低流量站点需要更少的使用次数，个别站点要能暂停学习而不发版。默认值写在代码里，与默认全部相同时不写入配置；`auto_tighten` 默认关闭，开启后学习任务按证据拆分类别；`auto_pause` 同样由学习任务生效（两者都以新版本写入，学习设置见 [06](06-console-ui.md)；自动暂停的备注写出与被暂停位置矛盾的类别，以及那一类中票数最多的来源位置，LQ-7）；`objects.small_bodies` 由学习任务写入（`auto_body` 版本，同样受 `auto_learn` 控制，见 [02](02-jev.md) 2.4；控制台不编辑它，保存时原样保留，只能由“清除正文大小学习”（`POST /api/sites/{name}/objects/body-learning/clear`，须先关闭 `auto_learn`，否则 409 `LEARNING_ON`）清掉）；`learning.over_budget_bodies`（默认 `observe`，只在 `refuse` 时写入）决定超预算的大请求是拦截还是只记 `WouldBlock`；`agent` 段要到学习代理（PR-5）合并、并且控制台配置了学习代理模型之后才提问，在此之前只保存、不起作用 |
| 表 `object_evidence`（学习证据） | 判定要数 7 天窗口内的会话和拒绝，控制面可能多实例运行，证据必须在库里共享且重启不丢；放进站点配置会让每次投票都产生一个配置版本 |
| 表 `object_positions`（位置判定状态） | 管理员对提议的确认、驳回和歧义标记要跨重启保留；提议只是建议，写进 `site_configs` 会改变网关轮询的版本号，每个提议都触发一次配置变更 |
| `object_positions` 的 `id`、`side`、`dismissed`、`dismissed_class`、`dismissed_votes` 列，状态 `pending` 取代 `dismissed` 状态（迁移 0004） | 控制台按行号寻址学习位置（`s<id>`），不用键，键很长且含路径模板；`side` 区分请求和响应两侧，两侧的位置都要列出；驳回是一个标记而不是一种状态，它记住驳回时的类别和票数，证据有实质变化（类别不同，或票数到驳回时的两倍）才会再次提议，否则同一个提议每次学习都会回来 |
| 表 `object_learning_cursor`（决策日志读取进度） | 每个站点读到哪一条记录必须持久化，否则重启后重读或漏读；`decision_log` 是网关的只追加日志，控制面只读它，进度只能记在别处。删除站点时游标移到删除时刻，同名重建的站点不会学习旧站点的日志；学习写入都核对配置的创建时间（代际），删除前开始的批次写不进同名重建的站点 |

## 7.2 总体架构

### 7.2.1 组件

```text
 浏览器 / 测试套件                     管理员浏览器
       │  X-Xshield-Request-Id 回传          │  同源 HTTPS，Cookie 会话
       ▼                                     ▼
┌──────────────────┐   读 site_configs   ┌──────────────────────────────┐
│  xshield-edge    │◀────────────────────│  xshield-control              │
│  ├ xshield-judge │   写 decision_log   │  ├ /api/*  JSON API           │
│  │  上下文 + Jev │────────────────────▶│  ├ /       控制台静态文件      │
│  └ sink（批量）  │   写 edge_status    │  ├ 迁移、分区维护、保留期清理  │
└────────┬─────────┘   写 jev_prompts    │  └ 建议、影响预估、统计（只读）│
         │                               └──────────────┬───────────────┘
         ▼                                              ▼
      源站                                         PostgreSQL
```

- **xshield-edge**：判定并转发；对每个请求产出一条记录，批量写入 `decision_log`；每 10 秒（以及站点表变化后立即）写一次 `edge_status`；启动时登记指令版本到 `jev_prompts`。
- **xshield-control**：唯一写 `site_configs` / `site_config_history` 的进程；提供控制台 API 和静态文件；启动时执行迁移；每小时维护分区和保留期。控制面不做判定，也不把 Jev 当作判定依据。它只在模型页“测试连接”时发一次最小调用，并保存控制台里模型密钥的密文（用 `XSHIELD_CONTEXT_KEY_HEX` 派生的密钥加密，见 7.9.14）。
- **web/console**：React 单页应用，所有数据来自 `/api/*`。

### 7.2.2 一个请求的数据流

1. 网关为请求分配 `request_id`（[7.3.1](#731-请求标识)），在响应头 `X-Xshield-Request-Id`、拦截响应体和转发给源站的请求头里带上它。
2. 判定过程把每一步的依据写进记录的 `trace`，同步送判的交换记录写进 `jev`。事后分析按原请求回填 `trace.business_ai`（[7.7.4](#774-日志发送)）。
3. 源站响应结束时，网关把“这个响应教给会话什么”写进 `trace.response`。
4. Pingora `logging` 阶段补上状态码和耗时，记录进入发送队列；后台任务每 250 ms 或攒满 500 条批量插入。
5. 控制台按请求 ID、会话、路径、结论等查询；详情页沿记录里的请求 ID 链跳转。

### 7.2.3 部署

参考部署仍是单机 Docker Compose（[04.1](04-deployment-testing.md#41-部署形态)），三个服务：`postgres`、`xshield-control`、`xshield-edge`。变化：

- `xshield-control` 在同一端口提供控制台静态文件（构建时嵌入 `web/console/dist`，开发时仍用 Vite 代理），控制台和 API 同源，生产不需要 `XSHIELD_CONTROL_CONSOLE_ORIGIN`（保留给前后端分开托管的情况）。Dockerfile 的 control 镜像增加一个 Node 构建阶段。
- `xshield-control` 启动时执行 `migrations/`（sqlx `migrate` 特性），网关不执行迁移；表缺失时网关报错退出，交给 Compose 重启。
- 管理员 Cookie 带 `__Host-` 前缀和 `Secure`，控制台必须经 HTTPS 或 `localhost`（例如 SSH 隧道）访问。唯一例外是设置 `XSHIELD_CONTROL_PLAIN_HTTP=true`：Cookie 改为不带前缀、不带 `Secure`，只用于经 tailnet 等已加密网络的纯 HTTP 访问（[03.3](03-admin-config-audit.md#33-部署级环境变量)）。

## 7.3 请求标识与追溯链路

### 7.3.1 请求标识

`request_id` 沿用现有格式：`req_` 加 UUIDv7 的 32 位小写十六进制（`uuid::Uuid::now_v7().simple()`）。前 12 位十六进制是毫秒时间戳，例如 `req_01a19741107477ff9224781077354552` 生成于 2026-11-01 13:16:26.100 UTC。控制面按 ID 查询时先解出时间 `t`，查 `at_millis BETWEEN t − 60 秒 AND t + 60 秒` 且 `request_id` 相等的行：`at_millis` 取自请求到达时刻，与 ID 生成时刻只差几毫秒，留 60 秒余量是为了不依赖这个假设；跨午夜时窗口自然落在相邻两个分区，PostgreSQL 只扫这两个。解不出时间的输入（不是 `req_` 加 32 位十六进制）不按 ID 查询。

请求 ID 出现在：网关返回给客户端的每个响应头 `X-Xshield-Request-Id`；拦截响应体 `{"error":"forbidden","request_id":"req_…"}`（`error` 随拒绝原因变化，见 7.4.1）；转发给源站的请求头 `X-Xshield-Request-Id`（源站日志可以用它关联）。用户反馈“被拦了”时，让他提供这个 ID。

### 7.3.2 追溯链路

一条记录内部说明“这个请求为什么得到这个结论”；记录之间的链接说明“依据从哪里来”：

| 链接 | 存在哪里 | 控制台怎么用 |
|---|---|---|
| 值 → 来源请求 | `trace.values[].sources[].request_id` | 值 `7` 以 `id` 出现在 `GET /api/patients` 的响应里，点击打开那个请求 |
| 缓存放行 → 原判定 | `trace.cache_source` | 缓存放行复用的是哪一次 Jev 放行 |
| 最近访问 → 请求 | `trace.session.recent[].request_id` | Jev 看到的“最近访问”逐条可点 |
| 经过的入口 → 请求 | `trace.session.entries_passed[].request_id` | 会话第一次经过某个入口的请求 |
| 登录请求 → 新会话 | `trace.response.issued_session` | 登录响应下发了凭证并开了新会话，链接到新会话的时间线；沿用原会话的换发不写 |
| 会话 → 登录请求（JSON 凭证站点） | `trace.session.login_request_id` | 会话的已见值来源为“登录响应”，点击打开那次登录，核对记入的值来自哪个响应 |
| 记录 → 配置版本 | `site_version` | 判定时的站点配置（含 `advanced`），打开该版本的全文和差异 |
| 记录 → 会话 | `session` | 会话时间线 |
| 记录 → Jev 指令版本 | `jev.prompt` | 还原发给 Jev 的完整请求体 |

```text
POST /login ──签发会话──▶ 会话 7c1e9a40…
   │                         │
   ▼                         ▼
GET /api/patients ──响应里出现 id=7──┐
                                     ▼
                     GET /api/patients/7  快速放行（7 已核验，来源 = 上一行）
                     GET /api/patients/8  Jev 拒绝（8 只以 age 出现过，来源 = …/7）
```

来源请求 ID 保存在网关内存的会话上下文里（[7.7.1](#771-会话上下文增加请求-id)）。上下文在网关重启时整体清空（[01.2](01-request-flow.md#12-会话与上下文)），所以正常情况下每个来源都带请求 ID；没有 ID 的来源只会出现在导入的旧格式记录和测试数据里，界面照常显示来源说明，只是不可点。来源请求本身可能已过保留期（7 天），那时详情接口的 `sources` 里没有它，界面显示“已过保留期”。

## 7.4 判定记录（DecisionRecord v2）

### 7.4.1 每个请求一条

每个进入追溯的请求写一条主记录。异步分析沿用原请求编号。

| `decision_path` | 含义 | `outcome` | 记录级别 |
|---|---|---|---|
| `unknown_site` | Host 不属于任何站点，返回 404（新增） | `blocked` | 简记录 |
| `body_not_inspectable` | 请求体超过 1 MiB 且站点设了 `on_body_over_limit: reject`，返回 413，不判定、不转发（默认的 `allow` 站点只判定前 1 MiB，不产生这个值）。旧版本的网关对超过 48 KiB 或没有 `Content-Length` 的请求体一律写这个值。应用加密的请求没解开也是这个值（[03.2.4](03-admin-config-audit.md#324-加密流量接管)），返回 403，观察模式照常转发 | `blocked`；没解开的观察模式记 `would_block` | 简记录 |
| `bypass` | 命中显式绕过，或逐次判定下通过检查的访客静态依赖 | `allowed` | 简记录 |
| `no_session` | 没有会话凭证且不是入口 | `blocked` / `would_block` | 判定记录 |
| `visitor_rejected` | 访客功能的结构、权限或完整性检查失败 | `blocked` / `would_block` | 判定记录 |
| `authorization_denied` | 站点授权检查未通过。可能发生在请求检查、转发前复核或源站响应检查阶段 | `blocked` / `would_block` | 判定记录，有 Jev 交换时一并保留 |
| `fast_allow` | 常规判定快速放行 | `allowed` | 判定记录 |
| `cached_allow` | 常规判定复用缓存时长内同一请求的 Jev 放行 | `allowed` | 判定记录 |
| `jev_allow` | Jev 通过 | `allowed` | Jev 记录 |
| `jev_deny` | Jev 判越权或攻击 | `blocked` / `would_block` | Jev 记录 |
| `jev_unavailable` | Jev 超时、出错、限额用尽、state 过大或答 UNKNOWN | `blocked` / `would_block` / `unjudged` | Jev 记录（限额用尽和 state 过大时没有 `state`，也没有调用） |

`jev_unavailable` 下，网关调用限额用完时回 429（`rate_limited`），分批后仍无法装入必要输入时回 403。普通请求的 UNKNOWN 在逐次判定下取 `business_ai.on_unknown`，常规判定下取 `on_jev_unavailable`。服务故障均取 `on_jev_unavailable`。默认 `deny`，按例外放行记 `unjudged`。明确拒绝和高风险授权约束优先。上述策略拒绝在观察模式记 `would_block` 并转发。

逐次判定的同步排队超时或队列关闭也记 `jev_unavailable`，此时 `trace.refused=judging_unavailable`，返回 503。它和请求体超限策略直接返回的 413 在观察模式也不转发。413 可附带不完整的事后分析。

`404` 与模式无关，观察模式下也拒绝（现有行为，[01.7](01-request-flow.md#17-网关对请求和响应的处理边界)）。源站不可达等转发错误不是新的判定路径：记录照常写，`status` 为网关返回的 502/504，`trace.upstream_error` 写原因。

“简记录”只有请求行、状态码、耗时和命中的规则；“判定记录”另有请求值、核验结果和会话摘要；“Jev 记录”再加 `jev` 交换内容和最近访问。

**“已判定”的范围**：`bypass`（静态资源，常占流量的大半）和 `unknown_site`（公网网关会收到大量扫描器发来的任意 Host，没有站点可归属）不是对某个站点请求的判定。列表、计数和统计默认把它们排除在外，其余路径合称“已判定”（含旧记录里的 `body_not_inspectable`：拒绝本身是一次判定）。这两类记录照常保存、可以查到，API 用 `scope` 参数切换（[7.9.3](#793-请求列表)）。

**记录并非绝对不丢**：发送队列有界，整批写入失败只重试一次，仍失败就丢弃整批（[7.7.4](#774-日志发送)）。网关在队列达到 80% 及以上时先丢弃 `bypass` 简记录并计入 `dropped_bypass`，判定记录只在队列满时才丢；丢失的区间通过心跳上报，控制台如实提示“这段时间的请求可能查不到”，而不是让用户误以为没有发生。

### 7.4.2 顶层字段

`xshield_core::context::log::DecisionRecord` 扩展为下表（新增字段都带 `#[serde(default)]`，旧格式的 JSON 行仍能读入，见 [7.9.9](#799-导入与导出)）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `request_id` | string | 见 7.3.1 |
| `at_millis` | u64 | 请求到达网关的 Unix 毫秒 |
| `site` | string \| null | 站点名；`unknown_site` 为 null（原来是必填字符串） |
| `site_version` | i64 \| null | 判定时网关加载的站点配置版本（新增）；文件模式下是配置文本的哈希 |
| `edge` | string | 网关实例名，取 `HOSTNAME`（Windows 取 `COMPUTERNAME`），缺省 `edge`（新增） |
| `host` | string | `Host` 头，小写，最长 253（新增） |
| `client` | string | 客户端 IP（新增）；保留 7 天，用于按来源排查攻击 |
| `session` | string | 上下文标签：站点与凭证派生的会话键 HMAC 的前 8 字节，16 位十六进制（原来 4 字节）；无上下文为空串 |
| `context` | `session` \| `address` \| null | 上下文来自会话凭证，还是未登录入口请求的客户端地址（新增） |
| `method` / `path` | string | 请求方法、路径（不含查询） |
| `request_headers` | string[] | 请求头的名字，不含值；带特殊字符的头值另作为请求值进 `trace.values`（位置 `header.<名>`、`cookie.<名>`，按 7.4.4 脱敏，见 [01](01-request-flow.md) 1.3） |
| `query` | string \| null | 查询串，按 [7.4.4](#744-脱敏与上限) 脱敏，最长 2 KiB（新增） |
| `status` | u16 \| null | 返回给客户端的状态码 |
| `decision_path` / `outcome` | enum | 见 7.4.1 |
| `trace` | object | 见 7.4.3（新增） |
| `jev` | object \| null | 见 [7.5](#75-jev-调用上下文的保存) |

### 7.4.3 trace 结构

方法入口命中时，`trace.entry` 保留完整配置键，如 `GET /share/{id}`。可选的 `trace.authorization` 记录站点授权检查。必填的 `reason` 为原因码，`high_risk` 为布尔值。可选字符串 `rule`、`action`、`flow` 分别是规则键、操作和流程名。`source` 指向本次核验使用的可信响应位置，如 `GET /mine data[].id`，只记录位置，不含对象值。`response` 记录授权响应检查结果，取 `allowed`、`denied` 或 `uninspectable`。顶层 `trace.response` 仍描述响应学习情况。

| 检查 | `authorization.reason` |
|---|---|
| 满足授权条件 | `matched` |
| 请求方法和路径 | `method_conflict`、`path_ambiguous`、`method_denied` |
| 身份、角色、租户和对象 | `user_missing`、`role_denied`、`tenant_denied`、`object_denied` |
| 写入与流程 | `write_field_denied`、`flow_missing`、`flow_busy`、`flow_binding` |
| 证据、复核与容量 | `incomplete`、`model_unavailable`、`revoked`、`release_changed`、`capacity` |
| 源站响应 | `response_denied`、`response_uninspectable` |

控制台分别读取授权原因、判定路径和最终结论。`matched` 后仍可能由 Jev 拒绝，`user_missing` 也可随 `no_session` 出现。观察模式下请求已被判为本应拦截时，后续响应检查保留首次拒绝原因，另写 `authorization.response`。响应阶段拒绝意味着请求已到达源站，详情保留源站耗时。遇到未知原因时显示原码，旧记录缺少授权字段时沿用原有解释。

访客关联使用两个可选字段。`trace.visitor` 为访客键的脱敏标签，`trace.asset_source` 为向此访客或本次登录声明当前静态文件的请求 ID。原有 `session` 保留给业务凭证，匿名入口的 `context` 仍为 `address`，表示 Jev 按地址限流。旧记录没有这两个字段。常规判定的静态依赖按 `fast_allow` 或站点已有的 `bypass` 记录。

配置访客功能时增加可选 `trace.action`。`key`、`mode`、`reason` 为必填，`page_source`、`script_sources` 可追溯到同一来源链。浏览器按配置顺序给规则编号，第一条沿用 `v1`，其余使用 `v2`。网关剥离诊断请求头，`report` 只记录关联结果。来源过期时保留原判定。字段枚举见 [Schema](../schemas/decision-record.schema.json)。

可选 `trace.action.flow` 记录 `stage`（`create` 或 `successor`）、独立 `mode`、`reason`、目标字段名 `fields` 和来源请求 ID `root`、`list`。后继诊断使用 `v3`，只在站点版本、访客、页面、规则及父请求与网关记录一致时标为匹配。控制面按站点读取来源摘要。原始上报、编号摘要和表单内容均不写入 `flow`。

```json
{
  "v": 1,
  "entry": null,
  "bypass": null,
  "refused": null,
  "values_truncated": false,
  "values": [
    { "at": "path[0]", "key": null, "value": "api", "kind": "route", "inert": true,
      "seen": false, "verified": false, "sources": [] },
    { "at": "path[1]", "key": null, "value": "patients", "kind": "route", "inert": true,
      "seen": false, "verified": false, "sources": [] },
    { "at": "path[2]", "key": null, "value": "8", "kind": "reference", "inert": false,
      "seen": true, "verified": false,
      "sources": [ { "field": "age", "request": "GET /api/patients/7",
                     "request_id": "req_01a1973f5b2a7c41a0d3e7f6b1c2d3e4", "at_millis": 1793538874154 } ] }
  ],
  "session": {
    "age_seconds": 640,
    "known_values": 318,
    "entries_passed": [ { "path": "/login", "at_millis": 1793538346000, "request_id": "req_…" } ],
    "recent": [ { "method": "GET", "path": "/api/patients/7", "status": 200,
                  "request_id": "req_…", "at_millis": 1793538874154 } ]
  },
  "cache_source": null,
  "timing": { "total_ms": 524, "judge_ms": 515, "origin_ms": null },
  "response": {
    "content_type": null, "bytes": 0,
    "observed": "skipped", "skip": "not_forwarded",
    "values": 0, "new_values": 0, "fields": [],
    "issued_session": null, "entry_passed": false, "after_would_block": false
  },
  "upstream_error": null
}
```

网关写出 trace 时省略下面这些键，读取方（控制台、导出）把缺省的键当作 null、false 或空列表处理。上面的示例为了看清结构把所有键都列了出来，所以和实际输出不完全一致。

- 顶层 `entry`、`bypass`、`refused`、`cache_source`、`function`、`session`、`response`、`upstream_error` 为 null 时省略；`values_truncated`、`trimmed` 为 false 时省略；`values` 为空时省略。
- `values[].len` 为空、`values[].clipped` 为 false 时省略；`values[].public_access`、`values[].attempt`、`values[].sources[].tier`、`values[].sources[].reliability` 为空时省略，`values[].unplaced` 为 false 时省略；`response.skip` 为空时省略；`session.entries_passed`、`session.recent` 为空时省略。
- 其余的 null 照常写出，例如 `values[].key`、`sources[].request_id`、`timing.origin_ms`、`response.content_type`。

| 字段 | 说明 |
|---|---|
| `entry` / `bypass` | 命中的入口、绕过模式原文（不止是布尔值，界面要显示“命中 `/share/*`”） |
| `refused` | 网关自己回的错误码：`unauthenticated`（401）、`forbidden`（403）、`rate_limited`（429，Jev 调用限额用完）、`body_not_inspectable`（413，站点设了 `on_body_over_limit: reject` 且请求体超过 1 MiB；旧记录同。403：应用加密的请求没解开）、`unknown_site`（404） |
| `takeover` | 请求对上[接管配方](03-admin-config-audit.md#324-加密流量接管)时写：`recipe` 是配方名，`request` 是 `opened`、`none`、`not_judged` 或没解开的原因代码，`rewrapped` 表示转发时把钥匙换回了源站的，`unlisted` 是没有配方说到而打开了的位置名（最多 8 个，有它而没有配方时 `recipe`、`request` 不写）。没有可写的时不写；放行路径和暂停的站点只在换回钥匙时写 |
| `values[]` | 请求里拆出的**全部**值，按提取顺序，含惰性值（`inert: true`），不设数量上限（[01 §1.3](01-request-flow.md#13-请求值)）；记录写出前按 7.4.4 裁剪 |
| `values[].kind` | `reference` / `route` / `privilege` / `input` / `header`（请求头或 Cookie 的值，位置 `header.<名>` / `cookie.<名>`），与 `state` 里的 `kind` 同一函数（`values::value_kind`） |
| `values[].at`、`key`、`slot` | 位置、键名和位置标识超过 256 字节（`TRACE_NAME_BYTES_MAX`）时截到 256 字节，不切断字符；`values[].at_len` 记截断前的 `at` 长度（字节），只用于显示“已裁剪”，判定不看它。来源的字段名和请求不截，因为 `seen_as` 要逐字相同 |
| `values[].seen` / `verified` | 会话里见过这个值 / 网关已按同类对象核验（快速放行的依据） |
| `values[].sources[]` | 最多 3 个来源，顺序与 `state` 里的 `seen_as` 相同（最相关的在前，[7.5.2](#752-state-与追溯信息的对齐)）；`request_id`、`at_millis` 正常情况下都有（上下文随网关重启清空，[7.3.2](#732-追溯链路)），只有导入的旧格式记录和测试数据可能为 null；同一字段、位置、请求（`(field, position, request)`）再次出现时保留最早的那次（[7.7.1](#771-会话上下文增加请求-id)） |
| `values[].public_access` | 请求位置在对象表里的公共来源设定（[7.9.16](#7916-对象表的档位与可靠性w3)），形如 `{ "accepts": false, "reliability": "high" }`；位置没有 `accepts_public` 时不写 |
| `values[].attempt` | `over_privilege`：尝试越权。值只由公共档响应展示过，请求位置不接受公共来源，所以不快速放行、不查缓存，交 Jev 并要求 DENY（[01 1.4](01-request-flow.md#14-判定步骤) 第 4 步）。没有时不写 |
| `values[].unplaced` | `true`：请求路径无法化为规范拼写（见 [7.4.7](#747-档位在判定中的使用)），且没有声明位置覆盖该值。这样的值不核验、不是尝试越权，请求交 Jev。没有时不写 |
| `values[].sources[].tier` / `reliability` | 来源响应位置的档位和可靠性，与 `state` 里 `seen_as` 括号中的文字对应；位置没有标档位时不写 |
| `values_truncated` | 请求体不是结构化数据、整段作为一个文本判定，或 multipart 含文件部分（文件内容不拆值，见 [01 §1.3](01-request-flow.md#13-请求值)），即 `ExtractedRequest::truncated`；或裁剪后仍超过 16 KiB 而清空了 `values`（见 7.4.4）。请求体超过 1 MiB（`REQUEST_BODY_MAX`）时，网关只拆读到的前 1 MiB，同样置为真，同时 `body_over_limit` 为真；一个请求的值读出的总量超过请求体大小的 4 倍（至少 2 MiB）时多出的读法不再展开，也置为真 |
| `body_over_limit` | 请求体超过网关读取的 1 MiB（`REQUEST_BODY_MAX`），只判定了前 1 MiB，其余原样转发；为假时不写 |
| `body_bytes` | 网关看到的请求体字节数：整体读完时是整个请求体的长度，超过上限时是转发给源站的总字节数，`reject` 站点回 413 时是读到的字节数（请求头声明超限、早拒时为 0）；为 0 时不写 |
| `session` | 判定记录才有。`recent` 和 `entries_passed` 只在 Jev 记录里写（与 `state` 对应，最多 10 条和 16 条），其中的请求路径超过 256 字节时截到 256 字节（`TRACE_PATH_BYTES_MAX`）；`known_values` 是会话已见值数量 |
| `session.identity` | 站点声明了身份位置且会话已见身份时才有：`user`、`org` 为键控哈希标签，`role` 为角色标签，规则见 [7.9.15](#7915-对象表的身份位置w1)。没有身份位置的站点不写这一段 |
| `session.login_request_id` | JSON 凭证站点的会话由哪次登录建立时，那次登录请求的 ID。登录响应暂存的标量在那次绑定时记入会话（[01 1.7](01-request-flow.md#17-网关对请求和响应的处理边界)）。没有时不写 |
| `session.context_start_ref` | 逐次判定站点的已登记 POST 响应签发并实际创建当前运行会话时，后继请求可回指这次创建。续签不改写。单凭该引用无法确认用户身份、业务权限或操作结果 |
| `session.continued` | 这次请求是第一个带着某个换发凭证来的：该凭证是源站在答复本会话的请求时下发的，已记为本会话的别名（`issued`，[01 1.2](01-request-flow.md#12-会话与上下文)）。同一个别名只写一次，没有时不写 |
| `session.login_unbound` | 凭证建立会话时没有绑定到登录响应，原因为 `login_ambiguous`（对上多份暂存）、`login_expired`（暂存已过期）或 `login_unmatched`（没有对上）。没有时不写 |
| `unrecognized_credential` | 请求带了凭证，而源站没有认过它（没有活会话），为真；没有凭证或凭证已被认可时不写。这种请求按没有凭证处理：非入口请求 401，不调用 Jev；入口请求按来源地址判定（[01 1.2](01-request-flow.md#12-会话与上下文)）。`session` 为空串时用它数“带了凭证却没有会话”的请求 |
| `risk` | 被拒请求给攻击者评分加分时才有（[01 1.9](01-request-flow.md#19-攻击者评分只打分不封禁)）：`kinds` 为原因（`unseen_object`、`prohibited`、`public_only`、`attack`），`points` 是本次加分（都已记过时为 0），`score` 是本次登录与客户端地址两者中较高的累计分，`would_ban` 为假时省略；`excluded` 为真表示请求头像是链接或其他站点发起的，只记原因、不加分（`points` 和 `score` 为 0），为假时省略。只记录，不据此拦截 |
| `cache_source` | 缓存放行复用的那次 Jev 放行的请求 ID |
| `function` | 请求到达管理档条目，或它的功能未知时才有（见 7.9.18 的“在判定中的使用”）：`key` 是传输方法、一个空格和路由模板，凭证已脱敏；`entry` 是命中的管理档条目的键；`tier` 为 `admin`；`attempt` 为 `over_privilege`（非管理员会话，即尝试越权）；`known` 为 `false`（功能表没有这个功能）。不适用的 `entry`、`tier`、`attempt`、`known` 省略 |
| `timing` | `total_ms` 从收到请求头到响应写完；`judge_ms` 是判定耗时（含 Jev）；`origin_ms` 从发出上游请求到收到响应头 |
| `response.observed` | `json` / `html` / `skipped`；`skip` 给原因：`status`（非 2xx）、`content_type`、`compressed`、`sealed`（应用加密的返回没解开）、`too_large`（超过 1 MiB，[01.2](01-request-flow.md#12-会话与上下文) 要求日志注明）、`head`、`not_forwarded`、`would_block`（观察模式下本应拦截的请求，响应不学，[7.4.6](#746-观察模式下本应拦截请求的响应不学习)） |
| `response.values` / `new_values` | 从响应里取出的值数、其中会话原先没有的值数 |
| `response.fields` | 出现次数最多的 12 个字段名及次数，形如 `[{ "field": "id", "count": 3 }]`；不存值本身 |
| `response.fingerprints` | 按响应位置记的值指纹，键是 `METHOD 路由 位置`（与 `values[].slot` 同格式），值是该位置至多 8 个指纹，取最小的。每个指纹是站点派生的键控哈希的前 8 字节，写成 16 位十六进制：同一站点里同一个值在任何会话里指纹相同，换一个站点就不同。位置至多 16 个，按响应里出现的顺序取前面的。不存值本身；没有可记的值时省略。控制面用它统计同一位置的值被多少用户共享，以学习接口档位 |
| `response.issued_session` | 响应下发的凭证开了新会话（登录）时，新会话的标签；下发的凭证沿用原会话（别名）时不写 |
| `response.fresh` | 这个响应让请求所属的上下文从头开始，原因：`identity`（身份响应声明了另一个用户，上下文作废）、`subject`（换发的 JWT 主体不同）、`login`（请求带口令）、`logout`（退出路径）、`shared`（下发的值已是另一个会话的别名）。没有时不写 |
| `response.pending_values` | JSON 凭证站点的登录响应被暂存为待绑定登录时，暂存的值个数加长候选个数（[01 1.7](01-request-flow.md#17-网关对请求和响应的处理边界)）。没有时不写 |
| `response.entry_passed` | 这个响应让会话第一次经过某个入口 |
| `response.after_would_block` | 这次请求是“本应拦截”但在观察模式下被转发。它的响应不学习，`skip` 为 `would_block`（[7.4.6](#746-观察模式下本应拦截请求的响应不学习)） |
| `response.exposure` | 属性越权告警（W6，[7.9.17](#7917-属性越权告警w6)）：响应里有一个不属于本会话的用户类对象，同时有手机号、邮箱或身份证号类属性。`users` 为用户类位置（至多 4 个），`attributes` 为敏感属性的位置、`kind`（`phone`、`email`、`id_card`）和识别方式 `by`（`name` 按字段名，`format` 按值的格式）（至多 8 个），`truncated` 表示被截断。只记位置和类别，不存值。没有身份位置的站点、未见过身份的会话，以及没有告警的响应都不写这一项。只告警，不影响判定 |

**逐次判定审计**。列表行和详情摘要可带 `business_ai_mode`、`business_ai_status`。详情的 `trace.business_ai.version=1`，含以下字段。

| 字段 | 读法 |
|---|---|
| `mode`、`status` | 同步判定 `sync`、事后分析 `async`、公开静态资源 `static`。静态资源记 `skipped`，其余进度见 [7.9.2](#792-端点一览) |
| `action`、`hook`、`targets` | 候选操作、页面报告关联状态、最多 16 个目标样本。每项含作用域内的对象摘要、来源请求、源站操作、页面状态及冲突标记。保留两侧信息，原始页面报告不入日志 |
| `targets_omitted`、`partial` | 前者只计审计样本省略的目标。后者标记输入或分批覆盖缺口，包括未送出、提前拒绝后其余批次未返回等情况 |
| `attempts`、`batches`、`queue_ms`、`model_ms` | 实际启动次数（含重试）、计划批数、后台排队与模型耗时。同步排队读 `trace.timing.queue_us` |
| `started_batches`、`finished_batches` | 实际发出过的批数、收到了可解析答复的批数。发出后超时可能重试，重试只增加 `attempts`。零值可省略，旧记录缺少分批信息时不推算重试次数 |
| `model`、`failure`、`policy` | 模型结论、失败码和网关当时采用的策略。最终动作查主记录的 `outcome`，响应检查另看 `trace.authorization.response` |
| `reason_source`、`reason`、`references_supported`、`references_complete` | 原决定的解释来源（网关、模型报告、推断）、可选模型原因码、是否提供引用及核对是否完整。事后回答的原因码不改变原决定的解释来源 |

### 7.4.4 脱敏与上限

逐次判定的路径使用路由模板，省略查询串，送判值和追溯值保留必要结构、顺序代号及权限标记。站点仍需检查固定路由词和字段名是否含敏感信息。

- 值和查询串的脱敏与 `state` 用同一函数：字段名或位置含内置词（`password`、`passwd`、`pwd`、`secret`、`token`、`otp`、`credential`、`authorization`、`cvv`、`securityanswer`）或站点 `advanced.secret_fields` 中的词的值，以及含会话凭证原文的值，写成 `<redacted>`，另记 `len`。查询串按 `k=v` 逐对脱敏后重新拼接。
- 单个值最长保存 256 个字符，超出截断并标 `clipped: true`、原长 `len`。
- `trace` 序列化后不超过 16 KiB；网关在写出记录前裁剪（`Trace::fit`，每条记录都经过）。超出时依次去掉惰性值、把来源减到 1 个、值截到 64 字符，并标 `trimmed: true`；仍超出时，若只去掉响应的结构（`shape`）和指纹（`fingerprints`）就够，就只去掉它们，保留值；否则清空 `values` 并标 `values_truncated: true`；还超出时去掉余下的响应结构和指纹、字段计数、内容类型，以及会话的 `recent` 与 `entries_passed`。这样剩下的部分只有两个路径模式（各不超过 256 字节）、长度有上限的身份标签（角色至多 32 字节）和固定长度的字段，体积有上限，单条记录不会超过 16 KiB。
- 响应只存字段名、计数和值指纹（`response.fingerprints`），不存响应里的值；请求头的值只存 `Host`；带特殊字符的头或 cookie 值作为请求值存在 `trace.values`，凭证和名字含脱敏词的不存。
- 响应指纹每条记录最多 16 个位置、每个位置 8 个，指纹定长，所以一条记录里增加的字节数有上限。

### 7.4.5 简记录示例

```json
{
  "request_id": "req_01a197413fd073fa8b85a3cd89d3009b",
  "at_millis": 1793538998224, "site": "juice", "site_version": 7, "edge": "edge-1",
  "host": "juice.example.com", "client": "192.168.1.20", "session": "", "context": null,
  "method": "GET", "path": "/assets/public/images/products/apple_juice.jpg", "query": null,
  "status": 200, "decision_path": "bypass", "outcome": "allowed", "jev": null,
  "trace": { "v": 1, "bypass": "/assets/*", "timing": { "total_ms": 6, "judge_ms": 0, "origin_ms": 5 } }
}
```

### 7.4.6 观察模式下本应拦截请求的响应不学习

观察模式下，判定为“本应拦截”的请求照常转发，但它的响应对上下文不产生任何影响，与拦截模式下这个请求没有到源站一样：

- 不学值（会话和地址两种上下文都不学），不暂存登录响应，不声明身份，不建立会话（请求带的凭证和它签发的凭证都不因这次响应被认可），不记入口通过，不进最近访问，不算属性越权告警，不上报结构。
- 也不再把请求发出的值跨请求记进会话或暂存：回显排除只对本请求自己的响应生效，而本应拦截的请求其响应本就不学习，因此无需额外记录。
- 摘要：`response.observed` 为 `skipped`，`skip` 为 `would_block`，`after_would_block` 为 `true`，`new_values` 为 0；`issued_session` 照常填。非 2xx 的响应仍按 `status` 记原因，判断顺序不变。

这样观察期学到的值不会让切到拦截模式后的判定变宽松，观察期看到的“本应拦截”也和切换后实际拦截的请求一致。控制台在请求详情的学习一步里标出这类响应。升级前写下的记录仍保存着当时学到的值（`observed` 为 `json` 或 `html`），控制台把它们写成“本应拦截请求的响应也进入了上下文（旧版本的记录）”，时间线标“本应拦截学习”；判定日志保留 7 天，之后这类记录不再出现。就绪检查不再列“由本应拦截请求学到的值被引用次数”，这一项已删除。

### 7.4.7 档位在判定中的使用

对象表的位置可以标注档位，字段与校验见 [7.9.16](#7916-对象表的档位与可靠性w3)。本节写判定怎样读这些字段（W4）。字段名 `tier`、`accepts_public`、`reliability` 由 W3（配置）与本节（判定）共用，改名需要两边同时改。没有标档位的位置，判定与之前相同。

位置按规范拼写记：请求路径先化为规范拼写（`path_template::canonical_path`，即 RFC 3986 §6.2.2 的等价写法：去掉空段和 `.`，`..` 取走父段，未保留字符的百分号编码解码，其余编码保留且十六进制大写），再把数字与 UUID 段换成 `{id}`。`/api/patients/7005/`、`/api/patients//7005` 与 `/api/patients/%37005` 因此都是位置 `DELETE /api/patients/{id} path[2]`，对象表的 `key` 也只接受规范拼写。编码的保留字符（如 `%2F`）、分号参数和大小写不同的写法保持原样，不与别的写法合并。在有接受公共来源设定的站点上，对象表里声明的 `{id}` 段覆盖任意一个非空段，所以 `DELETE /api/patients/PT-7004`、`DELETE /api/patients/7005;jsessionid=a` 与 `DELETE /api/patients/PT%2F7004` 的位置都是声明的 `DELETE /api/patients/{id} path[2]`，按它的档位判定。同一请求有多条声明覆盖时，精确写出该位置的声明优先；其余的按字面段更多者优先，段数相同时闭合（`accepts_public: false` 且 `reliability: high`）者优先。对象表没有任何声明覆盖它们时，它们与没有标档位的位置一样，不收紧。没有接受公共来源设定的站点只按精确写法定位，判定与日志和之前相同。

判定在常规情况下只对可靠性为 `high` 的判断收紧；没有声明用户身份（`!declares_user_identity()`）的站点上，`DELETE` 和 `PUT` 请求位置从可靠性 `medium` 起收紧（与它对照，有身份站点以及 `GET`、`POST` 等其余方法仍只在 `high` 时收紧）。`reliability` 省略时按 `low` 处理，所以省略可靠性和 `low` 的标注不参与收紧，它的 `public` 响应也照旧核验。缺少 `tier` 或 `accepts_public`、条目被暂停时，该位置不收紧。

收紧条件（[01 §1.4](01-request-flow.md#14-判定步骤) 第 4 步）：记当前请求的收紧门槛为 `floor`（没有声明用户身份且方法为 `DELETE` 或 `PUT` 时为 `medium`，其余为 `high`）。请求位置 `accepts_public: false` 且可靠性不低于 `floor`，并且值的每个来源都是 `tier: public` 且可靠性不低于 `floor` 的响应位置。只要有一个来源是 `self`、`org`、`admin`、没有标档位，或可靠性低于 `floor`，就不收紧。

满足收紧条件的值是**尝试越权**（`attempt: over_privilege`）：这个值只由公共响应展示过，而请求位置不接受公共来源。尝试越权的值不快速放行，不进入缓存，交给 Jev；`state` 里带上 `"attempt": "over_privilege"`，指令要求 Jev 对它答 DENY。

学习得到的 `accepts_public: false` 在有身份的站点上能达到 `high`（7.9.16，LQ-4b），达到之后对所有受保护位置收紧。没有声明用户身份的站点上学到的可靠性最高为 `medium`：其中 `DELETE` 和 `PUT` 位置已从 `medium` 起收紧并交给 Jev 判定；普通读请求（如 `GET`）及 `POST` 在可靠性为 `medium` 时仍不收紧、照常快速放行，以控制无身份站点上的误拦代价（新边界，见 7.9.21）。

请求路径无法化为规范拼写时，它没有可核验的位置。这指路径不是绝对路径、含控制字符或 `?` 与 `#`、百分号编码不完整，或规范拼写超过 256 字节。对象表里有未暂停的位置写明了 `accepts_public` 时，这样的请求不快速放行、不查缓存，交给 Jev。其中没有任何声明覆盖的值标为 `unplaced`（`values[].unplaced`）：它既不核验，也不是尝试越权，所以 Jev 按一般判断作答，不要求 DENY。没有接受公共来源设定的站点不适用这一条。

回声：请求里未核验的值如果直接被响应回显学进会话，写操作或越权尝试就会把刚发出的编号学成“见过”。回显排除统一只对**本请求自己的响应**生效，不再永久记进会话（之后别的请求在响应里展示同一个值时照常学入）。具体分三类处理：(1) 被档位拒绝的值（`echo`：尝试越权，或只被不证明的响应展示过的值）、请求以引用或路由发出的未核验值（`sent`），以及正文未完整拆值的请求（`truncated`）里的词（超过 5000 个词时本请求的响应全部不学），在本请求自己的响应里回显时不学（整段请求还按 `[A-Za-z0-9-_.@+]` 分词核对复合值）；之后的列表等响应可以把它学成会话自己的对象，不再因为一次尝试而被永久锁死。(2) 结构化请求里以输入发出的值（`typed`），只有在本请求的 JSON 响应将其放在类似标识的字段（最后一段满足 `is_id_like`，或站点声明过该字段）里时才算源站展示并学入已见，放在非标识字段或 HTML 的 `link`、`value` 里回显时不学。(3) 没有标档位的站点不会产生 `echo`，其余行为一致。

核验（一个响应是否证明会话见过该对象）按来源响应的档位与可靠性：

| 来源响应 | 收紧条件成立时 | 收紧条件不成立时 |
|---|---|---|
| `public`，可靠性 `high` | 不证明 | 证明 |
| `public`，可靠性 `medium` | 无身份站点的 `DELETE`/`PUT` 不证明；其余证明 | 证明 |
| `public`，可靠性 `low` | 证明 | 证明 |
| `org` | 证明 | 证明 |
| 没有标档位 | 证明 | 证明 |
| `self` | 证明 | 证明 |
| `admin` | 管理员会话证明，其他会话不证明（见下） | 同左 |

只要有一个展示过该值的响应证明了它，值就被核验（`verified: true`）。`self` 和没有标档位的响应一样证明会话见过该对象（它展示的是会话自己的记录），它另外排除收紧：同一个值的来源里有 `self`，就不是尝试越权。没有任何响应展示过的值既不证明，也不是尝试越权，照常交给 Jev。

管理员：管理档响应对管理员会话算正证，按正常逻辑判，与没有标档位的响应相同；对其他会话不证明。会话是否为管理员由身份位置决定（[7.9.15](#7915-对象表的身份位置w1)）：身份位置 `role` 声明的角色标签是 `admin`（`ADMIN_ROLE`）的会话就是管理员会话，其他标签和没有声明的会话都不是。角色只是辅助，不是放行理由：管理员没见过的对象照常拦，管理员在公共搜索里见过的对象照样是尝试越权。

`state` 与 `trace` 里的对应字段：

- `state`：`seen_as` 每一项在括号里附上来源位置的档位和可靠性，如 `"id @ GET /api/search [patient] (tier public, reliability high)"`，没有标档位的来源不带括号。请求值带 `public_access`，形如 `{"accepts": false, "reliability": "high"}`，位置没有 `accepts_public` 时不带。尝试越权的值带 `"attempt": "over_privilege"`（[02 §2.2](02-jev.md#22-调用内容)）。
- `trace`：`values[].public_access`、`values[].attempt`、`values[].sources[].tier`、`values[].sources[].reliability`，见 [7.4.3](#743-trace-结构)。
- 未标档位时不追加档位信息。指令版本按站点判定方式选择，见 [7.5.5](#755-指令版本表)。

## 7.5 Jev 调用上下文的保存

### 7.5.1 JevRecord v2

| 字段 | 说明 |
|---|---|
| `state` | 发出的 `state` 原文（已脱敏，≤ 8 KiB），与现有字段相同。**以字符串保存**（紧凑 JSON，就是发出的字节），不要改成嵌套对象：`jsonb` 会重排键、丢掉空白，无法逐字节还原。格式化只在控制台展示时做，所以“原文”视图和“复制 state”拿到的是网关实际发出的内容 |
| `prompt` | 指令版本 ID：`jq_` 加 `questions` JSON 的 SHA-256 前 16 位十六进制；全文在 `jev_prompts` 表（新增）。完整请求体由 `model`、`state`、`questions` 三者拼回，是“还原值”：键的顺序可能与实际发出的不同，字节数以 `request_bytes` 为准 |
| `model` / `route` | 线上模型名（`typesafe-ai/jev`、`jev-1.13.0` 或 `XSHIELD_JEV_MODEL`）；线路 `gateway` / `direct` / `custom`（新增），没有加载配置时为 `none` |
| `timeout_ms` | 这次调用实际使用的超时：站点 `advanced.jev_timeout_ms`，没写时取 `XSHIELD_JEV_TIMEOUT_MS`（新增） |
| `trim` | `state` 裁剪级别 0–4（新增，见 7.5.3）。分批时是展示那一批的级别 |
| `batches` / `batch` | 分批时才有（新增，单批记录不带这两个字段）：`batches` 是 `state` 分成的批数，`batch` 是本记录展示的第几批，从 1 起。其余字段描述 `batch` 那一批：判拒的、失败的或 UNKNOWN 的，取序号最小的一批；全部放行时取把握最小的一批（`min(P(ALLOW), P(BENIGN))` 最小，相同取序号最小）。`millis` 是全部调用的墙上时间，`request_bytes` 是已发出的各次调用之和（超时后重发的那次也计入），`usage` 把各批的数值字段相加、其他字段取展示的那一批 |
| `left_out` | 分批超过 16 批时才有（新增，`None` 时不写出）：没有送出的值和片段数（[02.4](02-jev.md#24-输入上限与脱敏)）。有值时，结论只依据送出的部分，放行也不写放行缓存 |
| `request_bytes` | 完整请求体字节数（新增） |
| `http_status` | 模型服务的 HTTP 状态；超时和连接失败为 null（新增） |
| `response` | 常规判定保存模型服务原始响应体，按 UTF-8 宽松解码，最多 8 KiB。逐次判定、超时和连接失败时省略原文 |
| `usage` | 常规判定保存响应里的用量，用于估算费用。逐次判定省略 |
| `access` / `attack` | 两个问题的完整概率，与现有字段相同 |
| `conclusion` | `allow` / `deny` / `unknown`（新增，[02.3](02-jev.md#23-结论规则) 的结论） |
| `millis` | 往返耗时，与现有字段相同 |
| `failure` | 失败码，与现有字段相同，见 7.5.4 |

`decision_log` 另有 `jev_access`、`jev_attack`（各自概率最高的选项）、`jev_confidence`（两个问题最高概率中较小的一个）、`jev_ms`、`jev_failure` 五列，供列表筛选和统计，避免查询时解析 JSON。

### 7.5.2 state 与追溯信息的对齐

逐次判定沿用 `model`、`state`、`questions` 和两个 Choice 问题。仅启用时增加 `state.request.business_ai`，每批携带目标与来源请求的绑定。当前请求编号通过 `X-Xshield-Request-Id` 传给 Jev，分批、重试和事后分析沿用同一编号。仅返回选择时可保留结论，引用能力单独记录。可选 `answers.business_ai` 的绑定校验见 [2.1.1](02-jev.md#211-全量业务判定)。

控制台展示时把 `state` 和 `trace` 对齐：

- `state.request.values` 由非惰性值按提取顺序构成，所以 `state.request.values[i]` 对应 `trace.values` 中第 i 个 `inert == false` 的元素。不用 `at` 对齐，因为数组元素会共享同一个 `at`（`body.ids[]`）。
- `state.request.values[i].seen_as[j]` 对应该值 `sources[j]`：`seen_as` 是 `sources` 的前缀，裁剪级别 3 只发 1 个来源、级别 4 不发来源，所以可以更短，不要求等长。
- `seen_as[j]` 括号中的档位和可靠性对应 `sources[j].tier` 和 `sources[j].reliability`（[7.4.7](#747-档位在判定中的使用)）。
- `state.recent` 是最近访问的最后 N 条（N 由裁剪级别决定），对应 `trace.session.recent` 的最后 N 条。
- `state.session.entries_passed[k]` 对应 `trace.session.entries_passed[k]`。
- `state.entry` 只有 `matched`（布尔值），没有规则原文：命中的是哪条入口规则只在 `trace.entry`，结构化视图的“入口”一行以 `trace.entry` 为准。`state` 里的值也没有 `key` 字段，字段名取 `trace.values[].key`。
- `seen_as` 是该值全部来源按相关度排序（`Seen::ranked`）后反过来取前 N 个，最相关的在前，N 由裁剪级别决定（[7.5.3](#753-裁剪级别)）。`trace.values[].sources` 必须用同一个函数、同一个顺序生成，对齐才是按下标而不是按内容猜。

**对不上时不猜**：`align.ts` 先把 `state.request.values` 按片段合并（见下面的分片一段），校验非惰性值个数等于合并后的值个数，且每个下标上的 `at` 相同（两边都截到 256 字节再比，`sameName`，因为追溯里超长的 `at` 已被截断，见 7.4.3）；每个值的 `seen_as` 不比 `sources` 长（`trace.trimmed` 为真时来源可能已被减到 1 个，只比较公共前缀，多出的 `seen_as` 条目没有来源链接），且 `seen_as[j]` 逐字等于按 `sources[j]` 拼出的文本：`` `${field} @ ${request}` ``，有对象类时接 `` ` [对象类]` ``，有档位时接 `` ` (tier 档位, reliability 可靠性)` ``（网关的 `seen_text`，`engine.rs`，与 [7.4.7](#747-档位在判定中的使用) 一致），超过 256 字符的先按 `state.rs` 的 `clip` 截到 256 字符加 `...`，两边用同样的截法再比——只比个数会放过次序互换，要求等长又会让裁剪过的正常记录失去来源链接；`recent`、`entries_passed` 的条数不超过 `trace` 里的条数。任何一项不成立就返回 `aligned: false`，结构化视图只按 `state` 渲染，并在顶部提示“追溯信息与发出的 state 对不上，来源链接不可用”，原文、JSON、指令视图不受影响。旧格式记录（`trace.v == 0`）同样走这条路径。

**分片的值**：超过 512 个字符的值在 `state` 里是几份片段（`part` 为 `k/n`，片段不带 `seen_as`，[02 §2.2](02-jev.md#22-调用内容)）。`stateEntries` 把同一值的 n 份片段合并成一个值，再按上面的规则对齐：位置相同即可，不比较来源，`sources` 也不列出，视图写明“切成 n 片送判，来源不比对”。片段的编号不是 `1/n` 起连续排列、位置不同或个数对不上，记录按 `aligned: false` 处理。一次送完的记录同样按这一段对齐，与是否分批无关。

分批的记录（带 `batches`）的 `state` 只含那一批的值，`trace.values` 是整次请求的，两者不一一对应。控制台对这种记录不做对齐，显示“这次请求分成 N 批送判，本批的 state 只含其中一部分值，来源链接不可用”，`state` 原文照常展示。

实现要求：`build_states` 的单批输入和输出与之前一致，新增一个单元测试固定一组输入的 `state` 字节（黄金样本），并断言 `state` 不含 `req_`；另一个测试用同一组输入生成 `trace`，断言按上面的规则能对齐，并覆盖脱敏值、被截断的长值、数组元素共享同一个 `at` 三种情形。

### 7.5.3 裁剪级别

`build_states` 依次尝试级别 0 至 3，取第一个不超过 8 KiB 的：值都放在这一份里，记录的 `trim` 就是这个级别。都放不下时，请求值分批，每批按级别 3 装（[7.5.1](#751-jevrecord-v2) 的 `batches`）。但空壳（级别 3 的 `state` 去掉所有值，路径里的整值也算在内，两步的顺序见 [02.4](02-jev.md#24-输入上限与脱敏)）超过 4 KiB 时，所有批都按级别 4 装，让每批能装下的值不至于只有几个。分批最多 16 批（`JEV_BATCHES_MAX`）。路径里的整值每批都带，开头依次排列（[02.4](02-jev.md#24-输入上限与脱敏)）；其余值先送没核验的非输入值，再送其余整值，最后送其余片段（[02.5](02-jev.md#25-延迟费用与限流)）；没送出的记在 `left_out`。级别 4 只用在空壳过大的分批，或一个值独占一批、按级别 3 仍放不下的情况（现有代码 `state.rs`）：

| `trim` | 最近访问条数 | 每个值的来源数 | 其他 |
|---|---|---|---|
| 0 | 10 | 3 | |
| 1 | 3 | 3 | |
| 2 | 0 | 3 | |
| 3 | 0 | 1 | 分批时每批用这一级，空壳超过 4 KiB 时改用级别 4 |
| 4 | 0 | 0 | 去掉 `session.entries_passed`，`path` 截到 256 字符；只用于空壳过大的分批，或一个值独占一批仍放不下 |

请求值不再截断，因此没有“单值最长字符”一列：超过 512 个字符的值切成片（[02.2](02-jev.md#22-调用内容)）。`at` 和每条 `seen_as` 超过 256 字符时截到 256 并加 `...`。控制台在 Jev 视图顶部写明“为满足 8 KiB 上限，最近访问从 10 条减到 3 条”这类说明；分批时写明“分 N 批送判”。

### 7.5.4 失败码

| 失败码 | 含义 | 有无 `state` | 网关的处理 |
|---|---|---|---|
| `JEV_TIMEOUT` | 超过 `timeout_ms`（站点值或 `XSHIELD_JEV_TIMEOUT_MS`，默认 2000 ms） | 有 | 按 `on_jev_unavailable` |
| `JEV_RATE_LIMITED` | 模型服务返回 429 | 有 | 按 `on_jev_unavailable` |
| `JEV_TRANSPORT` | 连接、TLS 或协议错误 | 有 | 按 `on_jev_unavailable` |
| `JEV_HTTP_ERROR` | 其他非 200 状态，状态码在 `http_status` | 有 | 按 `on_jev_unavailable` |
| `JEV_RESPONSE_TOO_LARGE` | 响应超过 64 KiB | 有 | 按 `on_jev_unavailable` |
| `JEV_RESPONSE_INVALID` | 响应结构不符合约定 | 有 | 按 `on_jev_unavailable` |
| `JEV_UNKNOWN` | 无法判断 | 有 | 逐次判定取 `business_ai.on_unknown`，常规判定取 `on_jev_unavailable` |
| `JEV_NOT_CONFIGURED` | 没有加载任何 Jev 配置：控制台没有保存密钥，环境变量也没有可用的配置。没有发出调用 | 无 | 按 `on_jev_unavailable` |
| `JEV_EXTERNAL_REFUSED` | 站点开了加密流量接管，而模型地址是预设的外部地址。没有发出调用 | 无 | 按 `on_jev_unavailable` |
| `JEV_STATE_TOO_LARGE` | 分批后仍有单个值放不进 8 KiB（级别 4 也放不下），或没核验的非输入值（含片段）在 16 批内装不完，或路由在 `objects.small_bodies` 里（平时正文较小，见 [02](02-jev.md) 2.4）且超出 16 批（`over_budget_bodies` 为 `refuse` 时没有发出调用；默认的 `observe` 下，送出的批次全部放行时只记 `WouldBlock`，请求照常转发）。正常不出现 | 无 | 403（`forbidden`），不论 `on_jev_unavailable`；观察模式下的超预算放行照常转发 |
| `JEV_CALL_LIMIT` | 会话或地址每分钟调用次数用完（默认 60 / 30，站点可调）。没有发出调用 | 无 | 429（`rate_limited`），不论 `on_jev_unavailable` |

### 7.5.5 指令版本表

网关启动时计算 `questions` JSON（两个问题的 `instructions` 和 `criteria`，代码常量）和它的 ID，执行 `INSERT INTO jev_prompts … ON CONFLICT (id) DO NOTHING`。控制台按 `jev.prompt` 读出指令全文，与 `model` 和 `state` 拼回完整请求体。同一份指令无论调用多少次只存一行；修改提示词（例如 [04.5](04-deployment-testing.md#45-首次真实-jev-调用记录) 的几轮修复）会产生新 ID，旧记录仍能还原当时的指令。

| 指令 ID | 说明 |
|---|---|
| `jq_e290fa8a62172221` | 功能表之前的指令：档位说明与尝试越权说明，没有 `state.request.function` 的说明 |
| `jq_77be488d34440d84` | 功能表。新增 `state.request.function` 的说明（尝试越权答 DENY；未知功能只在路径含管理、运维、调试等词时答 DENY，其余照值判定），以及 DENY 标准里的“请求触及特权或运维功能”。新增的一段逐字与真实模型测试时相同（见 [02 2.2](02-jev.md)），改动须重新测试 |
| `jq_d5df87392a92b44d` | 功能表之后的指令，加上分批的片段说明：`ACCESS` 增加“同一请求分几份送来，带 `part` 的值只判这一片”的说明，`ATTACK` 增加“片段边缘的载荷也算出现”的说明（见 [02 2.2](02-jev.md)）。这两句尚未用真实模型探测，定稿前须探测 |
| `jq_c11cba30d973e5fa` | 批量赋值（批次 6）：`ACCESS` 增加 `kind` 为 `privilege` 的说明（注册或修改自己资料时提权答 DENY，管理员管理别的账号设置角色不算，见 [02 2.2](02-jev.md#22-调用内容)）。尚未用真实模型验证 |
| `jq_255dca506373cf28` | 请求头和 Cookie（批次 8）：`ACCESS` 说明 `kind` 为 `header` 的值不选择对象；`ATTACK` 说明 `header.<名>`、`cookie.<名>` 位置的值按同样标准检查（见 [02 2.2](02-jev.md#22-调用内容)）。尚未用真实模型验证 |
| `jq_a4d7c767ec6519ae` | Jev 逐次判定，结合当前目标、操作与证据冲突。常规判定仍使用 `jq_255dca506373cf28` |

## 7.6 站点级判定参数（advanced）

**逐次判定开关在站点顶层**。`business_ai: {}` 启用默认策略，等价于 `business_ai: {evidence_ttl_minutes: 480, on_unknown: deny}`。有效期为 1–1440 分钟，按会话、对象和操作计时，轮询和重复页面上报不续期。删除整个字段切回常规判定。启用时跳过快速放行与放行缓存，仍执行已有授权规则、超时和调用限额。站点版本变化后重新建立依据，回滚操作见 [6.4.9](06-console-ui.md#649-站点详情)。

逐次判定要求方法入口。页面脚本保留 `/_xshield/visitor-v1.js`，会话和接口名规则须避开 `X-Xshield-Page`、`X-Xshield-Action`。网关在符合条件的 HTML 上自动启用页面观察，访客操作诊断仍受 `visitor_actions.diagnostics` 控制。显式绕过只接受公开静态文件精确路径，限无查询、无正文、无方法覆盖且未经接口名改写的 GET 或 HEAD。满足来源检查的访客静态依赖同样记为 `static`。页面缺报和预取的处理见 [1.8](01-request-flow.md#18-逐次判定流程)。

### 7.6.1 字段

管理员 2026-11-01 决定：站点可以覆盖下列判定参数。`advanced` 段和其中每一项都可省略，省略的项取代码默认值，判定行为与现在相同。

```yaml
advanced:
  jev_timeout_ms: 3000           # 单次 Jev 调用超时
  session_calls_per_minute: 60   # 每个会话每分钟最多调用 Jev 次数
  address_calls_per_minute: 30   # 无会话请求按客户端地址每分钟最多次数
  allow_cache_minutes: 10        # Jev 放行结论复用时长，0 表示不缓存
  secret_fields: [ssn, idcard]   # 追加的脱敏词
  synonyms:                      # 字段名与展示它的接口指同一类对象
    - [payment, card]
  field_kinds:                   # 字段名或参数名装的是哪类对象，覆盖按名字的推断
    - {field: doc_id, kind: doctor, in: ["/api/appointments*"]}
```

| 字段 | 默认 | 取值 | 作用 | 调整的代价 |
|---|---|---|---|---|
| `jev_timeout_ms` | `XSHIELD_JEV_TIMEOUT_MS`，未设时 2000 | 100–30000 | 本站点每次 Jev 调用的超时 | 调大：慢链路下少按 `on_jev_unavailable` 处理，但要判定的请求最多多等这么久；调小：反之 |
| `session_calls_per_minute` | 60 | 1–600 | 每个会话每分钟 Jev 调用上限，超出的请求回 429 拒绝，不论 `on_jev_unavailable`；同一来源地址建立的所有会话合计另有这个值 10 倍的上限，同样回 429（[02.5](02-jev.md#25-延迟费用与限流)） | 调大：单个会话能消耗的模型费用上限提高，同一地址的合计上限也按 10 倍提高 |
| `address_calls_per_minute` | 30 | 1–600 | 没有会话的请求（登录、注册等入口）按客户端地址的同一上限 | NAT 或代理后多个用户共用一个地址时需要调大；调大后未登录请求能消耗的额度也提高 |
| `allow_cache_minutes` | 10 | 0–60 | 仅常规判定复用同一会话、同一请求的 Jev 放行结论 | 调大可减少调用次数。已缓存的条目按写入时的时长到期 |
| `secret_fields` | 空 | 最多 32 个词，每个 3–32 个字符，小写字母、数字、`_`、`-` | 追加在内置脱敏词之后（不能删除内置词），按“字段名或位置包含该词”匹配；命中的值发给 Jev 和写日志时都写成 `<redacted>` | 被脱敏的值 Jev 只看到长度，无法判断它是否越权。只加纯输入字段（身份证号、银行卡号），不要加对象引用字段；最短 3 个字符就是为了挡住 `id`、`no` 这类会把所有 ID 都脱敏的词 |
| `synonyms` | 空 | 最多 32 组，每组两个不同的词，每个 3–24 个小写字母 | 追加在内置的 `payment ↔ card` 之后。字段名里的词与展示该值的接口名属于同一类对象时，短值（少于 8 个字符）也算已核验，来源排序也按同类处理 | 加错会让短 ID 跨对象类型被当成已核验，放宽越权判定。只加确实指同一对象的词，例如字段 `paymentId` 的值来自 `/api/Cards` |
| `field_kinds` | 空 | 最多 32 条。`field` 1–32 个字符（字母、数字、`_`、`-`；大小写和分隔符不计）；`kind` 3–24 个小写字母（去掉结尾 `s` 后仍至少 3 个字母，且不是 `api`、`rest`、`data`、`value` 等通用词）；`in` 可省略（全站），否则最多 8 个路径模式，空列表无效 | 声明某个字段名或参数名装的对象类别。只作用于字段名和参数名，不作用于路径词；单向；命中的字段只算声明的类别，不再同时算名字里的词。展示侧按返回该值的请求匹配 `in`，使用侧按当前请求匹配 `in` | 声明错类别会放宽或收紧判定。同一字段名在重叠路径上不能声明两个类别（保存时报错）。站点里同名字段指两种对象时必须写 `in`，否则两处都按声明的同一类别判定 |

词的比较方式与现有代码一致：字段名、路径按驼峰和非字母拆词，转小写，去掉复数 `s`（`/api/Cards` 得到 `card`）。

`field_kinds` 与 `synonyms` 不同：`synonyms` 是双向、全站的词对，`field_kinds` 只说明一个字段名装的是哪类对象，例如 `doc_id` 装的是医生，不说明 `doc` 和 `doctor` 是一回事。所以 `GET /docs/2` 这类文档路径仍按路径词 `doc` 判定，不会因为医生 id 在别处出现而放行。字段名比较时忽略大小写、`_` 和 `-`（`doc_id`、`docId`、`DocID` 是同一个）；裸 `id` 按父对象名比较（`doc.id` 看 `doc`）。

其余代码默认值（上下文容量 5000 个值、来源 6 个、会话 24 小时过期、长值 8 个字符、请求体 1 MiB、响应解析 1 MiB、`state` 8 KiB）仍不做配置：它们影响网关内存或与 Jev 的输入契约，与单个站点的业务无关。控制台只读展示网关上报的实际值（[7.9.8](#798-系统)）；以后确有需要，可以按本节的方式逐项加入 `advanced`。

### 7.6.2 校验

- `SiteSpecDto` 增加 `#[serde(default)] advanced: AdvancedDto`，`AdvancedDto` 带 `deny_unknown_fields`，每项都是 `Option`。
- 新错误码 `ConfigError::Advanced` → `SITE_CONFIG_ADVANCED_INVALID`，覆盖越界数值、非法或过短的词、重复或自身成对的同义词、超过条数上限。与其他错误码一样不回显配置值；控制台本地校验指出具体哪一项（[06.4.9](06-console-ui.md#649-站点详情)）。
- 保存时规范化：词转小写、去重、按字母序排列；同义词每组内按字母序，组间去重。规范化后的配置才计算版本差异，避免只改顺序也产生新版本。

### 7.6.3 判定代码的改动

| 位置 | 改动 |
|---|---|
| `xshield-core` `SiteSpec` | 新增 `advanced()`，返回已校验的 `Advanced`；提供取有效值的方法（传入代码默认值） |
| `xshield-judge` `jev.rs` | `JevPort::ask(body, timeout)` 增加超时参数；`JevClient` 保留环境变量给出的值作为 `default_timeout()` |
| `xshield-judge` `engine.rs` | 调 Jev 时传入站点超时；限流用站点的会话、地址上限；放行缓存按站点时长写入，时长为 0 时不查也不写缓存；`JevRecord.timeout_ms` 记下实际超时 |
| `xshield-judge` `context.rs` | `Seen::is_specific`、`Seen::ranked` 及其内部的 `affinity`、`related` 增加站点同义词参数，与内置 `SYNONYMS` 合并使用；站点的词在加载时按 `kind_words` 的规则去掉结尾的 `s`，否则 `address` 永远匹配不上拆词得到的 `addre`；`cache_allow` 增加时长参数 |
| `xshield-judge` `state.rs` | `StateInput` 增加站点脱敏词；`is_secret_name` 同时检查内置词和站点词；`trace` 的脱敏调用同一函数 |

改动后已有测试不变；新增用例：站点超时生效（假 Jev 延迟介于默认值和站点值之间）、站点限额生效、缓存为 0 时每次都调用 Jev、追加脱敏词出现在 `state` 和 `trace` 中都被替换、站点同义词让短值通过核验而不加同义词时不通过。

### 7.6.4 生效与追溯

- 参数是站点配置的一部分，修改后与其他字段一样产生新版本，网关 5 秒内重新加载；判定记录的 `site_version` 指向当时生效的参数。
- 控制台对每项显示默认值、本站点的值和最近 24 小时的相关证据（Jev 耗时 p95 和超时次数、触发调用上限的次数、缓存放行次数），保存前的影响预估覆盖这些参数（[7.9.10](#7910-影响预估)），调优建议也会推荐参数调整（[7.9.11](#7911-调优建议与就绪检查)）。

## 7.7 网关改动（xshield-judge / xshield-edge / xshield-core）

站点级判定参数的改动见 [7.6.3](#763-判定代码的改动)，本节是追溯相关的改动。

### 7.7.1 会话上下文增加请求 ID

`crates/xshield-judge/src/context.rs`：

| 结构 | 新增字段 |
|---|---|
| `Origin` | `request_id: u128`（0 表示未知）、`at_ms: u64` |
| `Recent` | `request_id: u128`、`at_ms: u64` |
| 经过的入口 | `Vec<String>` 改为 `Vec<EntryPass { path, at_ms, request_id }>` |
| 放行缓存 | `HashMap<Digest16, u64>` 改为 `HashMap<Digest16, CachedAllow { until_ms, source: u128 }>` |

`SessionContext::remember` 返回本次新增的值数。内存影响：每个来源多 24 字节；单会话上限 5000 值 × 6 来源时多约 0.7 MiB，典型会话远小于此。`ContextStore` 的上限、淘汰规则不变。

**来源去重按 `(field, position, request)` 判断**。字段名、位置和请求都相同才是同一个来源；同一字段名出现在响应的两个位置，是两个来源。`Origin` 派生的 `PartialEq` 把 `request_id`、`at_ms` 也算进去，不能直接用来去重：同一个列表接口刷新十次就会因为请求 ID 不同而追加十个来源，6 个名额被同一条说明占满，真正不同的来源被挤掉，`state` 里的 `seen_as` 随之改变，违反“`state` 逐字节不变”。实现在 `Seen::note`（`crates/xshield-judge/src/context.rs`）：显式比较 `field`、`at`（位置）和 `request`；重复出现时保留最早那次的 `request_id` 和 `at_ms`，不覆盖，只有重复的那次带有组织时才刷新组织。界面把这个 ID 标为“首次学到于”。单元测试：`a_repeated_field_from_one_request_keeps_its_first_origin` 覆盖同一 `(field, position, request)` 连续出现 10 次，`origins` 长度为 1 且 `request_id` 是第一次的；`one_field_at_two_positions_is_two_origins_and_a_repeat_is_not_one_more` 覆盖同一字段名在两个位置是两个来源。要求 `state` 与加字段前的黄金样本相同。

### 7.7.2 Judge 接口

- `RequestFacts` 已有 `request_id`，判定时把它解析为 `u128` 用于写入缓存来源。
- `Judgement.record` 对绕过路径不再是 `None`，而是简记录；判定记录填写 `trace.values`、`trace.session`、`trace.cache_source`、`trace.entry`、`trace.bypass`。
- `Observation` 增加 `request_id` 和这次请求的结论；`Judge::observe` 返回 `ObservationSummary`（7.4.3 的 `response` 对象），代理把它写进同一请求的记录。
- `build_states` 返回 `Batched`：`states` 是 `(String, trim)` 的列表，装得下一份时只有一项，超过 8 KiB 时分批（7.5.3），最多 16 批；`left_out` 是没送出的值数；`request_body` 改为使用启动时构建一次的 `questions`，并暴露 `prompt_id()`。
- 常规判定在 `JEV_RESPONSE_INVALID`、`JEV_HTTP_ERROR` 时保存响应体前 8 KiB 和状态码。

### 7.7.3 代理

`crates/xshield-edge/src/proxy.rs`：

- `request_filter` 开始时记下时间；未知站点（404）写一条简记录（站点设 `on_body_over_limit: reject` 时请求体超限的 413 写简记录，见 [03 §3.4](03-admin-config-audit.md)；读取请求体时的 400、408、503、500 发生在判定之前，不写记录），`site_version` 取匹配到的站点。
- `upstream_request_filter` 记下上游开始时间，`response_filter` 计算 `origin_ms`。
- 判定不在代理线程上执行（#318）：`request_filter` 把判定交给 `Judging`（`crates/xshield-edge/src/judging.rs`），在 4 个判定线程上运行，代理线程只等结果；判定开始前先等它之前提交的学习全部完成（[01 §1.4](01-request-flow.md#14-判定步骤) 第 8 步）。判定任务异常时返回 500，不转发。客户端中途断开时判定仍跑完，结果丢弃。
- `response_body_filter` 结束时把 `observe` 连同请求与响应的副本提交给学习队列（一个线程，按提交顺序执行）；`logging` 等待摘要后合入 `ctx.record.trace.response`。未转发的请求写 `skip: "not_forwarded"`。
- `logging` 写 `status`、`total_ms`；`error` 参数非空时按 Pingora 错误类型写 `upstream_error`（`connect_refused`、`connect_timeout`、`read_timeout`、`tls`、`other`）。
- `EdgeSite` 保存配置版本和加载时间（进程把这个版本装进路由表的时刻，Unix 毫秒），`SiteLoader` 记录每个站点的加载结果（成功版本及其加载时间、校验失败的错误码、因 Host 冲突落选），供心跳上报。同一版本再次读到时沿用原来的加载时间，只有版本变化才重新计时；校验失败时仍在服务的旧版本保留它的加载时间。

### 7.7.4 日志发送

`crates/xshield-edge/src/sink.rs`：

- 后台任务攒满 500 条或等满 250 ms 后一次多行 `INSERT`（`sqlx::QueryBuilder::push_values`），替换现在的逐行插入。整批失败时 500 ms 后重试一次（数据库瞬断、主从切换），仍失败才丢弃整批并计入 `write_errors`，不再重试，以免队列堵住。
- **队列压力下先丢简记录**。`QUEUE_CAPACITY` 仍是 10,000。`send` 在队列已用达到 80% 及以上时，对 `decision_path == bypass` 的记录不入队，只给 `dropped_bypass` 加一；其他记录照常入队，队列满时才丢弃并给 `dropped` 加一。取舍：绕过记录量大、价值低（静态资源），判定记录（含拦截、Jev 调用）是追溯的核心，必须尽量保住。
- 计数器：`written`、`dropped`（队列满丢弃）、`dropped_bypass`（压力下主动丢弃的绕过记录）、`write_errors`（写入失败丢失的行数），经心跳上报。
- **缺口历史**。心跳只有累计计数，看不出“什么时候丢的”。sink 按分钟累计丢失数（只保留最近 24 小时、有丢失的分钟），心跳把连续的分钟合并成区间 `gaps: [{from_ms, to_ms, dropped, dropped_bypass, write_errors}]`，最多 50 个最新的。控制台列表上方的“日志缺口”提示、系统页的缺口列表都读它。网关重启后历史清空，累计计数也重新开始，这是已知限制。
- 文件模式（`XSHIELD_EDGE_SITES_FILE`）把主记录和事后分析事件分别按 JSON 行写到标准输出，导入时按原请求关联（[7.9.9](#799-导入与导出)）。

**事后分析**。网关可在送判前确定拒绝时，用当时的脱敏快照提交后台任务，主决定不等模型。每实例最多容纳 128 个任务，其中最多 8 个并发执行。队列满、排队超时或模型配置换版可导致任务丢弃。结果只更新审计，不重发业务请求，也不更新会话依据。

事件按 `(at_millis, request_id)` 合并到原行的 `trace.business_ai`。事件先到时写入端限时等待主记录。仅 `queued`、`started` 可推进，重复或迟到事件不能覆盖终态、原策略和证据。进程中断或回写丢失时，记录可能停留在排队中或已发起，须结合日志缺口核对。

### 7.7.5 心跳

`crates/xshield-edge/src/status.rs`（新增模块）每 10 秒、以及站点表变化后立即 upsert `edge_status` 一行：实例名、启动时间、构建版本、监听端口、是否 TLS、每个站点加载的版本、加载时间（`loaded_at_millis`，Unix 毫秒；没有版本的站点不带这个键）和错误、会话数、队列长度、四个计数器（`written`、`dropped`、`dropped_bypass`、`write_errors`）、缺口历史 `gaps`（[7.7.4](#774-日志发送)）、Jev 线路配置（线路、端点主机名、模型、默认超时、指令 ID，不含密钥）和运行参数（[7.9.8](#798-系统)）。文件模式下不写。

心跳的 `jev` 块在原有字段外增加模型配置的加载状态：`config_source`（`console` 或 `env`，都没有时为 `null`）、`config_version`（控制台版本，环境变量时为 `null`）、`config_error`（最近一次加载失败的码，配置在用时照常服务）、`env_available`（环境变量里有可用的配置）、`env_key_var`（网关读取密钥的环境变量名）和 `env_overridden`（控制台配置在用时被忽略的环境变量名，只列名字）。密钥不进心跳。

控制面认为一个实例“在线”的条件是 `seen_at` 在 30 秒内；超过 24 小时没有心跳的行被清理（[7.8.2](#782-分区与保留)）。多个实例各写一行，控制台按实例分别显示，不求平均。

### 7.7.6 测试要求

- judge：`state` 黄金样本不变；`trace.values` 与 `state.request.values` 能按 7.5.2 对齐；来源请求 ID、缓存来源、经过入口的 ID 正确；脱敏覆盖 `trace.values` 和 `query`；16 KiB 上限的裁剪顺序；7.6.3 的站点参数用例；来源去重按 `(field, position, request)` 判断（7.7.1）。
- edge（`crates/xshield-edge/tests/scenarios.rs`）：绕过、未知站点各产生一条记录；A1 的快速放行记录里值 `7` 的来源 ID 等于列表请求的 ID；登录请求的 `issued_session` 等于后续请求的 `session`；源站关闭时记录 502 和 `upstream_error`。
- edge（`sink.rs` 单元测试）：队列用到 80% 以上后 `bypass` 记录被丢弃并只增加 `dropped_bypass`，判定记录照常入队；队列满时增加 `dropped`；缺口按分钟合并成区间，最多 50 个。
- edge（`crates/xshield-edge/tests/postgres.rs`）：批量写入、整批失败后重试一次、心跳 upsert、指令登记；目标日期没有分区时插入失败并计入 `write_errors`（没有默认分区兜底，7.8.2）。

## 7.8 数据库

### 7.8.1 表

一份新的基线迁移 `migrations/0001_v4_baseline.sql`，取代 PR #73 中的同名文件和全部 v3 迁移（产品未上线，[05.2](05-v3-removal.md#52-代码模块去留)）：

```sql
CREATE TABLE site_configs (
    name        text PRIMARY KEY,
    spec        jsonb NOT NULL,              -- 含可选的 advanced 段
    version     bigint NOT NULL,             -- 等于该站点 site_config_history 的最大版本
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE site_config_history (
    site        text NOT NULL,
    version     bigint NOT NULL,             -- 每个站点从 1 递增；删除后重建继续递增
    spec        jsonb,                       -- 修改后的全文；删除时为 NULL
    change      text NOT NULL,               -- create | update | rollback | delete | import
    rollback_of bigint,                      -- change = rollback 时恢复的版本
    note        text,                        -- 可选备注，最长 500 字符
    changed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (site, version)
);

CREATE TABLE decision_log (
    id             bigint GENERATED ALWAYS AS IDENTITY,
    at_millis      bigint NOT NULL,
    request_id     text NOT NULL,
    site           text,
    site_version   bigint,
    edge           text NOT NULL,
    host           text NOT NULL,
    client         text NOT NULL,
    session        text NOT NULL DEFAULT '',
    context        text,
    method         text NOT NULL,
    path           text NOT NULL,
    query          text,
    status         smallint,
    decision_path  text NOT NULL,
    outcome        text NOT NULL,
    total_ms       integer,
    jev_ms         integer,
    jev_access     text,
    jev_attack     text,
    jev_confidence real,
    jev_failure    text,
    trace          jsonb NOT NULL,
    jev            jsonb,
    PRIMARY KEY (at_millis, id)
) PARTITION BY RANGE (at_millis);

-- 故意不建默认分区：已在 PostgreSQL 16 上验证，默认分区里一旦有某天范围内的行，
-- 就无法再创建那一天的分区（"updated partition constraint for default partition
-- would be violated by some row"），分区维护会从此卡死。没有对应分区时插入直接失败，
-- 由网关计入 write_errors 并在控制台显示缺口，比悄悄堆进默认分区更容易发现和修复。

CREATE INDEX decision_log_request_idx ON decision_log (request_id);
CREATE INDEX decision_log_site_idx    ON decision_log (site, at_millis DESC);
CREATE INDEX decision_log_session_idx ON decision_log (session, at_millis) WHERE session <> '';
CREATE INDEX decision_log_path_idx    ON decision_log (site, path text_pattern_ops, at_millis DESC);
CREATE INDEX decision_log_attention_idx ON decision_log (at_millis DESC)
    WHERE outcome IN ('blocked', 'would_block', 'unjudged');
CREATE INDEX decision_log_jev_idx     ON decision_log (at_millis DESC) WHERE jev IS NOT NULL;
-- 迁移 0014：对象抽屉按位置找决策记录（7.9.16）。只建在父表上（ON ONLY），之后新建的分区自带；
-- 升级前已有的当天及更早分区不补建，随 7 天保留期滚出，这期间这些分区照旧扫描。
CREATE INDEX decision_log_values_idx  ON ONLY decision_log USING gin ((trace -> 'values') jsonb_path_ops);

CREATE TABLE edge_status (
    edge         text PRIMARY KEY,
    started_at   timestamptz NOT NULL,
    seen_at      timestamptz NOT NULL,
    build        text NOT NULL,
    listen       text NOT NULL,
    tls          boolean NOT NULL,
    sites        jsonb NOT NULL,             -- {"emr":{"version":12},"bad":{"error":"SITE_CONFIG_ORIGIN_INVALID"}}
    sessions     integer NOT NULL,
    queue        integer NOT NULL,
    written      bigint NOT NULL,
    dropped      bigint NOT NULL,            -- 队列满丢弃
    dropped_bypass bigint NOT NULL,          -- 队列压力下主动丢弃的绕过简记录（7.7.4）
    write_errors bigint NOT NULL,
    gaps         jsonb NOT NULL,             -- [{"from_ms":…,"to_ms":…,"dropped":37,"dropped_bypass":0,"write_errors":0}]，最近 24 小时
    jev          jsonb NOT NULL,
    params       jsonb NOT NULL
);

CREATE TABLE jev_prompts (
    id          text PRIMARY KEY,
    questions   jsonb NOT NULL,
    first_seen  timestamptz NOT NULL DEFAULT now()
);
```

迁移 `0017_site_secrets.sql` 增加加密流量接管的钥匙（[03.2.4](03-admin-config-audit.md#324-加密流量接管)）：

```sql
CREATE TABLE site_secrets (
    id         text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),  -- 16 个随机字节
    site       text NOT NULL,
    sealed     bytea NOT NULL,                                  -- AES-256-GCM，站点名和编号为附加数据
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX site_secrets_site_idx ON site_secrets (site);
```

钥匙单独存表：放进 `site_configs.spec` 会跟着历史版本和接口返回到处走。行写进去就不改也不删：换钥匙是新增一行，删除站点时也保留，因为历史版本仍指着它们，重建同名站点后还能回滚到那些版本。钥匙与站点配置在同一个事务里写入。

迁移 `0018_site_swap_keys.sql` 增加网关自己的钥匙对，源站的每一把可换公钥一对：

```sql
CREATE TABLE site_swap_keys (
    site    text NOT NULL,
    id      text NOT NULL CHECK (id ~ '^[0-9a-f]{16}$'),      -- the gateway's public key
    origin  text NOT NULL CHECK (origin ~ '^[0-9a-f]{16}$'),  -- the origin's public key
    sealed  bytea NOT NULL,  -- the origin's public key, the gateway's private key, where it was
    made_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (site, id)
);
```

指纹是公钥字节（RSA 是 DER，SM2 是 64 字节的点）SHA-256 的前 16 位十六进制。`sealed` 用 `XSHIELD_CONTEXT_KEY_HEX` 派生的 AES-256-GCM，附加数据是 `site_swap_keys.sealed`、站点名和 `id`，里面是源站的公钥、网关的私钥和公钥所在位置。网关载入站点的每一行；删除站点时一起删（它只对开着的页面有用，页面随站点一起失效）。

与 PR #73 草稿的差异：`site_config_history` 从“修改前 / 修改后”改为“版本号 + 全文 + 变更类型 + 备注”；`decision_log` 加列、分区；新增 `edge_status`、`jev_prompts`。网关与控制面之间的表契约以本节为准，`crates/xshield-edge/tests/postgres.rs` 的建表语句随之更新。

迁移 `0011_function_evidence.sql`（功能的学习证据，见 [7.9.19](#7919-功能的学习证据与管理档提议)）只把 `object_response_evidence_kind_check` 换成允许四个功能类型（`function`、`function_anon`、`function_admin`、`function_refused`）的约束，并更新表和列的注释；不建表、不回填、不改其他约束。已应用的迁移不改动，`_sqlx_migrations` 的校验和因此不变。

### 7.8.2 分区与保留

- 按 UTC 自然日分区，分区名 `decision_log_pYYYYMMDD`，范围 `[当日 00:00, 次日 00:00)` 的毫秒值。
- 控制面启动时和之后每小时：确保从 7 天前（保留窗口的起点）到 7 天后的分区都存在。已存在的分区从系统目录查到，维护不对 `decision_log` 加任何锁。缺的分区先在一个事务里建成同结构的独立表（`CREATE TABLE … (LIKE decision_log INCLUDING DEFAULTS INCLUDING INDEXES, CHECK (…))`，CHECK 写明该日的范围），再 `ALTER TABLE decision_log ATTACH PARTITION … FOR VALUES FROM … TO …`；事务内 `lock_timeout` 为 2 秒，超时则回滚并最多试 3 次，仍失败就记日志，下一次维护再试。删除上界早于“现在 − 7 天”的分区（先 `DETACH PARTITION … CONCURRENTLY` 再 `DROP TABLE`，不长时间锁父表）。分离若被打断，分区会停在“待分离”状态（`pg_inherits.inhdetachpending`），下一次维护先用 `DETACH PARTITION … FINALIZE` 完成分离再删除，不会每小时在它上面报错。分离已经完成、删除被打断的过期日分区表不再挂在父表下，下一次维护直接删除它。
- **建分区用 ATTACH，不用 `CREATE TABLE … PARTITION OF`**：后者取父表的 `ACCESS EXCLUSIVE` 锁（PostgreSQL 16 上验证）。父表上有一个长时间的读取时它一直等，之后的插入和查询全部排在它后面，判定日志写入随之阻塞。`ATTACH` 只取 `SHARE UPDATE EXCLUSIVE`，读和写都不与它冲突。`DETACH … CONCURRENTLY` 等待长读结束时也持有这把锁，这期间建分区会超时并在下一次维护再试，但不挡读写；分区提前 7 天建好，一次分离即使拖上几个小时，也不影响写入。
- **往回补齐到保留窗口的起点，是为了导入**：首次部署控制面之后，网关文件模式留下的、仍在保留期内的较早记录（[7.9.9](#799-导入与导出)）也要有分区可写；空分区几乎没有成本。早于 `now − 7 天` 的日期不建分区，对应的记录不入库。
- **提前 7 天建分区，是因为没有默认分区兜底**：控制面停机期间网关照常写入，提前量就是控制面最长能停机的时间；超过它网关的插入会失败，控制台显示日志缺口（[7.7.4](#774-日志发送)）。系统页在“今天没有分区”或“未来分区不足 2 天”时告警，`GET /api/system` 返回每个分区的范围。
- 时钟严重偏离的行（`at_millis` 落在任何分区之外）无处可写，插入失败并计入 `write_errors`，不为它们留默认分区。
- 保留期 7 天是代码默认值（[03.4](03-admin-config-audit.md#34-判定日志)），不做配置。
- `site_config_history`、`jev_prompts` 不清理；`edge_status` 中 24 小时没有心跳的实例行删除。
- 测试要求（`xshield-postgres`，空库）：分区维护跑完后，分区覆盖 `now − 7 天` 到 `now + 7 天`；再跑一次不报错（幂等）；导入一条 5 天前的文件模式记录成功，导入一条 9 天前的记录计入 `out_of_range` 而不是出错；父表上有一个长读时，整段维护照常完成、插入照常；另一个分区语句持有 `SHARE UPDATE EXCLUSIVE` 时，建分区在 `lock_timeout` 后放弃，插入和查询不受阻，锁放开后下一次建成；同一天并发建分区只留一个分区。

### 7.8.3 查询模式

| 查询 | 用到的索引 |
|---|---|
| 按请求 ID 打开详情 | 解出时间 `t` → `at_millis BETWEEN t ± 60 秒` 加 `request_id = $1`（[7.3.1](#731-请求标识)）→ 一两个分区的 `decision_log_request_idx` |
| 列表（站点 + 时间窗 + 结论 / 判定路径 / 方法 / 状态） | `decision_log_site_idx`，其余条件在扫描中过滤；没有站点条件时走主键 `(at_millis, id)` 的范围扫描 |
| 路径前缀或精确路径 | `decision_log_path_idx`（`path LIKE '/rest/%'`，`%`、`_` 需转义） |
| 会话时间线 | `decision_log_session_idx`，SQL 里必须逐字写 `AND session <> ''` |
| 需要关注的记录（拦截、本应拦截、未经判定） | `decision_log_attention_idx`，SQL 里必须逐字写 `AND outcome IN ('blocked','would_block','unjudged')` |
| Jev 调用列表与统计 | `decision_log_jev_idx`，SQL 里必须逐字写 `AND jev IS NOT NULL` |
| 对象抽屉的示例请求与 Jev 流向（用到某个位置的记录） | `decision_log_values_idx`，SQL 里必须写成 `trace -> 'values' @> jsonb_build_array(…)`；写成 `trace @> jsonb_build_object('values', …)` 用不上这个索引 |
| 快捷筛选计数 | 一次扫描、用 `count(*) FILTER (WHERE …)` 同时算出全部标签，不要每个标签一条查询 |
| 实时模式 | 主键范围扫描：`at_millis >= 已收到的最新值 − 60 秒`（[7.9.3](#793-请求列表)） |

列表按 `(at_millis, id)` 倒序做游标分页，`next_cursor` 是最后一行的 `at_millis` 和 `id`。

**部分索引的使用条件**。三个部分索引（会话、需要关注、Jev）只有在查询里出现与索引谓词逐字相同的条件时才会被用上。用参数绑定表达同样意思（`outcome = ANY($1)`）时，PostgreSQL 在泛型计划里证明不了谓词成立，会退回主键索引加过滤；sqlx 的预备语句执行几次后就可能切到泛型计划，平时用小数据量看不出来。已在 PostgreSQL 16 上验证过这一点。所以控制面对这三类查询拼接字面条件，其余值才用参数；`tests/postgres.rs` 对三类查询各设一次 `plan_cache_mode = force_generic_plan` 后 `EXPLAIN`，断言用到了对应索引。

**实时模式不用 `id` 做增量游标**。`id` 在 `INSERT` 时取号，提交顺序不一定等于取号顺序：多个网关实例并发批量写入时，取号小的批次可能后提交，`id > 上次最大 id` 会永远漏掉它们；记录又是在响应结束后才写入，慢响应的行出现得比它的 `at_millis` 晚得多。做法是按 `at_millis` 回看 60 秒重新拉取，客户端按 `request_id` 去重合并。

**数据量与耗时（PostgreSQL 16 实测）**：单日分区 40 万行、合计 120 万行、索引按 7.8.1 建好时，按 ID 打开、24 小时窗口列表首页、路径前缀、Jev 列表、实时模式拉取都不到 1 ms；会话时间线约 50 ms（合成数据里单个会话的行数很多）；快捷筛选计数是整天分区的顺序扫描，约 90 ms。都在 [7.10.7](#7107-性能预算) 的预算之内。更大的数据量见 7.8.4。

### 7.8.4 容量估算

| 行类型 | 单行（含索引）约 |
|---|---|
| 简记录（绕过、404） | 0.3 KiB |
| 判定记录（快速放行、缓存放行、无会话） | 1–2 KiB |
| Jev 记录 | 5–10 KiB（`state` ≤ 8 KiB，`response` 通常 < 1 KiB） |

以 Juice Shop 第四轮为参照（548 条判定记录中 66 次 Jev 调用），日均 100 万请求、其中 70% 是静态资源的站点，7 天约 2–4 GiB。统计接口直接扫描时间窗内的行，日均千万级请求以上需要加分钟级汇总表，首版不做。

## 7.9 控制面 API

### 7.9.1 通用约定

- 前缀 `/api`，JSON，`snake_case`。时间字段：`*_millis` 为 Unix 毫秒整数，其余为 RFC 3339 UTC 字符串。
- 除登录、`/api/session`、`/health` 外都要求管理员 Cookie；未登录返回 401 `UNAUTHENTICATED`。`POST`、`PUT`、`PATCH` 要求 `Content-Type: application/json`（`/api/import` 要求 `application/x-ndjson`），没有请求体的也一样，否则 415 `UNSUPPORTED_MEDIA_TYPE`，在检查登录之前就拒绝：别的站点的页面能让浏览器带着管理员 Cookie 发表单或纯文本请求，但发不出这两种类型。
- 错误体 `{"error": "CODE", "field": "entries[2]"?, "current_version": 14?}`，界面按错误码映射中文（[06.6](06-console-ui.md#66-文案与词汇)）。
- 列表：`limit` 默认 100、最大 500；时间窗最长 7 天，缺省最近 24 小时；游标 `cursor` 不透明，响应给 `next_cursor`。
- 统计和建议接口单次最多扫描 200 万行，超出返回 `complete: false` 和已扫描行数，界面如实显示“按前 N 条计算”。
- 写站点配置都带 `expected_version`，不一致返回 409 `VERSION_CONFLICT` 和 `current_version`。
- 错误码沿用 PR #73 的 `UNAUTHENTICATED`、`INVALID_PASSWORD`、`SITE_NOT_FOUND`、`SITE_EXISTS`、`SITE_NAME_MISMATCH`、`ROLLBACK_TARGET_DELETED`、`INTERNAL` 和 `SITE_CONFIG_*`，新增：`LOGIN_RATE_LIMITED`（429）、`REQUEST_NOT_FOUND`（404，取代 `DECISION_NOT_FOUND`）、`SITE_HOST_TAKEN`、`VERSION_CONFLICT`（409）、`INVALID_FILTER`（400，取代 `INVALID_OUTCOME`，`field` 指出哪个参数）、`WINDOW_TOO_LARGE`（400）、`TOO_MANY_IDS`（400）、`BODY_TOO_LARGE`（413）、`FUNCTION_CHANGED`（409，见 7.9.20）、`FUNCTION_ON_ENTRY`（409，见 7.9.20）。界面文案见 [06.6.5](06-console-ui.md#665-错误码文案)。

### 7.9.2 端点一览

| 方法与路径 | 用途 |
|---|---|
| `POST /api/login`、`POST /api/logout`、`GET /api/session` | 口令登录（沿用 PR #73：PBKDF2 哈希、HMAC 签名的无状态 Cookie、12 小时）；同一客户端地址 10 分钟内失败 10 次返回 429，其他地址不受影响；IPv6 地址按所在的 /64 计数（一台主机通常拿到整段 /64，可以随意换地址），写成 IPv6 的 IPv4 地址（`::ffff:a.b.c.d`）按 IPv4 计。所有地址合计最多 4 个口令校验同时进行，5 秒内轮不到的登录返回 503 `LOGIN_BUSY`，不计入该地址的失败次数。客户端地址是连接的对端地址；对端在 `XSHIELD_CONTROL_TRUSTED_PROXIES`（[03.3](03-admin-config-audit.md#33-部署级环境变量)）列出的反向代理中时，取 `X-Forwarded-For` 从右往左第一个不在列表里的地址，只读这个头，不读 `Forwarded` |
| `GET /api/requests` | 请求列表（7.9.3） |
| `GET /api/requests/counts` | 同样的筛选条件下一次扫描算出各快捷筛选标签的计数（7.9.3） |
| `GET /api/requests/{request_id}` | 请求详情（7.9.4） |
| `POST /api/requests/lookup` | 批量对照，最多 1000 个 ID（7.9.5） |
| `GET /api/requests/export` | 按筛选导出 JSONL 或 CSV，最多 10 万行，流式输出 |
| `POST /api/import` | 导入网关文件模式输出的 JSON 行（7.9.9） |
| `GET /api/stats/summary`、`GET /api/stats/timeseries` | 总览指标、按判定路径堆叠的时间序列 |
| `GET /api/sessions`、`GET /api/sessions/{label}` | 会话列表（按时间窗聚合）、会话时间线（7.9.6） |
| `GET /api/jev/status`、`GET /api/jev/stats`、`GET /api/jev/prompts/{id}` | Jev 健康、耗时与置信度分布、指令全文（7.9.7） |
| `GET /api/sites`、`POST /api/sites` | 站点列表（含每个实例加载的版本和加载时间、生效进度 `rollout` 和 24 小时计数，7.9.13）、新建 |
| `GET/PUT/DELETE /api/sites/{name}` | 读取（含 `rollout`）、整体替换、删除 |
| `GET /api/sites/{name}/versions`、`GET /api/sites/{name}/versions/{v}` | 版本列表（含自动生成的变更摘要）、某个版本全文 |
| `POST /api/sites/{name}/rollback` | 以某版本全文生成新版本 |
| `POST /api/sites/validate` | 校验一份配置，返回错误码和出错字段 |
| `POST /api/sites/{name}/preview` | 改动的影响预估（7.9.10） |
| `GET /api/sites/{name}/insights` | 调优建议和切换模式的就绪检查（7.9.11） |
| `GET /api/sites/{name}/evidence` | 判定参数旁边显示的证据：最近 24 小时 Jev 耗时 p50/p95/p99、超时次数、调用上限触发次数和每分钟最高调用数、缓存放行次数 |
| `GET /api/sites/{name}/objects` | 对象表：各状态计数、声明的类别、位置列表，可按 `state`、`class`、`q` 过滤；位置行在条目带有判断时带 `tier`、`accepts_public`、`reliability`；`judgements` 列出待确认的提议，请求位置的接受公共来源与响应位置的档位（7.9.16）；`public_shares` 列出规则不下结论、等管理员自行设定的请求位置及其公共份额（7.9.16，LQ-9）；`identified` 表示站点是否声明了用户身份；声明的位置和学习到的位置各一行，默认不列已退役的位置；已退役的位置在最后一次使用后保留 90 天（`KEEP_RETIRED_DAYS`），之后学习任务删除它们，再次出现时从头学习。学习位置的 id 是 `s<行号>`，声明位置的 id 是 `a` 加上键的 SHA-256 前 8 字节（十六进制），控制台只把 id 当不透明字符串 |
| `GET /api/sites/{name}/objects/slots/{id}` | 一个位置的抽屉：流入的流向（份额、次数、会话，以及 Jev 通过和拒绝的次数）；有证据的流向最多 20 条，之后另列最多 20 条只有 Jev 判定的流向；示例请求（最多 3 个，最近的在前：请求位置列出用到它的请求，响应位置按返回值的观察时间列出返回过这个值的响应）。Jev 次数和示例都从决策记录读取，只统计学习窗口内且站点创建之后的记录（站点删除后决策记录保留，同名重建的站点不读旧记录），Jev 次数只看调用过 Jev 的记录（部分索引）。结构和历史待后续实现，当前为空。`impact` 是位置主操作（确认提议、恢复暂停的条目、暂停生效中的条目）让快速放行改变的数量，按最近一天计算，只读站点创建之后的记录，路径参数有值；字段位置的主操作暂不估计，此时 `impact_estimated` 为 false（`impact_complete` 同为 false）。`impact_complete` 为 false 表示窗口没有读完，数量可能偏小 |
| `POST /api/sites/{name}/objects/slots/{id}/dismiss` | 驳回学习中的提议或学习中的位置（请求侧和响应侧均可），成功返回 204。409：`SLOT_IS_DECLARED`（声明的位置）、`SLOT_STATE_CONFLICT`（状态不接受驳回） |
| `POST /api/sites/{name}/objects/slots/{id}/ambiguous` | 标为歧义，规则不再提议，成功返回 204。409：`SLOT_IS_DECLARED`（声明的位置）、`SLOT_NOT_REQUEST`（响应侧的位置）、`SLOT_STATE_CONFLICT`（状态不接受标为歧义） |
| `POST /api/sites/{name}/objects/slots/{id}/judgement/confirm` | 确认声明的位置的提议（7.9.16）。请求位置的请求体为 `{"accepts_public": bool, "reliability": "high" \| "medium"}`，响应位置的为 `{"tier": "self" \| "org" \| "admin" \| "public", "reliability": "high" \| "medium"}`，必须与当前提议一致，成功写入站点配置的一个新版本并返回 204。409：`JUDGEMENT_CHANGED`（请求体与提议不一致，或判断的种类不对）、`SLOT_NOT_JUDGED`（身份位置）、`SLOT_STATE_CONFLICT`（条目带着另一种判断）、`VERSION_CONFLICT`（保存已让站点前进）；404：`JUDGEMENT_NOT_FOUND`（没有提议）、`SLOT_NOT_FOUND` |
| `POST /api/sites/{name}/objects/slots/{id}/judgement/dismiss` | 驳回位置的提议（请求位置的接受公共来源，或响应位置的档位），成功返回 204；同一个判断不再提议（7.9.16）。错误码：`JUDGEMENT_NOT_FOUND`（404）、`SLOT_NOT_JUDGED`（409，身份位置）、`SLOT_NOT_FOUND`（404） |
| `GET /api/sites/{name}/objects/functions` | 功能表：配置里的功能及其证据、没有进表的候选、管理档提议，以及最近一天没有学到的流量（7.9.20） |
| `POST /api/sites/{name}/objects/functions/changes` | 管理员对功能表的一批变更（删除、取消管理档、确认管理档提议、新增），写成一个新版本，成功返回 204。错误码：`FUNCTION_CHANGED`、`FUNCTION_ON_ENTRY`、`JUDGEMENT_CHANGED`、`VERSION_CONFLICT`（409）；`JUDGEMENT_NOT_FOUND`（404）；`INVALID_BODY`、`SITE_CONFIG_OBJECTS_INVALID`（400）（7.9.20） |
| `POST /api/sites/{name}/objects/functions/proposals/dismiss` | 驳回一条功能的管理档提议，成功返回 204；`JUDGEMENT_NOT_FOUND`（404）、`INVALID_BODY`（400）（7.9.20） |
| `GET /api/sites/{name}/objects/bootstrap` | 冷启动的类别候选（24 小时窗口）；类别词超过 24 个字母、或位置键超过 256 字节的候选不列出（LQ-7） |
| `GET /api/status` | 顶栏状态灯和“配置生效”需要的轻量状态，每 15 秒轮询一次（7.9.13） |
| `GET /api/system` | 网关实例、日志存储、运行参数（7.9.8）；只在系统页按需读取，不轮询 |
| `GET /api/system/models`、`PUT /api/system/models/{group}`、`POST …/test`、`DELETE /api/system/models/jev`、`GET …/history` | 模型页：Jev 判定模型和学习代理模型的配置、测试、改回环境变量和变更记录（7.9.14） |

`GET /api/stats/summary` 的 `spark` 是概览的小趋势线：把时间窗（两端都计入）均分为 12 段，按时间从早到晚排列。`judged`、`blocked`、`would_block`、`unjudged`、`jev_calls` 是每段的计数，12 段相加等于同名的总量。`jev_p95_ms` 是每段 Jev 往返的 95 分位，取整到毫秒；该段没有 Jev 调用时为 0。`spark` 与总量读自同一批行，超过 200 万行时都只计最新的 200 万行。

**业务请求 AI 覆盖率**。`GET /api/stats/summary` 只为当前窗口返回可选的 `business_ai` 计数。先按站点和时间取最新至多 200 万条日志，再选取版本 1 的有效模式，按 `request_id` 去重（保留窗口内最小 `id`）。无匹配记录时省略该对象。四项比例都除以 `requests`（`sync` 与 `async`），`static_requests` 单列。分母为零时不计算比例。

| 分子 | 条件 |
|---|---|
| `attempted` | `attempts > 0`，含发起后超时。其余业务请求计 `unsent` |
| `completed` | 已发起且状态为 `completed`，模型回答 `allow`、`deny` 或 `unknown`。同步计 `pre_decision_completed`，异步计 `late` |
| `conclusive` | 已收到回答，且 `partial=false`、回答允许或拒绝 |
| `pre_decision` | 明确结论中模式为 `sync` 的请求 |

`queued`、`started`、`failed`、`dropped` 按当前状态计。`unknown` 计已收到的无法判断答复，`partial` 按覆盖缺口标记计。进度可重叠。`allowed`、`blocked`、`would_block`、`unjudged` 按原网关决定计。事后回答归入原请求时间窗，不增加业务请求数或顶层 `jev_calls`。扫描截断（`complete=false`）或丢日志时，比例只反映已统计的记录。

### 7.9.3 请求列表

`GET /api/requests` 支持 `site`、`since_millis`、`until_millis`、`scope`、`outcome`（逗号分隔多选）、`decision_path`（多选）、`authorization_reason`（单值）、`method`、`status`（`404` 或 `4xx`）、`path`（精确匹配，末尾 `*` 表示前缀）、`object`（请求值的对象类别，精确匹配，读 `trace.values`，由 `decision_log_values_idx` 支持）、`session`、`client`、`request_id`、`jev_access`、`jev_attack`、`jev_failure`、`max_confidence`、`min_ms`、`site_version`、`entry`（`true`/`false`，读 `trace.entry`，没有索引，靠时间窗和其他条件缩小范围）、`risk`（`scored` 为有风险记录的请求（含加 0 分和未记分的），`would_ban` 为本应封禁的请求，读 `trace.risk`，没有索引）、`cursor`、`limit`。

`scope`：`judged`（缺省）不含 `bypass` 和 `unknown_site`（[7.4.1](#741-每个请求一条)）；`all` 含全部。`decision_path` 明确列出这两类之一时按列出的返回，不受 `scope` 限制。控制台按请求 ID、会话标签、精确路径查找时发 `scope=all`，避免第四轮试跑那种“查不到”（[06.4.3](06-console-ui.md#643-请求追溯)）。

```json
{
  "rows": [
    {
      "id": 91234,
      "request_id": "req_01a19741107477ff9224781077354552",
      "at_millis": 1793538986100,
      "site": "juice", "site_version": 7,
      "method": "GET", "host": "juice.example.com", "path": "/rest/basket/6", "query": null,
      "status": 200, "decision_path": "jev_deny", "outcome": "would_block",
      "session": "7c1e9a40d2b35f61", "context": "session", "client": "192.168.1.20",
      "total_ms": 812,
      "jev": { "access": "DENY", "attack": "BENIGN", "confidence": 0.86, "ms": 512, "failure": null }
    }
  ],
  "next_cursor": "1793538986100.91234"
}
```

列表行省略 `trace` 和 `jev` 全文。数据库通过 `trace #>> '{authorization,reason}' AS authorization_reason` 提取原因，缺失时响应省略该字段。列表、计数和导出共用 `authorization_reason` 精确筛选，取 1–32 个小写英文字母或下划线。控制台将 `auth:object_denied` 映射为 `authorization_reason=object_denied`，可与 `decision:authorization_denied` 或 `outcome:blocked` 组合。若旧控制面返回了其他原因的行，控制台只在已加载的记录中筛选并标明范围，停用该筛选下的快捷计数和导出。

方法入口站点的授权效果复用列表接口。时间窗按分钟更新，取本站最近 24 小时最新的 500 条 `judged` 记录，覆盖窗口内各配置版本。先选出含 `authorization_reason` 或 `decision_path=authorization_denied` 的行，再按所选原因过滤，按 `outcome` 分开统计 `blocked` 和 `would_block`。有 `next_cursor` 时标明截断。对 `total_ms` 和 `jev.ms` 分别取非负有限值，保留 0，显示各自的有效样本量。将耗时升序排列，p50、p95、p99 分别取第 `ceil(n × p)` 项，序号从 1 起。授权请求的实际拦截数量不能直接用来计算漏拦率或误拦率，后者需要独立权限标签（见 7.9.9）。

**实时模式**用同一个接口：每 2 秒带上其余筛选条件，`since_millis = 已收到的最新 at_millis − 60000`、`limit=200`，客户端按 `request_id` 去重后插到顶部。回看 60 秒是因为记录在响应结束后才写入（慢响应、Jev 调用、批量写入、多个网关实例各自成批提交），且 `id` 的提交顺序不可靠（[7.8.3](#783-查询模式)）；比 60 秒更晚写入的记录刷新列表后可见。返回满 200 行且最旧一行仍在回看范围内时，界面提示“新请求太多，实时模式只显示最新 200 条，请增加筛选条件”。

**快捷筛选计数**：`GET /api/requests/counts` 接受与列表相同的参数（`cursor`、`limit`、`scope`、`outcome`、`decision_path` 除外：它们就是各标签自己的条件），一次扫描返回：

```json
{ "judged": 6204, "attention": 37, "blocked": 23, "would_block": 14, "unjudged": 0,
  "jev": 412, "no_session": 96, "bypass": 12000, "unknown_site": 0, "complete": true }
```

除 `bypass` 和 `unknown_site` 外，每个数都在“已判定”范围内计算：`attention` 是 `outcome` 为 `blocked`、`would_block`、`unjudged` 之一，`jev` 是有 Jev 记录（含没有发出调用的限额、上下文过大），`no_session` 是 `decision_path = no_session`。

### 7.9.4 请求详情

`GET /api/requests/{request_id}` 返回：

```json
{
  "summary": { "...": "同列表行" },
  "edge": "edge-1",
  "trace": { "...": "7.4.3" },
  "jev": { "...": "7.5.1，无同步交换记录时为 null" },
  "neighbors": { "prev": "req_…", "next": "req_…" },
  "sources": { "req_01a1973f5b2a…": { "method": "GET", "path": "/api/patients/7", "status": 200,
                                       "decision_path": "fast_allow", "at_millis": 1793538874154 } }
}
```

`neighbors` 是同一会话的前一个、后一个请求。`sources` 一次返回 `trace` 中可查到的来源请求摘要，含业务目标、值、缓存、最近访问、经过的入口和签发的会话。逐次判定的目标有来源编号但查不到记录时显示“未查到来源记录”。

### 7.9.5 批量对照

`POST /api/requests/lookup`，请求体 `{"ids": ["req_…", …]}`（最多 1000 个，去重保序），返回 `{"rows": [{"request_id": "…", "found": true, "summary": {…}}, …]}`。界面负责从粘贴文本里提取 ID、保留 TSV 的其他列和预期结论（[06.4.3](06-console-ui.md#643-请求追溯)）。

### 7.9.6 会话

- `GET /api/sessions?site=&since_millis=&until_millis=&flag=blocked|jev&limit=`：在时间窗内按 `session` 聚合，返回标签、上下文类型、站点、首末时间、请求数、Jev 调用数、拦截与本应拦截数、签发它的请求 ID（来自 `trace.response.issued_session`），按最后活动倒序，最多 200 个。时间窗缺省 24 小时。
- `GET /api/sessions/{label}?site=&only=judged|jev|blocks&cursor=`：会话摘要和按时间正序的请求行；每行附带 `learned`（`trace.response.new_values`，响应没读过时为 null）、`entry_passed`、`issued_session`，供时间线标注。签发这个会话的登录请求发生在会话建立之前，按客户端地址记账（`context = address`），带的不是这个会话标签；时间线把它按 `trace.response.issued_session = {label}` 另外查出，排在第一行。

### 7.9.7 Jev

`GET /api/jev/status`：

```json
{
  "health": "ok",
  "window_minutes": 5,
  "calls": 42, "ok": 42, "failures": {},
  "p50_ms": 540, "p95_ms": 910,
  "last_ok_at": "2026-11-01T13:17:24Z",
  "last_failure": null,
  "config": { "route": "gateway", "endpoint_host": "ai-gateway.vercel.sh",
              "model": "typesafe-ai/jev", "default_timeout_ms": 2000, "prompt": "jq_5c2e81d07a4b9f13" }
}
```

`health` 由最近 5 分钟的 Jev 记录计算：没有调用为 `idle`；失败率 ≥ 20% 或 p95 ≥ 所用超时的 90% 为 `degraded`；失败率 ≥ 80% 或最近 5 次全部失败为 `down`；其余 `ok`。`config` 取在线网关心跳里的值；站点自己的超时见站点详情。

`GET /api/jev/stats?site=&since_millis=&until_millis=` 返回调用数、按结论计数、失败码计数、耗时直方图（100 ms 一档到超时为止）、置信度直方图（0.1 一档）。`GET /api/jev/prompts/{id}` 返回 `questions` 全文和首次出现时间。

### 7.9.8 系统

`GET /api/system` 返回控制面构建版本、PostgreSQL 版本、每个网关实例的心跳内容（含四个计数器和 `gaps` 缺口历史）和是否在线（30 秒内有心跳）、判定日志按分区的范围、行数和大小、最早记录时间、保留期，以及网关上报的运行参数。每个实例的 `sites` 给出站点加载的版本、加载时间（`loaded_at_millis`，Unix 毫秒）和错误码，不带加载时间的旧心跳只是不返回这个键。它比 `/api/status` 重（要统计分区），只在系统页读取。参数分两组：可按站点覆盖的默认值，和不可配置的代码默认值：

```json
{
  "params": {
    "site_overridable": {
      "jev_timeout_ms": 2000, "session_calls_per_minute": 60, "address_calls_per_minute": 30,
      "allow_cache_minutes": 10, "secret_fields": ["authorization", "credential", "cvv", "otp",
      "passwd", "password", "pwd", "secret", "securityanswer", "token"], "synonyms": [["card", "payment"]]
    },
    "fixed": {
      "seen_max": 5000, "sources_max": 6, "recent_max": 50, "idle_hours": 24, "sessions_max": 20000,
      "long_value_chars": 8, "state_bytes_max": 8192, "request_body_max": 1048576,
      "response_parse_max": 1048576, "queue_capacity": 10000
    }
  }
}
```

### 7.9.9 导入与导出

文件模式的事后分析事件在主记录写入后统一合并，允许同文件内乱序。只更新 `edge=import` 且时间和请求编号匹配的记录。找不到主记录的事件计入错误，补齐主记录后可重导。导出的 JSONL 每条主记录包含导出时的分析进度。

- 导出：`GET /api/requests/export?format=jsonl|csv&…`。JSONL 每行一条完整记录，格式与网关文件模式的标准输出相同，已有的离线分析脚本可以直接用；CSV 只含列表列，单元格以 `=`、`+`、`-`、`@`、制表符或回车开头时前置 `'`，防止表格软件执行公式。
- 导入：`POST /api/import`，请求体为 JSON 行（`application/x-ndjson`，最大 100 MiB），逐行解析为 `DecisionRecord`，`edge` 记为 `import`，同一 `request_id` 与时间已存在的跳过。v4 当前格式（没有 `trace`）的行也接受，`trace` 记为 `{"v":0}`，界面标“旧格式记录”。`at_millis` 超出保留窗口（早于 `now − 7 天`，或晚于 `now + 7 天`）的行没有分区可写，不入库，单独计入 `out_of_range`，不算出错。返回导入、跳过、超出保留窗口、出错的行数和前 20 个错误行号。行按每 1000 行一批读取，每批查重、写入后即释放，内存里不会同时存放整个文件解析出的行。每条写入语句单独提交，导入不在一个事务里：中途失败时已写入的行保留，重新导入同一文件会跳过它们，可以直接重试。用途：把 Windows 文件模式试跑的 `decisions.jsonl` 放进控制台看。

**离线授权评分**。总览与站点授权效果共用 `AuthorizationReportDialog`，在浏览器内读取 [4.7 独立权限真值评估](04-deployment-testing.md#47-独立权限真值评估) 生成的 `report.json`，上限 8 MiB。导入只读取汇总报告，不调用日志导入接口，不写入浏览器存储，关闭对话框即清空。报告范围由评分器输入确定，独立于顶栏站点、时间和在线样本。

`authorization-report.ts` 校验 `mode=authorization`，`source` 为 `synthetic`、`real` 或空标签集的 `null`。`counts`、`coverage`、`missing_categories` 给出样本量、各类别覆盖与缺项。`metrics` 和 `groups`（`business`、`risk`、`model`）的每项包含 `num`、`den`、`value` 和 Wilson 95% 区间 `ci95`。分母为零时比例与区间均为 `null`。导入时检查分子分母、比例与区间的一致性。`gates` 展示评分器给出的名称、实测值、门槛及逐项结果，`passed` 必须与全部门禁的 `ok` 一致。切换分组只改变分项指标，门禁始终对应整批样本。

**独立业务标签**。`AuthorizationLabels` 的手填表单与 UTF-8 JSONL 导入共用 `authorization-labels.ts` 的校验，单文件上限 8 MiB。字段与 [4.7](04-deployment-testing.md#47-独立权限真值评估) 的 `AUTHORIZATION_LABEL` 契约一致。必填 `request_id`、`case`、`business`、`source`、`category`、`risk`、`label`、`reason`、`stage`、`status`，可选 `requires` 代号数组。只有 `deny` 填原因码，其余写 `null`。拒绝标签的响应类别与响应阶段必须同时成立或同时不成立。仅接收约定字段，逐行检查代号、枚举和重复键。

同一批次只接受一种样本来源。按 `request_id` 合并相同行，同一 `case` 的各次请求只允许请求编号不同。整批校验通过才更新列表，失败只提示行号和问题。导出通过浏览器生成 `labels.jsonl`，每行一个标签对象，关闭对话框清空内存。标签独立于线上记录、策略编辑与模型学习。界面不从判定结果推导业务真值，实际评分由离线命令完成。

**双报告对照**。当前版和基线各自通过同一报告校验。分组按维度与组名取并集，门禁按唯一名称对齐并标出新增和移除。缺失的组单独标记，不能用总体比例补齐。来源一致且非空、两侧都有有效比例时计算 `100 × (当前比例 − 基线比例)`，保留三位小数。分项区间、样本计数和门禁结果各自取自原报告。两份报告只在本地对照，不合并样本。

### 7.9.10 影响预估

`POST /api/sites/{name}/preview` 的请求体为 `{"spec": {…}}`。控制面读取该站点最近 24 小时的记录，按 `(method, path, 有无会话, 原判定路径)` 分组（最多 5000 组），分别用新旧配置的入口格式、请求方法和逻辑路径重新匹配。`patterns.entries` 统计由无会话变为命中入口的请求，控制台按完整规则键读取计数。只有请求路径汇总而缺少对应规则键时，编辑器显示“—”。历史记录无法重放完整的会话授权依据、流程状态和响应检查，控制台在保存和回滚前列出授权差异并提示这一限制。

```json
{
  "window_hours": 24, "rows": 548, "groups": 120, "complete": true,
  "changes": [
    { "kind": "no_session_to_entry", "count": 312,
      "top": [["GET", "/rest/admin/application-configuration", 312]], "sample": "req_…" },
    { "kind": "judged_to_bypass", "count": 892, "would_block": 12,
      "top": [["GET", "/assets/i18n/en.json", 401]], "sample": "req_…" },
    { "kind": "jev_timeout", "count": 3, "detail": { "old_ms": 2000, "new_ms": 1000 } }
  ],
  "patterns": {
    "entries": { "/rest/user/login": 41, "/rest/admin/application-configuration": 312 },
    "bypass":  { "/assets/*": 892 }
  },
  "warnings": ["SESSION_CHANGED"]
}
```

影响预估也读档位。草稿改动了一个位置的类别、档位、可靠性或是否接受公共来源（`moved_positions` 逐项比较），该位置的值按新配置重新核验（[7.4.7](#747-档位在判定中的使用)）：原来的 Jev 调用若变为核验通过，计入 `new_fast_allow`；原来的快速放行若变为未核验，计入 `back_to_jev`。管理员会话的管理档来源按决定记录的身份角色（`trace.session.identity.role`）判断，与判定一致。只改档位、没有改类别的变化不附带类别解释。

放置也读声明。在接受公共来源的站点上，声明的 `{id}` 段覆盖慢速 id（如 `PT-7004`）、`;` 参数与编码斜杠的同一位置（[7.4.7](#747-档位在判定中的使用)）。草稿增删这样的声明，或让站点开始、停止判断公共来源，相关决定按新放置重新核验：窗口读取这些位置上的记录、与它们同方法同位置的请求；站点判断公共来源的开关变化时，读取窗口内的全部决定。路径无法化为模板的请求，在判断公共来源的站点上不快速放行，其值标为 `unplaced`，影响预估据此计入 `back_to_jev` 或 `new_fast_allow`。这两类变化没有类别解释，`detail.approximate` 为 true。请求按判定会落在的声明路由分组，慢速 id 显示为声明的模板（如 `/api/patients/{id}`），不显示具体的 id。

`kind` 取值：

| `kind` | 含义 | 怎么算 |
|---|---|---|
| `no_session_to_entry` / `entry_to_no_session` | 无会话请求改为按入口判定 / 反之 | 纯路径入口按路径匹配，方法入口同时匹配请求方法 |
| `judged_to_bypass` / `bypass_to_judged` | 不再判定 / 开始判定 | 方法入口站点只对 GET、HEAD 匹配精确静态文件，其他站点按路径匹配 |
| `would_block_to_blocked` / `blocked_to_would_block` | 观察切拦截 / 反之 | 按模式 |
| `jev_timeout` | 改超时后：耗时超过新超时、会变成超时的调用数；或原来超时、调大后可能不再超时的调用数 | `jev_ms` 列与 `jev_failure = JEV_TIMEOUT` |
| `call_limit` | 改上限后：会触发上限的调用数和涉及的会话、地址数；或原来触发上限、调大后能调用的次数 | Jev 记录按 `(session, 分钟)` 计数，加上 `JEV_CALL_LIMIT` 行 |
| `cache` | 缓存改为 0 时，原来的缓存放行都会变成 Jev 调用 | `cached_allow` 行数；调大无法预估，只给警告 |
| `secret_fields` | 新增脱敏词会影响的 Jev 调用数和值数；`detail.fields` 列出受影响最多的 10 个字段名及次数，界面据此警告“像标识的字段也会被脱敏” | 解析时间窗内 Jev 记录的 `state`，最多 2 万条 |
| `api_split` | 草稿给路径加上接口名后，按接口区分的请求数，`top` 列出这些路径 | 按 URL 路径匹配草稿路由；路由是新增的，或与现在的 `name_from` 不同即计入。历史记录没有接口名，只按路径计数 |
| `entry_unreachable` | 入口仍登记在 URL 路径上，但请求的逻辑路径多了接口名，入口不再命中的请求数 | 草稿路由覆盖的路径按 `URL/~` 重新匹配入口（`~` 是占位名）：精确入口不再命中，前缀入口仍命中；子路径的接口名未知，不作入口 |
| `cache_by_api` | 放行缓存的键加上接口名后，原来命中缓存放行的请求数 | 被草稿路由按接口区分的路径上，原为 `cached_allow` 的行数；缓存时长为 0 时不计 |
| `new_fast_allow` | 草稿改了对象表里某个位置的类别（增加、删除、改类别或暂停），或改了 `advanced.field_kinds` 里某个字段的声明后，原先调用 Jev、改后每个请求值都被核验而快速放行的请求数，`top` 与 `sample` 同其他变化 | 窗口内 `fast_allow`、`jev_allow`、`jev_deny`、`jev_unavailable` 的记录里，凡请求值的位置或它的来源位置改了类别、或请求值的键或来源字段的声明改了的，按新配置重新核验：核验用与网关相同的规则（`xshield_core::kind::shown_as`）。先按 trace 里的字段名（不分大小写，`_` 与 `-` 不计）筛选，再逐个值核验。历史只记录每个值的前 3 个来源，结果是估算 |
| `back_to_jev` | 原为快速放行，改后有请求值不再被核验、会改回调用 Jev 的请求数 | 同上，只看原为 `fast_allow` 的记录。`detail` 另带 `name_kind`（名字给出的类别）和 `object_kind`（对象表或字段声明给出的类别），取最多请求共有的一对；给不出时不带。当前对象表已给该位置类别时也不带，那次判定靠的是类别而不是名字 |

`api_split`、`entry_unreachable`、`cache_by_api`、`new_fast_allow` 和 `back_to_jev` 五类总是估算，它们的 `detail` 为 `{ "approximate": true }`，`back_to_jev` 能给出两个类别时为 `{ "approximate": true, "name_kind": …, "object_kind": … }`，控制台据此说明估算的原因。草稿路由覆盖了有请求的路径（即 `api_split` 有计数）时，`warnings` 还包含 `INTERFACE_UNVERIFIED`：这些请求的接口名历史记录里没有，前缀入口下的无会话请求可能漏报，路由影响都只是估计。

会话凭证、Host 或同义词改变时只给警告（`SESSION_CHANGED`、`HOSTS_CHANGED`、`SYNONYMS_CHANGED`）：会话凭证换了以后现有会话上下文全部作废，Host 换了以后流量路由改变，同义词改变核验结果，都无法从历史记录可靠预估。

### 7.9.11 调优建议与就绪检查

`GET /api/sites/{name}/insights?window_hours=24`：

- `suggestions[]`：每条含 `id`、`kind`、`method`、`path`、`count`、`sample`（示例请求 ID）、`action`（应用后对配置的改动）、`reason`。规则：
  - `entry_candidate`：`no_session` 的路径，不像静态资源。默认推荐精确路径；同一父路径下 3 个以上时另给前缀模式，并标注“前缀入口会放大无会话可达的范围”。
  - `bypass_candidate`：被判定或因无会话被拒的静态资源路径（扩展名 `.js .css .map .png .jpg .jpeg .gif .svg .ico .woff .woff2 .ttf .webp .avif`，或位于 `/static/`、`/assets/`、`/public/`、`/fonts/`、`/images/` 下）。按目录合并为前缀；根目录下同前缀的打包文件（`/chunk-ABC.js`、`/chunk-DEF.js`）合并为 `/chunk-*`。
  - `upload_candidate`：`body_not_inspectable` 的路径（站点设为超限即拒绝，或来自旧记录；应用加密没解开的不算），推荐加入绕过并明确提示“绕过后该接口不做越权判定”。路径的第一条覆盖路由的 `name_from` 含 `body.*`（即体式路由）时，不给改动，只提示“体式路由不支持按路径绕过超限请求体”：超限的请求体读不到接口名，绕过不生效。该判断按站点已保存配置里的路由算出。
  - `raise_jev_timeout`：本站点 `JEV_TIMEOUT` 占 Jev 调用 1% 以上，或 p95 超过所用超时的 80%。推荐值为 p99 的 1.5 倍向上取整到 500 ms，不超过 30000。
  - `raise_call_limit`：出现 `JEV_CALL_LIMIT`。推荐值为观察到的每分钟最高调用数加 20%，不超过 600；理由里提醒先看触发的是不是未登录页面的轮询，那种情况把接口登记为入口或绕过通常更合适（[04.5.2](04-deployment-testing.md#452-第二轮修复后重跑572-条记录)）。
  - `secret_field_candidate`：Jev 记录的 `state` 里出现未脱敏、字段名明显是敏感个人信息的输入值（含 `ssn`、`idcard`、`id_card`、`passport`、`cardnum`、`card_number`、`cvc`、`iban`、`bankaccount`），推荐加入 `secret_fields`，理由里说明被脱敏的值 Jev 无法判断越权。
  - `hot_would_block`：本应拦截最多的路径模板（数字、十六进制、UUID 段替换为 `{id}`），不给配置动作，只链接到筛选后的请求列表。
  - `route_rule_candidate`：同一路径（没有路由、不是旁路、路径不含 `*`）有 20 个以上请求，且请求头名以 `-` 分隔的最后一个词，或正文字段路径的最后一个键（`body.<键路径>`），是方法词（`method`、`action`、`operation`、`op`、`cmd`、`command`、`rpc`、`func`、`function`、`service`、`api`，不分大小写）时，推荐动作为 `add_route`，即把该来源写成路由规则的 `name_from`。每条路径最多给 3 个来源，按请求数从多到少排序；每个来源都先按保存校验检查，网关会拒绝的不推荐。数字值的正文字段不算接口名。只读这些路径最近 2 万条请求，超过时 `complete` 为 false。入口路径也可能收到这条建议，应用前的影响预估会用 `entry_unreachable` 显示入口是否失效。建议的 `detail` 给出路径占本站点请求的比例（`share`）；推荐的来源里有正文字段时，还给出其中排在最前的一个（`field`，不含 `body.` 前缀）及它的不同取值数（`values`）。控制台的路由规则卡片读取这些数值。
- `readiness`：观察开始时间（最近一次切到观察或创建站点的版本时间）、时间窗内本应拦截按判定路径计数、未处理建议数、Jev 健康，以及时间窗内尝试越权的请求数（`attempts`，判定见 7.4.7）。尝试越权指请求的某个值只由公共响应展示过，而请求位置不接受公共来源；观察模式下这些请求照常转发并只计数，切到拦截后交 Jev 判定并要求拒绝。
- `readiness.functions`：站点的功能表起作用时才有（表里有高可靠性的管理档条目，或开着未知功能开关，见 7.9.18），否则为 `null`。`attempts` 为时间窗内带有功能尝试标记（`trace.function.attempt` 为 `over_privilege`）的判定记录数，观察模式下照常转发的也计入；`unknown` 为时间窗内功能不在表里（`trace.function.known` 为 `false`）的判定记录数，只在开着开关时给出，否则为 `null`。一条记录两样都满足时两个数都计。

忽略某条建议只存在浏览器 `localStorage`（按建议 `id`），不进数据库。

### 7.9.12 站点写操作的补充校验

- `name` 与路径参数不一致：400 `SITE_NAME_MISMATCH`。
- `hosts` 中有其他站点已占用的主机名：409 `SITE_HOST_TAKEN`，`field` 指出哪一项。现状是网关按站点名顺序先到先得、落选站点只写 stderr，控制面在保存时就拒绝。
- 请求体最大 64 KiB；`note` 最长 500 字符。
- `SiteSpec::from_json` 的错误码（`SITE_CONFIG_*`，含新增的 `SITE_CONFIG_ADVANCED_INVALID`）原样返回；错误信息不回显配置值（现有约定）。界面另做逐项的本地校验，指出具体哪一行（[06.4.9](06-console-ui.md#649-站点详情)）。对象表的错误还带 `field`（如 `objects.slots[3]`，从 0 数）和 `reason`：`class_unknown`（位置指向未声明的类别）、`duplicate_key`（类别或位置重复；功能的键忽略模板大小写后重复）、`key_invalid`（位置或功能的键格式不对或过长）、`too_many`（超过 64 个类别、2,048 个位置或 2,048 条功能）、`class_id_invalid`（类别 id 格式不对）、`judgement_conflict`（一个条目同时带 `tier` 和 `accepts_public`）、`reliability_without_judgement`（`reliability` 没有 `tier` 或 `accepts_public` 与之同在；功能条目的 `reliability` 没有 `tier` 同在也是它）、`function_tier_unsupported`（功能的 `tier` 不是 `admin`，见 7.9.18）；其余对象表错误只带 `field`。

**加密接管**（[03.2.4](03-admin-config-audit.md#324-加密流量接管)）。`POST /api/sites`、`PUT /api/sites/{name}`、`POST /api/sites/validate` 的请求体多一个可选字段 `takeover_secrets`（名字 → 钥匙文字），与 `spec` 并列：

- `spec.takeover.secrets` 里写着的编号沿用已有钥匙；`takeover_secrets` 里的每一项得到新编号，替换同名的旧编号。钥匙是 1 字节到 16 KiB 的文字，不含 NUL，首尾空白去掉，每站最多 64 个名字。
- 保存前用全部钥匙试载一次配方，载不进就不保存；`validate` 做同样检查但不写库。回滚到带接管的版本时先做同样检查。
- `spec.takeover.swap` 里的每一把源站公钥，保存和回滚时控制面做一对网关自己的钥匙（已经有可打开的就沿用），加密后和配置在同一个事务里写进 `site_swap_keys`（迁移 `0018_site_swap_keys.sql`）。从 `swap` 里去掉一项不删它的行；删除站点时一起删。`validate` 不生成钥匙。接口返回、历史版本和日志里都没有网关的私钥。
- 失败返回 400 `SITE_CONFIG_TAKEOVER_INVALID`，`field` 指出哪一项（如 `takeover.recipes[0].request.data`、`takeover.secrets.k`），`reason` 取 `shape`、`name`、`limit`、`syntax`、`undefined`、`cycle`、`literal_key`、`misplaced`、`parts`、`key_invalid`（`takeover.swap[i].key` 不是可换的公钥：RSA 的 512 到 4096 位公钥，或 SM2 曲线上的点）、`secret_unused`、`secret_missing`、`secret_invalid`、`secret_unknown`（编号不属于本站点）、`secret_unreadable`（换过 `XSHIELD_CONTEXT_KEY_HEX`，需重新填写）。
- 控制面没有设置 `XSHIELD_CONTEXT_KEY_HEX` 时，带钥匙的配置返回 503 `SITE_SECRET_UNAVAILABLE`，其他站点不受影响。
- 网关载入时取不到或解不开钥匙报 `SITE_SECRET_UNREADABLE`，配方或钥匙不对报 `SITE_CONFIG_TAKEOVER_INVALID`；两种情况都继续用旧版本，每 5 秒再试。

**方法入口与授权规则**。`entries` 需有 1–64 项。纯路径保留 `PathPattern` 的精确匹配与末尾 `*` 前缀匹配。方法入口要求每项为大写方法、一个空格和绝对路径，整组格式一致，方法键不得重复。方法支持 `GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`、`OPTIONS`。路径最多 256 字节，区分大小写和末尾斜杠。字面段只含 ASCII 字母、数字和 `-._~`，禁止 `//`、`.` 或 `..` 段、百分号编码及通配符。最多用一段独立的 `{id}` 匹配一个非空段，如 `GET /share/{id}`。方法入口站点的 `bypass` 仍填写路径，仅限 GET、HEAD 的精确静态文件。

`authorization` 可省略，仅适用于方法入口站点。`authorization.rules` 需有 1–256 项。`authorization`、规则、流程均为具名对象，拒绝未知字段和显式 `null`。校验失败返回 `SITE_CONFIG_AUTHORIZATION_INVALID`。字段约束与 `xshield-core` 的 `context/authorization.rs` 和 `context/config.rs` 对应。

| 规则字段 | 约束 |
|---|---|
| `key`、`action` | 必填。`key` 使用方法入口的语法。同一方法的匹配范围须与其他规则、公开入口、访客 POST 及后继、适用的静态绕过互斥，模板交集也算重叠。`action` 取 `read`、`create`、`update`、`delete`、`export`、`approve` 或 `grant` |
| `role`、`tenant` | 可选。角色匹配 `[a-z0-9_.:-]{1,32}`。租户指向单个请求位置，与会话的机构核对 |
| `object`、`sources` | 对象请求位置与非空可信响应来源列表成对配置。每个对象值都需要本会话的来源依据。来源最多 32 个，每项由方法键和响应 JSON 路径组成，如 `GET /mine data[].id`，整项最多 256 字节 |
| `write_fields`、`deny_response_fields` | 可选，各最多 64 项。前者限定请求 JSON 允许写入的叶子路径，后者禁止响应中出现指定字段。均从 JSON 根开始写，如 `items[].name`，省略 `body.` 前缀 |
| `flow` | 可选。必填 `name` 和整数 `ttl_seconds`（1–3600 秒），另可设 `from`、`to`、`bind`、`capture` |

请求位置支持 `path[n]`（从 0 数非空段，索引须存在且无前导零）、`query.org`、`body.orderId`。只有 `object` 可指向正文数组，如 `body.items[].id`。JSON 路径最多 128 字节、16 层，成员名使用 ASCII 字母、数字、`_` 和 `-`，用 `.` 分隔，每个 `[]` 计一层。来源、字段和前置状态列表各自去重校验。

同名流程最多 32 步，名称和状态名匹配 `[A-Za-z0-9_-]{1,64}`。`from` 最多列 32 个可接受的前置状态。起点可省略 `from`，终点可省略 `to`，规范化后分别输出 `[]` 和 `""`。终点必须有前置状态，不能设置 `capture`。每个状态都要有产生和使用它的步骤，流程必须无环。`bind` 指向单个请求位置，`capture` 指向单个响应字段。服务端还检查绑定的传递。起点可用请求值建立绑定，响应捕获可产生新绑定，其余步骤沿用已有绑定。后续步骤使用 `bind` 时，每条前置路径都必须能提供绑定值。

**候选与保存**。控制台复用当前草稿的 `objects.functions` 和 `objects.slots`，保留原方法与路径。功能表的管理档给出 `admin` 角色建议，操作由管理员选择。按请求位置的类别列出同类响应位置，排除暂停、身份、公共来源和请求位置。来源默认都未选中。管理员核对并确认后才将规则或追加的来源写入草稿。入口迁移也需单独确认，原绕过规则保留供核对。正式保存仍走站点校验和版本检查。

表单与 YAML 共用草稿，规范化时省略空的可选列表，删除最后一条规则时移除 `authorization`。差异按 `key` 说明增删、操作变更和修改过的字段。三方合并把 `authorization` 作为整体处理，避免拼接不同版本的流程。入口格式改变时也整组选取 `entries`，格式保持一致时沿用逐项合并。

### 7.9.13 状态灯与配置生效

`GET /api/status` 是顶栏两个状态灯和顶栏铃铛的“需要处理”共用的轻量接口，只读 `edge_status`、`site_configs` 和最近 5 分钟的 Jev 记录，每 15 秒轮询一次：

```json
{
  "gateway": {
    "light": "warn",
    "edges": { "online": 2, "total": 3 },
    "problems": [
      { "kind": "site_load_failed", "edge": "edge-2", "site": "shop", "error": "SITE_CONFIG_ORIGIN_INVALID" },
      { "kind": "version_behind", "edge": "edge-2", "site": "emr", "expected": 13, "loaded": 12, "saved_at_millis": 1793538900000 },
      { "kind": "edge_offline", "edge": "edge-3", "last_seen_ms": 1793528224000, "loaded": { "emr": 11, "juice": 7 } },
      { "kind": "log_gap", "edge": "edge-1", "from_ms": 1793538120000, "to_ms": 1793538300000,
        "dropped": 37, "dropped_bypass": 0, "write_errors": 0 },
      { "kind": "queue_pressure", "edge": "edge-1", "queue": 8400, "capacity": 10000 },
      { "kind": "partition_missing", "days_ahead": 1 }
    ]
  },
  "jev": { "health": "ok", "calls": 42, "failures": {}, "p50_ms": 540, "p95_ms": 910 }
}
```

`gateway.light` 的规则：

| 值 | 条件 |
|---|---|
| `down`（红） | 没有在线实例：`edges.online` 为 0 |
| `warn`（琥珀） | `problems` 非空 |
| `ok`（绿） | 其余 |

`problems` 的产生规则：`site_load_failed`：任一在线实例的 `sites[x].error` 非空（含 Host 冲突落选，错误码 `SITE_HOST_TAKEN`）；`version_behind`：在线实例加载的版本低于 `site_configs.version`，**且最新版本已保存超过 30 秒**（刚保存后的前 30 秒是正常的生效过程，不告警）；`edge_offline`：24 小时内发过心跳、现在 `seen_at` 超过 30 秒前的实例，带最后心跳时间和它停在的各站点版本（离线实例不参与 `version_behind` 判断，免得同一件事报两次）；`log_gap`：最近 15 分钟内有缺口；`queue_pressure`：发送队列超过容量的 80%；`partition_missing`：今天没有分区或未来分区不足 2 天（[7.8.2](#782-分区与保留)）；`heartbeat_late`：在线实例的心跳间隔超过 15 秒。
`jev_config_not_loaded`：控制台保存了 Jev 密钥、保存已超过 60 秒，而某个在线实例的心跳里 `config_source` 不是 `console`，或 `config_version` 不等于保存的版本。`config_error` 非空时一并带出。没有保存 Jev 密钥时不产生这一项。

“在线”指 `seen_at` 在 30 秒内。`edges.total` 包含 24 小时内发过心跳的全部实例，离线的计入 `total` 而不计入 `online`，所以“2/3 在线”能被看到。`jev` 与 `GET /api/jev/status` 的同名字段相同（[7.9.7](#797-jev)），省略 `config`。

**生效进度**。`GET /api/sites` 的每一行和 `GET /api/sites/{name}` 都带 `rollout`：

```json
"rollout": {
  "version": 13,
  "edges_online": 2, "edges_loaded": 1,
  "edges": [ { "edge": "edge-1", "online": true, "loaded_version": 13, "error": null },
             { "edge": "edge-2", "online": true, "loaded_version": 12, "error": null } ]
}
```

`edges_loaded` 是在线且 `loaded_version == version` 的实例数。界面显示“N/M 个网关已生效”：两者相等且大于 0 时是“● v13 已生效”；`edges_online` 为 0 时是“没有在线的网关，配置已保存，网关上线后加载”；有实例报错时显示该实例的错误码文案。离线实例不拖住进度，只在摘要里另注“edge-3 离线”。保存后界面每秒轮询 `GET /api/sites/{name}`，全部生效或 30 秒后停止。

### 7.9.14 模型配置（系统页“模型”标签）

界面设计见 `notes/agent-model-ui` 第 2 节和 5.1；存储见 [03.3.1](03-admin-config-audit.md#331-模型配置在控制台保存)。

| 接口 | 作用 |
|---|---|
| `GET /api/system/models` | 两组已保存的配置；密钥只有是否设置、末 4 位和更新时间；Jev 组的 `source` 为 `console` 或 `env`，`key_env` 是网关读取密钥的环境变量名；`loaded` 是各在线网关的 `{ edge, online, version, error }`（只列在线网关，`online` 恒为 true）；`impact` 是站点数和 `fail_closed`（拦截模式下 Jev 失败会拒绝请求的站点）；`usage` 是 Jev 最近 5 分钟的 `window_minutes`、调用数、失败数和 p95 |
| `PUT /api/system/models/{jev｜agent}` | 保存新版本。正文：`route`（Jev）或 `provider`（学习代理，`gateway` 或 `custom`）、`endpoint`、`model`、`timeout_ms`、`expected_version`、可选 `note`（最多 200 字符）、可选 `tested`、可选 `key`（省略保留已保存的密钥，字符串替换；学习代理另有 `share_key_with_jev`）。已保存的密钥只用于保存它时的地址：地址（含换线路带来的预设地址）变了而没有带 `key`，返回 400 `MODEL_KEY_ENDPOINT_CHANGED`。返回 `{ group, version }`；版本不一致 409 `VERSION_CONFLICT` |
| `POST /api/system/models/{jev｜agent}/test` | 用正文里的值发一次最小调用，`key` 省略时用已保存的，但只在正文的地址与已保存的地址相同时；地址不同必须带 `key`，否则 400 `MODEL_KEY_ENDPOINT_CHANGED`，已保存的密钥不会发往别的地址。返回 `ok`、`latency_ms`、`status`、`failure`、`detail`（模型返回的错误正文，最多 300 字符，不可信文本）、`answer_valid`、`answer_reason`。每组 10 秒内第二次起返回 429 `MODEL_TEST_RATE_LIMITED` |
| `DELETE /api/system/models/jev?expected_version=N` | 改回环境变量。只有在线网关都在环境里有可用配置时允许，否则 409 `MODEL_ENV_KEY_MISSING`。版本照常加一并写一条 `revert_to_env` 历史；返回与 `GET` 的 `jev` 相同结构的 Jev 组 |
| `GET /api/system/models/{jev｜agent}/history` | 最近 20 版：版本、时间、改动的字段（旧值、新值；密钥只写末 4 位）、备注、保存时是否测试成功 |

- 接口从不返回密钥本身。测试从控制台进程发出，不写判定日志，也不计入学习代理的每日上限。
- 保存后网关在约 5 秒内加载，并在心跳里报告版本。控制台保存超过 60 秒、在线网关仍未加载这一版（或报告了失败码）时，状态灯列出 `jev_config_not_loaded` 问题（7.9.13）。
- 本版接口不返回 `last_call`（两组），也不返回学习代理的 `health`、`usage`、`sites`；它们等学习代理和判定日志的数据接入后再补，界面在此之前不显示这些块。

### 7.9.15 对象表的身份位置（W1）

身份位置是对象表条目上的可选标记，说明一个**响应**位置携带的是本会话的谁：用户、机构或角色（[01.2](01-request-flow.md#12-会话与上下文)）。它复用对象表，不新增顶层配置。W1 只把身份写进判定记录；拦截与放行的用法由 W3、W4 定义。

字段名（W1 定稿，W3 和 W4 按此引用；W3 只需写“站点声明了身份位置”）：

| 位置 | 字段 | 取值 | 说明 |
|---|---|---|---|
| 站点配置 | `objects.slots[].identity` | `user`、`org`、`role`；省略即普通位置 | 只对响应位置生效，请求位置不读。`class` 仍必填：靶场的 `GET /api/home doctor.id` 声明为 `class: doctor` 且 `identity: user`。Rust：`IdentityRole::{User, Org, Role}`，`ObjectMap::identity_of` |
| 判定记录 | `trace.session.identity.user`、`trace.session.identity.org` | 16 位十六进制标签 | 身份 id 的键控哈希标签，与 `session` 标签同一个上下文密钥，域分别为 `identity.user` 与 `identity.org`；不存 id 原文 |
| 判定记录 | `trace.session.identity.role` | 角色标签 | 去首尾空白并转小写后，1–32 个 ASCII 字母、数字、`_`、`-`、`.`、`:`（`role_label`）；其他取值不算角色 |

网关的规则（`xshield-judge`）：

- 只读成功（2xx 且为 JSON）的响应，并且只记在发起请求的会话（凭证）上；客户端地址会话不记身份。
- 同一个响应里，同一类身份的位置必须只有一个不同的取值；列表式的多个 id 不声明任何身份。
- 会话发送过、源站并未展示给它的值（回声）不声明身份，与 `remember` 对回声的规则相同。这样登录请求里的用户名，不会因为源站原样返回而成为身份。
- 每次身份响应都会更新对应的类别：换机构不重新登录，下一次身份响应即生效。
- 暂停的条目不声明身份。确认或恢复条目的类别时保留它的身份。
- 站点没有身份位置、或会话还没见过身份时，`trace.session` 不写 `identity`，判定与日志和之前一致。

### 7.9.16 对象表的档位与可靠性（W3）

学习在对象表的位置上给出两类判断：响应位置的档位（`tier`），以及请求位置是否接受公共来源（`accepts_public`）。判断写在位置的条目里，学习只提议，管理员确认后才写入站点配置。判定读取这些字段（判定侧的约定见本节末尾）。没有这些字段的站点，判定与日志和现在一致。

新增的表（迁移 0010）：`object_response_evidence` 与 `object_tier_judgements`。理由：学习按游标增量读取决策记录，一个单位在窗口内见到的值必须跨次保存才能判断，而 `decision_log` 的 trace 只保存每条记录的前 8 个指纹，无法按单位汇总；提议与请求位置的提议一样，需要按站点代际保护的写入和驳回记录。

新增字段的理由（AGENTS.md 要求写明）：现在没有任何地方记录一个响应位置展示的是谁的对象，也没有地方记录一个请求位置在正常流量里接不接受公共来源。对象表的条目已经按位置保存确认结果，判断挂在条目上，不另起顶层配置。

字段（`objects.slots[]` 的可选字段，与 `key`、`class`、`source`、`paused` 并列）：

| 字段 | 出现的位置 | 取值 | 含义 |
| --- | --- | --- | --- |
| `tier` | 响应位置 | `self`、`org`、`admin`、`public` | 这个响应位置展示的对象：`self` 是本会话用户自己的，`org` 是本机构的，`admin` 只有管理员会话能拿到 2xx，`public` 是许多用户都能看到的 |
| `accepts_public` | 请求位置 | `true`、`false` | 正常流量里，这个请求位置的目标值是否来自公共位置。`false` 表示几乎不接受 |
| `reliability` | 与上面二者之一同在 | `high`、`medium`、`low` | 对 `tier` 或 `accepts_public` 的把握。缺省按 `low` 处理。一般只在 `high` 时收紧；无身份站点的 `DELETE`/`PUT` 从 `medium` 起收紧 |

字段名与取值在本次定稿，判定侧（W4）按 `tier_of`、`accepts_public_of`、`reliability_of` 读取它们。

约束（校验失败时返回 `field` 与 `reason`，见 7.9.12）：

- 一个条目最多带一个判断。`tier` 与 `accepts_public` 同时出现时，`reason` 为 `judgement_conflict`。
- `reliability` 必须与 `tier` 或 `accepts_public` 同在。否则 `reason` 为 `reliability_without_judgement`。
- 条目仍必须有 `class`。判断只挂在已确认类别的位置上，学习不为没有类别的位置提议判断。
- 暂停（`paused: true`）的条目保留判断，但不被使用：`tier_of`、`accepts_public_of`、`reliability_of` 对暂停条目都返回空。
- 确认类别（`with_entry`，即管理员或规则确认一个位置的类别）时，保留该条目已有的判断。

学习规则（控制面读决策记录，纯函数在 `xshield-core` 的 `context::learning`）。“单位”是站点声明了身份位置（W1 的 `identity` 字段，见 §7.9.15）时的用户，否则是会话。没有身份时，判断的可靠性降一档。阈值沿用 `objects.learning.thresholds`：`uses` 为“至少见到的值数”，`sessions` 为“至少的单位数”，90% 的一致程度固定为 900‰。值按指纹计：同一个值在各条记录里的指纹相同，控制面按（位置，指纹）统计见到它的单位数。不比较单位之间的集合相似度，因为不同查询得到的搜索结果集合也会互不相交。每条记录的每个位置最多带 8 个指纹（`trace.response.fingerprints`，取最小的 8 个）。列表满 8 个说明可能被截断，截断的值可能藏起另一个单位见到的同一个值，所以被两个单位或更多见到的计数是真实共享，只被一个单位见到的计数只在上述完整条件下才作证据。

- `public`：非管理员单位不少于 `sessions` 个，见到的值不少于 `uses` 个，其中 900‰ 以上被两个单位或更多见到。另有一条达到 `high` 的途径（LQ-8）：持有“只有自己见过的值”的单位不超过全部单位的十分之一（常量 `SINGLE_HOLDERS_MAX_PER_MILLE` 为 100）时，即使一致程度低于 980‰ 也是 `high`。增删造成的单用户值只落在少数碰巧在删除前看过的单位上；一个列表里若每个单位各有几条私有条目，几乎每个单位都持有单用户值，仍停在 `medium`。提议里显示的一致程度仍是实际数字。`self` 不用这一条。
- `self`：只被一个单位见到、且证据完整的值不少于 `uses` 个；在这些值与被两个单位或更多见到的值之和里，后者不超过 10‰（1%）。“证据完整”指该位置其他单位的记录都未满 8 个指纹。`self` 的展示和没有标档位的响应一样证明会话见过对象，同时排除收紧（目标值的来源里有 `self`，就不收紧）。误判时，被误标的展示出来的值照样被核验并放行，与没有标档位时相同，但会让搜索类接口漏检（按查询得到的互不相交的结果也会像自身），所以 `self` 的提议同样需要管理员确认。
- `admin`：至少一个管理员单位拿到 2xx；非管理员单位没有任何 2xx；被拒绝的非管理员单位不少于 `sessions` 个。
- `org`（#259，设计稿见 [org-tier-learning](design-records/designs/org-tier-learning.md)）：只在站点声明了机构身份位置（有未暂停的位置 `identity: org`，`declares_org_identity()`）时判断，否则一切照旧。每个单位带它的机构（取自记录里会话的机构身份；管理员单位仍记为 `admin`；同一单位在窗口内换过机构或有一天没有机构，机构记为未知）。单位的机构不影响 `self` 的优先：`self` 先判。机构不足 `ORG_MIN`（2）个时，`public` 与 `org` 都不提议，因为单机构站点上“机构共享”和“公共”无从区分。`public` 在有机构的站点上改要“被两个或更多**不同机构**见到的值”占 900‰ 以上（此前是被两个单位见到）。`org` 需要同时满足：该机构独享的值（别的机构每个单位都证明没见过，见下）不少于 `uses` 个；跨机构共享占（跨机构共享 + 独享）的比例不超过 10‰；机构内的单位两两比较（保留的值少于 3 个的单位不参加，既不进分子也不进分母，它们的值也不计入机构内值数：几乎空的名单会与所有人全重叠；该机构在该位置只要有一个单位被截断，该机构弃权、共享度记 0，不是只让这个单位不参加；参加的单位不足 2 个、或参加的单位占该机构窗口内全部单位（`org_units`，任何位置出现过的不同单位）不到 900‰ 时，共享度同样记 0，不判 `org`；机构未知的单位不计入任何机构的分母，只受下面 10% 的上限限制），两个单位保留的值重叠达到较长那份的 900‰（`|A∩B| / max(|A|,|B|)`）才算这一对共享（混进一条全机构公共值、或某人多看一批私有对象都不够），共享的对占该机构全部对的 900‰ 以上，并且**逐个机构**计算、取最小的一个（大机构全共享不能稀释小机构的科室名单），并且至少有一个机构有两个或更多单位，这些机构内的不同值不少于 `uses` 个（防止两三个值凑出 100%）；机构未知的单位不超过全部单位的 10%；独享且证明得了的值加上跨机构共享的值，占全部值的 500‰ 以上（避免只靠证明得了的 20 个值定案）。机构内的两两比较每个机构每个位置至多取 200 个单位（按键控哈希后的单位标签的字节序升序取前 200，与流量顺序和名单内容无关）。成对比较是为了拒绝“科室名单”：科室名单只在科室内重叠，即使一个科室占机构 4/6，成对重叠也只有 6/15，整机构名单则每一对都重叠。`org` 的一致程度显示为 1000‰ 减去跨机构共享份额。可靠性 `high` 要求单位数不少于阈值两倍、至少 2 个机构各有两个或更多单位、跨机构与机构内的一致程度都不低于 980‰；没有声明用户身份的站点最高为 `medium`。
- 值感知的完整度（#259）：“别的机构没见过”用的证据完整度不再只看记录是否被截断。每条被截断的记录保留的是最小的 8 个指纹，所以它能证明“小于所保留最大指纹的值都已看全”（`proven_below`）；机构列表超过 8 条时，只要另一个机构的记录里这些值都在界以下，仍能学出。窗口内多条记录、多天取各自界的最小值；单位的证据超过 64 个指纹（`UNIT_FINGERPRINTS_MAX`）时被截断，只留最小的 64 个，单位标记为不完整，界为第 64 小（不小于它的值都不证明）；响应的值数达 `RESPONSE_VALUES_MAX`（2000）时，该记录什么也证明不了；不完整却无界的行按“什么也证明不了”处理（界为空串），旧数据也如此（迁移 0015 回填）。这个界只用于 `org`，`self` 的完整度规则不变。机构列表整页超过 8 条时每个单位只留最小的 8 个，两个机构合计达不到 `uses`，所以靶场的机构列表分页（每页 7 条）；这是截断模型的限制。
- 介于两者之间的情况（如科室、团队名单）：规则不判断，不提议。
- 可靠性：单位数不少于阈值的两倍且一致程度不低于 980‰（`admin` 为被拒绝单位数不少于阈值的两倍；`public` 另可凭单用户值的单位数达到 `high`，见上）为 `high`；满足阈值但未达到这些条件为 `medium`；`low` 不提议。
- `accepts_public`：只看会话的投票（一个会话在一天内计一票）。在有身份的站点上，显示管理员角色的会话的票不计；被拦截的会话的票不计，档位未知的位置不计。在有身份的站点上，单位是用户：同一用户的多个会话只算一个单位，没有用户标识的票按会话计。没有身份的站点上单位是会话，管理员的票照计，可靠性降一档。一票的来源分四种：来源里有非 `public` 档位的，是非公共票；没有这样的来源、但有一个等待类别确认的响应位置（7.9.21 的类别提议，尚未确认）的，是待定票；有档位的来源全是 `public`、且没有待定来源的，是公共票；其余（来源没有档位，也没有待定来源）不计。响应位置的档位取配置里的档位；配置里没有的，取本次学习给出、尚未被驳回的档位提议（LQ-8：学习先判档位，再判接受公共来源）。已判定票包括待定票。结论按最坏情况给：待定票全当公共票时，公共票加待定票占已判定票的 10‰ 以下为 `false`；待定票全当非公共票时，公共票占已判定票的 200‰ 以上为 `true`；之间不提议。`high` 的余量同样按最坏情况算：`false` 时公共票加待定票不超过 5‰，`true` 时公共票不低于 400‰。没有待定票时结果与之前相同。有身份的站点才可能达到 `high`（LQ-4b 之前，票一律按会话计、管理员的票也计入，可靠性最高为 `medium`）。

判定侧的约定（W4，已实现，规则与核验见 [7.4.7](#747-档位在判定中的使用)）：常规情况下只有 `reliability` 为 `high` 的 `tier` 与 `accepts_public` 参与收紧；没有声明用户身份的站点上，`DELETE` 与 `PUT` 从 `medium` 起参与收紧。收紧条件是：目标值的全部来源位置都是 `public` 且可靠性达到当前请求的收紧门槛，并且请求位置的 `accepts_public` 为 `false` 且可靠性达到同一门槛。缺少任一判断、可靠性不足、或条目被暂停时，该位置不收紧。

提议与确认（请求位置的 `accepts_public`，已实现）：

- 提议存放在表 `object_judgements`（迁移 0009，每个站点的每个请求位置一行），只由控制面写入；删除站点时同一事务删除（`forget_site`）。
- 每次学习在站点配置的当前版本上，对声明且未暂停的请求位置各判断一次。规则给出判断，且条目还没有同样的 `accepts_public` 与 `reliability` 时写一条提议；规则不给判断，或条目已带同样的判断时撤回提议。不再被配置声明的位置，它的行被删去。写入带站点的代际（创建时间），站点被删除后，尚在进行的学习不写任何东西。
- 管理员驳回一条提议后，同一个值不会再次提议；规则转到另一个值时，提议重新出现。
- 确认（`POST …/judgement/confirm`）：请求体必须与当前提议一致，否则 409 `JUDGEMENT_CHANGED`。通过后判断写入条目，站点保存为一个新版本（变更类别 `update`，备注写明是确认），提议被清除。条目已带同样的判断时只清除提议，不写版本。
- 列表（`GET …/objects`）的 `judgements` 只列出未驳回、且与条目现有判断不同的提议。

提议与确认（响应位置的 `tier`，已实现）：

- 证据存放在表 `object_response_evidence`（迁移 0015 增加 `org_label`：该行单位的机构，同一天内变化记为空串；`proven_below`：值感知完整度的界，空表示全部已证明，空串表示什么也没证明），只由控制面写入。每个站点、响应位置、单位和 UTC 日一行，记该单位当天在该位置见到的指纹（每条记录至多保留 8 个最小的，一天至多 64 个），以及 `complete` 标记：某条记录因只留了最小的 8 个而可能漏掉值时为 `false`。同一表还记管理员单位（`admin`）、被拒绝的非管理员单位（`refused`，按路由记）和记录只留了部分位置的单位（`capped`）。功能证据（[7.9.19](#7919-功能的学习证据与管理档提议)）也记在这张表里，四类为 `function`、`function_anon`、`function_admin`、`function_refused`，它们的 `slot` 是功能键（`METHOD 模板`），不是响应位置。超过 7 天学习窗口的行每次学习删除；站点被删除时同一事务删除（`forget_site`）。
- 每次学习在站点配置的当前版本上，对声明、未暂停、不是身份且不是请求位置的响应位置各判断一次（`judge_tiers`）。规则给出档位，且条目还没有同样的 `tier` 与 `reliability` 时写一条提议；规则不给判断，或条目已带同样的判断时撤回提议。不再被声明的位置，它的行被删去。写入带站点代际，与接受公共来源的提议相同。
- 驳回后，同一档位不再提议，哪怕可靠性变了；规则转到另一档位时，提议重新出现；规则转到条目已有的档位时，驳回失效。
- 确认：请求体 `{"tier", "reliability"}` 必须与当前提议一致，否则 409 `JUDGEMENT_CHANGED`。通过后 `tier` 与 `reliability` 作为站点配置的一个新版本写入（备注说明是确认），提议被清除。条目已带同样的判断时只清除提议，不写版本。
- 身份位置没有档位，对它确认或驳回返回 409 `SLOT_NOT_JUDGED`。
- 列表（`GET …/objects`）的 `judgements` 同时列出两种提议。档位提议的行带 `tier`、`units`（判断计入的单位数）、`seen_values`（其中的不同值数）和 `agreement_per_mille`（与档位一致的份额），不带 `accepts_public`、`votes` 与 `sessions`。
- 管理档（`tier: admin`）的提议，`units`、`seen_values` 与 `agreement_per_mille` 都为 0（普通单位没有拿到数据，见上面的学习规则），它的依据是管理员单位和被拒绝的普通单位。控制台对它不显示这三个数字，只写一句“只有管理员拿到了数据，其他用户被拒绝”（LQ-7）。
- 列表的 `identified` 说明站点是否声明了用户身份。没有身份时，非 `DELETE`/`PUT` 位置上不接受公共来源（`accepts_public` 为假）且可靠性为中的提议和判断（条目带 `accepts_public`）在控制台上多一句说明：这一条不会自动收紧，需要收紧时请声明用户身份的位置，或手动把这个请求位置设为不接受公共来源。`DELETE`、`PUT` 在无身份站点上可靠性为中时已由判定器收紧并交 Jev，不再附带这句说明；接受公共来源的不加，它本来就不是收紧；可靠性为高的也不加，判定器对高会收紧（LQ-7 与 #261）。

1% 到 20% 的份额（LQ-9，迁移 0013）。只有不管待定的票怎么定，规则都不给结论的位置才列出：公共票占比超过 10‰，并且公共票加待定票占比低于 200‰（见上面的规则）。这样的位置保持配置里的样子，学习不提议，也不收紧。仍有待定票可能改变结论的位置不列，例如全部票都在等来源的类别确认：类别确认之后，它会得到结论，或落进这一栏。学习把这个份额写进 `object_public_shares`，每个请求位置一行：公共份额、待定份额、票数、会话数和最后一天。同一次学习里不再落在这个区间的位置，或配置已经带着接受公共来源的位置，它的行会被撤下。对象表的列表在 `public_shares` 里列出仍在生效、没有接受公共来源设定的请求位置。控制台在“判断提议”卡片下方的“规则不下结论”一栏写明份额（例如“使用里 11% 取自待确认类别的来源”），只读，不带确认或驳回按钮。管理员在对象表里打开这个位置，设为“不接受公共来源”（可靠性为高时判定器才会收紧），或保留现状；设定之后这一行不再显示。份额与学习的其他计数用同一套票，不影响判定，也不改学到的配置。被删除的站点，这张表的行随站点一起删除（`object_learning_store::forget_site`）。

规则的限制（本次实现）：

- 已经确认的接受公共来源的结论不回头重判：来源位置的档位之后变了，结论不变。重判需要新的提议种类和界面，等真实站点上出现再做（LQ-8 不做）。
- 公共档的份额按值计数。一个用户自己创建很多只有自己见过的对象再去搜索，就能把份额压到 900‰ 以下，公共档整个提议不出来。这是另一种污染，LQ-8 不处理，由有效性度量的抗污染段以后加一种攻击会话来量。
- 接受公共来源的票里，从公共来源拿到的值占 1% 到 20%（超过 10‰、不足 200‰）时，规则不下结论，这个位置不收紧。此前首轮学习在来源档位确认之前判断，会漏掉这些票而给出“不接受”；现在它们计入，学到的“不接受”不再出现。在被搜索结果污染的映射上，删除这类请求位置搜到的值仍照常快速放行（LQ-8 的 8.4 残留）；LQ-9 不改判定，只把份额告诉管理员，见下文“1% 到 20% 的份额”。
- 观察期里搜索后打开的对象，可能让 `self` 学不到：某个值被两个以上用户见到，就不再算作 `self`。这条规则不变（LQ-8 不改它）。
- `org` 由规则判断（见上），学习代理首期不为档位提问；介于两者之间的情况不提议。
- 换机构后的失效（R2）：判定里 `tier: org` 的来源只在值被展示时的机构与当前会话的机构一致时才证明会话见过该值；两者不同（会话不换凭证就换了机构）时该来源不再证明，请求交 Jev，也不走放行缓存（缓存键含机构）。任一方没有机构身份时按旧行为。提议被驳回后，只有证据值数翻倍（`dismissed_values`，迁移 0015）才再次提议同一档位。
- 一个值只有在其他每个单位的记录都完整保留了该位置的值时，才计入 `self`。所以只要该位置窗口内有单位的记录被截断，别的单位的单值就都不计，`self` 不会被提议，直到截断的记录滚出窗口。
- 一条响应的位置数达到 16 个时只留了前 16 个，该单位当天在所有位置都记为不完整。一个被拒绝的单位只在它的请求带着一个已知位置的值时计入，路由取自那个值的位置。
- 请求位置的 `accepts_public` 在没有身份的站点上仍按会话计票，管理员的票也计入。有身份的站点按用户计数，并剔除显示管理员角色的会话的票（LQ-4b；票的用户标识和管理员角色存在 `object_evidence` 的两列里，迁移 0012，旧票为空和否，不回填）。同一会话同一天的多张票只留一张，用户标识和管理员标记取自留下的那一张，与响应位置 `from` 的取法相同（留先写入的那张，后来的同键票不写入）。所以会话当天先投票、后显示身份的，那张票按会话计，不算管理员。管理员的剔除按会话算：窗口内只要留下的票里有一张带管理员标记，该会话的票就整体不计。
- 判定侧（W4，见 [7.4.7](#747-档位在判定中的使用)）只用可靠性为 `high` 的档位收紧；控制台的档位界面（W5）见 [06.4.10](06-console-ui.md#6410-站点详情--对象表)：对象表显示并编辑身份、归属、接受公共来源与可靠性，并列出待确认的提议。

实现状态：字段名与取值已定稿，字段校验与纯函数已实现（W3）；判定侧的收紧与核验已实现（W4，见 [7.4.7](#747-档位在判定中的使用)）；请求位置与响应位置的提议、确认与驳回均已实现。依赖的身份位置（W1）与响应指纹（W2）已合入。控制台界面（W5）已实现：对象表的显示与编辑、判断提议的确认与驳回、请求详情的身份与“尝试越权”标记，以及就绪检查的尝试计数。保存对象表时，同一位置两边都改动过的逐项合并：草稿改过的部分（类别、来源、暂停或判断）取草稿的版本，其余取新版本的（见 06.4.10）。

#### 大机构弃权与分页的运维做法

- 同一单位在同一位置上见到的不同值超过 64 个（`UNIT_FINGERPRINTS_MAX`）时，它的证据被截断并标记为不完整。机构里只要有一个这样的单位，该机构在这个位置就弃权：学习不提议 `org`，不报错；该位置不带 `org` 档位，判定不会因机构隔离收紧，这是放过的方向，不是保守的方向。
- 列表每页不超过 7 条。每条记录至多保留 8 个指纹（`FINGERPRINTS_PER_SLOT_MAX`），满 8 个即标记为不完整，同样让该机构弃权。靶场的机构列表按每页 7 条分页（`tests/security-lab/clinic_origin.py` 的 `LIST_LIMIT`）。
- 需要时，管理员可在该位置手工声明 `tier: "org"`，同时配齐 `reliability: "high"`（判定在常规情况下只对可靠性为 `high` 的判断收紧，见 [7.4.7](#747-档位在判定中的使用)），并保证站点有未暂停的 `identity: org` 位置（见 [7.9.15](#7915-对象表的身份位置w1)）。手工声明不经学习核验，是否按机构隔离由管理员负责。

### 7.9.17 属性越权告警（W6）

身份位置（[7.9.15](#7915-对象表的身份位置w1)）说明了会话的用户之后，网关能发现一类比对象越权更细的问题：响应里有一个**不属于本会话的用户类对象**，同时带着它的手机号、邮箱或身份证号。典型的是评论作者的资料。这种情况只记一条告警，请求照常放行，字段不遮挡。

判定在 `xshield-judge` 的 `exposure` 模块里，`observe` 对每个成功的 JSON 响应执行。规则如下，不新增任何配置：

- **用户类**：站点里声明了身份位置（`identity: user`）的条目的类别。身份位置说明它携带的是会话的用户，所以它的类别就是用户类。暂停的条目不算。
- **不属于本会话**：用户类位置的取值，其键控哈希（与 `identity.user` 同域）不同于会话的用户标签。会话还没有见过身份时，没有任何取值算不属于本会话，所以没有身份的站点和会话不告警。
- **敏感属性**：响应里的值满足下列任一条。按字段名：字段名拆成词（驼峰和分隔符都拆）后含 `phone`、`mobile`、`telephone`、`tel`、`cellphone`、`mobilephone`、`shouji`，或含 `email`、`mail`，或含 `idcard`、`identitycard`、`citizenid`、`nationalid`、`sfz`、`shenfenzheng`，或含 `id` 或 `identity` 且同时含 `card`、`no`、`number`；字段名含“手机”“邮箱”“邮件”“身份证”也算。按值的格式：11 位数字、以 `1` 开头且第二位为 `3`～`9`（手机号）；只有一个 `@`、域名末段至少两个字母的邮箱；18 位、末位校验码符合 ISO 7064 mod 11-2、出生日期在 1900 至 2099 年之间的身份证号。空白值不算。
- **告警条件**：同一个响应里，用户类位置有不属于本会话的取值，并且有敏感属性。每个响应至多一条。

记录（`trace.response.exposure`，见 7.4.3）只写位置和类别，不写值，也不写身份的原文。`users` 为用户类位置，`attributes` 为敏感属性的位置、类别和识别方式。两个列表都按字典序排列，分别至多 4 个和 8 个，超出时 `truncated` 为真。

边界：

- 只告警。判定、放行与拦截、响应的转发都不变；`response.exposure` 不进入 `state`，也不影响学习。
- 告警说的是“同一个响应里同时有这两类内容”，不判断敏感属性属于哪一个对象。字段遮挡和拦截要等有数据再定，因为改响应体比拦请求风险大。
- 请求里自己发出的值（回声）不排除。
- 控制台的请求详情在学习步骤里显示“疑似属性越权，仅告警未拦截”，只列出类别，不显示值。

### 7.9.18 功能表

功能表是站点配置 `objects` 下的 `functions` 列表（[03.2](03-admin-config-audit.md#32-站点配置)）。对象表的位置说的是“某个接口里的某个值是哪一类对象”，装不下“这个接口本身归谁用”，所以功能单独成表。本节定义格式、校验、查找规则，以及功能表在判定中的使用（见下文“在判定中的使用”）。功能表的学习基线见 7.9.19，确认与修改的接口见 7.9.20。

格式：

```yaml
objects:
  functions:
    - key: POST /api/admin/export
      source: rule
      tier: admin
      reliability: high
    - key: "GET /api/patients/{id}"
      source: admin
```

| 字段 | 必填 | 取值 |
|---|---|---|
| `key` | 是 | `方法 路由模板`，中间一个空格 |
| `source` | 是 | `admin`、`rule`、`agent`，与位置条目相同 |
| `tier` | 否 | 只接受 `admin`。省略表示对所有会话开放，条目只说明“站点有这个功能” |
| `reliability` | 否 | `low`、`medium`、`high`，只能与 `tier` 同在。省略按 `low` 算 |

功能条目没有 `paused`。目前没有对功能的自动暂停：想停用一个管理功能，删掉 `tier` 即可，条目仍是已知功能。有了自动暂停的需求再加。`functions` 省略或为空时不写出这个键，现有站点的配置逐字不变。最多 2,048 条，与位置相同。

**键的校验**。拒绝时 `reason` 为 `key_invalid`，位置是 `objects.functions[n]`。键必须是判定能产生的拼写，全部满足才接受：

1. 恰好两段，用一个空格分开；整个键不超过 256 字节。
2. 方法是 3 到 7 个大写 ASCII 字母，且不是 `HEAD` 或 `OPTIONS`。这两个方法在查找时另有规则，写成条目永远匹配不上。
3. 模板以 `/` 开头，不含 `?`、`#`、控制字符和 `;`，并且是规范拼写（与位置键相同，见 [7.4.7](#747-档位在判定中的使用)）。
4. 模板中纯数字或 UUID 的段必须写成 `{id}`。
5. 含 `{` 或 `}` 的段只能恰好是 `{id}` 或 `{name}`。写成 `{userId}`、`{NAME}` 的会被拒绝，免得管理员以为它是占位符。

其他校验：超过 2,048 条为 `too_many`；忽略模板字母大小写后两条键相同为 `duplicate_key`（位置是后一条）；`tier` 为 `self`、`org`、`public` 等非 `admin` 的档位为 `function_tier_unsupported`；有 `reliability` 没有 `tier` 为 `reliability_without_judgement`。`tier` 写成完全不认识的字样（如 `everyone`）时，与位置条目相同，整个 `objects` 段按段解析失败处理。条目里有不认识的字段（如 `paused`）时也是段解析失败。错误信息不回显配置值。

**查找**。`ObjectMap` 的三个方法（`function_of`、`admin_only`、`knows_function`）接收方法和请求的路由模板，即 `position_template(逻辑路径)` 的结果（判定里对应 `route_template`），方法内部不再规范化：

- **段的比较**。条目模板和请求模板按 `/` 分段，段数必须相同。请求段先去掉第一个 `;` 及之后的部分；去掉之后为空的段记为“空段”。条目的段有三种：
  - `{id}` 覆盖一个值：不是空段，且不是纯路由词的段。纯路由词是 1 到 32 字节、每个字节都是 ASCII 字母或 `.`、`_`、`~`、`-` 的段（实现里是 `is_plain_word`）。带数字的、超过 32 字节的、含其他字节的（保留下来的百分号转义、`@`、`:`）都不是纯路由词，都算值。请求段恰好是 `{name}` 时，`{id}` 不覆盖它；请求段恰好是 `{id}` 时，两个占位符都覆盖它。
  - `{name}` 覆盖任意一个不是空段的段，纯路由词也算。
  - 其他段与请求段做忽略 ASCII 大小写的比较，空段不匹配任何字面段。逐字相等（或忽略大小写相等）的段数记为字面段数。
  
  效果（条目只有 `GET /api/patients/{id}`）：

  | 请求 | 结果 |
  |---|---|
  | `/api/patients/7005`、`/api/patients/PT-7004`、UUID | 已知 |
  | `/api/patients/export-all` | 未知 |
  | `/api/patients/export-all;1`（矩阵参数里带数字） | 未知（先去掉 `;` 部分再判断） |
  | `/api/patients/;x`（去掉后为空） | 未知 |
  | `/api/patients/alice` | 未知。站点的编号是纯字母名字时，条目要写成 `GET /api/patients/{name}` |

  位置条目的比较（`template_covers`）不改：位置的 `{id}` 仍覆盖任意一个非空段，因为它只负责给值找位置，slug 编号仍要被它管到。`knows_function` 里的位置覆盖（下文）用的是功能的比较，所以同一路由上的位置也不让 `export-all` 算已知。位置键里的 `{name}` 不参与覆盖，它不让任何路由算已知，和引入这个占位符之前一样；位置只认 `{id}`。
- **为什么忽略大小写和 `;` 参数**。源站如果不分大小写（IIS、部分框架）或会剥掉 `;` 参数（Java 系），`/API/Admin/export` 与 `/api/admin;x/export` 到的是同一个功能，条目必须照样管住。源站如果区分，这些写法本来就是 404，多管一下没有代价。
- **`function_of`**。在方法相同、覆盖请求的条目中取第一名：字面段数多的优先；一样多时，`{id}` 段多的优先（`{id}` 比 `{name}` 窄，所以 `GET /a/{id}` 与 `GET /a/{name}` 并存时，`/a/123` 取前者，`/a/alice` 取后者）；再一样时，档位为 `admin` 且可靠性为 `high` 的优先，取更严的；最后是书写顺序靠前的优先。
- **管理档条目按同样的规则覆盖**。`PUT /api/users/{id}`（管理档）不再把 `PUT /api/users/me` 当成越权尝试：`me` 是纯路由词，`{id}` 不覆盖它，它不是这个管理功能。`PUT /api/users/7005` 仍是管理功能。这是有意的：如果站点真有一个纯字母名字的用户，它的条目写成 `PUT /api/users/{name}`。
- **`HEAD` 和 `OPTIONS`**。`HEAD` 按 `GET` 查。`OPTIONS` 是预检，不带凭证，不会命中管理档条目：`function_of` 返回空，`admin_only` 为假。对 `OPTIONS` 判断未知时，只要这条路由在任一方法下已知（功能表里有覆盖它的条目，或对象表里有声明过位置的同一路由），就算已知。
- **`admin_only`**。`function_of` 的结果是 `admin` 档且可靠性为 `high`。可靠性不是 `high` 的条目不收紧，与位置条目的规矩相同。
- **`knows_function`**。功能表有条目覆盖请求，或者对象表里有位置（暂停与否都算）的方法与请求方法相同（`HEAD` 按 `GET`）且模板覆盖请求，即为已知。位置声明过的接口，它的功能自动算已知，不必在功能表里重复登记。
- **性能**。校验时把键按方法和段数分组，并把模板预先切分成段（每个请求只切分一次）。查找只看同方法、同段数的组，不扫全表，也不对每个键重新切分。对象表追加位置时同步更新这个索引。

**开关 `objects.ask_unknown_functions`**。布尔，默认 `false`。为假时不写出这个键，现有站点的配置逐字不变。为真时，判定把功能表里没有的功能也送 Jev 判定（见下文“在判定中的使用”）。开关与 `functions` 并列，放在 `objects` 下，不放进 `learning`：它是判定的设置，不是学习的设置。

- 不是布尔值：整段 `objects` 按解析失败处理，与其他字段的类型错误相同。
- 功能表为空（省略，或为 `[]`）而开关为真：拒绝，位置是 `objects.ask_unknown_functions`，`reason` 为 `ask_without_functions`。空表没有基线，开关会把所有请求都送 Jev。界面在本地给出同样的说明，保存前就能看到。
- 开关为真时，功能表每条条目的校验不变。

**在判定中的使用**。功能表只在“接管判定”的站点上起作用：站点的功能表里有至少一条 `tier: admin`、`reliability: high` 的条目，或者开关为真。否则请求的处理与没有功能表时逐字相同，连路由模板都不计算。

- **请求的功能**。传输方法转大写，加一个空格，加逻辑路径的路由模板（会话凭证已脱敏）。规范拼写里还有 `%2F` 或 `%5C` 时，再取一个模板：把它们换成 `/` 之后的模板。两个模板不同就都查，所以 `/api/admin%2Fexport` 和 `/api/x/..%2Fadmin/export` 都能找到 `POST /api/admin/export` 的条目。这是为了源站或其前面的代理先解码再路由的情况。双重编码（`%252F`）不解码查找，见下面的局限。
- **方法覆盖**。请求头 `X-HTTP-Method-Override`、`X-HTTP-Method`、`X-Method-Override` 的每一次取值，以及请求值 `query._method`、`body._method`，去掉首尾空白并转大写后，是 3 到 7 个 ASCII 字母的才算；去重，去掉与传输方法相同的。覆盖不看传输方法是不是 `POST`。同一个头出现多次时，每个取值都算。请求值里的 `_method` 不论排在第几个值之后、也不论在 multipart 的哪个字段里，都按读到的方法计：请求值不设上限（见 [01 1.3](01-request-flow.md)）。没有读成带名字的字段的请求体字节，按下面的规则判定：没有类型、不像表单也不是 JSON 的请求体（如带分号的）按文字读；`text/plain` 等非结构化类型按文字读；能解析成 JSON 而类型不是 JSON 的请求体（表单类型，或没有类型）按 JSON 读，同时也按它的类型读；multipart 里没有字段名的部分按文字读。这些字节经过一遍宽松的百分号解码后含 `_method` 时，源站可能把其中的字段当作方法读取，而网关读不到它：这时按下面「管理档命中」的兜底判定。读成带名字的 `_method` 字段的（表单、形状像表单的无类型请求体、带字段名的 multipart 部分，以及 RFC 2231 `name*=` 还原出的名字），按读到的值判定，不走兜底。
- **大小写与 `HEAD`、`OPTIONS`**。传输方法先转大写再查，条目的方法都是大写。`HEAD` 按 `GET` 查；`OPTIONS` 不会命中管理档条目（见上）。
- **管理档命中**。按顺序试传输方法，再试每个覆盖方法，每种方法配每个模板；第一个命中的管理档条目即为命中。`reliability` 不是 `high` 的管理档条目不收紧，与位置条目相同。兜底：没有读成带名字的 `_method` 字段、且按文字读或按 JSON 读（类型不是 JSON）的请求体，经一遍解码后含 `_method`，而传输方法和读到的覆盖都没有命中时，把功能表里出现过的每个方法（按功能表的顺序去重，去掉已经试过的）各配每个模板再试一遍，第一个命中的即为命中。管理员会话不受影响，`attempt` 仍不出现。
- **尝试越权**：命中，且会话不是管理员。管理员会话命中时照常判定，`trace.function` 里记下档位，但没有 `attempt`。
- **未知功能**：会话不是管理员，开关为真，且传输方法与第一条模板在基线里没有对应的功能。管理员会话不判未知功能：表里没有列出的管理接口，按值判定（没有值的请求快速放行），`trace.function` 为空。基线是功能表的条目，加上对象表里声明过位置的接口（暂停与否都算）。模板不能化为规范拼写的请求也算未知。未知只看传输方法和第一条模板：覆盖方法与解码后的模板不在基线里，不据此判未知。

| 情况 | 快速放行 | 读放行缓存 | 写放行缓存 | `state` 的 `request.function` | `trace.function` |
|---|---|---|---|---|---|
| 尝试越权 | 不 | 不 | 不 | `{"tier":"admin","attempt":"over_privilege"}` | 有 |
| 未知功能（不是尝试越权） | 不 | 可以 | 可以 | `{"known":false}` | 有 |
| 尝试越权，同时未知 | 不 | 不 | 不 | `{"tier":"admin","attempt":"over_privilege","known":false}` | 有 |
| 管理员会话命中管理档条目 | 与没有功能表时相同 | 相同 | 相同 | 没有 | 有（没有 `attempt`） |
| 其他 | 相同 | 相同 | 相同 | 没有 | 没有 |

- **尝试越权即使请求值全部核验过，也不快速放行**。值照常进入 `state`，带 `verified: true`。网关不自己拒绝尝试越权，交 Jev 并要求 DENY（指令的说明见 [02 2.2](02-jev.md)）。
- **放行缓存**。`remember_allow` 遇到尝试越权直接返回：即使模型没有照指令答 DENY，这个放行也不被缓存。未知功能被 Jev 放行后可以走缓存，否则一个不在基线里的轮询接口会把会话的调用额度用完。缓存键已含对象表的摘要和管理员标志，改表或换开关会让旧缓存失效，不需要改键。
- **不受管的请求**。`bypass` 的路径最先返回，功能表管不到它。缺少业务凭证、入口、静态依赖和有效访客操作依据的请求先得到 `no_session`（401），不调 Jev，不写 `trace.function`。
- **Jev 不可用**。尝试越权和未知功能按站点的 `on_jev_unavailable` 处理，不加新的分支。`allow` 的站点在 Jev 不可用期间会转发这些请求，与值的尝试越权一致。
- **观察模式**。尝试越权与未知功能在观察模式下记为 `would_block`，请求照常转发。建议先在观察模式下看 `trace.function`，确认管理功能和基线没有错配，再切到拦截。

**已知局限**（不在本版解决，写在这里）：

- 第 2 层只在声明了角色身份位置、且角色标签是 `admin` 的站点上有意义。没有任何会话被认作管理员的站点上，管理档条目会把真管理员也拦住。
- 管理员会话在身份响应到达之前（刚登录、网关重启后）调管理功能会被拦。
- 管理档条目落在入口上（比如把 `POST /login` 标成管理档）会拦住所有没有管理员身份的登录。控制台在后续改动里提示。
- `bypass` 里的路径不受功能表管。
- 未知与否只看传输方法；方法覆盖（包括上面的兜底）只在覆盖后的方法命中管理档条目时起作用。
- 兜底先把请求体字节宽松地做一遍百分号解码（只解码一遍，解不了的原样保留，`+` 不处理），再找 `_method`，所以字段名的任一字母写成 `%XX`（如带分号的 `note=x;%5Fm%65thod=DELETE`）也算。`%255Fmethod` 解码一遍后是 `%5Fmethod`，不算。编码过的内容（base64，或 quoted-printable 的 `=5F`）在解码前不查找，这样的请求仍按读到的方法判定。
- 没有读成带名字的 `_method` 字段、按文字读或按 JSON 读（类型不是 JSON）的请求体里，只要解码后出现 `_method`，且同一路径在别的方法下有管理档条目，非管理员的这次请求就被当成尝试越权，交 Jev 时指令要求答 DENY。这是有意从严：只在正文里提到 `_method` 的普通请求，也可能被拦。
- 双重编码的斜杠（`%252F`）不解码查找。
- 第 3 层的判断质量取决于模型。名字普通的管理接口（如 `GET /api/Users`）模型认不出来，那要靠第 2 层的条目。
- `on_jev_unavailable: allow` 的站点在 Jev 不可用期间会转发尝试越权和未知功能的请求，与值的尝试越权一致。
- 管理员会话不判未知功能：管理员调用功能表里没有的接口时，只有按值的判定和第 2 层的管理档条目管着它，没有“未知功能送 Jev”这一道。
- 纯字母的编号不被 `{id}` 覆盖，要写成 `{name}`：站点的编号是字母名字（如 `/api/patients/alice`）却只登记了 `{id}` 时，打开开关后这些请求会去问 Jev。
### 7.9.19 功能的学习证据与管理档提议

功能级越权需要按“功能”统计：哪些功能在正常流量里被走过（以后作为基线候选），哪些功能只有管理员走过（管理档提议）。本节说明学习任务怎样记录这两类证据并提出提议。这一步**不改变任何判定，也不改站点配置**：提议写进库里，列表接口的 `judgements` 不列出它们；功能表接口（[7.9.20](#7920-功能表的读取确认与驳回)）读出它们，管理员在那里确认或驳回，控制台的“功能”标签读出它们（见 06.4.10）。

**功能键。** 功能键是 `方法 模板`，例如 `GET /api/patients/{id}`，规则如下（`function_key`、`function_template`）：

- 方法须是 3 至 7 个大写 ASCII 字母；`HEAD` 记作 `GET`；`OPTIONS`（预检）不算功能；整个键超过 256 字节的不记。
- 路径取逻辑路径（`COALESCE(logical_path, path)`），所以按请求头或请求体取接口名的站点，每个接口名是一个功能。
- 路径先按 RFC 3986 第 6.2.2 节规范化（与路径模板相同，见 `canonical_path`）。没有规范拼写的路径（相对路径、带查询串或控制字符、转义不完整）不算功能。
- 每段先去掉第一个 `;` 及之后的矩阵参数；去掉后为空的段使整条路径不算功能。
- 纯数字或 UUID 的段写成 `{id}`。超过 32 字节，或含 `[A-Za-z0-9._~-]` 之外字节（邮箱、`:`、`{`、保留下来的百分号转义等）的段也写成 `{id}`：这类段是令牌、邮箱或编码过的文字，不是路由词，也不应原样进入证据表。
- 其余段原样保留，不改大小写。

**证据。** 每条判定记录至多产生两个功能事实（`observe_functions`），两个只出现在管理员在入口上走过的请求上。“走过”指判定为放行（快速放行、缓存放行或 Jev 放行）且状态码在 200 至 399 之间。跳转也算走过：表单提交后的 302 是正常的。这与位置学习只认 2xx 不同，位置学习的 `answered_and_allowed` 没有改。“被拒绝”指 Jev 拒绝，或状态码为 401、403。绕过（`bypass`）的请求不产生事实。

| `kind` | `slot` | `unit` | 含义 |
|---|---|---|---|
| `function` | 功能键 | 普通单位 | 普通单位走过 |
| `function_anon` | 功能键 | `s:` 加会话标签，或 `a:` 加客户端地址 | 没有身份的访问者走过 |
| `function_admin` | 功能键 | 管理员单位 | 管理员走过 |
| `function_refused` | 功能键 | 普通单位 | 普通单位被拒绝 |

单位沿用位置学习的定义：站点声明了用户身份位置时是用户，否则是会话。没有身份的访问者有两种：用户身份站点上会话还没声明用户的请求；没有会话的请求，按客户端地址作单位。它单独记为一类，因为它不能证明有足够多的普通用户在活动，但基线需要它（登录页、登录提交这些功能只有它们在走）。

两条取舍写在 `observe_functions` 的文档注释里：

- 入口上走过的请求一律按普通使用记，不论是谁，所以入口永远不会被提议成管理档；入口上被拒绝的请求不产生事实。管理员在入口上的请求还多记一条管理员使用（`function_admin`），这个单位因此不计入全站普通单位数：只登录过的管理员不算普通用户的旁证。
- 用户身份站点上会话还没声明用户时，管理员的请求记为没有身份的访问者，也就是“有非管理员走过”。这是有意保守：判定那边同样把这种请求当作非管理员，管理员登录后头几个请求碰到的功能，不该被提议。

证据存放在表 `object_response_evidence` 里（与 [7.9.16](#7916-对象表的档位与可靠性w3) 的响应证据同一张表，迁移 0011 只放宽 `kind` 的约束）。每个站点、类型、功能、单位、UTC 日一行，写入带站点代际，超过 7 天窗口的行每次学习删除，站点被删除时同一事务清除。

**路径段合并。** 路径里不是数字也不是 UUID 的标识（`/products/PT-7004`、`/u/alice`、带哈希的静态文件名）每个取值都是一个不同的功能，永远攒不够单位。提议之前，学习把这样的段合并成 `{id}`（`merge_functions`，纯函数）：

1. **受保护的键**：站点 `routes` 里每条规则路径的主干（去掉结尾的 `/`）的段，与键开头的几段逐字相同时，键原样保留，既不被合并，也不算别人的兄弟。路由规则之下的段是接口名，每个名字都是一个功能；合并会把没人用过的接口名也变成已知。主干为空的规则（如 `/*`）会保护所有键，也就是这个站点不做合并。
2. 从第 0 段起逐段处理。同一方法、前面各段（已替换后的结果）相同的键成一组。组内每个不同取值（`{id}` 和 `{name}` 除外）是一个孩子，它的分量是带这个取值的键里单位数的最大值。分量小于 `objects.learning.thresholds.sessions` 的是轻量孩子。
3. 轻量孩子分两类，各算各的：不是纯路由词（7.9.18 的段比较）的达到 `MERGE_IDS_MIN`（10）个时，这些孩子在本段都换成 `{id}`；纯路由词的达到 `MERGE_WORDS_MIN`（50）个时，这些孩子都换成 `{name}`。同一段可以两类都有，它们在下一段是不同的前缀，各自成组。
4. 分量达到阈值的孩子不动：它自己就是一个站得住的功能（`/u/settings`、`/products/featured`）。

两个门槛不同，理由是：`/api/users`、`/api/orders` 这样的路由词也不含数字，一个小站点的接口可能还没攒够单位；如果 10 个就合并，会得到 `GET /api/{name}`，把 `/api/metrics` 也变成已知。50 个互不相同、都很少人用的纯字母兄弟段，基本只会是用户名、标签这类数据。两个门槛、`MERGE_IDS_MIN`、`MERGE_WORDS_MIN` 和 `FUNCTION_KEYS_MAX`（20 000，一次学习按单位数从多到少取的功能键数）都是代码常量，不做成配置。结果与输入的顺序无关。合并的结果只用来汇总证据和生成提议，最终进不进功能表仍由管理员确认。

**管理档提议。** 功能 `F` 被提议为管理档（`judge_function`），需要同时满足：

- 至少一个管理员单位用过它，并且没有任何普通单位用过它（`function` 与 `function_anon` 的单位数合计为零）；
- 有旁证说明“普通单位没用过”不是因为没有普通单位：`max(被拒绝的普通单位数, 全站普通单位数)` 不少于 `objects.learning.thresholds.sessions`。

全站普通单位数（`site_ordinary_units`）是窗口内走过任意功能的不同普通单位数，匿名访问者不计。窗口内有管理员走过（任意功能的 `function_admin` 行）的单位不计，不论它还走过别的功能。管理员在入口上的请求同时记为普通使用和管理员使用，所以只登录过的管理员也不计。仍计入的只剩一种：窗口里没有任何请求以已知的管理员身份走过（例如角色始终没有显示出来）的单位，它和普通用户分不出来，这一点接受。

可靠性用位置学习的同一套 `grade`：旁证不少于两倍 `sessions`、且管理员在两天以上用过它时为强证据；强证据在有用户身份的站点上为 `high`，否则为 `medium`。没有用户身份的站点各降一档，所以它最多得到 `medium`，与位置档位的规矩相同。

提议写进 `object_tier_judgements`，复用位置提议的表：`slot` 为功能键，`tier` 为 `admin`，`units` 为管理员单位数，`seen_values` 与 `agreement_per_mille` 为 0，`last_day` 为证据的最后一天。功能键恰有一个空格，位置键恰有两个，两类行靠这个区分：位置的 `retain` 只删位置键的行，功能的 `retain_functions` 只删功能键的行，两类互不清除。每次学习在站点的当前配置上重新判断：规则不再给出提议的功能，它未驳回的提议撤回；被驳回的保留，同一条不会再提。有证据的功能键超过 `FUNCTION_KEYS_MAX`（20 000 个，一次学习按单位数从多到少读这么多）时，这一轮整个不判断：不写提议，也不撤回任何提议，并在日志里记一行。合并后超过 `KEY_MAX`（256 字节）的键不提议。

列表接口（`GET …/objects`）的 `judgements` 只列位置提议：`judgement_bodies` 用 `declared_class_of` 过滤，功能键不是声明的位置，会被滤掉（有测试钉住）。学习的提议不与 `objects.functions` 去重：功能表接口（7.9.20）读配置里的功能，去掉已是同一档位、同一可靠性的条目。学习关闭（`auto_learn` 为假）的站点不记证据，也不出提议。

实现状态：证据、路径段合并和提议已实现；读取、确认和驳回的接口见 [7.9.20](#7920-功能表的读取确认与驳回)。控制台的“功能”标签显示它们（见 06.4.10）；判定不读取提议。

### 7.9.20 功能表的读取、确认与驳回

功能表页（见 06.4.10）背后的三个接口。它们挂在登录检查之内，未登录返回 401 `UNAUTHENTICATED`；写接口要求 `Content-Type: application/json`（7.9.1）。这三个接口自己不做判定：只读库和写配置，每次写入都要管理员确认。功能表怎样参与判定见 7.9.18。

**`GET /api/sites/{name}/objects/functions`** 读出功能表的当前状态：配置里的功能、学习窗口里的证据、没有进表的候选、管理档提议，以及最近一天没有学到的流量。响应示例（每类只列一行）：

```json
{
  "status": "ok",
  "window_days": 7,
  "threshold_units": 5,
  "identified": true,
  "ordinary_units": 37,
  "admin_units": 2,
  "functions": [
    {"key": "POST /api/admin/export", "source": "rule", "tier": "admin", "reliability": "high",
     "ordinary_units": 0, "admin_units": 2, "refused_units": 3, "last_seen": "2026-11-12T00:00:00.000Z", "on_entry": false}
  ],
  "candidates": [
    {"key": "GET /api/reports/{id}", "ordinary_units": 12, "admin_units": 1, "refused_units": 0,
     "last_seen": "2026-11-13T00:00:00.000Z", "requests_24h": 340, "suggested": true, "sensitive": false, "on_entry": false}
  ],
  "proposals": [
    {"key": "DELETE /api/users/{id}", "tier": "admin", "reliability": "medium",
     "admin_units": 2, "refused_units": 1, "last_seen": "2026-11-13T00:00:00.000Z", "in_table": true}
  ],
  "unlearned": {
    "requests": 57, "unkeyed_requests": 2, "complete": true,
    "top": [{"key": "GET /metrics", "requests": 40, "sample": "req_…"}]
  }
}
```

顶层字段：

| 字段 | 含义 |
|---|---|
| `status` | `ok`：窗口读完，候选和证据来自窗口。`over_limit`：窗口里的功能键超过 `FUNCTION_KEYS_MAX`（20,000 个），一次读不完。没有候选，功能的证据为 0、`last_seen` 为 null，提议照库里的列出，未学到的流量照常计算。`learning_off`：站点的 `objects.learning.auto_learn` 为假，没有学习，能读到的证据照实际给出。两者同时成立时给 `learning_off` |
| `window_days`、`threshold_units` | 学习窗口的天数（7）；候选达到建议所需的单位数，即 `objects.learning.thresholds.sessions` |
| `identified` | 站点是否声明了用户身份位置。为真时单位是用户，否则是会话 |
| `ordinary_units`、`admin_units` | 窗口内全站的普通单位数，以及使用过管理员功能的不同单位数。后者为 0 时，控制台会提示“没有任何会话被认作管理员” |

`functions` 是配置里的每个功能，按配置里的顺序。证据按**键逐字相等**从窗口里取，取不到就是 0 和 `null`。`tier`、`reliability` 没有时省略。`ordinary_units`、`admin_units`、`refused_units` 是窗口里的不同单位数。`last_seen` 是那一天零点的 RFC 3339 UTC 时间（毫秒精度，如 `2026-11-12T00:00:00.000Z`），与对象表的位置相同。`on_entry` 表示模板落在站点的某条入口上。

`candidates` 是窗口里有证据、配置不认识的功能：

- 只列合并后的键（见 7.9.19 的路径段合并）。对象表在同一路由上声明过位置的功能已算已知，不列。超过 256 字节的键不列。纯字母的段不被 `{id}` 条目算作已知（7.9.18 的段比较）：功能表里有 `GET /api/patients/{id}`、窗口里有 `GET /api/patients/export-all` 时，后者列为候选，且 `sensitive` 为真（`export` 在词表里）。
- `suggested`：普通单位数加管理员单位数不少于 `threshold_units`。控制台默认勾选的是 `suggested` 为真、`sensitive` 为假、且不是管理档提议的候选；提议的键只在它自己那一行确认，不另外加为已知功能。
- `sensitive`：模板转小写后含有下列任一词：`admin`、`manage`、`audit`、`metrics`、`actuator`、`server-status`、`debug`、`swagger`、`console`、`phpinfo`、`internal`、`config`、`backup`、`ftp`、`export`。这些多是运维或管理路径。它不改变 `suggested`，控制台也不默认勾选它，以此提醒管理员别把这类路径顺手勾进基线。
- `requests_24h`：最近 24 小时里，这个功能键上以 `fast_allow` 或 `cached_allow` 放行的请求数。
- 排序：普通单位数加管理员单位数从少到多，相同按键。少的排前面，让可疑的先被看到。

`proposals` 是学习给出的管理档提议：

- 去掉配置里已有同一个键、`tier: admin`、同样 `reliability` 的条目，按键排序。
- `refused_units` 是窗口里同一个键的被拒绝普通单位数。窗口里没有这个键的证据，或状态为 `over_limit` 时为 `null`。
- `in_table` 表示配置里有逐字相同的键。那条可能没有档位，或是另一种档位和可靠性。

`unlearned` 是最近一天没有学到的流量：

- 最近 24 小时以 `fast_allow` 或 `cached_allow` 放行、功能键既不被配置认识、也不在候选里的请求。这些多是源站没有成功应答的路径（404、被拒绝），所以学习没有把它们记为“走过”。打开“未知功能交 Jev”之后，它们会去 Jev。
- `requests` 是这类请求的总数。`top` 是请求数最多的 50 个键（同数按键），每个带一个示例请求 ID。
- `unkeyed_requests` 是算不出功能键的请求（如 `OPTIONS`，或不能规范化的路径）。它们不计入 `requests` 和 `top`。
- `complete` 为假表示分组超过一次读取的上限，数字是下限。
- 流量窗口是最近 24 小时，起点不早于站点的创建时间，同名旧站点留下的日志不计入。键取逻辑路径，并与候选使用同一个合并映射（`/products/PT-7004` 合并为 `{id}`）。

**`POST /api/sites/{name}/objects/functions/changes`** 把管理员的一批操作写成站点配置的一个新版本。请求体的四个列表都可省略，未知字段拒绝：

```json
{
  "add": ["GET /api/reports/{id}", "POST /api/reports"],
  "admin": [{"key": "DELETE /api/users/{id}", "reliability": "medium"}],
  "open": ["POST /api/admin/export"],
  "remove": ["GET /api/old"]
}
```

批次按 `remove`、`open`、`admin`、`add` 的顺序作用在功能表上：

| 列表 | 效果 | 不满足时 |
|---|---|---|
| `remove` | 删掉逐字相同的条目 | 没有这个条目：409 `FUNCTION_CHANGED`，`field` 如 `remove[0]` |
| `open` | 取消管理档：条目去掉 `tier` 和 `reliability`，`source` 改为 `admin`，保留为已知功能 | 没有这个条目，或它没有档位：409 `FUNCTION_CHANGED` |
| `admin` | 确认管理档提议：条目设为 `tier: admin`、该可靠性、`source: rule`，没有条目就追加 | 没有提议：404 `JUDGEMENT_NOT_FOUND`；可靠性与提议不同：409 `JUDGEMENT_CHANGED`；模板落在入口上：409 `FUNCTION_ON_ENTRY`（入口任何人都能走到，不能设为管理档） |
| `add` | 加入已知功能，不带档位。`source` 在这个键是当前窗口的候选时为 `rule`，否则为 `admin`；已有相同的键时不动 | 整体校验不过：400 `SITE_CONFIG_OBJECTS_INVALID`，`field` 如 `objects.functions[3]`，`reason` 为 `key_invalid` |

其他错误：

- 400 `INVALID_BODY`：请求体不是这个形状，四个列表全空，同一个键出现两次（跨列表也算；`field` 指第二次出现的位置，如 `add[1]`），或总条数超过 2,048。
- 400 `SITE_CONFIG_OBJECTS_INVALID`：新的功能表整体校验不过，包括键不合法和表超过 2,048 条。
- 404 `SITE_NOT_FOUND`；409 `VERSION_CONFLICT`（带 `current_version`），保存已让站点前进。

成功返回 204，并且：

- 一批只写一个版本，备注为“管理员确认了功能表的变更：新增 N，管理档 N，取消管理档 N，删除 N”，N 是各列表的条数。
- 新表与旧表相同时（例如 `add` 的键都已在表里）不写版本，返回 204，仍清理确认过的提议。
- 配置写入失败（404 或 409）时不清理任何提议。
- 写入之后，`admin` 里每一条对应的提议（同一个键、管理档、同一个可靠性）被清除。

`open` 之后，学习任务下一轮可能再次提议同一个功能（证据没有变）。这是预期的：它只是提议，管理员可以用下面的驳回接口压住它。

**`POST /api/sites/{name}/objects/functions/proposals/dismiss`** 请求体 `{"key": "DELETE /api/users/{id}"}`。键必须是功能键的形状（恰有一个空格），否则 400 `INVALID_BODY`，`field` 为 `key`。驳回成功返回 204，只记下驳回，不改功能表；这个功能没有提议时返回 404 `JUDGEMENT_NOT_FOUND`。驳回之后，规则在证据得出另一个结论之前不再提议它。位置的档位提议不能用这个接口驳回，要用 7.9.2 里位置的 `judgement/dismiss`。

候选没有驳回状态：没有地方存“这个候选不要”，不勾选即可。有需求再加。

### 7.9.21 响应位置的类别提议（LQ-4a）

请求位置的类别由它的值来自哪些已确认类别的响应位置提议（`propose`）。反方向原先没有：响应位置的类别只能来自冷启动的名字、学习代理或管理员手写，名字说不清的位置（如 `GET /api/search results[].id`）因此永远没有类别，也就没有档位。本节的提议与请求位置的规则对称，纯函数是 `xshield-core` 的 `propose_source`，控制面每次学习调用一次（`judge_sources`）。

规则（每次学习，在站点配置的当前版本上）：

- 判断的对象是窗口内有票、侧为响应、状态为待定或提议中、且配置没有声明类别的位置。窗口内同一个键也作为请求位置被使用的，归请求规则判断，这里不动。
- 位置的字段（最后一段，`results[].id` 的 `id`）必须像标识符（`is_id_like`）。页码、数量这类恰好相撞的数字不提议。
- 票是窗口内这个位置出现在其来源里的每次使用，记请求位置、会话、日期和同票的全部响应来源。同一会话同一天只算一票。请求位置有已确认类别的票计入该类别；请求位置没有类别的票只计入总数，与请求位置的规则一致，偏保守。同票里另有与请求位置同类的已声明来源时这张票不计入：那个来源能解释这个值，这个位置说明不了什么。同一会话同一天的票指向不同类别时，那一天只计入总数。
- 门槛是站点现有的学习门槛（`uses`、`sessions`）与九成份额，不加配置。达标时，票数和会话数按计入总数的票计算。
- 达标的写成提议：状态为提议中、来源为规则，进入现有的待确认列表，管理员确认后才写入站点配置，与其他提议相同。提议不改判定。不达标、证据滚出窗口，或位置已被配置声明的，已有的提议撤回。学习代理不参与这类位置，它的流程不动。
- 确认后，条目带着类别写入站点配置，下一轮起档位判断（7.9.16）覆盖该位置。
- 确认并经过一轮档位判断之后，公共档的响应证明会话见过它展示的值（7.4.7），除非请求位置明确不接受公共来源且可靠度达到收紧门槛（常规为 `high`；没有用户身份的站点上 `DELETE`/`PUT` 为 `medium`）。在 LQ-4a 落地时，学到的请求位置达不到 `high`（学到的接受公共来源最高为 `medium`），所以搜到的患者编号对这类请求（如 `DELETE /api/patients/{id}`）曾快速放行、不交 Jev。LQ-4b 在有身份的站点上把学到的接受公共来源提到 `high`（7.9.16），随后在没有用户身份的站点上把 `DELETE`/`PUT` 的收紧门槛放到 `medium`（#261）：这类删除与修改位置即使只学到 `medium`，搜到的值也不再快速放行，而是标记 `attempt: over_privilege` 交给 Jev 判定。无身份站点上的普通读请求（如 `GET`）及 `POST` 在 `medium` 下仍保持不收紧（见 7.4.7）。
- 驳回：存储层和驳回接口（7.9.2）的行为与请求位置一致（同一类别、证据翻倍才再次提议）。驳回后提议变为 `pending` 并带 `dismissed` 标记，不再留在待确认列表里。

实现状态：纯函数、窗口票的读取（`load_source_evidence`）、控制面提议（LQ-4a）与响应侧驳回接口均已实现。票带用户和管理员标记、有身份的站点上接受公共来源可达 `high` 已实现（LQ-4b，见 7.9.16）。

## 7.10 控制台前端架构

### 7.10.1 技术栈与依赖

沿用现有 `web/console`：React 19、TypeScript、Vite、TanStack Router、TanStack Query、antd 6、Biome、Playwright、`@axe-core/playwright`。新增：

| 依赖 | 用途 | 许可证 | 加载方式 |
|---|---|---|---|
| `yaml` | 配置的 YAML 与 JSON 互转、报错行列 | ISC | 随站点页面按路由加载（站点头部和历史也用它），不进首屏 |
| `@codemirror/state`、`@codemirror/view`、`@codemirror/lang-yaml`、`@codemirror/lang-json` | YAML/JSON 编辑器：行号、高亮、错误标记 | MIT | 进入配置编辑时懒加载 |

图表（堆叠柱、折线、直方图、概率条）用手写 SVG 组件，不引入图表库；JSON 树查看器自己实现（只渲染文本节点，见 7.10.6）。

### 7.10.2 目录结构

下面只列主要文件，2026-12-14 按 `web/console/src` 的实际文件更新；完整清单以代码为准。

```text
web/console/src/
  main.tsx
  api/        client.ts（fetch 封装、错误码）  types.ts（7.9 的类型）  queries.ts（查询键与 hooks）  query-client.ts
  app/        router.tsx  Shell.tsx  Sidebar.tsx  Topbar.tsx  CommandPalette.tsx  ShortcutHelp.tsx  keys.ts（键盘处理，见 6.3.4）
              LoginPage.tsx  LoginDialog.tsx  RangeDialog.tsx  RouteError.tsx  NotFoundPage.tsx  UserMenu.tsx  Lights.tsx
  features/
    overview/        OverviewPage.tsx  AttentionBell.tsx  AttentionSummary.tsx  SummaryTiles.tsx  TrendChart.tsx
                     SitesCard.tsx  RecentBlocks.tsx  attention-state.ts
    requests/        RequestsPage.tsx  RequestTable.tsx  FilterBar.tsx  PeekPanel.tsx  BatchLookupDialog.tsx
                     ExportDialog.tsx  live.ts  batch.ts  query.ts
    request-detail/  RequestDetailPage.tsx  DetailHead.tsx  Pipeline.tsx  ValuesTable.tsx  RelatedRail.tsx
                     JevInspector.tsx  JevViews.tsx  JevCards.tsx  RawPanel.tsx  SessionPanel.tsx  detail-model.ts
    jev/             JevPage.tsx  JevRequestList.tsx  JevHealthCard.tsx  JevHourly.tsx  JevHistogram.tsx
                     JevFilters.tsx  jev-model.ts
    sessions/        SessionsPage.tsx  SessionTimelinePage.tsx  SessionTable.tsx  SessionFilters.tsx
                     TimelineList.tsx  TimelineSpark.tsx  sessions-model.ts
    sites/           SitesPage.tsx  SiteDetailPage.tsx  SiteWizardPage.tsx  ConfigForm.tsx  YamlEditor.tsx
                     PatternListEditor.tsx  PatternTester.tsx  AdvancedParams.tsx  DiffView.tsx
                     ImpactPreview.tsx  InsightsTab.tsx  HistoryTab.tsx  ModeSwitchDialog.tsx
                     QuickRuleDialog.tsx  RollbackDialog.tsx  RoutesEditor.tsx  objects/
    system/          SystemPage.tsx  ImportPanel.tsx  ModelsPanel.tsx  ModelCard.tsx  ModelForm.tsx
                     StoragePanel.tsx  EdgesTable.tsx  AgentUsageTable.tsx  partitions.ts
  theme/      ThemeProvider.tsx  tokens.ts
  styles/     global.css
  ui/         Charts.tsx（StackedBars、Histogram、Sparkline、AnswerBar 等 SVG 组件）  Badges.tsx  JevAnswers.tsx
              JsonTree.tsx  RequestRef.tsx（含 CopyButton）  SourceChip.tsx  SafeText.tsx  Page.tsx
  lib/        vocab.ts（判定路径、结论、类型、失败码的文案与颜色）  patterns.ts（PathPattern 的 TS 移植）
              site-validate.ts（含 advanced）  format.ts  local-time.ts  time-range.ts  storage.ts（localStorage 容错封装）
              explain.ts  health.ts  align.ts（7.5.2）  filter-dsl.ts
```

### 7.10.3 路由与 URL 状态

筛选、标签页、视图模式都放在 URL 查询参数里（TanStack Router `validateSearch`，手写校验函数，不引入 zod），刷新、后退、复制链接都能还原。路由表见 [06.2](06-console-ui.md#62-信息架构)。全局范围（`site`、`range`，以及 `range=custom` 时的 `since`/`until`，见 [06.2.2](06-console-ui.md#622-路由)）也只放在 URL，不存 `localStorage`。读：地址里没有 `site` 就是全部站点，`since`/`until` 只在 `range=custom` 时读。带：页内链接、导航按钮、命令面板和快捷键跳到没有写明范围的地址时，把当前范围带过去（`keepScope`），目标自己写明的不改；顶栏切换站点用替换历史项，不新增。这样后退、前进回到的地址就是当时的范围，不会被内存里“上一次的选择”改写。

### 7.10.4 数据获取

| 数据 | 查询键 | 缓存策略 |
|---|---|---|
| 请求列表 | `['requests', filters]` | `staleTime` 10 s；实时模式每 2 s 用 `since_millis = 最新 at_millis − 60 s` 重新拉取，按 `request_id` 去重后插到顶部（7.9.3），10 分钟无操作自动停止 |
| 请求详情 | `['request', id]` | 记录不会再变，`staleTime: Infinity`；列表行悬停 150 ms 预取 |
| 计数、统计 | `['counts', filters]`、`['stats', …]` | 30 s |
| 网关与 Jev 状态 | `['status']` | 每 15 s 轮询 `/api/status`（顶栏状态灯、顶栏铃铛的“需要处理”）；`['system']`、`['jev-status']` 只在系统页、Jev 页读取 |
| 站点、版本 | `['site', name]`、`['versions', name]` | 保存后失效；站点详情页保存后每 1 s 轮询 `['site', name]`，直到 `rollout` 显示全部在线网关已加载新版本，最长 120 s；超过 30 s 仍未全部加载时显示过期警告（7.9.13）；快速规则对话框保存后同样每 1 s 轮询，最长 30 s，超时仍未加载时提示“网关 30 秒内没有加载，请到站点页查看状态” |
| 站点列表 | `['sites']` | `staleTime` 10 s，每 30 s 轮询（`web/console/src/api/queries.ts` 的 `useSites`，64–72 行） |
| 对象表 | `['objects', name]` | `staleTime` 30 s；`learning_run.running` 为真时每 3 s 轮询，否则不轮询（`queries.ts` 的 `useSiteObjects`，335–347 行） |
| 参数证据 | `['evidence', name]` | 60 s，只在打开“高级”分组（挂载 `AdvancedParams`）或快速规则对话框调整 Jev 超时、调用上限时请求 |
| 功能表 | `['objects', name, 'functions']` | 30 s；打开对象表时读取（`ObjectsTab` 挂载即调用，让“功能 N”的数字首屏就有），不轮询；确认、驳回后随 `['objects', name]` 一起失效 |
| 指令全文 | `['prompt', id]` | `Infinity` |

不使用 SSE 或 WebSocket。

### 7.10.5 共享词汇与解释

- `web/console/src/lib/vocab.ts` 是判定路径、结论、值类型、失败码、建议类型、判定参数的唯一定义处：中文名、简称、颜色令牌、图标、一句话说明。所有组件从这里取，不在组件里写死文案。
- `web/console/src/lib/explain.ts` 根据记录生成一句话结论（[06.4.4](06-console-ui.md#644-请求详情)），纯函数、有单元测试；不调用模型。

### 7.10.6 安全渲染

判定日志里到处是攻击载荷（`<script>`、`' OR 1=1--`、模板注入），控制台本身不能被它们攻击：

- 禁止 `dangerouslySetInnerHTML`；JSON 树、原文视图、差异视图都只生成文本节点。
- 链接只由校验过格式的 ID 拼出（`req_` + 32 位十六进制、16 位十六进制会话标签、站点名规则）；记录里的路径、Host、值从不作为链接地址。
- 搜索高亮在文本节点上切分，不拼 HTML。
- 控制面给控制台的响应加 `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'`（antd 的运行时样式需要 `unsafe-inline`），以及 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。
- 导出 CSV 防公式注入（7.9.9）。

### 7.10.7 性能预算

- 首屏 JS（gzip）目标不超过 400 KiB（规划中：构建和 CI 还没有检查这个预算）；除登录页外，每个页面随路由加载（`lazyRouteComponent`），编辑器、YAML、图表因此都不进首屏。
- 请求列表直接渲染表格行，不做虚拟滚动：一次最多保留 2000 行，到上限时提示“缩小时间范围或增加条件”。行高固定、单元格只有文字，2000 行的渲染不需要窗口化，也省得为此引入依赖并处理键盘选中行的滚动定位。
- 服务端（目标；规划中：尚未有性能测试）：24 小时窗、带站点条件的列表首页 300 ms 内；按 ID 打开详情 100 ms 内（单分区索引查找）。

### 7.10.8 测试

- `web/console/tests/authorization.test.ts` 覆盖入口匹配与重叠、请求位置和来源、流程图、配置往返与冲突、候选筛选、授权追溯、分位数和报告校验。`authorization.spec.ts` 通过模拟控制面验证迁移确认、表单与 YAML 保存、候选确认、原因筛选、响应拒绝详情和离线评分导入。`sites-routes.spec.ts` 按完整顺序检查配置分组。网关实测和授权评分按 [4.7](04-deployment-testing.md#47-独立权限真值评估) 单独执行。
- 单元（`node --test`）：`filter-dsl.ts` 解析与序列化往返；`explain.ts` 覆盖各判定路径（`web/console/tests/explain.test.ts` 11 个用例）；`JEV_TIMEOUT`、`JEV_CALL_LIMIT` 的说明有单元测试（`web/console/tests/explain-align.test.ts` 的 :138、:150 行，用例从 :92 行起）；其余失败码（如 `JEV_TRANSPORT`、`JEV_STATE_TOO_LARGE`，单元测试里没有）的说明规划中补单元测试；`patterns.ts`、`site-validate.ts` 的边界用例（路径规则、Host、源站地址、凭证名、`advanced` 范围与词规则）见 `web/console/tests/site-boundaries.test.ts`：Host 带端口或含 `..`、源站地址带路径或端口越界、路径含 `\\`、超过 256 字节；路径长度按 UTF-8 字节算（`TextEncoder`），不是 `String.length`，中文、emoji 跨过 256 字节的用例已有；Rust 只拒绝空格和 ASCII 控制字符，不拒绝全角空格等其他空白。与 Rust 的 `valid_host`、`valid_origin`、`valid_token`、`PathPattern::parse` 共用同一组用例属于规划中（`crates/xshield-core/src/context/config.rs` 的测试里还没有这些边界用例）；config.rs 里含 `;` 路径参数的用例（如 `/static/;x/../api/patients`）还没有对应的 TS 用例，规划中补上。`yaml.ts` 在 YAML/JSON 转成配置对象后先检查字段类型（Host、入口、绕过是文本列表，名称、源站、模式是文本，`session`、`advanced` 是键值），缺少必填字段、写了键却留空（`hosts:`、`bypass:` 读出来是 null，不能当成空列表）、`hosts: a.example.com`（单个文本）、列表里夹数字或嵌套列表都要变成指出字段的报错（能定位时带行号），只有 `advanced` 和它下面的参数可以留空，`validateSpec` 对任何类型的输入都不抛异常，也不会把类型不对的值当成合法；这些由 `web/console/tests/site-config.test.ts` 覆盖（类型与空值的用例表在 :148 行起，`advanced` 留空见 :214 行，`validateSpec` 见 :228 行，嵌套列表的 JSON 用例见 :237 行），数字 Host 和 `mode:` 写了键却留空的用例规划中补上；`web/console/src/app/scope.ts` 的 `keepScope` 把当前范围带到不含 `site` 的地址、已含 `site` 的地址不改，缺省的 `site` 读成全部站点；`align.ts` 处理裁剪（`seen_as` 比 `sources` 短仍对得上）、次序互换（对不上）、数组值和对不上时的 `aligned: false`（7.5.2）；实时模式的合并去重（按 `request_id`，回看窗口内重复行不重复插入；规划中：`merge` 是 `web/console/src/features/requests/RequestsPage.tsx` 的私有函数，还没有单元测试，实时模式也没有端到端用例）；YAML↔JSON 往返；CSV 防公式注入。
- 端到端（Playwright，`page.route` 返回固定数据，不需要后端）：登录；⌘K 输入请求 ID 打开详情；筛选本应拦截并用 j/k、Enter 浏览；Jev 视图的健康卡、直方图与表格、筛选芯片和条件行、点行打开请求（`jev.spec.ts`）；从无会话记录“登记为入口”、看影响预估、保存、等到“已生效”；新增快速放行、改回 Jev 的影响预估（`sites-save-impact.spec.ts`）；改 Jev 超时的影响预估规划中；版本差异与回滚；观察切拦截；粘贴 TSV 批量对照。axe 检查由 `web/console/tests/helpers/axe.ts` 提供；reduced-motion、sites-judgements、sites-objects、table-layout、visitor-actions 几组 spec 还没有 axe 检查（规划中）；其余页面的 axe 检查并非都覆盖明暗两种主题。
- 契约：Rust 侧对 `DecisionRecord`、API 响应做 serde 往返测试，样例 JSON 与前端端到端测试使用同一批文件（放在 `web/console/tests/fixtures/`）。

## 7.11 安全与隐私

- 判定日志里的请求值、查询串、客户端 IP 是业务数据和个人信息，保留 7 天；导出文件同样包含这些内容，界面在导出前提示。需要不外发、不落日志的字段用 `advanced.secret_fields` 追加。
- 会话凭证原文从不进入记录；`session` 是带密钥的 HMAC 截断值，不能反推凭证。
- 功能证据（[7.9.19](#7919-功能的学习证据与管理档提议)）按单位记：识别了用户的站点记用户标签，否则记会话标签；没有会话的请求记客户端地址（`a:` 开头），与判定日志的客户端 IP 同样保留 7 天。路径里超过 32 字节，或含 `[A-Za-z0-9._~-]` 之外字节（如邮箱、百分号转义）的段写成 `{id}`，不以原文进入证据表。
- 控制台只读日志，日志不参与任何放行决定（AGENTS.md）。
- 控制面所有查询都有时间窗、行数和扫描上限，防止一个请求压垮数据库。
- 登录限速、Cookie `__Host-`/`Secure`/`HttpOnly`/`SameSite=Lax` 沿用 PR #73，并要求写操作为 JSON 请求体。

## 7.12 实施计划

建议拆成三个可以并行的开发线程，以本章的表结构和 API 为契约：

| 线程 | 范围 | 依赖 |
|---|---|---|
| A 网关追溯与判定参数 | 7.4–7.7：`xshield-core` 记录类型和 `advanced`、`xshield-judge` 上下文、追溯与站点参数、`xshield-edge` 简记录、计时、批量写、心跳、指令登记、测试；同步 [03.2](03-admin-config-audit.md#32-站点配置) 的示例 | 无 |
| B 控制面 | 7.8–7.9：以 PR #73 的分支为起点（合并最新 `main`），替换基线迁移，版本化站点历史，全部 API、分区维护、建议与预估、导入导出、同源提供静态文件 | 表结构以 7.8.1 为准，可先用手写的样例行开发；`SiteSpec` 的 `advanced` 校验来自 A，B 可先合入 A 的这部分提交 |
| C 控制台 | 06 全部页面和 7.10，先用 `page.route` 和 `web/console/tests/fixtures` 的样例数据开发，B 完成后联调 | API 以 7.9 为准 |

每个线程的完成标准：`cargo fmt`、`cargo clippy --workspace --all-targets -- -D warnings`、相关 `cargo test`（PostgreSQL 用例在 CI 的 `validate` 任务里执行）；控制台 `npm run lint`、`npm test`、`npm run build`、`npx playwright test` 全部通过；`scripts/validate_library.py`、`scripts/check_env_docs.py` 通过。

**优先级与里程碑**。P0 是四项要求的最小闭环，但一次交付太大，所以按里程碑切开：三个线程对齐到同一个里程碑，每个里程碑结束时控制台都能单独使用，也能尽早暴露接口分歧。

| 里程碑 | 用户得到什么 | A 网关 | B 控制面 | C 控制台 |
|---|---|---|---|---|
| **M1 能追溯**（P0） | 每个请求都能按 ID 打开，看到判定依据和 Jev 的完整上下文（结构化、JSON、原文、指令四视图）；会话时间线；⌘K 按 ID 直达；网关与 Jev 状态灯 | 记录与 `trace`、简记录、计时、心跳（含缺口历史）、指令登记、批量写、压力下丢简记录 | 登录、分区维护、`requests`（含 `scope`、`counts`）、详情、`sessions`、`jev/*`、`status`、`system`、导入 | 框架与主题、请求追溯、请求详情、Jev 查看器、会话、系统（只读）、`vocab.ts` 与 `explain.ts` |
| **M2 能配置**（P0） | 站点的全部字段在表单和 YAML 里都能改，高级判定参数带证据和影响预估，版本差异与回滚，保存后看到“N/M 个网关已生效” | `advanced` 校验与判定代码改动（7.6.3） | 站点 CRUD、版本表、`validate`、`preview`、`evidence`、`rollout` | 站点列表与详情、表单与 YAML 编辑、高级判定参数、保存对话框、变更历史 |
| **M3 更便捷**（P0） | 从一条请求直接登记入口、加入绕过、调参；切拦截模式前的就绪检查；批量对照；实时模式；总览；新建站点（粘贴 YAML 或表单） | — | `lookup`、`insights` 的 `readiness` | 快捷规则对话框、模式切换、批量对照、实时模式、总览、命令面板完整功能与快捷键 |
| **P1** | 接入向导四步、调优建议页签、导出与导入、Jev 对比视图和统计图、会话列表筛选 | — | `insights` 的 `suggestions`、`export`、`import`、`jev/stats` | 对应页面 |
| **P2** | 分钟级汇总表（数据量超过 7.8.4 的估算时） | — | 汇总表与查询 | — |

M3 里的实时模式和命令面板的非查找类命令可以最后做；它们不影响四项要求的闭环。

PR #73 的去向：线程 B 合并它的后端（登录、站点存储、判定日志查询）和对 v3 控制台的删除，前端按 06 重写；B 的 PR 合并后关闭 #73。
