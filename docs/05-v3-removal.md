# 05 从 v3 到 v4 的删减清单

v4 的判定路径、控制面、控制台和迁移已经按本组文档实现。本章记录 v3 的每项机制、模块和环境变量在 v4 里的去留。`crates/xshield-core` 的 v3 专用模块及相关测试已删除，现存模块见 [5.2](#52-代码模块去留)。旧文档可在提交 `ad524d4` 中查看（`git show ad524d4:docs/<文件名>`），代码注释里引用的 `docs/08` 及以后的编号指的都是这些旧文档。

## 5.1 机制去留

| v3 机制 | v4 处理 |
|---|---|
| 策略发布双人审批（发起人 + 独立审批人） | 删除，单管理员直接生效（[03.1](03-admin-config-audit.md#31-单管理员)） |
| 界面操作来源验证、浏览器探针、心跳 | 删除，网关直接观察响应（[01.1](01-request-flow.md#11-组件)） |
| 资格账本（ActionGrant / ResourceGrant 精确匹配） | 删除，由会话上下文 + Jev 取代（[01.2](01-request-flow.md#12-会话与上下文)） |
| 按接口配置资源字段、响应提取规则、动作映射 | 删除，网关自动提取所有值（[01.3](01-request-flow.md#13-请求值)） |
| 六类入口（PUBLIC / AUTH_ENTRY / FLOW_ROOT / UI_ACTION_REQUIRED / SHARE_ENTRY / SERVICE_IDENTITY） | 合并为 `entries` 和 `bypass` 两个列表 |
| 网关签发分享凭证 | 删除，分享码由源站生成，兑换接口登记为入口（[00.4](00-overview.md#04-入口)） |
| WAF Cookie 与业务凭证强绑定、身份代际 | 删除，直接用业务凭证作为会话键 |
| 服务身份凭证 | 删除；服务间调用不经过网关，或把路径放进 `bypass` |
| 双向应用层加密接管 | v3 的实现已删除；现在由站点配置的 `takeover` 配方解开（[03.2.4](03-admin-config-audit.md#324-加密流量接管)） |
| 策略引擎与规则型攻击检测 | 删除，攻击判定交给 Jev（[02.2](02-jev.md#22-调用内容)） |
| Jev 离线评估 CLI、模型 journal、证据重验缓存、校准、血缘审查、批量读取能力、校准报告 | 删除，Jev 改为请求路径内的同步调用（[02](02-jev.md)） |
| 封存审计 journal、ClickHouse 索引、outbox 发布器、加密证据库（本地 / S3） | 删除，改为 PostgreSQL 判定日志（[03.4](03-admin-config-audit.md#34-判定日志)） |
| 案件、证据访问申请与审批、保全、导出、调查检索 | 删除 |
| OIDC 登录、多角色、step-up、管理 API Key、Agent 管理 API | 删除，管理员口令登录 |
| 控制面向网关推送签名快照、快照持久化、收敛回放 | 删除，网关直接读 PostgreSQL |
| 观察 → 拦截上线模式 | 保留并简化为站点 `mode` 字段 |
| 反向代理、TLS、监听器、Jev 供应商接入 | 保留 |

## 5.2 代码模块去留

| 位置 | 处理 |
|---|---|
| `crates/xshield-core` | 已完成。`src/` 保留 `lib.rs` 及 `context`（站点配置、对象表与学习规则、判定记录）、`kind`、`model`、`path_template`、`constant_time`、`hex`。v3 的 `site`、`domain`、`calibration`、`grant`、`identity`、`provenance`、`admission`、`investigation`、`ports` 等模块已删除，连同只服务于它们的示例、测试和 `tests/site-config/` 样例一并移除 |
| `crates/xshield-gateway` | 已删除；代理、TLS、监听器、上下文存储、Jev 调用与判定日志写入由全新的 `crates/xshield-edge`（配合 `crates/xshield-judge`）取代，而非在原地改造 |
| `crates/xshield-control` | 保留站点增改、模式切换；新增判定日志查询、配置历史与回滚、口令登录，以及请求追溯、影响预估、调优建议、判定日志导入导出（[07.9](07-console-architecture.md#79-控制面-api)）；删除审批状态机、案件、证据访问、保全、v3 的证据导出、校准报告、任务管理、API Key、OIDC |
| `crates/xshield-worker` | 已删除整个 crate（离线 CLI、`model_eval`、outbox 发布器、校准、证据迁移/清理、ClickHouse 索引与检索）；它只剩控制面已删除的调用方，没有需要迁移到网关的能力，因为 `crates/xshield-judge` 已自带 Jev 客户端 |
| `crates/xshield-audit`、`crates/xshield-evidence` | 已删除（封存 journal 与加密证据库，含 S3 适配器与 MinIO 集成作业） |
| `crates/xshield-postgres` | 只留站点配置、配置历史、判定日志三张表，另加网关心跳和 Jev 指令版本两张小表（[07.8](07-console-architecture.md#78-数据库)）；模块为 `site_spec_store`、`decision_log_store`、`decision_stats`、`edge_status_store`、`jev_prompt_store`、`partitions`。原 `lib.rs` 的 `PostgresIdentityStore`／`StoreError`（v3 身份绑定、凭证、匿名会话、outbox）以及其余 v3 模块（案件、证据访问、保全、导出、校准、资格账本、provenance、管理 API Key/Session、旧版 `site_config`）与对应集成测试一并删除；不再依赖 `xshield-evidence`、`openssl`、`uuid`、`zeroize` |
| `migrations/`、`sql/` | 产品尚未上线，用一份新的基线迁移取代现有迁移；ClickHouse schema（`sql/clickhouse.sql`）已删除；`sql/postgres.sql`（v3 数据模型草案）已与 `migrations/` 核对后删除，它的表都属于上面删除的 v3 能力，v4 的表以 `migrations/` 为准 |
| `web/console` | 按 [06](06-console-ui.md) 重写：总览、请求追溯、会话、Jev 调用、站点、系统（[03.5](03-admin-config-audit.md#35-控制台范围)） |
| `sensor/` | 已删除（浏览器探针，连同其 CI 作业与验收脚本） |
| `deploy/` | 已删除（含 `compose`、`helm`、`systemd`、`prometheus`）；v4 的参考部署是仓库根目录的 `docker-compose.yml`（[04.1](04-deployment-testing.md#41-部署形态)） |
| `schemas/`、`examples/`、`validation/`、`templates/` | 已换成 v4 的站点配置和判定日志样例：契约为 `schemas/site-config.schema.json` 和 `schemas/decision-record.schema.json`，样例为 `examples/site-emr.yaml`、`examples/sites-dev.json`、`examples/decision-log.jsonl`，模板为 `templates/site.yaml`。v3 的契约、证据与清单样例、验收用例目录和对应校验已删除；`scripts/validate_library.py` 按 v4 重写，报告写入 `validation/`（生成物，不入库），`crates/xshield-core/tests/v4_samples.rs` 用代码解析同一批样例 |
| `tests/`、`scripts/` | IDOR 靶场改造成 [04.3](04-deployment-testing.md#43-验收场景) 的场景；只服务于已删机制的回归脚本已删除（最后两个是 `scripts/bench_fsync.py` 和 `scripts/register_juice_shop.py`） |
| `fuzz/` | 目标改为 v4 解析器：`request_path`（请求路径的规范写法与模板）和 `site_config`（v4 站点配置 `SiteSpec`）。原先的 `path_shape`、`page_fingerprint`、`upstream_address` 和 v3 的 `site_config` 只测 `xshield-core` 里已删除的 v3 模块，随这些模块删除；`seal_manifest` 随 `xshield-audit` 删除 |

建议按"先新增 v4 判定路径并跑通验收场景，再批量删除 v3 模块"的顺序改造，避免中间状态既没有旧能力也没有新能力。

## 5.3 环境变量去留

v3 代码读取 109 个变量，下面是它们在 v4 里的去留。v4 代码实际读取的变量以 [03.3](03-admin-config-audit.md#33-部署级环境变量) 为准，CI 的 `scripts/check_env_docs.py` 要求代码读取的每个变量都在文档里出现。

**保留（必需）**：`XSHIELD_DATABASE_URL`、`XSHIELD_EDGE_LISTEN_PORTS`、`XSHIELD_CONTROL_LISTEN`。

**保留（可选部署项）**：`XSHIELD_JEV_ROUTE`、`XSHIELD_JEV_API_KEY`、`XSHIELD_EDGE_TLS_CERT_PATH`、`XSHIELD_EDGE_TLS_KEY_PATH`、`XSHIELD_CONTROL_CONSOLE_ORIGIN`；`XSHIELD_EDGE_SITES_FILE`（仅开发，新增）。

**有意不实现**（管理员 2026-11-13 确认）：`XSHIELD_ALLOWED_UPSTREAM_CIDRS`、`XSHIELD_ALLOW_LOOPBACK_UPSTREAM`、`XSHIELD_CONTROL_OPS_LISTEN`。v3 的前两个变量限制源站可以落在哪些网段，那时站点配置要经多个角色提交和审批才生效。v4 只有一个管理员，`origin` 由他本人填写并立即生效；他本来就能把网关指向任何地址，再加一层网段限制防不住任何人，只多一项配置（[00.5](00-overview.md#05-设计原则) 做减法）。所以网关不按网段限制源站，回环和内网地址都可以填。控制面只有一个监听端口，健康检查是同一端口的 `/health`，不再单设运维监听。v4 代码不读取这三个变量，设置了也没有效果。

**被替换**：

| v3 变量 | v4 |
|---|---|
| `XSHIELD_FINGERPRINT_KEY_HEX` | `XSHIELD_CONTEXT_KEY_HEX` |
| `XSHIELD_CONTROL_OIDC_CLIENT_ID`、`XSHIELD_CONTROL_OIDC_CLIENT_SECRET`、`XSHIELD_CONTROL_OIDC_ISSUER`、`XSHIELD_CONTROL_OIDC_REQUIRED_ACR`、`XSHIELD_CONTROL_OIDC_SUBJECT_ROLES_JSON`、`XSHIELD_CONTROL_ROLES`、`XSHIELD_CONTROL_SUBJECT`、`XSHIELD_CONTROL_TOKEN`、`XSHIELD_CONTROL_TOKEN_EXPIRES_AT`、`XSHIELD_CONTROL_TOKEN_ISSUED_AT` | `XSHIELD_ADMIN_PASSWORD_HASH` |
| `XSHIELD_CONFIG`、`XSHIELD_PUBLIC_HOSTS`、`XSHIELD_EDGE_APPLY_KEY_HEX`、`XSHIELD_EDGE_APPLY_LISTEN`、`XSHIELD_EDGE_APPLY_URL`、`XSHIELD_EDGE_BOOTSTRAP_ONLY`、`XSHIELD_EDGE_SNAPSHOT_PATH`、`XSHIELD_CONTROL_RECONCILE_INTERVAL_SECONDS` | 网关从 PostgreSQL 读取站点配置（含 `hosts`） |

**改为代码默认值**：`XSHIELD_CONTROL_DATABASE_ACQUIRE_TIMEOUT_MS`、`XSHIELD_CONTROL_DATABASE_MAX_CONNECTIONS`、`XSHIELD_CONTROL_REQUESTS_PER_MINUTE`、`XSHIELD_EDGE_RATE_LIMIT_SHARE`。

**删除**：

| 所属机制 | 变量 |
|---|---|
| 网关 TLS 多证书、PROXY 协议、运维监听（xshield-edge 只保留单证书 TLS） | `XSHIELD_EDGE_TLS_SNI_CERTS`、`XSHIELD_EDGE_TLS_SNI_CERTS_DIR`、`XSHIELD_EDGE_PROXY_PROTOCOL_TRUSTED`、`XSHIELD_EDGE_OPS_LISTEN` |
| 租户 / 站点固定作用域 | `XSHIELD_TENANT_ID`、`XSHIELD_SITE_ID` |
| 管理 API Key 与分页游标 | `XSHIELD_API_KEY`、`XSHIELD_CONTROL_API_KEY_HASH_KEY_HEX`、`XSHIELD_CONTROL_IDEMPOTENCY_KEY_HEX`、`XSHIELD_CONTROL_CURSOR_KEY_HEX` |
| 案件、证据访问与调查查询 | `XSHIELD_CONTROL_MAX_EVIDENCE_ACCESS_TTL_SECONDS`、`XSHIELD_CONTROL_MAX_OPEN_CASES`、`XSHIELD_CONTROL_MAX_PENDING_EVIDENCE_ACCESS_REQUESTS`、`XSHIELD_CONTROL_MAX_QUERY_ARTIFACTS`、`XSHIELD_CONTROL_MAX_QUERY_EVENTS` |
| 控制面审计 journal | `XSHIELD_CONTROL_AUDIT_HIGH_WATERMARK_BYTES`、`XSHIELD_CONTROL_AUDIT_KEY_HEX`、`XSHIELD_CONTROL_AUDIT_KEY_ID`、`XSHIELD_CONTROL_AUDIT_MAX_BYTES`、`XSHIELD_CONTROL_AUDIT_SEGMENT_MAX_BYTES` |
| 封存 journal 与常驻任务 | `XSHIELD_AUDIT_MAX_BYTES`、`XSHIELD_AUDIT_MAX_SEGMENT_READ_BYTES`、`XSHIELD_AUDIT_METADATA_RETENTION_DAYS`、`XSHIELD_JOURNAL_KEY_HEX`、`XSHIELD_JOURNAL_KEY_ID`、`XSHIELD_SEAL_KEY_HEX`、`XSHIELD_SEAL_KEY_ID`、`XSHIELD_SEAL_PUBLIC_KEY_HEX`、`XSHIELD_RUN_HEARTBEAT_FILE`、`XSHIELD_RUN_INTERVAL_SECONDS` |
| ClickHouse 索引 | `XSHIELD_CLICKHOUSE_DATABASE`、`XSHIELD_CLICKHOUSE_PASSWORD`、`XSHIELD_CLICKHOUSE_TABLE`、`XSHIELD_CLICKHOUSE_URL`、`XSHIELD_CLICKHOUSE_USER`、`XSHIELD_INDEX_TARGET_ID` |
| 加密证据库（本地） | `XSHIELD_EVIDENCE_BACKEND`、`XSHIELD_EVIDENCE_KEY_HEX`、`XSHIELD_EVIDENCE_KEY_ID`、`XSHIELD_EVIDENCE_MAX_ARTIFACT_BYTES`、`XSHIELD_EVIDENCE_MAX_RETENTION_DAYS`、`XSHIELD_EVIDENCE_ROOT` |
| 加密证据库（S3） | `XSHIELD_EVIDENCE_S3_ACCESS_KEY_ID`、`XSHIELD_EVIDENCE_S3_ADDRESSING`、`XSHIELD_EVIDENCE_S3_ALLOW_PLAIN_HTTP`、`XSHIELD_EVIDENCE_S3_BUCKET`、`XSHIELD_EVIDENCE_S3_ENDPOINT`、`XSHIELD_EVIDENCE_S3_OBJECT_LOCK`、`XSHIELD_EVIDENCE_S3_PREFIX`、`XSHIELD_EVIDENCE_S3_REGION`、`XSHIELD_EVIDENCE_S3_REQUEST_TIMEOUT_SECONDS`、`XSHIELD_EVIDENCE_S3_SECRET_ACCESS_KEY`、`XSHIELD_EVIDENCE_S3_SESSION_TOKEN`、`XSHIELD_EVIDENCE_S3_SSE_KMS`、`XSHIELD_EVIDENCE_S3_SSE_KMS_KEY_ID` |
| 应用层加密接管（v3；现在的 `takeover` 不用环境变量） | `XSHIELD_REQUEST_DECRYPTION_KEYS`、`XSHIELD_REQUEST_DECRYPTION_KEY_HEX`、`XSHIELD_RESPONSE_ENCRYPTION_KEYS`、`XSHIELD_RESPONSE_ENCRYPTION_KEY_HEX` |
| 网关签发分享凭证 | `XSHIELD_SHARE_TOKEN_KEY_HEX` |
