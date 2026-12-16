# 待办清单

已发现、尚未排进实施计划的问题，每条附源码位置。修复合入后删掉对应行。完成的实施计划文件直接删除，历史见 git 记录和 [CHANGELOG.md](../CHANGELOG.md)。

核对记录：2026-12-14 文档审计（#333，#335 承接其待判断项），对照 main `001ecce5`。下列各行除标明「已核实」的外，尚未复现，动手前先复现。

下表各条尚未立项：没有对应的 issue，保留在这里作为待办记录，不转成 issue。

| 发现 | 类别 | 工作量 | 证据 | 状态 |
|---|---|---|---|---|
| 进程级的 `limiter` 与 `origin_counts` 仍是全局 `Mutex`；每站点状态已各自加锁 | perf | M | `crates/xshield-judge/src/engine.rs:291–292`；每站点锁 `:253`、`:259`；判定路径取 `limiter` 锁 `:1633` | 待核实：锁内是否仍有 HMAC 计算 |
| 250 个查询参数时，发给 Jev 的 `state` 超过 8 KiB，判定为「Jev unavailable」 | bug | S | `crates/xshield-judge/src/state.rs:17`（`STATE_BYTES_MAX`） | 待核实：[docs/02-jev.md](../docs/02-jev.md) §2.4 的分批（至多 16 批）可能已覆盖这一情况 |
| 请求详情页的浏览器套件曾记录 `TypeError: Cannot read properties of null (reading 'prev')`，被路由错误边界捕获；没有用例因此失败 | bug | S | `web/console/src/features/request-detail/DetailHead.tsx:112`；同样的读取见 `RelatedRail.tsx:33`、`RequestDetailPage.tsx:101` | 待核实：类型声明 `neighbors` 不为 null（`web/console/src/api/types.ts:479`），运行时为 null 的来源未找到 |
| 控制台 `npm --prefix web/console run -s lint:debt` 有 lint 警告，数量以命令输出为准（2026-12-14 实测；历史记录的数字已过时） | lint | S | `web/console/src/features/sessions/sessions.css`（`lint/style/noDescendingSpecificity`）、`web/console/src/lib/logical-path.ts`（`lint/complexity/useOptionalChain`）；命令见 `web/console/package.json:13`；原记录 `044506db:docs/design-records/answers/health-check-review.md:21` | 已核实：`npm ci` 后运行，有上述警告；这条命令不在 CI 中（`.github`、`scripts` 里没有引用） |
| `POST /api/import` 把整段请求体（上限 100 MiB）一次读入内存，文件内每行的请求编号都留在 `seen` 集合里直到导入结束；峰值已测（见状态栏）。原记录「峰值大约是请求体的三倍」（整行 `clone` 已不见，分块写库已在）在这次测量里未复现 | perf | M | `crates/xshield-control/src/lib.rs:75–76`（`IMPORT_BODY_LIMIT_BYTES`）；`crates/xshield-control/src/requests.rs:1002`（`body: Bytes`）、`:1012`（`seen`）；分块写库 `:971–992`（`write_import_batch`；写库分块 `crates/xshield-control/src/requests.rs:72`（`IMPORT_WRITE_CHUNK`），读取批次 `crates/xshield-control/src/requests.rs:71`（`IMPORT_BATCH`）） | 已测（2026-12-15，release 构建，单次运行，Postgres 16 临时库，只测 `xshield-control` 进程的 `VmHWM`；构建 `cargo build --release --locked -p xshield-control --bin xshield-control`，测试行格式见 `crates/xshield-control/src/requests.rs:843`（`decision_from_json`；缺 `method` 的行不读，见 `:889`），生成器未入库）：100 MiB、443 097 行（约 237 字节/行）时峰值 15 444 kB → 160 800 kB，用时 74 秒；100 MiB、833 081 行（约 126 字节/行）时 15 636 kB → 193 472 kB，用时 106 秒；两次都导入全部行、0 错误。上限 100 MiB 未改（代码未动）；推荐维持，是否维持由业主确认（待业主决定 6）；降低上限是代码改动，另开 PR |
| 十六进制编码在两处各写一份（`encode_hex`、`hex`），解码只有 `crates/xshield-core/src/hex.rs` 的 `decode_hex`；修复时把编码函数也收进 hex 模块 | cleanup | S | `crates/xshield-control/src/auth.rs:149`（`encode_hex`）；`crates/xshield-judge/src/state.rs:617`（`hex`）；`crates/xshield-core/src/hex.rs:20`（`decode_hex`） | 未核实是否有行为差异，改代码，单独做 |

## 已否决（不作为待办）

- 没有 Jev 时失败关闭、单管理员无审批流程：设计如此（[AGENTS.md](../AGENTS.md)、[docs/00](../docs/00-overview.md) §0.5）。
- 观察模式下不从本应拦截的请求学习响应：[docs/07](../docs/07-console-architecture.md) §7.4.6 规定如此。
- `dev.sh` 的开发管理员口令：只用于开发，`dev.sh` 本身标明是开发用凭证，不是任何部署的凭证。
- `rust-version = "1.94"` 与工具链 1.99 不一致（`Cargo.toml:15`、`rust-toolchain.toml`）：工作区未发布（`publish = false`），无害；下次升级工具链时一并处理。
- 带方括号的 IPv6 源站（如 `http://[::1]:8080`）被拒绝：`valid_origin`（`crates/xshield-core/src/context/config.rs:528`）调用 `valid_host`，而 `valid_host` 只接受字母数字、`-` 和 `.`；失败时返回 `ConfigError::Origin`（`config.rs:272–273`），错误码是 `SITE_CONFIG_ORIGIN_INVALID`（`config.rs:55`）。支持 IPv6 源站是新功能，不是修复。
- v3 遗留：`docs/05` 与代码注释里引用的旧 `docs/NN` 编号。[AGENTS.md](../AGENTS.md) 已说明这些编号指 v3 旧文档，v3 删除工作已处理。
- 登出只清浏览器 Cookie、服务端不记录已签发的会话：业主决定（2026-12-15）维持，不改。原因见 [docs/03](../docs/03-admin-config-audit.md) 第 3.1 节。

## 未审计的范围

以下范围在 2026-11-13 的审计中未覆盖，此后的文档审计也未检查：`crates/xshield-core/src/kind.rs`；`crates/xshield-judge/src/` 的 `tiers.rs`、`slots.rs`、`exposure.rs` 和大部分 `jev.rs`；`crates/xshield-control/src/` 的 `insights.rs`、`object_impact.rs`、`preview.rs`、`tightening.rs`；控制台的 `web/console/src/features/sites/objects/SlotDrawer.tsx`、`web/console/src/features/system/ModelCard.tsx`、`web/console/src/features/request-detail/detail-model.ts`；`fuzz/` 的种子；`cargo audit` 和 `npm audit` 没有运行；没有测量查询计划。
