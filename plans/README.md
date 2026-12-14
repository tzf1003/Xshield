# 待办清单

已发现、尚未排进实施计划的问题，每条附源码位置。修复合入后删掉对应行。完成的实施计划文件直接删除，历史见 git 记录和 [CHANGELOG.md](../CHANGELOG.md)。

核对记录：2026-12-14 文档审计（#333），对照 main `044506db`。下列各行尚未复现，动手前先复现。

下表各条尚未立项：没有对应的 issue，保留在这里作为待办记录，不转成 issue。

| 发现 | 类别 | 工作量 | 证据 | 状态 |
|---|---|---|---|---|
| 进程级的 `limiter` 与 `origin_counts` 仍是全局 `Mutex`；每站点状态已各自加锁 | perf | M | `crates/xshield-judge/src/engine.rs:291–292`；每站点锁 `:253`、`:259`；判定路径取 `limiter` 锁 `:1633` | 待核实：锁内是否仍有 HMAC 计算 |
| 250 个查询参数时，发给 Jev 的 `state` 超过 8 KiB，判定为「Jev unavailable」 | bug | S | `crates/xshield-judge/src/state.rs:17`（`STATE_BYTES_MAX`） | 待核实：[docs/02-jev.md](../docs/02-jev.md) §2.4 的分批（至多 16 批）可能已覆盖这一情况 |
| 请求详情页的浏览器套件曾记录 `TypeError: Cannot read properties of null (reading 'prev')`，被路由错误边界捕获；没有用例因此失败 | bug | S | `web/console/src/features/request-detail/DetailHead.tsx:112`；同样的读取见 `RelatedRail.tsx:33`、`RequestDetailPage.tsx:101` | 待核实：类型声明 `neighbors` 不为 null（`web/console/src/api/types.ts:479`），运行时为 null 的来源未找到 |
| 控制台 `npm run lint:debt` 有警告（健康检查 2026-11-13 记为 25 条） | lint | — | `web/console/package.json:13`；原记录 `044506db:docs/design-records/answers/health-check-review.md:21` | 待核实：未运行 npm，先跑 `npm run lint:debt` 取当前数 |

## 已否决（不作为待办）

- 没有 Jev 时失败关闭、单管理员无审批流程：设计如此（[AGENTS.md](../AGENTS.md)、[docs/00](../docs/00-overview.md) §0.5）。
- 观察模式下不从本应拦截的请求学习响应：[docs/07](../docs/07-console-architecture.md) §7.4.6 规定如此。
- `dev.sh` 的开发管理员口令：只用于开发，`dev.sh` 本身标明是开发用凭证，不是任何部署的凭证。
- 会话令牌登出后到过期前仍有效：令牌是无状态的签名，登出只清 cookie（`crates/xshield-control/src/auth.rs:455`）；单管理员设计的已知性质，可在下次修改 [docs/03](../docs/03-admin-config-audit.md) 时补一句说明。
- `rust-version = "1.94"` 与工具链 1.99 不一致（`Cargo.toml:15`、`rust-toolchain.toml`）：工作区未发布（`publish = false`），无害；下次升级工具链时一并处理。
- 带方括号的 IPv6 源站（如 `http://[::1]:8080`）被拒绝：`valid_origin`（`crates/xshield-core/src/context/config.rs:528`）调用 `valid_host`，而 `valid_host` 只接受字母数字、`-` 和 `.`；失败时返回 `ConfigError::Origin`（`config.rs:272–273`），错误码是 `SITE_CONFIG_ORIGIN_INVALID`（`config.rs:55`）。支持 IPv6 源站是新功能，不是修复。
- v3 遗留：`docs/05` 与代码注释里引用的旧 `docs/NN` 编号。[AGENTS.md](../AGENTS.md) 已说明这些编号指 v3 旧文档，v3 删除工作已处理。

## 未审计的范围

以下范围在 2026-11-13 的审计中未覆盖，此后的文档审计也未检查：`crates/xshield-core/src/kind.rs`；`crates/xshield-judge/src/` 的 `tiers.rs`、`slots.rs`、`exposure.rs` 和大部分 `jev.rs`；`crates/xshield-control/src/` 的 `insights.rs`、`object_impact.rs`、`preview.rs`、`tightening.rs`；控制台的 `web/console/src/features/sites/objects/SlotDrawer.tsx`、`web/console/src/features/system/ModelCard.tsx`、`web/console/src/features/request-detail/detail-model.ts`；`fuzz/` 的种子；`cargo audit` 和 `npm audit` 没有运行；没有测量查询计划。
