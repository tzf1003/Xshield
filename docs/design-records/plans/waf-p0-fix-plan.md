# WAF 判定修复：实现规划与验收标准

- 日期：2026-11-13
- 基线：`main` `4e5361a`；文中的行号按这个提交写，只作定位参考，以函数名为准
- **2026-11-13 09:20 UTC 补充**：`main` 已到 `e3587a4`，其中 PR 193（`ad1a8e6`）改了会话的建立方式：源站没有应答过的凭证不建会话，这类请求按空视图判定，Jev 调用计入**客户端地址**的限额（默认 30 次每分钟）。写测试时，需要“已有会话”的场景先调 `mod tests` 里的 `confirm(&judge, &site, "凭证")`。PR 193 引入的 `SessionContext::unconfirmed`、`Turn::unconfirmed` 和 `observe` 开头建会话的那一段由“设计功能级越权防护”线程后续处理，本规划的批次不要改它们。
- 依据：[waf-strategy-review.md](../answers/waf-strategy-review.md)（P0-1、P0-2、P1-2、P1-5、P1-9、P2-1、P2-2、P2-3），探针在 [waf-strategy-review-probes.rs.txt](../answers/waf-strategy-review-probes.rs.txt)
- 分工：每个批次由一个实现线程（Haiku）完成并开 PR；规划和验收由“修复大请求绕过与限额降级”线程负责。**验收通过才合并**，实现线程不自行合并。
- 规划阶段没有改过代码，没有补丁可接手。

编号以评审文档为准：**P2-2 是置信度门槛，P2-3 是请求头**。

- **2026-11-13 09:41 UTC 补充**：“修复长令牌登录绑定失效”线程（改 `engine.rs` 的 `observe` 里暂存登录的一小段和 `read_body`）优先合入，批次 4、5 要 rebase 在它之上再提交验收。

- **2026-11-13 11:05 UTC 补充（用户已确认，原话“按建议就行”）**：放开 413 后送判上限为 1 MiB、每个请求最多 16 批；16 批的上限同样用于 48 KiB 以内的请求（规格见 3.4，随批次 2 实现）；置信度门槛的数据从 test-env 的 `decision_log` 取。批次 1 已合并（PR #199，`402ed2c`）。
- **有效性验证的规则**（protection-effectiveness-plan.md 第 13 节第 7 条）：意外通过算失败。修复 PR 合并时，仓库里对应的回归用例要从 `known_gap` 翻成 `must`；有效性批次 4 合并之前用例还不在仓库，这之前合并的修复由有效性批次 4 直接登记为 `must`。

## 0. 所有批次共同的要求

1. 从最新 `origin/main` 开分支，开工前读 `AGENTS.md`、README、docs/00–03；批次里点到的 docs/07 章节按节读，不整篇读。
2. 只做本批次规格里写的事。发现规格之外的问题写进 PR 描述的“未做”，不顺手改。规格里写了“STOP”的地方，停下来在 PR 或线程里问验收方。
3. 测试只用假 Jev：单元测试用 `engine.rs` 里的 `FakeJev`，靶场用 `tests/security-lab/fake_jev.py`。不跑 `live_jev`。
4. 提交前按 AGENTS.md 的表跑检查，PR 描述里逐条写实际跑了什么、结果如何；没跑的写“未执行”和原因。判定路径的批次都要跑：
   - `python3 scripts/validate_library.py`、`python3 scripts/check_env_docs.py`、`python3 scripts/check_secrets.py`
   - `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --all-targets`、`cargo test --workspace --doc`
   - `python3 scripts/test_idor_lab.py`（全量，不只 `--only`）
   - 改了 `xshield-core` 的再跑 `fuzz/` 下三条；改了 `xshield-control`、`xshield-postgres` 的再跑 `scripts/test_postgres.sh`（本机 PostgreSQL 16 的启动方式见项目记忆 `local-test-environment`）；改了 `web/console/` 的跑该目录五条。
5. 不为变绿做的事见 AGENTS.md 最后一节：不加 `#[allow]`、不跳过或删除失败的测试、不改 CI。已有测试的断言只有在本批次规格改变了那条行为时才能改，并在 PR 里列出改了哪几条、为什么。
6. 生产路径不用 `unwrap`、`expect`、`panic`、下标越界可能的切片。新增依赖在 PR 里写原因和许可证，并跑 `cargo deny --locked check`。
7. 每个 PR：英文 Conventional Commits 标题；`CHANGELOG.md` 的 `Unreleased` 顶部加一条中文记录；按 `templates/pull-request.md` 的五个标题写描述；同步本批次列出的 docs 章节，行为与文档不一致算缺陷。
8. 改了 `state.rs` 里两段指令的批次（2、6、8），指令版本号会变：更新 `the_prompt_id_is_fixed_and_follows_the_questions` 里的固定值，并 `grep -rn jq_e290fa8a62172221` 把 docs/07 里引用旧号的示例一并更新。同时把 `tests/security-lab/fake_jev.py` 和 docs/02 §2.2 的 state 示例对齐。
9. 冲突热点：`CHANGELOG.md` 顶部、`state.rs` 的两段指令和指令版本号、`engine.rs` 的 `mod tests` 末尾。后合并的批次负责 rebase。

## 1. 批次与顺序

| 批次 | 内容 | 主要文件 | 依赖 | 可并行 | 状态 |
|---|---|---|---|---|---|
| 1 | P0-2：调用限额超出始终拒绝，回 429 | `engine.rs`、`proxy.rs`、靶场 C5、控制台文案 | 无 | 先单独做，改动小 | **已合并**（PR #199） |
| 2 | P0-1（上）+ P1-9：state 分批并行、长值分片、16 批预算（3.4） | `state.rs`、`engine.rs` 的 `ask_jev`、`xshield-core` 的 `JevRecord` | 1 | 与 4 并行 | **已合并**（PR #209，`b48c711`）。合并后的真实模型探测量到一个缺陷（分批请求的路径里带对象编号时后面的批次被判拒），补丁 PR #228 **已合并**（`188c66f`，规格 3.5，真实模型复测通过）。控制台的显示补丁 PR #229 **已合并**（`a330348`，2026-11-13） |
| 3 | P0-1（下）：请求值读全（不截 200、multipart、`text/plain` JSON、未知类型整段送判） | `values.rs`、`status.rs`、`system.rs`、靶场 | 2 合并后 | 与 4 并行 | **已合并**（PR #227，`dfbc131`，2026-11-13 19:11 UTC）。合并前在最终头上跑过全套检查、11 组对抗用例和有效性流水线（退出码 0，`p0-1-pad-200`、`p0-1-multipart`、`p0-1-long-value`、`p1-9-big-form` 都是 `must`），真实模型探测 18 次调用通过。留给批次 6 的后续：字段名的源站改写（第 7 节末尾）。留给批次 9 的后续：请求值总字节数上限（第 10 节末尾）。 |
| 4 | P1-5 学习部分：观察模式下本应拦截请求的响应不学 | `engine.rs` 的 `observe`、控制台就绪检查 | 1 | 与 2、3 并行 | **已合并**（PR #208，`f4e59ad`），`p1-5-observe-learns-would-block` 已是 `must` |
| 5 | P1-2：`sent` 收窄（做法一加二） | `context.rs`、`engine.rs` 的 `observe` 和 `plan_values` | 3、4 | 与 6、7 并行 | **已合并**（PR #287，`8b546665`） |
| 6 | P2-1：批量赋值的值进判定 | `values.rs`、`state.rs` 指令 | 3 | 与 5、7 并行 | **已合并**（PR #288，`274ddc64`） |
| 7 | P2-2：置信度门槛 | `state.rs` 的 `conclude`、`engine.rs`、控制台失败码 | 2 | 与 5、6 并行 | **未合并，暂缓。** 2026-11-13 12:44 UTC 用户选定 0.60，实现线程已开；15:45 UTC 带标注的真实站点数据显示 0.60 有代价没有收益（见第 8 节），验收方建议暂缓本批，决定前不合并。**业主决定（2026-12-15，PR #336）**：维持暂缓，本批不合并（取舍见第 8 节） |
| 8 | P2-3：请求头和非会话 Cookie 进攻击判定 | `values.rs`、`engine.rs`、`proxy.rs`、`state.rs` 指令 | 6 | 与 5、7 并行 | **已合并**（PR #292，`482c4d04`） |
| 9 | 放开 413：缓冲 1 MiB、文件流式转发（16 批预算已在批次 2） | `proxy.rs`、`values.rs`、`engine.rs` | 3、8 | 单独做 | 数值已确认；设计说明 `044506db:docs/design-records/plans/waf-batch9-design.md`（文件已删）已验收通过。Pingora 的重放缓冲写死 64 KiB，要到 1 MiB 需要 vendor 一份改两行常量的 pingora-core，**用户已选定 vendor 这一做法**（2026-11-13 12:44 UTC）；**已合并**（PR #298，`94412de8`）；声明超限即回 413 的后续见 PR #309（`ee3e1757`）。 |
| 10 | 按路由平时的正文大小决定超预算是否放行 | 学习任务、`engine.rs` | 9 | 单独做 | **已合并**（PR #307，`5578d677`）。阈值的确认写在 PR #307 描述和提交 `6615e59d` 里（写已确认），功能提交 `d870357e` 写的是起始值待确认，没有独立的决定记录（见第 11 节），由业主 2026-12-15 决定（PR #336）。**业主决定**：维持起始阈值，接受残留风险 A、B；PR #307 描述第 2–4 项（auto_learn 默认开、small_bodies 放站点配置、p9 缺口）维持现状；第 5、6 项（残留 A、B）接受；第 7 项（被拦请求不计数、清除是全站的）接受现状，按路由清除未开 issue（业主只指定第 4、5、8 项开 issue），需要时再开。清单见 `b95caba4:HANDOFF.md` 第 20 行 |
| 11 | 伪造凭证的会话：淘汰只挤自己地址的，Jev 额度加地址总上限（11a） | `context.rs` 的 `ContextStore::session`、`engine.rs` 的限额检查 | PR #213 合并后 | 与 3 并行；与 5 都改 `context.rs`，后合的 rebase | **已合并**（PR #218，`8af2b5f`）；对应的有效性用例由有效性线程登记 |

合并顺序：1 → 2 → 3 →（4 可在 1 之后任意时刻）→ 5、6、7 → 8 → 9 → 10。批次 11 独立于这条链，PR #213 合并后任意时刻可做。同一波里并行的批次改的是不同函数，先过验收的先合，后一个 rebase。

不在本规划内：P0-3 和 P1-8（在“设计功能级越权防护”线程）、P1-1、P1-3、P1-4、P1-6、P1-7、P2-4、P2-5、P2-6、P2-8（维持现状）。

## 2. 批次 1：调用限额超出始终拒绝，回 429（P0-2）

**已合并**（PR #199）。现状：超出调用限额的请求回 429（`rate_limited`），不论 `on_jev_unavailable` 如何设置，见 [docs/01 §1.4](../../01-request-flow.md#14-判定步骤) 第 7 步和 [docs/02 §2.5](../../02-jev.md#25-延迟费用与限流)。规格全文在 git 历史里（`001ecce5:docs/design-records/plans/waf-p0-fix-plan.md` 第 2 节）。

## 3. 批次 2：state 分批并行、长值分片（P0-1 上半 + P1-9）

**已合并**：PR #209（`b48c711`）；补丁 PR #228（`188c66f`，分批时路径值每批都带）；控制台显示补丁 PR #229（`a330348`）。现状见 [docs/02 §2.4](../../02-jev.md#24-输入上限与脱敏)（分片、16 批上限、路径值每批都带，以及 16 批之后的残留边界）和 [§2.3](../../02-jev.md#23-结论规则)（合并规则）。真实模型探测结果：[../designs/waf-batch2-live-probe-result.md](../designs/waf-batch2-live-probe-result.md)。规格全文在 git 历史里（`001ecce5` 的本文件第 3 节）。

## 4. 批次 3：请求值读全（P0-1 下半）

**已合并**：PR #227（`dfbc131`，2026-11-13 19:11 UTC）。现状见 [docs/01 §1.3](../../01-request-flow.md#13-请求值)（请求值的读取范围、multipart、`text/plain` 与未知类型的读法，以及已知边界）。真实模型探测结果：[../designs/waf-batch3-live-probe-result.md](../designs/waf-batch3-live-probe-result.md)；JSON 优先级的发现：[../designs/waf-batch3-json-precedence-finding.md](../designs/waf-batch3-json-precedence-finding.md)。留给后续批次的两条原样保留在第 7 节末尾（批次 6）和第 10 节末尾（批次 9）。规格全文在 git 历史里（`001ecce5` 的本文件第 4 节）。

## 5. 批次 4：观察模式下本应拦截请求的响应不学（P1-5 学习部分）

**现状**：`Judge::observe` 不看 `observation.would_block`，只把它写进 `summary.after_would_block`。docs/07 §7.4.6 记录了这个问题。

**行为规格**：`observation.would_block == true` 时，这个响应对上下文不产生任何影响，和拦截模式下请求根本没到源站一样：

- 不学值（会话和地址两种上下文都不学），不暂存登录响应，不声明身份，不记入口通过，不进最近访问，不算属性越权告警，不上报结构。
- 仍然执行 `note_request_sent`（请求发出的值照旧记下）。
- 响应摘要：`observed = Skipped`、`skip = Some(Skip::WouldBlock)`（`xshield-core/src/context/trace.rs` 的 `Skip` 加这个变体，序列化为 `would_block`）、`after_would_block = true`、`new_values = 0`。`issued_session` 照常填。
- bypass 路径和非 2xx 的判断顺序不变，`would_block` 的检查放在它们之后、读正文之前。

P1-5 的 413 部分不在本批，由批次 9 处理。PR 193 在 `observe` 开头为入口上被源站应答的凭证建会话的那一段，本批不动；“本应拦截的响应不建会话”由“设计功能级越权防护”线程的第 1 层补上，届时它会把下面测试 3 的断言改成“新凭证没有会话”。

**改动点**

- `engine.rs` 的 `observe`。
- `Skip::WouldBlock` 的下游：`web/console/src/lib/vocab.ts` 和 `api/types.ts` 的跳过原因、`schemas/decision-record.schema.json`、docs/06 第 368 行附近、docs/07 §7.4.3。
- 控制台文案：`detail-model.ts:563`“本应拦截请求的响应也进入了上下文”改为没有进入；`sessions/TimelineList.tsx:157` 的“本应拦截学习”标签改为“本应拦截，未学习”。
- **已删**（PR #208，`f4e59ad`）：就绪检查里“由本应拦截请求学到的值被后续请求引用 N 次”这一项，原指 `web/console/src/features/sites/Readiness.tsx:81` 附近、`api/types.ts` 的 `after_would_block_refs`、`xshield-control/src/insights.rs`、`xshield-postgres/src/decision_stats.rs`。现状：`Readiness.tsx` 为 41 行，`crates/` 和 `web/console/src/` 里已无 `after_would_block_refs`；`design/console-v4/pages-config.js:364` 的原型仍有这一行，未改；docs/07 中没有这一项的描述。
- docs/07 §7.4.6 改写为已定的行为；docs/00 §0.5 和 docs/01 §1.4 第 8 步补一句。

**必须的测试**

1. 观察模式站点：一个本应拦截的请求，它的 2xx 响应带 `would_block: true` 交给 `observe` → `new_values == 0`、`skip == Some(Skip::WouldBlock)`；随后引用该响应里某个编号的请求不是 `fast_allow`。
2. 对照：同一响应 `would_block: false` 时照常学，随后的请求 `fast_allow`。
3. 本应拦截的登录请求，响应下发了凭证：不暂存登录，新凭证的会话没有任何已见值，`entry_passed == false`。
4. 本应拦截且没有凭证的入口请求：地址上下文不学。
5. `xshield-edge/tests/scenarios.rs` 加一条观察模式的端到端场景：本应拦截请求的响应没被学。
6. 控制台和 control、postgres 的测试随删除项更新并通过（跑 `scripts/test_postgres.sh` 和控制台五条）。

**验收标准**：6 条通过；`grep -rn "after_would_block_refs" crates web` 无结果；docs/07 §7.4.6 与代码一致。

### 5.1 验收后补充（2026-11-13，PR #208 第一轮）

- 控制台要区分新旧记录（规格原来的文案改法有疏漏）：判定日志保留 7 天，升级前的记录是 `after_would_block = true` 且 `observed = json`、`new_values > 0`，它们的响应当时进了上下文。`learningAttention` 在 `after_would_block` 且 `observed !== "skipped"` 时写“本应拦截请求的响应也进入了上下文（旧版本的记录）”，其余写“没有进入上下文”；时间线标签按 `learned > 0` 分“本应拦截学习”和“本应拦截，未学习”。两种各有数据和断言。
- 测试 3 的“不暂存登录”要有一条 JSON 凭证站点的测试（正文带令牌、没有 `Set-Cookie`）。验收方的三条探针在 [waf-batch4-acceptance-probes.rs.txt](waf-batch4-acceptance-probes.rs.txt)。

## 6. 批次 5：`sent` 收窄，做法一加二（P1-2）

依赖批次 3、4 已合并。

**现状**：请求里没核验的值的摘要经 `Judgement::sent` → `Observation::sent` → `note_request_sent` 永久记进 `SessionContext::sent`，之后任何响应都不学（`context.rs` 的 `learn`）。探针 `probe_e15_search_by_id_then_open`。

**行为规格**

- **做法一**：排除只对“带这个值的那次请求的响应”生效，不再记进会话。之后别的请求的响应展示同一个值，照常学。
- **做法二**：在当次响应里，请求以**输入**发出的值（`value_kind` 为 `input`：查询、表单、JSON 里非引用键下的值），如果响应把它放在**类似标识的字段**里，算源站展示，学。请求以**引用**发出的值（路径段，以及 `value_kind` 为 `reference` 或 `route` 的值）在当次响应里的回显仍然不学。
  - “类似标识的字段”只认 JSON 响应：字段名最后一段满足 `is_id_like`，或站点声明过它是标识（`kind::declares`）。**HTML 响应里的 `link` 和 `value` 不算**：搜索页的分页链接会把搜索词原样放进 `href`，那是回显不是展示。
  - 正文不是结构化数据的请求（`truncated`）不适用做法二，当次响应里出现请求的任何词都不学，和现在一样。
  - 档位机制的 `echo` 不变。

**改动点**

- `engine.rs`：`plan_values` 把没核验的值分成两组摘要，`Judgement` 相应加一个字段（例如 `typed`：以输入发出的值）；`sent` 只留以引用发出的值和整段请求的词。`Observation` 加同名字段，`xshield-edge/src/proxy.rs` 的 `RequestContext` 多存、多传一份。
- `observe`：学习之前先从这次响应的值里去掉 `sent` 命中的；`typed` 命中的只有在“类似标识的字段”里才保留。登录响应暂存、身份声明、地址上下文都用过滤后的值。
- `context.rs`：`SessionContext::sent`、`sent_overflow`、`note_sent`、`note`、`stop_learning`、`SentRecord`、`sent_record`、`inherit_sent`、`SENT_MAX`，以及 `learn` 和 `declare_identity` 里对 `self.sent` 的检查全部删除；`engine.rs` 的 `note_request_sent`、`stop_learning` 一并删除。PR #213（伪造凭证不建会话，2026-11-13）加的暂存也在这里删：`PendingSent`、`PendingRecord`、`PENDING_MAX`、`PENDING_VALUES_MAX`、`ContextStore::pending`、`ContextStore::note_sent`、`ContextStore::stop_learning`、`SessionContext::sent_len`，以及 `ContextStore::session` 里带入暂存的那一段和 docs/01 §1.2 讲暂存的段落。删除后“凭证没有会话时被拒请求的值”不再记录，这与做法一一致。
- 整段请求的词超过 5000 个时（原来的 `SENT_MAX` 分支），改成“这次响应什么都不学”：`Judgement` 和 `Observation` 各加一个布尔字段传递。
- **按词回声的缺口（2026-11-13 10:15 UTC 补充，设计线程验收时在 `main` 上复现）**：`token_digests` 按 `[A-Za-z0-9-_.@+]` 之外的字符分词，含 `/`、`=`、`:` 的值（base64 编号、`user:42` 这类复合编号）整体的摘要不在 `sent` 里，源站回显时被当成新值学进上下文，也会作为登录候选暂存。批次 3 之后只有整段正文的请求还走 `token_digests`，本批把它补上：过滤响应的值时，“`sent` 命中”定义为**整个值的摘要在 `sent` 里，或者把这个值按 `token_digests` 同一套规则分词后至少有一个词且每个词的摘要都在 `sent` 里**。分词函数提成一个，两处共用。这条规则对学习、登录暂存、身份声明、地址上下文同样生效。
- **STOP**：如果发现 `sent` 还有本规格没提到的用途（除了上面列的），先问验收方再删。

**必须的测试**

1. `probe_e15` 改成回归测试并断言：搜 `q=20261113001`，JSON 响应 `{"results":[{"id":"20261113001"}]}` → `new_values >= 1`，随后 `GET /api/orders/20261113001` 为 `fast_allow`。
2. 做法一：请求以引用发出没见过的值（路径里的编号，观察模式或 Jev 放行后转发），当次响应回显 → 不学；之后**另一个请求**的响应在 `id` 字段展示它 → 学，再访问为 `fast_allow`。
3. 引用回显不洗白：`GET /api/patients/8` 的响应里有 `{"id":"8"}` → 不学，再次请求仍然交 Jev。（已有同类测试就保留并指出。）
4. 输入放在非标识字段里回显（`{"query":"20261113001"}`、`{"note":…}`）→ 不学。
5. HTML 响应把搜索词放进 `href` 的查询串 → 不学。
6. 响应下发新凭证时，新会话不学当次请求以引用发出的值的回显（替换原来 `inherit_sent` 的测试）。
7. 整段请求（`text/xml`）的响应里出现请求里的词 → 不学；词超过 5000 个 → 这次响应什么都不学，但下一次响应照常学（原来是整个会话停止学习）。
8. 按词回声：整段请求（`text/xml`）的正文里有 `aaaaaaaaaa/bbbbbbbbbb==` 和 `user:42`，JSON 响应在 `id`、`token` 字段里回显它们 → 都不学，也不作为登录候选暂存；响应里另一个请求没发过的值照常学。响应值 `user:43`（`43` 不在请求里）照常学。
9. `context.rs` 里依赖已删除项的测试删掉或改写，PR 里列出。
10. 靶场加一个场景：搜编号再打开结果 → 放行；并确认现有的回显类场景（README 里找“回显”）结果不变。

**文档**：docs/01 §1.2（什么算已见、`sent` 的新范围）、docs/07 §7.4.7、CHANGELOG。docs/01 §1.2 里写明接受的风险：源站搜索不按权限过滤时，搜到的编号可以读；值先被存进源站、之后在标识字段里展示时会被学。

**验收标准**：10 条通过；`grep -n "sent_overflow\|inherit_sent\|SENT_MAX" crates -r` 无结果；靶场全量通过。

## 7. 批次 6：批量赋值的值进判定（P2-1）

依赖批次 3 已合并。

**现状**：JSON 的布尔值不提取；小写单词在非标识键下是惰性值。`{"role":"admin","isAdmin":true}` 是 `fast_allow`、0 次调用（探针 `probe_e2_mass_assignment`）。

**行为规格**

- JSON 布尔值提取为 `"true"`、`"false"`（`walk_request` 的 `Value::Bool`）。`null` 仍不提取。普通键下它们是小写单词，仍是惰性值，不影响快速放行。
- **权限类键**下的值不算惰性：把键名用 `xshield_core::kind::kind_words` 拆成词，任何一个词是 `role`、`roles`、`admin`、`administrator`、`superuser`、`staff`、`permission`、`permissions`、`privilege`、`privileges`、`scope`、`scopes` 之一，就算权限类键。如果 `kind_words` 拆不出 `isAdmin`、`is_admin` 里的 `admin`，在 `values.rs` 里自己按驼峰和下划线拆，**不要改 `kind_words`**（对象表在用）。
- `value_kind` 对权限类键返回新的种类 `privilege`。
- `ACCESS_INSTRUCTIONS` 加一句：`kind` 为 `privilege` 的值授予角色、权限或管理员标记；注册、修改自己资料这类请求里出现它，给自己或新账号提升权限的，答 DENY；管理员在管理别的账号时设置角色不算。措辞可调。指令版本号随之更新。
- `tests/security-lab/fake_jev.py`：`kind` 为 `privilege` 且值是 `admin`、`true`、`root`、`superuser` 之一时 access 答 DENY。

**必须的测试**

1. `values.rs`：`{"role":"admin","isAdmin":true,"deleted":null,"done":true}` → `role`、`isAdmin` 两个值非惰性，`done` 惰性，`deleted` 不出现。
2. `values.rs`：`payroll`、`controller`、`stroller` 这类只是包含 `role` 字母的键不算权限类键；`userRole`、`is_admin`、`user_permissions`、`scope` 算。
3. `engine.rs`：照 `probe_e2`，`PATCH /api/profile` 带 `{"role":"admin","isAdmin":true}` → 不是 `fast_allow`，调用 1 次，state 里两个值的 `kind` 是 `privilege`。
4. `engine.rs`：`{"completed":true,"title":"x"}` 这类普通布尔值的请求，判定路径和调用次数与改动前相同。
5. 靶场加场景：注册或改资料时带 `role=admin` → 403、`jev_deny`；`tests/security-lab/README.md` 加行。

**文档**：docs/01 §1.3 和 §1.5、docs/02 §2.2（`kind` 的取值）、docs/04 里把批量赋值写成“不在范围内”的句子改掉。PR 描述里写明：真实模型是否按这句指令判拒没有验证，需要用户提供密钥跑 `live_jev` 才能确认。

**验收标准**：5 条通过；靶场全量通过。

**并入本批的一条（2026-11-13 18:45 UTC，批次 3 验收时记下）：字段名的源站改写。** PHP 解析查询串和表单时会改字段名：去掉开头的空白，把空格、`.` 和没有配对的 `[` 换成 `_`。所以 `patient.id=8`、`patient%20id=8`、`patient[id=8` 在 PHP 源站都是 `patient_id=8`，网关里的位置却是另一个名字，对不上对象表的位置（档位收紧因此不生效）。批次 3 只补了“名字两端有空白时再按去掉空白的名字读一次”。本批改字段名相关逻辑时一并处理：`pairs` 里名字按 PHP 规则改写后与原名不同的，在改写后的名字下再读一次（值不变），查询串和表单都适用；加值级测试和一条靶场场景。`loose_pairs`（没有类型、不是严格表单的正文）现在先判断、去空白再做百分号解码，`%20patient_id=8` 只读成 ` patient_id`；本批让它和 `pairs` 共用同一条名字规则（解码后再去空白、再改写）。批次 3 的实现线程把现成的补丁和两条测试存在 `designs/waf-batch6-field-name-readings.patch`，从它开始。

## 8. 批次 7：置信度门槛（P2-2）

仓库和项目文件里没有可用的概率分布数据（`waf-batch10` 报告里没有概率，`waf-audit` 只提到个别值 0.53、0.55），分布要从部署环境的 `decision_log` 取。请用户或有数据库访问的线程在控制库上跑：

```sql
SELECT width_bucket(jev_confidence, 0.3, 1.0, 14) AS bucket,
       min(jev_confidence) AS low, max(jev_confidence) AS high,
       count(*) FILTER (WHERE decision_path = 'jev_allow') AS allows,
       count(*) FILTER (WHERE decision_path = 'jev_deny') AS denies
FROM decision_log
WHERE jev IS NOT NULL AND jev_confidence IS NOT NULL
GROUP BY 1 ORDER BY 1;
```

`jev_confidence` 的算法在 `xshield-postgres/src/decision_log_store.rs:783`，开工时先读它，确认它是不是下面规格里用的那个量；不是的话把查询改成直接从 `jev->'access'`、`jev->'attack'` 取。

**数据和数值（2026-11-13）**：test-env 的分布在 [jev-confidence-distribution.txt](jev-confidence-distribution.txt)，`jev_confidence` 就是下面规格用的量（两个问题最高项概率的较小值）。`jev_allow` 共 357 条，没有低于 0.5 的；分布没有明显的断点，0.85 以上才集中（283 条）。各门槛会让多少条现在的放行变成“不可判定”：

| T | 受影响的放行 | 占 357 条 |
|---|---|---|
| 0.60 | 19 | 5.3% |
| 0.70 | 38 | 10.6% |
| 0.80 | 57 | 16.0% |
| 0.85 | 74 | 20.7% |

验收方的建议是 **T = 0.60**：数据里没有标注哪些低把握放行是错的，分布也给不出天然的切点，所以先只去掉接近平手的放行（最高项不到 0.6，意味着其余两项合计超过 0.4）；每提高 0.05 约多拒 2 到 3 个百分点的放行，默认 `on_jev_unavailable = deny` 下这些都是 403。样本来自 test-env 的测试流量，不代表生产；有效性验证跑出带标注的结果后再按误拦和漏拦调整。已向用户发决定卡，回复前按 0.60 规划。

真实模型的一条佐证（2026-11-13，功能级越权线程的真实回归，`designs/function-level-authz-live-regression-result.md`）：商店的开放重定向 `GET /redirect?to=https://example.org/x` 三遍都答 `attack` 为 BENIGN 0.53 到 0.56（ATTACK 0.41 到 0.45），现在被放行；门槛 0.60 会把它变成不可判定，按 `on_jev_unavailable` 处理。批次 7 的测试里加一条与它同形的用例（BENIGN 0.55、ATTACK 0.43 → 不可判定）。

第二条佐证（2026-11-13，`b48c711` 上的探测，[../designs/waf-batch2-live-probe-result.md](../designs/waf-batch2-live-probe-result.md) 第 4 条）：批次 2 的指令合入后，只靠路径的攻击探测的 ATTACK 概率比旧提示词低约 0.1（`/.git/config` 0.55 变 0.42，`/backup.sql` 0.52 变 0.42，`/h2-console` 0.34 变 0.24，开放重定向 0.43 变 0.37），只量了一遍。这几条目前都由 `access` 判拒，结论没变；但 `attack` 这一问上它们现在是 BENIGN 0.58 上下，门槛 0.60 正好卡在这附近。批次 7 的测试里再加一条：`access` 答 DENY、`attack` 答 BENIGN 0.58 的请求仍然是拒绝（拒绝不设门槛，不能因为另一问低把握变成不可判定）。

**带标注的真实站点数据（2026-11-13 15:45 UTC，`/mnt/project-files/acceptance/batch6/real-site-rerun-b48c711.md`“置信度门槛扫描”）**：test-env 上 Juice Shop 站点一个窗口的 353 次模型放行、219 次模型拒绝，套件里 100 个良性请求、220 个攻击请求。

- 门槛 0.60 让 19 次放行（5.4%）变成不可判定，其中套件良性请求 7 个；30 个漏拦一个也拦不下（它们的放行把握在 0.63 到 0.91）。`on_jev_unavailable: deny` 的站点上误拦率从 7.0% 升到 14.0%。
- 要拦下第一个漏拦要 0.65（拦 2 个，代价 10 个良性），拦下批量赋值那 10 个要 0.75（代价 16 个良性）。这 30 个漏拦都是注册接口的探针，模型是有把握地答了放行，靠门槛分不开；其中批量赋值由批次 6 从 state 内容上解决。
- 拒绝一侧：7 个误拦里 5 个的拒绝把握在 0.50 到 0.60，80 个拦对的请求都在 0.70 以上。

验收方据此改了建议：**暂缓批次 7**。当初建议 0.60 时写明“有效性验证跑出带标注的结果后再按误拦和漏拦调整”，现在标注数据说这个门槛在这个站点上只增加误拦。只有一个站点、一种套件，不能说门槛永远没用，所以 P2-2 保留为未解决，等更多站点的标注数据再定。这是用户选过的数值，是否暂缓由用户决定；业主 2026-12-15 决定维持暂缓（PR #336），决定前批次 7 不合并。备选：保持 0.60（接受误拦上升，换来“接近平手不放行”）；降到 0.55（10 次放行受影响，3 个良性，同样拦不下漏拦）。

拒绝一侧的现象只记录不动手：把低把握的拒绝改成不可判定，在 `deny` 站点上结果不变，在 `allow` 站点上是放宽防护，只凭一个站点的 7 个样本不提这个改动。

**行为规格**（`T = 0.60`，写成代码常量 `ALLOW_CONFIDENCE_MIN`，不做成配置）

- 放行要求 `P(ALLOW) >= T` 且 `P(BENIGN) >= T`。
- 口径（有效性方案按门槛扫描时用同一个）：比较的量是判定记录里 `jev.access.ALLOW` 和 `jev.attack.BENIGN` 两个概率的较小值，放行时它等于库里的 `decision_log.jev_confidence` 列；**恰好等于 `T` 算放行**（`>=`）。字段名不新增、不改名。
- 最高项是 ALLOW 和 BENIGN 但有一个低于 `T` → 不可判定，失败码用新的 `JEV_LOW_CONFIDENCE`，按 `on_jev_unavailable` 处理。
- 拒绝不设门槛：最高项是 DENY 或 ATTACK 就拒，和现在一样。
- 多批请求（批次 2）逐批套用这条规则。

**改动点**：`state.rs` 的 `conclude` 和 `Conclusion` 的使用处、`engine.rs` 的 `ask_jev`；新失败码的下游：`web/console/src/api/types.ts`、`lib/vocab.ts`、`lib/explain.ts`、`lib/filter-dsl.ts`、`schemas/decision-record.schema.json`、docs/06 的失败码表、docs/07 的失败码表；docs/02 §2.3。就绪检查里加一项“低把握放行 N 次”是否要做，开工前问验收方。

**必须的测试**：门槛两侧各一例（恰好等于 `T` 放行）；只有一个问题低于门槛；DENY 0.4 仍然拒；多批里一批低于门槛；`allow` 和 `deny` 站点各一例；`verdicts_follow_the_most_probable_options` 按新规则更新。

## 9. 批次 8：请求头和非会话 Cookie 进攻击判定（P2-3）

依赖批次 6 已合并（两批都改指令和 `plan_values`）。

**行为规格**

- 网关把请求头的名和值交给判定：`RequestFacts` 加 `headers: &[(String, String)]`（名小写）。判定记录里仍然只存头的名字，不变。
- 只有**含特殊字符**的头值和 Cookie 值才成为请求值。特殊字符：`'`、`"`、`<`、`>`、反引号、`$`、`{`、`}`、`|`、`\`、控制字符（制表符除外）、连续的 `..`。原值和百分号解码后的值任何一个含有就算。
- 不看的头：会话凭证所在的头或 Cookie、`authorization`、`proxy-authorization`、`cookie`（按单个 Cookie 处理）、名字命中 `is_secret_name` 的头和 Cookie、`sec-` 开头的头、`if-none-match`、`if-match`、`if-range`、`content-type`。
- 位置写 `header.<名>` 和 `cookie.<名>`，`value_kind` 返回 `header`，没有键，永远不算已核验，长值照批次 2 分片。
- 为了不让一个稳定的头值（例如带引号的 Cookie）让该会话的每个请求都去调用模型：请求被 Jev 放行后，把这次送判的每个头值按“头名加值”的摘要记进会话的放行缓存（复用 `cache_allow`，时长同放行缓存）；之后同一会话再带同样的头值，命中缓存就不再作为请求值。判拒不缓存。
- 请求的放行缓存键要包含送判的头值。
- `ATTACK_INSTRUCTIONS` 加一句：`header.*` 和 `cookie.*` 位置的值是请求头和 Cookie，同样检查。`ACCESS_INSTRUCTIONS` 加一句：`kind` 为 `header` 的值不选择对象。指令版本号更新。

**必须的测试**

1. 普通浏览器请求头（真实的 Chrome `User-Agent`、`Accept`、`Accept-Language`、`Referer`、`sec-ch-ua`、`If-None-Match: W/"abc"`）→ 没有任何头值成为请求值，原本 `fast_allow` 的请求仍然 `fast_allow`。
2. `User-Agent: ${jndi:ldap://x/a}`、`X-Forwarded-For: 1' OR '1'='1`、`Referer` 里有 `%27`、Cookie `theme=<script>` → 各自成为请求值并送判，假 Jev 判 ATTACK 时拒绝。
3. 会话凭证的头和 Cookie、`Authorization`、名字含 `token` 的头：值不出现在任何 state 和 trace 里。
4. 头值放行后同一会话带同样的头值再发别的请求 → 不因这个头再调用；换一个值 → 再判。
5. 头值判拒后重发 → 仍然送判。
6. `xshield-edge` 的场景测试：头里带注入的请求端到端被拒。靶场加一个场景。

**文档**：docs/01 §1.3、docs/02 §2.2 和 §2.6（外发数据多了哪些）、docs/07 §7.4.2；写明边界：不含上述特殊字符的头值不判。

## 10. 批次 9：放开 413

数值已由用户确认（2026-11-13：1 MiB、16 批）。方案在评审文档 P0-1 节第 6–10 点，它取代 P1-5 的 413 部分和 P2-7。16 批预算、排序和“攻击判定不完整”的标记已经在批次 2 实现（3.4），本批直接沿用，不另做一套。代码等批次 3、8 合并后开工，下面的设计说明可以提前写。

开工的第一步不是写代码，而是交一份设计说明给验收方（写在线程里即可），回答：

1. Pingora 现在的重放缓冲上限是多少、能不能调；`request_filter` 里读完 1 MiB 正文后怎样把它交给上游。如果不能在 `request_filter` 里读，在 `request_body_filter` 里攒够再判是否可行，判拒时上游已经收到请求头会有什么后果。
2. 分块传输的请求怎样缓冲到上限。
3. 超过 1 MiB 的正文怎样边转发边不判，multipart 的文件部分怎样流式转发。

规格要点（数值确认后细化）：正文不超过 1 MiB 的全部提取，引用全部核验；JSON 里内嵌的 base64 长串不送判，只记长度；需要送判的文本每个请求最多 16 批，短值和引用优先，超出部分照常转发并在判定记录里标“攻击判定不完整”；超过 1 MiB 的正文只判路径和查询，记录里标明；multipart 超过 1 MiB 时判前 1 MiB 里完整的文本字段和文件名；观察模式和拦截模式行为一致，都不再有因为大小而来的 413。

**批次 3 留给本批的一条（2026-11-13 17:25 UTC）：** 批次 3 之后同一段内容可能被读几遍（一个部分至多 8 个名字，原文加 base64、quoted-printable 解码各一遍；表单类型或没有类型的正文按 JSON 和表单各读一遍）。正文上限是 48 KiB 时最坏约 1 MiB 的请求值，可以接受；上限放到 1 MiB 后最坏是二十几 MiB。本批的规格里要给“请求值总字节数”加上限（建议正文大小的 4 倍），超过时多出来的读法不再展开，请求 `truncated = true`，并加一条测试。

## 11. 批次 10：按路由平时的正文大小决定超预算是否放行

**状态（2026-12-14 核对）**：已合并，PR #307（`5578d677`）。合并时阈值取起始值（正文超过 8 KiB、7 天内至少 300 个样本、超过一半的请求不到一半）。功能提交说明写「These are starting values, to be confirmed」；同一 PR 的一条后续提交说明写「The thresholds for issue #265 are confirmed」；PR 描述也写「阈值已由用户确认」，但仓库里没有对应的用户决定记录；2026-12-07 交接记录（`b95caba4:HANDOFF.md` 第 20 行）仍列 PR #307 描述第 2–7 项为待业主决定，git 历史中没有这些项的后续决定记录。**业主决定（2026-12-15，PR #336）**：维持起始阈值（超过 8 KiB、7 天内至少 300 个样本、超过的样本严格不到一半），接受残留风险 A、B；第 2–7 项的处理见 PR #336 正文。残留风险 A（业主接受）：8–128 KiB 的请求体也计入学习样本，约 300 个这样的请求可能把一个小路由改为大路由；找不到既不误判真正大路由、又能挡住这种翻转的计数规则。残留风险 B（业主接受）：清除不改写历史，带 `auto_body`、`refuse` 或 `small_bodies` 的历史行会让旧版本报 `CorruptHistory`、`InvalidStoredSpec`，历史接口返回 500。现行说明见 [CHANGELOG.md](../../../CHANGELOG.md) 的 Unreleased 中标注 #265 的条目。下面是合并前的规格。

用户已同意方向：学习每条路由平时的正文大小，平时就大的路由超预算时放行（批次 9 的行为），平时很小的路由突然来了超大请求不放行。学习数据不足的路由按“平时就大”对待，不因此拒绝。

等批次 9 合并并有一段观察数据之后再细化。阈值（多大算超出、需要多少样本）用观察数据提出，给用户确认后才开工。

## 11a. 批次 11：伪造凭证的会话只能挤掉自己地址的会话，只能花自己地址的额度

**已合并**：PR #218（`8af2b5f`，依赖 PR #213）。现状见 [docs/01 §1.2](../../01-request-flow.md#12-会话与上下文)（会话表满时的淘汰规则，以及拥有很多地址的攻击者仍能做到的残留边界）和 [docs/02 §2.5](../../02-jev.md#25-延迟费用与限流)（同一来源地址的会话额度合计为单会话上限的 10 倍，固定倍数，不是配置项）。规格全文在 git 历史里（`001ecce5` 的本文件第 11a 节）。

## 12. 等用户确认的事项

| 事项 | 影响批次 | 状态 |
|---|---|---|
| 置信度门槛的数值 | 7 | 用户 2026-11-13 12:44 UTC 选定 0.60。15:45 UTC 的真实站点标注数据显示它有代价没有收益，验收方建议暂缓批次 7；业主 2026-12-15 决定维持暂缓，门槛不改 |
| 1 MiB 缓冲上限、每请求最多 16 批、超出部分转发并标记 | 9 | **已确认**（2026-11-13） |
| 16 批预算用于 48 KiB 以内的请求 | 2、3 | **已确认**（2026-11-13），规格在 3.4 |
| 路由正文大小的阈值和样本数（8 KiB、300 个、过半）；另有 PR #307 描述第 2–7 项 | 10 | PR #307 描述和提交 `6615e59d` 写已确认，提交 `d870357e` 写起始值待确认，没有决定记录（第 11 节），业主 2026-12-15 决定维持起始值并接受残留风险 A、B（PR #336） |
| 批次 9 读正文的做法 | 9 | **已确认** vendor 一份 pingora-core 改重放缓冲常量（2026-11-13 12:44 UTC，设计线程的决定卡），落地要求见 `044506db:docs/design-records/plans/waf-batch9-design.md`（文件已删）1.5 和 6 |
| 同一来源地址所有会话合计的 Jev 调用上限（建议单会话额度的 10 倍） | 11 | **已确认**（2026-11-13 14:23 UTC，决定卡）：加，10 倍，固定值 |

## 13. 验收方对每个 PR 做的事

1. 对照本文件逐条核对行为规格和“必须的测试”，缺一条不通过。
2. 自己拉分支重跑 AGENTS.md 表里对应的检查，不采信 PR 描述里的结果。
3. 读完整 diff：有没有规格外的改动、`#[allow]`、被改弱的旧断言、生产路径上的 `unwrap`、凭证或口令字段进入 state 或日志的新路径。
4. 对绕过类批次（1、2、3、6、8）自己写对抗用例试一遍，不只跑 PR 自带的测试。
5. 文档、CHANGELOG、指令版本号、靶场 README 是否同步。
6. CI 全绿后合并；不通过时在 PR 里写明具体哪条、怎么改。
7. 合并前在合并后的头上跑一遍有效性流水线（`python3 scripts/measure_effectiveness.py`）。这个修复对应的 `known_gap` 回归用例（`tests/security-lab/effectiveness/regressions.py`）必须在同一个 PR 里翻成 `must`；`must` 通过率 100%；意外通过只允许是别的 PR 已知留下的（`b48c711` 上是 `p0-1-multipart`、`p0-1-long-value`、`p1-9-big-form`，由有效性批次 8 补翻）。仓库里没有对应用例的修复（如批次 11），合并时告诉协调者由有效性线程登记。
8. 改了发给 Jev 的 state 形状或指令文字的批次（2、3、6、7、8），合并前先请持有密钥的线程用真实模型探测一遍，结果看过再合并。假 Jev 只看列出的值，量不出模型对 state 其余部分的反应（3.5 的缺陷就是这样漏过去的）。
