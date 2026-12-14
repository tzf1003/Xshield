# `org` 档位判定的学习、提议与验收设计

- **关联 Issue**：[#259](https://github.com/tzf1003/Xshield/issues/259)
- **日期**：2026-11-29 起草，2026-11-30 按实现分支 `claude/issue-259-impl`（提交 `608b00fa`）核对后定稿（对照的 `main` 提交为 `09cd9cc9`）
- **状态**：已实现（PR #299，提交 `77ced408`，关联 issue #259）。本稿是设计记录；§0.2 的核对对照的是 `09cd9cc9`，现行行为以 [docs/07](../../07-console-architecture.md) §7.9.16 和 [CHANGELOG](../../../CHANGELOG.md) 为准
- **前置背景**：[docs/07 §7.9.16](../../07-console-architecture.md#7916-对象表的档位与可靠性w3)、用户 2026-11-03 的决定（`044506db:docs/design-records/designs/ownership-tiers/handoff.md`，文件已删）、[self-tier-verification.md](self-tier-verification.md)、[learning-quality.md](learning-quality.md)

---

## 0. 结论与现状核对

### 0.0 要解决的问题

docs/07 §7.9.16 写明：“`org` 与介于两者之间的情况：规则不判断，不提议。`org` 需要每个单位的机构，留给学习代理，本次不实现。”现在的后果有两条：

1. **学不出 `org`**：同机构共享、跨机构隔离的接口（诊所的机构患者池、多租户的工作空间列表）只能由管理员手工标 `tier: org`，学习不给提议。
2. **站点有多个机构、每个机构有多个用户时，会学错档位**（规则不看机构，声明与否都一样）：`response_stats` 只数“被几个单位见到”，同机构多用户共享的值被算成“被两个单位以上见到”，达到 900‰ 就提议 `public`。管理员若确认，写请求位置的 `accepts_public` 会被学成 `false (high)`，同机构合法的“看了同事的患者再改”变成 `attempt: over_privilege`，被送 Jev 判拒（误拦）。这条是现有规则的缺陷，不依赖是否做 `org`。

用户已定（Issue #259）：先出设计稿确认，确认前不改判定行为。本稿只给方案，不含任何代码改动。

### 0.1 核心结论

`org` 档位（同机构共享、跨机构隔离）可以**复用现行 v4 绝大多数基础设施**以最小增量落地，**无需源站接入 SDK、无需新增学习表、无需扩展请求侧配置字段**，但必须先修补现有代码里的两个关键缺口，再决定运行期校验深度（存储上只给 `object_response_evidence` 加 `org_label`、`proven_below` 两列，给 `object_tier_judgements` 加 4 列，见 §2.2）：

1. **修复多用户机构被误学为 `public` 的现存缺陷**：当前 `crates/xshield-core/src/context/learning.rs` 的 `response_stats` / `judge_tier` 仅按“是否被 ≥ 2 个单位（用户）看到”判断共享。在一个多机构、且每个机构有 ≥ 2 个用户的站点上，`org` 档位接口在同机构多用户间 100% 共享，现行规则会将其误判为 `tier: public, reliability: high`；若写请求位置学成 `accepts_public: false, high`，会直接导致**同机构合法操作被误拦（`attempt: over_privilege`）**。
2. **明确规则提议与人工兜底的分工**：首期由规则基于站点已有的 `identity: org` 声明和 `object_response_evidence` 扩展列 `org_label`、`proven_below` 产出 `tier: org` 提议；在没有 `identity: org` 或数据落入“介于两者之间”（如科室级/部分协作共享）时，规则不下结论、不提议 `org`，由既有会话上下文与 Jev 兜底；学习代理（`object_agent`）暂不作为首期阻塞前提，可作为二期灰区提示增强。
3. **补充运行期“换机构不重登”边界校验（推荐但需拍板）**：现行 `tier_proves` 对 `Tier::Org` 无条件返回 `true`。当会话在一次会话内切换机构时（[docs/07 §7.9.15](../../07-console-architecture.md#7915-对象表的身份位置w1) 已支持不重登更新 `org`），建议记录来源观察时的机构并在切换机构后收回旧机构 `org` 证明，回退给 Jev 判定。

### 0.2 与现行 v4 代码的对齐核对

下表核对了截至 `09cd9cc9`（与文首对照的是同一个提交）仓库中已存在与仍缺口的能力（均经源码与 Schema 实查确认）：

| 层次 | 已有实现（可直接复用） | 缺失 / 隐患（本设计要解决） |
|---|---|---|
| **配置与 Schema** | `Tier::Org`、`IdentityRole::Org`、`ObjectSlot.tier`、`schemas/site-config.schema.json`、`schemas/decision-record.schema.json` 已原生支持 `"org"` 与 `identity: "org"` | 无新字段需求（做减法评估见 §2.2、§2.5） |
| **网关采集（`xshield-judge`）** | `SessionIdentity` 已提取 `identity: org`（`ORG_DOMAIN = "identity.org"` 16 位键控哈希），写入 `trace.session.identity.org`；响应已记录 `trace.response.fingerprints` | `Origin` 未记录观察当时会话的 `org`；`tier_proves` 对 `Tier::Org` 无条件证明；`cache_key` 未带 `session.org` |
| **学习存储（`xshield-postgres`）** | `object_response_evidence`（迁移 `0010`）按 `(site, kind, slot, unit, day)` 存指纹；`object_tier_judgements` 的 `CHECK` 已允许 `'org'` | `object_response_evidence` 仅存 `unit`（用户/会话），**未存 `org_label`**，无法按机构分组聚合；`complete` 只有“整条是否被截断”一位，机构列表超过 8 条时永远为假，**没有值感知的完整度**（§2.3 (2)） |
| **学习规则（`xshield-core` / `xshield-control`）** | `judge_accepts_public` 已把 `Tier::Org` 视为 `non_public`；`tiers::judge` 仅对全 `Tier::Public(High)` 收紧；`judge_tiers` 框架完整 | `judge_tier` 未判 `Tier::Org`；更严重的是 `response_stats` 将同机构多用户共享误算入 `shared`，会把多用户 `org` 判成 `public` |
| **控制台与驳回** | `JudgementEditor.tsx`、`JudgementPanel.tsx`、`SessionPanel.tsx`、`vocab.ts` 已支持 `"org"`；PR #280（`402d8473`）开放了响应侧 `object_positions` 的类别驳回；`judgement/dismiss` 已支持档位驳回 | 档位提议展示缺“机构数 / 跨机构共享率 / 机构内共享率”证据字段；`object_tier_judgements` 只有同档位永不重提，未对齐 PR #280 的翻倍重提语义 |
| **靶场（`tests/security-lab`）** | `clinic_origin.py` 已定义 `ORGANIZATIONS = ("ORG-1", "ORG-2")`、`GET /api/home doctor.org`（`identity: org`）及 `doctors[].org` | `clinic_origin.py` 尚无 `tier: org` 的真实患者/业务接口，也无跨机构 IDOR 探针和 L2 `org` 评分案例 |

---

## 1. 产品边界与安全约束

### 1.1 `org` 与 `self` / `public` / `admin` / “介于两者之间”的区分

从数据可见性与跨单位重叠维度，四类响应归属档位与“介于两者之间”的严格区分如下：

| 类别 | 数据可见边界 | 跨用户共享度（全站） | 机构内共享度 | 跨机构共享度 | 判定与学习行为 |
|---|---|---|---|---|---|
| **`self`**（`Tier::Own`） | 仅当前登录用户本人可见（如“我的患者”） | 极低（`≤ 10‰`） | 极低 | 极低 | 证明会话见过且排除 `over_privilege` 收紧；`self` 优先于 `org` 判出 |
| **`org`**（`Tier::Org`） | **同机构共享、跨机构拒绝**（如诊所/分院患者池、多租户工作空间列表） | 中高（随单机构人数增加而升高） | **极高**（`≥ 900‰`） | **极低**（`≤ 10‰`） | 证明同机构会话见过、排除公共来源收紧；**跨机构/切机构后不得复用旧机构 `org` 证明**（见 §2.5） |
| **`public`**（`Tier::Public`） | 全站或跨机构广泛可见（如公开医生目录、全院患者搜索） | 极高（`≥ 900‰`） | 高 | **极高**（`≥ 900‰`） | 结合写位置 `accepts_public: false (high)` 触发 `attempt: over_privilege` 送 Jev DENY |
| **`admin`**（`Tier::Admin`） | 仅管理员会话拿到 2xx，普通会话被拒绝 | — | — | — | 仅对 `role = admin` 会话算正证；普通会话不证明 |
| **介于两者之间** | 科室/小组/项目协作者共享、单用户混杂个人与共享项、或无法归因到机构边界的列表 | 中间地带 | 不足 `900‰` 或仅局部重叠 | 落在 `10‰ ~ 900‰` 之间 | **规则不下结论、不提议**，保持无 `tier`（走既有会话上下文 + Jev 判定） |

> **关键边界说明**：Xshield 不做静态权限模型推理。一个接口若在业务上只应同科室可见（如医院内“内科共享、外科不共享”，而同一个机构里既有内科也有外科），它在 `org` 维度上的**机构内共享度达不到全机构高共享**（内科患者只被内科医生见过，外科医生没见过），因此应当落入“介于两者之间”而不被自动标成 `org`——否则一旦某天允许同机构共享，外科医生就能借同机构身份访问内科患者。

### 1.2 安全红线约束

1. **不要求源站接入 SDK**：机构身份与业务对象指纹完全从反向代理经过的源站 2xx JSON 响应中观测，不修改源站业务代码，不依赖源站下发专用校验协议。
2. **身份来源可信原则**：机构身份**只认对象表声明的 `identity: "org"` 响应位置**（`ObjectMap::identity_of` 给出 `IdentityRole::Org`），且只从 2xx JSON 响应读取、经回声排除（[docs/07 §7.9.15](../../07-console-architecture.md#7915-对象表的身份位置w1)）。严禁从请求参数、未核验 HTTP 请求头或自行解析未经声明的 JWT 载荷提取机构。
3. **凭证与业务数据脱敏**：
   - 会话凭证与口令类字段不得原样写日志或发给 Jev；
   - 机构标识与业务对象值沿用 `crates/xshield-judge/src/context.rs` 的键控 HMAC 截断标签：`org` 使用 `ORG_DOMAIN = "identity.org"` 的 16 位十六进制标签（`trace.session.identity.org`），响应值使用按站点派生的 16 位指纹（`trace.response.fingerprints`），数据库与学习代理均**不存储原文**；
   - 判定日志只用于学习与排查，不作为授权放行依据；Jev 超时/出错/UNKNOWN 仍按站点 `on_jev_unavailable` 处理，不得默认放行。

### 1.3 `org` 归属信号来源方案对比与推荐

在不要求源站接入 SDK 的前提下，获取 `org` 归属信号有四条候选路径：

| 方案 | 原理 | 优点 | 缺点与安全风险 | 结论 |
|---|---|---|---|---|
| **方案 1：对象表 `identity: org` + 响应指纹跨机构分布** | 管理员标出一个返回当前会话机构 ID 的响应位置（如 `GET /api/home doctor.org`），网关记录 `trace.session.identity.org`，学习按 `(unit, org)` 统计指纹跨机构/机构内共享率 | 零 SDK、不存原文、复用 W1/W2 已有底座；有明确物理租户边界；可同时支撑运行期切机构校验 | 需要管理员在对象表勾选一个 `identity: org` 位置（每个站点只需配 1 处） | **推荐为主路径** |
| **方案 2：无 `identity: org` 时的跨会话共现图谱聚类** | 仅根据用户/会话看到的响应指纹构造二分图/共现图，识别相互隔离的连通子图作为隐含“机构” | 无需管理员配置 `identity: org` | 无法区分“真实租户”与“按科室/部门/查询词分簇”；极易被少数跨群共享桥接破坏；**无法识别单人机构**；运行期不知道新会话属于哪个簇，无法防止跨机构访问或切机构复用 | **不作为自动提议依据**；仅可作为未来诊断提示（发现多簇孤立现象时提示管理员去标 `identity: org`） |
| **方案 3：学习代理（`object_agent`）语义分析** | 把脱敏后的接口路径、字段结构、流向及共享统计发给代理模型，请其判断是否 `org` | 能理解 `/api/tenant/...`、`/api/org/...` 等业务语义，辅助识别灰区接口 | 有模型调用成本与幻觉风险；若站点未配 `identity: org`，LLM 只能看名字猜；[docs/07 §7.9.16](../../07-console-architecture.md#7916-对象表的档位与可靠性w3) 虽预留给代理，但现行 `object_agent` 仅做请求位置类别分类 | **推荐为二期可选辅助**（在规则无法定档的灰区或提示补全 `identity: org` 时介入，不替代规则硬证据） |
| **方案 4：从请求头/Cookie/JWT 原文推导机构** | 网关解析请求里的 `X-Tenant-Id` 或 JWT `org_id` | 看似自动 | 攻击者可直接伪造未签名请求头；JWT 结构因站点而异且可能携带凭证；违背 `044506db:docs/design-records/designs/ownership-tiers/handoff.md` 所列“不从请求取身份”原则 | **否定** |

---

## 2. 怎样学（数据与证据模型）

### 2.1 做减法：完全复用的现有机制

遵循 `AGENTS.md`“做减法”原则，以下部分**直接复用，不做任何新增**：

1. **判定日志采集与 Schema**：`DecisionRecord` 的 `trace.session.identity.org` 与 `trace.response.fingerprints` 已完整落库，网关写日志路径零改动。
2. **档位提议表 `object_tier_judgements`**：迁移 `0010_object_tiers.sql` 已建好，且 `tier` 列的约束已为 `CHECK (tier IN ('self', 'org', 'admin', 'public'))`。
3. **站点配置与对象表**：`ObjectSlot.tier`（`Tier::Org`）、`ObjectSlot.identity`（`IdentityRole::Org`）、`ObjectSlot.reliability` 已定稿；`learning` 配置段不新增阈值开关（先沿用 `thresholds.uses`、`thresholds.sessions` 与代码内固定比例常量）。
4. **`accepts_public` 联动**：`crates/xshield-core/src/context/learning.rs` 的 `public_votes`（L708-712）已把 `SourceTier::Known(Tier::Org)` 归为 `non_public`，一旦响应位置确认为 `org`，下游请求位置的 `accepts_public` 学习自动受益。

### 2.2 最小化存储扩展（不加表）

现有缺口有三处：① `object_response_evidence`（迁移 `0010`）只存 `(site, kind, slot, unit, day)`、`fingerprints` 与 `complete`，没有记录该 `unit` 当天所属的机构，学习阶段无法按机构分组；② `complete` 只有“整条记录是否被截断”一位，机构列表超过 8 条时恒为假，`org` 要的“别的机构没见过这个值”无从证明；③ `object_tier_judgements` 没有机构证据，也没有驳回时的值数。新迁移 `0015_org_tier_learning.sql` 只加列：不建新表、不改主键、不增环境变量和站点配置项。

**`object_response_evidence` 加两列**（只对 `kind = 'seen'` 写入，其他种类恒为 `NULL`）：

- `org_label text`，可空。该行单位当天的机构标签（与 `unit` 一样是键控哈希，不是机构 ID）。`NULL` 表示站点未声明机构身份或会话没有显示机构；空串 `''` 表示同一单位同一天出现过两个机构。冲突降级：
  ```sql
  org_label = CASE
      WHEN object_response_evidence.org_label IS NOT DISTINCT FROM EXCLUDED.org_label
          THEN object_response_evidence.org_label
      ELSE '' -- 同日换过机构，不归入任何单一机构
  END
  ```
  同一批写入里同键的多条记录先在内存合并（一个机构 → 该机构，两个以上 → `''`），再写库。`org_label` 不回填历史行：旧行为 `NULL`，随 7 天窗口滚出。
- `proven_below text`，可空。值感知的完整度（§2.3 (2)，修正 A）：`NULL` 表示该行的各条记录都保留了全部值，单位没见过任何不在行里的值；非空文本是行内各条记录里**最弱**的一条能证明到哪里——单位没见过任何严格小于它、又不在行里的值；空串 `''` 什么也证明不了。写入合并取最小值：
  ```sql
  proven_below = LEAST(object_response_evidence.proven_below COLLATE "C", EXCLUDED.proven_below COLLATE "C",
                       <新旧指纹并集的第 UNIT_FINGERPRINTS_MAX（64）小> COLLATE "C")
  ```
  指纹是十六进制文本，大小比较一律用 `COLLATE "C"`（字节序），与 Rust 里 `String` 的比较、`ORDER BY f` 的排序一致；不指定时 `LEAST` 按数据库默认排序规则比较，换库或换 locale 会改变界的大小而放宽判断。`LEAST` 忽略 `NULL`，所以完整的记录不会削弱别的记录的界；一天超过 64 个指纹时行只留最小的 64 个，界不会高过第 64 小。迁移回填：`UPDATE object_response_evidence SET proven_below = '' WHERE kind = 'seen' AND NOT complete`（旧的被截断行没有界，按什么也证明不了处理；`complete` 为真的旧行保持 `NULL`）。

**读取窗口**（`load_tier_evidence`）：同一位置同一单位的各行合并——指纹取并集，`complete` 取与，界取各行界的**最小值**（缺界的不完整行按 `''`）；各行机构标签不一致（含 `NULL` 与有值并存）时，该单位机构未知；指纹超过 64 个时取最小的 64 个，界压到第 64 小，并记为不完整；记录只留了部分位置的单位（`capped`）界为 `''`。另读 `org_units`（每个有效机构标签 → 该站点在窗口内任何位置出现过的不同单位数，一遍学习每个站点读一次，不是每个位置读一次）：`SELECT org_label, count(DISTINCT unit) FROM object_response_evidence WHERE site = $1 AND kind = 'seen' AND day >= $2 AND org_label IS NOT NULL AND org_label <> '' GROUP BY org_label`。不加表、不加列；同一单位不同天标签不同时在两个机构里各算一次（分母偏大，保守）。

**`object_tier_judgements` 加四列**：`orgs integer`、`intra_org_per_mille integer`、`cross_org_per_mille integer`（均可空，只在站点声明机构身份且档位为 `org`、`public` 的提议上填，`CHECK` 为 `orgs >= 0`、两个千分数在 0 到 1000）；`dismissed_values integer NOT NULL DEFAULT 0`（`CHECK >= 0`）。前三列让控制台列表直接显示机构证据，不必在读取时重算；`dismissed_values` 实现驳回后证据值数翻倍才重提（§3.2）。迁移回填 `dismissed_values = GREATEST(seen_values, 1) WHERE dismissed`。

**否定的做法**：新增 `kind = 'org_seen'` 行按 `(slot, org, day)` 聚合指纹——每个 `(org, day)` 会触发 `UNIT_FINGERPRINTS_MAX = 64` 截断，大机构迅速写满而失真，也丢失机构内用户分布，算不了机构内共享度；把主键改成 `(site, kind, slot, unit, org_label, day)`——要重构主键和多处 `ON CONFLICT`，而同一用户同日跨机构本就极少，保守置 `''` 更简单。

> **为什么够用（`AGENTS.md` 做减法）**：列都是可空或带默认值，旧代码可以忽略；时间窗口清理（`prune_tier_evidence`）、站点删除清理（`forget_site`）、世代隔离（`generation` 守卫）全部原样复用。

### 2.3 纯函数证据模型与 `judge_tier` 规则设计

所有计算保持纯函数，放在 `crates/xshield-core/src/context/learning.rs`，核心改动如下：

#### (1) `TierFact` 与 `observe_tiers` 扩展

- `TierFact::Seen` 新增 `org: Option<String>` 与 `proven_below: Option<String>`。`org` 取自 `trace.session.identity.org`（非空 16 位标签）。
- 仅在站点声明了机构身份（新增 `ObjectMap::declares_org_identity(&self) -> bool`：存在未暂停的 `identity == Some(IdentityRole::Org)` 条目）时才取 `org`；未声明时 `org` 固定为 `None`，**行为与现在一致**。
- 管理员会话（`is_admin(record)`）照旧走 `TierFact::Admin`，不带机构，不混入普通用户 `Seen` 统计，避免跨机构管理员把 `org` 位置污染成 `public`。
- `proven_below`：响应的值数达到 `RESPONSE_VALUES_MAX`（2000，值没读全）→ `Some("")`；记录保留的指纹少于 `FINGERPRINTS_PER_SLOT_MAX`（8）→ `None`；否则 `Some(最大的保留指纹)`。一条响应的位置数达到 `FINGERPRINT_SLOTS_MAX`（16）时只留了前 16 个，单位记 `Capped`，读取时界为 `''`。
- 边界：`unit_of(record, identified)` 仍为 `user`（已声明 `identity: user`）或 `session`；若某会话先读业务接口、后读身份接口，早先的记录没有 `org`，这些记录带 `org: None`，单位窗口内机构不一致时记为未知。

#### (2) `ResponseStats` 统计口径与值感知的完整度

`response_stats(evidence, identified, org_declared)` 在 `TierEvidence` 的每个 `SeenUnit`（带 `fingerprints`、`complete`、`org`、`proven_below`）上计算：

1. **基础计数**（现有字段保留）：`units`、`values`、`shared`（≥ 2 个单位见过）、`complete_single`、`single_holders`。`complete_single` 仍按整条的 `complete` 判，`self` 不变。
2. **机构维度计数**（新增字段，只在 `org_declared` 时计算）：
   - `orgs`：持有有效 `org` 标签的不同机构数。
   - `unknown_org_units`：没有有效标签（`None`、`''` 或窗口内机构不一致）的单位数。
   - `cross_org_shared`：被 ≥ 2 个**不同有效机构**的单位持有的指纹数。截断不影响它成立。
   - `complete_single_org`：满足下面两个条件的指纹数：
     1) 所有持有者都在同一个机构 `o`，且没有机构未知的单位持有它（否则它可能来自另一个未知机构）；
     2) **`o` 之外的每个单位（含机构未知的单位）都证明过没有见过它**。证明按**值感知的完整度**判定（修正 A，**只用于 `org` 分支**，`self` 的完整度规则不变）：
        - 单位在窗口内的界 `proven_below`（来源见 §2.2）：`None` 证明所有值；`Some(b)` 只证明严格小于 `b` 且不在单位指纹里的值没见过，即值 `f` 算“未持有”当且仅当 `f < b`；`''` 什么也证明不了。（`b` 是单位自己保留的最大指纹，所以 `f == b` 意味着该单位持有 `f`，不会出现在“`o` 之外的单位”里。）
        - 单位的界取窗口内各行界的**最小值**，不取最大值：任何一天只证明到较小的指纹，窗口整体就只证明到那里，取最大不保守。完整的行（`None`）不削弱别的行的界。
        - 单位指纹超过 `UNIT_FINGERPRINTS_MAX = 64` 时界取不高于第 64 小；记录只留部分位置的单位、响应值数达 `RESPONSE_VALUES_MAX` 的记录、不完整却无界的行，都证明不了任何值（`''`）。
        - 每个机构取其单位里**最弱**的界；`o` 之外的“最弱界”取其他所有机构和机构未知单位的界里最弱的一个（`''` 弱于小指纹，弱于大指纹，弱于 `None`）。指纹 `f` 计入当且仅当该最弱界是 `None` 或 `f` 严格小于它。
        - *为什么不沿用整条完整*：机构列表远大于 8 条时没有 `Seen` 记录完整，`complete_single_org` 永远到不了 `votes`，`org` 学不出。值感知的完整度与 `self` 的 `complete_single` 同样保守：别的机构真看过 `f` 却没留下，它的界一定小于 `f`，此时 `f` 不计入。
   - `multi_user_orgs`：在该位置至少有 2 个单位拿到过值的机构数。
   - `intra_org_values`、`intra_org_min_per_mille`（修正 B，**逐机构、两两判定**）：对每个 `multi_user_orgs` 机构**各自**计算，再取最小值，不跨机构求和：
     1) **弃权（截断）**：该机构在该位置只要有**一个**单位（有效机构标签为该机构、在该位置拿到过值）被截断（`complete = false`，即记录被 `FINGERPRINTS_PER_SLOT_MAX` 或 `UNIT_FINGERPRINTS_MAX` 截掉过指纹），该机构对该位置**弃权**：共享度记 0，整个位置不判 `org`。弃权不是“把这个单位排除后用其余单位判”，也不是“跳过这个机构，让别的机构单独决定”——那两种做法都会让一个科室的完整名单撑出机构级共享。反例（Codex 复审）：2 个机构，每机构 6 个已识别用户；2 人看同一份 14 条的科室专属完整名单，另外 4 人各看互不相交、被截断的名单（100 条，只留最小 8 个）；只排除被截断的单位，则每机构只剩 1 对、共享 1000‰，`intra_org_values = 28 >= 20`，独享 28/44 ≈ 636‰ >= 500‰，错判 `org(high)`。弃权后该机构共享度为 0 → `None`。原因同样是样本重叠度可能高于真实重叠度：每个单位只留最小 k 个指纹，保留的样本 A'、B' 可能都落在全机构共享的那几个最小指纹上，`proven_below` 与 `ORG_COVERAGE_MIN_PER_MILLE` 管的是“值是否独享”和“被判定值的覆盖率”，管不到机构内被截掉的部分。代价：机构的名单只要有一个单位被截断就学不出 `org`（整页超过 8 条时每个单位都被截断，见“已知局限”）。只有 1 个单位拿到值的机构不是 `multi_user_orgs`，不进入这一步；
     2) **参与单位与参与比例**：该机构在该位置**未被截断且保留指纹数 `>= ORG_PAIR_FINGERPRINTS_MIN`（3）**的单位称“参与单位”。保留指纹数 `< 3` 的单位不参与：既不进分子也不进分母；原因：几乎空的名单只会和同样几乎空的名单重叠（分母取较大者，见第 3 步），但一大群只含同一条公共记录的单位彼此两两全重叠，会在对数上压过真正的科室单位，例如 100 个只含 1 条公共记录的单位加 4 个互不共享的科室单位，共享对 4950/5356 ≈ 924‰ 就过线。**参与比例**：`参与单位数 * 1000 >= 机构单位数 * ORG_PARTICIPATION_MIN_PER_MILLE`（900‰），否则该机构共享度记 0。“机构单位数”是该机构在窗口内**任何位置**出现过的不同单位数（`org_units`，§2.2 读取窗口，用同一个单位口径：声明 `identity: user` 为用户，否则为会话），取 `max(窗口内机构单位数, 该位置拿到值的本机构单位数)`。原因：只有机构里少数单位访问过某位置时（例如科室专属接口只有该科室的几个医生访问），这几个单位的名单两两相同，会被当成机构级共享；位置上的单位数本身不含“没访问过的人”，必须拿机构整体做分母。参与比例同时也兜住“保留指纹数 `< 3` 的单位大量存在”这类变形：2 人共享 14 条完整名单、另 4 人各看 1~2 条互不相交的完整小名单，参与单位 2/6 ≈ 333‰ `< 900‰`，不判 `org`。**为什么是 900‰**：只看访问数据，原则上无法区分“整机构共享”和“一个主导部门访问、其余人只在别的位置出现”（见下面“残余局限”）；比例越高，这类构造要求的“主导部门”越接近整个机构。600‰ 挡不住 8 个活跃用户里 6 个同部门访问（750‰），900‰ 能挡（要 8/8 才过，`7/8 = 875‰` 也不过）。900‰ 与两两判定的共享对占比门槛 `ORG_PAIR_SHARE_MIN_PER_MILLE` 同一量级，同一类容限：机构单位数 `n` 里允许不访问的至多 `n/10` 个，`n < 10` 时一个也不允许。代价：小机构里只要有一个活跃用户没访问过该位置就学不出 `org`（管理员仍可手工标 `org`），宁可少提议。900‰ 是本稿的判断值、没有实测；靶场与度量（§4.4）验证后可调，是代码常量。参与单位超过 `ORG_PAIR_UNITS_MAX`（200）个时按单位标签（键控哈希后的 `unit` 值，按字节序）升序取前 200 个，再两两成对（`n(n-1)/2` 对）；参与比例用取前 200 之前的参与单位数计算；
     3) **一对算共享**，当且仅当两个参与单位保留的指纹集合的重叠度 `|A∩B| / max(|A|,|B|) >= ORG_PAIR_OVERLAP_MIN_PER_MILLE`（900‰，按乘法比较 `|A∩B| * 1000 >= max * 900`，不留小数）。分母取**较大**的名单，较大名单里没有被对方匹配的部分同样受约束：一个单位看到的名单是另一个单位的超集（多出一批私有对象）时，按 `min` 算是 1000‰，按 `max` 才如实反映“多出来的那部分不共享”。只有 1 个公共值不算共享；
     4) 该机构的机构内共享度 = 共享对数 * 1000 / 全部对数（整数除法，向下取整）。机构有 `>= 2` 个单位拿到值（`multi_user_orgs`）、但**参与单位不足 2 个**、弃权或参与比例不足时，没有可信的对可判，该机构的共享度记 0，整个位置不判 `org`（保守：证据不足不放行）；
     5) `intra_org_min_per_mille` = 各 `multi_user_orgs` 机构共享度的**最小值**（共享对占比门槛 `ORG_PAIR_SHARE_MIN_PER_MILLE`，900‰）；没有 `multi_user_orgs` 时为 0。任何一个机构不达标，整个位置就不达标；
     6) `intra_org_values` = 各机构（参与单位）机构内不同指纹数之和（只用来要求机构内有足够多的值，不参与比例）。
     只有 1 个单位的机构没有对可判，不进入最小值，也不算 `multi_user_orgs`。
     - *残余局限*：参与比例用的机构单位数只统计在窗口内出现过的单位，没访问过站点的机构成员不在其中，分母偏小、比例偏宽松，这一点无法靠证据补；保留 3 条以上、全是同样公共记录的单位彼此两两全重叠（`3/3`），一大群这样的单位会在对数上压过科室单位；这类单位由参与比例、跨机构一致度（公共记录被多个机构持有，计入 `cross_org_shared`）与 `ORG_COVERAGE_MIN_PER_MILLE` 兜底，不是靠本条。保守口径不追求挡住所有构造，只保证“几乎空”的名单不能放宽。
     - *残余局限：不可区分的情形（只看访问数据）*：机构里所有被统计到的单位都访问了该位置、且名单两两高度重叠，而真实情况是“该位置对一个**占机构 `>= 900‰` 单位的主导部门**可见、其余单位在窗口内没有访问该位置”，访问数据上与“整机构共享”完全相同，学习规则分辨不了。例如 10 个活跃单位、9 个同部门访问；或没有访问过站点任何位置的机构成员（不在 `org_units` 里，分母偏小）。兜底：(1) `org` 只是**提议**，写入 `object_tier_judgements` 后等管理员确认，不自动写入站点配置（§3.2），控制台显示 `orgs`、`intra_org_per_mille`、`cross_org_per_mille`（已有列，§2.2），管理员据此判断；参与比例不单独存列（不为此加列，做减法），所以提议的证据里看不到“多少人没访问”，这是已接受的局限；(2) 不确认时不改站点配置，位置保持无 `tier`，请求交 Jev 判定，不放行；(3) 即使确认了 `org`，运行期仍只在会话与来源机构一致时快速放行，换机构交 Jev（§2.5）。
     - *为什么两两、为什么按重叠度、为什么逐机构*：
       - 科室名单在科室内也被 ≥ 2 个单位见到，按值计共享度会把它判成 `org`；“超过半数单位”被主导科室绕过（4/6 就过线）；两两口径下，整机构名单每一对都相交（1000‰），每科室 2 人、3 个科室的机构只有 3/15 = 200‰，一个科室 4 人另一个 2 人只有 (6+1)/15 ≈ 466‰。
       - “有交集”只要 1 个公共值就整对算共享，会被**混入一条全机构公共记录**绕过：每个科室名单再带上同一条全机构记录，所有对都有交集，200‰ 变成 1000‰。按 `|A∩B| / max(|A|,|B|)` 判，两份 20 条的科室名单只共用 1 条，重叠度 50‰，仍不算共享；两份各含 20 条、共用 19 条的名单，重叠度 950‰，算共享。
       - 分母用 `min` 会被**私有超集**绕过：每机构 6 人，5 人看同样的 14 个机构共享对象，第 6 人在这 14 个之外多看 14 个私有对象，`min` 下 6 个单位两两 1000‰，判 `org(high)`，而第 6 人的名单一半是私有对象；`max` 下第 6 人与其余 5 人的 5 对各只有 14/28 = 500‰，不算共享，共享对 10/15 ≈ 667‰ `< 900‰`，不判 `org`。边界：20 条的名单与它的 22 条超集重叠 20/22 ≈ 909‰ 算共享，与 23 条的超集 20/23 ≈ 870‰ 不算。
       - 跨机构求和会被大机构稀释：例如一个 30 人机构全共享（435 对全部共享）加一个 6 人、分成 2 个科室各 3 人的机构（15 对中 6 对共享），合计 (435+6)/450 = 980‰ 仍能过 `high`；逐机构取最小值是 400‰，不判 `org`。
     - *截断下的口径*：此前稿本称截断下重叠度“只会偏低（保守）”，这不成立：每个单位只留最小 k 个指纹，样本重叠度 `|A'∩B'| / max(|A'|,|B'|)` 可能**高于**真实重叠度（例如科室名单 = 全机构共享的 8 个 + 科室专属 100 个，且共享指纹恰好最小，每个单位保留的都是这 8 个共享指纹，样本重叠 1000‰，真实重叠只有 8/108）。`proven_below` 与 `ORG_COVERAGE_MIN_PER_MILLE` 管不到机构内被截掉的部分，所以机构内有单位被截断时该机构弃权（§2.3 (2) 第 1 步），而不是只把被截断的单位排除。
     - *人数容限（`(n-2)/n`）*：一个机构里有 1 个单位与其余单位都不共享（例如机构内某个人只看到自己的数据），共享对数是 `C(n-1,2)`，占比 `(n-2)/n`。过 900‰ 需要 `n >= 20`；过 `high` 的 980‰ 需要 `n >= 100`。所以单位少于 20 的机构里，**任何一个单位不共享**都使该机构低于 900‰，这个位置不判 `org`；这是故意的保守，宁可少提议，管理员仍可手工标 `org`。两个单位以上不共享的容限同理按 `C(n-k,2)/C(n,2)` 推。
   - *已知局限*：机构名单整页超过 8 条时每个单位都被截断，该机构弃权，共享度记 0，不判 `org`；机构里即使只有一个单位被截断也一样，长列表或混有长列表的位置学不出 `org`（此前稿本里“3 个以上机构也许能学出”的说法随之作废）。可靠的办法是名单按页返回、每页 < 8 条，每页的记录完整；靶场的 `GET /api/org/patients?page=N` 就是这样（§4.3）。这是截断模型的限制，不另设配置。

#### (3) 四档位统一判定顺序与公式（修复多用户 `org` 误判 `public`）

在 `judge_tier(stats, thresholds)` 中按以下严格顺序判定：

1. **`admin`（不变）**：`admin_units > 0 && units == 0 && refused_units >= thresholds.sessions` → `Tier::Admin`。
2. **门槛检查**：`units < thresholds.sessions` → `None`。
3. **`self`（不变）**：`own_agreement` 成立（`shared / (shared + complete_single) <= 10‰` 且 `complete_single >= thresholds.votes`，完整度按整条的 `complete`）→ `Tier::Own`，不论机构情况如何。
   - *理由*：只要用户之间几乎不共享，它就是更严格的 `self`，不是 `org`。现行 `judge_tier` 先判 `public` 再判 `self`；两者的共享率条件（`>= 900‰` 与 `<= 10‰`）互斥，先后不影响结果，本稿的顺序只是便于叙述，实现时不必调换。
   - *已知局限*：每个机构只有 1 个用户时，机构内没有共享，数据与 `self` 无法区分，规则判 `self`。这是保守的一侧（`self` 不会放宽放行，只在核验上与 `org` 等同），见 §5 风险 R6。
4. **`public`（关键修正）**：
   - 若 `!stats.org_declared`（站点未声明 `identity: org`）：保持现有 `public_agreement` 逻辑（`values >= thresholds.votes` 且 `shared / values >= thresholds.share_per_mille`，默认 `900‰`），向后完全兼容。
   - 若 `stats.org_declared`：
     - 若 `stats.orgs < ORG_MIN`（`ORG_MIN = 2`）：只有一个机构产生流量时，**统计上无法区分 `org` 与 `public`**，规则返回 `None`（不把单机构试点期的接口标成 `public`，等第二个机构出现后再定档）。
     - 若 `stats.orgs >= 2`：**`public` 必须以跨机构共享为准**，即 `values >= thresholds.votes` 且 `cross_org_shared / values >= thresholds.share_per_mille`（默认 `900‰`）。
     - *效果*：消除“每机构多用户导致 `org` 接口 `shared = 1000‰` 被误学成 `public`”的缺陷。
5. **`org`（新增分支，仅当 `stats.org_declared && stats.orgs >= ORG_MIN`）**：
   - 必须同时满足四条硬条件：
     1) **独享值足够**：`stats.complete_single_org >= thresholds.votes`（默认 20 个）；
     2) **跨机构几乎零重叠**：
        $$\frac{\text{cross\_org\_shared}}{\text{cross\_org\_shared} + \text{complete\_single\_org}} \le \text{ORG\_CROSS\_SHARE\_MAX\_PER\_MILLE}\quad (10\text{‰})$$
        对应一致度 `agreement_per_mille = 1000 - cross_share`；
     3) **同机构内确实共享（区别于“介于两者之间”的科室/小组名单）**：`multi_user_orgs >= 1`，机构内不同值数 `intra_org_values >= thresholds.votes`（防止两三个值凑出 1000‰），且**每个** `multi_user_orgs` 机构的两两共享度都达标（取最小值，§2.3 (2)）：
        $$\min_{\text{机构}} \frac{\text{共享对数}}{\text{全部对数}} \ge \text{ORG\_PAIR\_SHARE\_MIN\_PER\_MILLE}\quad (900\text{‰})$$
     4) **无大量“无机构归属单位”稀释**：`unknown_org_units * 1000 <= units * ORG_UNKNOWN_MAX_PER_MILLE`（100‰，即至多 10% 的单位机构未知）；
     5) **覆盖率下限**：被判定的值占全部值的比例 `(complete_single_org + cross_org_shared) * 1000 >= values * ORG_COVERAGE_MIN_PER_MILLE`（500‰）。没有这一条时，位置上大多数值因别的机构的界太低而证明不了独享、被悄悄排除在比例之外，只靠剩下 20 个值就能判 `org`。分页的靶场名单每条记录完整，覆盖率 1000‰；被截断的长名单覆盖率会明显低于 1000‰（§2.3 (2) 已知局限）。500‰ 是本稿的判断值、没有实测，靶场与度量（§4.4）验证后可调，调整是代码常量改动（实现分支尚无此条件，见 PR 说明）。
   - 任一条件不满足（例如科室共享使机构内共享度 `= 466‰`，或部分跨机构共享使 `cross_share = 150‰`）→ 返回 `None`（“介于两者之间”，不提议）。
6. **可靠性分级（`high` vs `medium`）**：
   - 沿用 `grade(strong, stats.identified)`：未声明 `identity: user` 时最高只能到 `medium`；不够 `medium` 的不提议。
   - `org` 的 `strong` 条件同时满足：`stats.units >= 2 * thresholds.sessions`；`multi_user_orgs >= 2`（至少 2 个机构各自有多个用户在该位置拿到值，防 1 个大机构加 1 个只有 1 个用户的空壳机构凑数）；跨机构一致度 `1000 - cross_share >= HIGH_AGREEMENT_PER_MILLE`（980‰）**且**每个机构的机构内共享度的最小值 `>= 980‰`。
   - `public` 的 `strong` 条件不变：`agreement >= 980‰` 或单用户值的持有者足够少（LQ-8）。

### 2.4 抗污染机制与“跨机构误共享 vs 合法同机构共享”的区分

| 威胁 / 异常场景 | 对数据的真实表现 | 规则如何应对 | 结果与安全余量 |
|---|---|---|---|
| **多租户漏判（源站后端未按机构过滤，所有机构都能看到彼此数据）** | `cross_org_shared` 升高（通常 `> 900‰`） | 规则**不会**提议 `org`；达到 `900‰` 则如实提议 `public`，控制台展示“跨机构共享 X‰” | 符合 [docs/00 §0.6](../../00-overview.md#06-不承诺的事)：源站把跨机构数据返回给前端时，只能如实标为公共或交管理员排查源站漏洞，不误报成隔离安全的 `org` |
| **观察期攻击会话跨机构偷看（类似 [learning-quality.md](learning-quality.md) §8.3）** | 少数攻击者跨机构访问，拉高 `cross_org_shared`（如 5%–15%） | 超过 `10‰` 门槛，规则拒绝提议 `org`（退回 `None`） | **偏向安全保守**：宁可漏学 `org`，也不在污染下定档或误学成 `public` |
| **单个恶意用户伪造多会话假装“同机构多用户共享”** | 站点未配 `identity: user` 时，一个用户可开多个 session 刷接口 | 未配 `identity: user` 时 `identified = false`，可靠性最高仅 `medium`；已配时同一用户的多会话合并为 1 个单位 | 与 LQ-4b 完全一致的多会话抗刷防线 |
| **大列表截断导致的“假性独享”（每条记录只留最小 8 个指纹）** | 甲机构看 `[1..20]`，乙机构的记录只留了其中最小的 8 个 | 乙机构单位的界是它保留的最大指纹；甲机构里不小于该界的值不算“乙没见过”，不计入 `complete_single_org`（修正 A，取窗口内各行的最小界） | 截断期间只把界以下的值当证据，不会把乙其实见过的值算成甲独享；代价是证据变少（§2.3 (2) 已知局限） |
| **科室/小组名单被当成机构名单** | 机构内每个科室各有一份名单，科室内共享、科室之间不共享 | 机构内两两共享度：每科室 2 人 × 3 科室 = 200‰，一个科室占 4/6 约 466‰，都 `< 900‰`，不提议 `org`（修正 B） | 主导科室不能靠人数过线；整机构名单每一对都相交，不受影响 |
| **同会话/同用户同日切换机构** | 同一 `unit` 同天先后以 `ORG-1`、`ORG-2` 出现 | 写入时同键冲突把 `org_label` 置 `''`；读取时窗口内各行机构不一致也记为未知；该单位进入 `unknown_org_units`，且它持有的值不计入任何机构独享 | 防止把 `ORG-1` 看到的值归到 `ORG-2` 下，杜绝伪造跨机构隔离或误合并 |

### 2.5 运行期判定使用（`xshield-judge` & `xshield-core`）

这里需要区分**两档方案**（供用户拍板，见 §4.6 第 1 项）：

- **方案 R1（最小改动：只修学习，沿用现有判定语义）**：
  - `tier_proves` 保持 `Some((Tier::Org, _)) => true` 不变；`tiers::judge` 不变：`org` 既证明会话见过（同机构内共享的值快速放行），又排除 `attempt: over_privilege`；`judge_accepts_public` 把 `org` 计为 `non_public`。
  - *局限*：用户在**同一个会话内切换机构（不重登）**，旧机构期间在 `tier: org` 接口看过的 ID 仍留在 `SessionContext.seen` 里，切到新机构后仍被 `tier_proves` 快速放行。

- **方案 R2（推荐：补齐“换机构失效”，真正做到跨机构拒绝）**：
  1. **来源记录机构**：`crates/xshield-judge/src/context.rs` 的 `Origin` 增加 `pub seen_org: Option<Digest16>`：来源自带的机构（响应本身声明的，`Source.org`），没有则取观察时会话的机构（`SessionIdentity::org_digest()`）。同一来源再次被观察到时，只有新观察带机构才覆盖 `seen_org`；没有机构的再次观察不抹掉旧值。切机构后旧来源保留旧 `seen_org`，不再证明，直到新机构下重新看到该对象。响应本身声明机构时，先算响应的声明再记来源，所以这条响应展示的值记的是它声明的新机构。
  2. **`tier_proves_at` 的语义**：新签名 `tier_proves_at(tier, closed, admin, floor, org_moved)`。`org_moved` 当且仅当来源的 `seen_org` 与当前会话的机构**都存在且不相等**；任一方没有机构时与现在一致（不引入无依据的拒绝）。来源档位为 `Some((Tier::Org, reliability))` 且 `reliability >= floor` 时返回 `!org_moved`；`floor` 与 `public` 收紧共用 `objects.tightening_floor(method)`——默认 `high`，站点没有用户身份时 `DELETE`/`PUT` 为 `medium`。可靠度不到 `floor` 的 `org` 仍无条件证明，与 `public` 一致。`object_impact.rs` 的影响回放不知道当时的机构，传 `org_moved = false`。
  3. **放行缓存键补充**：`engine.rs` 的 `cache_key` 已包含 `admin`（管理员角色变化让管理档证明失效）；同理加入当前会话机构的十六进制标签（无机构为空），避免切机构后命中旧机构留下的 `cached_allow`。
  4. **回退行为**：因换机构失去证明的值，`verified = false`，不标 `attempt: over_privilege`，不快速放行，**交回 Jev 判定**；Jev 超时、出错或答 `UNKNOWN` 时按 `on_jev_unavailable`，不默认放行。

- **为什么暂不新增请求侧 `accepts_org`（做减法论证）**：
  - 若要像防“公共搜索后删除（`accepts_public: false`）”那样，防止“在 `org` 同事列表里看到同事的患者后删除/修改只能本人删的对象”，需要请求侧 `accepts_org: bool` 字段、扩展 `object_judgements` 与 `object_public_shares` 两张存储表、改写 Jev 指令与全部控制台交互。
  - 首期聚焦 Issue #259 的目标（学出 `org` 档位、不误学成 `public`、同机构共享快速放行、跨机构/切机构隔离），**不引入 `accepts_org`**；跑通 `clinic` 多机构场景后，若真实业务需要“只允许 `self` 不允许 `org`”的写接口隔离，再作为独立演进项评估。

### 2.6 阈值、边界与失败行为

**常量**（都在 `crates/xshield-core/src/context/learning.rs`，是代码常量，不开配置项；`votes`、`sessions`、`share_per_mille` 沿用站点 `objects.learning.thresholds`）：

| 名称 | 值 | 用在 |
|---|---|---|
| `thresholds.votes`（`VOTES_MIN`） | 20 | `org` 独享值数下限；机构内不同值数下限；`public` 值数下限 |
| `thresholds.sessions`（`SESSIONS_MIN`） | 5 | 单位数下限（`units < sessions` 不判）；`high` 要求 `2 *` 它 |
| `thresholds.share_per_mille`（`SHARE_PER_MILLE`） | 900‰ | `public`：跨机构共享值占比下限 |
| `ORG_MIN` | 2 | 判 `public` 或 `org` 所需的机构数 |
| `ORG_CROSS_SHARE_MAX_PER_MILLE` | 10‰ | `org`：跨机构共享占（共享 + 独享）的上限 |
| `ORG_PAIR_OVERLAP_MIN_PER_MILLE` | 900‰ | `org`：一对参与单位算共享的重叠度下限（`|A∩B| / max(|A|,|B|)`，分母取较大者） |
| `ORG_PAIR_SHARE_MIN_PER_MILLE` | 900‰ | `org`：每个机构里共享对占比的下限（逐机构取最小值）；与上一项是两个常量，当前恰好都是 900‰，各自可调 |
| `ORG_PAIR_FINGERPRINTS_MIN` | 3 | 一个单位在该位置保留的指纹数不到 3 就不参与两两判定；被截断的单位不是“不参与”而是令该机构弃权（§2.3 (2) 第 1 步）（本稿新增，实现分支尚无） |
| `ORG_COVERAGE_MIN_PER_MILLE` | 500‰ | `org`：被判定的值（独享且证明得了、或跨机构共享）占全部值的下限（本稿新增，实现分支尚无） |
| `ORG_PARTICIPATION_MIN_PER_MILLE` | 900‰ | `org`：每个机构里参与单位占该机构窗口内单位数的下限；不足则该机构共享度记 0（本稿新增，实现分支尚无，见 §2.3 (2) 第 2 步） |
| `ORG_PAIR_UNITS_MAX` | 200 | 每个机构每个位置参与两两判定的单位数上限，超过时按单位标签（键控哈希后的 `unit` 值，字节序）升序取前 200（本稿新增，实现分支尚无，见 R12） |
| `ORG_UNKNOWN_MAX_PER_MILLE` | 100‰ | `org`：机构未知单位占全部单位的上限 |
| `HIGH_AGREEMENT_PER_MILLE` | 980‰ | `high`：跨机构一致度与每个机构的机构内共享度（取最小值）的下限 |
| `FINGERPRINTS_PER_SLOT_MAX` / `FINGERPRINT_SLOTS_MAX` / `RESPONSE_VALUES_MAX` | 8 / 16 / 2000 | 一条记录每个位置留 8 个最小指纹、至多 16 个位置；响应值数达 2000 视为没读全（均在 `context/trace.rs`） |
| `UNIT_FINGERPRINTS_MAX` | 64 | 一个单位在一个位置最多留 64 个指纹 |

**边界**（均取不提议的一侧）：恰在阈值上算达标（`>=`/`<=` 如上）；`units < sessions`、`orgs < 2`、没有机构身份声明、独享值不足、覆盖率不足、任一机构弃权（有单位被截断）或参与比例不足、任一机构的机构内共享不足、跨机构共享落在 `10‰ ~ 900‰` 之间，一律 `None`；分母为 0 的占比记 0‰，同时不满足对应的下限条件，所以不会靠空数据过线。

**失败行为**：
- 学习一遍里读站点配置出错：跳过这一遍的档位判断，不改提议；站点代际与读到的配置不一致：不写任何提议（沿用现有 `generation` 守卫）。
- 读证据（`load_tier_evidence`）出错：这一遍学习以错误结束，已有的提议保持原样，不撤回也不新增。
- 证据缺界、缺机构：一律按“证明不了”处理（界 `''`、机构未知），只会少提议，不会多提议。
- 读 `org_units` 出错：与读证据出错同一处理（这一遍学习以错误结束，已有提议不动）；读到的 `org_units` 里缺某个机构：分母取该位置拿到值的本机构单位数（§2.3 (2) 第 2 步），不会因缺数据放宽。
- 运行期：没有机构身份声明的站点，判定、缓存键与学习都与现在一致；有声明但会话或来源缺机构时，与现在一致；换机构后交 Jev，Jev 超时、出错或 `UNKNOWN` 时按站点 `on_jev_unavailable`，不默认放行。判定日志不作为授权依据，机构标签、业务值不进日志原文、不发给 Jev。

---

## 3. 怎样提议与人机确认

### 3.1 规则与学习代理的边界

1. **规则优先，确定性提议**：
   - 满足 §2.3 规则条件的位置，直接由 `judge_tiers` 写入 `object_tier_judgements`（`tier = 'org'`），等待管理员确认，**不自动写入站点配置**（遵循 [docs/07 §7.9.16](../../07-console-architecture.md#7916-对象表的档位与可靠性w3) 及 LQ-1 确认原则）。
2. **学习代理（`object_agent`）的定位**：
   - 现行 `object_agent.rs` 与 `agent.rs` 仅对未知**请求位置**的对象类别提问。
   - **首期建议**：不让代理直接提议 `tier: org`（原因：有 `identity: org` 时规则统计已足够准确且零模型成本；无 `identity: org` 时代理仅凭接口名猜测多租户边界极易出错）。
   - **预留二期能力（若用户要求代理也参与灰区分析）**：当站点未声明 `identity: org` 且某响应位置多次落入“介于两者之间”（例如 `10‰ < shared < 900‰`），或已声明 `identity: org` 但因业务特性（如单人机构较多）未能满足规则门槛时，由 `object_agent` 读取**纯结构化脱敏摘要**（位置模板、字段路径、下游流向类别、单位数、机构数、机构内/跨机构共享率，**严禁含任何指纹或业务值**），给出“疑似 `org`（需人工核对）/ 建议先配置 `identity: org` / 确属 `ambiguous`（保持无档位）”的参考意见，受 `objects.learning.agent.enabled` 与 `daily_limit` 限制。

### 3.2 控制台展示证据、确认、驳回与改判

1. **展示与确认**：
   - `GET /api/sites/{name}/objects` 的 `judgements` 列表中，现有 `JudgementFields::Tier` 为 `{ tier, units, seen_values, agreement_per_mille }`。
   - 为让管理员区分 `org`、`public` 与 `self`，在站点声明了机构身份、档位为 `org` 或 `public` 的提议上，增加三个只读字段（存在提议表的新增列里，§2.2）：
     - `orgs`（参与判定的机构数）
     - `intra_org_per_mille`（各机构两两共享度的最小值，‰；共享按重叠度 `>= 900‰` 算）
     - `cross_org_per_mille`（跨机构共享值占比，‰）
   - 控制台 `JudgementPanel.tsx` / `judgement.ts` 渲染：`org` 档位如“在 2 个机构内共享（机构内 100% · 跨机构 0%）· 12 个单位 · 40 个不同值”；`public` 档位如“跨 2 个机构共享（跨机构 95%）· …”。其他档位和没有声明机构身份的站点不变。
   - 确认接口 `POST /api/sites/{name}/objects/slots/{id}/judgement/confirm` 请求体保持 `{"tier": "org", "reliability": "high" | "medium"}`，确认后写入站点配置新版本并清掉提议。
2. **对接已开放的响应侧驳回与翻倍重提门槛**：
   - 系统内存在前后串联的两级驳回，必须严格区分并无缝衔接：
     1) **上游：响应位置类别提议的驳回（PR #280，`POST .../objects/slots/{id}/dismiss`）**：
        - 作用对象：尚未进入 `objects.slots` 的待定响应位置（例如 LQ-4a `propose_source` 给出的类别提议）。
        - 现行机制（`object_learning_store.rs`）：驳回后状态退回 `pending` 并置 `dismissed = true`、`dismissed_class`、`dismissed_votes = GREATEST(votes, min_votes)`；**同一类别下只有证据票数翻倍（`votes >= 2 * dismissed_votes`）才重新提议**，换了另一个类别则立即重提。
        - 与 `org` 学习的关系：`judge_tiers` 只对已写入 `objects.slots` 的非身份、未暂停响应位置计算档位。因此上游被驳回的响应位置不会越级进入 `org` 档位提议；直到翻倍重提并被管理员确认类别后，下一轮 `judge_tiers` 才会开始评估它的 `org` 档位。
     2) **下游：档位提议的驳回（`POST .../objects/slots/{id}/judgement/dismiss`）**：
        - 作用对象：已确认类别的响应位置的档位提议（`object_tier_judgements` 表）。
        - **现状差距与对接**：`object_tier_judgements` 原来只有 `dismissed boolean`，驳回 `org` 后只要规则仍算成 `org` 就永远不再重提，除非规则转到别的档位。对齐 PR #280 的“证据翻倍重提”：驳回时写 `dismissed_values = GREATEST(seen_values, 1)`；规则再次给出同一档位时，只有 `seen_values >= 2 * dismissed_values` 才重新提议，规则转到另一档位或提议被撤回后再出现则立即提议（`ON CONFLICT … WHERE NOT (dismissed AND tier = EXCLUDED.tier AND EXCLUDED.seen_values < 2 * dismissed_values)`）。对应 §4.6 第 3 项选项 A。
3. **改判处理**：
   - 管理员在 `SlotDrawer.tsx` / `JudgementEditor.tsx` 中可直接将档位改判为 `self`、`public`、`admin` 或清空（无档位），保存为站点配置新版本。
   - 若管理员把 `org` 提议驳回并手动在对象表设为 `public`（如发现是源站多租户漏洞暂当作公共观察）：只要不触发“换档位重新提议”或已写入期望档位，`judge_tiers` 在规则仍算成 `org` 时不得冲掉管理员手写的 `tier`；同时若管理员通过抽屉主动设为其它档位且之后希望不再看到原 `org` 提议，控制台可在保存或提供一键驳回时维持清晰状态，避免“刚改判又弹回原提议”。

### 3.3 不确定边界如何回退给 Jev 判定

任何下列不确定场景，网关与学习面均**不做激进放行，也不强行标为 `attempt: over_privilege`**，安全回退给既有会话上下文 + Jev 判定：

1. **学习期未达标或归属不清**：未声明 `identity: org`、活跃机构数 `< 2`、机构内共享不达标（“介于两者之间”）、跨机构共享落在 `10‰ ~ 900‰` 中间带、或其它机构（含机构未知的单位）存在指纹截断，其保留的最大指纹不足以证明某个值独享（值感知完整度，§2.3 (2)），使 `complete_single_org` 不足 → 不生成 `org` 提议，位置保持无 `tier`。判定时与未标档位行为一致：只有该会话自己从源站响应见过的 ID 才算 `verified`，其余未见 ID 交 Jev 判定。
2. **学习期只达 `medium` 可靠度**（如未声明 `identity: user` 或单位数未翻倍）：即使管理员确认了 `tier: org, reliability: medium`，按 [docs/07 §7.4.7](../../07-console-architecture.md#747-档位在判定中的使用) 判定收紧与切机构失效（若采纳 R2）只对可靠度不低于 `tightening_floor` 的来源介入（默认 `high`；站点没有用户身份时 `DELETE`/`PUT` 为 `medium`），更弱的来源仍照旧证明，不因弱证据误拦。
3. **运行期会话切换机构（采用 R2 时）**：若会话先前在 `ORG-1` 访问过 `tier: org (high)` 接口并记住某对象 ID，随后在未重新登录的情况下通过身份接口切换为 `ORG-2`：
   - 再次访问该对象且无其它有效的 `self`/`org(ORG-2)` 来源证明时，`tier_proves_at` 返回 `false` → `verified = false`；
   - 该请求不走 `fast_allow`，也不写入或命中旧机构的 `cached_allow`，直接携带上下文交给 Jev 判定；
   - Jev 不可用或答 `UNKNOWN` 时严格执行 `on_jev_unavailable`（默认 `deny`）。

---

## 4. 怎样验收（测试与靶场设计）

### 4.1 单元测试清单

1. **`xshield-core`（`learning.rs`、`objects.rs`）**：
   - **正例**：2 个机构、每机构 6 个用户、同机构 100% 共享、跨机构 0% 共享 → `judge_tier` 给出 `Tier::Org, Reliability::High`（验证**不再**误判为 `Tier::Public`！）。
   - **与 `self` 优先序**：2 个机构各 6 个用户，但每个用户只看自己的对象（跨用户共享 `0‰`）→ 判为 `Tier::Own` 而非 `Tier::Org`。
   - **与 `public` 区分**：2 个机构各 6 个用户，跨机构共享 `950‰` → 判为 `Tier::Public`。
   - **“介于两者之间”反例**：同机构内分科室共享（每科室 2 人、3 个科室时 200‰，一个科室占 4/6 时约 466‰），或部分跨机构共享（`cross_org_shared = 200‰`）→ 返回 `None`。
   - **几乎空名单反例**：10 个只含 1 条公共记录的单位加 4 个科室单位（每个科室单位 20 条，含该公共记录；这 14 个（或 104 个）单位都是该机构在窗口内的单位）。10 个公共单位彼此两两共享（45 对），与科室单位的对（1/20 = 50‰）不共享，共享对 45/91 ≈ 495‰，本身过不了；把公共单位增加到 100 个（4950 对），共享对 4950/5356 ≈ 924‰ 过线（`max` 口径下也过，所以排除保留指纹数 `< 3` 的单位仍需要）；排除后只剩 4 个互不共享的科室单位，共享度 0‰，返回 `None`（参与比例 4/104 也过不了，两层各自成立）。另测：参与单位只剩 1 个的机构 → 该机构共享度记 0 → `None`；保留恰好 3 条的单位参与，2 条的不参与（边界）；超过 200 个参与单位时取标签最小的 200 个，结果与单位到达顺序无关。
   - **截断名单撑出机构级共享反例（Codex 复审）**：2 个机构，每机构 6 个已识别用户；每机构 2 人看同一份 14 条（分 2 页，每页 7 条，完整）的科室专属名单，另外 4 人各看互不相交、被截断的名单（100 条，只留最小 8 个）。只排除被截断单位时每机构 1 对、共享 1000‰、`intra_org_values = 28`、独享 28/44 ≈ 636‰，会误判 `org(high)`；按本稿机构弃权，共享度 0 → `None`。另测：把 4 个被截断的单位换成各看 1~2 条互不相交的完整小名单（全部完整，没有弃权），参与单位 2/6 ≈ 333‰ `< 900‰` → `None`；机构里只有 1 个被截断单位而另外 5 人看同一份完整名单 → 该机构弃权 → `None`（不是排除这 1 人后按 5 人判）；只有一个机构弃权、另一个机构完全合格 → 整个位置 `None`，不因其余机构合格而放行。
   - **少数单元访问反例**：每个机构在窗口内有 30 个单位出现过，但只有 3 个单位（同一科室）访问该位置，三人看同一份 28 条完整名单 → 两两共享 1000‰，但参与比例 3/30 = 100‰ `< 900‰` → 共享度记 0 → `None`；同一名单被其中 27 个单位访问（`900‰`，恰在阈值）→ 参与比例达标，按两两判定；被 26 个单位访问（`866‰`）→ `None`。**主导部门反例（Codex 复审）**：每机构 8 个活跃用户，6 个同部门看同一份 14 条完整名单，另 2 个只在别的位置出现 → 参与 6/8 = 750‰ `< 900‰` → `None`（若取 600‰ 会放行）；8 个用户全部访问 → 过参与比例；7/8 = 875‰ → `None`。`org_units` 里缺该机构 → 分母取该位置的本机构单位数，不放宽；读 `org_units` 出错 → 这一遍学习以错误结束，已有提议不动。
   - **私有超集反例（Codex 复审）**：每机构 6 人，5 人看同样的 14 个机构共享对象，第 6 人在这 14 个之外多看 14 个私有对象（28 条）→ `max` 口径下第 6 人的 5 对各 14/28 = 500‰ 不算共享，共享对 10/15 ≈ 667‰ `< 900‰` → `None`（`min` 口径会判 `org(high)`）；边界：20 条的名单与它的 22 条超集重叠 20/22 ≈ 909‰ 共享，与 23 条超集重叠 20/23 ≈ 870‰ 不共享；恰在边界 `|A∩B| * 1000 == max(|A|,|B|) * 900` 用“两份各 20 条、共用 18 条”的两个名单测（18/20 = 900‰，算共享）。
   - **混入公共记录反例（B1）**：每个科室的名单（各 20 条）都混入同一条全机构公共记录，对与对之间只共用 1 条，重叠度 50‰，仍是 200‰ 并返回 `None`；共用 19/20 条则重叠度 950‰，算共享；边界 `|A∩B| * 1000 == max(|A|,|B|) * 900`：两份各 20 条、共用 18 条（900‰）算共享，共用 17 条（850‰）不算。
   - **逐机构取最小值（B2）**：一个 30 人机构全共享加一个 6 人、2 个科室各 3 人的机构，跨机构求和是 980‰ 的组合 → 取最小值 400‰，返回 `None`；两个机构都全共享 → `org`；`high` 要求每个机构 `>= 980‰`。
   - **人数容限**：20 人机构里 1 人不共享（900‰）算过线，19 人机构里 1 人不共享（`17/19` 约 894‰）不过线；100 人机构里 1 人不共享才满足 `high`。
   - **覆盖率下限**：独享值全都证明得了 → 覆盖率 1000‰；独享值 20 个、其余 100 个值因别的机构界太低证明不了 → 覆盖率低于 500‰，返回 `None`。
   - **单机构试点反例**：`declares_org_identity = true` 但仅 1 个机构有流量 → 返回 `None`（不误判 `public` 也不误判 `org`）。
   - **截断保护反例**：甲机构看到 20 个独享值，但乙机构某单位的记录被截断且保留的最大指纹小于这些值（值感知完整度，见 §2.3 (2)）→ 这些值不计入 `complete_single_org`，不提议 `org`；乙机构的界大于等于这些值时照常计入；多天窗口取各天界的**最小值**（不取最大值，不取最后一天）；完整的行不削弱界；被 `UNIT_FINGERPRINTS_MAX` 截断的单位（界取第 64 小的指纹）、触顶的单位、响应值数达 `RESPONSE_VALUES_MAX` 的记录什么也证明不了；机构未知的单位参与“其它单位界”的取最小，并且持有某值时该值不算独享；界与值相等不可能出现，判断一律用严格小于。
   - **截断后不学 `org`**：每个单位只保留最小 8 个指纹（`complete = false`）时，不论机构数多少，该机构弃权，共享度记 0，不判 `org`（需分页，每页少于 8 条，记录完整才能学出）。
   - **截断高估重叠的反例**：科室名单 = 全机构共享的 8 个 + 科室专属 100 个，且共享指纹恰好是最小的 8 个。每个单位保留的都是这 8 个共享指纹，样本重叠 1000‰，若让被截断单位参与，每个科室内外所有对都算共享，会误判 `org`；按本稿，这些单位都 `complete = false`，机构弃权，共享度 0 → 不判 `org`。
   - **科室反例的三种形态**：每科室 2 人（两两判定 200‰）、一个科室占机构 4/6（466‰，不能靠“超过半数单位”过线）、整机构列表（100%，必须是 `org`）。
   - **机构内共享条件**：同机构只有一个单位见过该位置时没有“机构内共享”可判，不提议 `org`；`intra_org_values < votes` 时也不提议。
   - **取证口径**：无机构身份声明的站点，`judge_tier` 结果与改动前逐字相同（旧测试集不改）；站点只有 `identity: org` 而该会话没读过机构身份接口时，单位记为机构未知，占比超过 100‰ 不提议 `org`；管理员即使带机构标签也仍是 `Admin` 事实、不带机构。
   - **无 `identity: user` 降级**：仅声明 `identity: org` 未声明 `identity: user` 时，最高仅给 `Reliability::Medium`。
   - **同日换机构冲突**：同一 `unit` 同日出现两个不同 `org` 时，`observe_tiers` / 聚合不归入单一机构。
   - **`tier_proves_at`（若采纳 R2）**：`Tier::Org` 且可靠度不低于 `floor` 时，`org_moved = false` 为 `true`、`org_moved = true`（来源与会话的机构都有值且不同）为 `false`；缺任一方机构或可靠度低于 `floor` 时与现在相同（证明）；`Own`、`Public`、管理员档不受 `org_moved` 影响。
2. **`xshield-judge`（`tiers.rs`、`engine.rs`、`context.rs`）**：
   - `org` 来源与 `public` 来源共存时，不被判为 `attempt: over_privilege`（同机构合法使用不被误拦）；
   - （若采纳 R2）会话通过第二次身份响应切机构后，先前记住的 `org` 来源对象不再 `fast_allow`，且 `cached_allow` 不跨机构复用，请求交给 Jev。
3. **`xshield-control`（`object_learning.rs`、`object_map.rs`）**：
   - `judgements` 列表正确序列化 `org` 提议及其机构证据字段；
   - `confirm_judgement` 确认 `org` 写入配置版本并清除提议；`dismiss_judgement` 驳回后行为符合选定门槛。

### 4.2 PostgreSQL 集成测试（`scripts/test_postgres.sh`）

1. **迁移测试**：新迁移在已有 `object_response_evidence`（含旧行 `org_label IS NULL`）与 `object_tier_judgements`（含已驳回行）的库上顺利执行；旧的截断 `seen` 行回填 `proven_below = ''`（什么也证明不了）、完整行与 `value` 行保持 `NULL`；已驳回行回填 `dismissed_values = GREATEST(seen_values, 1)`；旧行在 7 天窗口滚出后自然清除，不报错。
2. **写入与冲突测试**：`record_tier_facts` 同 `(site, slot, unit, day)` 连续写入相同 `org_label` 保持值；写入不同 `org_label` 时降级为 `''`；`proven_below` 取 `LEAST(旧, 新, 合并后第 64 小的指纹)`（`NULL` 不参与），多天证据取各天最小值；读窗口时同一单位各行机构不一致记机构未知，被截断而无界的行取 `''`；`org_units` 只数 `kind = 'seen'`、窗口内、标签非空且非 `''` 的不同单位，窗口外的行不计，同一单位两个标签在两个机构里各算一次；`generation` 失效（站点重建/更新）后丢弃写入。
3. **端到端学习链路**：插入 2 机构多用户决策日志 → `learn_site` → 产出 `org` 档位提议（不再是 `public`）→ 同时验证关联请求位置在 `judge_accepts` 中将该 `org` 响应计为 `non_public`；验证上游类别提议驳回（PR #280）后未确认期间不触发 `org` 提议，类别确认且证据到位后触发 `org` 提议。
4. **驳回与重提**：驳回 `org` 提议写 `dismissed_values = GREATEST(seen_values, 1)`；同档位在不同值数不到 2 倍时不重提，达到 2 倍时重提并清除驳回；规则转到另一档位或撤回后再出现立即提议。

### 4.3 靶场（`tests/security-lab/`）正反例与 `clinic` 扩展设计

`tests/security-lab/clinic_origin.py` 已经具备 `ORGANIZATIONS = ("ORG-1", "ORG-2")` 和 `GET /api/home doctor.org`（`identity: org`），天然适合作为 `org` 档位靶场底座。机构端点带 `page` 参数，每页少于 8 条，使每条记录读得完整；整页超过 8 条的情形由单元测试覆盖（§4.1）：

1. **新增 `clinic_origin.py` 接口**：
   - **正例（真值 `tier: org`）**：`GET /api/org/patients?page=N`（返回当前医生所属机构 `ORG-1` 或 `ORG-2` 的患者 `patients[].id`，每页 7 条；源站同样故意不做写/删路径上的跨机构鉴权）。分页是截断模型的限制（§2.3 (2)）：整页超过 8 条时每个单位都被截断，该机构弃权，学不出 `org`；每页 < 8 条时记录完整，可以学出。靶场把医生按“科室序号 // 科室数”分到两个机构，使每个科室在两个机构里都有医生，科室列表不会因为只在一个机构里出现而像机构列表。
   - **反例（“介于两者之间”，真值 `tier: null`）**：`GET /api/team/patients`（返回同机构同组医生的患者，组为 2 人：组内共享、同机构其他组看不到，机构内共享不足 900‰，验证不被误学为 `org`）。
2. **`clinic_traffic.py` 扩展流量**：
   - 各机构医生在良性旅程中访问 `GET /api/org/patients?page=N` 与 `GET /api/team/patients` 并进行正常详情查看，确保 `ORG-1` 与 `ORG-2` 各自达到 `>= thresholds.sessions` 与 `>= thresholds.votes`，并且每个机构至少 `900‰` 的医生（窗口内出现过的）访问了机构列表（`ORG_PARTICIPATION_MIN_PER_MILLE`）；团队列表的访问者只是机构的一小部分，参与比例也会把它挡住。
3. **`scripts/test_idor_lab.py` 新增场景（真网关 `xshield-edge` + `fake_jev.py`）**：
   - 新增 `org.lab` 站点（`ORG_OBJECTS`：用户与机构身份、`GET /api/org/patients` 为 `org`、`GET /api/search` 为 `public`、读与删位置不接受公共来源）；`idor_origin.py` 为医生加了机构（A、C 在 `ORG-1`，B 在 `ORG-2`）、`GET /api/org/patients` 和仅供靶场的 `POST /api/session/org`（不换 cookie 切机构）。
   - **O1（同机构正例）**：`ORG-1` 医生 C 访问机构列表后打开列表里医生 A 的患者 → `fast_allow`，trace 的来源档位为 `org`；
   - **O2（跨机构反例）**：`ORG-2` 医生 B 的机构列表里没有医生 A 的患者，直接打开 → 未见过 → `jev_deny`；
   - **O3（公共搜索 + 机构列表并存）**：医生 C 在机构列表和公共搜索里都见过医生 A 新建的患者，删除 → `fast_allow`、不是越权尝试；只在公共搜索里见过的另一机构患者 → `jev_deny` 且 trace 标 `over_privilege`；
   - **O4（切机构反例，R2）**：会话先以 `ORG-1` 看机构列表，随后切到 `ORG-2` 并再读首页（不换凭证），再打开原列表里的患者 → 不再 `fast_allow`，也不 `cached_allow`，交 Jev 判定（靶场的 fake Jev 因该值确实见过而放行，所以期望 `jev_allow` 且 Jev 被调用一次）。

### 4.4 有效性度量门槛与回滚策略

1. **有效性度量（`scripts/measure_effectiveness.py` / `score.py`）**：
   - 在 `effectiveness/score.py` 的 **L2 指标**中，`tiered` 真值集合纳入 `GET /api/org/patients patients[].id`（`tier: "org"`），`GET /api/team/patients patients[].id` 保持 `tier: None`（反例）。
   - **验收门槛**：
     - 学到的 `tier: org` 准确率 = 100%，`high` 达标；
     - **零容忍门槛**：`org` 位置误学为 `public` 的数量必须为 **0**；`team`（介于两者之间）位置误学为 `org` / `public` / `self` 的数量必须为 **0**；
     - 良性旅程误拦（S2）保持 **0**；跨机构 IDOR 探针拦截率 = **100%**；
     - 完整模式（48 医生 + 自然顺序 + 抗污染段）两遍运行逐位确定性一致。
2. **发布与回滚策略**：
   - **迁移向前兼容**：迁移 `0015_org_tier_learning.sql` 只加列：`object_response_evidence` 加 `org_label`、`proven_below`（均可空），`object_tier_judgements` 加 `orgs`、`intra_org_per_mille`、`cross_org_per_mille`（可空，带取值检查）和 `dismissed_values`（`NOT NULL DEFAULT 0`）。加列不重写表、不锁写，旧版本代码查询时忽略新列即可；回填只更新旧的截断 `seen` 行与已驳回行。
   - **观察模式先行**：线上站点接入 `org` 提议确认前默认先在 `observe` 模式运行一个窗口期，通过 `would_block` 日志确认无同机构误拦后再切换 `enforce`。
   - **快速回滚**：所有 `tier: org` 确认均在 `site_config_history` 生成独立版本，随时可在控制台一键回滚到确认前版本，立即恢复无档位判定。

### 4.5 分批次实施规划（供确认后排期）

| 批次 | 范围 | 主要改动 | 验收方式 |
|---|---|---|---|
| **Org-1（核心学习与存储）** | `migrations/`、`xshield-core`（`learning.rs`、`objects.rs`）、`xshield-postgres`、`xshield-control`（`object_learning.rs`） | 新增证据列 `org_label`、`proven_below` 与提议列（§2.2）；修复多用户 `org` 误判 `public`；实现 `judge_tier` 的 `org` 分支（独享值值感知完整度、机构内两两判定）与单测 | `cargo test`、`scripts/test_postgres.sh` |
| **Org-2（运行期校验与靶场）** | `xshield-judge`（`context.rs`、`engine.rs`、`tiers.rs`）、`xshield-control`（`object_impact.rs`）、`tests/security-lab/` | （按 R2 决策）记录 `seen_org`、更新 `tier_proves` 与 `cache_key`；扩展 `clinic_origin.py`、`clinic_traffic.py` 与 `test_idor_lab.py` O1–O4 场景 | 全量 `test_idor_lab.py`、`cargo test --workspace` |
| **Org-3（控制台证据展示与有效性度量）** | `xshield-control`（`object_map.rs`）、`web/console`、`tests/security-lab/effectiveness/`、`docs/06`、`docs/07`、`CHANGELOG.md` | 提议列表增加机构证据字段与中文说明；对接（如确认的）档位翻倍重提门槛；更新 `score.py` 基线与有效性门槛 | 控制台全量（lint/test/build/e2e）、`measure_effectiveness.py` 快速+完整模式 |
| **Org-4（可选二期：代理灰区辅助）** | `xshield-control/src/object_agent.rs`、`xshield-core/src/context/agent.rs` | 仅在缺 `identity: org` 或长期灰区位置为管理员提供辅助语义提示（不直接越过统计定档） | 模拟模型单测与人工评审 |

### 4.6 需要用户确认的开放取舍点

请确认以下 6 项后再开实现线程。每项括号里是推荐；全部按推荐，则按 §4.5 的 Org-1 → Org-3 顺序实施，Org-4 不做。实现分支 `claude/issue-259-impl` 已按全部推荐项（R2、选项 A、A、A、A）写出，评审本稿时请对照那条分支；用户若改选，实现要相应调整。

0. **是否做、做到哪一步（推荐：做 Org-1 到 Org-3）**：Org-1 同时修复 §0.0 的现有缺陷（多用户机构被学成 `public`），即使不做 `org` 也建议单独先做这一块；Org-2（运行期换机构失效）取决于第 1 项；Org-3 只是展示与度量。若只批准 Org-1，`org` 仍可学出并由管理员确认，运行期判定语义与现在相同（等同第 1 项选 R1）。

1. **运行期“换机构不重登”是否失效旧 `org` 证明（§2.5 方案 R1 vs R2）**：
   - **R2（推荐）**：`Origin` 记 `seen_org`，`cache_key` 带 `session.org`，当会话切到新机构时旧机构 `tier: org` 来源（可靠度不低于 `tightening_floor`）不再证明（回退给 Jev）。*代价*：改动涉及 `xshield-judge`、`object_impact.rs` 和 `tier_proves_at` 签名。
   - **R1**：暂不改判定器，仅学出 `tier: org` 并消除误学成 `public` 的缺陷。*代价*：不重登切机构的会话仍可能快速放行旧机构对象。
2. **`org` 提议要求至少几个活跃机构与几个多用户机构（§2.3）**：
   - **选项 A（推荐，匹配 `clinic` 两机构现状）**：至少 **2 个机构**（`ORG_MIN = 2`），`high` 可靠度同时要求至少 **2 个机构各自存在多用户共享**（`multi_user_orgs >= 2`）且总单位数翻倍。
   - **选项 B（更严）**：`high` 要求 ≥ 3 个机构。*代价*：`clinic` 靶场只有 2 个机构，且不少 B2B 早期站点仅 2–3 家试运行租户，过严会导致长期停留在 `medium`。
3. **`object_tier_judgements` 档位驳回是否补齐“翻倍重提门槛”（§3.2）**：
   - **选项 A（推荐，与 PR #280 对齐）**：给 `object_tier_judgements` 加一列 `dismissed_values`（`NOT NULL DEFAULT 0`），同档位驳回后，当有效不同值数翻倍（`seen_values >= 2 * dismissed_values`）时允许重新提议。
   - **选项 B（做减法，不改表）**：维持现行 W3 语义——同一档位驳回后永不重提，仅当证据转向另一档位时才重提。
4. **未配置 `identity: org` 时，学习代理是否介入提议 `org`（§1.3、§3.1）**：
   - **选项 A（推荐）**：规则和代理**都不在缺少 `identity: org` 时直接提议 `org`**；首期只通过规则 + `identity: org` 学习，代理辅助放到二期（Org-4）作为可选提醒。
   - **选项 B**：首期同步开发响应侧 `object_agent` 为灰区位置提议 `org`。*代价*：无机构硬证据时准确率不可控，且增加模型调用成本与 prompt 调优周期。
5. **站点声明了 `identity: org` 但只有 1 个机构有流量时，是否抑制 `public` 提议（§2.3 第 4 步）**：
   - **选项 A（推荐）**：抑制（`orgs < 2` 返回 `None`），等第二个机构出现再定档。*代价*：试点期单机构站点上，真正的公共目录也暂时没有 `public` 提议，位置保持无档位，走既有会话上下文 + Jev，不会放宽也不会误拦。
   - **选项 B**：保持现行规则（按单位共享率判 `public`）。*代价*：单机构且多用户时，机构内共享的 `org` 接口仍被提议为 `public`，即 §0.0 的误学缺陷在试点期继续存在，只在第二个机构出现后才消失。

---

## 5. 风险与回滚

### 5.1 风险

| 编号 | 风险 | 影响 | 缓解 |
|---|---|---|---|
| R1 | 机构身份位置被管理员标错（标成了用户 ID 或部门 ID）或源站返回的机构值不稳定 | `orgs` 数与真实租户不符：机构数偏多时 `org` 被误判为 `None`；偏少时退回 `None`（`orgs < 2`）。不会产生放宽 | 提议里展示“机构数”“机构内/跨机构共享率”，管理员对不上就不确认；规则只在机构数、共享率同时达标时才提议 |
| R2 | 源站多租户过滤有漏洞，跨机构共享率高 | 规则按事实提议 `public`，不会提议 `org` | 符合 docs/00 §0.6：源站把数据返回给前端，网关只能如实标；控制台展示跨机构共享率，提示管理员核查源站 |
| R3 | 观察期有攻击会话跨机构偷看，拉高跨机构共享率 | 漏学 `org`（偏保守），不会误学成更宽松的档位 | 与 learning-quality §8.3 同一思路；提议要求跨机构共享 `<= 10‰`，超过即 `None` |
| R4 | 确认 `org (high)` 后，同机构内的越权（机构里的医生 A 读医生 B 本该只有 B 能读的对象）被快速放行 | `org` 的语义就是机构内共享；若业务上其实只有科室内共享，这类值会被误当 `org` | “介于两者之间”要求机构内共享 `>= 900‰` 才提议；靶场加 `/api/team/patients` 反例并要求误学为 `org` 的数量为 0（§4.4）。请求侧 `accepts_org` 首期不做，见 §2.5 |
| R5 | 会话不重登切换机构（R1 方案下）仍能用旧机构来源快速放行 | 跨机构读写在该会话内被放行 | 第 1 项选 R2 可消除；选 R1 则要在 CHANGELOG 和 docs/07 写明这一局限 |
| R6 | 每个机构只有 1 个用户，或列表为用户私有，机构内无共享 | 规则判 `self` 或 `None`，学不出 `org` | 保守方向，不放宽；管理员仍可手工标 `org` |
| R7 | 会话还没读过机构身份接口就访问了业务接口，记录里没有机构标签 | 这些记录进 `unknown_org_units`，占比超过 100‰ 时不提议 `org` | 保守方向；设计里把 100‰ 写成代码常量，不做配置项 |
| R8 | `object_response_evidence` 加两列并在 upsert 里加冲突降级与取最小界 | 写入路径的 SQL 变化，若写错会污染证据（界取大了会让 `org` 多提议） | 迁移新增可空列，不重写主键；界写成 `LEAST` 且 `NULL` 不参与，回填把旧的截断行置为什么都证明不了；`scripts/test_postgres.sh` 覆盖同日同单位换机构、多天取最小与世代失效（§4.2） |
| R9 | 选 R2 时 `cache_key` 纳入机构，放行缓存命中率略降 | 多机构站点上，同一用户切机构后需要重新判定 | 只有声明 `identity: org` 的站点才受影响；缓存只是优化，不影响正确性 |
| R10 | 学习规则新增分支，阈值（10‰、900‰、100‰、`ORG_MIN`）来自本稿判断而非实测 | 真实站点的数据分布可能与靶场不同 | 靶场完整模式和 `measure_effectiveness.py` 度量（§4.4）；常量集中放在 `learning.rs`，调整是代码改动，不开配置项 |
| R11 | 大列表被截断：每个单位每个位置只留最小 8 个指纹，2 个机构合计至多 16 个值 | 机构在该位置只要有一个单位被截断，该机构弃权（共享度记 0），任何机构数下都学不出 `org`；整页超过 8 条的机构列表每个单位都被截断，同样学不出 | 保守方向，只会少提议；列表分页（每页少于 8 条）即可学出；不提高 `FINGERPRINTS_PER_SLOT_MAX`（会放大每条记录的存储和证明所需的比较） |
| R12 | 机构内两两判定的成本是 O(n²) | 一个机构在一个位置有 n 个单位时要比较 n(n-1)/2 对，每对至多比较 64 个指纹：n = 1000 时约 50 万对、最坏约 3000 万次比较，每个位置每遍学习都要算 | 学习一遍在控制面后台跑，不在判定热路径上；只对至少 2 个单位的机构计算。**设计上限**：每个机构每个位置至多取 `ORG_PAIR_UNITS_MAX = 200` 个未截断的参与单位（按单位标签——键控哈希后的 `unit` 值——字节序升序取前 200，确定性、与流量顺序无关）参与两两判定，最多 19900 对、约 130 万次比较；共享度是比例，取样不改变量纲。实现分支目前没有这个上限，需要补上（见 PR 说明） |
| R13 | 站点改标 `identity`（换了机构身份位置，或把机构位置改成别的字段）后，7 天窗口内旧的 `org_label` 残留 | 旧位置写下的标签与新位置的标签混在窗口里：同一单位各行标签不一致记机构未知（保守）；只有旧行的单位按旧标签分组，机构数、共享度可能失真，最长 7 天 | 只影响提议，不影响拦截；提议带“机构数/共享度/跨机构共享度”证据，对不上就不确认；不新增清理机制（做减法），改标后等一个窗口再确认；学习证据只在窗口内保存，7 天后自然清除 |
| R14 | R2 里来源或会话没有机构（`seen_org` 为空，或会话尚未读过机构身份接口） | 这类来源不因换机构而失效，行为与现在相同（`org` 来源照常证明） | 取不到机构就不引入无依据的拒绝（保守地不改变现状）；学习侧这类单位计入 `unknown_org_units`，占比超过 100‰ 就不提议 `org`，所以多数来源在已判 `org` 的位置上都带机构；靶场 O4 覆盖有机构的切换 |
| R15 | 参与比例要读 `org_units`，每个站点每遍学习多一次聚合查询 | 一个站点窗口内行数很大时，`GROUP BY org_label` 要扫窗口内该站点的 `seen` 行 | 学习一遍在控制面后台跑，不在判定热路径上；每个站点每遍只读一次；主键前缀 `(site, kind, …)` 可定位该站点的行，窗口只有 7 天；若度量显示过慢，再考虑按天缓存，本稿不预先加表 |

**2026-12-07 注记（#303，上表原文保留）**：

- R11：表中“每个单位每个位置只留最小 8 个指纹”指一次响应里每个位置的上限：判定侧只保留最小的 8 个（`FINGERPRINTS_PER_SLOT_MAX = 8`，`crates/xshield-judge/src/engine.rs:2786`），学习侧一条记录收到 8 个及以上指纹即记为不完整（`crates/xshield-core/src/context/learning.rs:2054`）。学习窗口内，同一单位在同一位置上见到的值超过 `UNIT_FINGERPRINTS_MAX = 64` 个时，该单位在该位置记为不完整（`load_tier_evidence`，`crates/xshield-postgres/src/object_tier_store.rs`）；单条存储行也只保留最小的 64 个，界为第 64 小（见 §2.2、§2.3 (2)、§2.6）。因此单位值不超过 64 个、每页不超过 7 条的机构列表可以学出（其余判定条件照常）；运维做法见 [07.9.16 运维小节](../../07-console-architecture.md#大机构弃权与分页的运维做法)。
- R12：`ORG_PAIR_UNITS_MAX = 200` 已实现（`crates/xshield-core/src/context/learning.rs:557`；超过时按单位标签字节序取前 200，见 `learning.rs:2243–2245`），上表“实现分支目前没有这个上限，需要补上”一句已过时。

### 5.2 回滚

1. **学习侧**：新增列可空（`dismissed_values` 为 `NOT NULL DEFAULT 0`），旧代码忽略它，回滚代码不需要回滚迁移；7 天窗口滚出后旧行自然清除。旧代码不读 `proven_below`，行为回到现在。
2. **配置侧**：每次确认 `tier: org` 都在 `site_config_history` 生成一个版本，控制台可回滚到确认之前，立即恢复无档位判定。
3. **判定侧**（选 R2 时）：`seen_org` 与 `cache_key` 的改动只影响声明了 `identity: org` 的站点；回滚代码后行为回到现在（`org` 一律证明）。
4. **发布节奏**：先发 Org-1（学习与存储），线上站点先在观察模式下看提议和 `would_block` 日志，确认没有同机构误拦再切拦截模式；Org-2 在 Org-1 稳定后单独发布，两者互不依赖回滚。

### 5.3 本稿不做的事

- 本 PR 只含设计文档：不改判定行为、不加迁移、不改测试和靶场。实现在另一个 PR（分支 `claude/issue-259-impl`），按本稿定稿；评审以本稿为准，两者不一致时改实现或再修本稿。
- 不新增请求侧 `accepts_org`、不新增配置项或表。
- 不让学习代理直接提议 `org`（见 §3.1 与第 4 项）。
- 不处理“一个用户同时属于多个机构”的会话：同日出现多个机构的证据一律不归入任何机构（§2.2）。
