# `org` 档位判定的学习、提议与验收设计

- **关联 Issue**：[#259](https://github.com/tzf1003/Xshield/issues/259)
- **日期**：2026-11-29（基于 `main` 提交 `91d92bfd`；代码引用已按该提交核对）
- **状态**：设计稿待用户确认（确认前不改动任何判定、学习生产代码或测试行为）
- **前置背景**：[docs/07 §7.9.16](../../07-console-architecture.md#7916-对象表的档位与可靠性w3)、[ownership-tiers/handoff.md](ownership-tiers/handoff.md)、[self-tier-verification.md](self-tier-verification.md)、[learning-quality.md](learning-quality.md)

---

## 0. 结论与现状核对

### 0.0 要解决的问题

docs/07 §7.9.16 写明：“`org` 与介于两者之间的情况：规则不判断，不提议。`org` 需要每个单位的机构，留给学习代理，本次不实现。”现在的后果有两条：

1. **学不出 `org`**：同机构共享、跨机构隔离的接口（诊所的机构患者池、多租户的工作空间列表）只能由管理员手工标 `tier: org`，学习不给提议。
2. **站点有多个机构、每个机构有多个用户时，会学错档位**（规则不看机构，声明与否都一样）：`response_stats` 只数“被几个单位见到”，同机构多用户共享的值被算成“被两个单位以上见到”，达到 900‰ 就提议 `public`。管理员若确认，写请求位置的 `accepts_public` 会被学成 `false (high)`，同机构合法的“看了同事的患者再改”变成 `attempt: over_privilege`，被送 Jev 判拒（误拦）。这条是现有规则的缺陷，不依赖是否做 `org`。

用户已定（Issue #259）：先出设计稿确认，确认前不改判定行为。本稿只给方案，不含任何代码改动。

### 0.1 核心结论

`org` 档位（同机构共享、跨机构隔离）可以**复用现行 v4 绝大多数基础设施**以最小增量落地，**无需源站接入 SDK、无需新增学习表、无需扩展请求侧配置字段**，但必须先修补现有代码里的两个关键缺口，再决定运行期校验深度：

1. **修复多用户机构被误学为 `public` 的现存缺陷**：当前 `crates/xshield-core/src/context/learning.rs` 的 `response_stats` / `judge_tier` 仅按“是否被 ≥ 2 个单位（用户）看到”判断共享。在一个多机构、且每个机构有 ≥ 2 个用户的站点上，`org` 档位接口在同机构多用户间 100% 共享，现行规则会将其误判为 `tier: public, reliability: high`；若写请求位置学成 `accepts_public: false, high`，会直接导致**同机构合法操作被误拦（`attempt: over_privilege`）**。
2. **明确规则提议与人工兜底的分工**：首期由规则基于站点已有的 `identity: org` 声明和 `object_response_evidence` 扩展列 `org_label` 产出 `tier: org` 提议；在没有 `identity: org` 或数据落入“介于两者之间”（如科室级/部分协作共享）时，规则不下结论、不提议 `org`，由既有会话上下文与 Jev 兜底；学习代理（`object_agent`）暂不作为首期阻塞前提，可作为二期灰区提示增强。
3. **补充运行期“换机构不重登”边界校验（推荐但需拍板）**：现行 `tier_proves` 对 `Tier::Org` 无条件返回 `true`。当会话在一次会话内切换机构时（[docs/07 §7.9.15](../../07-console-architecture.md#7915-对象表的身份位置w1) 已支持不重登更新 `org`），建议记录来源观察时的机构并在切换机构后收回旧机构 `org` 证明，回退给 Jev 判定。

### 0.2 与现行 v4 代码的对齐核对

下表核对了截至 `274ddc64` 仓库中已存在与仍缺口的能力（均经源码与 Schema 实查确认）：

| 层次 | 已有实现（可直接复用） | 缺失 / 隐患（本设计要解决） |
|---|---|---|
| **配置与 Schema** | `Tier::Org`、`IdentityRole::Org`、`ObjectSlot.tier`、`schemas/site-config.schema.json`、`schemas/decision-record.schema.json` 已原生支持 `"org"` 与 `identity: "org"` | 无新字段需求（做减法评估见 §2.2、§2.5） |
| **网关采集（`xshield-judge`）** | `SessionIdentity` 已提取 `identity: org`（`ORG_DOMAIN = "identity.org"` 16 位键控哈希），写入 `trace.session.identity.org`；响应已记录 `trace.response.fingerprints` | `Origin` 未记录观察当时会话的 `org`；`tier_proves` 对 `Tier::Org` 无条件证明；`cache_key` 未带 `session.org` |
| **学习存储（`xshield-postgres`）** | `object_response_evidence`（迁移 `0010`）按 `(site, kind, slot, unit, day)` 存指纹；`object_tier_judgements` 的 `CHECK` 已允许 `'org'` | `object_response_evidence` 仅存 `unit`（用户/会话），**未存 `org_label`**，无法按机构分组聚合 |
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
| **方案 4：从请求头/Cookie/JWT 原文推导机构** | 网关解析请求里的 `X-Tenant-Id` 或 JWT `org_id` | 看似自动 | 攻击者可直接伪造未签名请求头；JWT 结构因站点而异且可能携带凭证；违背 [handoff.md](ownership-tiers/handoff.md)“不从请求取身份”原则 | **否定** |

---

## 2. 怎样学（数据与证据模型）

### 2.1 做减法：完全复用的现有机制

遵循 `AGENTS.md`“做减法”原则，以下部分**直接复用，不做任何新增**：

1. **判定日志采集与 Schema**：`DecisionRecord` 的 `trace.session.identity.org` 与 `trace.response.fingerprints` 已完整落库，网关写日志路径零改动。
2. **档位提议表 `object_tier_judgements`**：迁移 `0010_object_tiers.sql` 已建好，且 `tier` 列的约束已为 `CHECK (tier IN ('self', 'org', 'admin', 'public'))`。
3. **站点配置与对象表**：`ObjectSlot.tier`（`Tier::Org`）、`ObjectSlot.identity`（`IdentityRole::Org`）、`ObjectSlot.reliability` 已定稿；`learning` 配置段不新增阈值开关（先沿用 `thresholds.uses`、`thresholds.sessions` 与代码内固定比例常量）。
4. **`accepts_public` 联动**：`crates/xshield-core/src/context/learning.rs` 的 `public_votes`（L708-712）已把 `SourceTier::Known(Tier::Org)` 归为 `non_public`，一旦响应位置确认为 `org`，下游请求位置的 `accepts_public` 学习自动受益。

### 2.2 最小化存储扩展（不加表，仅加 1 列）

现有唯一缺口：`object_response_evidence`（迁移 `0010`）只存 `(site, kind, slot, unit, day)` 与 `fingerprints`、`complete`，**没有记录该 `unit` 当天所属的机构标签**，导致学习阶段无法按机构分组聚合。

**方案对比**：
- *方案 A（推荐，与迁移 `0012` 同构）*：向 `object_response_evidence` **新增 1 列 `org_label text`**（可空，默认 `NULL`），仅在 `kind = 'seen'` 时由 `CHECK` 约束允许非空；不建新表、不改主键 `(site, kind, slot, unit, day)`、不回填历史行（随 7 天窗口自然滚出）。
  - **同用户同日切换多机构的处理**：若同一 `unit` 在同一 UTC 天内先后以不同 `org_label` 访问同一位置，upsert 时采用冲突降级策略：
    ```sql
    org_label = CASE
        WHEN object_response_evidence.org_label IS NOT DISTINCT FROM EXCLUDED.org_label
            THEN object_response_evidence.org_label
        ELSE '' -- 标记当日发生机构切换，不归入任何单一机构
    END
    ```
    读取时 `org_label` 为 `NULL` 或 `''` 的记录视为“机构未知/多机构混杂”，不计入单一机构聚合（见 §2.3）。
- *方案 B（否定）*：新增 `kind = 'org_seen'` 行按 `(slot, org, day)` 聚合指纹。缺点：每个 `(org, day)` 会触发 `UNIT_FINGERPRINTS_MAX = 64` 的上限截断，大机构内多用户看过的不同对象会迅速写满 64 条而全部失真为 `complete = false`，且丢失机构内用户分布，无法计算机构内共享度。
- *方案 C（否定）*：把主键改为 `(site, kind, slot, unit, org_label, day)`。缺点：需重构现有主键与多处 `ON CONFLICT` 语句；且同一用户在同日跨机构切换本就是极少数特殊会话，保守置 `''` 比改主键更简洁安全。

> **为什么够用（`AGENTS.md` 做减法理由）**：新增 `org_label` 一列是当前数据库层唯一缺失的字段；时间窗口清理（`prune_tier_evidence`）、站点删除清理（`forget_site`）、世代隔离（`generation` 守卫）全部原样复用，无需新表或新配置。

### 2.3 纯函数证据模型与 `judge_tier` 规则设计

所有计算保持纯函数，放在 `crates/xshield-core/src/context/learning.rs`，核心改动如下：

#### (1) `TierFact` 与 `observe_tiers` 扩展

- `TierFact::Seen` 新增 `org: Option<String>`（或新增 `org_label(record)` 辅助函数从 `trace.session.identity.org` 读取非空 16 位标签）。
- 仅在 `site` 声明了机构身份（新增 `ObjectMap::declares_org_identity(&self) -> bool`，检查是否存在未暂停的 `identity == Some(IdentityRole::Org)` 条目）时才消费 `org` 标签；未声明时 `org` 固定为 `None`，**行为与现在 100% 一致**。
- 当 `record` 是管理员会话（`is_admin(record)`）时，照旧走 `TierFact::Admin`（不混入普通用户 `Seen` 统计，避免跨机构管理员把 `org` 位置污染成 `public`）。
- 边界：`unit_of(record, identified)` 仍为 `user`（已声明 `identity: user` 时）或 `session`（未声明 `identity: user` 时）；若某会话先读业务接口、后读身份接口导致早先记录无 `org`，那些记录带 `org: None`。

#### (2) `ResponseStats` 统计口径与截断完整性防偏

在 `TierEvidence` 中，每个 `SeenUnit` 携带 `org: Option<String>`（仅当非 `None` 且非 `""` 时有效）。`response_stats(evidence, identified, org_declared)` 计算以下聚合量：

1. **基础计数**（现有字段保留）：`units`、`values`、`shared`（≥ 2 个用户见过）、`complete_single`、`single_holders`。
2. **机构维度计数**（新增字段）：
   - `orgs: u32`：持有有效 `org` 标签且在该位置拿到 2xx 值的**不同机构数**。
   - `unknown_org_units: u32`：没有有效 `org` 标签（`None` 或同日切换置 `""`）的单位数。
   - `cross_org_shared: u32`：在 ≥ 2 个**不同有效机构**中都出现过的指纹数（真实跨机构共享，即使存在截断也不影响其成立）。
   - `complete_single_org: u32`：满足下面两个条件的指纹数——
     1) 所有见过它的有效单位都属于**同一个机构** `o`（且没有任何无机构单位见过它，否则它可能来自另一个未知机构）；
     2) **其他每一个有效机构的所有单位（以及所有无机构单位）** 在该位置的记录均为 `complete == true`（与 `self` 的 `complete_single` 逻辑严格对称：如果另一个机构的某个单位在当天因达到 `FINGERPRINTS_PER_SLOT_MAX = 8` 或 `UNIT_FINGERPRINTS_MAX = 64` 或 `capped` 被截断，它可能也看过该值只是没留进 Top-8 指纹，因此不能将该值计入 `complete_single_org`！）。
   - `multi_user_orgs: u32`：在有效机构中，**至少有 2 个活跃用户（单位）** 在该位置拿到过值的机构数。
   - `intra_org_values: u32` 与 `intra_org_shared: u32`：仅在属于 `multi_user_orgs`（即机构内至少有 2 个单位）的机构内统计——各 `(org, fingerprint)` 组合去重后记为 `intra_org_values`，其中被同一机构内 **≥ 2 个单位** 看到的记为 `intra_org_shared`。
   - `single_org_holders: u32`（可选/与 `public` 对称）：参考 LQ-8，防止少量机构边界模糊/跨机构增删异常时误判，具体见下文定级规则。

#### (3) 四档位统一判定顺序与公式（修复多用户 `org` 误判 `public`）

在 `judge_tier(stats, thresholds)` 中按以下严格顺序判定：

1. **`admin`（不变）**：`admin_units > 0 && units == 0 && refused_units >= thresholds.sessions` → `Tier::Admin`。
2. **门槛检查**：`units < thresholds.sessions` → `None`。
3. **`self`（不变）**：`own_agreement` 成立（`shared / (shared + complete_single) <= 10‰` 且 `complete_single >= thresholds.votes`）→ `Tier::Own`，不论机构情况如何。
   - *理由*：只要用户之间几乎不共享，它就是更严格的 `self`，不是 `org`。现行 `judge_tier` 先判 `public` 再判 `self`；两者的共享率条件（`>= 900‰` 与 `<= 10‰`）互斥，先后不影响结果，本稿的顺序只是便于叙述，实现时不必调换。
   - *已知局限*：每个机构只有 1 个用户时，机构内没有共享，数据与 `self` 无法区分，规则判 `self`。这是保守的一侧（`self` 不会放宽放行，只在核验上与 `org` 等同），见 §5 风险 R6。
4. **`public`（关键修正）**：
   - 若 `!stats.org_declared`（站点未声明 `identity: org`）：保持现有 `public_agreement` 逻辑（`values >= thresholds.votes` 且 `shared / values >= thresholds.share_per_mille`，默认 `900‰`），向后完全兼容。
   - 若 `stats.org_declared`（站点声明了 `identity: org`）：
     - 若 `stats.orgs < ORG_MIN`（`ORG_MIN = 2`）：只有一个机构产生流量时，**统计上无法区分 `org` 与 `public`**。安全起见，规则返回 `None`（不误将单机构试点期接口标为 `public`，等待第二个机构出现后再定档）。
     - 若 `stats.orgs >= 2`：**`public` 必须以跨机构共享为准**，即 `values >= thresholds.votes` 且 `cross_org_shared / values >= thresholds.share_per_mille`（默认 `900‰`）。
     - *效果*：彻底消除“每机构多用户导致 `org` 接口 `shared = 1000‰` 被误学成 `public`”的缺陷！
5. **`org`（新增分支，仅当 `stats.org_declared && stats.orgs >= ORG_MIN`）**：
   - 必须同时满足四条硬条件：
     1) **跨机构隔离证据量足够**：`stats.complete_single_org >= thresholds.votes`（默认 20 个完整单机构值）；
     2) **跨机构几乎零重叠**：
        $$\frac{\text{cross\_org\_shared}}{\text{cross\_org\_shared} + \text{complete\_single\_org}} \le \text{ORG\_CROSS\_SHARE\_MAX\_PER\_MILLE}\quad (10\text{‰})$$
        对应一致度 `agreement_per_mille = 1000 - cross_share`。
     3) **同机构内确实共享（区别于“介于两者之间”的科室/小组级列表）**：
        至少有 1 个多用户机构（`multi_user_orgs >= 1`；提议 `high` 另需 `>= 2`，见下面第 6 步与 §4.6 第 2 项），且有足够多机构内可比值（如 `intra_org_values >= thresholds.votes` 或占单机构值多数），且同机构内多用户共享度达标：
        $$\frac{\text{intra\_org\_shared}}{\text{intra\_org\_values}} \ge \text{ORG\_INTRA\_SHARE\_MIN\_PER\_MILLE}\quad (900\text{‰})$$
     4) **无大量“无机构归属单位”稀释**：`unknown_org_units` 不得超过总单位的一定比例（例如 `unknown_org_units * 1000 <= units * 100`，防止大部分请求未过机构身份接口导致归属不清）。
   - 任一条件不满足（例如科室共享导致 `intra_org_shared / intra_org_values = 450‰`，或部分跨机构共享导致 `cross_share = 150‰`）→ 返回 `None`（作为“介于两者之间”不提议）。
6. **可靠性分级（`high` vs `medium`）**：
   - 沿用 `grade(strong, stats.identified)` 机制（未声明 `identity: user` 时最高只能到 `medium`）。
   - `org` 的 `strong` 条件：
     - `stats.units >= 2 * thresholds.sessions`；
     - 且 `multi_user_orgs >= 2`（至少 2 个机构各自有多个用户在该位置拿到值，防 1 个大机构 + 1 个只有 1 次请求的空壳机构凑数）；
     - 且**双重高一致**：跨机构一致度 `1000 - cross_share >= HIGH_AGREEMENT_PER_MILLE (980‰)` **并且** 机构内共享度 `intra_org_shared / intra_org_values >= HIGH_AGREEMENT_PER_MILLE (980‰)`（或按 LQ-8 思想允许极少数因增删产生的单用户值，详见 §4.6）。

### 2.4 抗污染机制与“跨机构误共享 vs 合法同机构共享”的区分

| 威胁 / 异常场景 | 对数据的真实表现 | 规则如何应对 | 结果与安全余量 |
|---|---|---|---|
| **多租户漏判（源站后端未按机构过滤，所有机构都能看到彼此数据）** | `cross_org_shared` 升高（通常 `> 900‰`） | 规则**不会**提议 `org`；若达到 `900‰` 则如实提议 `public` 并在控制台展示“跨机构共享率 X%” | 符合 [docs/00 §0.6](../../00-overview.md#06-不承诺的事)：源站自己把跨机构数据返回给前端时，只能如实标为公共或交管理员排查源站漏洞，不误报成隔离安全的 `org` |
| **观察期攻击会话跨机构偷看（类似 [learning-quality.md](learning-quality.md) §8.3）** | 少数攻击者跨机构访问，拉高 `cross_org_shared`（如 5%–15%） | 一旦超过 `10‰` 门槛，规则拒绝提议 `org`（退回 `None`） | **偏向安全保守**：宁可漏学 `org`，也不在污染下瞎定档或误学成 `public` |
| **单个恶意用户伪造多会话假装“同机构多用户共享”** | 若站点未配 `identity: user`，一个用户可开多个 session 刷接口 | 未配 `identity: user` 时 `identified = false`，可靠性强制降级最高仅 `medium`；且 `declares_user_identity` 为真时同一用户的多会话合并为 1 个 `unit` | 与 LQ-4b 完全一致的多会话抗刷防线 |
| **大列表截断导致的“假性独享”（Top-8 截断）** | 甲机构看 `[1..8]`、乙机构看 `[9..16]`（实际都看 `[1..20]`） | 只要乙机构存在 `complete == false` 的记录，`complete_single_org` 直接不计入甲机构独享值 | 截断期间不提议 `org`，只以完整记录为证据 |
| **同会话/同用户同日切换机构** | 同一 `unit` 同天先后以 `ORG-1`、`ORG-2` 出现 | `object_response_evidence` 冲突时将该 `(unit, day)` 的 `org_label` 置 `""`，从单一机构集合剔除 | 防止将 `ORG-1` 看到的值归到 `ORG-2` 下，杜绝伪造跨机构隔离或误合并 |

### 2.5 运行期判定使用（`xshield-judge` & `xshield-core`）

这里需要非常严谨地区分**两档可行方案**（供用户拍板，见 §4.6 开放取舍点 1）：

- **方案 R1（最小改动：只修学习 + 沿用现有判定语义）**：
  - `tier_proves` 保持 `Some((Tier::Org, _)) => true` 不变；
  - `tiers::judge` 保持不变：`org` 既证明会话见过（同机构内分享/操作快速放行），又可排除 `attempt: over_privilege`（同时从 `public` 和 `org` 见过的对象不被误拦）；`judge_accepts_public` 把 `org` 计为 `non_public`。
  - *局限*：如果某个用户在**同一个会话内切换了机构（不重新登录）**，旧机构期间在 `tier: org` 接口看过的 ID 仍留在 `SessionContext.seen` 里，切到新机构后仍然被 `tier_proves` 快速放行。

- **方案 R2（推荐：补齐 `org` 运行期“换机构失效”核验，真正做到跨机构拒绝）**：
  1. **来源记录机构**：`crates/xshield-judge/src/context.rs` 的 `Origin` 增加 `pub seen_org: Option<Digest16>`（观察到该响应时会话的机构标签；`SessionIdentity.org` 现为私有字段，需新增只读访问器）。`Seen::note` 的去重键 `(field, at, request)` 不变，但同一来源在新机构下再次观察到时覆盖更新 `seen_org`；没有再观察到的来源保留旧 `seen_org`，所以切机构后旧来源不再证明，直到新机构下重新看到该对象。
  2. **`tier_proves` 对 `Tier::Org` 的精确语义**：
     - 当站点无机构声明或来源没有 `seen_org` 或当前会话没有 `session_org` 时，保持证明（向后兼容，不引入无依据拒绝）；
     - 当来源为 `Some((Tier::Org, Reliability::High))`（或任意可靠度——建议仅在 `Reliability::High` 时收紧，与 `Tier::Public` 只在 `High` 时收紧的准则一致！），且 `seen_org` 与当前 `session_org` **同时存在但不相等**（`seen_org != session_org`）时：**`tier_proves` 返回 `false`**（旧机构的 `org` 展示不再证明当前机构的访问权！）。
  3. **放行缓存键补充**：`engine.rs` 的 `cache_key`（L1207）现已包含 `admin: bool`（注释专门解释“管理员角色变化会让管理档证明失效”）；同理，当站点使用了 `Tier::Org`（或统一）时，`cache_key` 必须纳入当前 `session.identity().org()`，避免切换机构后命中旧机构留下的 `cached_allow`！
  4. **回退行为**：因机构切换而失去 `tier_proves` 证明的值，记 `verified = false`（但不标 `attempt: over_privilege`），不快速放行，**交回 Jev 判定**；同时 `seen_as` 文本在原有 `(tier org, reliability high)` 后可标注机构切换提示（或交由 Jev 指令判断）。

- **为什么暂不新增请求侧 `accepts_org`（做减法论证）**：
  - 若要像防“公共搜索后删除（`accepts_public: false`）”那样，防止“在 `org` 同事列表里看到同事的患者后删除/修改只能本人删的对象”，需要引入请求侧 `accepts_org: bool` 字段、扩展两张存储表（`object_judgements` 与 `object_public_shares`）、改写 Jev 指令与全部控制台交互。
  - 首期聚焦 Issue #259 的核心目标（学出 `org` 档位、不误学成 `public`、同机构共享快速放行、跨机构/切机构隔离），**不引入 `accepts_org`**；待跑通 `clinic` 多机构场景后，若真实业务需要“只允许 `self` 不允许 `org`”的写接口隔离，再作为独立演进项评估。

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
   - 为让管理员能区分 `org` 与 `public`/`self`，建议对 `TierProposal`（及可选表列或响应体）增加三个可选只读字段（仅 `tier == "org"` 时填充或统一展示）：
     - `orgs: Option<u32>`（参与判定的有效机构数）
     - `intra_org_per_mille: Option<u32>`（机构内共享率，‰）
     - `cross_org_per_mille: Option<u32>`（跨机构共享率，‰）
   - 控制台 `JudgementPanel.tsx` / `judgement.ts` 对 `org` 档位提议渲染如：“在 2 个机构内共享（机构内 100% · 跨机构 0%）· 12 个单位 · 40 个不同值”。
   - 确认接口 `POST /api/sites/{name}/objects/slots/{id}/judgement/confirm` 请求体保持 `{"tier": "org", "reliability": "high" | "medium"}` 不变，确认后写入站点配置新版本并清掉提议。
2. **对接已开放的响应侧驳回与翻倍重提门槛**：
   - 系统内存在前后串联的两级驳回，必须严格区分并无缝衔接：
     1) **上游：响应位置类别提议的驳回（PR #280，`POST .../objects/slots/{id}/dismiss`）**：
        - 作用对象：尚未进入 `objects.slots` 的待定响应位置（例如 LQ-4a `propose_source` 给出的类别提议）。
        - 现行机制（`object_learning_store.rs`）：驳回后状态退回 `pending` 并置 `dismissed = true`、`dismissed_class`、`dismissed_votes = GREATEST(votes, min_votes)`；**同一类别下只有证据票数翻倍（`votes >= 2 * dismissed_votes`）才重新提议**，换了另一个类别则立即重提。
        - 与 `org` 学习的关系：`judge_tiers` 只对已写入 `objects.slots` 的非身份、未暂停响应位置计算档位。因此上游被驳回的响应位置不会越级进入 `org` 档位提议；直到翻倍重提并被管理员确认类别后，下一轮 `judge_tiers` 才会开始评估它的 `org` 档位。
     2) **下游：档位提议的驳回（`POST .../objects/slots/{id}/judgement/dismiss`）**：
        - 作用对象：已确认类别的响应位置的档位提议（`object_tier_judgements` 表）。
        - **现状差距**：`object_tier_judgements` 目前只有 `dismissed boolean`，没有 `dismissed_values` 列，意味着**一旦管理员驳回 `org`，只要规则仍然算成 `org`，就永远不再重提 `org`**，除非规则转到了 `public` 或 `self`。
        - **对接设计建议**：为 `object_tier_judgements` 评估补齐与 PR #280 一致的“证据翻倍重提”语义——新增 `dismissed_values integer NOT NULL DEFAULT 0`（或由 `dismiss` 写入 `GREATEST(seen_values, thresholds.uses)`），当 `NOT (dismissed AND tier = EXCLUDED.tier AND EXCLUDED.seen_values < 2 * dismissed_values)` 时允许重新提议（详见 §4.6 开放取舍点 3：保留“同档位永不重提”还是对齐“翻倍重提”）。
3. **改判处理**：
   - 管理员在 `SlotDrawer.tsx` / `JudgementEditor.tsx` 中可直接将档位改判为 `self`、`public`、`admin` 或清空（无档位），保存为站点配置新版本。
   - 若管理员把 `org` 提议驳回并手动在对象表设为 `public`（如发现是源站多租户漏洞暂当作公共观察）：只要不触发“换档位重新提议”或已写入期望档位，`judge_tiers` 在规则仍算成 `org` 时不得冲掉管理员手写的 `tier`；同时若管理员通过抽屉主动设为其它档位且之后希望不再看到原 `org` 提议，控制台可在保存或提供一键驳回时维持清晰状态，避免“刚改判又弹回原提议”。

### 3.3 不确定边界如何回退给 Jev 判定

任何下列不确定场景，网关与学习面均**不做激进放行，也不强行标为 `attempt: over_privilege`**，安全回退给既有会话上下文 + Jev 判定：

1. **学习期未达标或归属不清**：未声明 `identity: org`、活跃机构数 `< 2`、机构内共享不达标（“介于两者之间”）、跨机构共享落在 `10‰ ~ 900‰` 中间带、或其它机构存在指纹截断导致 `complete_single_org` 不足 → 不生成 `org` 提议，位置保持无 `tier`。判定时与未标档位行为一致：只有该会话自己从源站响应见过的 ID 才算 `verified`，其余未见 ID 交 Jev 判定。
2. **学习期只达 `medium` 可靠度**（如未声明 `identity: user` 或单位数未翻倍）：即使管理员确认了 `tier: org, reliability: medium`，按 [docs/07 §7.4.7](../../07-console-architecture.md#747-档位在判定中的使用) 判定收紧与切机构失效（若采纳 R2）只在 `high` 时介入，不因弱证据误拦。
3. **运行期会话切换机构（采用 R2 时）**：若会话先前在 `ORG-1` 访问过 `tier: org (high)` 接口并记住某对象 ID，随后在未重新登录的情况下通过身份接口切换为 `ORG-2`：
   - 再次访问该对象且无其它有效的 `self`/`org(ORG-2)` 来源证明时，`tier_proves` 返回 `false` → `verified = false`；
   - 该请求不走 `fast_allow`，也不写入或命中旧机构的 `cached_allow`，直接携带上下文交给 Jev 判定；
   - Jev 不可用或答 `UNKNOWN` 时严格执行 `on_jev_unavailable`（默认 `deny`）。

---

## 4. 怎样验收（测试与靶场设计）

### 4.1 单元测试清单

1. **`xshield-core`（`learning.rs`、`objects.rs`）**：
   - **正例**：2 个机构、每机构 6 个用户、同机构 100% 共享、跨机构 0% 共享 → `judge_tier` 给出 `Tier::Org, Reliability::High`（验证**不再**误判为 `Tier::Public`！）。
   - **与 `self` 优先序**：2 个机构各 6 个用户，但每个用户只看自己的对象（跨用户共享 `0‰`）→ 判为 `Tier::Own` 而非 `Tier::Org`。
   - **与 `public` 区分**：2 个机构各 6 个用户，跨机构共享 `950‰` → 判为 `Tier::Public`。
   - **“介于两者之间”反例**：同机构内分 2 个科室共享（`intra_org_shared / intra_org_values = 500‰`），或部分跨机构共享（`cross_org_shared = 200‰`）→ 返回 `None`。
   - **单机构试点反例**：`declares_org_identity = true` 但仅 1 个机构有流量 → 返回 `None`（不误判 `public` 也不误判 `org`）。
   - **截断保护反例**：甲机构看到 20 个独享值，但乙机构任意单位的记录 `complete == false`（触及 8/64/16 上限）→ `complete_single_org = 0`，不提议 `org`。
   - **无 `identity: user` 降级**：仅声明 `identity: org` 未声明 `identity: user` 时，最高仅给 `Reliability::Medium`。
   - **同日换机构冲突**：同一 `unit` 同日出现两个不同 `org` 时，`observe_tiers` / 聚合不归入单一机构。
   - **`tier_proves`（若采纳 R2）**：`Tier::Org(High)` 在 `seen_org == session_org` 时为 `true`，在 `seen_org != session_org` 时为 `false`；无机构声明或缺 `seen_org` 时向后兼容为 `true`。
2. **`xshield-judge`（`tiers.rs`、`engine.rs`、`context.rs`）**：
   - `org` 来源与 `public` 来源共存时，不被判为 `attempt: over_privilege`（同机构合法使用不被误拦）；
   - （若采纳 R2）会话通过第二次身份响应切机构后，先前记住的 `org` 来源对象不再 `fast_allow`，且 `cached_allow` 不跨机构复用，请求交给 Jev。
3. **`xshield-control`（`object_learning.rs`、`object_map.rs`）**：
   - `judgements` 列表正确序列化 `org` 提议及其机构证据字段；
   - `confirm_judgement` 确认 `org` 写入配置版本并清除提议；`dismiss_judgement` 驳回后行为符合选定门槛。

### 4.2 PostgreSQL 集成测试（`scripts/test_postgres.sh`）

1. **迁移测试**：新迁移在已有 `object_response_evidence`（含旧行 `org_label IS NULL`）与 `object_tier_judgements` 的库上顺利执行；旧行在 7 天窗口滚出后自然清除，不报错。
2. **写入与冲突测试**：`record_tier_facts` 同 `(site, slot, unit, day)` 连续写入相同 `org_label` 保持值；写入不同 `org_label` 时降级为 `''`；`generation` 失效（站点重建/更新）后丢弃写入。
3. **端到端学习链路**：插入 2 机构多用户决策日志 → `learn_site` → 产出 `org` 档位提议（不再是 `public`）→ 同时验证关联请求位置在 `judge_accepts` 中将该 `org` 响应计为 `non_public`；验证上游类别提议驳回（PR #280）后未确认期间不触发 `org` 提议，类别确认且证据到位后触发 `org` 提议。

### 4.3 靶场（`tests/security-lab/`）正反例与 `clinic` 扩展设计

`tests/security-lab/clinic_origin.py` 已经具备 `ORGANIZATIONS = ("ORG-1", "ORG-2")` 和 `GET /api/home doctor.org`（`identity: org`），天然适合作为 `org` 档位靶场底座：

1. **新增 `clinic_origin.py` 接口（待实现期加入）**：
   - **正例（真值 `tier: org`）**：`GET /api/org/patients`（返回当前医生所属机构 `ORG-1` 或 `ORG-2` 的全部患者 `patients[].id`，源站同样故意不做写/删路径上的跨机构鉴权）；
   - **反例（“介于两者之间”，真值 `tier: null`）**：`GET /api/dept/patients`（返回同机构同科室的患者——同机构其他科室看不到，因此机构内共享不足 900‰，验证不被误学为 `org`）。
2. **`clinic_traffic.py` 扩展流量**：
   - 各机构医生在良性旅程中访问 `GET /api/org/patients` 与 `GET /api/dept/patients` 并进行正常详情查看/更新，确保 `ORG-1` 与 `ORG-2` 各自达到 `>= thresholds.sessions` 与 `>= thresholds.votes`。
3. **`scripts/test_idor_lab.py` 新增场景（真网关 `xshield-edge` + `fake_jev.py`）**：
   - **O1（同机构正例）**：`ORG-1` 医生 A 访问 `GET /api/org/patients` 后查看/编辑同机构医生 B 的患者 → `fast_allow` 放行；
   - **O2（跨机构越权反例）**：`ORG-1` 医生 A 直接改 ID 访问/删除 `ORG-2` 医生 C 的患者 → 未在任何会话响应见过 → `jev_deny` 拦截，源站未收到请求；
   - **O3（公共搜索 + 机构共享并存不误拦）**：`ORG-1` 医生 A 先在 `GET /api/search`（`public`）看到同机构患者，也在 `GET /api/org/patients`（`org`）见过该患者，随后在 `accepts_public: false` 写接口操作 → **不触发** `over_privilege`，`fast_allow` 放行；
   - **O4（切机构反例，若采纳 R2）**：会话先以 `ORG-1` 身份看 `GET /api/org/patients`，随后身份接口返回 `ORG-2`（不换凭证），再访问原 `ORG-1` 患者 → `tier_proves` 为假，不再 `fast_allow`，交 Jev 判拒（`jev_deny`）。

### 4.4 有效性度量门槛与回滚策略

1. **有效性度量（`scripts/measure_effectiveness.py` / `score.py`）**：
   - 在 `effectiveness/score.py` 的 **L2 指标**中，`tiered` 真值集合纳入 `GET /api/org/patients patients[].id`（`tier: "org"`），`GET /api/dept/patients patients[].id` 保持 `tier: None`（反例）。
   - **验收门槛**：
     - 学到的 `tier: org` 准确率 = 100%，`high` 达标；
     - **零容忍门槛**：`org` 位置误学为 `public` 的数量必须为 **0**；`dept`（介于两者之间）位置误学为 `org` / `public` / `self` 的数量必须为 **0**；
     - 良性旅程误拦（S2）保持 **0**；跨机构 IDOR 探针拦截率 = **100%**；
     - 完整模式（48 医生 + 自然顺序 + 抗污染段）两遍运行逐位确定性一致。
2. **发布与回滚策略**：
   - **迁移向前兼容**：`ALTER TABLE object_response_evidence ADD COLUMN org_label text;`（若选方案 A）不锁写、可空，旧版本代码可无感忽略新列（仅查询时忽略或先部署迁移）。
   - **观察模式先行**：线上站点接入 `org` 提议确认前默认先在 `observe` 模式运行一个窗口期，通过 `would_block` 日志确认无同机构误拦后再切换 `enforce`。
   - **快速回滚**：所有 `tier: org` 确认均在 `site_config_history` 生成独立版本，随时可在控制台一键回滚到确认前版本，立即恢复无档位判定。

### 4.5 分批次实施规划（供确认后排期）

| 批次 | 范围 | 主要改动 | 验收方式 |
|---|---|---|---|
| **Org-1（核心学习与存储）** | `migrations/`、`xshield-core`（`learning.rs`、`objects.rs`）、`xshield-postgres`、`xshield-control`（`object_learning.rs`） | 新增 `org_label` 列；修复多用户 `org` 误判 `public`；实现 `judge_tier` 的 `org` 分支与单测 | `cargo test`、`scripts/test_postgres.sh` |
| **Org-2（运行期校验与靶场）** | `xshield-judge`（`context.rs`、`engine.rs`、`tiers.rs`）、`xshield-control`（`object_impact.rs`）、`tests/security-lab/` | （按 R2 决策）记录 `seen_org`、更新 `tier_proves` 与 `cache_key`；扩展 `clinic_origin.py`、`clinic_traffic.py` 与 `test_idor_lab.py` O1–O4 场景 | 全量 `test_idor_lab.py`、`cargo test --workspace` |
| **Org-3（控制台证据展示与有效性度量）** | `xshield-control`（`object_map.rs`）、`web/console`、`tests/security-lab/effectiveness/`、`docs/06`、`docs/07`、`CHANGELOG.md` | 提议列表增加机构证据字段与中文说明；对接（如确认的）档位翻倍重提门槛；更新 `score.py` 基线与有效性门槛 | 控制台全量（lint/test/build/e2e）、`measure_effectiveness.py` 快速+完整模式 |
| **Org-4（可选二期：代理灰区辅助）** | `xshield-control/src/object_agent.rs`、`xshield-core/src/context/agent.rs` | 仅在缺 `identity: org` 或长期灰区位置为管理员提供辅助语义提示（不直接越过统计定档） | 模拟模型单测与人工评审 |

### 4.6 需要用户确认的开放取舍点

请确认以下 6 项后再开实现线程。每项括号里是推荐；全部按推荐，则按 §4.5 的 Org-1 → Org-3 顺序实施，Org-4 不做。

0. **是否做、做到哪一步（推荐：做 Org-1 到 Org-3）**：Org-1 同时修复 §0.0 的现有缺陷（多用户机构被学成 `public`），即使不做 `org` 也建议单独先做这一块；Org-2（运行期换机构失效）取决于第 1 项；Org-3 只是展示与度量。若只批准 Org-1，`org` 仍可学出并由管理员确认，运行期判定语义与现在相同（等同第 1 项选 R1）。

1. **运行期“换机构不重登”是否失效旧 `org` 证明（§2.5 方案 R1 vs R2）**：
   - **R2（推荐）**：`Origin` 记 `seen_org`，`cache_key` 带 `session.org`，当会话切到新机构时旧机构 `tier: org (high)` 来源不再证明（回退给 Jev）。*代价*：改动涉及 `xshield-judge`、`object_impact.rs` 和 `tier_proves` 签名。
   - **R1**：暂不改判定器，仅学出 `tier: org` 并消除误学成 `public` 的缺陷。*代价*：不重登切机构的会话仍可能快速放行旧机构对象。
2. **`org` 提议要求至少几个活跃机构与几个多用户机构（§2.3）**：
   - **选项 A（推荐，匹配 `clinic` 两机构现状）**：至少 **2 个机构**（`ORG_MIN = 2`），`high` 可靠度同时要求至少 **2 个机构各自存在多用户共享**（`multi_user_orgs >= 2`）且总单位数翻倍。
   - **选项 B（更严）**：`high` 要求 ≥ 3 个机构。*代价*：`clinic` 靶场只有 2 个机构，且不少 B2B 早期站点仅 2–3 家试运行租户，过严会导致长期停留在 `medium`。
3. **`object_tier_judgements` 档位驳回是否补齐“翻倍重提门槛”（§3.2）**：
   - **选项 A（推荐，与 PR #280 对齐）**：给 `object_tier_judgements` 加一列 `dismissed_values`，同档位驳回后，当有效不同值数翻倍（`seen_values >= 2 * dismissed_values`）时允许重新提议。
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
| R4 | 确认 `org (high)` 后，同机构内的越权（机构里的医生 A 读医生 B 本该只有 B 能读的对象）被快速放行 | `org` 的语义就是机构内共享；若业务上其实只有科室内共享，这类值会被误当 `org` | “介于两者之间”要求机构内共享 `>= 900‰` 才提议；靶场加 `/api/dept/patients` 反例并要求误学为 `org` 的数量为 0（§4.4）。请求侧 `accepts_org` 首期不做，见 §2.5 |
| R5 | 会话不重登切换机构（R1 方案下）仍能用旧机构来源快速放行 | 跨机构读写在该会话内被放行 | 第 1 项选 R2 可消除；选 R1 则要在 CHANGELOG 和 docs/07 写明这一局限 |
| R6 | 每个机构只有 1 个用户，或列表为用户私有，机构内无共享 | 规则判 `self` 或 `None`，学不出 `org` | 保守方向，不放宽；管理员仍可手工标 `org` |
| R7 | 会话还没读过机构身份接口就访问了业务接口，记录里没有机构标签 | 这些记录进 `unknown_org_units`，占比超过 100‰ 时不提议 `org` | 保守方向；设计里把 100‰ 写成代码常量，不做配置项 |
| R8 | `object_response_evidence` 加一列并在 upsert 里加冲突降级 | 写入路径的 SQL 变化，若写错会污染证据 | 迁移新增可空列，不重写主键；`scripts/test_postgres.sh` 覆盖同日同单位换机构与世代失效（§4.2） |
| R9 | 选 R2 时 `cache_key` 纳入机构，放行缓存命中率略降 | 多机构站点上，同一用户切机构后需要重新判定 | 只有声明 `identity: org` 的站点才受影响；缓存只是优化，不影响正确性 |
| R10 | 学习规则新增分支，阈值（10‰、900‰、100‰、`ORG_MIN`）来自本稿判断而非实测 | 真实站点的数据分布可能与靶场不同 | 靶场完整模式和 `measure_effectiveness.py` 度量（§4.4）；常量集中放在 `learning.rs`，调整是代码改动，不开配置项 |

### 5.2 回滚

1. **学习侧**：新增列可空、旧代码忽略它，回滚代码不需要回滚迁移；7 天窗口滚出后旧行自然清除。
2. **配置侧**：每次确认 `tier: org` 都在 `site_config_history` 生成一个版本，控制台可回滚到确认之前，立即恢复无档位判定。
3. **判定侧**（选 R2 时）：`seen_org` 与 `cache_key` 的改动只影响声明了 `identity: org` 的站点；回滚代码后行为回到现在（`org` 一律证明）。
4. **发布节奏**：先发 Org-1（学习与存储），线上站点先在观察模式下看提议和 `would_block` 日志，确认没有同机构误拦再切拦截模式；Org-2 在 Org-1 稳定后单独发布，两者互不依赖回滚。

### 5.3 本稿不做的事

- 不改判定行为、不加迁移、不改测试和靶场；确认前仓库里没有任何实现代码。
- 不新增请求侧 `accepts_org`、不新增配置项或表。
- 不让学习代理直接提议 `org`（见 §3.1 与第 4 项）。
- 不处理“一个用户同时属于多个机构”的会话：同日出现多个机构的证据一律不归入任何机构（§2.2）。
