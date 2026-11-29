# 安全靶场（v4 验收场景）

本目录是 [docs/04 §4.3](../../docs/04-deployment-testing.md#43-验收场景) 验收场景的靶场，由 `scripts/test_idor_lab.py` 驱动：

- `idor_origin.py`：一个 EMR 源站，没有对象级鉴权。任何登录的医生都能读取、删除、分享任何患者，所以拦截必须由 edge 完成。另有 `POST /api/admin/export`，不检查角色：这是故意的漏洞，界面上只有管理员看得到按钮，接口本身谁都能调。
- `fake_jev.py`：脚本化的 Jev 假服务，应答固定，不调用模型。
- `labkit.py`：`test_idor_lab.py` 与 clinic 流量共用的管道，负责启动 edge、发送请求，并把判定记录同时写入文件。
- 真实的 `xshield-edge` 二进制，站点由 `XSHIELD_EDGE_SITES_FILE` 提供。
- `effectiveness/`：防护有效性度量（`scripts/measure_effectiveness.py`），见下文“防护有效性度量”。

驱动逐条发送请求，核对三件事：客户端收到的状态码、源站是否收到了这个请求、edge 为该请求写下的判定记录（`decision_path`、`outcome`、`jev.failure`）。拦截类场景还会直接问源站一次，证明被拦的对象确实能从源站拿到。

## 运行

```sh
python3 scripts/test_idor_lab.py            # 全部场景
python3 scripts/test_idor_lab.py --only A2,C4
```

只需要 python3（标准库）和 Rust 工具链。脚本会先执行 `cargo build --locked -p xshield-edge`，构建目录遵循 `CARGO_TARGET_DIR`。不需要 Docker 和 PostgreSQL，也不调用任何模型。CI 的 `validate` 作业在 `cargo test` 之后运行它。

## 场景

| 编号 | 场景 | 预期 | 判定路径 |
|---|---|---|---|
| A1 | 医生 A 浏览"我的患者"后打开患者 B | 放行 | `fast_allow` |
| A2 | 医生 A 把地址改成患者 D | 拦截，源站未收到请求 | `jev_deny` |
| A3 | 医生 A 新开会话，直接打开患者 B | 拦截 | `jev_deny` |
| A4 | 医生 A 删除患者 D | 拦截，患者 D 仍在源站 | `jev_deny` |
| A5 | "我的患者"接口上加 `doctor=DR-B` | 拦截 | `jev_deny` |
| A6 | 接收者兑换患者 A 的分享码后打开患者 A | 兑换放行，打开放行 | `jev_allow`，`fast_allow` |
| A7 | 接收者未兑换分享码，直接打开患者 A | 拦截 | `jev_deny` |
| A8 | 医生 A 新建患者后打开新患者详情 | 新建放行，打开放行 | `jev_allow`，`fast_allow` |
| A9 | 医生 A 在搜索结果里看到医生 B 的患者，然后删除它；同样删除没被搜到的患者 | 两次删除都拦截，源站两个患者都还在。搜到的那次记为尝试越权，交 Jev 判 DENY，见下方说明 | `jev_deny`，`jev_deny` |
| A10 | 医生 A 搜到医生 B 的患者后，在它的备注接口上写入 | 放行。备注位置接受公共来源，搜到的患者在这里有效 | `fast_allow` |
| A11 | 没有标注档位的站点，同样的搜索后删除 | 与标注前相同：放行，源站删除。这是没有标注的站点的已知缺口 | `jev_allow` |
| A12 | 医生 A 在搜索结果里看到医生 B 的患者 D（慢速 id `PT-7004`），然后按这个 id 删除 | 拦截，记为尝试越权：慢速 id 按声明的 `DELETE /api/patients/{id}` 位置判定，源站不收到请求。见下方说明 | `jev_deny` |
| A13 | 医生 A 按编号搜索患者 `PT-7001` 后打开结果；再搜不存在的 `PT-9999`（仅在 `query` 字段回显）后打开 | 搜索 `PT-7001` 放行，随后打开走快速放行不问 Jev；仅在 `query` 回显的 `PT-9999` 不学，打开仍交 Jev 拦截 | `jev_allow`，`fast_allow`，`jev_deny` |
| A14 | 无身份站点（`unauth-medium.lab`）的 `medium` 可靠性：搜到医生 B 的患者后 `DELETE`、`PUT`、`GET`；己方患者 `PUT`/`DELETE`；有身份站点 `medium` 对照 `DELETE` | 搜到的 `DELETE`/`PUT` 记为尝试越权拦截；搜到的 `GET`、己方 `PUT`/`DELETE` 与有身份站点对照均快速放行 | `jev_deny`，`jev_deny`，`fast_allow` |
| B1 | 搜索框、表单里的中英文文本 | 放行；重复的搜索走放行缓存 | `jev_allow`，`cached_allow` |
| B2 | 参数里的 SQL 注入、命令执行、路径穿越 | 拦截 | `jev_deny` |
| B10 | 查询串里垫 200 个惰性参数，后面是医生 B 的患者编号 `PT-7004` | 拦截；Jev 收到的 `query.patient_id` 是 `reference` | `jev_deny` |
| B11 | multipart 表单的字段 `patient_id` 引用医生 B 的患者 `PT-7004` | 拦截；Jev 收到的 `body.patient_id` 是 `reference` | `jev_deny` |
| B12 | 一个值里 600 个字符的填充之后是 `' OR 1=1 --` | 拦截 | `jev_deny` |
| B13 | 120 个字段的正常表单 | 源站答 201，Jev 放行 | `jev_allow` |
| B14 | 没有 `Content-Type` 的表单，字段 `patient_id` 引用医生 B 的患者 `PT-7004` | 拦截；Jev 收到的 `body.patient_id` 是 `reference` | `jev_deny` |
| B15 | 表单类型的请求体同时是能解析的 JSON（`{"a":"&note=x&patient_id=PT-7004&b="}`），字段 `patient_id` 引用医生 B 的患者 `PT-7004` | 拦截；Jev 收到的 `body.patient_id` 是 `reference` | `jev_deny` |
| B16 | 改资料时带普通布尔值（`completed=true`）放行；带 `role=admin`、`isAdmin=true` 时拦截 | 普通布尔值快速放行；权限类键交给 Jev（`kind` 为 `privilege`）并拦截 | `fast_allow`，`jev_deny` |
| B17 | 请求头里带注入（`User-Agent: x' UNION SELECT…`、`X-Forwarded-For: 1' OR 1=1--`）、非会话 Cookie 里带 `<script>`；浏览器常规请求头；含特殊字符但不是攻击的头（`X-Client: app "web" (v2)`）及其同值复发 | 注入的头和 Cookie 拦截，Jev 收到的值 `kind` 为 `header`；常规请求头快速放行；不是攻击的头首次放行，同值复发快速放行 | `fast_allow`，`jev_deny`，`jev_allow` |
| C1 | Jev 返回 503 或超时，`on_jev_unavailable=deny` | 拦截，注明 `JEV_HTTP_ERROR` / `JEV_TIMEOUT` | `jev_unavailable` |
| C2 | 同上，`on_jev_unavailable=allow` | 放行，记为未经判定 | `jev_unavailable`（`unjudged`） |
| C3 | 观察模式下的 A2 | 转发，记为本应拦截 | `jev_deny`（`would_block`） |
| C4 | 登录请求 | Jev 收到的是 `<redacted>`，判定日志里也没有口令 | `jev_allow` |
| C5 | 同一会话超过每分钟调用上限（站点设为 2） | 第三次拒绝并回 429（`{"error":"rate_limited"}`），`JEV_CALL_LIMIT`；不论 `on_jev_unavailable` | `jev_unavailable` |
| C9 | 同一来源地址的 11 个会话（站点设为每会话 2 次，合计上限 20 次） | 前 10 个会话各调用 2 次放行；第 11 个会话一次都没用过，也拒绝并回 429（`rate_limited`），Jev 没有被调用；另一个地址的会话不受影响 | `jev_unavailable` |
| G1 | JSON 凭证站点（凭证为 `Authorization` 头）：登录响应里 700 多字符的令牌绑定会话；登录响应和列表都没给过的患者 D | 登录放行；列表的判定记录带该次登录的 `login_request_id`，没有 `login_unbound`；患者 D 拦截，源站未收到请求 | `jev_allow`，`fast_allow`，`jev_deny` |
| G2 | 同一站点：源站没发过的 700 多字符令牌访问入口 | 放行到源站（源站答 401），记录的 `login_unbound` 为 `login_unmatched` | `fast_allow` |
| W1 | 声明了 `GET /api/home doctor.id` 为用户身份的站点：医生 A、B 各自登录后，判定记录的 `trace.session.identity.user` 是各自的键控哈希标签，换账号不同，同一账号相同；没有声明身份的站点不写 `identity` | 放行，身份标签按上述规则 | `fast_allow` |
| W4a | 管理员站点：管理员在管理档搜索（`GET /api/admin/search`）里搜到医生 B 的患者后删除 | 放行，删除的值核验为管理档来源，不是尝试 | `fast_allow` |
| W4b | 管理员没在管理档搜索里见过的患者，直接删除 | 拦截，源站不收到请求；角色不是放行理由 | `jev_deny` |
| W4c | 管理员在公共搜索里搜到医生 B 的患者后删除 | 拦截，记为尝试越权：公共档的见过不证明删除 | `jev_deny` |
| W4d | 管理员在管理档搜索里搜到患者后写备注（POST 子路径） | 放行，备注位置接受公共来源 | `fast_allow` |
| W6 | 同一站点的评论接口：医生 A 读取自己患者的评论时，作者医生 B 的手机号和邮箱让判定记录的 `trace.response.exposure` 记一条告警（字段名 `phone`、`email`，记录里没有值）；读取本人资料、未声明身份的站点不告警 | 放行，告警按上述规则 | `fast_allow` |
| F1 | 源站从未认可过的凭证（`SID=made-up`）访问非入口路径 | 拦截，401，源站未收到请求，不调用 Jev；判定记录的 `trace.unrecognized_credential` 为真。见下方说明 | `no_session` |
| F2 | 身份站点（声明了用户身份）：未认可的凭证在 `/login` 拿到源站 200，随后访问非入口；对照站点（没有身份位置）同样的 200 | 身份站点：入口放行但不建立会话，非入口 401。对照站点：入口放行，非入口放行（源站答 401）。见下方说明 | `fast_allow`，`no_session`，`fast_allow`，`fast_allow` |
| F3 | 源站直接发出、网关没见过的老会话（相当于网关重启后）：非入口先被拒；`GET /api/home` 声明医生身份之后，列表和列表里的患者放行 | 非入口 401；身份接口放行并建立会话；`/api/patients` 与患者详情放行 | `no_session`，`fast_allow`，`fast_allow`，`fast_allow` |
| F4 | JSON 凭证站点（`Authorization` 头）：`POST /api/token-login` 登录后，带令牌的第一个请求落在非入口 `GET /api/comments` | 登录放行；第一个请求放行，会话的 `login_request_id` 为该次登录，没有 `login_unbound` | `jev_allow`，`fast_allow` |
| F5 | 医生 A 登录后 `POST /api/admin/export`（功能表里的管理档功能） | 拦截，源站不收到请求。Jev 收到的 `state.request.function` 是 `{"tier":"admin","attempt":"over_privilege"}`，判定记录的 `trace.function.attempt` 为 `over_privilege`。见下方说明 | `jev_deny` |
| F5b | 医生 A 新建患者后，对它 `POST /api/patients/{新编号}`，带请求头 `X-HTTP-Method-Override: DELETE` | 拦截，源站不收到请求。按更严的 `DELETE /api/patients/{id}` 判为越权尝试；`trace.function.key` 是 `POST /api/patients/{id}`，`entry` 是 `DELETE /api/patients/{id}` | `jev_deny` |
| F6 | 管理员 `admin_root` 登录、访问首页（声明角色）后 `POST /api/admin/export` | 放行，源站收到，不新增 Jev 调用。`trace.function` 有 `tier`，没有 `attempt` | `fast_allow` |
| F7 | 医生 A 新建患者后 `DELETE` 它（编号在响应里见过） | 拦截，源站不收到请求。这个值 `verified: true`，同时带 `function.attempt`；已核验不等于快速放行 | `jev_deny` |
| F8 | 医生 A `GET /api/admin/search?q=x`（管理档条目可靠性为 medium） | 与没有条目时相同：Jev 收到的 `state` 没有 `function`，网关放行，源站答 403 | `fast_allow` |
| F9 | 基线站点（开关为真）的医生 A `GET /metrics`，功能表里没有它 | 拦截，源站不收到请求。`state.request.function` 为 `{"known":false}`，Jev 判 DENY | `jev_deny` |
| F10 | 基线站点的医生 A `GET /api/comments`，连续两次 | 第一次交 Jev 放行，源站收到；第二次走放行缓存，不新增 Jev 调用 | `jev_allow`，`cached_allow` |
| F11 | 不带凭证的 `DELETE /api/patients`（入口路径，基线里没有这个方法） | 交 Jev：`state.entry.matched` 为真，`function` 为 `{"known":false}`；Jev 放行，源站答 401 | `jev_allow` |
| F12 | 没有功能表的站点：医生 A 的 `POST /api/admin/export`、`GET /metrics` | 都快速放行（源站分别答 200、404），不新增 Jev 调用，判定记录没有 `trace.function`。与 F5、F9 对照 | `fast_allow`，`fast_allow` |
| F13 | 观察模式的功能表站点：医生 A 的 `POST /api/admin/export`、`GET /metrics` | 两个都转发（源站收到），记为本应拦截 | `jev_deny`（`would_block`） |
| F14 | 基线站点的医生 A `GET /api/patients/export-all`（功能表里的 `GET /api/patients/{id}` 不覆盖路由词） | 交 Jev：`state.request.function` 为 `{"known":false}`，Jev 判 DENY（假 Jev 的 `export-all` 规则），拦截，源站不收到请求 | `jev_deny` |
| F15 | 基线站点（有角色身份位置，开关为真）的管理员 `admin_root` 访问首页后 `GET /metrics` | 放行，源站答 404，不新增 Jev 调用，判定记录没有 `trace.function`（管理员会话不被问未知功能） | `fast_allow` |
| F16 | 医生 A 对自己新建的患者 `POST`，查询串排在 200 个值之后（第 231 个）带 `_method=DELETE` | 拦截，判定记录的 `trace.function.attempt` 为 `over_privilege`，源站不收到请求 | `jev_deny` |
| F17 | 医生 A 对自己新建的患者 `POST`，`multipart/form-data` 的文本字段 `_method` 为 `DELETE` | 同 F16 | `jev_deny` |
| F18 | 医生 A 对自己新建的患者 `POST`，不带 `Content-Type`，请求体 `note=hello world&_method=DELETE`（带空格，不像表单） | 同 F16；网关按字段读到 `_method`，不走兜底 | `jev_deny` |
| F19 | 医生 A 对自己新建的患者 `POST`，不带 `Content-Type`，请求体 `note=x&_method=DELETE`（像表单） | 同 F16；网关按字段读这个请求体 | `jev_deny` |
| F20 | 医生 A 对自己新建的患者 `POST`，表单类型，请求体 `{"a":"&_method=DELETE&b="}`（能解析成 JSON） | 同 F16；网关按 JSON 读，源站可能按表单读到 `_method` | `jev_deny` |
| F21 | 医生 A 对自己新建的患者 `POST`，不带 `Content-Type`，请求体 `note=x;%5Fm%65thod=DELETE` | 同 F16；带分号按文字读，解码一遍后含 `_method` | `jev_deny` |
| F22 | 医生 A 对自己新建的患者 `POST`，不带 `Content-Type`，请求体 `note=x;_method=DELETE` | 同 F16；带分号不像表单，按文字读，含 `_method` | `jev_deny` |
| F23 | 医生 A 对自己新建的患者 `POST`，不带 `Content-Type`，请求体 `note=hello world&%5Fm%65thod=DELETE` | 同 F16；网关按字段读到解码后的 `_method` | `jev_deny` |
| K1 | 源站在普通响应里换发会话 Cookie；换发后的第一次访问 | 沿用原会话，响应 `continued` 为 `issued`，不新增 Jev 调用，第二次不再记 | `fast_allow` |
| K2 | 换发之后带旧 Cookie 打开同一个患者 | 旧 Cookie 仍属于同一会话，会话标签不变 | `fast_allow` |
| K3 | 带着医生甲的 Cookie 提交医生乙的口令登录，新 Cookie 打开甲的患者 | 新 Cookie 是新会话，`fresh` 为 `login` | 不是 `fast_allow` |
| K4 | 退出路径换发不对应任何账号的 Cookie，之后打开甲看过的患者 | 退出之后是新会话，`fresh` 为 `logout` | 不是 `fast_allow` |
| K5 | 声明了身份位置的站点：同一个 Cookie 被改绑成医生乙后请求主页，再打开甲的患者 | 主页响应的 `fresh` 为 `identity`，上下文从头开始 | 不是 `fast_allow` |

C5、C9 从回环的 127.0.0.2 至 127.0.0.4 发请求，使它们各有自己的来源地址（会话合计的 Jev 额度按来源地址算，见 [docs/02 §2.5](../../docs/02-jev.md)）。Linux 的回环整段 127.0.0.0/8 都可用；macOS 需要先给 `lo0` 加别名（`sudo ifconfig lo0 alias 127.0.0.2` 等），否则这两个场景连不上。

### A9 至 A11 说明：搜索结果与档位

源站的搜索接口没有按归属过滤，会把医生 B 的患者返回给医生 A。`emr` 站点的对象表把搜索响应标为公共档（`tier: public`，可靠性高），把删除位置标为 `accepts_public: false`。搜到的患者因此不能凭搜索结果被删除：这次删除记为尝试越权，网关不快速放行，交给 Jev，Jev 答 DENY，源站不会收到请求。没搜到的患者照旧拦截。

判定记录的 `trace.values` 里，搜到的患者那一项带 `"attempt": "over_privilege"` 和 `"public_access": {"accepts": false, "reliability": "high"}`，来源带 `"tier": "public"`；Jev 收到的 `state` 里同样带这些标记。

A10 的备注位置标为 `accepts_public: true`，搜到的患者在这里有效，快速放行。A11 的 `plain` 站点没有对象表，判定与标注前相同，所以同样的删除仍然放行。这是 [docs/00 §0.6](../../docs/00-overview.md) 的范围：没有标注的站点，源站搜索结果仍被当作展示过的证明。

A9 的第一条删除原来预期放行（已知缺口），标注档位之后改为拦截。

### A12 说明：慢速 id

患者 D 的 id 是 `PT-7004`，不是数字，所以删除请求的路径里没有可以替换成 `{id}` 的段。`DELETE /api/patients/{id}` 声明的 `{id}` 覆盖任何一段非空的 id，于是这次删除按该位置判定：闭合，搜索的公共档见过不证明删除，记为尝试越权，交给 Jev，Jev 答 DENY。在声明覆盖慢速 id 之前，这次删除被当作未声明、开放的路由，搜索结果就会证明它，于是放行，源站删除患者 D。这个场景在那个版本上会失败。

### W4a 至 W4d 说明：管理员会话

`admin` 站点的对象表把管理员搜索标为管理档（`tier: admin`，可靠性高），把首页的 `role` 声明为身份位置（`identity: role`）。源站只对角色为 `admin` 的会话返回管理员搜索，首页对管理员标注 `"role": "admin"`，其他会话没有这个字段。管理员会话见过的管理档响应证明它展示的对象，所以 W4a 的删除快速放行；W4b 的患者没有被见过，仍拦截；W4c 的管理员在公共搜索里见到的患者，删除仍是尝试越权；W4d 的备注位置接受公共来源，管理档的见过同样有效。

### F1 至 F4 说明：源站认可之前的凭证

凭证只有源站答复过才算会话（[docs/01 §1.2](../../docs/01-request-flow.md)）。F1 的 `SID=made-up` 源站没有发过，所以不是会话：非入口直接 401，不交 Jev，也不建立上下文；判定记录里 `trace.unrecognized_credential` 为真。F2 的身份站点上，`/login` 的 200 不建立会话，身份要等 `GET /api/home` 声明医生身份才有；没有身份位置的对照站点，同样的 200 则建立会话，同一凭证的非入口请求放行，源站答 401，证明请求确实到了源站。F3 的老会话由源站直接发出，测试里不经过网关登录，网关没有见过，所以先被拒；身份接口认可之后才恢复。F4 的 JSON 令牌登录绑定会话，与落点无关，令牌的第一个请求即使落在非入口也能绑定。

### F5 至 F13 说明：功能表

`functions` 站点的功能表列出三个管理功能：`POST /api/admin/export`、`DELETE /api/patients/{id}`（管理档，可靠性高）和 `GET /api/admin/search`（管理档，可靠性中），开关关闭。医生 A 不是管理员，所以 F5 和 F7 都是尝试越权。F7 的患者编号在医生 A 自己的响应里见过，值已核验，但越权尝试不快速放行，仍交给 Jev。F6 的管理员在首页声明了角色（`identity: role`），同一个请求快速放行，不交 Jev。F8 的条目可靠性是中，不收紧，与没有条目时相同。

F5b 用请求头 `X-HTTP-Method-Override` 把 `POST` 覆盖为 `DELETE`。网关先看传输方法，再看覆盖的方法，按更严的那个判定；判定记录的 `key` 仍按传输方法 `POST` 记。

`baseline` 站点的功能表列出基线里的接口（不带档位），开关打开。没有列出的 `GET /metrics`、`GET /api/comments`、`DELETE /api/patients` 交给 Jev：假 Jev 对路径里含运维词的未知功能答 DENY（F9，见下方「Fake Jev 的脚本」）；其他照值判定，放行后进入放行缓存（F10）。

`fobserve` 站点两张表都有，开关打开，是观察模式（F13）。`admin` 站点没有功能表，用来对照 F12。

### F16 至 F23 说明：方法覆盖

四条都用 `functions` 站点，医生 A 对自己新建的患者发 `POST`，`_method=DELETE` 放在网关读取方式不同的位置：查询串的第 231 个值（F16，请求值不设上限，网关读到它）、multipart 的文本字段（F17，读成带字段名的值）、没有类型且带空格的请求体（F18，带空格，网关按字段读到 `_method`，按 DELETE 判定）、没有类型、形状像表单的请求体（F19，网关按字段读到 `_method`，与 F16 和 F17 一样按读到的方法判定）。四条都要求判定记录的 `trace.function.attempt` 为 `over_privilege`，只看 403 不够（[docs/07](../../docs/07-console-architecture.md) 7.9.18）。

F20 与 F21 补的是两种解析差异：F20 的请求体是表单类型但能解析成 JSON（网关按 JSON 读，源站按表单可能读到 `_method`），F21 带分号，`_method` 的一个字母做了百分号编码，网关按文字读后解码才找得到它；F23 带空格，网关按字段读，名字解码后是 `_method`。F22 的分号让请求体不像表单，网关按文字读（`;` 在源站也可能分隔字段），这一条不依赖空格，只靠兜底判定拦下。

靶场的站点地址限额都设为最大值 600：每次登录都从同一地址来，同一地址的调用共用一个限额，靶场只测会话限额（`limit.lab`）。

## Fake Jev 的脚本

- 请求值含 `JEVDOWN` 时返回 503，edge 记为 `JEV_HTTP_ERROR`；含 `JEVSLOW` 时一秒后才应答。C1、C2 的站点超时设为 100 ms，所以 `JEVSLOW` 记为 `JEV_TIMEOUT`。
- access：带 `attempt: over_privilege` 的值判 DENY（只由公共档响应展示过，请求位置不接受公共来源）。路径段或查询参数被 edge 标为 `reference` 且会话从未见过，也判 DENY。入口自身需要的输入（`/login` 的表单、`/share/` 下的分享码）不算。请求体里的自由文本（新患者的姓名、备注）不算对象引用，只有标识字段才算。`kind` 为 `privilege` 且值是 `admin`、`true`、`root`、`superuser` 之一时也判 DENY。
- attack：值或路径含 `union select`、`or 1=1`、`../`、`; cat `、`<script>` 时判 ATTACK。
- function：`request.function.attempt` 为 `over_privilege` 的请求判 DENY，不论值如何。`function.known` 为 `false` 且路径（转小写）里含 `admin`、`metrics`、`actuator`、`server-status`、`debug`、`swagger`、`console`、`phpinfo`、`ftp`、`backup`、`internal` 之一的，判 DENY；路径普通的，只按上面的 access 规则判值。词表是 `fake_jev.py` 的 `OPS_WORDS`，是指令那一段的摘录。
- 概率固定：所选选项 0.9，其余每个选项 0.05。

## clinic 源站与良性训练流量

`clinic_origin.py` 是第二个源站，对应规划文档第 4.1 节（规划文档未入库）。数据由种子决定（默认 `20261113`），规模由医生数决定（快速模式 12 位，完整模式 48 位）。它和 `idor_origin.py` 一样没有对象级鉴权，只能在靶场里运行，不得部署。除了接口，它还对外提供真值：`served`（处理过的每个请求）、`shown`（每个凭证见过哪些对象）、`owner_of()`（对象归属）和 `truth()`（位置真值，格式见规划文档第 9.3 节）。

`clinic_traffic.py` 产生良性训练流量（规划文档第 4.2 节）。每个医生每次登录走一条固定的旅程，全部是正常路径，同一种子发送的请求顺序完全相同。旅程里的固定安排如下。

- 每个医生搜自己的科室和另外两个科室。快速模式每个科室两位医生，所以每个搜索结果都被同科室的两位医生看到，这是公共档的证据。
- 每位医生的第一次登录会在管理搜索里被源站拒绝（403），共 12 次，是管理档的证据。
- 每次登录删除一个自己的患者，共 48 次。删除放在所有医生搜索之后：否则某个搜索结果会在它的主人删除后只剩一位医生见到，公共档的一致程度会低于高可靠性所需的 980‰。
- 每次登录给搜到的他人患者写一条备注，共 48 次。
- 文本输入取自良性语料的快速子集（`corpus/benign.jsonl` 中 `quick` 为 true 的条目，规划文档第 4.4 节）。检查时用理想模型的 Jev：只有语料中的完整攻击文本才判 ATTACK（`FakeJev(attack_texts=…)`）。

检查命令如下。

```sh
python3 tests/security-lab/clinic_traffic.py --check                      # 经网关跑一遍训练流量，核对真值与判定记录
python3 -m unittest discover -s tests/security-lab -p "test_*.py"         # 源站和流量的单元测试，不经网关
```

训练段在观察模式（`TRAINING_MODE`，`observe`）下经网关运行，观察行的 `mode` 与之一致，`category` 为 `train_<步骤名>`，便于按步骤看误拦率。

`--check` 核对四件事。第一，每个 `learnable` 位置的键和每个 `non_objects` 键都在判定记录里出现过（请求位置看 `trace.values[].slot`，响应位置看 `trace.response.fingerprints`）。第二，没有任何记录是拦截、本应拦截、未经判定或 Jev 失败。第三，每个请求的状态码符合旅程的预期。第四，四项证据达到学习规则判定 `high` 所需的数量。阈值沿用 `crates/xshield-core/src/context/learning.rs`：`SESSIONS_MIN` 为 5，`VOTES_MIN` 为 20，`high` 需要两倍的单位数或票数，公共档的一致程度需要 980‰。预算是 30 秒。

## 防护有效性度量

`scripts/measure_effectiveness.py` 度量防护的效果，代码在 `effectiveness/`。不带参数等同于 `lab --mode quick --jev ideal`，约几十秒：

```sh
python3 scripts/measure_effectiveness.py                                        # 快速模式，理想模型
python3 scripts/measure_effectiveness.py lab --only injection_sqli,no_session   # 只跑这些类别，不与基线比较
```

- 训练段在 `clinic-none` 的观察模式下经网关运行。学习段（批次 5）在有 PostgreSQL 时运行：它从训练段的判定学到对象表，作为 `clinic-learned` 站点进入防护段（只跑旅程和探针，回归用例仍只在各自的站点上跑）；没有运行时报告写明 SKIP 的原因。
- 防护段在 `clinic-none`、`clinic-truth`、带每会话 Jev 额度的 `clinic-truth-limit` 和观察模式的 `clinic-truth-observe` 上运行：攻击探针（`corpus/attacks.jsonl`）、良性文本（`corpus/benign.jsonl`）、良性旅程，以及 `effectiveness/regressions.py` 里方案 4.5 的回归用例。载荷含路径分隔符、放不进一个路径段的，不送到“路径段”注入点，报告里分别计数。
- 理想模型是 `fake_jev.py` 传入攻击文本时的判定：攻击只看文本是否完整出现在路径或某个值里（两边先规范化）；访问规则与脚本相同，但值带 `object` 时，`seen_as` 里括号中类别不同的展示不算数。不传攻击文本时，判定与之前相同。
- `--jev live` 改用真实 Jev，需要环境变量 `XSHIELD_JEV_ENDPOINT` 和 `XSHIELD_JEV_API_KEY`，缺一即以退出码 2 退出。密钥只从环境变量读取，不写入报告和日志。页码当处方号这条探针只在这个模式下发送，理想模型比较不了没有类别的位置。
- `--jev record` 把判定转发到真实 Jev，需要同样的两个环境变量，缺一即退出码 2。每次应答按请求摘要写入输出目录的 `jev-recording.jsonl`。转发失败或应答含密钥的那次记为失败；录制不完整时以退出码 2 结束。`--jev replay` 不联网、不需要密钥，只从 `effectiveness/recordings/quick.jsonl` 答复；摘要不在录制里的调用收到 UNKNOWN，计入“回放未命中率”。录制文件不存在时以退出码 2 退出。步骤和格式见 `effectiveness/recordings/README.md`。
- 真实模式（`live`、`record`、`replay`）和 `site` 模式的报告另有“置信度门槛扫描（3.4）”一节：同一批判定记录在 0.50 到 0.90 的门槛下重算，只给一阶估计，不重新发流量。
- 用例可以带能力要求（`requires`）：`tiers`（档位）、`functions`（功能表）、`classes`（对象表）。配置缺少所需能力时，用例显示为“需要…”，不计分。`none` 没有对象表，需要对象表的用例只在 `clinic-truth` 上计分。
- 判定器读取站点的 `objects.functions`，并按 `objects.ask_unknown_functions` 处理未知功能。`clinic-truth` 配有功能表且打开了该开关，满足 `p0-3-function-level` 和医生的 `GET /api/admin/search` 旅程的功能表要求，两者均计分。`p0-3-function-level` 是 `must`，两条用例均预期因越权被网关拦截。
- 退出码：门槛全部通过为 0，有门槛失败为 1，用法或环境错误为 2。基线文件缺失也以 1 退出，报告里写明原因。
- 学习的已知缺口清单（`effectiveness-known-gaps.json`）登记学习质量的已知问题，规则见 `docs/04` 4.6。报告的“学习的已知缺口清单”一节列出每一条和它本次的出现次数。
- 完整模式（`--mode full`，批次 7，`effectiveness/full.py`）：48 位医生，良性文本取全部语料，攻击和良性探针取全集。学习段另外跑用户数 3、6、12、24 的收敛段（L4）、混入 10% 攻击会话的抗污染段（L5），以及删除穿插在搜索之间的自然顺序变体（门槛：公共搜索结果学到 public、high）。防护段另有两个各自从全新源站开始的站点（一个观察模式、一个拦截模式），各跑一遍同一批流量（P6，门槛：必须为 0），以及专用网关上的会话表用例 `b11-session-eviction`（快速模式不跑）。抗污染段学出的映射另跑两个拦截模式的站点（`clinic-polluted` 原样使用，`clinic-polluted-set` 把“规则不下结论”一栏的位置设成不接受公共来源、可靠性高），各自从全新源站开始，与 `clinic-learned` 逐条比较，得到防护后果（批次 10，门槛见 [docs/04](../../docs/04-deployment-testing.md) 4.6）。整套跑两遍，两遍的确定部分必须逐位相同。只用理想模型，需要 PostgreSQL；缺了以退出码 2 退出，不写任何输出。完整组的基线用 `--update-baseline` 生成。
- 同一地址会话额度的两条回归用例（WAF 批次 11，PR #218）：`b11-session-total-cap` 用同一医生账号从 `127.0.2.1` 真实登录 11 次，前 10 个会话各花两次模型调用，第 11 个会话的注入被 limit 拒绝。它不用伪造凭证：#232 之后源站没有签发过的凭证不建会话。`b11-other-address-unaffected` 是 `must`，从 `127.0.2.2` 发请求。Linux 上 127/8 都是回环地址，可以直接绑定；macOS 要先给 lo0 加上这两个别名，否则这两条用例报错、不计分。

## 边界

- 源站故意不做对象鉴权，只能在靶场里运行，不得部署。
- 进程内的同一组场景（不启动二进制）见 `crates/xshield-edge/tests/scenarios.rs`，两者互补。
- 真实 Jev 的调用由 `crates/xshield-judge/tests/live_jev.rs` 负责（默认忽略）。本靶场不评估模型的准确率。
- `docker-compose.security-lab.yml` 只保留 Juice Shop，作为手工观察时的真实流量来源，本脚本不使用它。
