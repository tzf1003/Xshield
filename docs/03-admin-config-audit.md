# 03 管理员、配置与判定日志

## 3.1 单管理员

系统只有一个管理员角色。管理员登录控制台后可以新建和修改站点、切换观察和拦截模式、查看判定日志。保存后由网关自动加载，以站点页显示的生效版本为准。

管理员口令在部署时通过环境变量 `XSHIELD_ADMIN_PASSWORD_HASH` 设置（口令哈希，不是明文）。v3 的 OIDC 登录、多角色、step-up 认证、管理 API Key 都删除；以后确实需要接企业登录时再加回。

登录后的管理员会话是签名的无状态 Cookie，12 小时后过期。登出只清除浏览器里的 Cookie，服务端不记录已签发的会话，所以被抄走的 Cookie 在过期前仍然有效。改口令哈希会让全部会话失效，因为签名键由它派生。

## 3.2 站点配置

以下示例沿用路径入口。新建站点也可选择[四项接入](#323-逐次判定)。

```yaml
name: emr
hosts: [emr.example.com]
origin: http://10.0.0.5:8080
session:
  cookie: SESSIONID            # 或者 header: Authorization
entries:                       # 不需要事先有上下文即可访问，仍做攻击判定
  - /login
  - /api/home
  - /api/patients
  - /share/*
bypass:                        # 不判定，只记一条简记录
  - /static/*
  - /favicon.ico
mode: observe                  # observe（默认）或 enforce
on_jev_unavailable: deny       # deny（默认）或 allow
on_body_over_limit: allow      # allow（默认）：超过 1 MiB 的请求只判前 1 MiB；reject：回 413
advanced:                      # 可选：站点级判定参数，省略的项取代码默认值
  jev_timeout_ms: 3000
  secret_fields: [ssn, idcard]
```

| 字段 | 必填 | 说明 |
|---|---|---|
| `name` | 是 | 站点名 |
| `hosts` | 是 | 网关按 Host 头把请求分配到站点 |
| `origin` | 是 | 源站地址 |
| `session` | 是 | 会话凭证所在的 Cookie 名或请求头名，二选一 |
| `entries` | 是 | 统一使用方法加逻辑路径，或沿用所有条目只写路径的旧格式 |
| `business_ai` | 否 | 启用[逐次判定](#323-逐次判定)，要求按方法登记入口。省略时沿用原判定方式 |
| `authorization` | 否 | 使用严格入口时，可为指定操作配置来源、身份、可写字段、受限响应及流程 |
| `bypass` | 否 | 静态资源等无需判定的路径，默认空。访客已取得来源的静态依赖可自动加载，详见 [01.2](01-request-flow.md#12-会话与上下文) |
| `visitor_actions` | 否 | 访客功能关系。`mode` 为 `preview` 或 `active`，作用于整个列表。`diagnostics` 默认关闭。支持 1 至 32 条精确 POST 规则，最多 4 个入口。 |
| `mode` | 否 | 默认 `observe` |
| `on_jev_unavailable` | 否 | Jev 服务故障策略，默认 `deny`，可选 `allow`。旧站点也用它处理 `UNKNOWN`。高风险授权规则及调用硬限额优先 |
| `on_body_over_limit` | 否 | 默认 `allow`：请求体超过 1 MiB 时只判定前 1 MiB，其余原样转发，记录标 `body_over_limit`（[01 §1.7](01-request-flow.md#17-网关对请求和响应的处理边界)）；设为 `reject` 时，超过 1 MiB 的请求回 413，不判定、不转发，不论观察还是拦截模式，记录为 `body_not_inspectable`。声明的 `Content-Length` 超过 1 MiB 且没有 `Transfer-Encoding` 的请求，请求头到达后即回 413，不读请求体。命中 `bypass` 的路径不读请求体，不受影响；但路由要从请求体取名的请求（`routes` 的 `name_from` 取自 `body.*`）不免于此规则。适合不接受“1 MiB 之后不判定”这一缺口的站点 |
| `advanced` | 否 | 站点级判定参数：`jev_timeout_ms`、`session_calls_per_minute`、`address_calls_per_minute`、`allow_cache_minutes`、`secret_fields`、`synonyms`、`field_kinds`。每项都可省略，省略时取代码默认值，判定行为不变。取值范围、作用和调整的代价见 [07.6](07-console-architecture.md#76-站点级判定参数advanced) |
| `objects` | 否 | 对象表：`classes`（对象类别，`id`、`name`、可选 `description`）和 `slots`（已确认的位置，`key` 形如 `GET /doctor/{id} path[1]`（路径须为规范拼写，见 [07.4.7](07-console-architecture.md#747-档位在判定中的使用)），`class`，`source` 为 `admin`、`rule` 或 `agent`；响应位置可选 `identity`，取 `user`、`org` 或 `role`，声明它携带本会话的用户、机构或角色，见 [07.9.15](07-console-architecture.md#7915-对象表的身份位置w1)；可选的 `tier`、`accepts_public`、`reliability`，以及为真时暂停位置的 `paused`（判断保留但不被使用），见 [07.9.16](07-console-architecture.md#7916-对象表的档位与可靠性w3)；超过 64 个值的大机构弃权、分页要求与手工声明 `tier: "org"` 的做法见 [07.9.16 运维小节](07-console-architecture.md#大机构弃权与分页的运维做法)）。省略时为空，判定与之前相同。`functions`（功能表，可选）是 `objects` 下的另一个列表：每项的 `key` 形如 `POST /api/admin/export`（方法大写、一个空格、以 `/` 开头的规范路由模板，占位符有两个：`{id}` 覆盖一个值，即不是纯路由词的段，`{name}` 覆盖任意一段），`source` 为 `admin`、`rule` 或 `agent`，可选的 `tier` 只接受 `admin`（省略表示对所有会话开放），可选的 `reliability` 只能与 `tier` 同在，见 [07.9.18](07-console-architecture.md#7918-功能表)。判定使用它：管理档条目让非管理员会话访问它的请求送 Jev 判定。`objects` 下还有开关 `ask_unknown_functions`（布尔，默认 `false`，与 `functions` 并列）：为真时，功能表里没有的功能也送非管理员会话的请求去 Jev 判定，要求功能表非空。功能表与开关的作用和校验见 [07.9.18](07-console-architecture.md#7918-功能表)。`objects.small_bodies`（字符串列表，可选）是学习任务写入的平时正文较小的路由模板，`auto_learn` 关闭时不生效，控制台不编辑，保存时原样保留，只能由学习设置里的“清除正文大小学习”清掉，见 [02](02-jev.md) 2.4。学习提议只在学习状态里，确认后才写入这里。`learning` 段省略即默认（学习开启，自动收紧关闭，20 次使用、5 个会话，代理关闭）；与默认全部相同时不写入。`learning.over_budget_bodies` 默认为 `observe`，只在 `refuse` 时写入：平时正文较小的路由超出 Jev 批数预算时，拦截模式返回 403，观察模式只记 `WouldBlock` 并照常转发（[02](02-jev.md) 2.4）。`agent.enabled` 为真时，控制面只在配置了学习代理模型时提问，没有模型时位置照常等待，不会出错 |
| `takeover` | 否 | [加密流量接管](#324-加密流量接管)的配方和钥匙编号：网关解开对得上配方的请求和返回，按明文判断 |

Jev 超时、调用限额、追加脱敏字段、同义词可按站点在 `advanced` 里覆盖。放行缓存时长仅对沿用原判定方式的站点有效。上下文容量、会话空闲期限、请求体和响应的解析上限、`state` 大小仍取代码默认值。

站点配置保存在 PostgreSQL，每次修改产生一个新版本（版本号、修改后的全文、变更类型、可选备注），控制台可以查看任意两个版本的差异并回滚，判定日志记下判定时生效的版本，见 [07.8.1](07-console-architecture.md#781-表)。

### 3.2.1 访客功能

每条 `rules` 使用唯一的 `key`，如 `POST /api/Users/`。末尾斜杠有意义。目标须与入口、绕过、接口名、管理档、对象约束和手动字段归类分开。只确认对所有访客开放的操作，登录绑定、账号或租户专属功能沿用业务会话。`from` 包含精确入口 `entry`、`html_sha256` 及 `scripts`（每项为 `path` 和 `sha256`）。同一入口共享完整版本，每个脚本路径只能对应一个摘要。

`json.fields` 是 1 至 32 个必填叶子字段，如 `[{path: email, kind: string}, {path: question.id, kind: number}]`。路径最多 5 层、128 字节。支持 `string`、`number`、`boolean`。缺少字段、额外字段、重复键、点号字面键、数组和空值均不符合该结构。原有 `POST /rest/chat` 继续使用 `json.messages` 模板。完整示例可通过[受控录制](04-deployment-testing.md)生成。

可选 `route` 为固定的页面路径或 Hash 路由，如 `#/register`，仅筛选浏览器诊断。SPA 内部路由不能由网关独立验证。启用诊断后，在兼容页面监听点击、回车、表单提交。只为一秒内匹配的同源 JSON POST 附带一次诊断头，多个动作重叠时可能标为 `ambiguous`。跨域、带额外签名头或不兼容的请求保持应用原行为。XHR 仅在源站 CSP 已限定 `connect-src 'self'` 时支持。浏览器未上报时，服务端判定条件保持一致。

#### 创建后的单个后继请求

在已生效的创建规则下添加 `continuation`。以下片段属于 `POST /api/Users/` 的规则，创建表单须含 `securityQuestion.id` 数字字段，站点 `advanced.secret_fields` 须包含 `answer`。先确认源站只为新建成功的对象分配编号，且用户有权在这一步设置答案。若需要验证账号所有权，请使用源站的业务身份校验。

```yaml
continuation:
  mode: preview
  key: POST /api/SecurityAnswers/
  created: data.id
  into: UserId
  fields:
    - {path: UserId, kind: number}
    - {path: SecurityQuestionId, kind: number}
    - {path: answer, kind: string}
  selection:
    list: /api/SecurityQuestions/
    items: data[].id
    chosen: securityQuestion.id
    into: SecurityQuestionId
```

`created` 是源站 201 JSON 的字段路径，`into` 为后继必填的数字字段。可选 `selection` 把已登记 GET 入口列表的编号、创建时选择和后继字段关联起来。编号限正整数，最大值为 9007199254740991。`fields` 采用同一封闭对象约束。后继为唯一的精确 POST，可收紧已有匿名入口，须避开绕过、管理档、字段覆盖及对象约束。两层 `mode` 均为 `active` 时生效。已认可的业务会话走原策略，未认可的凭证不能回退到访客权限。

首请求的诊断窗口保持一秒。开启诊断时，浏览器可在已登记的 201 响应后 30 秒内给对应后继附带父请求 ID，多条候选时省略。该提示只用于追溯，服务端独立核对字段来源。

### 3.2.2 按方法登记入口与操作权限

先在 `observe` 站点核对方法、逻辑路径、登录凭证和完整授权来源。`entries` 统一写成 `GET /`、`POST /login`、`GET /share/{id}` 这类条目。`{id}` 匹配一个非空路径段，每个模板最多一个，路径大小写和末尾斜杠有意义。严格形式只接受登记的静态文件作为绕过。旧格式保留原来的路径匹配与通配语义。保护接口与同方法入口、静态绕过或访客操作冲突会拒绝保存。

下面的业务允许从个人列表或共享目录查看订单，只有个人列表授予修改标题的权限。站点已配置 `name`、`hosts`、`origin`、`session`。数组下标从零开始。

```yaml
entries: ["GET /", "POST /login", "GET /share/{id}"]
mode: observe
authorization:
  rules:
    - key: "GET /orders/{id}"
      action: read
      object: "path[1]"
      sources: ["GET /mine data[].id", "GET /catalog data[].id"]
      deny_response_fields: ["data.internal"]
    - key: "PATCH /orders/{id}"
      action: update
      object: "path[1]"
      sources: ["GET /mine data[].id"]
      write_fields: ["profile.title"]
    - key: "POST /drafts"
      action: create
      flow: {name: approval, from: [], to: draft, capture: data.id, ttl_seconds: 60}
    - key: "POST /drafts/{id}/approve"
      action: approve
      flow: {name: approval, from: [draft], to: "", bind: "path[1]", ttl_seconds: 60}
```

- `key` 必须唯一且无匹配歧义。`action` 可选 `read`、`create`、`update`、`delete`、`export`、`approve`、`grant`。权限由该规则所列条件共同确定。操作名称本身不声明角色、对象归属或字段范围。纯 `read` 且没有额外约束的规则为低风险。
- `role` 匹配已声明的角色，`tenant` 指定与会话机构比较的请求位置，均依赖 `objects.slots[].identity` 的可信声明。可选 `user` 声明一经配置，受保护操作还必须有明确用户。每一份来源响应都应针对当前用户和当前组织过滤。
- `object` 与非空 `sources` 配套。`path[1]`、`query.orderId`、`body.items[].id` 分别读取路径、查询和 JSON。批量操作逐项核验。`sources` 使用方法、逻辑路径和精确 JSON 字段位置。读取和更新要分别确认来源。
- `write_fields` 约束完整 JSON 中允许提交的叶子，`deny_response_fields` 指定禁止返回的 JSON 位置。字段名按层级匹配，如 `items[].cost`。格式歧义、重复键和无法完整读取的数据无法作为可靠依据。受保护响应正文上限 1 MiB，缓冲并发有界。限制作用于正文，响应头、流式数据及源站已有写入需分别治理。
- `flow.name` 在会话内标识流程。`from` 为空表示开始，`to` 为空表示结束。`capture` 指向源站返回的单个标识，`bind` 指向后续请求中的绑定位置。流程应从入口状态到达终点，不接受环路。状态时效由 `ttl_seconds` 指定，最长一小时。

迁移时保存原配置版本，先升级控制面和所有网关，按方法列出入口，再分批确认规则。检查观察记录、独立标签和业务回执后改为 `enforce`。启用或修改严格策略后，用户需要再次经入口建立上下文。回滚时先还原原配置，确认各网关已加载，再切回旧二进制。授权策略随站点版本保存，判定结果沿用 JSON 日志列。

### 3.2.3 逐次判定

在「站点 → 新建站点 → 四项接入」填写域名、源站地址、业务会话所在的 Cookie 或请求头名称、基础入口。向导根据域名生成站点名并处理重名，默认先观察。以下是保存后的[示例配置](../web/console/tests/fixtures/business-site.json)。

```yaml
name: orders-example-test
hosts: [orders.example.test]
origin: https://origin.example.test
session: {cookie: SID}
entries: ["GET /", "POST /login"]
bypass: []
mode: observe
business_ai: {evidence_ttl_minutes: 480, on_unknown: deny}
on_jev_unavailable: deny
```

- **入口和公开文件**。逐条写明方法，分享入口可写 `GET /share/{id}`。根路径的 `GET /{id}`、`HEAD /{id}` 过宽，保存时会被拒绝。`bypass` 只填逐个确认公开的文件路径。仅无查询、无正文、无方法覆盖的 GET/HEAD 可命中。访客依赖另按[精确来源](01-request-flow.md#12-会话与上下文)核对。需登录的下载和业务数据应保留判定。
- **操作依据**。`business_ai: {}` 即按上述默认值启用。有效期为 1–1440 分钟，按会话、对象和操作分别计算。轮询和重复页面报告不续期。退出、身份切换、明确撤权、会话过期或配置换版可使依据提前失效。有效期只限制已有依据的使用时间，源站静默撤权仍可能有延迟。
- **判定与例外**。入口、已见对象和重复请求均逐次询问 Jev，保留已有授权规则。拦截模式下，网关能确定的拒绝先执行，再异步分析。`UNKNOWN` 取 `business_ai.on_unknown`，超时、服务错误或无效答复取顶层 `on_jev_unavailable`。两项均默认 `deny`，设为 `allow` 的例外放行记为 `unjudged`。例外不能推翻明确拒绝、高风险授权约束或硬限额。详见[逐次判定流程](01-request-flow.md#18-逐次判定流程)。
- **页面观察**。保留 `/_xshield/visitor-v1.js`、`X-Xshield-Page` 和 `X-Xshield-Action` 给网关。页面可为本会话源站已返回的对象补充操作信息。缺报与按钮禁用分别记录。来源匹配不能证明用户实际点击，源站仍需执行权限检查。

**迁移与回退**。先保存原镜像和配置版本，升级控制面及所有网关。在站点配置勾选「使用 Jev 逐次判定业务请求」，改用方法入口，复核公开文件和两项例外策略，再按[上线步骤](04-deployment-testing.md#42-上线步骤)观察。回退时恢复原站点版本，逐台确认配置已加载，再按需恢复旧程序。手工移除整个 `business_ai` 字段可关闭逐次判定，其他配置仍保持当前值。切换后重新经入口建立会话依据。历史日志和迟到的分析保留原请求归属，不能恢复权限。

### 3.2.4 加密流量接管

应用自己加密请求和返回时，`takeover` 写下怎样读出明文。网关解开对得上配方的请求和返回，按明文判断和学习。**除了把用网关公钥包的钥匙换回用源站公钥包（见“换钥匙”），转发的内容一个字节都不改。**写 `takeover` 之前，先升级控制面，再升级网关：旧网关不认识这一段，会报 `SITE_CONFIG_MALFORMED` 并继续用旧版本；旧控制面不认识网关新写的记录字段。

```yaml
takeover:
  recipes:                     # 1 至 64 条，按书写顺序选用
    - name: api
      when:
        path: ["/api/*"]
        has: ["json:data"]
      request:
        data: "json:data | base64 | aes-cbc secret:app_key iv=secret:app_iv"
        beside: ["json:ts"]    # 允许和密文并排的明文字段
      response:
        when:
          has: ["json:data"]
        data: "json:data | base64 | aes-cbc secret:app_key iv=secret:app_iv"
  secrets:                     # 名字 → 钥匙的编号，由控制面生成
    app_key: 5f1c2a9e4b7d40c8a3e6f0b1d2c3a4e5
    app_iv: 0b8e7d6c5a4f4e3d9c2b1a0f9e8d7c6b
```

- 每条配方有 `name`、`when`（`path` 和可选的 `has`），以及 `request`、`response` 至少一半。一半里用 `data`（一整段密文）或 `fields`（逐字段加密）说明要打开什么，`let` 给取出的值起名字，`sign` 描述签名。步骤从左到右写，用 `|` 分开。完整样例见 `examples/site-takeover.json`。几条配方都对得上时，用第一条有内容可解的；都没有时用第一条对得上的。`sm2` 步骤也认开头多一个字节 `04` 的密文（有些前端库这样写，包括十六进制和 base64），换钥匙包回去时照样带着。
- 配方里不能写钥匙本身，只能用 `secret:名字`。钥匙的内容不进配置：接口返回、历史版本和日志里只有编号。
- `secrets` 里有而配方没用到的名字会被拒绝。配方用到而没有编号的名字，保存时必须同时在请求体的 `takeover_secrets` 里给出内容（见 [07.9.12](07-console-architecture.md#7912-站点写操作的补充校验)）。
- `paused: true`（默认 `false`）：不按配方判断，和没写一样；换钥匙照做（开着的页面手里还是网关的公钥），“内容不发给外部模型”也照样算数。它不改模式：拦截模式的站点暂停后，加密的请求照样因为没读完被拦；要让业务先通，同时切回观察模式。
- 能接的应用是钥匙写死在页面里的、管理员能给出源站私钥的、只给个别字段加密的，以及钥匙用源站公钥包着发的（见“换钥匙”，页面里的公钥换成网关的这一步还没做）。钥匙来自登录返回的、访客功能（`visitor_actions`）的加密返回这一版还不能接。
- 控制台的 YAML 页能看到和修改这一段，改别的设置再保存会原样保留。现在没有录入钥匙的界面，新钥匙通过接口填写。
- 钥匙的加密方式与[控制台保存的模型密钥](#331-模型配置在控制台保存)相同：同一个 `XSHIELD_CONTEXT_KEY_HEX` 派生的 AES-256-GCM，站点名和编号作为附加数据。控制面和网关的 `XSHIELD_CONTEXT_KEY_HEX` 必须一致，否则网关读不出钥匙，站点继续用旧版本并显示 `SITE_SECRET_UNREADABLE`。
- 站点文件来源（`XSHIELD_EDGE_SITES_FILE`，只用于开发和测试）从旁边的文件读钥匙：`sites.json` 对应 `sites.secrets.json`，内容是 `{"<编号>": "<钥匙>"}`。先写钥匙文件再写站点文件，换钥匙要换编号。网关替换源站公钥用的私钥写在同一个文件里，名字是源站公钥的指纹（见下）：RSA 是私钥的 PEM 或 base64 的 DER，SM2 是 64 位十六进制。

**换钥匙。** 很多应用把源站的公钥放在页面里，浏览器用它包好钥匙再发，只有源站打得开。网关换成自己的一对：打开页面用网关公钥包的钥匙读出内容，转发前用源站的公钥重新包好。业务内容不重新加密，只动被包住的那把钥匙，以及它参与的签名。

```yaml
takeover:
  recipes:
    - name: api
      when: {path: ["/api/*"]}
      request:
        let: {key: "header:encrypt-key | base64 | rsa-pkcs1 swap"}
        data: "body | base64 | aes-ecb key"
      response:
        let: {key: "header:encrypt-key | base64 | rsa-pkcs1 page"}
        data: "body | base64 | aes-ecb key"
  swap:                          # 源站的公钥在哪里，最多 16 项
    - in: "script:/assets/user"  # html、script:脚本位置，或 answer:接口路径
      key: "MIIBIjANBgkqhkiG9w0…"  # RSA 是 base64 的 DER（PEM 也收，保存时规整成一行，512 到 4096 位），SM2 是 128 位十六进制（页面里带开头 `04` 的 130 位也收，保存时去掉）
  page:                          # 页面脚本里解开返回用的私钥，最多 4 项
    - in: "script:/assets/user"
      key: pagekey               # takeover.secrets 里的名字
  secrets:
    pagekey: 5f1c2a9e4b7d40c8a3e6f0b1d2c3a4e5
```

- 配方用了 `swap` 而没有 `swap` 项、用了 `page` 而没有 `page` 项，保存时拒绝。`answer` 可以再写 `at`（公钥在返回里的点分路径）。
- 网关的钥匙对不写在配置里：控制面在保存（包括回滚）时为每一把源站公钥做一对（RSA 与源站同位数，最少 1024），同一把源站公钥一直用同一对。指纹是公钥字节（RSA 是 DER，SM2 是 64 字节的点）SHA-256 的前 16 位十六进制。网关载入站点的全部钥匙对，从 `swap` 里去掉一项后，开着的页面仍打得开。
- **页面里的公钥换成网关的这一步还没做**，所以页面现在还在用源站的公钥。在这之前不要在拦截模式的站点上写 `swap`：用源站公钥包的请求解不开，拦截模式会拒绝。
- 换钥匙时打不开的请求：拦截模式不转发；观察模式里已经换开的钥匙包回源站的再转发，一把都没换开的原样转发。正文超过 1 MiB 时，请求头和网址参数里的钥匙照换，正文照常流过去；钥匙在正文里的换不了。
- 换过钥匙的记录 `trace.takeover.rewrapped` 为真。

**没有配方的地方。** 页面换成网关的公钥以后，整个站点都用网关的公钥包，包括只加密了密码的登录、试跑时没点到的页面和 `when` 没盖到的路径，不换回源站就打不开。所以有网关钥匙对的站点，每个请求都扫一遍，和配置里有没有 `swap`、配方对没对上、是否暂停无关，去掉了整个 `takeover` 段也照扫（开着的页面还在用网关的公钥）。

- 扫请求头（同名两个的和 Cookie 不看）、网址参数和表单的每个值、JSON 里的每段文字、不是 JSON 也不是表单的整个正文。JSON 里名字重复或嵌套太深的正文不动；正文超过 1 MiB、带 `Content-Encoding` 或是 multipart 的只看请求头和网址参数。
- 每段文字先去一层 URL 编码、读内嵌的 JSON（合起来最多三层），再按十六进制、base64、十六进制外套 base64 试；用 `.` `:` `|` `,` `;` `$` `#` 隔成 2 到 5 段的也逐段试。长度对得上一把钥匙才试（RSA 是钥匙长度的 1 到 16 倍，`pkcs1`、`oaep`、`oaep-sha256` 都认；SM2 两种顺序、带不带开头的 `04`），且只有恰好一种打开成文字或 16 到 64 字节的钥匙才算。一个请求最多做 64 次私钥运算。
- 打开的值用源站公钥按原样写法包回去，别的字节不变。给判断看的是明文；打开的是钥匙（像钥匙的 16 到 64 个字母数字）而正文里还有别的密文时，只给看原来的密文，免得记录里留下能解记录的钥匙。配方解开过的正文里不再扫。
- 不做：签名盖住了被包的值而又没有配方的（没法重签）；已经解开的正文里又包了一层的；Cookie、路径、multipart 里的值；换行的 base64 和不带 `=` 的 base64url。网关的公钥和源站的公钥不同的两套，不要把里面那层写进 `swap`。
- 判定记录的 `trace.takeover.unlisted` 写打开的位置名（如 `json:password`），最多 8 个；没有配方时 `recipe`、`request` 不写。暂停、绕过和去掉了 `takeover` 段时照样换回去，但不给判断看。

**请求怎么处理。** 按地址绕过的请求不读正文也不解开，除非路径对得上带 `swap` 的配方，或站点有网关钥匙对且正文是 JSON、表单、`text/plain` 或没写类型：那时网关读正文、换钥匙，但不判断、不拦，记录仍是绕过。别的类型（上传）照旧边收边发。接口名由请求自己说出的（`routes` 从正文、网址参数或请求头里取）不能先定绕过：先找配方，没有配方对得上才照旧绕过；对上了就解开，按解开的内容重新取接口名，再看是否绕过，打不开按打不开处理。所以写在密文旁边的绕过名字放不走请求，写在密文里的照样绕过；只写在网址参数里、密文里没有的名字还是接口名。其余请求对上配方后，接口名（`routes`）、请求值、可选的检查器和判断都按解开的内容算：`data` 解开的正文按 `application/json`，`fields` 保持原格式。密文旁边的字段（`beside` 和签名里照原样读的）放在网址参数里一起判断，所以接口名写在密文旁边的应用，`routes` 的 `name_from` 要按 `query.<名字>` 配。解开用掉的请求头（钥匙、IV、签名）只记名字、不记值。没有可解内容的请求照常判断。判定记录的 `trace.takeover` 写配方名和结果。

**解不开的请求**（含对上配方而正文超过 1 MiB；超过时正文看不全，`has` 里的 `form:` 位置一律算有，`json:` 位置除分段上传外也算有；用 `form:` 的配方管到的地址上，要放行的大上传用按地址绕过）：拦截模式回 403，和别的 403 一样不给理由；观察模式原样转发，记“本应拦截”，返回不学。两种都不调用模型、不排事后分析、不记攻击者分数。记录不写网址参数（密文可能就在里面），判定路径是 `body_not_inspectable`，`trace.takeover.request` 是原因代码：`missing`、`duplicate`、`encoding`（含带 `Content-Encoding`）、`key`、`not_gateway_key`、`cipher`、`signature`、`not_json`、`not_text`、`unknown_field`、`conflict`、`too_large`、`ambiguous`（地址的写法不规范，有内容可解的配方不止一条）。设了 `on_body_over_limit: reject` 的站点，超限请求照旧回 413。

**返回。** 配方有返回一半时，2xx、没有 `Content-Encoding`、不超过 1 MiB 的返回不论内容类型都抄一份，边转发边在学习线程里打开，下一个请求会等它学完。HTML 走页面那条路；图片、字体、音视频、CSS、JS、wasm 照旧不读。打不开记 `trace.response.skip` 为 `sealed`，这次登录算证据缺口。带 `deny_response_fields` 的规则看不到密文里的字段，配方有返回一半的接口上，它一律按“无法检查”处理（拦截模式不放出去），两者不要一起用。

会由网关打开的返回带 `x-<12 位十六进制>: +`（每站一个固定名字，供页面脚本对记录），业务脚本的标签带 `data-sealed`。发头时还没打开，所以打不开的也带着。

**只用自己部署的模型。** 写了 `takeover` 的站点（暂停时也算），任何内容都不发给外部模型：模型地址是两个预设的外部地址时按模型不可用处理，走 `on_jev_unavailable`，失败码 `JEV_EXTERNAL_REFUSED`。改过地址的模型按自部署算。

解开后才看得见的敏感字段，名字特殊的要加进 `advanced.secret_fields`。

## 3.3 部署级环境变量

v4 代码读取的环境变量只有这些（TLS 多证书、PROXY 协议、运维监听等 v3 部署项不再提供，见 [05.3](05-v3-removal.md#53-环境变量去留)）：

| 变量 | 用途 |
|---|---|
| `XSHIELD_DATABASE_URL` | PostgreSQL 连接 |
| `XSHIELD_EDGE_LISTEN_PORTS` | 网关监听端口，逗号分隔，监听所有网卡 |
| `XSHIELD_EDGE_TLS_CERT_PATH` / `XSHIELD_EDGE_TLS_KEY_PATH` | 可选：证书和私钥文件，两者同时设置时所有端口都走 TLS（只有一张证书；多域名证书请用前置负载均衡终结 TLS）。不设置则监听明文 |
| `XSHIELD_EDGE_SITES_FILE` | 仅开发和测试：站点配置 JSON 数组文件。设置它且不设 `XSHIELD_DATABASE_URL` 时，网关不连数据库，判定日志以 JSON 行写到标准输出 |
| `XSHIELD_CONTROL_LISTEN` | 控制台监听地址，默认 `127.0.0.1:8081` |
| `XSHIELD_CONTROL_CONSOLE_ORIGIN` | 仅开发：控制台前端从另一个源（Vite 开发服务器）访问 API 时，允许这个源跨域带 Cookie 调用 |
| `XSHIELD_CONTROL_PLAIN_HTTP` | 可选：控制台只经 `http://` 访问时设为 `true`。管理员 Cookie 改为不带 `__Host-` 前缀、不带 `Secure`，因为浏览器不保存 HTTP 下的 Secure Cookie。只用于网络本身已加密或可信的情况，例如经 Tailscale 访问 `http://主机名:端口`；其余情况保持默认 |
| `XSHIELD_CONTROL_TRUSTED_PROXIES` | 可选：控制台前面的反向代理地址，逗号分隔，每项是 IP 地址或 CIDR 网段（如 `10.0.0.1, 172.16.0.0/12`，不接受主机名）。只有连接的对端在这个列表里时，才取 `X-Forwarded-For` 中从右往左第一个不在列表里的地址作为客户端地址，用来统计口令登录失败次数（[07.9.2](07-console-architecture.md#792-端点一览)）。默认不设置：始终以连接的对端计数，`X-Forwarded-For` 被忽略，直连部署不需要设置。代理必须把它看到的客户端地址追加到 `X-Forwarded-For`（nginx 用 `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`）。列表只放代理自己的地址，不要放客户端所在的网段：否则同一网段的客户端能伪造 `X-Forwarded-For`，自选计数的地址 |
| `XSHIELD_ADMIN_PASSWORD_HASH` | 管理员口令哈希（新增） |
| `XSHIELD_CONTEXT_KEY_HEX` | 会话键和已见值哈希用的密钥（新增），网关必填。设置时至少 64 位十六进制（32 字节），否则启动失败。控制面也读它，用来加密控制台保存的模型密钥（3.3.1）；网关和控制面必须设成同一个值 |
| `AI_GATEWAY_API_KEY` | Jev 调用凭证。控制台保存了 Jev 密钥（3.3.1）后以控制台为准，这个变量不再使用 |
| `XSHIELD_JEV_ENDPOINT` / `XSHIELD_JEV_MODEL` | 可选：Jev 调用地址和线上模型名，换私有部署模型时设置（新增，默认 Vercel AI Gateway）。地址必须是 https，回环地址可用 http |
| `XSHIELD_JEV_ROUTE` / `XSHIELD_JEV_API_KEY` | 可选：`direct`（直连 TypeSafe）或 `custom`（私有/本地部署，配合 `XSHIELD_JEV_ENDPOINT` 与 `XSHIELD_JEV_MODEL`） |
| `XSHIELD_JEV_TIMEOUT_MS` | 可选：单次 Jev 调用超时，100 到 30000 毫秒，默认 2000；到模型服务链路慢时调大 |

### 3.3.1 模型配置在控制台保存

Jev 判定模型和学习代理模型在控制台“系统”页的“模型”标签里配置（`tab=models`）。线路、地址、模型名和超时存在 `model_config` 表里（迁移 `0006_model_config.sql`）。密钥用 AES-256-GCM 加密后存库，数据库和日志里只出现末 4 位。每次保存都写一行 `model_config_history`，并要求带上读取时的版本号，版本不一致返回 409 `VERSION_CONFLICT`。

- 网关每 5 秒读取一次 Jev 配置。控制台保存了 Jev 密钥时以它为准；没有时网关继续读上表的环境变量，已有部署不用改。
- 新版本加载失败（例如密钥无法解密）时，网关继续用上一版，并在心跳的 `config_error` 里报告失败码；控制台的总览出现“模型配置未加载”的事项。
- 启动时没有任何 Jev 密钥不会退出。网关照常服务，判定记为 `JEV_NOT_CONFIGURED`（07.5.4），直到控制台保存了密钥或设置了环境变量。
- 加密密钥由 `XSHIELD_CONTEXT_KEY_HEX` 经 HMAC-SHA256 派生（标签 `xshield model config key v1`），每次加密用新的随机 96 位 nonce，列名作为附加数据，所以密文不能挪到别的列用。更换 `XSHIELD_CONTEXT_KEY_HEX` 后，已保存的密钥无法解密，需要在控制台重新保存。
- 控制面没有设置 `XSHIELD_CONTEXT_KEY_HEX` 时，模型页仍可查看和修改地址、模型名、超时，但不能保存密钥（503 `MODEL_KEY_UNAVAILABLE`）。
- 学习代理模型只由控制台进程调用，不经网关。

v3 的 109 个 `XSHIELD_*` 变量逐个的去留见 [05.3](05-v3-removal.md#53-环境变量去留)。

## 3.4 判定日志

使用[本机独立安全回执](02-jev.md#213-本机独立安全回执)时，已完成的同步记录可带 `trace.business_ai.assessment`。其中 `access` 是访问选择，`safety` 是核对后的安全结论，`scope` 为整笔 `request`、局部 `partial` 或未验证 `unverified`。没有该字段时，不推断安全正常。导入会检查同步批次计数、服务信息、两项选择和处置的一致性。导入的记录只用于审计。

`business_ai.partial` 表示业务输入或模型分批不完整。所有批次都有完整安全回执时，业务对象缺少来源仍可能出现 `partial=true`、`assessment.safety=benign` 和 `model=unknown`。此时观察模式记为拟拒，拦截模式拒绝。若存在未送出的批次或字段，就不能把已送部分的正常回执扩展到整笔请求。最终处置以 `decision_path` 和 `outcome` 为准。

先升级控制面和日志读取程序，再启用新协议的网关。旧版严格读取器可能拒绝带新字段的记录。回滚时先恢复原模型与端点，待在途调用和日志处理完成后再切换旧程序。保留原日志，使用支持该字段的版本读取历史记录。站点配置与数据库结构保持兼容。

逐次判定在请求详情查看 `trace.business_ai`。先看主记录的 `outcome`、状态码和 `policy`，再看 `mode`（同步 `sync`、后台分析 `async`、公开资源 `static`）、`hook`、目标及来源请求。`sent_by: script` 表示页面脚本看到请求由页面以外的代码发出，目标上的 `tamper` 表示控件被页面以外的改动变成可用，`session_tamper: other` 表示本次登录在这些目标之外还有篡改记录，都来自浏览器。`targets_omitted` 表示审计展示省略的目标数，`partial` 表示送判不完整。`reason_source` 区分网关、模型报告和推断。只有选择答复时，推断说明不能当作模型原话。

后台分析通过原请求编号和时间更新状态，文件模式另写补充行。`queued` 仅表示排队，`attempts` 含分批和重试，`completed` 包含 `UNKNOWN`。排查丢失时核对 `dropped`、`failed`、仍在排队或执行中的请求及网关心跳。后续分析不改变主决定，也不会重发业务请求。

`trace.timing.queue_us` 是取得并发名额、调度和等待先前学习完成的微秒数。受保护响应的 `inspection_us` 从收到最终响应头后计时，包含读取和检查正文；`buffered_bytes` 是检查器保留的正文字节数。未经过对应阶段时省略字段。

`authorization_denied` 表示本地权限检查拒绝。列表可按判定路径过滤，`authorization_reason` 来自 `trace.authorization.reason`。详情显示配置的 `rule`、`action`、`high_risk`、`source`、`flow` 和可选 `response`。响应检查结果为 `allowed`、`denied` 或 `uninspectable`。`matched` 只表示已满足本地条件，最终动作看 `outcome`。日志只供审计，无法用来恢复权限。

`visitor_rejected` 表示访客操作未通过本地范围检查。`trace.action` 保存配置模式、功能键、原因、来源请求 ID 及可选报告状态。只使用网关内存中的有效来源做判定。

数据库模式按请求写一条主记录。未知站点（404）、绕过和请求体超限拒绝（413）可写简记录。逐次判定站点的 413 还可能带有基于有限信息的后台分析。常用字段如下。

- 时间、站点和配置版本、请求 ID、会话标签（不是凭证）、方法、路径、脱敏后的查询串、状态码、耗时；
- 判定路径包括绕过、会话或权限拒绝、Jev 通过、拒绝与异常处理。快速放行和缓存放行仅适用于原判定方式。技术拒绝另查 `trace.refused`，如请求体超限（413）、调用限额用尽（429）、判定排队超时或关闭（503）；
- 结论：放行、拦截、观察模式下的“本应拦截”，或 Jev 不可用时按配置放行的“未经判定”；
- 判定依据：每个请求值是否见过、是否已核验、从哪个请求的响应学到（来源请求 ID）；
- 调用了 Jev 时，附带发送的 `state`（已脱敏）、指令版本、原始响应、两个问题的完整概率、耗时、超时和失败码。

写日志从不拖慢请求：网关的发送队列有界，队列压力大时先丢弃绕过的简记录，队列满了才丢判定记录，丢失的数量和时间段会通过心跳上报，控制台如实提示“这段时间的请求可能查不到”（[07.7.4](07-console-architecture.md#774-日志发送)）。

完整字段、追溯链路和存储方式见 [07.4](07-console-architecture.md#74-判定记录decisionrecord-v2)、[07.5](07-console-architecture.md#75-jev-调用上下文的保存)。日志默认保留 7 天。控制台按时间、会话、路径、结论筛选，能打开单条记录查看判定过程、Jev 看到的内容和给出的概率，并沿来源请求 ID 跳转，用来在观察模式下排查误判。

v3 的封存 journal、ClickHouse 索引、加密证据库、outbox 发布、案件与证据访问审批、导出和保全全部删除，见 [05](05-v3-removal.md)。

### 原生表单的操作位置

同步判定遇到未知操作且缺少页面上报时，可以查看 `trace.business_ai.form_choice`。例如 `options=4`、`selected=3` 表示按源站提供的顺序提交了第四项，序号从零开始。`form_choice.source` 指向提供表单的详情请求，`targets[0].source` 指向对象的读取依据。两个来源要分别核对。

新记录在最终提交时附带 `form_choice.submission`。`previewed` 表示网关是否核对过与此次保存一致的预览。旧记录缺少整个对象，预览情况未知。选中行内只有一个下拉框、字段名不涉及敏感内容且有 2 至 64 个选项时，`detail.options` 与 `detail.selected` 记录它的总项数和从零开始的位置。网关同时检查原字段名和去掉连字符、下划线后的名称。命中内置敏感词或站点的 `advanced.secret_fields` 时省略 `detail`。单独的预览没有这条记录。

相同位置可能对应不同操作。`hint` 仅按表单签发的操作码精确匹配。`accept`、`unassign`、`reassign`、`resolve`、`leave` 依次对应 `take_ownership`、`release_ownership`、`transfer`、`resolve_item`、`retain_state`。其他代码省略该字段。核对业务含义时还须查看实际流程。例如某站点的 `accept` 仅表示确认，不能据此断定负责人已变更。

版本比较用 `trace.business_ai.form_pair`。其中 `view_source`、`detail_source` 和 `source` 依次指向索引、文档、历史页。例子中 `options=5`、`selected=[1,3]`、`current=0` 表示原表单有五项，提交了第二和第四项，第一项是当时的当前版本。位置按源站顺序计，无法推断点击先后、用户实际看见的内容或最终比较结果。单选和双选记录互斥。

同一登录内，符合条件的文档按完整路径生成对象引用。不同目录的同名文档可以显示相同的[脱敏路径模板](02-jev.md)，应按对象引用和三次读取来源分别核对。只有引用、没有有效读取来源时，保留证据缺失。

字段不包含按钮文字、控件值或本地比对摘要。只在[来源与实际提交可核对](01-request-flow.md#18-逐次判定流程)时出现，缺失时不能推定提交了默认项。页面上报仍可为 `missing`，判定仍可为 `UNKNOWN`。旧日志可以继续读取，严格校验字段的日志接收端应先升级。

`trace.session.context_start_ref` 指向登记的 POST 入口实际签发并新建当前会话的请求。续签不会覆盖这条引用。普通入口也可能创建会话，确认是哪次登录还需核对入口用途、源站签发及后继请求。JSON 登录响应的 `login_request_id` 保持原义。

## 3.5 控制台范围

控制台的界面见 [06](06-console-ui.md)，技术方案见 [07](07-console-architecture.md)。页面分六块：总览、请求追溯（判定日志的列表与详情）、会话、Jev 调用、站点（配置表单与 YAML 编辑、判定参数、调优建议、版本差异与回滚、模式切换）、系统（网关与 Jev 状态、日志存储、运行参数）。
