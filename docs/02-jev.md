# 02 Jev 判定

## 2.1 定位

网关通过 `JevPort` 接入判定服务。旧站点按原策略调用，启用 `business_ai` 的站点逐次判定业务请求。当前使用 Jev 验证模型接入，自动化验收使用 FakeJev，历史结果可离线回放。部署自研模型时选择 `custom` 和本地服务地址，保持 `model`、`state`、`questions` 与 `answers.access`、`answers.attack` 协议。模型超时按本站风险策略处理。切换模型后应逐批复核本地命中率、实际调用比率和端到端延迟，分别记录模型推理和响应缓冲的耗时。

### 2.1.1 全量业务判定

配置 `business_ai` 的站点使用独立问题版本。每次可判定业务请求都发起新调用，确定拒绝的请求异步分析。停止使用按已见值快速放行和历史允许缓存。保留当前会话里的事实、最近操作和入口记录。

`state.request.business_ai` 版本 1 包含候选动作、字段名、页面报告状态、完整性和逐项目标。目标的 `object` 是当前会话作用域内的短引用，`source` 是来源请求编号。源站操作状态与页面控件状态分别放入 `origin` 和 `page`，出现冲突时保留两侧信息。同一对象中的 `operation_scope` 以短句说明本次入口或目标证据的含义。它来自当前结构化信息。测试标签和历史放行结论不参与构造。

例如，以下片段描述源站返回对象但未声明编辑权限，页面提供可用编辑控件的情况。

```json
{
  "version": 1,
  "action": "edit",
  "fields": ["title"],
  "targets": [{
    "object": "132db0c11e035e59",
    "source": "req_00000000000000000000000000000031",
    "origin": "unknown",
    "page": "enabled",
    "conflict": false
  }],
  "hook": "valid",
  "incomplete": false
}
```

用户点击的控件可用，而请求的动作认不出、或没有操作对象时，业务输入另有 `clicked: true`，此时 `action` 可以是 `unknown`，网关接受允许的结论。其他情况省略这个字段。

业务模式在送判和记录时使用路由模板、字段位置、顺序代号和必要状态，省略查询原文。自由表单内容不会作为编辑权限依据。模型只能判断提供给它的结构和上下文，不能推断已脱敏文本里是否藏有其他风险。站点仍须避免在固定路由名、字段名和自定义接口名里放入隐私信息。

**识别站点自行命名的操作**

例如源站对同一列表的两行分别给出 `canArchive: true` 和 `canArchive: false`。用户提交带对象号的 POST，操作选择器是 `archive`。网关将每个目标和已观察到的权限字段分别关联。全部匹配且均允许时，模型收到 `action: "declared"` 和 `declared_operation: "archive"`。其中一行明确禁止即可拒绝整次提交。源站页面的表单或按钮恰好指向请求地址时，路径末尾的操作名同样按此送出，见 [01.8](01-request-flow.md#18-逐次判定流程)。没有对应声明的陌生操作保留为未知，原始选择器不发给模型。每个对象最多保留八项扩展动作，选择器限 2 到 32 个小写英文字母，并受敏感字段过滤。现阶段只能识别受支持的结构，业务含义隐藏在自定义脚本或加密正文中时需单独核验。

同一请求里，来源允许但页面不可用时保留两份证据供模型判断。预取数据须有实际展示依据才可使用，单独的页面报告无法补出源站从未返回的对象。

#### 原生编辑表单

在逐次判定下，网关可从同一次登录的源站页面和实际提交中识别单选状态。例子中，编辑页提供草稿与送审，用户选中送审。业务输入在原有 `action: "edit"`、字段和单个目标上增加 `selected_state: "review"`，目标的 `source` 引用编辑页的请求号。`hook` 和目标 `page` 均保留 `missing`。没有匹配选择时省略这个新字段。

| 核对内容 | 支持的范围 |
|---|---|
| 对象与路径 | 已有编辑许可和有效[编辑链接](01-request-flow.md#18-逐次判定流程)，同路径 `GET` 与 `POST /{集合}/{正整数}/edit`，无查询参数 |
| 源站与提交 | 完整 HTML 中唯一的本地表单，按 `application/x-www-form-urlencoded` 提交，使用 `op` 或 `action` 中的 `Save` 或 `Update`，可同时提供独立的 `Preview` |
| 业务字段 | 平铺文本或单行 `[0][value]`，一个状态选择框，匹配已启用选项的值和标题。状态名包括 `state`、`status`、`stage`、`workflow_state`、`moderation_state` 和单行状态下标。地址字段 `billing_state` 保持普通字段 |
| 固定控件 | 隐藏的 `csrf_token`，或同时出现的 `form_id`、`form_build_id`、`form_token`，可带版本字段 `changed`。空的活动面板控件仅能引用源站唯一展开面板。技术值只在本地用带密钥的摘要比对 |
| 目标状态 | `draft`、`review`、`published`。公开状态可能来自不同业务流程，不能据此认定用户有审批权 |

先核对编辑与可写字段，再按本次目标状态核对源站给出的限制。禁止审批时，用户仍可在源站允许的范围内保存草稿和送审，转公开则从严处理。归档权限与这三种选择独立。表单核对上限为 64 KiB。完整读取的普通正文超过该大小时仍按普通编辑处理。超出核对上限的状态选择、截断或缺少应有选择的编辑继续从严处理。

模型须在本批 `answers.business_ai` 中原样回传版本、动作、状态、字段、完整性，以及对象、来源、逐项决定和原因。允许时逐项与总体原因均为 `origin_allow`。只有同步调用的[独立安全回执](#213-本机独立安全回执)覆盖完整请求并确认正常、访问结论允许、引用匹配且转发前依据仍有效，才可放行。两道选择题、局部检查或已过期的答复均不足以确认这类提交。未完整识别的原生 `POST …/edit` 表单从严处理，即使配置了未知或服务不可用时放行，也不能用例外代替核验。

上线前先在观察模式验证正常页面及其资源依赖，再切换拦截。升级受信服务时先支持扩展字段，再更新网关。回滚时先恢复旧网关，再移除服务对新字段的处理。订单选择协议和站点配置保持兼容。

普通工单详情中的单选操作只在本地[判定日志](03-admin-config-audit.md#原生表单的操作位置)中记录位置、预览核对情况以及可用的操作提示和附属位置。`form_choice` 及其 `submission` 不进入 `business_ai` 模型输入，不生成 `selected_state` 或操作许可。模型和回执接口保持兼容。

比较同一文档的两个版本时，`form_pair` 和会话创建引用 `context_start_ref` 同样仅用于本地审计。完整链接可用于核对原有目标和读取来源。两项位置不会生成模型动作、页面上报、安全结论或写入许可。

逐次判定对可识别的嵌套文档采用更短的路径模板。例如 `/library.php/room37/east/notes` 在模型输入和判定记录中显示为 `/library.php/{id}/{id}`，同时省略可能重复原路径的值槽位。普通纯数字资源继续沿用原模板，例如 `/orders/731/summary` 显示为 `/orders/{id}/summary`。转发地址、站点匹配和授权复核仍取实际请求。

在逐次判定的请求正文中，字段名本身命中站点追加的 `advanced.secret_fields` 时，已脱敏的值使用本次请求内的顺序位置，例如 `body.[private-2]`。模型和判定日志省略该值的原字段名、槽位及来源明细。版本比较中的单个固定隐藏项可在内存中比对，选项和按钮仍须使用非敏感字段。表单是否匹配不会改变脱敏规则。

#### 答复和执行

- 兼容 Jev 的两个 Choice 答复。任一明确拒绝优先。只有两个结论均明确正常并且本次输入完整才进入允许复核。模型只给选择时，控制台显示引用能力缺失，解释来源标记为推断。
- 可选 `answers.business_ai` 扩展返回版本、动作、字段、完整性、原因码及逐项 `object/source/choice/reason`。逐项引用须来自本批，不能用其他对象替代。声明了扩展但缺项、错配、未覆盖时，允许答复不能当作完整判定。原因码按固定词表处理。
- 同一业务请求的分批和重试共享请求编号。状态容量保留 8 KiB、最多 16 批的限制。各批携带完整的目标绑定。先得到拒绝可以终止剩余调用，覆盖不完整单列。一次提交前后的模型配置版本变更会停止旧任务向新客户端发送。
- `UNKNOWN` 使用站点 `business_ai.on_unknown`，传输故障与无有效答复使用 `on_jev_unavailable`。两者默认均为 `deny`。`on_unknown: allow` 只放行有依据的请求：对象没有返回过、依据过期、没有操作依据或请求没有完整读取时照样拒绝，和模型答 `ALLOW` 时的要求一致。例外放行记作未判定。明确禁止、配置的高风险动作和硬限额优先。服务故障和限流不能作为识别成功的证据。

### 2.1.2 本地订单上下文模型

独立的本机 Edge 实例可复用现有模型端口。指定模型 `xshield-context-v1` 和自定义地址 `http://127.0.0.1:<端口>/judge`，同时在合成站点显式开启 `business_ai`。同实例的模型槽是共享的，验收时使用独立进程。只有上述回环端点和模型组合会收到 `local_context`。每次请求固定模型配置代际，换代后未发送的旧输入失效。普通 Jev 站点继续使用第 2.1.1 节的协议。

以一张订单的“改期”和“审批”为例，页面按钮可以都叫“确认”。模型需要知道选中了哪项，单靠按钮文字和提交地址无法区分两种动作。

1. `POST /login` 建立会话。`GET /orders` 的成功响应中，订单以正整数 `orderId` 标识，`options` 最多八项。每项包含 `value`、`description` 和 `right`。`value` 为 `op_` 加 16 位小写十六进制字符，`right` 表示允许、禁止、撤回或未声明，对应 `yes`、`no`、`withdrawn`、`unspecified`。源站的下一次有效记录会替换该订单的选项。信息矛盾或清单无法解析时，旧选项失去放行效力，需等更新的有效依据。
2. 页面中带 `data-order-id` 的表单可以提供字段组标题、选中项提示和提交按钮文字。JS Hook 在同源请求时读取选择及可用状态。网关核对本次登录、文档、列表请求、对象、选项、上报顺序与有效期。预加载记录要有实际展示依据。界面提示属于客户端观察，单凭它无法证明业务系统真实授权。
3. `POST /orders/applyChoice` 的 JSON 提交包含单个 `orderId` 或一组互异的 `orderIds`，同时包含 `option`。`POST /orders/form/<命令>` 另带 `fields`，按提交顺序给出一至八个字段名，值只能为布尔 `true`。命令及字段名使用字母和下划线，以字母开头。该协议只表达字段的出现，不能据此判断任意字段值的安全性。请求体最多 4 KiB，每次最多 32 个对象。
4. 网关按当前提交选出的操作生成会话内短引用，并把提交前的 `origin`、`display` 及 `submit` 放入单独的模型输入。描述和控件文案需满足静态文本限制。正文值用序号代替，模型快照不写入普通判定日志。选项表单的全部目标和必需字段必须一次放入 8 KiB 判定状态，不能分批独立放行。本地扩展最多 64 KiB。适配器按冻结清单核验代码、模型、词表和阈值，在 CPU 上执行 `Runtime.decide`，得到编辑、审批、删除、导出或未知及各对象的决定、原因和来源。
5. 网关逐项核对有序引用和原因。独立角色、字段和操作检查继续生效，明确禁止可先拒绝再异步分析。异步时省略请求值，使用 `values_omitted` 标识，结果只供审计。发送前复核会话、来源及该对象的展示变化，另一个对象的操作不应中断当前选择。原有日志最多展示 16 个目标，超出时记录 `targets_omitted`，完整目标可按请求号查询隔离适配器回执。

模型仅输出业务访问结论。标准回复还必须含独立的 `answers.attack`。默认缺少此能力时返回 `UNKNOWN`。隔离验收的 `--lab-guard` 只检查封闭订单协议及其登记的空请求入口，不具备通用攻击检测能力。登录、页面、列表仅由该检查处理，不执行动作模型。局部判断不清、缺引用或没有独立安全结论时，本地接入在拦截模式拒绝请求。推理异常和无效分数按服务故障处理。隔离站点的 `on_unknown` 与 `on_jev_unavailable` 都设为 `deny`，本地模型路径会维持保守处理。观察模式仍按站点语义记录拟拦截并转发。

受控接入依赖上述订单协议。对于源站返回了错误的操作权限、未通知网关的权限变化，或自洽但不真实的前端观察，模型可能作出错误决定。部署范围和复现步骤见[本地上下文模型验收](04-deployment-testing.md#本地上下文模型验收)。

### 2.1.3 本机独立安全回执

逐次判定站点可以在独立网关进程上使用 `XSHIELD_JEV_MODEL=xshield-evidence-v1`。沿用 `XSHIELD_JEV_ROUTE=direct` 和 `XSHIELD_JEV_ENDPOINT=http://127.0.0.1:7610/v1/systemone`。指定端点后，实际路由记为 `custom`。端口可换成其他有效端口。沿用现有的服务认证方式。在该进程中只接入启用了 `business_ai` 的站点。普通 Jev 和 `xshield-context-v1` 保留各自的请求与响应格式。

对[访客入口的样式表](01-request-flow.md#访客入口的样式表)，服务收到的动作是无对象读取 `list`，仍需确认本次请求对应的页面依赖。网关要求业务答复允许、整笔安全回执正常并且没有省略输入。没有独立检查器时，不启用这条访客读取路径。

本机服务收到原有两道选择题和脱敏的业务输入。响应顶层须带同名 `model`、`answers` 和 `security`。下表列出 `security` 的全部字段。

| 字段 | 取值 |
|---|---|
| `version` | 整数 1 |
| `request_id` | 本次模型调用携带的网关请求号 `X-Xshield-Request-Id` |
| `input_sha256` | 该批模型 POST 正文字节的 SHA-256 小写十六进制值，先计算再解析 JSON |
| `scope` | `request` 表示独立检查覆盖本次业务请求，`partial` 表示仅覆盖一部分 |
| `choice` | `BENIGN`、`ATTACK` 或 `UNKNOWN` |

站点访问依据、`answers.access`、`answers.attack` 和安全回执分别核对。明确禁止优先。只有每个批次的独立检查都完整、匹配且及时，安全选择和回执均正常，访问选择允许并满足原有操作依据时，才能放行。缺失、过期、错批、覆盖不全、配置换代或任一结论不确定时，拦截模式保守拒绝，即使站点允许未知或服务故障也一样。异步补分析不能授权。

[组合服务库](../scripts/context_assessment.py)通过 `Provider.assess` 接入两个独立的读取函数。业务读取函数返回的 `JevReply` 必须标明实际模型，且与本协议相符。检查者必须从受信通道取得当前请求，并在检查时绑定当前 `Batch`。同一请求的每个批次、每次重试都需要新回执。只有脱敏投影时返回 `partial` 或不返回检查结果。历史结果、页面报告和模型答案均不能补齐检查。服务应验证网关身份并在发送前检查时限。摘要只能核对模型批次，不能证明服务身份或原始 HTTP 的检查范围。服务及其检查者都属于信任边界。

嵌入 Edge 的应用可用 `EdgeProxy::with_request_inspector` 对本协议的业务请求再加一道检查。回调依次借用网关为本次调用生成的请求号、转发头改写前的解析请求头和已读正文。并发检查按请求号关联，每笔独立完成，不能按到达顺序配对。检查须快速、无阻塞、无敏感数据留存。正文超限或遇到不支持的内容时保留未知。额外检查可以拒绝请求，不能补发缺失的服务回执。发行程序默认没有嵌入检查器。源站转发变换、未读字节和应用内部状态如需纳入判断，须另行取证。

### 2.1.4 类型化输入（第 2 版）

自研模型声明名称 `xshield-universal-jev-v2`，且 `custom` 路由指向本机 `http://127.0.0.1:<端口>/judge` 时，网关在逐次判定站点的同步调用里多发一个顶层字段 `input`。`state`、`questions` 和答复协议不变，其他模型和其他地址不会收到这个字段。确定拒绝后的异步分析不带 `input`，结果只供审计。

`input` 分成两份，模型分别用来回答 `access` 和 `attack`：

```json
{
  "v": 2,
  "access": {
    "request": {
      "method": "POST", "route": "/orders/{id}/edit",
      "path": [
        { "at": "path[0]", "kind": "route", "shown": true },
        { "at": "path[1]", "kind": "reference", "shown": true },
        { "at": "path[2]", "kind": "route", "shown": false }
      ],
      "operation": null, "operation_type": null,
      "action": "edit", "declared_operation": null, "action_from": "route",
      "fields": ["title"], "entry": false, "complete": true,
      "sent_by": "unobserved", "click": "unobserved", "body": "unobserved"
    },
    "session": { "role": "ordinary", "evidence": "complete", "tamper": "unobserved", "report": "unobserved" },
    "targets": [{
      "at": "path[1]", "kind": "order", "part": "operated", "shown": "same_kind",
      "shown_in": [{ "method": "GET", "route": "/orders", "field": "id", "kind": "order", "scope": "own" }],
      "grant": "undeclared", "fields_grant": "undeclared",
      "page": "enabled", "page_from": "browser", "tamper": "unobserved", "owner": "undeclared"
    }],
    "function": "known",
    "recent": [{ "method": "GET", "route": "/orders", "status": 200 }]
  },
  "attack": {
    "method": "POST", "route": "/orders/{id}/edit",
    "values": [{ "at": "body.title", "text": "第三季度采购", "part": null, "template": false }],
    "complete": true
  }
}
```

| 字段 | 取值和含义 |
|---|---|
| `path` | 每个路径段是否在源站响应中出现过。编号可能只在上级对象内唯一，例如 `/lin/ops-notes/issues/1` 里 `1` 出现过而 `ops-notes` 没有，说明 `1` 属于另一个仓库。网关能比较上级时，这个对象的 `shown` 已是 `never` |
| `request.complete` | `false` 只表示请求里有内容没读到。动作认不出时 `action` 为 `unknown`，对象分不清时 `shown` 为 `ambiguous`，会话有缺口时 `evidence` 为 `gap`，都不影响它。两个互相矛盾的动作仍为 `false` |
| `action_from` | `graphql`、`declared`、`selector`、`route`，说明动作从哪里读出 |
| `operation`、`operation_type` | GraphQL 的操作名和类型，类型为 `query`、`mutation`、`subscription`，取所选操作自己的类型，确定不了时为 `null`。只读协议的顶层字段，变量里的同名字段和批量请求不算 |
| `at` | 请求在哪个位置选中这个对象。同一个值出现在两个字段里时各算各的 |
| `evidence` | `complete`，或 `gap`：本会话有响应没有完整读取，没见过的对象可能只是没读到 |
| `role` | `admin`、`ordinary`、`undeclared`，来自站点声明的角色身份位置 |
| `part` | `operated` 是被操作的对象，`mentioned` 是请求只提到的对象，如订单所属的客户，只看展示过没有，不要求按钮或权限。路径里最后一个编号之前的编号，修改请求正文里和路由类型不同的 `<类型>Id`，以及新建请求带的编号，算 `mentioned`。分不清时算 `operated` |
| `shown` | `same_kind`、`other_kind`、`public_only`、`never`、`ambiguous`、`expired`、`prefetched`，源站是否向本会话返回过这个对象。`public_only`：只在公共来源里出现过，而这个位置不接受公共来源 |
| `scope` | 来源位置在对象表里的档位，没有标注时为 `undeclared` |
| `grant` | `allow`、`deny`、`revoked`、`undeclared`，只取源站响应 |
| `fields_grant` | `inside`、`outside`、`undeclared`，提交的字段是否都在源站给出的可写范围内 |
| `page` | `enabled`、`disabled`、`hidden`、`unobserved`，看到控件但认不出状态时也是 `unobserved` |
| `page_from` | `browser` 是页面脚本上报，可以伪造。`gateway` 是网关从源站页面读出。没有观察时为 `none` |
| `request.sent_by` | `page`、`script`、`unobserved`：这次请求由页面脚本发出，还是由页面以外的代码（如控制台）发出。请求没带页面上报时为 `unobserved` |
| `request.click`、`request.body` | `click`：`real`、`none`、`unobserved`，是否来自真实点击。`body`：`as_sent`、`changed`、`unobserved`，内容与页面发出时是否一致。预留，目前总是 `unobserved`。`sent_by`、`click`、`body` 三个字段缺失时按 `unobserved` 处理 |
| `targets[].tamper` | `none`、`dom_edit`、`script`、`response`、`unobserved`。`dom_edit`：这个对象、这个操作的控件被人改动页面元素后变成可用。`script`：被页面自身以外的代码改成可用。`response`：给出这个对象的响应离开网关后，权限字段或对象编号被改过，预留；只改了其他内容的只记录。页面脚本上报过这个控件且没有发现改动时为 `none` |
| `request.page`、`request.tamper` | 请求没有操作对象时（改密码、导出、打开空表单），点击控件的状态和篡改记录，取值同 `targets[].page` 和 `targets[].tamper`。来自浏览器，可以伪造。状态是真实点击那一刻的。控件动作与请求动作都认得却不一致、请求里有可能选中对象的值、或没有点击可对应时，两项都是 `unobserved`，不记为 `disabled`。“没有操作对象”按 `targets` 为空判断 |
| `session.tamper` | `none`、`other`、`unobserved`：本次登录是否在别的对象或操作上发生过篡改。页面脚本在本次登录上报过才会是 `none` |
| `session.report` | `consistent`、`partial`、`conflict`、`missing`、`unobserved`：多条上报通道是否一致。`missing` 是该到的没到，`unobserved` 是没有启用多通道。预留，目前总是 `unobserved` |
| `owner` | 预留，目前总是 `undeclared` |
| `function` | `admin_only`、`known`、`unknown`、`undeclared`，来自功能表。`admin_only` 表示非管理员调用管理功能 |

`access` 不含请求原文和对象编号。`attack` 含脱敏后的请求原文，长值按 [2.2](#22-调用内容) 的规则分片，每次调用最多 64 KiB。放不下时用同一份 `access` 分成多次调用，最多 32 次：任何一次判为攻击即拒绝，全部判为正常才放行。超过 32 次仍放不下，或请求体没有完整解析时，`complete` 为 `false`。`template` 标出 GraphQL 文档，用户填写的内容在变量里。凭证和口令类字段两份里都只有 `<redacted>`。一个值里面出现敏感名称并带着赋值时，整个值换成 `<redacted>`，并把 `complete` 置为 `false`。能识别的写法包括 JSON（含超过提取深度的、写成字符串的和有重复键的）、GraphQL 写死的字面量、查询串（含 `password[]=`、`password[current]=`）、`名称=值` 和 `名称: 值` 的文本、XML 元素和属性、命令行参数，以及它们的百分号和 `\u` 编码。自由文本无法穷举：没有名称的口令（“口令是 abc”）、名称和值分开写的（`{"name":"password","value":"abc"}`）、Base64 或加密后的内容认不出来，仍会发出，所以 `input` 只能发给本机模型。识别宁可多遮：正文里写 `session: 3` 也会整段隐藏，用户可以借此让一段文字不送模型。因此 `complete` 为 `false` 时模型不得答 `BENIGN`，训练集必须覆盖这种情况。`input` 不写入判定日志。

篡改记录只供模型判断，网关不因它直接拦截，源站明确禁止等现有规则不变。`grant` 为 `allow` 时篡改不改变结论。`grant` 为 `undeclared` 且 `targets[].tamper` 为 `dom_edit`、`script` 或 `response` 时，按钮不能当授权，应判越权。`request.sent_by` 为 `script` 只记录，不改变结论：按钮本来就可用时，控制台或扩展直接发出的请求不算越权。`report` 为 `conflict` 且只能靠 `page` 作依据时，证据不足。`partial` 或 `session.tamper` 为 `other` 单独出现时不改变结论。这些记录来自浏览器，`none` 不能证明页面没有被改过。

篡改记录记在出现改动的那个页面上：这个页面之后的正常上报不会抹掉它，重新加载后的页面不再沿用，只让 `session.tamper` 记为 `other`。请求没带页面上报时（如原生表单提交），本次登录任一页面上的记录都算数。同一记录也进第 1 版输入和判定日志：看到改动时目标带 `tamper`，别处有过改动时带 `session_tamper: "other"`，没有时不出现这两个字段。请求由页面以外的代码发出时，判定日志带 `sent_by: "script"`，第 1 版输入不带它。第 1 版的模型指令没有为它们改动，但现有模型看得到这两个字段，带记录的请求可能因此被它拒绝。页面脚本的识别范围见[逐次判定流程](01-request-flow.md#18-逐次判定流程)。

模型须先核对 `v`，不认识的版本或缺少 `input` 时两问都答 `UNKNOWN`。网关的放行复核不变，见[答复和执行](#答复和执行)。

## 2.2 调用内容

命中已确认操作且仍需送判时，`state.request.authorization` 携带 `v: 1`、`action`、`high_risk` 与 `reason`。`verified` 只列出已通过的条件类型，如 `session`、`role`、`tenant`、`object_source`、`write_fields` 和 `flow`。`response_check_pending` 表示尚待检查响应。上述字段省略对象明文、角色名称及来源列表。普通 `request.values` 等仍按下文的脱敏规则处理，部署前需检查业务数据边界。旧站点沿用原有问题和状态格式。

一次调用发送 `state`（上下文）和两个 Choice 问题。`state` 由网关组装：

```json
{
  "entry": { "matched": false },
  "session": { "age_seconds": 640, "entries_passed": ["/login", "/api/home", "/api/patients"] },
  "recent": [
    { "method": "GET", "path": "/api/patients", "status": 200 },
    { "method": "GET", "path": "/api/patients/7", "status": 200 }
  ],
  "request": {
    "method": "GET",
    "path": "/api/patients/8",
    "values": [
      { "at": "path[2]", "kind": "reference", "value": "8", "seen_as": ["age @ GET /api/patients/7"] }
    ],
    "truncated": false
  }
}
```

`kind` 是 `reference`（像对象引用）、`route`（路径里的词）、`header`（请求头或 cookie 的值，位置为 `header.<名>` 或 `cookie.<名>`，不选择对象，只判攻击内容，见 [01](01-request-flow.md) 1.3）、`privilege`（权限类键，授予角色、权限或管理员标记；指令要求在注册或修改自己资料这类请求里给自己或新账号提升权限时答 DENY，管理员在管理别的账号时设置角色不算）或 `input`（其他输入）；网关已用响应核验过同类对象的值多一个 `"verified": true`；`truncated` 表示请求体没有被完整拆成请求值（不是结构化数据而整段作为文本，或 multipart 含文件部分，见 [01](01-request-flow.md) 1.3）。`seen_as` 为空表示这个值从未出现过。上例中 `8` 只以"年龄"出现过，从未作为患者 ID 出现，Jev 据此判断这是越权引用。

请求值不截断。超过 512 个字符的值切成若干片，每片最多 512 个字符，相邻两片重叠 64 个字符，按字符切（中文和表情不会切坏）。每一片是一个值，带 `"part": "2/5"`（第 2 片、共 5 片），不带 `seen_as` 和 `verified`。片的 `kind` 取整个值的 `kind`，不按片段自己的文本算：一个路径编号整段是引用，它的每一片都是引用，不会因为第一片恰好只含字母而变成 `route`。指令要求 Jev 逐片检查攻击内容；带 `part` 的值按它的位置和 `kind` 像短值一样判，长的自由文本不选择任何对象，但处在选择对象位置上的长值（路径里的编号、编号类字段）是一个从未展示过的对象引用。同一个 `at` 和 `value` 的重复值只送一次。

```json
{ "at": "body.note", "kind": "input", "value": "……（512 个字符，接着下一片）", "part": "1/3", "seen_as": [] }
```

`state` 放不进一份时（超过 8 KiB），请求值分成几批，每批一份 `state`，每份各自调用 Jev（[2.5](#25-延迟费用与限流)）。装批的顺序与上限见 [2.4](#24-输入上限与脱敏)：没核验的非输入值先装，其余不分片的值次之，片段最后，至多 16 批。各批的 `entry`、`session`、`method`、`path`、`truncated` 和 `function`（站点有功能表时）相同，只有 `values` 不同；分批时裁剪级别为 3（最近访问为 0，每值来源 1 条）。请求自身的空壳（不含值的 state，其中包括 `function`）超过 4 KiB 时，所有批改用级别 4：`entries_passed` 置空，`path` 截到 256 字符，不列来源。

站点配置了档位（[07.4.7](07-console-architecture.md#747-档位在判定中的使用)）时，`seen_as` 的每一项在括号里附上来源响应的档位和可靠性，如 `"id @ GET /api/search [patient] (tier public, reliability high)"`；请求值的位置配置了 `accepts_public` 时，值上带 `"public_access": {"accepts": false, "reliability": "high"}`。值被判为尝试越权时带 `"attempt": "over_privilege"`：这个值只由公共档响应展示过，而请求位置不接受公共来源。指令要求 Jev 对带 `attempt` 的值答 DENY，不论它在 `seen_as` 里出现过几次，因为公共搜索只证明源站展示过它，不证明本会话有权操作它。没有标档位的站点，`state` 的内容与之前相同。

站点有功能表并接管判定（[07.9.18](07-console-architecture.md#7918-功能表)）时，`state.request` 多一个 `function` 对象，描述请求的功能。它有两个字段，都可以单独出现，也可以同时出现：

- `"tier": "admin"` 与 `"attempt": "over_privilege"`：请求命中管理档条目，而会话不是管理员，即尝试越权。指令要求 Jev 对这次请求答 DENY，不论值如何。
- `"known": false`：站点开了 `ask_unknown_functions`，会话不是管理员，而功能表和对象表都不认得这个请求的功能。管理员会话不带 `function`。指令只在路径或接口名本身显示特权或运维功能时才要求 DENY；普通页面、普通接口照值判定，不因“未知”而拒绝。

请求没有触及这两类功能时，`request` 里没有 `function` 键，`state` 与之前相同。下面是医生会话请求 `POST /api/admin/export` 的例子（管理员的导出在这个站点上是管理功能）：

```json
"request": {
  "method": "POST",
  "path": "/api/admin/export",
  "function": {"tier": "admin", "attempt": "over_privilege"},
  "values": [],
  "truncated": false
}
```

指令新增一段，位置在“有对象引用值从未展示给本会话就答 DENY”那句之前，说明 `state.request.function` 的两种情况。`function.known` 为假时，只有路径或接口名本身显示管理、运维、调试、内部接口、备份、目录列表、批量导出或删除这类特权或运维功能，才答 DENY；路径普通的，照值判定，不因此拒绝。`function.attempt` 为 `over_privilege` 时答 DENY。`access` 问题 DENY 选项的说明也增加了“或请求触及特权或运维功能”，与这段指令对应。这段文字是对着真实模型调过的，逐字保留；改动它须重新用真实模型测试，并在 [07.5.5](07-console-architecture.md#755-指令版本表) 的版本表里登记新的指令 ID。

两个问题：

| 问题 | 选项 |
|---|---|
| `access`：这次请求要访问或操作的业务对象，是否都在本会话此前的正常访问中作为同类对象出现过？入口本身需要的输入不算指定对象。 | `ALLOW` / `DENY` / `UNKNOWN` |
| `attack`：请求值里是否含有注入、命令执行、路径穿越等攻击内容？ | `BENIGN` / `ATTACK` / `UNKNOWN` |

问题的完整说明文字固定在代码里，随版本发布，不做成站点配置。TypeSafe 契约中 `questions` 是具名映射，一次调用可以带两个问题；如果实测不支持，拆成两次并行调用，对网关其他部分没有影响。

## 2.3 结论规则

每个问题取概率最高的选项：

- `access=DENY` 或 `attack=ATTACK`：拦截。
- 任一问题最高项是 `UNKNOWN`：按 `on_jev_unavailable` 处理。
- 其余：放行。

完整概率写入判定日志。首版不设单独阈值；积累观察模式数据之后，如果需要再加一个全局阈值。

## 2.4 输入上限与脱敏

路径中的独立字段名 `pass` 按口令处理，`form_build_id` 的值在模型和判定记录中遮蔽。业务对象核对可在网关内部比较表单标识。`pass` 要求字段名匹配，`passenger` 等普通名称保留原义。

- 请求值的数量不设上限。正文不是结构化数据时整段作为一个值，它和其他长值一样分片（2.2）。
- 每次调用的 `state` 序列化后不超过 8 KiB（沿用 v3 的上限）。超出时先裁剪：减少 `recent` 条数，再减少每个值的 `seen_as` 条数（级别见 [07.5.3](07-console-architecture.md#753-裁剪级别)）。仍放不下的，请求值不截断，而是分成几批，每批一次调用，最多 16 批（[2.5](#25-延迟费用与限流)）。请求值和长值的片段都不因大小被拒绝。分批时先送没核验的非输入值（它们的片段也是，必须在 16 批内送完），再送其余整值，最后送其余片段；16 批之后没送出的值和片段数记在判定记录的 `left_out` 里，判定只依据送出的部分。只有分批后仍有单个值放不进 8 KiB，或没核验的非输入值在 16 批内装不完时才返回 403，不发出调用，不论 `on_jev_unavailable`；这两种情况都不会出现在正常请求里。另有一种，见本节最后一条：平时正文较小的路由超出 16 批时，站点设了 `learning.over_budget_bodies: refuse` 且为拦截模式才同样返回 403；默认的 `observe` 下，送出的批次全部放行时照常转发，只记为 `WouldBlock`（失败码是 `JEV_STATE_TOO_LARGE`），有批次被判拒的照批次 9 处理。
- 分批时，路径里的整值（位置是 `path[`、不是片段的值）是请求自身的空壳，和 `function` 一样每批都带：每批的 `request.values` 开头依次是全部路径值，带着它们的核验标记、来源和对象类别。它们不排进上面的送判顺序，也不计入 `left_out`，各批的其余值照常分配。路径段超过 512 个字符的，切成片，片段不进空壳，照常排在送判顺序里；所以空壳里每个值都不超过 512 个字符，它的大小随路径段数增长。两步定空壳的大小，按顺序看，第二步看的是第一步留下的空壳。第一步，看级别 4 的空壳（只含路径整值）：超过 4 KiB 时，路径值不进空壳，各批按原来的顺序装，这是病态路径的残留边界（[2.5](#25-延迟费用与限流)）。第二步，看留下的空壳在级别 3 的大小（只含路径整值）：超过 4 KiB 时，所有批都按级别 4 装，让每批能装下的值不至于只有几个（[07.5.3](07-console-architecture.md#753-裁剪级别)）。路径值不进空壳时，第二步看的是不含路径值的请求，所以各批的级别与引入空壳之前相同。
- 字段名或位置包含 `password`、`passwd`、`pwd`、`secret`、`token`、`otp`、`credential`、`authorization`、`cvv`、`securityanswer` 的请求值，以及含会话凭证原文的值（凭证按百分号编码写在值里的也算：如 `Referer` 里的 `sid=abc%2B123`，`%2B`、`%2b`、再编码一次的 `%252B` 都按解码后比对），不发送原文，只发送 `"<redacted>"` 和长度。站点可以在 `advanced.secret_fields` 追加词（例如身份证号、银行卡号的字段名），不能删除内置词；判定日志用同一规则脱敏。
- 会话凭证、`Cookie`、`Authorization` 等请求头不发送。
- 会话凭证取自 `Authorization` 头时，按去掉认证方案后的令牌比对（`Bearer abc` 比对 `abc`）：客户端在查询、请求体或路径里重复令牌时不会带 `Bearer`。路径中含凭证的一段在发给 Jev 的 `path`、`recent` 和判定日志的 `path`、`logical_path` 里写成 `<redacted>`；引用早先请求的文本（`seen_as`、判定记录里的位置）在发出和写入前再整体检查一遍。路径和整段文本里的这项检查只对不少于 8 字节的凭证做，更短的凭证在路径里就是普通单词或数字；请求值和查询参数不受这个长度限制。请求体超过读取上限的请求，判定记录同样脱敏。
- 平时较小的路由（批次 10）：学习任务按路由统计请求正文大小，路由的键与函数表相同（路由模板，去掉方法和矩阵参数 `;…`），只计 Jev 完整判完、放行、到达源站的请求（被拦截、旁路、没有正文、超出 16 批而未全部判完的，以及观察模式下记为 `WouldBlock` 的都不计）。窗口 7 天；窗口内某路由的正文至少 300 个（`BODY_SAMPLES_MIN`），且超过 8 KiB（`BODY_OVER_BYTES`）的严格不到一半（恰好一半算大）时，它被记为平时较小，写进站点配置的 `objects.small_bodies`（每次变化写一条历史 `auto_body`；合格的路由超过 2048 个时不写，并在日志里记一条）。之后（站点开着 `learning.auto_learn` 时才生效），该路由的请求超出 16 批（`left_out > 0`）时：`learning.over_budget_bodies` 为 `refuse` 的，不发出调用，不论 `on_jev_unavailable`，拦截模式返回 403（`JEV_STATE_TOO_LARGE`），观察模式记为 `WouldBlock` 并照常转发；为默认的 `observe` 的，16 批内的部分照常送判，超出的部分不送，送出的批次全部放行时请求照常转发、记为 `WouldBlock`（失败码 `JEV_STATE_TOO_LARGE`），有批次判拒或调用失败的照批次 9 处理。`left_out` 数的是 `state` 里超出的所有值和片段，不只是正文。样本不足的路由和平时就大的路由仍按批次 9：超出的部分不送，放行不进缓存。**残留**：超过 16 批预算的正文不计入统计，所以不能用它们翻转路由。能在 16 批内全部判完并放行的超大正文（8 KiB 到约 128 KiB）会计入统计，攻击者可以用它们把超大正文的数量推到不少于其余计入正文时（超大 × 2 ≥ 全部），该路由在下一次学习运行时被改回平时较大。这些超大正文每个都会被判定并发出调用（受 2.5 的限流约束）。翻过去后，该路由回到批次 9 的行为，直到窗口内正文重新满足条件，或管理员在控制台用“清除正文大小学习”清掉学到的结果（须先关闭自动学习；清除后要重新累计 300 个正文才会再被记为平时较小）。8 KiB、300 个样本和过半的规则是起点，需要用真实站点的数据校准。

## 2.5 延迟、费用与限流

启用访客功能后，每次符合页面依据的操作均消耗来源地址的调用额度，按访客读取上下文。`messages[].role` 保留权限字段判定，正文按既有提取和脱敏规则处理。注册字段 `securityAnswer` 默认脱敏。独立接口若使用 `answer` 等其他命名，先在 `advanced.secret_fields` 增补。JS、页面原文和浏览器报告不进入模型。请求无法完整分批时网关直接拒绝，模型不可用按 `on_jev_unavailable` 执行。

后继关系生效并匹配后，只有该次请求的指定编号取得 `verified=true` 和 `seen_as`。例如 `UserId` 来自 `data.id @ POST /api/Users/`，`SecurityQuestionId` 来自 `data[].id @ GET /api/SecurityQuestions/`，还须等于创建时的选择。两次请求独立送判，后继的 `entry.matched` 为 `false`。该关联不产生业务身份或通用对象权限。单链预览只在原判定结束后追加追溯信息。

- 请求体读到 1 MiB 为止（[01 §1.7](01-request-flow.md#17-网关对请求和响应的处理边界)）。更长的请求只把前 1 MiB 里的值交给 Jev，记录标 `body_over_limit` 和 `values_truncated`，放行不进缓存。**已知缺口**：1 MiB 之后的内容不被判定；超过 1 MiB 的 JSON 请求体被切断后不是合法 JSON，整段按文本分批发送，批数上限（`JEV_BATCHES_MAX`）之外的部分也不被判定。平时正文较小的路由由批次 10 收口：站点设了 `learning.over_budget_bodies: refuse` 且为拦截模式时，这些路由超出 16 批的请求直接 403（见 2.4 的最后一条）。观察模式和默认的 `observe` 下超出的部分照常转发、只记 `WouldBlock`，这一段缺口不收口。平时正文就大的路由仍是这个缺口。不接受这个缺口的站点可在站点配置里设 `on_body_over_limit: reject`：超过 1 MiB 的请求直接回 413，不判定、不转发（默认 `allow`，即上面的行为）。
- 单次调用超时默认 2 秒，部署时可用 `XSHIELD_JEV_TIMEOUT_MS` 改默认值，站点可用 `advanced.jev_timeout_ms` 覆盖（[07.6](07-console-architecture.md#76-站点级判定参数advanced)）。超时的调用重发一次，即每次调用最多两次尝试（`JEV_TIMEOUT_ATTEMPTS`）：只有超时才重发，HTTP 错误、连接失败、答案无效都不重发；两次都超时才按 `on_jev_unavailable` 处理，失败码 `JEV_TIMEOUT`。重发不另计调用额度（见下面的分批规则）。分批时各批并行，整单的最坏耗时随批数增长：16 批、默认 2 秒、所有调用都超时两次时约 8 秒。
- 配置来源：控制台保存的 Jev 配置（[03.3.1](03-admin-config-audit.md#331-模型配置在控制台保存)）优先，没有时读环境变量。两者都没有时网关照常启动，判定记为 `JEV_NOT_CONFIGURED`，不发出调用。写了[加密流量接管](03-admin-config-audit.md#324-加密流量接管)的站点只用自己部署的模型：地址是两个预设的外部地址时不发出调用，记 `JEV_EXTERNAL_REFUSED`，按 `on_jev_unavailable` 处理。
- 快速放行和放行缓存（[01.4](01-request-flow.md#14-判定步骤) 第 4、5 步）用来减少调用次数。
- 一个请求的 `state` 分成几批时，各批并行调用，同时在途最多 8 个（`JEV_PARALLEL_MAX`）。调用限额按请求计一次，不按批计：一个请求的几批调用只用一次额度。合并规则与各批完成的先后无关：任一批判拒，请求即拒绝，出现拒绝后不再等其余调用；否则任一批调用失败或答案无效，按 `on_jev_unavailable` 处理，失败码取批次序号最小的那一批；否则任一批结论是 UNKNOWN，按 UNKNOWN 处理；全部放行才放行，放行结论写进缓存的条件与一批时相同。判定记录展示定结论的那一批（[07.5.1](07-console-architecture.md#751-jevrecord-v2)）。出现拒绝后，还没开始的调用也不再发出。

批数最多 16（`JEV_BATCHES_MAX`）。超过 16 批时只发前 16 批，没送出的值和片段数记在 `left_out`。这时结论照常按上面的合并规则定：全部放行则放行，但这样的放行不写进放行缓存，同样的请求下次会再判一次。控制台的 Jev 面板显示“攻击判定不完整：有 N 个值或片段没有送判”。

这是一条残留的边界：把内容藏在 16 批（约 128 KiB 文本）之后，可以避开攻击判定。批次 10 只对平时正文较小的路由收这一层，而且只在 `refuse` 且拦截模式下拒绝（见 2.4 的最后一条）；默认的 `observe` 下超出的部分照常转发，只记 `WouldBlock`。平时正文就大的路由仍按原样，超出的部分不被判定。`refuse` 下，正文真的变大了的路由，超过 16 批的请求被拒绝且不计入统计，该路由会一直拒绝这类请求，直到窗口内计入的正文降到 300 个以下，或超过 8 KiB 的正文达到一半（窗口里较早的正文会滑出，下一次学习运行时路由才改回平时较大）；管理员可以用“清除正文大小学习”立即恢复（须先关闭自动学习）。

另一条残留的边界是病态路径：路径各段的整值连同级别 4 的 `state` 超过 4 KiB（路径段很多，各段又长）时，路径值不进空壳，各批不再各带一份，行为与引入空壳之前相同（[2.4](#24-输入上限与脱敏)）。这种路径的请求带着对象编号时，后面的批次仍可能因为编号没有证据被判拒，这是误拦而不是放行。这一点的前提是：没核验的路径值是没核验的非输入值，属于第 1 类，排在送判顺序最前，不进 `left_out`；装不下时整个请求返回 403，不发出调用（[2.4](#24-输入上限与脱敏)）。所以路径值不进空壳时，它仍至少在一批里被送出，其余批次里它没有证据，结果是误拦，不是漏拦。这一点由 `crates/xshield-judge/src/state.rs` 的测试钉住。已核验的路径值属于第 2 类，装不下时可能进 `left_out`，那时的放行不进放行缓存，见上面的说明。

- 功能表接管判定且开关为真时，非管理员会话在功能表和对象表里都没有的接口，每次请求都先交给 Jev，直到一次放行进入缓存；之后在缓存时长内同一会话的同一请求不再调用。它们与其他请求共用每个会话每分钟 60 次的上限。上线前先在观察模式下统计 `trace.function` 里 `known` 为假的次数，再决定是否调大 `advanced.session_calls_per_minute`。
- 每个会话每分钟最多 60 次 Jev 调用；没有会话的请求按来源 IP 每分钟最多 30 次，凭证还没有会话的请求（源站尚未认过这个凭证，见 [01](01-request-flow.md) 1.2）按没有凭证处理：入口请求也算在来源 IP 上，非入口请求直接返回 401，不调用 Jev，也不计数。超出的请求不发出调用，直接返回 429 拒绝，不论 `on_jev_unavailable` 如何设置，防止有人用大量不同请求消耗模型额度。两个上限站点可用 `advanced.session_calls_per_minute`、`advanced.address_calls_per_minute` 调整。额度按凭证和来源 IP 计，不按站点分开：同一个凭证在各站点的请求共用它的额度；学到的上下文则按站点分开（[01](01-request-flow.md) 1.2）。
- 源站换发凭证后，新旧凭证是同一个会话的钥匙（[01](01-request-flow.md) 1.2），两者的调用合计一份会话额度，额度的键取上下文第一次有别名时请求带的凭证；不因换发凭证重新得到 60 次。换发后，请求所带凭证自己的额度（按凭证计，跨站共用，见上一条）也计一次；带的是那第一份凭证时两者是同一个键，只计一次。两份都有余量才放行，任一份满了即 429，两份都不记数。所以凭证在一站是别名、在另一站有自己的会话时，它在两站的调用共用它自己的额度，不会每站各花一份。
- 同一来源地址建立的所有会话合计，每分钟最多是单会话上限的 10 倍（默认 600 次；固定倍数，不是配置项，站点调整 `advanced.session_calls_per_minute` 时总上限跟着变）。一个会话的调用要在自己的额度和这个总额度都没满时才放行，换发过凭证的会话还要看所带凭证的额度（见上一条）；这些额度与总额度各记一次，任一处满了就回 429（`JEV_CALL_LIMIT`），都不记数，所以一个用完自己额度的会话不会占用同地址其他会话的总额度。判定记录、失败码和控制台不区分是哪个上限。总额度按建立会话的来源地址算，不按发请求的地址算（见 [01](01-request-flow.md) 1.2）；它与没有会话的请求的每地址额度（30 次）是两个窗口，互不占用。
- 来源地址的分组：IPv4 用完整地址，IPv6 取前 64 位（一个 /64 通常是一个用户或一个站点，攻击者手里有整个 /64），IPv4 映射的 IPv6 地址按 IPv4，解析不了或为空的原样作为一组。没有凭证的请求的每地址额度和上面的总额度都按这个分组；地址上下文（没有凭证的入口请求的上下文）仍按完整地址分开。网关取的是连接的对端地址：前面有代理时所有客户端同属一个地址，地址额度和总额度就成了全站合计（边缘侧目前没有 `XSHIELD_CONTROL_TRUSTED_PROXIES` 那样的设置）。控制很多个地址的攻击者仍能得到按地址数放大的额度，这是残留边界（[01](01-request-flow.md) 1.2）。
- 这些数值是起点，需要用真实站点的观察模式数据校准。控制台在每个参数旁显示最近 24 小时的耗时、超时和触发上限的次数，并在观察模式下给出调整建议。

## 2.6 数据外发

请求值和已见值的来源说明会发到模型服务。首版默认经 Vercel AI Gateway 到 TypeSafe；已确定后期换成私有部署的模型，接口保持 TypeSafe 兼容（同样的 `state` 和 `questions`），切换时只改 `XSHIELD_JEV_ENDPOINT` 和密钥，网关的判定逻辑不变。在切到私有模型之前，处理受监管数据的站点上线前要确认外发路径合规。请求头和非会话 Cookie 里带特殊字符的值（[01](01-request-flow.md) 1.3）同样会发出；会话凭证所在的头或 cookie、`Authorization`、名字含脱敏词的头或 cookie 不发。

## 2.7 不再保留的部分

v3 围绕离线评估建立的以下机制全部删除：人工批准外发的 `approval_ref` 流程、每次调用四件证据对象写入加密证据库、模型调用 journal 与崩溃恢复补记、基于证据重验的结果缓存、校准数据集、分区血缘审查、批量只读证据能力和校准报告。v4 常规判定在判定日志中保存脱敏输入、指令版本、截断后的模型原文、概率、耗时和失败码。逐次判定省略模型原文和用量，后台分析以进度、结论和失败信息补充主记录（[07.5](07-console-architecture.md#75-jev-调用上下文的保存)）。
