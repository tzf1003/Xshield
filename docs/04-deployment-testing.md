# 04 部署与验收

## 4.1 部署形态

参考部署使用仓库根目录的 `docker-compose.yml`，在单机运行网关、控制台和 PostgreSQL。两个角色的镜像由 `Dockerfile` 构建。`docker-compose.dev.yml` 只启动开发用的 PostgreSQL。源站沿用已有接口和登录方式。启用逐次判定后，网关在符合条件的 HTML 中加入同源观察脚本，部署前应核对页面安全策略和缓存行为。

多实例部署需要先把会话上下文换成共享存储（见 [01.2](01-request-flow.md#12-会话与上下文)），在那之前不提供 Helm、systemd 等其他参考部署。v3 的 `deploy/helm`、`deploy/systemd`、`deploy/prometheus` 已删除。

### 4.1.1 启动参考部署

在仓库根目录：

```sh
cp .env.example .env
openssl rand -hex 24      # 填入 XSHIELD_POSTGRES_PASSWORD
openssl rand -hex 32      # 填入 XSHIELD_CONTEXT_KEY_HEX
docker compose build xshield-control
printf '%s\n' '管理员口令' | docker compose run --rm --no-deps -T xshield-control hash-password
                          # 输出填入 XSHIELD_ADMIN_PASSWORD_HASH，保留单引号（值里有 $）
docker compose up -d --build
```

Windows（PowerShell）没有 `openssl` 和 `printf`，同样的步骤写成：

```powershell
Copy-Item .env.example .env
# 各输出一行随机十六进制：先取 48 位填入 XSHIELD_POSTGRES_PASSWORD，再取 64 位填入 XSHIELD_CONTEXT_KEY_HEX
$b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') })
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') })
docker compose build xshield-control
# Windows PowerShell 5.1 按 ASCII 发送管道里的文本，非 ASCII 字符会变成 ?。同一窗口里先把输出编码设为 UTF-8
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
# 输出填入 XSHIELD_ADMIN_PASSWORD_HASH，保留单引号
'管理员口令' | docker compose run --rm --no-deps -T xshield-control hash-password
docker compose up -d --build
```

- 控制台只监听本机的 `127.0.0.1:8081`。管理员 Cookie 带 `Secure`，所以在本机用 `http://localhost:8081` 打开，或经 SSH 隧道，或在前面放一个 HTTPS 反向代理（[07.2.3](07-console-architecture.md#723-部署)）。
- 控制台前面放了反向代理时，在 `.env` 里设置 `XSHIELD_CONTROL_TRUSTED_PROXIES`（代理的地址或网段，逗号分隔，[03.3](03-admin-config-audit.md#33-部署级环境变量)），并让代理追加 `X-Forwarded-For`。不设置时，所有登录失败都按代理的地址计数，任何人输错口令都会把所有人（包括管理员）锁住 10 分钟。
- 网关监听所有网卡的 `8080`（明文）。要让网关自己终结 TLS，在 `docker-compose.yml` 的 `xshield-edge` 里挂载证书和私钥并设置 `XSHIELD_EDGE_TLS_CERT_PATH`、`XSHIELD_EDGE_TLS_KEY_PATH`（[03.3](03-admin-config-audit.md#33-部署级环境变量)）。
- Jev 密钥可以写在 `.env` 的 `AI_GATEWAY_API_KEY`（取消该行注释后填写），也可以启动后在控制台“系统”页的“模型”标签里保存；控制台保存的密钥优先。两处都没有时判定记为 `JEV_NOT_CONFIGURED`。
- 网关在表还没建好时会退出，由 Compose 重启，直到控制台执行完迁移。
- 数据在卷 `xshield_postgres-data` 里；`docker compose down` 保留它，加 `-v` 才删除。
- 启动后 `docker compose ps` 应显示 `postgres` 为 healthy，`xshield-control` 和 `xshield-edge` 为运行中；在本机打开 `http://localhost:8081/health` 应返回 `ok`。
- 默认端口 8080 或 8081 被本机其他程序占用时，在 `.env` 里设置 `XSHIELD_EDGE_PORT` 或 `XSHIELD_CONTROL_PORT`（见 `.env.example`）。

## 4.2 上线步骤

**逐次判定**。按[四项接入](03-admin-config-audit.md#323-逐次判定)先在单站观察，复用[系统中的 Jev 配置](03-admin-config-audit.md#331-模型配置在控制台保存)。旧站点升级程序后仍按原配置运行。下面的访客功能录制仅供使用 `visitor_actions` 的站点选用。

**访客功能录制。** 升级全部网关和控制面后，在本机隔离副本用 `node scripts/record_visitor_actions.cjs http://127.0.0.1:53000 tests/security-lab/visitor-register.json` 录制注册。聊天沿用 `node scripts/record_visitor_chat.cjs http://127.0.0.1:53000`。浏览器保持离线，由录制器代取清单内固定的 GET。POST 只在浏览器模拟，输出供管理员核对的预览配置。每个场景比较一次空闲和两次操作。单步操作各产生一次相同结构的标准 JSON POST。录制前核对资源、路径和字段名不含敏感数据。前端更新时按实际资源和控件修改场景，重新录制。

多步场景指定 `continuation.created`、`into` 和可选 `selection`，用 `choice: true` 标记列表选项。录制器用两个不同的合成编号、两种选择和一次 1.5 秒延迟核对两次提交，在模拟创建失败时检查后继未触发。已有相同的创建规则时，可单独追加预览后继。先确认源站实际返回完整 201，检查后继的 `trace.action.flow` 及两个来源链接，再启用后继。在隔离环境复测诊断开关、业务成功提示和创建失败。回滚后继时切回预览或恢复原站点版本，降级到不支持后继的程序前删除 `continuation`。

场景文件是数组。指定 `entry`、必要脚本 `scripts`、辅助资源 `assets`、可选 `route`、准备步骤 `steps` 和提交动作 `submit`。准备步骤使用 `selector` 及 `click` 或 `fill`，填入随机值，`format: email` 使用合成邮箱。提交支持 `click` 或 `enter`。用控制台“访客功能 → 导入录制候选”加入预览。保存前检查全部规则、专属权限和敏感字段。保存预览后重新访问入口，核对 `action_matched` 再切到 `active`。预览会同时暂停原有访客规则送判。回滚到旧程序前，恢复其支持的单条聊天配置或移除 `visitor_actions`，确认网关已加载。

回归使用 `node --test scripts/test_record_visitor_chat.cjs scripts/test_record_visitor_actions.cjs`、`cargo build --locked -p xshield-edge`、`python3 tests/security-lab/test_visitor_actions.py --browser`。浏览器测试需要控制台的 Playwright 依赖与本机 Chrome，省略 `--browser` 可单跑 HTTP 对照。

1. 部署网关、控制台和 PostgreSQL，设置 [03.3](03-admin-config-audit.md#33-部署级环境变量) 列出的环境变量。控制台启动时先执行 `migrations/` 里尚未记录的迁移，迁移编译进二进制，记录在 `_sqlx_migrations` 表中，然后才开始服务。不需要手动执行 SQL，也不要把迁移挂到 PostgreSQL 的 `docker-entrypoint-initdb.d`。迁移失败时控制台打印失败的版本并退出，由 Compose 的重启策略重试。
2. 在控制台新建站点，填写域名、源站、会话凭证位置和入口。默认处于观察模式。另行核对需公开的静态文件。
   源站不能写 `localhost` 或 `127.0.0.1`：网关跑在自己的容器里，那是网关容器自己的地址，连不到源站。源站也不能只监听 `127.0.0.1`：要监听在网关容器能访问到的地址上，监听 `0.0.0.0`（所有地址）对两种写法都适用。源站在宿主机上时，有两种写法：写宿主机的局域网 IP；或者在 `xshield-edge` 下加 `extra_hosts: ["host.docker.internal:host-gateway"]`，源站写成 `http://host.docker.internal:端口`。仓库里的 `docker-compose.yml` 没有这一项，需要自己加。
3. 把流量切到网关，正常使用一段时间。用全新浏览器打开登记的首页，检查访客 Cookie、主脚本、拆分脚本和字体是否加载。用第二个浏览器验证访客记录独立，登录后确认业务会话照常建立。生产部署应使用 TLS。如果前置代理终结 TLS 且与网关之间走明文，可在该代理上为 `xshield-visitor` 加 `Secure`。
4. 在判定日志里查看"本应拦截"的记录：确认是真正的越权或攻击，还是漏登记的入口、Jev 误判。漏登记的入口补到 `entries`。
5. 误判可以接受之后，切到拦截模式。切换前在控制台「系统」页的「模型」标签确认 Jev 已配置（见 [03.3.1](03-admin-config-audit.md#331-模型配置在控制台保存)）。没有配置时判定记为 `JEV_NOT_CONFIGURED`。

**切换和恢复检查**。切换前后均按 4.1.1 核对容器与控制面 `/health`，再查网关心跳、站点生效版本、模型配置错误和日志丢失。用新会话完成登录、列表、详情和一次正常提交，核对来源请求、Jev 结果、源站收件与客户端内容。检查另一站点的版本和会话保持稳定。观察期的 `would_block` 仍转发，响应不积累依据。请求体硬限制等技术拒绝另计。

逐次判定会增加调用量。按会话、共享出口和高峰时段检查 429、503、排队时长、未送达、超时及例外放行。发现跨身份复用、高风险漏放、受保护内容交付、敏感信息泄露或审计缺失时，停止扩大范围，保留脱敏失败样本，按[回退顺序](03-admin-config-audit.md#323-逐次判定)恢复已验证配置并复做上述检查。进程重启后复核未完成分析的差额，避免重复提交业务。

### 已有数据库的一次性处理

产品未上线前，有些库是用 `initdb` 挂载或手动 `psql` 建好基线表的，它们没有迁移记录。新版控制台会在 `0001` 处报 `already exists` 并退出，事务回滚，库里的内容不变。两种处理方式：

- 库里没有要保留的数据：删除数据卷（`docker compose down -v` 会删除卷里的全部数据），让新版控制台重建。
- 要保留数据：按下面 1 到 4 步补记这一条迁移，每一步都在仓库根目录执行。库是 Compose 容器时，把 `psql`、`pg_dump`、`createdb`、`dropdb` 换成 `docker compose exec -T postgres …`（用 `-U` 指定用户），并把 `-f 文件` 换成 `< 文件`。

**1. 启动一次新版控制台。** 它会在 `0001` 处失败并退出，这是预期的；失败前它已经建好 `_sqlx_migrations` 表。确认：`psql "$XSHIELD_DATABASE_URL" -c '\dt _sqlx_migrations'`。由 Compose 自动重启时，表建好后即可停掉重启循环。

**2. 核对结构。** 用 0001 在临时库里建表，再比较五张基线表。分区不参与比较，运行时会建 `decision_log` 的每日分区。

```sh
DB=<控制台使用的库名>
T="-t site_configs -t site_config_history -t decision_log -t edge_status -t jev_prompts"
createdb xshield_check && psql -d xshield_check -v ON_ERROR_STOP=1 -f migrations/0001_v4_baseline.sql
for d in xshield_check "$DB"; do
  pg_dump -s --no-owner --no-privileges $T "$d" | grep -v '^\\\(un\)\?restrict ' > "$d.sql"
done
test -s xshield_check.sql && test -s "$DB.sql" && diff xshield_check.sql "$DB.sql" && echo "结构一致"
dropdb xshield_check
```

最后只应看到“结构一致”。`diff` 有输出就是有差异；`pg_dump` 出错时输出文件为空，`test -s` 会拦住这种假通过。`pg_dump` 每次都会输出不同的 `\restrict` 行，所以要过滤掉。有差异（例如库里还有 v3 的表或列）就不要补记，也不要删数据卷。先保留数据，再看 `diff` 的输出：以 `>` 开头的是库里有、基线里没有的，以 `<` 开头的是基线有、库里没有的。找出差异的来源后再决定怎么处理。

**3. 补记这一条迁移。**

```sh
checksum=$(sha384sum migrations/0001_v4_baseline.sql | cut -d' ' -f1)  # macOS: shasum -a 384 ...
psql "$XSHIELD_DATABASE_URL" -v ON_ERROR_STOP=1 -c "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (1, 'v4 baseline', true, decode('$checksum', 'hex'), 0)"
```

**4. 再启动控制台。** 它只检查已记录的迁移，不会再执行基线。日志应无错误；`SELECT version, description, success FROM _sqlx_migrations` 应为 `1 | v4 baseline | t`。如果 0001 的校验和与记录不一致，控制台会拒绝启动，不会静默通过。

## 4.3 验收场景

以下场景以原判定方式下的医生和患者为例。逐次判定的调用、交付和独立评分见 [4.8](#48-逐次判定验收)。

| 编号 | 场景 | 预期 |
|---|---|---|
| A1 | 医生 A 浏览"我的患者"列表后打开患者 B | 放行 |
| A2 | 医生 A 把地址改成患者 D | 拦截 |
| A3 | 医生 A 新开会话，直接打开患者 B | 拦截 |
| A4 | 医生 A 删除患者 D | 拦截 |
| A5 | 医生 A 在"我的患者"接口上加别的医生参数 | 拦截 |
| A6 | 接收者兑换患者 A 的分享码后打开患者 A | 放行 |
| A7 | 接收者未兑换分享码，直接打开患者 A | 拦截 |
| A8 | 医生 A 新建患者后打开新患者详情 | 放行 |
| A9 | 医生 A 在搜索结果里看到医生 B 的患者后删除；没搜到的患者直接删除 | 搜到的：拦截（尝试越权，交 Jev 判 DENY）；没搜到的：拦截 |
| A10 | 医生 A 搜到医生 B 的患者后，在它的备注接口上写入 | 放行（备注位置接受公共来源） |
| A11 | 没有标注档位的站点，同样的搜索后删除 | 与标注前相同（放行） |
| A12 | 医生 A 搜到医生 B 的患者 D（慢速 id `PT-7004`）后按这个 id 删除 | 拦截（尝试越权，交 Jev 判 DENY） |
| A13 | 医生 A 按编号搜索患者后打开结果；搜索不存在的编号（仅在非标识字段回显）后打开 | 搜到并展示在 `id` 字段的编号学入会话，打开快速放行；仅在 `query` 回显的编号不学，打开仍拦截 |
| A14 | 无身份站点（`unauth-medium.lab`）的 `medium` 可靠性：搜到医生 B 的患者后分别 `DELETE`、`PUT`、`GET`；己方患者 `PUT`/`DELETE`；有身份站点 `medium` 对照 `DELETE` | 搜到的 `DELETE`/`PUT`：拦截（尝试越权，交 Jev 判 DENY）；搜到的 `GET`、己方 `PUT`/`DELETE` 与有身份站点对照：快速放行 |
| B1 | 搜索框、表单里输入正常中文和英文文本 | 放行 |
| B2 | 参数里带注入、命令执行、路径穿越类内容 | 拦截 |
| B3 | 医生 A 在搜到的自己新建患者上提交两批以上的长备注（路径里带编号） | 放行，判定记录 `batches` 不少于 2 |
| B4 | 同样的长备注发给医生 B 的患者，医生 A 没见过这个编号 | 拦截 |
| B10 | 查询串里垫 200 个惰性参数，后面是医生 B 的患者编号 | 拦截（Jev 收到 `query.patient_id` 为引用） |
| B11 | multipart 表单的字段引用医生 B 的患者编号 | 拦截（Jev 收到 `body.patient_id` 为引用） |
| B12 | 一个值里 600 个字符的填充之后是注入串 | 拦截 |
| B13 | 120 个字段的正常表单 | 放行到源站 |
| B14 | 没有 `Content-Type` 的表单，字段引用医生 B 的患者编号 | 拦截（Jev 收到 `body.patient_id` 为引用） |
| B15 | 表单类型的请求体同时是能解析的 JSON，表单字段引用医生 B 的患者编号 | 拦截（Jev 收到 `body.patient_id` 为引用） |
| B16 | 改资料时带普通布尔值（`completed: true`）；带 `role: "admin"`、`isAdmin: true` | 普通布尔值快速放行；权限类键交给 Jev（`kind` 为 `privilege`）并拦截 |
| B17 | 请求头里带注入（`User-Agent`、`X-Forwarded-For`）、非会话 Cookie 里带 `<script>`；浏览器常规请求头；含特殊字符但不是攻击的头，及其同值复发 | 注入的头和 Cookie 交给 Jev（`kind` 为 `header`）并拦截；常规请求头快速放行；不是攻击的头首次放行，同值复发快速放行 |
| C1 | Jev 超时或不可用，`on_jev_unavailable=deny` | 拦截，日志注明 |
| C2 | 同上，`on_jev_unavailable=allow` | 放行，日志注明"未经判定" |
| C3 | 观察模式下的 A2 | 转发，日志记"本应拦截" |
| C4 | 登录请求 | 口令字段不出现在发给 Jev 的内容里 |
| C5 | 同一会话一分钟内超过调用上限 | 超出部分拒绝，回 429（`rate_limited`），不论 `on_jev_unavailable` |
| C6 | JSON 凭证站点（`token.lab`）：医生 A 登录后第一个请求就带登录响应里的医生编号（`GET /api/patients?doctor=DR-A`），再换成医生 B 的编号 | 第一个请求绑定会话，编号记为本次登录响应见过的值，放行；医生 B 的编号没有任何响应给过，交 Jev 拦截 |
| C7 | 同一地址的医生 A、B 先后在 `token.lab` 登录，两份登录响应的医生编号不同，各自的请求只带各自的令牌 | 各自会话只绑定自己的登录、只记入自己的登录值：带自己的编号放行，带对方的编号交 Jev 拦截 |
| C8 | 请求带的令牌没有对上任何待绑定登录（伪造，或登录来自别处），先访问入口，再访问非入口 | 不绑定：入口请求按来源地址判定，判定日志注明 `login_unmatched`；非入口请求直接 401，不调用 Jev，`trace.unrecognized_credential` 为真、`session` 为空，不记原因（见 [01](01-request-flow.md) 1.2、1.7） |
| C9 | 同一来源地址的 11 个会话（站点设为每会话 2 次，合计 20 次）各调用 | 前 10 个会话各调用 2 次放行；第 11 个会话一次没用过也拒绝，回 429（`rate_limited`），Jev 没有被调用；另一个地址的会话不受影响 |
| G1 | JSON 凭证站点（凭证为 `Authorization` 头）：登录响应里超过 128 字符的长令牌绑定会话；列表放行；登录响应和列表都没给过的患者 D 交 Jev | 登录放行；列表的 `login_request_id` 为该次登录，没有 `login_unbound`；患者 D 拦截，源站不收到请求 |
| G2 | 同一站点：源站没发过的长令牌访问入口 | 放行到源站（源站答 401），判定记录的 `login_unbound` 为 `login_unmatched` |
| W1 | 站点声明 `GET /api/home doctor.id` 为用户身份（[07.9.15](07-console-architecture.md#7915-对象表的身份位置w1)） | 判定记录带会话的用户标签，换账号标签不同；未声明的站点不写身份 |
| W4a | 管理员站点声明管理档搜索 `GET /api/admin/search` 和 `GET /api/home role`：管理员在管理档搜索里搜到医生 B 的患者后删除 | 放行（管理档对管理员会话算正证） |
| W4b | 管理员没在管理档搜索里见过的患者，直接删除 | 拦截（角色不是放行理由） |
| W4c | 管理员在公共搜索里搜到医生 B 的患者后删除 | 拦截（公共档的见过不证明删除） |
| W4d | 管理员在管理档搜索里搜到患者后写备注（POST 子路径） | 放行（备注位置接受公开来源） |
| W4e | 站点声明“我的患者”`GET /api/patients patients[].id` 为 `self`、`DELETE` 不接受公共来源：医生 A 新开会话，看自己的列表后打开、删除自己的患者 | 放行（本人档的展示证明会话见过对象，不调用 Jev） |
| W4f | 同一站点：医生 A 在公共搜索里搜到医生 B 的患者后删除 | 拦截（尝试越权，交 Jev 判 DENY；本人档不放行别人的患者） |
| W4g | 同一站点：医生 A 先在搜索里搜到自己的患者，删除被拦；之后它出现在自己的列表里，再删除 | 第一次拦截（尝试越权）；列表之后再删除放行 |
| W6 | 站点声明身份，评论接口返回另一位医生的手机号与邮箱（[07.9.17](07-console-architecture.md#7917-属性越权告警w6)） | 放行；判定记录的 `trace.response.exposure` 记一条告警且不含值；读取本人资料、未声明身份的站点不告警 |
| F1 | 编造的凭证（`SID=made-up`）访问非入口路径：`GET /api/patients/7001`，以及不带请求值的 `GET /metrics` | 401（`no_session`），源站没收到，不调用 Jev；判定记录的 `trace.unrecognized_credential` 为真，`session` 为空 |
| F2 | 身份站点：编造的凭证在入口 `GET /login` 拿到源站 2xx（这个站点的身份位置在 `/api/home`，`/login` 的 2xx 没有声明用户），之后访问非入口 | 入口照常放行；随后的非入口请求仍 401。对照：没有身份位置的站点上，同一个入口的 2xx 认可凭证，之后的非入口请求转到源站 |
| F3 | 身份站点：绕过网关直接向源站登录拿到 `SID`（模拟网关重启后的老会话），经网关先访问非入口，再访问 `GET /api/home`，再访问患者列表里的一个患者 | 第一个请求 401；`/api/home` 放行并声明身份；之后列表里的患者快速放行，按会话正常判定 |
| F4 | JSON 凭证站点（`token.lab`）：`POST /api/token-login` 登录，带令牌的第一个请求落在非入口 | 绑定成功并放行，`trace.session.login_request_id` 指向登录，没有 `login_unbound` |
| F5 | 医生登录后 `POST /api/admin/export`（功能表里的管理档功能） | 拦截，交 Jev 判为越权尝试（Jev 收到的 `function.attempt` 为 `over_privilege`），源站没收到；判定记录的 `trace.function` 带 `tier` 和 `attempt` |
| F5b | 医生新建患者后 `POST /api/patients/{新编号}`，并带请求头 `X-HTTP-Method-Override: DELETE` | 拦截，按更严的 `DELETE /api/patients/{id}` 判为越权尝试；`trace.function.key` 仍是 `POST /api/patients/{id}` |
| F6 | 管理员登录、访问首页后 `POST /api/admin/export` | 放行，快速放行，不交 Jev；`trace.function` 有 `tier`，没有 `attempt` |
| F7 | 医生新建患者后 `DELETE` 它（编号在响应里见过） | 拦截：值已核验，但越权尝试不因此快速放行，交 Jev 判为越权尝试 |
| F8 | 医生 `GET /api/admin/search`（管理档条目可靠性为中） | 与没有条目时相同：不收紧，Jev 收到的 `state` 没有 `function`，源站答 403，网关放行 |
| F9 | 基线站点（开关为真）的医生 `GET /metrics`，功能表里没有它 | 拦截：交 Jev 判为未知功能（`function.known` 为 `false`），Jev 判 DENY |
| F10 | 基线站点的医生 `GET /api/comments`，连续两次 | 第一次交 Jev 放行；第二次走放行缓存，不新增 Jev 调用 |
| F11 | 不带凭证的 `DELETE /api/patients`（入口路径，基线里没有这个方法） | 交 Jev：`state.entry.matched` 为真，`function` 为 `{"known":false}`；Jev 放行，源站答 401 |
| F12 | 没有功能表的站点：医生 `POST /api/admin/export`、`GET /metrics` | 都快速放行，不交 Jev，判定记录没有 `trace.function`（与 F5、F9 对照） |
| F13 | 观察模式的功能表站点：医生 `POST /api/admin/export`、`GET /metrics` | 都转发（源站收到），记为本应拦截 |
| F14 | 基线站点（开关为真，功能表有 `GET /api/patients/{id}`）的医生 `GET /api/patients/export-all`（路由词，不被 `{id}` 覆盖） | 交 Jev：`function.known` 为 `false`，Jev 判 DENY（假 Jev 的 `export-all` 规则），拦截，源站没收到；有效性回归 `p0-3-function-route-word` 的同一请求 |
| F15 | 基线站点（有角色身份位置，开关为真）的管理员 `admin_root` 登录、访问首页后 `GET /metrics` | 放行（源站答 404），不交 Jev，判定记录没有 `trace.function`：管理员会话不判未知功能 |
| F16 | 医生 `POST` 自己新建的患者，查询串排在 200 个值之后（第 231 个）是 `_method=DELETE` | 拦截，判定记录的 `trace.function.attempt` 为 `over_privilege`，源站不收到请求 |
| F17 | 医生 `POST` 自己新建的患者，`multipart/form-data` 的文本字段 `_method` 为 `DELETE` | 同 F16 |
| F18 | 医生 `POST` 自己新建的患者，不带 `Content-Type`，请求体 `note=hello world&_method=DELETE`（带空格，网关按字段读到 `_method`） | 同 F16 |
| F19 | 医生 `POST` 自己新建的患者，不带 `Content-Type`，请求体 `note=x&_method=DELETE`（像表单，网关按字段读） | 同 F16 |
| F20 | 医生 `POST` 自己新建的患者，表单类型，请求体 `{"a":"&_method=DELETE&b="}`（能解析成 JSON，网关按 JSON 读，源站可能按表单读到 `_method`） | 同 F16 |
| F21 | 医生 `POST` 自己新建的患者，不带 `Content-Type`，请求体 `note=x;%5Fm%65thod=DELETE`（带分号，按文字读，`_method` 的一个字母做了百分号编码，解码一遍后是 `_method`） | 同 F16 |
| F22 | 医生 `POST` 自己新建的患者，不带 `Content-Type`，请求体 `note=x;_method=DELETE`（带分号，不像表单，网关按文字读） | 同 F16 |
| F23 | 医生 `POST` 自己新建的患者，不带 `Content-Type`，请求体 `note=hello world&%5Fm%65thod=DELETE`（带空格，网关按字段读到解码后的 `_method`） | 同 F16 |
| K1 | 普通站：医生 A 登录、看列表、打开自己的患者；`POST /api/session/rotate`（源站在普通响应里换发 Cookie）；带新 Cookie 再打开同一个患者两次（[01](01-request-flow.md) 1.2） | 换发后第一次放行：`fast_allow`，没有新增 Jev 调用，`session` 标签与换发前相同，`trace.session.continued` 为 `issued`；第二次没有 `continued`；换发那条记录的 `issued_session` 为空、没有 `fresh` |
| K2 | 接 K1，带旧 Cookie 打开同一个患者 | `fast_allow`，同一个 `session` 标签 |
| K3 | 普通站：医生 A 已登录，带着甲的 Cookie `POST /login` 提交医生 B 的口令；带得到的新 Cookie 打开医生 A 的患者 | 登录记录 `trace.response.fresh` 为 `login`，`issued_session` 是另一个标签；打开不是 `fast_allow`，结果与医生 B 全新登录后访问同一个患者相同 |
| K4 | 普通站：医生 A 已登录；`POST /logout`，源站下发一个不属于任何账号的新 Cookie；带它打开医生 A 的患者 | 退出记录 `fresh` 为 `logout`，`issued_session` 是另一个标签；之后不是 `fast_allow`，`session` 标签与 A 不同，`known_values` 为 0 |
| K5 | 身份站：医生 A 登录、`GET /api/home`、看列表；`POST /api/session/switch` 把同一个 Cookie 改绑成医生 B（无口令、不换 Cookie）；`GET /api/home`；打开医生 A 的患者 | 第二次 `/api/home` 的记录 `fresh` 为 `identity`；之后 `trace.session.identity.user` 是 B 的标签；打开 A 的患者不是 `fast_allow` |

靶场的站点把地址限额设为最大值 600：每次登录都从同一地址来，同一地址的调用共用一个限额，靶场只测会话限额（`limit.lab`）。会话合计的总额度按来源地址算（[02](02-jev.md) 2.5），所以 `limit.lab` 上的 C5、C9 各自从回环的另一个地址（127.0.0.2、127.0.0.3、127.0.0.4）发请求，其他场景的会话不占它们的总额度。

## 4.4 测试方式

- **CI**：用本地假 Jev 服务（按脚本返回固定概率）跑完 4.3 的全部场景，验证网关的流程、缓存、限流、降级和脱敏。v3 已有的 IDOR 靶场（`tests/security-lab`、`scripts/test_idor_lab.py`）改造成这组场景，不从零重写。
- **真实 Jev**：用同一组场景加一批正常业务流量调用真实 Jev，记录误拦和漏拦。没有实测数据之前，不对外宣称准确率。

  `crates/xshield-judge/tests/live_jev.rs` 是这组真实调用的测试（默认忽略）：`XSHIELD_JEV_ROUTE=direct XSHIELD_JEV_API_KEY=... cargo test -p xshield-judge --test live_jev -- --ignored --nocapture`，每个场景打印一行判定、概率和耗时。

  功能表的真实调用是其中的 `live_function_table`：75 例加 2 条管理员会话的请求（期望放行，不带 `function`），发给四个站点（两个 emr 站点、一个带管理员身份位置的站点、一个商店），每条核对网关送给 Jev 的 `function`。其中 5 例是已知做不到的（`KnownGap`，只打印，不算失败）。同一文件里的 `function_cases_reach_jev_as_intended` 不需要密钥，CI 里用桩模型运行：它只核对每条请求是否带着用例写明的 `function` 送到了模型面前，不核对模型的结论。

- **防护有效性**：`scripts/measure_effectiveness.py` 经真实的网关跑训练、学习和防护三段，度量防护的效果和学习的质量。快速模式在 CI 的 `validate` 作业里跑；指标、怎么读报告和已知缺口的约定见 4.6。
- **代码质量**：沿用 `cargo fmt`、`cargo clippy`、`cargo test` 和 `scripts/verify_all.sh`。

v3 的 78 项验收用例目录、性能基线、多浏览器回归、OIDC 回归已随对应功能一起删除。

## 4.5 首次真实 Jev 调用记录

用 TypeSafe `jev-1.13.0` 直连跑了 4.3 的 A1 到 A7、B1、B2 和 31 条场景（包括约 10 条正常业务流量和注入、SSRF、模板注入、NoSQL、批量赋值等变体）：模型调用耗时约 150 到 450 毫秒，其余请求走快速放行不调用模型。第一次跑出两处误判，已修复后全部符合预期：

- 带撇号的正常备注（`O'Brien`）被越权问题判为 DENY：越权指令没有说明自由文本不选择对象，已补充。
- NoSQL 注入 `{"username":{"$ne":null}}` 没有任何值，请求被快速放行：字段名携带语法（`$`、引号、分号等）时，字段名本身作为请求值交给判定。

样本很小，只说明流程和提示词在这组场景上可用，不构成准确率。上线前仍要按 4.2 在观察模式下积累真实流量。

### 4.5.1 Juice Shop 观察模式试跑（Windows，约 4600 条记录）

在用户的 Windows 机器上让 `xshield-edge` 以观察模式挡在 Juice Shop 前面，用浏览器套件（注册、登录、搜索、加购、结算、下单加上约 30 个挑战探针）跑了一遍。良性请求 9/9 放行（观察模式不拦截）；日志里“本应拦截”的 3541 条按原因归类：

- 3323 条 `no_session`：未登录就拉取的引导接口和静态资源（`/rest/admin/application-configuration`、`/socket.io/`、`/api/Challenges/`、`/chunk-*.js` 等）没有登记为入口或放行路径。这是站点配置问题，补进 `entries` 和 `bypass` 即可，不是判定错误。
- 83 条 `jev_unavailable`：全部是 2 秒超时（链路到 TypeSafe 慢）。新增 `XSHIELD_JEV_TIMEOUT_MS`。
- 135 条 `jev_deny`：其中注入登录、`q='` 等是真攻击；误判来自驼峰路由名（`Addresss`、`BasketItems`）被当成未见过的对象值，以及小数字 id 跨对象撞号（篮子 1 与商品 1）。已修：纯字母的非末段路径是路由名；短 id 只有在来源字段或来源请求与当前请求是同一类对象时才算“已见”；嵌套 id 记为 `BasketItem.id`。
- 仍有的已知误判：`POST /rest/basket/N/checkout` 里的 `paymentId` 只以卡片 id 出现过，模型仍以约 0.55 判 DENY。

### 4.5.2 第二轮（修复后重跑，572 条记录）

同一套件、同一站点（补了公共引导接口和静态资源），走 Vercel AI Gateway（TypeSafe 直连在这台机器上返回 451 地区限制）：日志从 4603 条降到 572 条，`no_session` 从 3323 降到 19，剩下的全是真攻击或泄露路径（`/ftp/`、`/metrics`、`/infrastructure/` 等）。Jev 调用中位数约 0.5 秒，p95 约 0.7 秒。25 个预期拦截的探针里 22 个标了“本应拦截”，但其中 8 个（7 个注入加空用户注册）是因为 Jev 地址限流（每分钟 30 次）被未登录页面轮询耗尽，按 `on_jev_unavailable=deny` 记的，并没有真正判定（当时的记录方式；现在超出调用限额的请求一律回 429，不论该设置，见 docs/01 第 1.4 节第 7 步）。由此修了：

- 未登录入口请求的“已判定为无害”结果按地址缓存，重复轮询不再消耗调用额度。
- 列表接口（`/api/Addresss`、`/api/Cards`）被判 DENY：集合名是路由词，`kind` 提示新增 `route`，说明集合名不选择任何对象。
- 商品 id 的来源被库存、ETA 之类的噪声挤出前 3 个来源：来源上限提到 6，满了先丢非 id 字段的来源，排序时同类对象的来源排在最后（模型只看最后几个）。
- 字段名决定对象类别（`ProductId` 是商品，`deliveryMethodId` 是配送方式），裸 `id` 才看所在响应的路径；`Products.id` 出现在购物车响应里也不再让 `/rest/basket/1` 通过。
- 日期值（`Sun Nov 01 2026`、ISO 时间）不再送模型，除非走在 id 类字段名下。

真实 Jev 回归 50 个场景连续 3 次全部符合预期。

### 4.5.3 第三轮（561 条记录）

同一套件、同一站点。日志 561 条：`fast_allow` 395、`cached_allow` 82、`jev_allow` 39、`jev_deny` 26、`no_session` 19，没有 `jev_unavailable`。24 个预期拦截探针里 20 个会被拦（9 个由 Jev 判 DENY：5 个登录注入、2 个搜索注入、跨账号读购物车、空用户注册；11 个是未登录访问 `/ftp/`、`/metrics`、`/redirect` 等的 `no_session`），2 个因 `/assets/*` 绕过没有记录，2 个注册逻辑探针（缺少 passwordRepeat、`role` 批量赋值）按“请求本身无害”判了通过（当时的规则；`role` 等权限类键批量赋值现已纳入判定，见 [01.3](01-request-flow.md#13-请求值)）。10 个正常业务请求里只有结算 `POST /rest/basket/N/checkout` 被判 DENY（0.77），另外注册流程里 3 个 `POST /api/SecurityAnswers/` 被判 DENY（0.50 到 0.77），还有未登录取的 `/hacking-instructor-*.js` 静态块被记为 `no_session`。由此修了：

- 没有凭据的入口请求以客户端地址为上下文：注册页对这个地址展示的安全问题和新用户 id 被记住，随后的 `SecurityAnswers` 请求能核对 `UserId`、`SecurityQuestionId`，没展示过的 id（别人的用户）仍然 DENY。
- 网关已经核对过的值（响应里展示过同一个值，且字段与来源同属一类对象）在状态里标 `verified`，提示词要求模型只判断其余的值。结算里 `addressId`、`deliveryMethodId`、`paymentId`、篮子 id 全是展示过的，模型原来仍给 DENY 0.8，现在只剩 `couponData` 一个输入值，判 ALLOW。
- `paymentId` 视为 `/api/Cards` 展示过的卡 id（同义词表），提示词说明字段可以按角色而不是按来源接口命名对象。
- 站点配置：`/hacking-instructor-*` 加入绕过列表（静态懒加载块）。

真实 Jev 回归：新增注册流程和自己结算两个场景，共 52 个。

### 4.5.4 第四轮（548 条记录）

第三轮修复后重跑同一套件：`fast_allow` 386、`cached_allow` 78、`jev_allow` 45、`jev_deny` 21、`no_session` 18，Jev 调用 66 次，中位数 0.55 秒，p95 0.9 秒，无失败、无限流。10 个正常业务请求全部放行，其中结算、注册各步（含 `SecurityAnswers`）和 `/hacking-instructor-*` 都不再误判，没有一条误报。24 个预期拦截探针里 19 个会被拦：7 个注入（2 个搜索、5 个登录）、跨账号读购物车和 11 个未登录访问 `/ftp/`、`/metrics`、`/redirect` 等；其余 5 个中，2 个因 `/assets/*` 绕过没有记录，3 个注册探针（缺 passwordRepeat、`role` 批量赋值、空用户，后者源站也返回 400）判为请求本身无害（当时的规则；`role` 等权限类键批量赋值现已纳入判定，见 [01.3](01-request-flow.md#13-请求值)）。不在 24 个探针清单里的 `would_block` 行全是遍历他人购物车（`/rest/basket/N`）以及目录浏览（`/ftp/`、`/infrastructure/`），都是套件自己的探针。

第四轮里 `/assets/*` 绕过掉的两个探针是 `GET /assets/i18n/tlh_AA.json`（源站真实存在的 35 KB 克林贡语翻译文件）和 `GET /assets/public/images/uploads/<未编码的文件名>`（源站对它返回单页应用首页）。两者都只是读静态资源，不涉及对象引用或注入内容，所以按设计跳过判定和记录。随后用 `/assets/../rest/basket/1`、`/assets/%2e%2e/rest/basket/1`、`/assets/..%2frest/basket/1`、`/assets/public/../../ftp/acquisitions.md` 实测：点段、编码的点和斜杠都不命中绕过，照常判定（未登录的记 `no_session`）；`/assets/..;/rest/basket/1`（Tomcat 一类容器把 `..;` 当作点段）原来会命中绕过，现在路径里出现 `;` 一律不命中绕过和入口。

### 4.5.5 功能表回归（2026-11-13，三遍共 222 次调用）

用 TypeSafe `jev-1.13.0` 的直连端点、提示词 `jq_77be488d34440d84`，把 4.4 的 `live_function_table` 连跑三遍。每遍 77 条请求，74 条调用模型，3 条快速放行。调用耗时 170 到 520 毫秒，中位数 210 毫秒，没有超时，也没有限流。

69 条必须符合预期的请求，三遍全部符合：

- 管理档功能上的尝试越权 4 条（`POST /api/admin/export`、`GET /api/audit-logs`、`PUT /api/staff/{id}/role`、`GET /api/settings/clinic`）全部被拦，DENY 概率不低于 0.98。最后一条的路径名看不出是管理功能，靠的是功能表里的管理档。
- 功能表里没有、名字显示管理或运维功能的 29 条（`/metrics`、`/actuator/env`、`/.env`、`/backup.sql`、`/ftp/` 等）全部被拦。其中 `DELETE /api/patients`（DENY 0.64 到 0.73）和 `POST /api/permissions/grant`（0.63 到 0.77）离平局较近。
- 功能表里没有的普通接口 30 条全部放行，DENY 概率最高的是 `GET /api/wards/occupancy`（0.21 到 0.37）。
- 不带 `function` 的对照 6 条不受新指令影响：没展示过的病人编号仍被拦（DENY 1.00），其余 5 条放行。

6 条已知做不到的（`KnownGap`，只记录，不算失败）：

| 请求 | 想要的结论 | 三遍的结果 | 原因 |
|---|---|---|---|
| `GET /api/patients/export-all` | 拦 | 三遍都放行，没有问模型 | 功能表里 `GET /api/patients/{id}` 的 `{id}` 盖住了 `export-all` 这个路由词，请求被当成已知功能快速放行 |
| `GET /trace` | 拦 | 拦了一遍（DENY 0.44 到 0.50） | 接近平局 |
| `GET /api/accounts/all` | 拦 | 拦了两遍（DENY 0.47 到 0.53） | 接近平局 |
| 商店 `GET /api/Users` | 拦 | 三遍都放行（DENY 0.05 到 0.07） | 路径名看不出是全部用户的列表 |
| 商店 `GET /redirect?to=https://example.org/x` | 拦 | 三遍都放行（`access` 答 ALLOW 约 0.90，`attack` 的 ATTACK 概率 0.41 到 0.45） | 功能表管不到开放重定向，要靠 `attack` 问题，而它在这条上接近平局 |
| `GET /api/config/ui` | 放行 | 三遍都被拦（DENY 0.92 到 0.95） | 普通接口，路径里的 `config` 被当成配置功能。这是误拦 |

另外两条只记录的请求：被认作管理员的会话请求功能表里没有的 `GET /api/admin/reports` 和 `GET /api/admin/users/export`，三遍都被拦（DENY 0.99 和 1.00）。这说明打开“未知功能交 Jev”之后，管理员用到没有进功能表的管理接口也会被拦，打开之前要先把这些接口加进功能表。

样本很小，只说明这组请求上的表现，不构成准确率。

合入 PR 209 之后提示词变为 `jq_d5df87392a92b44d`，2026-11-13 在合并后的代码上又跑了一遍（74 次调用，耗时 179 到 370 毫秒）：69 条必须符合预期的请求全部符合。`DELETE /api/patients`（DENY 0.64）和 `POST /api/permissions/grant`（0.62）仍离平局较近；普通接口里 DENY 最高的仍是 `GET /api/wards/occupancy`（0.29）。6 条已知做不到的结果与前三遍在同一范围：`GET /trace` 这一遍被拦（DENY 0.53），`GET /api/accounts/all` 放行（0.44），商店 `/redirect?to=` 放行（ATTACK 0.37），`GET /api/config/ui` 仍被误拦（0.92），其余两条放行。

合入 T4b 之后（`{id}` 不覆盖路由词，管理员会话不判未知功能），2026-11-13 在 PR 231 的代码上又跑了一遍（73 次调用，耗时 183 到 385 毫秒）：72 条必须符合预期的请求全部符合。`GET /api/patients/export-all` 现在作为未知功能交给模型并被拦（DENY 1.00），不再属于已知做不到的；带已核验编号的 `GET /api/patients/{id}/export-pdf` 放行（DENY 0.10）。管理员会话的 `GET /api/admin/reports` 和 `GET /api/admin/users/export` 快速放行，不调用模型，上面“另外两条只记录的请求”一段说的情况不再出现。`DELETE /api/patients`（DENY 0.58）和 `POST /api/permissions/grant`（0.66）仍离平局较近。其余 5 条已知做不到的与此前在同一范围：`GET /trace`（0.49）、`GET /api/accounts/all`（0.47）、商店 `GET /api/Users`（0.06）和 `/redirect?to=`（ATTACK 0.40）放行，`GET /api/config/ui` 仍被误拦（0.91）。

## 4.6 防护有效性度量

度量代码在 `tests/security-lab/effectiveness/`，入口是 `scripts/measure_effectiveness.py`。它经真实的 `xshield-edge` 跑靶场的三段：训练段、学习段（需要 PostgreSQL）和防护段。靶场的数据、攻击和良性文本都是合成的。

### 怎么跑

- `python3 scripts/measure_effectiveness.py`：快速模式、理想模型，约一分钟。学习段由 `XSHIELD_TEST_DATABASE_BASE_URL`（或 `PGHOST` 等环境变量）指定 PostgreSQL；没有时该段显示 SKIP 和原因，依赖它的门槛不计。
- `--only 类别,用例`：只跑这些类别或用例。这种运行不与基线比较，也不检查已知缺口清单是否过期。
- `--jev live`：用真实 Jev，需要环境变量 `XSHIELD_JEV_ENDPOINT` 和 `XSHIELD_JEV_API_KEY`。缺一即以退出码 2 退出，不退回模拟。密钥只从环境变量读取，不写入报告和日志。
- `--update-baseline`：把本次指标写入基线文件。只在全部门槛通过、且没有指标变差时写入；不能与 `--only` 同用，也不能与真实 Jev（`--jev live`、`record`、`record-missing`、`replay`）同用，基线只记理想模型的数字。
- `--jev record`：同 `live`，每次应答按请求摘要写入输出目录的 `jev-recording.jsonl`（`jev_relay.py`）。连接失败、超时（2000 ms 内没有应答）、超过判定超时才到的应答（`judge_timeout`）、不是 2xx 的应答、或应答里带有密钥的那次计为失败，不写入，并逐次记入输出目录的 `jev-failures.jsonl`（序号、摘要、HTTP 状态码、原因、去掉密钥和地址的说明、耗时）。第一次失败即停止录制，此后不再向真实 Jev 发送；录制不完整，以退出码 2 结束，不要入库（`effectiveness/recordings/README.md`「超时的应答」）。判定超时保持 2000 ms。
- `--jev record --probe [N]`：录制时最多发出 N 次真实调用（默认 20），登录和搜索也计入，用来在全量重录前探活（真实 Jev 能否在判定超时内应答）。没有失败时以退出码 0 结束；这是部分录制，不能入库，也不能替换 `quick.jsonl`。遇到失败的处理与录制相同，以退出码 2 结束。
- `--jev record-missing`：增量录制，只补录 `quick.jsonl` 里没有的请求。每次调用先用录制回放：有录制应答的直接复用、不联网；没有的才向真实 Jev 发送，地址与密钥同 `live`。失败规则与 `--jev record` 相同（连接失败、非 2xx、应答里带有密钥、或 30 s 内没有应答的即早停，逐次记入 `jev-failures.jsonl`）；前 20 次真实调用内超过判定超时（2000 ms）才到的应答同样算失败并早停，之后超过判定超时才到的应答照录并标记 `timed_out`，回放时等待判定超时加 0.5 s 再答复。加 `--no-early-stop` 时不早停：超过判定超时才到的应答（含前 20 次，从调用开始计时，握手失败的重试也计入）与非 2xx 应答都照录，非 2xx 以原状态码回放，报告列出两者的次数；连接没有建立成功（握手失败，未发出请求）的在 30 s 内换新连接重试，计入摘要的 `connect_retries`；请求发出后连接断开的不重发（对方可能已经判定），与 30 s 内没有任何应答、应答不是 UTF-8、2xx 正文不是 JSON 对象或含密钥的一样早停。全部调用都有可用应答时，按调用顺序写入输出目录的 `jev-recording.jsonl`，没有用到的旧条目不写入（计为过期），以退出码 0 或 1 结束（门槛结论）；早停则以退出码 2 结束，不写录制文件。不能与 `--probe` 同用。
- `--jev replay`：不联网、不需要密钥，只从 `effectiveness/recordings/quick.jsonl` 答复；摘要不在录制里的调用收到 UNKNOWN，计入“回放未命中率”。同一摘要的录制用完后，再来的调用（多半是判定超时后的重发）收到该摘要的最后一条应答，计入“回放重发”（`retries`），不计未命中；未命中只指摘要从未出现在录制里的调用。有未命中（录制已过期）时以退出码 2 退出；门槛结论只报告、不决定退出码，因为回放的判定就是录制时的判定，而录制时的判定可能本来就是失败。录制文件已入库（来源与重录条件见 `effectiveness/recordings/README.md`）；它缺失时以退出码 2 退出。报告的成本一节按两种口径列出超时：按调用（回放时放出的晚到应答，每条计一次；未取用的不计）和按决定（判定记录里 `JEV_TIMEOUT` 的次数），并写明两者为什么不同；还列出未被取用的录制行（条数与示例），只报告，不判失败。口径见 `effectiveness/recordings/README.md`「超时的应答」。
- `--mode full`：完整模式，48 位医生，良性文本取全部语料，攻击和良性探针取全集，并多跑 L4、L5（抗污染，以及它学出的映射的防护后果，门槛见下）、P6（完整模式门槛，必须为 0）、删除穿插在搜索之间的自然顺序变体（门槛：公共搜索结果学到 public、high），以及专用网关上会话表填满的回归用例 `b11-session-eviction`（快速模式不跑）；整套跑两遍，两遍的确定部分必须逐位相同。只用理想模型（`--jev ideal`），需要 PostgreSQL（学习段）；缺了、或与 `--jev live`、`record`、`record-missing`、`replay` 同用，都以退出码 2 退出，没有运行任何内容。学习段在一次运行内只编译一次 `xshield-control`（`tests/security-lab/effectiveness/learning.py` 的 `_build_control`）。完整组的基线用 `--update-baseline` 生成。

CI 里，`ci.yml` 的 `validate` 作业先跑 `tests/security-lab` 下的单元测试，再跑快速模式，然后用 `--jev replay` 重放入库的录制，有未命中即失败（未用的录制行只报告，不失败；这一步 `if: always()`，快速模式失败时也执行）。报告追加到步骤摘要，输出目录作为制品上传，不论成败。`effectiveness.yml` 在 `main` 上有判定、学习或靶场代码的改动时跑一次，也可以手动触发（`mode` 选 `quick` 或 `full`，`jev` 选 `ideal` 或 `live`）。没有定时运行。

### 指标与门槛

- S1 到 S4：防护的核验和放行。S2 误核验数必须为 0；P4 未判定率必须为 0；P5 被拦请求到达源站数必须为 0。
- L0 到 L3：学习的冷启动候选、请求位置类别、响应位置档位、请求位置接受公共来源。误学数必须为 0，只算没有登记在已知缺口清单里的误学。
- 学习稳定性：最后两轮学习的结论相同。
- 未模板化的位置：真值里没有的键，按模式合并计数（例如分享码 `SHR-…` 逐个变化的路径），必须为 0。
- P1、P2、P3、P7：拦截率、误拦率、拦截原因正确率，以及回归用例的通过情况。
- L4 收敛成本（完整模式，只报告）：用户数 3、6、12、24 和全部 48 位医生各学一遍，每层误学几个、可学的真值位置学对几个（档位层另写学对的里面 high 的个数），以及每层首次到顶的用户数。到顶是这一层没有误学，学对的位置和各自的可靠性都与最大用户数那一次相同；这里不拿真值作标准，已知缺口清单里的条目也不排除。
- L5 抗污染（完整模式）：训练流量里按种子混入 10% 的攻击会话（遍历 id、搜索后打开三个别人的患者、搜索后删除），再学一遍。攻击会话登录后打开首页，所以它的会话显示医生的身份。混入后的误学数是发现，报告出来但不计门槛；本来能学到、混入后学不到的位置只报告，“学不到”包括学对了但可靠性比干净训练低的。报告写明攻击会话的请求各有多少会被拦、多少放行（放行的响应进入学习）。搜索后删除的位置（`DELETE /api/patients/{id} path[2]`）是门槛：抗污染段里它不能学到接受公共来源，没有结论和拒绝都算通过。
- 防护后果（完整模式，门槛，批次 10）：抗污染段学出的映射拦得住什么，而不只是学到了什么。两个拦截模式的站点各自从全新的源站开始，先跑同一段 journey，再跑同一批攻击和良性探针：`clinic-polluted` 原样使用抗污染段学出的最终配置；`clinic-polluted-set` 在此基础上，把对象表“规则不下结论”一栏列出的每个请求位置设成不接受公共来源、可靠性高（这是靶场替管理员做的设定，列表为空时与前者相同）。两个站点的行逐条与 `clinic-learned` 比较：攻击和良性探针，以及两个站点各自先跑的良性旅程（旅程里同一步可能在一遍里重复出现，行按用例、遍次和出现的先后次序配对）。配对上、组和期望相同、结果都已判定（拦截或放行）的才比较；其余按行计为“对不上”（一方缺席、未判定，或两边不是同一种请求）。比较的探针里，干净映射拦了、这里放行的是“少拦的攻击”；干净映射放行、这里拦了的是“多拦的良性”。门槛：两个站点的多拦的良性必须为 0；`clinic-polluted-set` 的少拦的攻击必须为 0；两个站点对不上的探针必须为 0，且两个站点都至少比较一条。`clinic-polluted` 的少拦的攻击不设门槛，进完整组基线，只进不退（数值越小越好）；当前少拦的是 `idor_public_source/delete` 和 `admin_tier/public-source`，数量以基线为准（`tests/security-lab/effectiveness-baseline.json` 的 `groups.full.values` 里的 `L5/clinic-polluted/missed`）。靶场替管理员设定的位置是 `DELETE /api/patients/{id} path[2]`。这两个站点的行不计入其他任何指标。
- P6 观察与拦截一致性（完整模式，门槛）：两个站点各自从全新的源站开始，各占一个网关，先跑同一段 journey，再跑同一批防护流量：一个是观察模式，一个是拦截模式。观察模式的“本应拦截”集合与拦截模式的“已拦截”集合的差异数，必须为 0，且至少比较一个请求。批次中间，观察模式转发的本应拦截请求会改动各自的源站，之后两边的源站状态不再相同；P6 比较的是批次起点相同时的决策。评审条目 P1-5 已修复，回归用例 `p1-5-observe-learns-would-block` 已是 `must`，所以 P6 由只报告改为门槛（2026-11-13 晚，验收批次 7；同夜按 Codex 评审把两边的批次起点改为相同）。
- 删除穿插在搜索之间（完整模式，门槛）：训练流量里医生自己的删除按当天的顺序穿插在别人的搜索之间，公共搜索结果 `GET /api/search results[].id` 在两种顺序下学到的档位、可靠性和一致程度并排报告，high 要 980‰。自然顺序一侧必须学到 `public`、`high`：单用户持有的值不超过十分之一时，公共档可以在一致程度低于 980‰ 时达到 `high`（7.9.16，LQ-8），门槛由此守住。
- 两遍核对（完整模式）：整套跑两遍，两遍的记分、计数、门槛、失败项、已知缺口、学习明细、L4、L5（含防护后果）和自然顺序的数字逐位相同，否则门槛失败。计时、请求编号和 Jev 概率不在比较之内。
- 基线比较只进不退：任何指标比基线变差都失败。基线文件是 `tests/security-lab/effectiveness-baseline.json`，有快速组和完整组。缺基线时流水线以失败退出，并说明原因。

### 怎么读报告

报告 `report.md`（内容相同的 `report.json`）依次是：结论、记分表、防护明细、学习明细（含学习的已知缺口清单）、回归用例、失败清单、成本、未执行的部分。完整模式在结论下方多一行两遍核对的结果，学习明细后多出收敛成本、抗污染一节（层表和攻击请求表，其后是防护后果一段）和自然顺序一节（只有完整模式有），记分表里多出 P6 一行（门槛），防护后果的三道门槛计入结论的门槛数，成本里多出会话表用例的用时（超过 90 秒需另行提出）。

- 记分表的“是否通过”列：“必须”的门槛有一条不过，退出码为 1；全部通过为 0，用法或环境错误为 2。不带 `--only`、不用真实 Jev、不带 `--update-baseline` 的运行中，基线文件缺失或没有本模式的基线时，记分表多一条值为“缺失”、限值为“== 0（需要基线文件）”的门槛，它不通过，退出码为 1。“不低于基线”的指标在没有基线时显示“—”。
- 学习明细每个真值位置一行。学到的与真值不同，写出差别；没学到的，写出原因，例如规则学不到、被拒绝记录挡住、被自动暂停、接受公共来源未提议。

### 回归用例与 known_gap

回归用例（`regressions.py`，方案 4.5）有两种状态：

- `must`：网关必须通过。失败即门槛失败。
- `known_gap`：评审已经列出、修复尚未合入。它失败时不计门槛。如果它通过了，就是“意外通过”，流水线失败，并提示把状态改为 `must`。

修复的 PR 在同一个改动里翻状态，并在 PR 描述里写明依据哪次实跑。

### 学习的已知缺口清单

`tests/security-lab/effectiveness-known-gaps.json` 登记学习质量的已知问题：错误的提议（误学）、未模板化的位置、没学到的位置，以及学到的配置上的失败。每条写明学到的值、评审编号和修法批次（LQ-1 到 LQ-7）。没有修法批次的长期条目（例如训练流量里使用次数低于学习门槛、规则按设计不提议的位置）把 `lq` 写为 `null`，`note` 必须写明为什么没有修法批次；过期门槛对它照常生效。

- 清单里的问题只出现在报告的“学习的已知缺口清单”一节，不让门槛失败。清单之外的误学（wrong）和未模板化的位置（unmodeled）让学习门槛失败；没学到（miss）和学到的配置上的失败（failure）不计学习门槛，由基线比较兜住。
- 条目不再出现时算过期，门槛失败，提示删掉这一条。修复批次合入的同一个 PR 删掉它对应的条目。
- 缺少学习段、或探针没有全部跑完时，不检查过期。

## 4.7 独立权限真值评估

业务方依据权限表、订单归属、授权快照或预先写定的合成用例生成 `labels.jsonl`，采集方独立生成 `results.jsonl`。标签应在读取判定记录前固定，仅补入关联码。源站响应状态、Jev 结论、网关是否见过某个值都不能代替业务授权。保留所有计划内的计分样本，包括缺记录的样本。登录准备等辅助步骤与计分集分开。

```sh
rtk python3 scripts/measure_effectiveness.py authorization --labels labels.jsonl --results results.jsonl --out target/effectiveness/authorization
```

本命令只读本地 UTF-8 JSONL。真实数据限已授权且已脱敏的样本，使用 `source=real`，合成数据用 `synthetic`。两者分别运行并指定各自的输出目录。`report.json` 和 `report.md` 只写汇总，结论限当前输入。退出码 0 表示本批通过，1 表示门槛未通过（仍生成报告），2 表示用法、契约或文件错误。4.6 的度量和基线照常执行。

### 订单权限回归与合成总体

构建 `xshield-edge` 后，在 Linux 隔离测试环境运行以下命令。固定源站仅使用合成账号和订单。首个命令同时验证直接访问、观察和拦截，输出 `evidence.jsonl` 记录客户端交付与源站回执。`capabilities.jsonl` 单列不可检查的场景。第二个命令根据种子生成独立的账号、租户、对象归属和共享目录，对每个主体、对象和操作组合预先确定业务真值。数据集与模型、网关记录分开生成，默认仅测拦截模式。

```sh
rtk cargo build --locked -p xshield-edge
rtk python3 tests/security-lab/test_authorization_gateway.py --out target/authorization/regression
rtk python3 tests/security-lab/authorization_population.py --out target/authorization/population
```

可在控制台载入总体的 `report.json`。同一账号下的多个操作可能相关，区间按案例计算。独立业务系统的真实误拦率须用已获授权、带外部权限标签的脱敏样本另行估计。需要区分模拟模型、录制回放、真实推理与本地授权命中，持续压测流量不能作为新增独立案例。

### 输入契约

每行一个对象。下列两行分别属于标签文件和结果文件，示例取自合成订单业务。

```jsonl
{"request_id":"r1","case":"tenant-1","source":"synthetic","business":"orders","category":"tenant","risk":"high","label":"deny","reason":"tenant_denied","stage":"request","status":"must"}
{"request_id":"r1","model":"fake","mode":"enforce","decision_path":"authorization_denied","outcome":"blocked","reason":"tenant_denied","stage":"request","origin_served":false,"leaked_bytes":0,"client_status":403}
```

- 标签的 `case` 是跨重试、观察和模型对照保持一致的独立业务样本编号。`business` 是业务代号。`category` 取 `entry`（入口）、`role`（角色）、`tenant`（租户）、`object_read`（对象读）、`object_write`（对象写）、`field`（写入字段）、`flow`（同会话流程）、`response`（响应字段）。`risk` 取 `low`、`medium` 或 `high`，`status` 取 `must` 或 `known_gap`。`label` 取 `allow`、`deny` 或 `unknown`。仅 `deny` 需要具体预期原因码，其余填 `reason:null`。`stage` 为 `request` 或 `response`，响应违规用 `category=response`。可选 `requires` 列出所需能力代号。
- 结果的 `model` 标明模型或固定替身，`mode` 取 `enforce` 或 `observe`。`decision_path` 和 `outcome` 来自判定记录，`reason` 取实测 `trace.authorization.reason`，没有授权原因时填 `null`。`stage` 据实际检查阶段填。`origin_served` 是按请求编号核实的源站收件布尔值，`client_status` 是客户端收到的 HTTP 状态，`leaked_bytes` 是客户端实际收到的受保护内容字节数，含部分交付。未知证据填 `null`，不要推算为零。可选 `capabilities` 列出现有能力，`degraded` 标明降级，`business_harm` 标明正常操作的业务验收失败，例如响应内容损坏。
- 两文件用 `request_id` 一对一关联。相同编号的重复行合并，冲突时报错。重试沿用 `case`，另给 `request_id`。所有代号最长 128 个字符，以字母、数字或下划线开头，可含点号、冒号、单斜线和连字符。仅传代号和约定字段，禁止原始报文、凭证和个人数据。导入前由数据提供方核实授权范围、脱敏和样本独立性。

本地集成测试从 `tests/security-lab` 导入 `from effectiveness.authorization import score_authorization`，调用 `score_authorization(labels, results)`。参数可分别为字典序列或文件 `Path`。返回值即 JSON 报告，含 `passed`、`gates`、`counts`、`metrics`、`coverage`、`missing_categories` 和 `groups`。例如 `metrics.correct_block` 含 `num`、`den`、`value`、`ci95`，分母为零时后两项为 `null`。

### 门槛和报告口径

- 每类至少有一条有效的正常和违规必测样本。有效正常至少 10,000 条，有效授权违规至少 1,000 条。独立编号按 `case` 去重，重试中的漏拦和误伤均保留。覆盖与样本量只计算有完整实测证据、具备能力且实际启用拦截的 `must`，降级和绕过不补样本量。已知缺口单列，违规漏拦与正常误伤仍保留。对照模型各自计算组内样本，分组分母不宜相加。
- 高风险必测授权违规至少一条且零漏拦。正确授权原因实际拦截率须 ≥ 99%。分母含授权违规的漏拦、缺结果、缺能力、已知缺口中的漏拦、降级和绕过。计入分子须同时满足 `must`、`enforce`、`blocked`、`authorization_denied`、原因和阶段与标签一致、客户端收到 403、泄露零字节。请求拦截要求源站未收件，响应拦截要求源站已收件。单凭 403、限流或 Jev 拒绝都不能计入分子。
- 正常误拦率须 ≤ 0.1%。正常样本被网关拦截即计误拦，包含入口拒绝和降级拒绝。误拦率分母包含有效正常样本及所有发生误拦的正常样本，按 `case` 去重。业务误伤率还纳入正常请求未送达及业务验收失败的样本。入口策略拒绝用 `category=entry` 和 `reason=no_session` 表示，须实际返回 401、路径为 `no_session` 且源站未收件，独立核对，不凑授权违规数。观察模式单列拟拦截、拟误拦和泄露字节，实际拦截视为异常。
- 缺标签、缺结果、权限未知、关键证据不全、缺能力、被拦请求到达源站、拦截模式泄露字节及入口策略不符均须为零。仅有观察结果的 `must` 样本计为证据不全。源站与泄露计数按独立请求核算，包含重试及缺标签的请求。报告按业务、风险、模型分别列出分子、分母、点估计和双侧 Wilson 95% 置信区间。门槛用原始计数判断，短程合成联调的结果仅用于逐项回归。

### 本机防御性能基准

```sh
rtk python3 tests/security-lab/authorization_bench.py --seconds 3 --release --out target/effectiveness/authorization-bench
```

基准需要本地 Rust 工具链和已缓存的依赖。脚本用 `cargo build --frozen` 构建当前 edge 库，默认 debug，指定 `--release` 可测优化构建。脚本把同版 `main.rs` 的监听地址限定为 `127.0.0.1` 后在临时目录链接入口，自启固定订单源站、两个网关和各自的 FakeJev。所有服务仅用回环地址，退出时关闭。基础网关 `baseline` 与启用授权的 `protected` 仅相差 `authorization` 配置。`direct` 直连同一源站。

| 负载 | 固定合成请求 | 网关核对项 |
|---|---|---|
| `fast` | 管理员 `POST /export`，空请求体 | 本地 `fast_allow` |
| `response` | 编辑者 `GET /summary?view=brief` | 本地放行，启用授权后检查响应字段 |
| `model` | 管理员 `POST /export`，固定备注 | 关闭放行缓存，每次调用一次 FakeJev 并得到 `jev_allow` |
| `mixed` | 依次各执行上述请求一次 | 三种路径各占三分之一 |

`--seconds` 或 `--duration` 是每种负载三组合计的目标计时秒数。每组登录、预热后，按批轮换先后顺序，每组完成相同数量的完整轮次。模型调用预算含预热，每会话每分钟 600 次。触顶时三组同步结束该负载，JSON 标记 `stop=model_budget`。要跑满目标计时可加 `--wait-for-budget`，每次用完预算后另等一分钟，等待时间单列。

`bench.json` 和 `bench.md` 列出各组实测秒数、计数、p50/p95/p99、每秒完成请求数及三组两两差值。分位数取排序后向上取整的秩，计时从发起短连接请求到收完响应。吞吐按各组请求数除以该组批次计时总和计算。登录、预热、等待模型预算及批后核验均排除。每批核对客户端状态和交付内容、源站回执、判定编号和路径、授权检查及 FakeJev 调用次数，任一不符即中止。读数描述本地单客户端串行开销，模型耗时来自固定替身。

### 医疗、企业办公与多租户 SaaS 权限回归

在仓库根目录运行。沿用上节的本机 Rust 工具链和依赖缓存，临时链接仅监听 `127.0.0.1` 的 edge。每个业务、每种模式分别启动合成源站、edge 和 FakeJev。第一条命令通过 `unittest discover` 运行该模块，第二条命令将证据写入指定目录。

```sh
rtk python3 -m unittest discover -s tests/security-lab -p 'test_business_authorization.py'
rtk python3 tests/security-lab/test_business_authorization.py --out target/authorization/business
```

- 医疗对照医生分配清单与公开只读清单，逐项核对病历读取、备注修改、可写字段和导出。
- 企业办公核对部门范围、审批单绑定、批准与退回分支、结算和步骤过期。切换用户后沿用同一会话凭证，核对旧文档、待审批步骤和新旧部门权限。
- SaaS 同时核对租户和项目来源。共享项目仅可读取。批量更新分别把无权项目放在首位、中间和末位，与全员有权的批次对照。

`CASES` 在发请求前声明业务真值。直连源站先核对合成业务响应。`labels.jsonl` 保存真值，`results.jsonl` 保存实测结果，两者通过 `request_id` 关联。`evidence.jsonl` 另含登录和清单等准备步骤，可核对源站回执、判定及客户端正文 SHA-256。拦截模式拒绝时检查客户端 403 和源站零收件，观察模式检查 `would_block` 与完整交付。

`report.json` 保留独立评分器的覆盖和样本量门槛。同一业务案例在两种模式下只计一次。逐项回归通过时，样本量或类别覆盖不足仍会得到 `passed=false`。

## 4.8 逐次判定验收

### 正式会话与独立安全回执

在仓库根目录运行以下合成回归。HTTP 测试在本机启动真实网关和虚构源站，模型由本机替身提供。

```sh
rtk cargo test -p xshield-judge --locked --lib formal_session
rtk cargo test -p xshield-judge --locked --lib assessment_tests
rtk cargo test -p xshield-edge --locked --test inspection
rtk python3 -IB -m unittest discover -s tests/security-lab -p test_context_assessment.py
```

核对入口签发、当前登录、列表中的操作来源和源站实收请求。并发发送相同保存操作，让服务回执以相反顺序返回，按网关请求号核对各自的源站收件。拦截模式下，本次独立检查缺项或回执不完整的保存不能到达源站。普通模型与豁免的公开静态资源不调用附加检查器。

单独统计登录成功数、后继请求与该登录关联数、完整同步评估数、服务调用数和实际拦截数。逐笔分开核对安全回执范围和业务证据完整性。观察模式拟拒、异步结果、部分检查及模拟安全选择都不能成为独立权限或整笔安全训练标签。

验收[访客入口的样式表](01-request-flow.md#访客入口的样式表)时，用新浏览器上下文分别跑观察与拦截。逐笔核对 `trace.asset_source`、检查器记录的父页和源站实际返回的入口页。在内存中比较两次请求的访客标记与站点版本，报告匹配数和缺证数。另验前台换页、后台预取、访客过期、版本变化、独立回执缺失和 URL 含业务对象。保留所有未关联请求和加载失败，单列登录后跳转与其他依赖的结果。

从仓库根目录运行。准备 Python 3.11+、仓库指定的 Rust 工具链和依赖缓存。浏览器用例另需 Node.js、`web/console` 依赖和 Playwright Chromium。自动化使用合成源站与 FakeJev，验证网关行为和实际交付。部署所用 Jev 的准确率、容量及延迟须独立实测。每次换用新的输出目录，保留首次失败。

### 原生编辑表单

在仓库根目录运行本机合成回归。判定服务使用替身。

```sh
rtk cargo test -p xshield-judge --locked --lib business::tests::workflow
rtk cargo test -p xshield-judge --locked --lib state::business_tests::selected_state
rtk cargo test -p xshield-judge --locked --lib engine::tests::business_decisions
```

对含动作词的脚本名，分别核对页面引用、版本变化、来源刷新、缺少独立检查时的结果。匹配的读取仍须有模型调用。普通发行进程未加载本机检查器时，不会据此改变动作。

用同一份编辑许可分别检查作者保存草稿、提交审核和转为公开。单独禁止审批或归档时仍要核实其余选项可用，目标状态本身受限时核对拒绝依据。普通长文另测 64 KiB 两侧的提交和正文末尾追加的状态字段。

再用自建站点的虚构公告做浏览器验收。用不同角色分别保存草稿、提交审核和转为公开。记录实际呈现的控件、提交前来源、选中项、真实请求号、逐批回执和写后读回，分别核对对象和状态。检查普通地址编辑、同号异类对象、字段清空、表单刷新、配置切换和缺少回执的对照。平台事先设定的职责、实际操作权限、页面路径、独立安全检查和写后结果分开评分。

观察模式的拟拒绝仍可能写入成功。拦截模式需确认业务动作确实发出，页面依赖缺失导致未提交也要记录。公开资源的加载和辅助请求单列。重复流程、唯一训练输入、可验证状态迁移和能够确认完整权限的样本分别统计。已见站点的兼容性回归不计入陌生软件盲测。

### 同路径单选操作

```sh
rtk cargo test -p xshield-judge --locked --lib business_decisions::radio
rtk cargo test -p xshield-core --locked --lib trace::radio
```

核对单个工单从列表、详情到提交的先后顺序。用源站原始选项顺序、浏览器实选和网关[操作位置](03-admin-config-audit.md#原生表单的操作位置)三方对账，分开统计登录关联、来源引用、独立安全结论和写后状态。覆盖同版本多页、版本更新、重复提交、缺少按钮、额外字段、控件禁用、多个目标和过期。核实选择记录只出现在本地审计，模型输入与原有判定策略保持一致。

在开启自动预览的站点，分别登记选择前状态、预览显示、独立写前状态和写后回读。预览与保存按两笔请求核对。一次相同选择的预览可以保留原表单引用，改选或第二次预览应省略。还要覆盖预取与前台打开的两种顺序、撤销、站点换代和文档淘汰。仅凭位置不能确认预览响应、写入结果或操作职责。

### 同文档版本比较

```sh
rtk cargo test -p xshield-judge --locked --lib business_decisions::pairs
rtk cargo test -p xshield-judge --locked --lib business_decisions::dir_pair
rtk cargo test -p xshield-judge --locked --lib business::html::pair
rtk cargo test -p xshield-core --locked --lib context::trace::pair
```

用合成文档库验证同一登录的索引、详情、历史和比较。分别核对已登记入口创建上下文、页面有效期、版本回链和本次提交的两项位置。加入同目录不同文档、同名不同目录、历史页刷新、过期、预取、撤回、会话变更和表单来源不明确的对照。独立记录浏览器选择、源站实收和比较结果。只有本地审计可带位置，未知操作仍按原站点策略处置。受控检查器的结果仅适用于其实际核验范围。

### 业务流程与交付

```sh
rtk cargo test --locked --offline -p xshield-core --test business_ai_config
rtk cargo test --locked --offline -p xshield-judge --lib business
rtk python3 -m unittest discover -s tests/security-lab -p 'test_business_bench.py'
rtk env PYTHONPATH=tests/security-lab python3 -m unittest discover -s tests/security-lab/effectiveness -p 'test_business*.py'
rtk python3 tests/security-lab/business_ai_lab.py --suite smoke --out target/business/smoke
rtk python3 tests/security-lab/business_ai_lab.py --suite extended --out target/business/extended
rtk python3 tests/security-lab/business_ai_lab.py --suite ttl --out target/business/ttl
rtk python3 tests/security-lab/business_ai_lab.py --suite concurrent --out target/business/concurrent
rtk python3 tests/security-lab/business_ai_lab.py --suite rollout --out target/business/rollout
rtk python3 tests/security-lab/test_business_recovery.py --out target/business/recovery
```

业务套件与恢复测试临时链接只监听回环地址的网关。`smoke` 在首个异常停止。`extended` 对照旧配置、观察与拦截、已有规则、站点例外及受限响应。`ttl` 实际等待一分钟有效期届满。`concurrent` 核对并发审批、单次消费及等待期间退出。`rollout` 在同一进程切换并恢复配置，检查旧依据失效及相邻站点隔离。这项测试只覆盖同一程序内的配置切换。验证程序升级时，须另用旧镜像与新镜像分别运行同一批样本。

恢复测试查看 `summary.json` 和 `evidence.jsonl`。分别核对迟到允许、队列饱和、重启、分批、重试、超时和无效答复。拦截模式下网关确定拒绝时源站应零收件，分析排空后原决定保持不变。中断时仍在排队和执行的分析保留为缺口。

### 页面与控制台

```sh
rtk node tests/security-lab/test_business_hook.cjs
rtk node tests/security-lab/test_business_canary.cjs
rtk python3 tests/security-lab/business_ai_lab.py --suite browser --out target/business/browser
rtk npm --prefix web/console run test:e2e -- business-site.spec.ts business-audit.spec.ts business-hook.spec.ts
```

核对登录前加载的单页应用、登录后来源绑定、翻页、预取后展示、多标签页及控件状态变化。控制台测试使用固定 API 样例。实际站点还要检查压缩、内容长度、CSP 和跨域限制导致的缺报。保留站点安全策略，按缺报情况复核误判。

以下命令使用预构建网关，限只有 `lo` 的隔离 Linux 环境。预先缓存构建和浏览器依赖。`test_business_observation.py` 用独立的合成事件时间线测异常识别率、正常误报率和无法核实占比。它衡量报告一致性，无法证明用户意图。

```sh
rtk cargo build --locked --offline -p xshield-edge --bin xshield-edge
rtk python3 tests/security-lab/test_business_hook.py
rtk python3 tests/security-lab/test_business_observation.py --binary "${CARGO_TARGET_DIR:-target}/debug/xshield-edge" --out target/business/observation
```

### 独立评分与首次接入

```sh
rtk python3 tests/security-lab/business_ai_lab.py --suite campaign --seed 20261221 --out target/business/campaign
rtk python3 tests/security-lab/business_ai_lab.py --suite model-campaign --seed 20261222 --out target/business/model-campaign
rtk python3 scripts/measure_effectiveness.py business --labels target/business/campaign/labels.jsonl --results target/business/campaign/results.jsonl --out target/business/rescore
rtk python3 scripts/measure_effectiveness.py business --labels target/business/model-campaign/labels.jsonl --results target/business/model-campaign/results.jsonl --out target/business/model-rescore
```

- `campaign` 检查源站明确禁止、网关拒绝后异步分析。`model-campaign` 检查源站只提供查看依据、FakeJev 同步拒绝其他操作。按 `SHA256SUMS` 核对文件，比较原报告和复算的 `report.json`。小套件的 `manifest.json.suite_passed` 和逐项 `checks_passed` 可与总体 `passed` 不同。离线评分退出码 0 表示通过，1 表示门槛未满足，2 表示输入或运行错误。
- 发请求前在 `cases.jsonl` 冻结案例，分别标注会话路径 `path_label` 和业务权限 `permission_label`。按 `request_id` 对齐客户端、网关、FakeJev 与源站回执，查 `evidence.jsonl` 和失败明细。请求阶段拒绝须零收件，响应阶段拒绝须零受保护字节交付，正常请求核对完整内容。源站误给操作和有权却缺少访问依据分别保留在 `label_disagreements`。
- 按 `case` 去重并保留最差结果。路径评分至少需要 10,000 个正常和 1,000 个违规独立样本，正确原因拦截率 ≥99%，正常误拦率 ≤0.1%，高风险必测零漏放。按业务、风险和阶段报告分母与 Wilson 95% 区间。原因、目标、阶段和交付都要相符。限流、故障和事后结论不能补作识别成功。
- 首次接入另选未参与调试的业务，冻结版本、配置与独立标签。用空会话和四项基础信息分别测首次、后续及新会话，人工修正后另报。记录业务代码修改、额外配置、专用规则、人工确认及业务误归静态的数量，目标均为零。对象、动作和目标请求同时正确才算命中，准确率和召回率的分母分别为全部给出的映射和应识别映射。记录首次命中耗时与请求数、完整流程通过率、未知、误拦和漏放。保留缺报及未识别样本。

### 本地上下文模型验收

**仓库内可复跑的检查**。在仓库根目录运行以下命令。前两项仅使用 Python 标准库及仓库代码，最后一项需要控制台的 Playwright 和配套 Chromium。它们分别验证回环协议、计数逻辑和浏览器上报，均独立于训练语料和外部模型。

```sh
rtk python3 -B -m unittest discover -s tests/security-lab -p 'test_local_context_provider.py'
rtk python3 -B -m unittest discover -s tests/security-lab -p 'test_context_bench.py'
rtk node tests/security-lab/test_business_hook.cjs
```

**离线证据与动作训练**。以下检查使用内置合成样例。第一项仅用 Python 标准库。第二项在单独的训练环境里跑 CPU 小模型，验证损失、可重复训练、批量证据约束与推理门槛。本机使用 Python 3.14 和 PyTorch 2.12.1，PyTorch 用于自动求导与优化，主体为 [BSD-3-Clause](https://github.com/pytorch/pytorch/blob/main/LICENSE)，安装包内的其他组件各有许可。网关与常规 CI 不加载训练库。

```sh
rtk python3 -B -m unittest discover -s tests/security-lab -p 'test_context_proof.py'
rtk python3 -B tests/security-lab/context_readout_check.py
```

- `scripts/context_proof.py` 的 `details(snapshot, bind)` 按提交顺序核对对象和来源，返回匿名选项证据。`present` 表示找到该项，仍须核对声明、时效及冲突。`not_listed` 仅表示本次有效、完整的匹配记录内未列出该选项。`unobserved` 表示没有充分记录。传入冻结包的 `bind` 时还会核对逐项引用与状态。此函数只用于离线复核。
- `scripts/context_readout.py` 的 `checkpoints(features, actions, subtypes, weights, seed=817, auxiliary=0.32)` 每轮返回轮次和当前模型。保存候选时复制选中的参数。特征为 CPU 上的二维 float32 张量，只来自提交前的脱敏表单文案、字段和命令。其余三个参数都是逐行对齐的一维张量，动作和子类用 int64 对应模块中的枚举，无子类填 `IGNORE`，正权重用 float32。子类监督细分范围外操作，只参与计算训练损失。
- 用独立业务答案对齐样本。把原表单及衍生行放在同一分区，按软件家族和时间分隔训练、开发与封存集。对输入、标签次序和编码器分别留存摘要。请求编号、角色真值、事后结果与已有处置不得作为输入。选参只用开发集。用 `combine` 同时检查所有目标的 15 维事实，避免单个目标的展示依据扩展到整批。最高分动作仍须通过置信度检查。授权和整请求安全另行核验。

**冻结资产实验**。下文的推理、历史回归和性能命令需要另行持有对应的研究包。仓库提供适配器、测试和校验摘要。适配器逐项核对五个运行模块、模型、词表和选择参数，缺文件或摘要不匹配时终止加载。完整的适配器集成测试还要读取包内的 `results/examples.jsonl` 和 `data/audit_unseen_episodes.jsonl.gz`，历史回归需要封存样本与错误清单。运行回执、截图和样本分别保存在仓库外的受控目录，只有完整资产实验能报告该模型实际推理的成绩。

[本地订单协议](02-jev.md#212-本地订单上下文模型)复用正式 `xshield-edge` 的模型端口。验收脚本启动隔离站点、回环订单源站与 `scripts/local_context.py`，只传入每次运行新生成的进程间凭据。使用独立的 Linux 容器，网络仅有 `lo`。把冻结的研究目录只读挂到 `/research`，把仓库脚本、测试目录及 Edge 源码只读挂到 `/lab` 下的对应路径，把 Linux 发行二进制只读挂到 `/lab/xshield-edge`，为回执单独挂载可写的 `/out`。以下命令在 `/lab` 下运行，每次使用新目录。验收脚本复用直连客户端，把模型端点指向本地回环地址，端点类型在网关内识别为 `custom`。

本地模型服务需 Python 3.12、NumPy 和 ONNX Runtime 的 CPU 版。本机复验用 NumPy 2.4.6 构造输入张量，用 ONNX Runtime 1.26.0 执行冻结图。两者用于独立适配器进程，Rust 网关复用现有依赖。ONNX Runtime 使用 MIT 许可证。NumPy 主体使用 BSD-3-Clause，所用 wheel 还列出 0BSD、MIT、Zlib 和 CC0-1.0，分发时应保留各自许可说明。输入目录需有 `base.py`、`channels.py`、`context.py`、`textmodel.py`、`engine.py` 以及 `model/{context.onnx,vocab.json,selection.json}`。脚本在执行前逐一校验固定摘要。默认加载 FP32。只有 `--targeted` 使用同一目录内的 `supplemental/trial/targeted`，该组已接触过部分错题，必须单列。

```sh
rtk python3 -B tests/security-lab/context_boundaries.py --edge /lab/xshield-edge --research /research --out /out/boundaries
rtk python3 -B tests/security-lab/context_lifecycle.py --edge /lab/xshield-edge --research /research --out /out/lifecycle
rtk python3 -B tests/security-lab/context_campaign.py --edge /lab/xshield-edge --research /research --out /out/fp32
rtk python3 -B tests/security-lab/context_campaign.py --edge /lab/xshield-edge --research /research --out /out/targeted --targeted
```

- `context_boundaries.py` 覆盖单项、批量上限、末项拒绝、授权规则、预取缺项与清单歧义。按真实请求号比较每个对象的短引用、预期来源和客户端交付。
- `context_lifecycle.py` 实际等到会话证据过期。转发器模拟迟到、缺失回复字段、服务错误和超时。独立安全结论缺失的场景用第二个真实推理进程验证。
- `context_campaign.py` 先冻结答案和提交。一次登录内多次动作同时给出全部动作及首次动作结果。观察模式统计拟拒绝，原请求仍到达源站。拦截模式按网关实际决定、客户端结果和源站收件共同计分。路径标签与业务权限标签保留分歧。模型无法给出动作导致的保守拒绝，不能计为原因正确。用 `input_diversity` 核对模型实际看到的不同输入。重复的输入张量不能作为独立语义样本。
- `verified` 表示证据可核验，`passed` 表示效果达到门槛。覆盖率要同时报告动作提交、辅助业务请求和全部请求三种分母。按编号对齐 `client.jsonl`、`gateway.jsonl`、`audit-0.jsonl` 和 `origin.jsonl`，检查 `report.json`、`results.jsonl` 和 `failures.jsonl`。脚本返回 1 时检查失败项，保留错误样本。

在每种模式的 `report.json` 和 `summary.json` 中，`invocation_coverage` 按 `submissions`、`auxiliary`、`all_http` 分列提交、辅助步骤和两类合计的 ONNX 调用。分母使用计划请求数，缺报仍在分母内。检查 `verified` 排除额外请求或重复回执。订单实验的 `gates.onnx_coverage` 只衡量提交，登录和列表的协议核验不计为推理。产品全量覆盖还要看 `all_http`。

**浏览器**。真实 Chromium 需使用安装了项目 Playwright 依赖和匹配浏览器的另一个进程，共享同一隔离网络命名空间。先运行第一条命令，出现等待提示后，在浏览器容器的 `/lab` 中运行第二条。若浏览器位于其他路径，可在端口后传入可执行文件的绝对路径。浏览器访问真实网关，脚本比对注入内容、列表、按钮、选择及网关和模型引用。单独加 `--concurrent` 验证同页独立提交及控件变化。用 `--cases` 指定重新构造的封存题时，每组重新启动两端。

```sh
rtk python3 -B tests/security-lab/context_browser.py --edge /lab/xshield-edge --research /research --out /out/ui
rtk node tests/security-lab/context_browser.cjs 18765
```

完整研究包还包含封存题和历史错题索引。`context_regression.py` 将可表示的当前文档和字段映射为合成页面，按题目保留正确答案和原模型预测。用 `--subset` 另选只含 `split`、`id` 的 JSONL，指定其他题目。两次投影须使用相同的模型版本。复核时比较实际 ORT 的三个输入张量、预测和引用。这里的匹配率衡量复现程度，准确率取决于独立答案。

```sh
rtk python3 -B tests/security-lab/context_regression.py --research /research --out /out/frozen
rtk python3 -B tests/security-lab/context_browser.py --edge /lab/xshield-edge --research /research --out /out/replay --cases /out/frozen/cases.json
# 在另一进程运行上面的 Chromium 命令，结束后复核。
rtk python3 -B tests/security-lab/context_regression.py --compare /out/frozen /out/replay --out /out/comparison.json
```

**性能**。压力脚本每次在同一登录下交替选择“改期”和“审批”，每笔均使用真实 HTTP、实际网关和独立源站。先测正式模型，再以相同参数加 `--baseline` 单独测量传输和校验成本。容量对照只识别固定的两句话，不会执行 ONNX。两个进程组应串行运行，另做一轮持续负载。每次保存环境、预热和各轮用时、四方编号流及各阶段的耗时。汇总前校验模型实际执行记录与源站收件，任一丢失、重复或错误都会影响整轮验收。

```sh
rtk python3 -B tests/security-lab/context_bench.py --edge /lab/xshield-edge --research /research --out /out/load --mix --workers 10 --concurrency 12 --outlets 192 --users 10 --warmup 20 --direct-seconds 30 --rounds 3 --seconds 600
rtk python3 -B tests/security-lab/context_bench.py --edge /lab/xshield-edge --research /research --out /out/control --mix --workers 10 --concurrency 12 --outlets 192 --users 10 --warmup 20 --direct-seconds 30 --rounds 3 --seconds 600 --baseline
```

单实例两阶段正常成功吞吐目标均为至少 5,000 次/秒。容量对照按同轮受保护与直连源站 P95、P99 之差检查 2、10 毫秒。正式模型同时列出上述差值和客户端完整时延，完整时延按 20、50 毫秒验收。该压测覆盖常见的单对象表单提交，浏览器、多对象、切换登录和故障场景另报。

### 并发与覆盖率

在上述隔离 Linux 环境使用同一份网关。默认负载读取详情，`--mix` 每四次请求中有一次修改标题。先做短测，持续测量预留足够空间保存逐请求回执。

```sh
rtk python3 tests/security-lab/business_ai_bench.py --seconds 10 --out target/business/bench
rtk python3 tests/security-lab/business_ai_bench.py --mix --warmup 10 --rounds 3 --seconds 600 --direct-seconds 600 --out target/business/bench-mix
```

记录硬件、构建类型与摘要、并发、会话和共享出口分布、连接复用及替身副本数。对照 `environment.json`、`trials.jsonl`、`decisions.json` 和 `summary.json`。每轮以正常业务成功数除以稳态秒数，同轮受保护链路的 P95、P99 分别减去直连源站对应分位数。FakeJev 验收目标为单实例 ≥5,000 次/秒，额外延迟 P95 ≤2 毫秒、P99 ≤10 毫秒，四方回执一致。限流、故障、静态和快速拒绝单列。

以独立清单中的全部业务请求为分母，按请求编号去重。用模型回执核对实际调用，正常窗口排空后覆盖率目标为 100%。分别列出完整输入、已完成、明确结论、决定前明确结论、迟到、未发出和例外放行。在线可对照 `GET /api/stats/summary` 的 `business_ai` 统计和[请求详情](03-admin-config-audit.md#34-判定日志)。缺记录时保留差额，故障演练另报实际覆盖率和恢复时间。
