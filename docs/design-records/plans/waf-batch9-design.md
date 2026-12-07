# WAF 批次 9 设计说明：正文读取方式

- 日期：2026-11-13；2026-11-30 对照 `main` `482c4d04` 复核并修订（见文末“修订记录”）。
- 基线：`main` `482c4d04`（含批次 8 的 #267/#292）。`crates/xshield-edge/src/proxy.rs` 里 `REQUEST_BODY_MAX = 48 * 1024`（:27），`buffer_body` 在 `request_filter` 里读正文（:273–300），超过 48 KiB 或分块时 413（:440–480，其中 `refuse(…, 413, …, "body_not_inspectable")` 在 :476）。
- 依据：Pingora 0.9.0 的源码，即 crates.io 上的发布包，与 `Cargo.lock` 锁定版本（`pingora`/`pingora-core`/`pingora-proxy` 均为 0.9.0；根 `Cargo.toml:27` 写 `=0.9.0`）一致。只读了源码，没有改仓库，也没有实际跑请求。文中写“推断”的地方要在批次 9 的测试里验证。规划见 [waf-p0-fix-plan.md](waf-p0-fix-plan.md) 第 10 节，评审见 [waf-strategy-review.md](../answers/waf-strategy-review.md) P0-1 第 6–10 点。
- 文中 `pingora-core/…` 指 `pingora-core-0.9.0/src/…`，`pingora-proxy/…` 同理；`proxy.rs` 指 `crates/xshield-edge/src/proxy.rs`。
- 状态：定稿。采用方案 A（vendor 改 pingora-core），2026-11-13 12:44 UTC 由用户选定。批次 9 的依赖（批次 3 的 #227、批次 8 的 #267）均已合入。批次 9 已实施：PR #298（issue #269，提交 `94412de8`）；§5 第 6、7 项按建议实现，第 6 项的代码现位于 `crates/xshield-core/src/context/route.rs:35` 和 `web/console/src/lib/logical-path.ts:10`，正文中的旧行号不再对应。
- 修订：2026-11-13，验收线程（“修复大请求绕过与限额降级”）对照源码核对了 §1–§3 的事实，同意本文件作为批次 9 规格的依据，并给出 §1.5、§4、§5、§6 的定法。2026-11-30 复核，改动见文末。

## 0. 结论

1. **Pingora 0.9.0 的公开接口没有办法把超过 64 KiB、已经读走的正文交给上游。** 能交的只有重放缓冲里的内容，而它写死为 64 KiB。
2. **要做到 1 MiB 送判并原样转发，必须改 pingora-core 的一个常量。** 采用 vendor 一份补丁，只改两行（方案 A，§1.5）。验收线程同意，用户已于 2026-11-13 选定。方案 B 的问题是：超过 64 KiB 的正文只能恢复 413，或者不判正文直接转发（§1.5），两者都有问题。
3. **“攒够再判”不可行。** 请求头在正文被读之前就已经发给上游。
4. **分块可以做，但要取消网关自己加的拒绝。** Pingora 已经解码分块。`Expect: 100-continue` 要由网关先回 100。
5. **“1 MiB 送判”要分开理解。** 1 MiB 是读取和缓冲的上限。送判的文本仍受 16 批限制（约 128 KiB 文本，规划 3.4(a)），超出的部分照常转发，并标记“攻击判定不完整”。
6. **超过 1 MiB 的请求只判路径、查询、请求头和已读前缀。** 请求头和非会话 Cookie 已由 #267 纳入判定，不依赖正文。判定记录要新增字段标明“正文超过上限、只判了前缀”，否则批次 10（#265）没有观察数据可学（§3.3）。
7. **读取上限抬到 1 MiB 之后，还有三处按 48/64 KiB 写死的解析上限会让大正文悄悄降级：** 路由命名的 64 KiB（`route.rs:34`）、前端镜像的 48 KiB（`logical-path.ts:9`）、请求值总字节数（规划 §10 遗留项）。它们属于批次 9 的范围（§4 第 10–12 条）。

| 问题 | 结论 | 章节 |
|---|---|---|
| 1 重放缓冲的上限、能否调、读完怎样交给上游 | 64 KiB，写死、不可配置。已读正文只能经重放缓冲交给上游，缓冲截断后就没有交付路径。在 request_body_filter 里攒够再判不可行 | §1 |
| 2 分块传输 | 与定长走同一条读取路径，缓冲按解码后字节计。取消 `buffer_body` 里的 `!chunked`。先回 100 Continue | §2 |
| 3 超过 1 MiB | 前缀经重放缓冲送判并交付，剩余由 Pingora 循环原样转发。multipart 判前缀里完整的文本字段和文件名，被截断的最后一个 part 要显式丢弃。判定记录新增超限标记 | §3 |

## 1. 问题一：重放缓冲

### 1.1 上限，能不能调

- 上限是 `BODY_BUF_LIMIT = 1024 * 64`，位于 `pingora-core/src/protocols/http/v1/common.rs:32`，为 `pub(crate)`。H2 下游有同值的私有常量，位于 `pingora-core/src/protocols/http/v2/server.rs:49`（使用处 :892）。子请求路径经 `subrequest/server.rs:51`、`:586` 复用 H1 的常量。
- 没有配置项。`pingora-core/src/server/configuration/mod.rs:34` 的重试项只管上游重试次数，与正文缓冲无关。`ProxyHttp` 的钩子里也没有设置缓冲上限的入口。`enable_retry_buffering()` 只在缓冲不存在时建一个固定容量的，已存在就不动（`v1/server.rs:1161–1165`），所以也不能先建一个大的再让它沿用。
- 网关的 48 KiB（`proxy.rs:27`）是在这 64 KiB 下面留的余量。

### 1.2 缓冲怎样收正文，怎样截断

- `enable_retry_buffering()` 建一个 `FixedBuffer::new(BODY_BUF_LIMIT)`（`v1/server.rs:1161–1165`）。H1 代理在 `pingora-proxy/src/proxy_h1.rs:145`（`proxy_1to1` 内）对每个代理请求都会开启；H2 上游在 `proxy_h2.rs:297`，自定义协议在 `proxy_custom.rs:130`。
- 每次 `read_body_bytes()` 读到的块都复制一份写进缓冲（`v1/server.rs:586–596`，`Bytes::copy_from_slice`）。
- 容量检查在 `protocols/http/body_buffer.rs` 的 `write_to_buffer`：已有长度加新块不超过容量就追加；否则**整个缓冲清空**并置 truncated（也就是说，截断时释放的是已攒的全部内容，不是只丢最后一块）。此后 `retry_buffer_truncated()` 为真（`v1/server.rs:1155–1159`），`get_retry_buffer()` 返回 None（`v1/server.rs:1167–1175`）。
- Pingora 自己的测试是同一语义：64 KiB 不截断，64 KiB+1 截断（`pingora-proxy/src/lib.rs` 的 `default_retry_policy_requires_an_untruncated_body_buffer`，约 :2015–2076）。

### 1.3 request_filter 里读完的正文怎样交给上游

时序：`pingora-proxy/src/lib.rs:1189` 调用 `request_filter`；`proxy_h1.rs:122` 写请求头；`proxy_h1.rs:527` 起进入正文循环。

1. `request_filter` 里网关的 `buffer_body` 读正文。
2. 请求头写给上游（`proxy_h1.rs:122`）。
3. `proxy_h1.rs:483–499`：取 `get_retry_buffer()`。有内容，或者正文为空时，把它作为第一块经 `send_body_to_pipe` 送进 `request_body_filter`（`proxy_h1.rs:1039–1046`），再发给上游。`get_buffer()` 把缓冲整块复制一次（`body_buffer.rs:62` 的 `clone().freeze()`；`BytesMut` 的 clone 是真复制）。

所以，request_filter 里读走的正文只有这一条路能交付。第 3 步之后：

- 正文已读完时，`DownstreamStateMachine::new(true)` 得到 `ReadingFinished`（`proxy_h1.rs:481`；`proxy_common.rs:413–436`）。循环里的 `read_body_or_idle` 只做连接空闲探测，不再返回正文（`v1/server.rs:1217–1262`）。也就是说，循环之后没有补发正文的机会。
- 缓冲截断时，`get_retry_buffer()` 为 None，第 3 步什么也不发，已经读走的正文就没了。上游按 Content-Length 等剩下的字节，直到 `ORIGIN_READ_TIMEOUT`（60 秒，`proxy.rs:29`）后 504。**这是从源码推断的，未实测。** 所以 `buffer_body` 里的 `retry_buffer_truncated()` 检查（`proxy.rs:296`）必须保留。它和 48 KiB 低于 64 KiB 的余量一起，防止静默丢正文。
- 只把 `REQUEST_BODY_MAX` 改成 1 MiB、不动 Pingora：`buffer_body` 读到 64 KiB 就截断，检查返回 None，结果是 64 KiB 处 413。阈值只是换了个数字。

### 1.4 在 request_body_filter 里攒够再判：不可行

- `request_body_filter` 确实能改写正文（`proxy_trait.rs:148–154` 的 `&mut Option<Bytes>`），但它只能处理循环里读到的字节，或者重放缓冲里的字节。
- 请求头在 `proxy_h1.rs:122` 已经发给上游。之后在 `request_body_filter` 里攒着不发（返回空块），可以拖住正文，但上游已经收到完整的请求行、请求头和 Content-Length。源站可能在收完正文之前就开始处理，比如流式上传先建文件、先写库、先调下游服务。
- 判拒时只能断开上游连接。Pingora 对非幂等请求不重试（`proxy_trait.rs:596`），副作用撤不回来。
- **结论：送判必须在 request_filter 里完成，也就是发头之前。**

### 1.5 三个做法

**A. vendor 一份 pingora-core 0.9.0，只改两行常量（已选定，验收线程同意）**

- 做法：仓库里放一份 pingora-core 0.9.0 的源码，`[patch.crates-io]` 指向它。把 `v1/common.rs:32` 和 `v2/server.rs:49` 的常量改为 1 MiB + 64 KiB。多出来的 64 KiB 是一块正文的余量，因为正文读取器的读缓冲就是 64 KiB（`v1/body.rs:31`、`:161`，推断一次交出的块不超过它）。
  - 余量有一处例外要在测试里覆盖（推断）：H1 读请求头时多读进来的字节会作为 `preread_body` 先交出一次（`v1/server.rs:87`、`:368`、`:417`、`:1126`），它的长度不由 64 KiB 限定（比如连接上流水线式的后继字节）。读循环要在累计字节**超过** 1 MiB 时停止，并在每次读后检查 `retry_buffer_truncated()`；该检查触发时按内部错误（500）处理，而不是静默丢正文。验收测试 4 覆盖。
- 判定和转发路径不变。Cargo.lock 里 pingora-core 的来源会变成 path。
- 代价：仓库里多一份上游源码；每次升级 Pingora 都要重新打补丁。2026-11-13 的核对称 0.9.1 同一位置的常量仍是 64 KiB（`v1/common.rs:32`、`v2/server.rs:49`）；**本次复核本地只有 0.9.0 的源码，这一条没有重新核对**，开工时再确认一次。`deny.toml` 的 `[sources]` 里 `unknown-git = "deny"`、`allow-git = []`（:53–57），所以只能用 path，不能用 git 分支。许可证 Apache-2.0 在允许列表里（`[licenses]`）。PR 里要跑 `cargo deny --locked check`。
- 内存：每个在预读中的请求，重放缓冲最多 1 MiB + 64 KiB，截断后释放；网关自己的 `body` 副本再占约 1 MiB；`get_buffer()` 整块复制一次。验收线程估算约 3 MiB。`BytesMut` 和 `Vec` 按倍增扩容，峰值可能更高（推断，待测）。网关的副本可以用 `Vec::with_capacity` 按 Content-Length（不超过上限）预分配以减少倍增。
- H2：只有配了 TLS 的监听才启用 H2（`crates/xshield-edge/src/server.rs:31` 的 `settings.enable_h2()`），两处常量都要改。`proxy_h2.rs` 的结构与 H1 相同（`:297` 开启缓冲、`:530` 取缓冲），这次没有逐行核对。**H2 和 H1 有两处不同，直接影响流控和防 OOM（§2）。**
- 落地要求（验收线程补充）：
  - 只放构建需要的部分：`src/`、`Cargo.toml`、`LICENSE`。不带 `benches/` 和 `examples/`。上游的 `examples/keys/` 里有 5 个 PRIVATE KEY 文件，`scripts/check_secrets.py` 的 `private-key-block` 规则会报出（它只扫 git 跟踪的文件）。不要为此往 `ALLOW` 里加条目。
  - 根 `Cargo.toml` 的 `[workspace]` 里加 `exclude = ["vendor/pingora-core"]`（目录名由实现定）。它不是工作区成员，`cargo fmt --all` 和 `cargo clippy --workspace` 不扫它。
  - 目录里放一份说明：上游版本 0.9.0；crates.io 发布包的 SHA-256，即 `Cargo.lock` 里记录的 `7fd4d1ddc6d6dbc1a97164ce13c301980c25c35422aab87b512c4c8b5123729b`；两行改动的 diff。
  - 加一条检查（测试或脚本都行）：除这两处改动外，目录里每个文件都与上游发布包解压后的同名文件逐字节一致，否则不通过。这样以后有人顺手改 vendor 里的其他代码，检查就会失败。

**B. 不改 Pingora，送判上限定为 64 KiB（未采用）**

- 64 KiB 以内的请求行为不变。
- 超过 64 KiB 的正文，只剩两种做法，两种都有问题：
  - B1：恢复 413。与用户已答的“拒绝不可接受”冲突。
  - B2：正文不判，直接转发，只判路径、查询和请求头。正文里的对象引用也不核验，绕过面比现在更大。
- 两种都与已确认的 1 MiB 不一致，因此未采用。

**C. 不改 Pingora，判定通过的请求改由网关自己的 HTTP 客户端转发（未采用）**

- 能做到 1 MiB，但要自己重写响应流、连接管理和响应观察。工作量最大，不推荐。

A 比 B 多判的是 64 KiB 以上正文的前约 128 KiB 文本（16 批）。超过 16 批的部分仍然不判。

## 2. 问题二：分块传输

### 2.1 结论

- 分块请求和定长请求走同一条读取路径。Pingora 解码分块后交出正文（`v1/server.rs:1132–1134`，`init_chunked_owned`）。`read_body_bytes` 交出的是解码后的字节（`:586–596`），缓冲上限因此按解码后字节计。
- 网关拒绝分块是它自己加的（`buffer_body` 里 `length.filter(|length| !chunked && *length <= REQUEST_BODY_MAX)`，`proxy.rs:279–283`；分块或没有 Content-Length 时返回 `Ok(None)`，随后在 :476 回 413），不是 Pingora 的限制，应当取消。
- 同时出现 `Content-Length` 和 `Transfer-Encoding` 时，Pingora 按分块处理（`v1/server.rs:1132–1134` 的注释）。所以网关的长度检查（`proxy.rs:296` 的 `body.len() != length`）只对定长有意义；分块以 `read_request_body()` 返回 None 为正文结束。
- 块头和 trailer 有大小上限（`v1/body.rs:33` 的 `PARTIAL_CHUNK_HEAD_LIMIT` 8 KiB、`:38` 的 `TRAILER_SIZE_LIMIT` 64 KiB），超过的请求以错误结束（推断）。这类错误在 `fail_to_proxy` 里映射为 400（`proxy.rs:678` 附近）。

### 2.2 分块请求怎样累积到上限

读循环对定长和分块相同，只是结束条件不同：

1. 每次 `session.read_request_body()` 返回一个解码后的块（≤64 KiB，首块可能带 `preread_body`，见 §1.5）。块追加到网关的缓冲里，同时 Pingora 把它复制进重放缓冲。
2. 累计字节**超过** 1 MiB 时停止（严格大于）。恰好 1 MiB 的分块请求要继续多读一次才知道有没有下一块；`read_request_body()` 返回 None 即是没有，此时请求完整，不算超限。这样“1 MiB 整”与“1 MiB + 1”的行为边界清楚，验收测试 1 取这两个值。
3. 停止后：
   - 读到 None（正文结束）且未超过上限：**完整正文**，走原有提取、核验、判定，重放缓冲里有完整正文，Pingora 在发头之后原样交给上游。分块请求发给上游时是否仍用分块编码由 Pingora 决定，网关不干预。
   - 超过上限：**前缀**，见 §3。
4. 每次读之后检查 `retry_buffer_truncated()`；为真按内部错误（500）处理（见 §1.5 的预读例外）。

### 2.3 流控与防 OOM 的边界

- 单个请求的最坏占用：重放缓冲 1 MiB + 64 KiB，网关副本约 1 MiB，`get_buffer()` 复制一次约 1 MiB，共约 3 MiB（§1.5）；提取阶段还会产生额外副本，见 §4 第 12 条的请求值总字节数上限。
- **H1：** 网关不读就不会收。Pingora 的每次读有 60 秒超时（`v1/server.rs:189`），但这是每次读，不是总时长；慢速发送（slowloris 式）可以一直续命。所以要有网关自己的总时长上限 30 秒（§4 第 3 条）。
- **H2：** 本次复核发现 H2 下游读正文**没有读超时**（`v2/server.rs:522–541` 的 `read_body_bytes` 里留着 `// TODO: timeout`），并且每读一块就立即归还流控窗口（`flow_control().release_capacity(data.len())`）。意思是：客户端不会因为网关还没读而被窗口卡住，也没有任何内置超时能打断一个停发的 H2 流。**网关的 30 秒总时长和 64 并发上限在 H2 上是唯一的防线**，必须用 `tokio::time::timeout` 包住整个预读，包括排队等名额的时间。
- **并发：** 预读占用的内存按“并发预读数 × 单请求占用”算（§4 第 9 条）；64 个并发约 192–256 MiB。名额按声明大小（Content-Length > 64 KiB）或分块申请，小请求不占名额。
- **100 Continue：** Pingora 的代理路径不会自动回 100（`protocols/http/server.rs:767` 的 `write_continue_response()`；H1 在 `v1/server.rs:1475` 里只有尚未写响应时才发，H2 写一个 100 响应头）。网关目前没有处理 `Expect`（`crates/xshield-edge` 里 grep 不到）。在预读前看到 `Expect: 100-continue` 要先回 100，否则客户端会等一个超时（curl 约 1 秒）后才发正文；这个问题现有的 48 KiB 路径也有，大上传里更常见。先回 100 再判定；判拒时回 403 并关闭连接。正文没读完时连接不能复用，Pingora 的具体处理要在验收时确认。

### 2.4 取舍

- 分块无法在读取前知道总大小。这和定长一样，超过 1 MiB 之后走 §3 的流式路径。
- 分块请求不能按 Content-Length 提前拒绝或预分配，只能边读边累计。

## 3. 问题三：超过 1 MiB 的正文

### 3.1 怎样边转发边判

- 前缀，即读到的全部字节，经重放缓冲送判。判定通过后，由 `get_retry_buffer()` 那一条路交给上游（`proxy_h1.rs:483–499`）。前缀的界线是：累计字节第一次**超过** 1 MiB 时停止读取，不在块中间截断。前缀最多 1 MiB + 一块（64 KiB 以内）。送判所用的前缀大小因此取决于块边界，同一个请求在不同客户端或网络下可能不同；判定记录里要记实际判了多少字节（§3.3）。
- 剩余正文由 Pingora 的正常循环读取，经 `request_body_filter` 原样转发（`proxy_h1.rs:527–600`、`:1039–1046`）。网关不再判它，也不缓冲它。网关**不需要**实现 `request_body_filter` 来转发；只在要给剩余字节计数时才加一个只读的计数钩子（§3.3），它不得改写或缓冲正文。
- 这条路径依赖 §1 的结论。前缀能不能交付，取决于 A、B、C。在 B 下，超过 64 KiB 的请求根本走不到这条路径，只能只判路径和查询。
- 截断后缓冲释放内存，剩余正文不占内存。`retry_buffer_truncated()` 为真时，Pingora 不再重试这次请求（`proxy_trait.rs:596`）。超过 1 MiB 的请求只损失上游连接失败时的重试，可以接受。
- **超过 1 MiB 时判什么：** 路径、查询、请求头（含非会话 Cookie，#267 已合入）、已读前缀里按 §3.2 提取出的值。**不再 413**，观察模式和拦截模式行为相同（规划 §10）。前缀里的值受 16 批限制，批数之外的文本记入 `left_out`（`context/log.rs:105`）。
- 超过 1 MiB 的请求**不得从放行缓存直接放行，也不得写入放行缓存**；它们的 token 摘要照现有逻辑进入 `sent`（`engine.rs:928`），所以源站回显未读部分也不会被学成“正常对象”。这两条行为已由 `values_truncated` 带出：`engine.rs:889` 把 `extracted.truncated` 写进 `record.trace.values_truncated`，`engine.rs:1087`、`:1102`、`:1466` 不让截断请求出入缓存（测试 `a_truncated_request_is_never_allowed_from_the_cache`，`engine.rs:6895`）。**超限请求必须置 `truncated = true`**，复用这套机制，不另写一遍。

### 3.2 multipart 的字段与文件

- 现有提取（`crates/xshield-judge/src/values.rs` 的 `multipart_parts` :796、`multipart_body` :889、`multipart_part` :909）：文本 part 按字段读（含 base64 / quoted-printable 解码）；带非空 filename 的文件 part 只记 `body.<name>#filename`，内容不读，并置 `truncated`（:987）。part 名超过 `PART_NAMES_MAX` 时合并并置 `truncated`。
- 它作用在完整的内存切片上。**前缀被截断时，最后一个 part 没有结束边界，现有代码会把它当成普通 part 读完。** 批次 9 要在“正文超限”时显式处理：从最后一个完整结束边界之后的内容整体丢弃，并置 `truncated`，不把不完整的值当字段判。没有找到任何边界时按“正文不是 multipart”处理，仍然置 `truncated`。
- **缓冲与转发的拆分：**
  - 重放缓冲里放的是整个前缀，包括文件 part 在 1 MiB 之内的那一部分。判定只取其中的文本字段和文件名，文件内容既不进 Jev 也不被网关再复制一份。
  - 文件 part 跨过 1 MiB 的部分，和 1 MiB 之后的任何字段，都由 Pingora 循环原样流式转发，网关不缓冲、不判。
  - 所以“只判表单字段，文件部分流式转发”的准确含义是：前缀内的文本字段判，文件内容全程不判，文件名判，1 MiB 之后的一切不判。
- 残留风险：1 MiB 之后的文本字段不判（评审 P0-1“残留风险”）。批次 9 的文档要照写。16 批之外的文本也不判（§0 第 5 点）。
- 请求值总字节数：规划 §10 里批次 3 遗留的“请求值总字节数上限”要在这里落地，见 §4 第 12 条。

### 3.3 判定记录怎样标明超限，以及与批次 10（#265）的衔接

**现状：** 判定记录里没有任何字段记录“正文超过上限、只判了前缀”。`DecisionPath::BodyNotInspectable`（`crates/xshield-core/src/context/log.rs:20–21`）和 `trace.refused = "body_not_inspectable"` 只描述旧的 413。`trace.values_truncated`（`crates/xshield-core/src/context/trace.rs:52`）覆盖“超过解析上限”等多种原因，不能区分“正文被截”。

**建议（实现线程可调整字段名）：** 在 `Trace`（`trace.rs`）上新增两个字段，缺省时不序列化，与现有字段风格一致：

- `body_over_limit: bool`：正文超过读取上限，只判了前缀。
- `body_bytes: u64`：网关见到的正文总字节数。读到前缀时先记前缀长度；若给剩余字节加只读计数，则在记录落盘时记完整长度（定长请求可以用 Content-Length，分块请求只有计数能得到，推断，实现线程确认记录落盘的时机在计数之后）。

并同步：`values_truncated = true`；控制台 `JevInspector.tsx`、`explain.ts` 的“被截断”说明（原文案写“更大的请求直接 413”）、`web/console/src/api/types.ts` 的 Trace 类型、docs/07 §7.4.3 的字段表和 `contract.rs` 的字段处理。`TRACE_BYTES_MAX`（16 KiB）不受影响。

**批次 10（#265，路由正文大小学习，规划 §11）的衔接点：**

- 批次 10 的输入就是上面这两个字段：按路由统计 `body_bytes` 的分布，以及 `body_over_limit` 的比例，学出“这个路由平时有多大”，再收口只学到小的路由（§5 第 2 项）。没有这两个字段，批次 10 只能靠访问日志里的 Content-Length，对分块请求是盲的。
- 观察期：批次 9 上线后先跑观察数据，批次 10 的阈值要等这些数据和用户确认后再定（规划 §11）。批次 9 不做按路由的大小判断，只做记录。
- `DecisionPath::BodyNotInspectable` 不删，以免旧行读不出（§4 第 4 条）；批次 10 不依赖它。

### 3.4 路由命名依赖正文

- `names_from_body` 的路由（`proxy.rs:448`）需要先读正文才能确定接口名。1 MiB 以内照常读取。超过 1 MiB 时，不拒绝，按“取不到接口名”处理，判定记录标明。这是残留绕过口：接口名字段放在 1 MiB 之后就能避开（§5 第 2 项，已定）。
- **本次复核发现一处旧文档没覆盖的缺口：** 路由命名解析自带一个 64 KiB 上限（`crates/xshield-core/src/context/route.rs:34` 的 `BODY_PARSE_MAX = 64 * 1024`；`:619–621` 超过时返回 `UnknownReason::BodyTooLarge`；`Body::Unread` 也映射到它，:140）。读取上限抬到 1 MiB 之后，64 KiB–1 MiB 之间、靠 JSON 正文命名的路由仍会得到“body_too_large”，等于 48 KiB 的老限制换了个位置。前端镜像 `web/console/src/lib/logical-path.ts:9`（`BODY_PARSE_LIMIT = 48 * 1024`）与 Rust 的 64 KiB 本来就不一致，共享夹具 `logical-path-cases.json:281`、`logical-path-console-cases.json:560` 覆盖了这个阈值。见 §4 第 10 条和 §5 第 6 项。

## 4. 对批次 9 规格的影响

1. `proxy.rs`：`REQUEST_BODY_MAX` 改为 1 MiB（常量名由实现定）。`buffer_body`（:273–300）读到累计超过 1 MiB 为止，支持分块（去掉 `!chunked` 和“没有 Content-Length 就放弃”）。`retry_buffer_truncated()` 检查（:296）保留，但改为内部错误（500）。正常情况下它不会触发，因为缓冲容量比读取上限多一块（§1.5 的预读例外）。
2. `Expect: 100-continue` 先回 100（§2.3）。
3. 预读的总时长：Pingora 的读超时是每次读 60 秒（`v1/server.rs:189`），H2 下游读甚至没有超时（§2.3）。慢速发送可以让一个请求在 `request_filter` 里停很久。总时长上限 30 秒（验收线程定），超时按 408 处理，不判定也不转发。排队等并发名额的时间也计入这 30 秒，等不到名额的回 503。数值是代码默认值，不做成配置。
4. 删除 413 路径：`proxy.rs:476` 的 `refuse(session, 413, …, "body_not_inspectable")`，以及 `DecisionPath::BodyNotInspectable`（`crates/xshield-core/src/context/log.rs:20–21`）的产生。已经写入的判定记录仍可能含这个值，删掉枚举值会让旧行读不出来，所以只停止产生它，不删枚举值（`log.rs` 里断言序列化名 `body_not_inspectable` 的测试保留）。`Outcome::Blocked` 注释里提到的 413（`log.rs:46–47`）同步改。`trace.refused` 的取值说明（`trace.rs`、docs/07）同步去掉。
5. `status.rs:24`、`:235` 的 `request_body_max` 显示值随常量变化（docs/07:818 的样例是 49152），控制台文案要跟着改，包括 `web/console/src/features/system/ParamsPanel.tsx:76–79`、`api/types.ts`（:21、:54、:338、:1104 的注释）。
6. `crates/xshield-edge/tests/scenarios.rs:677–715` 的 `request_bodies_reach_the_origin_intact_and_oversized_ones_are_refused`：60 000 字节 POST `/api/notes-big` 现在断言 413、`BodyNotInspectable`、`Blocked`、`trace.refused == "body_not_inspectable"`、源站未收到请求；批次 9 要改为“照判、原样转发、源站收到完整字节”，并新增一条 >1 MiB 的断言（转发、`body_over_limit` 置位）。bypass 的 `/static/upload` 60 000 字节用例保留。PR 描述里列出改了哪几条断言。
7. 文档：docs/01 §1.4（请求体一节，:117 起写着“超过 48 KiB 或分块即 413”）、docs/02 §2.4 和 §2.5（上限含义、“攻击判定不完整”）、docs/03:87、docs/06（:13、:228、:253、:335、:876、:991、:1001）、docs/07（:13、:128、:139、:143、:217、:227、:437、:493、:520、:662、:818、:884；§7.4.1 拒绝列表里去掉 413；§7.4.3 增加新字段）、`CHANGELOG.md` 的 `Unreleased`。前端里的 48 KiB 文案：`features/overview/trend.ts:17,24`、`features/request-detail/JevInspector.tsx:247–248`、`lib/explain.ts:129–130`、`lib/logical-path.ts:9–10`。
8. 依赖：批次 3（multipart 提取，#227）和批次 8（请求头，#267）均已合入，可以开工，与规划第 1 节一致。
9. 并发预读上限（验收线程定）：声明的正文超过 64 KiB（按 Content-Length）或分块的请求，占用预读名额。同时在预读的上限是代码默认值 64，不做成配置。超出的请求排队，排队时间计入第 3 条的 30 秒。每个在读的大请求约占 3 MiB（验收线程估算），BytesMut 扩容可能更高（§1.5），64 个并发约 192 MiB 至 256 MiB。
10. **路由命名的解析上限（本次新增）：** `route.rs:34` 的 `BODY_PARSE_MAX` 与 `logical-path.ts:9` 的 `BODY_PARSE_LIMIT` 要与新的读取上限对齐（见 §5 第 6 项），并同步夹具。否则 `names_from_body` 的路由在 64 KiB–1 MiB 区间会得到“body_too_large”。
11. **有效性靶场：** `tests/security-lab/effectiveness/regressions.py:352–355` 的 `p0-1-big-upload`、`p0-1-big-json`（“超过 48 KiB 的正常上传/JSON”）现在登记为 `known_gap`，批次 9 要改为 `must`（规划 §13.7），并新增 1 MiB 之后注入的 `known_gap` 用例（§6 第 2 条）。改判定路径需要另跑 `scripts/test_idor_lab.py` 和 `scripts/measure_effectiveness.py`（AGENTS.md）。
12. **请求值总字节数上限（本次补入，规划 §10 的批次 3 遗留项）：** 同一份正文可能被多次读取（每个 part ≤8 个名 ×（原文 + base64 + quoted-printable），无类型正文既按 JSON 读又按表单读）。读取上限是 48 KiB 时放大后的总量可以忽略；抬到 1 MiB 后最坏约 20 MiB 以上，每个并发预读请求都按这个量算。建议在 `extract_request` 里加一个按请求计的总字节数上限，取正文大小的 4 倍（规划原话“建议 4 倍”，实现线程可调），超过后多出来的读法不再展开并置 `truncated`；要有测试。数值是代码默认值，不做成配置。

## 5. 需要决定或确认

| 序号 | 事项 | 结论或建议 | 状态 |
|---|---|---|---|
| 1 | 是否 vendor 修改 pingora-core（A 或 B） | A，验收线程同意 | 用户已于 2026-11-13 12:44 UTC 在决定卡上选 A |
| 2 | 需要正文才能命名的路由（`proxy.rs:448`，`names_from_body`）超过 1 MiB 时 | 不拒绝，按“取不到接口名”处理，与正文里缺少接口名字段时相同，判定记录标明。这是残留绕过口：接口名字段放在 1 MiB 之后就能避开。文档写明。批次 10 的路由大小学习收口，但只收口有学习数据、平时很小的路由；数据不足的路由按“平时就大”处理，仍有残留。功能级越权若要求这类请求拒绝，由它的规格决定 | 已定（验收线程） |
| 3 | 预读总时长上限 | 30 秒，超时 408；排队时间计入，等不到名额回 503 | 已定（验收线程） |
| 4 | 并发预读数上限 | 代码默认值 64，超出排队，排队计入 30 秒 | 已定（验收线程） |
| 5 | 放大倍数 | 限额按请求计一次（规划 3.2 的说明，`admit()` 只调一次）。一个 1 MiB 请求最多 16 次 Jev 调用（`state.rs:23` 的 `JEV_BATCHES_MAX`）。按每会话 60 次/分钟算，每分钟最多 960 次模型调用。最坏延迟约 2 轮 × 2 秒（并行上限 8，Jev 超时 2 秒）。限额规则不改 | 已定（验收线程）：知情，按规划 3.4 的 16 批执行 |
| 6 | **路由命名的解析上限（`route.rs:34` 的 64 KiB、`logical-path.ts:9` 的 48 KiB）** | 建议统一抬到与读取上限相同的 1 MiB，两端一致，夹具同步。理由：读取上限已经是 1 MiB，路由命名仍停在 64 KiB 会让 64 KiB–1 MiB 的 JSON 命名路由整体退化成“body_too_large”。代价：命名解析要多解析最大 1 MiB 的 JSON（只在 `names_from_body` 的路由上发生，且受并发上限约束）。备选：保持 64 KiB，在文档里写明这是已知限制，由批次 10 学习收口 | 已按建议实现（#298） |
| 7 | **超限标记的字段形态**（§3.3 的 `body_over_limit` + `body_bytes`） | 建议两个都加，缺省不序列化；`body_bytes` 对批次 10 必需。备选：只加布尔，分块请求的总大小批次 10 取不到 | 已按建议实现（#298） |
| 8 | 请求值总字节数上限（§4 第 12 条） | 正文大小的 4 倍，代码默认值，不做配置 | 规划已建议，随批次 9 一起做；数值由实现线程定 |

## 6. 批次 9 的验收测试

1. 原样到达：定长和分块各取 48 KiB、64 KiB、64 KiB+1、512 KiB、1 MiB、1 MiB+1、3 MiB，靶场源站回显并比对 SHA-256。1 MiB 整的分块请求不置 `body_over_limit`，1 MiB+1 置位。
2. 送判覆盖：在 900 KiB 处放 `' OR 1=1--`，假 Jev 判 ATTACK 时返回 403（`jev_deny`）。同一注入放在 1 MiB 之后：转发，记“攻击判定不完整”和 `body_over_limit`，登记为 `known_gap`（有效性方案）。
3. `Expect: 100-continue`：客户端在收到 100 之前不发正文。网关回 100 后正常读取，不超时。
4. 变异测试：删掉 `retry_buffer_truncated()` 检查，或把常量改小，必须有测试失败。另加一条带流水线前缀的请求（推断的 `preread_body` 例外），确认不会静默丢正文。
5. H2（TLS 监听）上重复第 1、3 项，并加一条“H2 流只发一半后停发”的用例，确认 30 秒总时长生效（H2 下游读没有内置超时，§2.3）。
6. 限额：一个 1 MiB 请求只消耗一次会话限额，但产生最多 16 次 Jev 调用；之后的请求照常计数（规划 3.3 第 8 条）。
7. 多个 1 MiB 请求并发（N 不超过并发上限 64）：RSS 增长的阈值按实测峰值定，初值取 N × 4 MiB。
8. 上游连接在发出请求头后被源站关闭（复用的 keep-alive 连接失败）：用 PUT 发 1 MiB 以内的正文，Pingora 重试后正文完整到达。只能用 PUT：非幂等方法不重试（`proxy_trait.rs:596`），POST 不会得到这条保障。
9. 并发上限：假 Jev 让前 64 个大请求挂住超过 30 秒，第 65 个请求回 503，且不调用 Jev。测试可以注入计时，实现线程定。
10. multipart：（a）1 MiB 以内的完整表单，文本字段进判定、文件内容不进；（b）正文超限，最后一个 part 被截断，该 part 不作为字段判，`truncated` 置位；（c）截断点落在文件 part 中间，转发后源站收到完整字节。
11. 超限请求不进放行缓存，也不从缓存放行（与 `a_truncated_request_is_never_allowed_from_the_cache` 同一语义）。
12. 路由命名：64 KiB–1 MiB 的 JSON 命名路由得到接口名（取决于 §5 第 6 项）；超过 1 MiB 得到“取不到接口名”，判定记录标明。
13. 请求值总字节数上限：构造会触发多种读法放大的 1 MiB multipart，断言总字节数不超过 4 倍正文并置 `truncated`。
14. `status` 接口的 `request_body_max` 与控制台显示一致；`scenarios.rs` 里原 413 用例改为转发（§4 第 6 条）。

## 修订记录

- 2026-11-30（#269 开工第一步）：
  - 基线从 `75169eb` 更新到 `482c4d04`；`proxy.rs` 行号刷新（:27、:273–300、:440–480；旧文写的 :228–255、:413–426、:234–238、:251、:395–400 均已漂移）；`tests/scenarios.rs` 行号刷新。
  - 复核 Pingora 0.9.0 源码，原 §1–§3 的事实全部成立；新增两条原文没有的事实：H2 下游读正文无超时、每读即归还流控窗口（§2.3）；`FixedBuffer` 截断时清空整个缓冲（§1.2）。0.9.1 常量仍为 64 KiB 的说法本次未能重新核对（本地无 0.9.1 源码），已标注。
  - 批次 8（#267）已合入，“超过 1 MiB 判路径、查询、请求头”不再是前提，是现状（§3.1）。
  - 新增 §3.3：判定记录/trace 超限标记，以及与批次 10（#265）的衔接。原文只写了“记录标明”，仓库里没有对应字段。
  - 新增 §3.2：multipart 前缀被截断时最后一个 part 的处理，以及缓冲与流式转发的拆分。
  - 新增 §3.4 / §4 第 10 条 / §5 第 6 项：路由命名解析上限（Rust 64 KiB、TS 48 KiB）会让读取上限放开后仍然降级。
  - 新增 §4 第 11 条（有效性靶场 `known_gap` → `must`）、第 12 条（请求值总字节数上限，规划 §10 遗留项）。
  - 补全 §4 第 5、7 条里需要改的文档和前端位置清单，以及 §6 第 10–14 条验收测试。
  - 状态：批次 3（#227）、批次 8（#267）均已合入，批次 9 代码可以开工；§5 第 6、7 项待用户确认。

- 追加（负责人在评审 PR #298 时的决定）：站点配置新增 `on_body_over_limit: allow | reject`，默认 `allow`（即上文的“判前缀并放行”，老配置行为不变）。`reject` 的站点，超过 1 MiB 的请求回 413，不判定、不转发，观察模式也拒绝，判定记录沿用 `body_not_inspectable`（带 `body_over_limit`、`body_bytes`），不进缓存；Content-Length、分块、HTTP/2 三条路径一致；命中 `bypass` 的路径不读请求体，不受影响。理由：默认放行留下“1 MiB 之后不判定”的缺口，部分站点宁可拒绝大请求。上文“不再 413”“只停止产生 `BodyNotInspectable`”指默认行为。
