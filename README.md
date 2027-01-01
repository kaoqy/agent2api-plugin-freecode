# agent2api-plugin-freecode

[Agent2API](https://agent2api.dev/) 的 **FreeCode（freecode.sh）** 提供商插件（独立 WASM 沙箱包）。

- 上游协议依据 [`2951461586/FreeCode2API`](https://github.com/2951461586/FreeCode2API) 的逆向实现：
  OAuth 设备流 + DPoP（ES256）+ 机器身份 `x-freecode-machine-identity` →
  `https://api.freecode.sh/api/workspace/inference/v1/messages`（Anthropic Messages）。
- 对话请求/响应的协议转换（OpenAI Chat ↔ Anthropic Messages、工具调用、思考、图片、usage）
  由 Agent2API 宿主的 `protocol.convert.v1` 完成，本插件负责鉴权、续期、设备登记、模型目录与流式转发。

> 本项目与 freecode.sh / Freecode Inc. 无关联。freecode.sh 条款包含 standing content license，
> 请勿将私有代码、公司仓库或密钥路由到该服务。

## 功能

| 能力 | 说明 |
| --- | --- |
| 设备码登录 | 在浏览器打开 `freecode.sh/activate` 并确认设备码，无需本机回调；自动完成 `get-session` 设备登记 |
| 自动续期 | 账号锁 + CAS 写回；refresh token 轮换后立即持久化；失效时标记 `needsRelogin` |
| 凭据导入 | 粘贴包含 `refreshToken` 与 `dpopJwk` 的 JSON（支持本插件导出、FreeCode2API `state.json`、Magpie 授权 JSON） |
| 模型目录 | 拉取 `/api/workspace/funded-models`，按账号缓存 10 分钟，可强制刷新 |
| 配额查询 | 账号余额/积分按钮直接读取与 `freecode.sh/account/usage` 相同的接口：每日共享额度、Gemini 推广额度、Astra 一次性额度、Ember 限时无限与近 30 天 Token/消息/活跃天数 |
| 缓存命中 | 自动补 `cache_control` 断点、归一化上游 usage、跨事件保留正数命中 token，并在请求日志与计费中显示 `cached_tokens` / `cache_creation_input_tokens` |
| 对话 / 工具调用 | OpenAI Chat 请求经宿主转为 Anthropic Messages；原生工具调用、思考、流式/非流式（JSON 回退）均支持 |
| 设备身份 | 每个账号独立生成 `quality=strong` 的机器指纹、安装号与设备信息；多账号不共用设备桶 |
| 故障自愈 | 401 → 刷新 token 重试一次；403 `device_verification_required` → `get-session` 登记后重试一次，仍失败则提示需官方桌面端完成硬件设备证明 |
| 版本自愈 | 409 `client_update_required` 时提示在插件设置里更新「客户端版本号」，无需重装插件 |
| 可选设置 | `clientVersion`（写入 `x-freecode-version`，默认 `0.1.0-rc.2049`）、`engineVersion`（桌面端引擎版本，拼成推理 User-Agent `opencode/latest/<engineVersion>/cli`，默认 `2.5.1`）、`timezone`（设备时区，默认 `Asia/Shanghai`） |

## 上游门禁补充（v0.4.2）

实测上游还有两处隐藏校验，v0.4.2 已修复：

1. **机器身份 header 字段顺序**：`x-freecode-machine-identity` 必须是 `{"v":1,"f":...,"q":...,"c":{os_machine,...}}` 的原始顺序；用 `serde_json::Value` 重新序列化会按 key 排序成 `{"c":...}`，被上游直接判 `desktop_client_required`（503）。现在固定按桌面端字段顺序手写规范化 JSON。
2. **新会话 ID 被拒**：上游当前只放行已登记的桌面端会话；用随机新 `ses_freecode_chat_<32hex>` 会返回 403 `desktop_client_required`。插件默认复用已成功推理过的会话 ID（`ses_freecode_chat_d21e748821b540cb859f3d9a7ee705f0`），并新增设置 `conversationId` / `conversationCreatedAt` 供覆盖。

## 设备校验（device_verification_required）说明（v0.4.1）

上游对推理请求除了检查桌面端请求形态，还会检查 `x-freecode-machine-identity` 里的 `c.os_machine` 组件：
它必须等于「该账号已在官方 FreeCode Desktop 上登记过的设备」的机器标识哈希：

```
os_machine = base64url(sha256("freecode:machine-component:v1:os_machine\0" + machineId))
```

- Linux `machineId` = `/etc/machine-id`
- macOS `machineId` = `IOPlatformUUID`
- Windows `machineId` = `MachineGuid`

插件 WASM 沙箱读不到宿主机硬件，早期版本只能用随机合成设备身份，因此会收到 403 `device_verification_required`（"FreeCode couldn't verify this device right now"）。v0.4.1 在插件设置里新增两个可选字段，请求时动态覆盖 `c.os_machine`（已有账号无需重新登录）：

| 设置项 | 说明 |
|---|---|
| `deviceOsMachine` | 直接粘贴已登记设备的 `os_machine` 哈希（43 字符 base64url）。可取自 `freecode-2api` 的 `/admin/api/export` 返回的 `machineIdentity` 里的 `c.os_machine` |
| `deviceMachineId` | 或填本机真实机器标识（Linux `/etc/machine-id`、macOS `IOPlatformUUID`、Windows `MachineGuid`），插件自动计算 `os_machine` |

取值优先级：`deviceOsMachine` > `deviceMachineId` > 内置兼容兜底值（当前账号已登记的设备校验标识，保证更新后默认可用）> 插件生成的随机设备身份。若你的账号是用另一台设备登记的，请在设置里填入该设备的 `os_machine` 或 Machine ID。

## 性能与并发（v0.1.3）

- **上游限流压测与账号节拍排队（v0.5.0，2027-01-01 实测）**：
  - 实测免费模型按**整分钟**计数：每个 UTC 分钟只接受 **2 次**推理请求，第 3 次起返回 429 `model_rate_limited`（`You are sending requests faster than Free Code allows. Try again in N seconds.`），在下一个整分钟边界重置（不是 5 小时额度问题，日额度此时只用了 0.7%）；
  - 上游并发槽位 `GET /api/workspace/account-slots/status` 返回 `{"limit":2,"active":…}`，同一账号同时最多 **2** 个在途 run，超出为 429 `All runs are busy`；
  - 插件新增 `pacing.rs`：用账号级状态做「整分钟桶」节拍排队——本分钟 2 个名额用满后，后续对话在插件内等到下一个整分钟再发；若仍收到上游 429（例如其他设备/进程也在用同一账号），按 `retry-after` / `retry_after_seconds` / `Try again in N seconds` 记下 reset 时间，广播给同账号所有等待者并自动重试（最多 2 次，单次等待 ≤90 秒）。**不再把 429 直接抛给用户**，也不再消耗宿主账号冷却/切号；
  - 429 判定移到信封拆包之后：外层 HTTP 恒为 200，必须先读内层 `{"status":429,…}` 行才能重试（v0.4.x 之前在流式转发阶段才拆信封，导致 429 只能报错）；
  - 并发租约槽位从 4 调整为上游实际的 2；429 busy 仍按 `Retry-After` 释放并换新 turn 重试；
  - 日额度耗尽（`model_user_daily_budget_exhausted` 等 quota 类码）不等待，立即返回给宿主冷却/切号；
  - 实测：同一进程连续 3 次真实推理全部 200（第 3 次自动等到下个整分钟）；4 路并发时后 2 路排队等待后也全部成功。

- **桌面端 rc.2047/rc.2049 新门修复与 503/desktop_client_required（v0.4.0，v0.4.1 增加设备校验标识覆盖）**：
  - 推理 body 必须像桌面引擎请求：`system` 以 `You are Freecode` 开头，且 `tools` 含桌面引擎工具 `gravity_index`（客户端没给工具时自动追加一个永不调用的同名占位工具并设 `tool_choice: none`；有工具时保留原工具并映射 `tool_choice`）；
  - 推理头补齐 `x-freecode-resumable: 1`、`x-freecode-attention: watching`、`x-freecode-inference-progress: 1`、`x-freecode-desktop-funded-catalog: 1`、`x-freecode-ember-fallback-v1: 1`、`x-freecode-ember-turn-id`、`x-freecode-account-turn`、`x-freecode-conversation: ses_freecode_chat_<32hex>`、`accept-encoding: identity` 与桌面引擎 UA `opencode/latest/<engineVersion>/cli`；
  - **不再压缩请求体**：real 桌面端 rc.2045+ 只在特定协商下才走 gzip + `freecode_attempt`，插件此前自造的 `freecode_attempt`/gzip/`x-freecode-resume-*` 会被上游判 `Invalid resumable attempt payload.`（503）；现在改为纯 JSON + `x-freecode-resumable: 1`，与开源实测通过的请求形态一致；
  - 响应继续拆 `application/vnd.freecode.inference-progress` 信封（`queued` 行 + `status/headers` 行 + 正文），内层非 2xx 按真实状态与业务码分类；流式每 45s `renew`、结束 `release` account turn；429 忙时释放并换新 turn 重试；
  - **设备校验门禁提示**：上游会返回 403 `device_verification_required`（"couldn't verify this device"），只放行 `c.os_machine` 与该账号已登记设备一致的身份。v0.4.1 可在插件设置填 `deviceOsMachine`（直接填已登记设备的 os_machine 哈希，可从 `freecode-2api` `/admin/api/export` 的 `machineIdentity` 中取 `c.os_machine`）或 `deviceMachineId`（本机 Machine ID，插件自动计算哈希），无需重新登录即可复用真实设备身份；也可在插件「导入凭据」粘贴 `freecode-2api` 导出的完整 JSON；
  - `clientVersion` 默认 `0.1.0-rc.2049`、`engineVersion` 默认 `2.5.1`。

- **账号配额查询（v0.1.7）**：支持 `usage.query`（开启 `capabilities.usage` 与 `account_features.usage`），直接读取与官网 `https://freecode.sh/account/usage` 页面相同的接口（`GET /api/workspace/usage` + `GET /api/workspace/funded-models?launches=1`，Bearer + DPoP）：
  - 每日共享额度（DeepSeek 4.1 Flash 12-14 与 Muse Ember 1.1）剩余百分比与重置时间；若 Ember 处于 `freeForNewChatsUntil` 限时无限新会话推广期，标题自动只含 DeepSeek 并单列 Ember「不限」窗口；地区受限时（`availabilityNotice: ember_region_unavailable`，上游只返回基础模型）不伪造 Ember/Gemini，并在 `warnings` 提示配置非香港代理；
  - Gemini Helium 周推广额度（`promotion`）与 Astra 一次性额度（`astraPromotion`）各自独立展示；
  - 近 30 天 Token 总量、消息条数与活跃天数；
  - 同时返回 `windows`、`quotaSources`、`wallets` 与 `available`/`unit:"%"`，桌面端、移动端账号余额列及限额选路均可读取。
- **错误分类与 Google 模型地区限制（v0.1.7）**：
  - 修复 `classify` 返回 `"unknown"` 等非法 `kind` 导致宿主报错 `插件返回的错误分类无法解析：unknown variant ...` 的问题；现在严格返回 `proto::ErrorClass` 的四种变体：`quota_limited` / `token_expired` / `content_blocked` / `fatal`；
  - 精确识别上游业务码（`providerCode`）：401/`authentication_required` → `token_expired`（续期重试）；`model_user_daily_budget_exhausted` 等日额度耗尽 → `quota_limited` 并按 `retryAfterSeconds` / `Retry-After` 冷却到重置时刻、切换账号；`model_promo_credit_exhausted`（Gemini 周额度）/`model_openai_credit_exhausted`（Astra）只冷却对应模型；并发繁忙 `model_account_concurrency_limited` / `All runs are busy` 短冷却换号；`model_gateway_content_refused` → `content_blocked`；
  - **Google 模型非香港 IP**：`model_gateway_region_unavailable`（Gemini 等在香港 IP 不可用）分类为 `fatal` 并给出中文指引，配合 `unsupported` 规则「切换其它账号 + 降低当前账号该模型优先级（仅模型维度）」。代理无需改插件代码：在 Agent2API **账号设置 → 代理** 给该账号填非香港代理即可让该账号所有请求（推理、模型目录、配额查询）走该代理；账号未单独配代理时插件也会跟随系统代理。若上游报 `vpn_blocked`（赞助方拒绝 VPN 出口），说明该代理 IP 被识别为商业 VPN，需更换住宅/非 VPN 出口节点；
  - DPoP `htu` 按 RFC 9449 与桌面端一致仅包含 `origin + pathname`（剥离 query），确保 `?launches=1` 等带参接口签名校验通过。
- **缓存命中 token（v0.1.7）**：
  - 把上游 usage 的 camelCase / 短名 / 嵌套形态（`input`、`output`、`cacheRead`、`cacheWrite`、`prompt_tokens_details.cached_tokens`、`cache_creation.ephemeral_*` 等）归一化为 Anthropic 规范字段，流式与非流式回退都返回 `prompt_tokens_details.cached_tokens` 与 `cache_creation_input_tokens`；
  - **跨事件保留正数 usage**：freecode 上游会在 `message_start` 报真实 `cache_read_input_tokens`，随后在 `message_delta` 用 `0` 占位；宿主转换器按「字段存在即覆盖」吸收，会把命中 token 覆盖成 0。插件现在记住正数并在后续占位 0 时还原，这是首字正常但日志里始终看不到缓存命中的根因；
  - 客户端没有显式 `cache_control` 断点时，对长上下文自动给 system 与最后一条 user 消息补上 ephemeral 断点；已有断点但最后一条 user 没有断点时，只补 user 断点（总断点数不超过 4），不重复注入；
  - 双重保护：除了向宿主转换器提交前还原 Anthropic usage，还在宿主转换器输出的 OpenAI usage 帧上再做一次正数还原（防止尾部追加的零值 usage 帧把请求日志的命中 token 再覆盖回 0）；同时覆盖 `cachedTokens`、`cacheReadTokens`、`cache_hit_tokens`、`prompt_tokens_details.cached_tokens` 等更多别名与 OpenAI `prompt_tokens`（含缓存总量，缺失 `input_tokens` 时扣除缓存换算）。
- **默认模型目录对齐当前上游（v0.2.1）**：`default_models` 只保留当前官网/funded-models 仍在提供的 `free`（DeepSeek 4.1 Flash）与 `muse-ember`（Muse Ember 1.1），不再预置已下架的 `gemini-neon`、`gpt-astra`、`ergo`；首次刷新前也不会把已下架模型塞进 Agent2API 的模型映射。
- **503 api_error 文案与 transient 分类（v0.2.1）**：`api_error` / `internal_error` / `overloaded_error` 及所有 5xx 错误现在会提示「上游服务暂时不可用，多半是 FreeCode 上游临时故障或过载，请稍后重试；若同一错误同时出现在所有账号上，先检查模型目录与模型映射是否指向 funded-models 中仍存在的模型（当前香港出口仅 free；非香港 free / muse-ember；Gemini Helium 已下架）」，并保留上游英文原文；同时把 `api_error` / `internal_error` / `overloaded_error` 加入 `transient` 错误分类，便于 Agent2API 按临时错误重试/冷却而不是当成未知错误。文案对二次分类幂等，不会嵌套。
- **缓存命中估算（v0.2.0，默认开启）**：FreeCode 的 SSE 目前只返回 `input_tokens` / `output_tokens`，不返回 `cache_read_input_tokens`。插件新增「估算缓存命中」开关（`cacheHitEstimate`，默认开启）：同一会话的后续请求，若上游未上报任何缓存字段且本轮 prompt 大于上一轮，则把上一轮 prompt tokens 作为估算的 `cached_tokens` 写入 `prompt_tokens_details`（同时写 `cache_read_input_tokens`），`prompt_tokens` 总量保持上游原值不变。Agent2API 请求日志因此可以显示缓存命中，并按缓存价估算费用；上游一旦返回真实缓存字段，始终优先使用真实值，不参与估算。关闭开关后只使用上游真实字段。
- **错误文案去重与上游收紧提示（v0.1.9）**：
  - `desktop_client_required` 文案不再拼接上游原文，且对 Agent2API 二次分类幂等（不会出现「（上游原文：FreeCode ...（上游原文：...）」套娃）；提示「同一错误出现在所有账号时，多半是上游临时收紧桌面端校验，稍后重试，并先核对模型目录与模型映射」；
  - 新增模型不可用（`unsupported_model_route` / `funded_model_unavailable` / `model_not_available_for_account`）中文提示：提示刷新模型列表、检查模型映射；若所有账号同时出现，通常是 FreeCode 已把该模型从 `funded-models` 下架（例如 Gemini Helium 限时推广结束）；
  - 模型目录请求改为 `GET /api/workspace/funded-models?launches=1`，与桌面端一致，确保推广模型/额度变化能同步；
  - `clientVersion` 默认 `0.1.0-rc.2049`；`engineVersion` 仍为 `2.5.1`。
- **Gemini Helium 下架说明（2026-12-28）**：FreeCode 已从 `funded-models` 移除 `gemini-neon` 及 `promotion` 字段（香港出口仅返回 `free`；美国出口返回 `free` + `muse-ember`，默认 `muse-ember`）。Agent2API 的模型列表由 `models.refresh` 跟随上游，刷新后 `gemini-neon` 自然消失；不是插件丢模型，也非账号/代理问题。上游若重新上架，刷新模型列表即可恢复。
- **桌面端引擎 User-Agent（v0.1.8）**：freecode 推理端点新增 `desktop_client_required` 校验，要求 `User-Agent` 精确匹配当前桌面端引擎 `opencode/latest/<engineVersion>/cli`（实测 2026-12-27 为 `opencode/latest/2.5.1/cli`；`opencode/2.5.1`、`/foo`、旧引擎版本都会 403）。插件现在对推理请求发送该 User-Agent，并新增设置 `engineVersion`（默认 `2.5.1`）；上游更新桌面端后改这一项即可。`x-freecode-version` 仍由 `clientVersion` 控制（2037/2041 均可通过）。
- **缓存命中说明（v0.1.8 实测）**：用真实账号验证，`free`（DeepSeek 4.1 Flash）与 `gemini-neon` 的 `message_start`/`message_delta` 只返回 `input_tokens` 与 `output_tokens`，即使带显式 `cache_control`、tools、`anthropic-beta` 与复用 `x-freecode-conversation`，上游也**不返回** `cache_read_input_tokens`/`cache_creation_input_tokens`。因此请求日志的缓存列显示 `—` 是上游未上报，而不是插件丢字段；插件仍保留完整的缓存字段归一化/跨事件保留逻辑，上游一旦上报即可显示并正确计费。
- **会话复用**：优先使用宿主传入的 `session`（来自 `x-session-id`、`prompt_cache_key`、Claude Code `metadata.user_id` 等）派生稳定的 `x-freecode-conversation` 与 `x-freecode-conversation-created-at`；客户端没有会话标识时按首条用户消息哈希区分对话（v0.1.4），再退回每账号默认会话，避免多个对话共用同一个 conversation id 导致前缀缓存互相覆盖。上游会话级前缀缓存可显著降低首字延迟。
- **每账号 2 路并发**：freecode 上游 `account-slots/status` 的 `limit` 实测为 2（超出返回 429 `All runs are busy`）。插件用账号级租约队列把超出请求在插件内排队（2 个槽位、租约 180 秒自动过期），并对 `All runs are busy` 按 `Retry-After` 自动重试最多 3 次。
- **批量转换**：同一次 `http.read` 内的多个 Anthropic SSE 事件合并为一次 `protocol.push`，转换后的多个 OpenAI chunk 合并为一次 `stream.chunk`，减少宿主往返。
- **限流处理（v0.5.0）**：普通速率限制（每整分钟 2 次）由插件节拍排队 + 429 自动等待重试消化；只有重试耗尽或日额度耗尽（quota 类）才带 `reset_at` 返回宿主冷却/切换账号。
- **DPoP 热路径**：账号 secret 在登录/导入时已校验，请求时跳过重复的 P-256 公钥派生。

实测（2026-12-27，真实账号，短回答）：

- 每次新建会话：响应头约 1.6–2.1 秒、首内容约 1.9–2.1 秒；
- 复用同一会话：响应头约 1.0–1.1 秒、首内容约 1.1–1.5 秒；
- 同一账号 8 个并发直连上游：4 个 200 + 4 个 429 `All runs are busy`；v0.1.3 由插件并发闸门排队后依次执行。

### 首字慢的排查提示

- 如果日志中「输入 4.5 万 + 输出 1.1k」的请求首字约 9.6 秒，而「输入 4.5 万 + 输出 4.3k」的请求首字 35–40 秒、且总耗时几乎等于首字，通常是上游在隐藏思考阶段生成了大量 token（模型显示 `free (max)` 即最高思考档），而不是缓存或连接问题；降低 reasoning effort 档位通常能显著改善首字。
- 缓存只影响输入 prefill；同一对话应保持相同 conversation id。可点开请求日志查看「首响 / 首字」拆分：首响很早但首字很晚，说明时间花在上游生成而不是连接或缓存。

## 安装

### 方式 1：从 GitHub 仓库直接安装（推荐）

Agent2API → **插件** → **更多操作** → **从 GitHub 仓库安装**，填写：

```text
kaoqy/agent2api-plugin-freecode
```

### 方式 2：从 Release 文件安装

下载最新 Release 中的
`agent2api-wasm-freecode-<version>-wasm32-unknown-unknown.zip`，
在 **插件 → 更多操作 → 从文件安装** 选择该 zip。

安装前宿主会展示权限预览：

- 网络白名单：`https://auth.freecode.sh`、`https://api.freecode.sh`、`https://freecode.sh`（仅用于授权页地址）
- 能力：`http.v1`、`http.timeout.v1`、`resources.v1`、`accounts.cas.v1`、`accounts.identity.v1`、
  `clock.v1`、`random.v1`、`locks.v1`、`state.v1`、`catalog.v1`、`catalog.accounts.v1`、
  `chat.stream.v1`、`protocol.convert.v1`、`login.forms.v1`、`login.interaction.v1`、
  `settings.v1`、`settings.schema.v1`、`runtime.platform.v1`、`errors.v1`

> 需要较新的 Agent2API 宿主（支持 `protocol.convert.v1`、`login.interaction.v1`、`settings.schema.v1`）。

## 使用

1. **账号 → 添加账号 → FreeCode → 设备码登录**。
2. 浏览器打开 `https://freecode.sh/activate?user_code=...`（或手动输入页面显示的设备码）并登录确认。
3. 确认后账号自动加入，模型目录会自动同步（默认 `free`，以及账号可用的其它模型）。
4. 在客户端里选择 `freecode/<模型>`（例如 `freecode/free`）即可通过 Agent2API 网关调用；前缀会被剥离。

### 导入已有凭据

如果已有 FreeCode2API / Magpie 的账号凭据，可选择 **导入凭据 JSON**，粘贴以下任意一种：

```json
{ "refreshToken": "fc_rt_...", "dpopJwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "...", "d": "..." } }
```

或 FreeCode2API 的 `state.json`（取 `accounts[0]`）。注意 refresh token 每次刷新都会轮换；
把同一份凭据同时导入两个地方会让先刷新的一方使另一方的 refresh token 失效。

## 设置

插件 → FreeCode → 设置：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `clientVersion` | `0.1.0-rc.2049` | 作为 `x-freecode-version` / `User-Agent` 发送。上游提示 `client_update_required` 时填入新版版本号即可 |
| `engineVersion` | `2.5.1` | 拼成推理 User-Agent `opencode/latest/<engineVersion>/cli`；上游更新引擎后填写新版本 |
| `cacheHitEstimate` | `true` | 上游不返回缓存字段时按上一轮 prompt 估算 `cached_tokens`，关闭后只用真实字段 |
| `timezone` | `Asia/Shanghai` | 作为 `x-freecode-timezone` 与 client-signals 时区发送 |

## 验证状态

`wasm.json` 中 `"verified": false`：本插件尚未使用真实 freecode.sh 账号跑通完整对话链路。

已验证的内容：

- 编译、打包、WASM 导入/导出与体积检查（GitHub Actions）。
- 本地模拟宿主端到端测试 [`tools/mock-host.mjs`](tools/mock-host.mjs)：
  元数据、设备码登录、token 轮换、401 刷新重试、403 设备登记重试、模型目录缓存、
  Anthropic SSE → OpenAI 流式（文本 + 多段工具参数 + `[DONE]`）、JSON 回退、凭据导入、错误语义。
- 真实上游冒烟测试 [`tools/live-smoke.mjs`](tools/live-smoke.mjs)：
  插件内生成的 DPoP proof 被 `https://auth.freecode.sh/api/auth/oauth2/token` 接受并返回
  `authorization_pending`；`device/code` 正常返回真实授权页与 user_code。

未验证的内容：

- 使用真实账号完成设备授权后的 `get-session`、模型目录、推理与工具调用；
  `x-freecode-machine-identity` 的强指纹能否通过设备登记以真实账号为准。

## 本地构建

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
```

产物：`target/wasm32-unknown-unknown/release/agent2api_wasm_freecode.wasm`，重命名为 `freecode.wasm`，
与 `pack.json`、`wasm.json`、`assets/` 打平压缩为
`agent2api-wasm-freecode-<version>-wasm32-unknown-unknown.zip`。

测试：

```bash
node tools/mock-host.mjs dist/freecode.wasm     # 模拟宿主端到端测试
node tools/live-smoke.mjs dist/freecode.wasm    # 真实上游冒烟（无需账号）
```

仓库的 GitHub Actions（`.github/workflows/build.yml`）会在 push 到 `main` 时编译、验证、打包，
并按 `pack.json` 的版本号发布正式 Release。

## 项目结构

```text
.
├── pack.json / wasm.json        # 宿主清单与权限声明
├── Cargo.toml
├── src/
│   ├── lib.rs                   # 能力声明与 RPC 分派
│   ├── login.rs                 # 设备码登录 / 取消 / 登录方式
│   ├── account.rs               # 账号视图、稳定身份、凭据 JSON 导入
│   ├── client.rs                # 客户端头、DPoP、续期、401/403 自愈
│   ├── concurrency.rs           # 每账号 2 槽位并发租约队列
│   ├── pacing.rs                # 每整分钟 2 次的上游限流节拍排队
│   ├── identity.rs              # 每账号强机器指纹与安装号
│   ├── dpop.rs                  # ES256 DPoP（P-256 JWK）
│   ├── chat.rs                  # 对话转发与 Anthropic SSE 结束帧校验
│   ├── models.rs                # 模型目录
│   ├── config.rs / errors.rs / crypto.rs
├── tools/                       # 本地模拟宿主、冒烟测试、产物校验
└── .github/workflows/build.yml  # 编译 / 验证 / 发布
```

## 许可

插件源码与编译产物遵循 **AGPL-3.0-only**（与所链接的 `agent2api-wasm-sdk` 许可一致）。
