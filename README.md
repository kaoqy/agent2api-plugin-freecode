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
| 对话 / 工具调用 | OpenAI Chat 请求经宿主转为 Anthropic Messages；原生工具调用、思考、流式/非流式（JSON 回退）均支持 |
| 设备身份 | 每个账号独立生成 `quality=strong` 的机器指纹、安装号与设备信息；多账号不共用设备桶 |
| 故障自愈 | 401 → 刷新 token 重试一次；403 `device_verification_required` → `get-session` 登记设备后重试一次 |
| 版本自愈 | 409 `client_update_required` 时提示在插件设置里更新「客户端版本号」，无需重装插件 |
| 可选设置 | `clientVersion`（客户端版本号，默认 `0.1.0-rc.2037`）、`timezone`（设备时区，默认 `Asia/Shanghai`） |

## 性能与并发（v0.1.3）

- **缓存命中 token（v0.1.5）**：把上游 usage 的 camelCase / 短名（`input`、`output`、`cacheRead`、`cacheWrite` 等）归一化为 Anthropic 规范字段，流式与非流式回退都返回 `prompt_tokens_details.cached_tokens` 与 `cache_creation_input_tokens`；客户端没有显式 `cache_control` 断点时，对长上下文自动给 system、tools 最后一项和最后一条 user 消息补上 ephemeral 断点，避免上游不返回命中 token 导致按全量输入计费。客户端已有断点时原样保留、不重复注入。
- **会话复用**：优先使用宿主传入的 `session`（来自 `x-session-id`、`prompt_cache_key`、Claude Code `metadata.user_id` 等）派生稳定的 `x-freecode-conversation` 与 `x-freecode-conversation-created-at`；客户端没有会话标识时按首条用户消息哈希区分对话（v0.1.4），再退回每账号默认会话，避免多个对话共用同一个 conversation id 导致前缀缓存互相覆盖。上游会话级前缀缓存可显著降低首字延迟。
- **每账号 4 路并发**：freecode 上游同一账号同时最多 4 个在途 run（超出返回 429 `All runs are busy`，`Retry-After: 5`）。插件用账号级租约队列把超出请求在插件内排队（4 个槽位、租约 180 秒自动过期），并对 `All runs are busy` 按 `Retry-After` 自动重试最多 3 次。
- **批量转换**：同一次 `http.read` 内的多个 Anthropic SSE 事件合并为一次 `protocol.push`，转换后的多个 OpenAI chunk 合并为一次 `stream.chunk`，减少宿主往返。
- **限流处理**：解析 429 的 `Retry-After` 写入 `Error.reset_at`，供宿主冷却/切换账号；普通速率限制不在插件内阻塞。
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
| 对话 / 工具调用 | OpenAI Chat 请求经宿主转为 Anthropic Messages；原生工具调用、思考、流式/非流式（JSON 回退）均支持 |
| 设备身份 | 每个账号独立生成 `quality=strong` 的机器指纹、安装号与设备信息；多账号不共用设备桶 |
| 故障自愈 | 401 → 刷新 token 重试一次；403 `device_verification_required` → `get-session` 登记设备后重试一次 |
| 版本自愈 | 409 `client_update_required` 时提示在插件设置里更新「客户端版本号」，无需重装插件 |
| 可选设置 | `clientVersion`（客户端版本号，默认 `0.1.0-rc.2037`）、`timezone`（设备时区，默认 `Asia/Shanghai`） |

## 性能与并发（v0.1.3）

- **缓存命中 token（v0.1.6）**：
  - 把上游 usage 的 camelCase / 短名 / 嵌套形态（`input`、`output`、`cacheRead`、`cacheWrite`、`prompt_tokens_details.cached_tokens`、`cache_creation.ephemeral_*` 等）归一化为 Anthropic 规范字段，流式与非流式回退都返回 `prompt_tokens_details.cached_tokens` 与 `cache_creation_input_tokens`；
  - **跨事件保留正数 usage**：freecode 上游会在 `message_start` 报真实 `cache_read_input_tokens`，随后在 `message_delta` 用 `0` 占位；宿主转换器按「字段存在即覆盖」吸收，会把命中 token 覆盖成 0。插件现在记住正数并在后续占位 0 时还原，这是首字正常但日志里始终看不到缓存命中的根因；
  - 客户端没有显式 `cache_control` 断点时，对长上下文自动给 system 与最后一条 user 消息补上 ephemeral 断点；已有断点但最后一条 user 没有断点时，只补 user 断点（总断点数不超过 4），不重复注入。
- **会话复用**：优先使用宿主传入的 `session`（来自 `x-session-id`、`prompt_cache_key`、Claude Code `metadata.user_id` 等）派生稳定的 `x-freecode-conversation` 与 `x-freecode-conversation-created-at`；客户端没有会话标识时按首条用户消息哈希区分对话（v0.1.4），再退回每账号默认会话，避免多个对话共用同一个 conversation id 导致前缀缓存互相覆盖。上游会话级前缀缓存可显著降低首字延迟。
- **每账号 4 路并发**：freecode 上游同一账号同时最多 4 个在途 run（超出返回 429 `All runs are busy`，`Retry-After: 5`）。插件用账号级租约队列把超出请求在插件内排队（4 个槽位、租约 180 秒自动过期），并对 `All runs are busy` 按 `Retry-After` 自动重试最多 3 次。
- **批量转换**：同一次 `http.read` 内的多个 Anthropic SSE 事件合并为一次 `protocol.push`，转换后的多个 OpenAI chunk 合并为一次 `stream.chunk`，减少宿主往返。
- **限流处理**：解析 429 的 `Retry-After` 写入 `Error.reset_at`，供宿主冷却/切换账号；普通速率限制不在插件内阻塞。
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
| `clientVersion` | `0.1.0-rc.2037` | 作为 `x-freecode-version` / `User-Agent` 发送。上游提示 `client_update_required` 时填入新版版本号即可 |
| `timezone` | `Asia/Shanghai` | 作为 `x-freecode-timezone` 发送 |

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
│   ├── concurrency.rs           # 每账号 4 槽位并发租约队列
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
| `clientVersion` | `0.1.0-rc.2037` | 作为 `x-freecode-version` / `User-Agent` 发送。上游提示 `client_update_required` 时填入新版版本号即可 |
| `timezone` | `Asia/Shanghai` | 作为 `x-freecode-timezone` 发送 |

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
│   ├── concurrency.rs           # 每账号 4 槽位并发租约队列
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
