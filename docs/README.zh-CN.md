# ccwatcher

一个单文件的解密代理，用于诊断 Claude Code 经第三方中转（relay）时数据流为何会静默断开（断流）。

Claude Code 通过 HTTPS + Server-Sent Events 与 Anthropic 的 Messages API 通信。当中间隔着一层
relay 时，一个响应流的结束方式客户端往往无法分辨：正常的 `message_stop`、没有 stop 事件的静默截断、
空闲卡死、TCP 重置，或是 HTTP 错误。ccwatcher 在本地为 relay 主机终结 TLS，读取原始的 SSE 报文，并
记录**每个流实际是怎么结束的**——这样你就能把 relay 端的截断和客户端主动取消区分开。

> English version: [../README.md](../README.md)

## 它做了什么

1. 从 `ANTHROPIC_BASE_URL`（或 `MON_TARGET`、或 `--target`）推导出 relay 主机。
2. 自愈本地 CA：一旦 leaf 证书的 SAN 与目标主机不匹配，就自动重新签发，因此切换 relay 无需手动干预。
3. 运行一个 `CONNECT` 代理：**只**解密 relay 主机，其余流量原样隧道透传，并对每个 SSE 响应的结束方式
   进行分类。
4. 可选地帮你带上 `HTTPS_PROXY` 与 `NODE_EXTRA_CA_CERTS` 启动 `claude`。
5. `--analyze` 从当天日志生成一份报告后退出。

## 安装

```
go build -o ccwatcher.exe ./cmd/ccwatcher
```

需要 Go 1.24+。无外部依赖——CA 与 leaf 证书全部用标准库 `crypto/x509` 管理（不依赖 openssl）。

## 用法

```
ccwatcher --target www.example.com   # 为该 relay 启动代理，然后运行 claude
ccwatcher --target host:port         # relay 使用非 443 端口
ccwatcher                            # 从 ANTHROPIC_BASE_URL 推导目标
ccwatcher --no-claude                # 仅代理（两个环境变量自己设置）
ccwatcher --analyze                  # 从当天日志打印报告后退出
```

### 配置

每个可调项都有三种设置方式，优先级从高到低：

1. 命令行参数，
2. 环境变量，
3. `.env` 文件中的值（真实环境变量优先于文件）。

| 参数 | 环境变量 | 默认值 | 含义 |
| --- | --- | --- | --- |
| `--target` | `MON_TARGET` / `ANTHROPIC_BASE_URL` | — | relay 主机（`host`、`host:port` 或 URL） |
| `--target-port` | `MON_TARGET_PORT` | `443` | relay 端口（覆盖 `--target` 里带的端口） |
| `--port` | `MON_PORT` | `8888` | 本地代理监听端口 |
| `--stall-ms` | `MON_STALL_MS` | `15000` | 判定为卡顿的空闲间隔（毫秒） |
| `--probe` | `MON_PROBE` | `false` | 是否启用带外可达性探测（默认关闭） |
| `--probe-ms` | `MON_PROBE_MS` | `5000` | 健康探测间隔（毫秒，仅在 `--probe` 开启时生效） |
| `--body` | `MON_BODY` | `full` | 请求/响应体记录量：`full` 或 `meta` |
| `--log-dir` | `MON_LOG_DIR` | `./logs` | 日志写入目录 |
| `--log-max-mb` | `MON_LOG_MAX_MB` | `32` | 单个日志文件超过该体积就轮转归档（`0` = 不轮转） |
| `--log-keep-days` | `MON_LOG_KEEP_DAYS` | `7` | 启动时清理超过该天数的日志（`0` = 全部保留） |
| `--env-file` | — | `.env` | 启动时加载的 dotenv 文件 |

目标优先级：`--target` 参数 > `MON_TARGET` 环境变量 > `ANTHROPIC_BASE_URL`。

把 `.env.example` 复制为 `.env` 并按需填写——工作目录下的 `.env` 会被自动加载。由于它通常存放
relay 主机等本地设置，`.env` 已被 gitignore；提交 `.env.example` 即可。

使用 `--no-claude` 时，在自己的终端里指向代理：

```
$env:HTTPS_PROXY = "http://127.0.0.1:<端口>"
$env:NODE_EXTRA_CA_CERTS = "<ca/ca-cert.pem 的路径>"
```

本地 CA 证书位于 `ca/` 下。在任何你想经代理转发的进程里信任它即可；ccwatcher 只解密所配置的 relay
主机，其余 CONNECT 目标一律作为不透明隧道透传。

## 输出

每个请求会记录两份，位于 `logs/` 下：

- `ccwatcher-<日期>.jsonl` —— 每次连接关闭一条结构化事件，供工具消费。
- `ccwatcher-<日期>.log` —— 每次连接一行人类可读记录。

两个文件都会自动轮转，长时间运行不会让单个文件无上限膨胀。UTC 日期变化时会自动切换到新一天的文件；活动文件体积超过 `--log-max-mb` 时会被改名归档到下一个空闲序号，然后开一个新文件继续写：

```
ccwatcher-2026-07-28.jsonl      <- 当前正在写入
ccwatcher-2026-07-28.1.jsonl    <- 已写满，归档
ccwatcher-2026-07-28.2.jsonl
```

`--analyze` 会按写入顺序读取当天的整个文件序列（先归档、后活动文件），所以轮转不会让分析漏掉数据。超过 `--log-keep-days` 的日志会在启动时清理，且只删除 `ccwatcher-*` 文件，目录里其他文件不受影响。

每个连接都会得到一个描述流结束方式的**判定（verdict）**：

| verdict | 含义 |
| --- | --- |
| `clean_stop:<reason>` | 以 `message_stop` 正常结束（`end_turn`、`tool_use` 等） |
| `truncated_no_stop` | 流体结束但没有 `message_stop`——即静默断流 |
| `stop_no_answer` | 带了正常的 `end_turn` 结束事件，却只有思考、没有正文也没有工具调用——疑似中转把上游截断的流伪造成了正常收尾 |
| `forged_stop:dangling_text` | 带了正常的 `end_turn`，但回答正文停在了悬空标记上（冒号、逗号等），后面既没有内容也没有工具调用——像是上游截断被中转伪造成了正常收尾 |
| `tool_args_incomplete` | 工具调用带了非空参数但 JSON 解析失败——中转可能把工具参数流拆断或截断了 |
| `tool_use_no_tool` | `stop_reason=tool_use` 却没有任何工具块——自相矛盾，收尾很可能是伪造的 |
| `tool_args_empty` | 工具有名字但参数为空——参数流可能被丢掉了（少数无参工具本就为空） |
| `stop_no_reason` | 收到了 `message_stop` 但整个流没有 `stop_reason`——流被拼装错了 |
| `stalled_then_close` | 空闲超过卡顿阈值后 FIN |
| `stalled_then_reset` | 空闲后收到 TCP RST |
| `server_reset` | 上游发来 TCP RST |
| `timeout` | 请求超时 |
| `sse_error:<type>` | 收到 SSE `error` 事件 |
| `http_error:<code>` | 非 2xx HTTP 状态（401/403/429/5xx 等） |
| `client_closed_first` | 服务端还没结束，客户端先挂断 |
| `upstream_error` | 代理无法完成上游请求 |
| `count_tokens_ok` | `count_tokens` 正常返回（普通 JSON，非流式，不参与断流判定） |
| `count_tokens_incomplete` | `count_tokens` 响应未拿到 `input_tokens` |
| `non_stream_ok` | `"stream":false` 的请求完整返回了 JSON 响应体——正常（本来就不发结束事件） |
| `non_stream_incomplete` | 非流式响应在读完响应体前就断了 |
| `upstream_end` | 上游关闭了连接，但流没有正常收尾 |

`--analyze` 会把这些判定按当天日志汇总，并对 HTTP 错误响应分组，让规律一目了然——连续的 502/504 指向
relay/网关，429 指向限流，401/403 指向鉴权。

### Token 用量

对于流式的 `/v1/messages` 响应，ccwatcher 直接从 SSE 线格式里读出 token 计数：`message_start`
事件带 `input_tokens` 和缓存计数（`cache_read_input_tokens`、`cache_creation_input_tokens`），
`message_delta` 事件带累计的 `output_tokens`。两处的计数**分开保存、绝不合并**：会改写协议的中转
可能在两处报出截然不同的数字，把它们折叠成一个字段会让同一字段的含义随流走到多远而改变，从而在跨记录
比较时产生虚假关联。这些数值会记录在两处：

- 人类可读日志行的结尾，如 `token[输入1200 输出48 缓存读3000]`；
- JSONL 事件里的 `sse.usageStart` 与 `sse.usageFinal` 两个对象（各含 `inputTokens`、
  `outputTokens`、`cacheReadTokens`、`cacheCreateTokens`），外加 `sse.usageSource` 标明
  提示侧计数取自哪个事件。两处的提示侧计数不一致时，`sse.usageMismatch` 置为 `true`——这是中转
  正在改写用量的指纹，意味着它报出的每个数字（包括 `stop_reason`）都是断言而非观测。

`--analyze` 会把当天到主机的所有流的 token 汇总，单列一段展示输入、输出、缓存和总量。若某个流在首个
usage 到达前就被截断，它不计入用量统计。

### 中转协议保真度

中转可以原封不动转发 Anthropic 的字节，也可以把每个 SSE 事件拆开再重新序列化——重签 message id、丢掉
Anthropic 一定会发的字段、重排 JSON 键、改写用量。ccwatcher 按流记录四个"重新序列化中转"的指纹，写在
JSONL 事件的 `sse` 下：

- `idShape` —— `message.id` 的形态：`anthropic`（`msg_…`）、`uuid`（被重签过的 id）或 `other`；
- `missingStopSeq` —— 收到的某个 `message_delta` 的 `delta` 里缺 `stop_sequence`（真正的 Anthropic
  delta 一定带它，不用时为 `null`）；
- `keysAlphabetical` —— 每个多键事件对象的键都按字母序到达，正是 Go map 重新编码时产生的形态；
- `sawPing` —— 流里至少出现过一次 `event: ping`（按字节转发的中转会把 Anthropic 的周期性 ping 一并转发）。

这些指纹在健康流和断流上都会出现，所以它们**绝不**是判定结果，也绝不进入疑似断流列表——一个在每条流上
都触发的信号什么也分类不了。它们的价值在于 `--analyze` 打印的一条会话级结论，单列在**中转协议保真度**
一段下：如果中转正在改写协议，那么它报出的 `stop_reason` 和 `usage` 就是中转自己的断言，而非对上游实际
所发内容的观测——这会把来自该中转的每一个 `clean_stop:end_turn` 重新框定为不可验证。

### 伪造工具结果回显

有些中转会把结构化的 Messages 对话**拍平成一整段纯文本转录**再喂给后端模型，且没有在角色边界上
设置 stop sequence。模型于是写**越过**了自己那一回合：先吐出一个字面的 `user` 角色标记，再伪造一段
`Tool results:` 块（`[Bash]` / `[Read]` 的输出、带行号的文件回显），有时还接着写回自己的下一个
assistant 回合——全都塞在同一个响应里。Claude Code 收到的是一个没有可执行工具的普通 `end_turn`，
于是表面症状就是"一个工具调用悄无声息地没了下文"。

ccwatcher 按流把它标记为 JSONL 事件里的 `sse.echoSuspected`。判据刻意保守：这一回合**没有**发起任何
真实工具调用，**且**回答正文的开头带有 harness 信封指纹——独占一行的裸 `user` / `assistant` 角色标记、
一个 `Tool results:` 头，或是带方括号的工具标签（`[Read]`/`[Bash]`）配合 `123\t…` 这种带行号的回显。
只记录布尔值，绝不记录被扫描的文本，因此 `MON_BODY=meta` 下同样成立。

这**不是**断流，也**绝不**作为判定结果：流确实是干净收尾的，`end_turn` 是对的——伪造工具结果和以
`end_turn` 收尾本就是同一件事的两面，把这种流叫"断了"是错的。`--analyze` 会把它们单列在**伪造工具结果
回显**一段下，与疑似断流列表分开，因为一个满是这种记录的运行，说明中转在拍平对话，而不是在丢流。

### 缓冲式假流

每条 `conn_close` 事件都带 `streamWindowMs`——即 `durationMs` 减 `ttfbMs`，也就是首字节到达之后
正文真正用于流式传输的时长。真正逐 token 的流会把大部分墙上时间花在这里（模型边生成边吐字）；而一个
把整份上游响应收全、再一次性冲刷出来的中转，会让这个窗口趋近于零——所有字节都是同一时刻到的。

`--analyze` 会在一个有分量的正文（超过 512 字节）在小于 200ms 的窗口内到达时，把该流标记为
**缓冲式假流**。这**不是**断流，也**绝不**作为判定结果——正文完整且正确，只是它的"流式"是假的。
它之所以值得关注，是因为一个从未真正流式过的流会让增量渲染失效，并把上游的卡顿藏在中转的缓冲区后面，
所以它被单列成一段，而不是进入疑似断流列表。

### 弱信号：短输出

一个以 `end_turn` 干净收尾、正文真实但非常短（输出不足 40 token）、且没有工具调用的流，会被记为
`sse.shortAnswer`。这是一个**弱**信号，**绝不**作为判定结果，也不进入疑似断流列表：一句简短的回答本身
再正常不过。它只有在作旁证时才有意义——当某次运行已经带有硬性的伪造收尾判定（`stop_no_answer`、
`forged_stop:*`、`tool_use_no_tool`）时，一批扎堆的短 `end_turn` 提示中转可能在**降级**收尾
（用简短或空洞的回复顶替真正的工作），而不是直接丢流。`--analyze` 会打印一行**弱信号：短输出**，
并说明当下适用哪种读法：有硬信号时，提示你把两者结合来看；没有时，则明确标注为"非断流"的基线，供日后
比较。

### 请求体捕获与 `MON_BODY`

`MON_BODY` 控制日志中记录多少请求/响应体（默认 `full`）：

- `full` —— 记录解密后的**请求**体（`reqSample`）和响应体（`bodySample`）。两者过长时都会
  同时保留**首尾两段**，中间用 `…[中间省略 N 字节]…` 标记注明确切丢掉了多少字节，这样截断的样本
  绝不会被误当成完整正文。请求体开头包含 Claude Code 每次 `/v1/messages` 调用发送的 `system`
  系统提示词和工具定义，结尾则是当前这一轮用户输入；响应体开头是 `message_start`（或错误类型），
  结尾是流实际如何结束的——断流判定的关键信号。切片会对齐到 UTF-8 字符边界，绝不会把多字节字符切断。
- `meta` —— 不记录请求体，只有当 relay 返回 HTTP 错误时才截取响应体开头的一小段（错误 JSON 是有用的部分）。

由于 `full` 会把解密后的系统提示词和对话内容写入 `ccwatcher-<日期>.jsonl`，请把 `logs/` 目录视为敏感数据。
如果你只需要流的判定结果、不想让提示词内容落盘，设置 `MON_BODY=meta`。

## 目录结构

```
cmd/ccwatcher/main.go      启动接线：flag 解析、进程编排
internal/
  config/                  配置与 relay 目标解析
  certs/                   本地 CA + 自愈 leaf 证书管理
  logx/                    双写 .jsonl + 人类可读 .log
  diag/                    SSE 解析、tool_use 追踪、verdict 分类
  proxy/                   CONNECT 代理：路由、TLS 终结、转发、日志、
                           空闲卡顿监视、带外可达性探测
  report/                  --analyze 报告生成
```

## 安全说明

- ccwatcher 按设计对 relay 主机做本地中间人。请把生成的 `ca/` 私钥留在自己机器上；任何信任它的东西都会
  信任 ccwatcher 签发的证书。
- 代理仅绑定 `127.0.0.1` 且无鉴权——它只应在你自己的机器上处理你自己的流量，不要暴露到网络上。
- 日志可能包含请求/响应元数据，分享前请先检查。

## 许可证

MIT —— 见 [../LICENSE](../LICENSE)。
