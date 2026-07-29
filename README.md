# ccwatcher

A single-binary decrypting proxy that diagnoses why Claude Code streams silently
disconnect when routed through a third-party relay.

Claude Code talks to Anthropic's Messages API over HTTPS with Server-Sent Events.
When a relay sits in the middle, a response stream can end in ways the client can't
distinguish: a clean `message_stop`, a silent truncation with no stop event, an idle
stall, a TCP reset, or an HTTP error. ccwatcher terminates TLS for the relay host
locally, reads the raw SSE wire traffic, and records **how each stream actually
ended** — so you can tell a relay-side truncation apart from a client-side cancel.

[中文](docs/README.zh-CN.md)

## What it does

1. Derives the relay host from `ANTHROPIC_BASE_URL` (or `MON_TARGET`, or `--target`).
2. Self-heals a local CA: (re)signs the leaf cert whenever its SAN no longer matches
   the target host, so switching relays just works.
3. Runs a `CONNECT` proxy that decrypts **only** the relay host, tunnels everything
   else untouched, and classifies each SSE response's ending.
4. Optionally launches `claude` with `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` set for
   you.
5. `--analyze` prints a report from the day's log and exits.

## Install

```
go build -o ccwatcher.exe ./cmd/ccwatcher
```

Requires Go 1.24+. No external dependencies — the CA and leaf certs are managed with
the standard library's `crypto/x509` (no openssl).

## Usage

```
ccwatcher --target www.example.com   # start proxy for that relay, then run claude
ccwatcher --target host:port         # relay on a non-443 port
ccwatcher                            # derive the target from ANTHROPIC_BASE_URL
ccwatcher --no-claude                # proxy only (set the two env vars yourself)
ccwatcher --analyze                  # print a report from today's log and exit
```

### Configuration

Every tunable can be set three ways. Precedence, highest first:

1. a command-line flag,
2. an environment variable,
3. a value in a `.env` file (real environment variables win over the file).

| flag | env var | default | meaning |
| --- | --- | --- | --- |
| `--target` | `MON_TARGET` / `ANTHROPIC_BASE_URL` | — | relay host (`host`, `host:port`, or a URL) |
| `--target-port` | `MON_TARGET_PORT` | `443` | relay port (overrides a port from `--target`) |
| `--port` | `MON_PORT` | `8888` | local proxy listen port |
| `--stall-ms` | `MON_STALL_MS` | `15000` | idle gap that counts as a stall |
| `--probe` | `MON_PROBE` | `false` | enable the periodic reachability probe |
| `--probe-ms` | `MON_PROBE_MS` | `5000` | probe interval (only when `--probe` is on) |
| `--body` | `MON_BODY` | `full` | body capture: `full` or `meta` |
| `--log-dir` | `MON_LOG_DIR` | `./logs` | where logs are written |
| `--log-max-mb` | `MON_LOG_MAX_MB` | `32` | rotate the active log once it passes this size (`0` = never) |
| `--log-keep-days` | `MON_LOG_KEEP_DAYS` | `7` | delete logs older than this at startup (`0` = keep all) |
| `--env-file` | — | `.env` | dotenv file to load at startup |

Target precedence: `--target` flag > `MON_TARGET` env > `ANTHROPIC_BASE_URL`.

Copy `.env.example` to `.env` and fill in what you need — a `.env` in the working
directory is loaded automatically. Because it typically holds the relay host and
other local settings, `.env` is gitignored; commit `.env.example` instead.

With `--no-claude`, point your own shell at the proxy:

```
$env:HTTPS_PROXY = "http://127.0.0.1:<port>"
$env:NODE_EXTRA_CA_CERTS = "<path to ca/ca-cert.pem>"
```

The local CA cert lives under `ca/`. Trust it in whatever process you want to route
through the proxy; ccwatcher only decrypts the configured relay host and passes all
other CONNECT targets through as an opaque tunnel.

## Output

Every request is logged twice, under `logs/`:

- `ccwatcher-<date>.jsonl` — one structured event per connection close, for tooling.
- `ccwatcher-<date>.log` — a human-readable line per connection.

Both files roll over on their own so a long watch never grows one file without bound. The logger moves to a new date's files when the UTC day changes, and when the active file passes `--log-max-mb` it is renamed to the next free archive slot and a fresh file is started:

```
ccwatcher-2026-07-28.jsonl      <- active, being written
ccwatcher-2026-07-28.1.jsonl    <- filled, archived
ccwatcher-2026-07-28.2.jsonl
```

`--analyze` reads a day's whole series (archives in write order, then the active file), so rotation never hides part of a run. Logs older than `--log-keep-days` are deleted at startup; only `ccwatcher-*` files are ever removed, so anything else in the directory is left alone.

Each connection gets a **verdict** describing how the stream ended:

| verdict | meaning |
| --- | --- |
| `clean_stop:<reason>` | ended with `message_stop` (`end_turn`, `tool_use`, ...) |
| `stop_no_answer` | clean `end_turn` but only thinking — no answer text or tool call, a likely forged completion |
| `forged_stop:dangling_text` | clean `end_turn` but the answer text stops on a dangling marker (a colon, comma) with no tool call — an upstream truncation reforged into a clean stop |
| `tool_args_incomplete` | a tool call's non-empty arguments failed to parse as JSON — the tool stream was split or truncated |
| `tool_use_no_tool` | `stop_reason=tool_use` but no tool block at all — self-contradictory, so very likely forged |
| `tool_args_empty` | a named tool arrived with empty arguments — its argument stream was probably dropped |
| `stop_no_reason` | `message_stop` arrived but no `stop_reason` ever did — the stream was assembled wrong |
| `truncated_no_stop` | stream body ended with no `message_stop` — the silent disconnect |
| `stalled_then_close` | went idle past the stall threshold, then FIN |
| `stalled_then_reset` | went idle, then TCP RST |
| `server_reset` | upstream sent a TCP RST |
| `timeout` | request timed out |
| `sse_error:<type>` | an SSE `error` event was received |
| `http_error:<code>` | non-2xx HTTP status (401/403/429/5xx ...) |
| `client_closed_first` | the client hung up before the server finished |
| `upstream_error` | the proxy couldn't complete the upstream request |
| `count_tokens_ok` | a `/v1/messages/count_tokens` request returned normally |
| `count_tokens_incomplete` | a count_tokens request ended without an `input_tokens` count |
| `non_stream_ok` | a `"stream":false` request returned its whole JSON body — normal (it never sends `message_stop`) |
| `non_stream_incomplete` | a non-streaming response was cut off before the body finished |
| `upstream_end` | upstream closed the connection without the stream ending properly |

`--analyze` aggregates these across a day's log and groups HTTP-error responses so
patterns stand out — a run of 502/504 points at the relay/gateway, 429 at rate
limiting, 401/403 at auth.

### Token usage

For each `/v1/messages` stream, ccwatcher reads the token counts straight off the
wire — `message_start` carries the input and cache counts, `message_delta` carries
the running output count. The two sources are kept **separate**, never merged: a
relay that rewrites the protocol can report different figures in each, so folding
them into one field would make the same number mean different things depending on
how far the stream got. They appear in three places:

- the human-readable `.log` line, e.g. `token[输入1200 输出48 缓存读3000]`;
- the `.jsonl` event, under `sse`: `usageSource` names which event the prompt-side
  counts came from (`message_start` or `message_delta`), and `usageStart` /
  `usageFinal` hold each source's counts separately (`inputTokens`, `outputTokens`,
  `cacheReadTokens`, `cacheCreateTokens`). When the two disagree, `usageMismatch:
  true` is set — the fingerprint of a relay rewriting usage;
- the `--analyze` report, summed across the day into a **token usage** section.

Counts come from the relay's own SSE response, so a truncated stream reports the
most it acknowledged before the cut, and an error response reports nothing.

### count_tokens

`POST /v1/messages/count_tokens` is how Claude Code asks the relay for the current
context size to decide whether to auto-compact. It shares the `/v1/messages` prefix
but is a plain `{"input_tokens": N}` JSON response, not an SSE stream, so ccwatcher
handles it separately: it is never parsed as a stream and never misjudged as a
`truncated_no_stop` disconnect for lacking a `message_stop`. The returned `N` is
recorded as a structured `countTokens` field in the `.jsonl` event, shown as
`计数=N` on the human-readable line, and summarized (max/avg) under a **count_tokens
requests** section by `--analyze`. If this count looks far below the real context
size, that is a lead for "auto-compaction never fires".

### Relay protocol fidelity

A relay may forward Anthropic's bytes untouched, or it may unpack every SSE event
and re-serialize it — re-signing message ids, dropping fields Anthropic always
sends, reordering JSON keys, rewriting usage. ccwatcher records four fingerprints
of a re-serializing relay, per stream, in the `.jsonl` event under `sse`:

- `idShape` — the `message.id` form: `anthropic` (`msg_…`), `uuid` (a re-signed
  id), or `other`;
- `missingStopSeq` — a `message_delta` arrived whose `delta` lacked `stop_sequence`
  (a real Anthropic delta always carries it, `null` when unused);
- `keysAlphabetical` — every multi-key event object arrived with keys in
  alphabetical order, the shape a Go map produces on re-encode;
- `sawPing` — the stream carried at least one `event: ping` (a byte-forwarding
  relay relays Anthropic's periodic pings).

These fire on healthy and broken streams alike, so they are **never** a verdict and
never enter the suspected-disconnect list — a signal that triggers on every stream
classifies nothing. Their worth is one session-level conclusion `--analyze` prints
under a **relay protocol fidelity** section: if the relay is rewriting the protocol,
then its `stop_reason` and `usage` are the relay's own assertions, not observations
of what the upstream sent — which reframes every `clean_stop:end_turn` from that
relay as unverifiable.

### Forged tool-result echoes

Some relays flatten the structured Messages conversation into a single plain-text
transcript before handing it to the backend model, and forget to set a stop
sequence on the role boundaries. The model then writes *past* its own turn: it
emits a literal `user` role marker, fabricates a `Tool results:` block (`[Bash]` /
`[Read]` output, line-numbered file echoes), and sometimes swings back into another
assistant turn — all inside one response. Claude Code receives a plain `end_turn`
with no runnable tool, so the visible symptom is a tool call that silently went
nowhere.

ccwatcher flags this per stream as `sse.echoSuspected` in the `.jsonl` event. The
test is deliberately conservative: the turn made no real tool call **and** the head
of the answer text carries a harness-envelope fingerprint — a bare `user` /
`assistant` role marker on its own line, a `Tool results:` header, or a bracketed
tool tag (`[Read]`/`[Bash]`) paired with a `123\t…` line-numbered echo. Only the
boolean is logged, never the scanned text, so it holds under `MON_BODY=meta`.

This is **not** a disconnect and is **never** a verdict: the stream closed clean and
`end_turn` is correct — forging the tool result and ending on `end_turn` are two
faces of the same event, so it would be wrong to call the stream broken. `--analyze`
surfaces these under a **forged tool-result echoes** section, separate from the
suspected-disconnect list, because a run peppered with them means the relay is
flattening the conversation rather than dropping streams.

### Buffered fake-streams

Every `conn_close` event carries `streamWindowMs` — `durationMs` minus `ttfbMs`, the
time the body spent actually streaming after the first byte arrived. A genuine
token-by-token stream spends most of its wall time here (the model produces text as
it goes). A relay that collected the entire upstream response and then flushed it in
one burst leaves this near zero: all the bytes landed at once.

`--analyze` flags a stream as a **buffered fake-stream** when a sizable body (over
512 bytes) arrived inside a window under 200ms. This is **not** a disconnect and is
**never** a verdict — the body is complete and correct, only its "streaming" was
faked. It matters because a stream that never actually streamed defeats incremental
rendering and hides upstream stalls behind the relay's buffer, so it is surfaced in
its own section rather than the suspected-disconnect list.

### Weak signals: short answers

A stream that ends cleanly on `end_turn` with a real but very short answer (under 40
output tokens) and no tool call is recorded as `sse.shortAnswer`. This is a **weak**
signal and is **never** a verdict or in the suspected-disconnect list: a terse reply
is perfectly normal on its own. It earns attention only as corroboration — when a run
already carries a hard forged-completion verdict (`stop_no_answer`, `forged_stop:*`,
`tool_use_no_tool`), a cluster of short `end_turn`s suggests the relay is *degrading*
completions (substituting terse or empty replies for real work) rather than dropping
streams outright. `--analyze` prints a **weak signals: short answers** line that says
which reading applies: with a hard signal present it points you to read the two
together; with none, it is labeled a not-a-disconnect baseline for comparison.

### Body capture and `MON_BODY`

`MON_BODY` controls how much request/response body ends up in the log (default
`full`):

- `full` — record both the decrypted **request** body (`reqSample`) and the
  response body (`bodySample`). Both keep BOTH ends when too long, with a
  `…[中间省略 N 字节]…` marker naming exactly how many bytes were dropped, so a
  truncated sample is never mistaken for the whole body. The request head holds the
  `system` prompt and the tool definitions Claude Code sends on each `/v1/messages`
  call, while its tail holds the current user turn; the response head holds
  `message_start` (or an error's type) and its tail holds how the stream ended — the
  decisive signal for a 断流. Slicing is nudged to UTF-8 rune boundaries so a
  multibyte character is never split.
- `meta` — record no request body, and only capture a short leading slice of a
  response body when the relay returns an HTTP error (the error JSON is the useful
  part).

Because `full` writes the decrypted system prompt and conversation to
`ccwatcher-<date>.jsonl`, treat the `logs/` directory as sensitive. Set
`MON_BODY=meta` if you only need the stream verdicts and don't want prompt contents
on disk.

## Project layout

```
cmd/ccwatcher/main.go      startup wiring: flag parsing, process orchestration
internal/
  config/                  configuration and relay-target resolution
  certs/                   local CA + self-healing leaf cert management
  logx/                    dual .jsonl + human-readable .log writer
  diag/                    SSE parsing, tool_use tracking, verdict classification
  proxy/                   CONNECT proxy: routing, TLS termination, relay, logging,
                           idle-stall watcher, out-of-band reachability probe
  report/                  the --analyze report generator
```

## Security notes

- ccwatcher runs a local man-in-the-middle for the relay host by design. Keep the
  generated `ca/` private key on your own machine; anything that trusts it will trust
  certs ccwatcher signs.
- The proxy binds to `127.0.0.1` only and has no authentication — it is meant to run
  on your own machine for your own traffic, not to be exposed on a network.
- Logs can contain request/response metadata. Review before sharing.

## License

MIT — see [LICENSE](LICENSE).
