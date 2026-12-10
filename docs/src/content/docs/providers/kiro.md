---
title: Kiro
description: Configure Kiro (AWS CodeWhisperer/Q) authentication, credential reuse, model selection, thinking, and retry behavior.
---

Kiro uses AWS CodeWhisperer/Q's streaming endpoint at
`https://q.{api-region}.amazonaws.com` (`GenerateAssistantResponse`), backed
by AWS SSO-OIDC at `https://oidc.{region}.amazonaws.com`.

## Quick start

1. Install claude-code-proxy from this fork. The Homebrew tap, the release
   installer, and the upstream releases do not include Kiro.

   ```sh
   cargo install --git https://github.com/eoliphan/claude-code-proxy --locked
   ```

2. Sign in to Kiro. If kiro-cli or the Kiro IDE is already signed in, skip
   this step: the proxy uses that login. Otherwise run:

   ```sh
   claude-code-proxy kiro auth login
   ```

3. Start the proxy and keep it running:

   ```sh
   claude-code-proxy serve
   ```

4. In another terminal, start Claude Code:

   ```sh
   ANTHROPIC_BASE_URL=http://127.0.0.1:18765 \
   ANTHROPIC_AUTH_TOKEN=unused \
   ANTHROPIC_MODEL='kiro:claude-opus-5-5[1m]' \
   ANTHROPIC_DEFAULT_OPUS_MODEL='kiro:claude-opus-5-5[1m]' \
   ANTHROPIC_DEFAULT_SONNET_MODEL='kiro:claude-sonnet-5-5[1m]' \
   ANTHROPIC_DEFAULT_HAIKU_MODEL='kiro:claude-haiku-5-5[1m]' \
   ANTHROPIC_DEFAULT_FABLE_MODEL='kiro:claude-opus-5-5[1m]' \
   CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
   CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK=1 \
     claude
   ```

### Wrapper script

[`scripts/claude-kiro.sh`](https://github.com/eoliphan/claude-code-proxy/blob/main/scripts/claude-kiro.sh)
does steps 3 and 4: it starts the proxy if the port is free, sets the
variables above, and passes its arguments to `claude`.

```sh
curl -fsSL https://raw.githubusercontent.com/eoliphan/claude-code-proxy/main/scripts/claude-kiro.sh \
  -o ~/.local/bin/claude-kiro
chmod +x ~/.local/bin/claude-kiro
claude-kiro
```

## Account and authentication

Use an **AWS IAM Identity Center (org SSO)** account or an **AWS Builder
ID**:

```sh
claude-code-proxy kiro auth login
claude-code-proxy kiro auth status
claude-code-proxy kiro auth logout
```

When the proxy has no stored credential, it adopts an existing login on the
first request, in this order:

1. A valid **Kiro IDE** token (`~/.aws/sso/cache/kiro-auth-token.json`).
2. A **kiro-cli** login, read from its local SQLite credential store.
3. An expired credential from either source that can be refreshed.

The server never starts an interactive login. `kiro auth login` tries the
same reuse first, then runs the device-code flow. It prompts for your
organization's IAM Identity Center start URL, or press Enter to use Builder
ID instead. Choosing Builder ID skips the Kiro IDE token. `device` is the
same flow as `login`.

`logout` deletes the proxy's own credential. A Kiro IDE or kiro-cli login is
picked up again on the next request after a restart, so sign out there to
stop using it.

Ongoing token refresh follows the same order, plus a direct OIDC refresh
(IAM Identity Center credentials) or Kiro's desktop refresh endpoint
(credentials reused from a Google/GitHub social login). A successful direct
refresh writes the new tokens back into kiro-cli's database when it exists,
so both stay in sync. Concurrent requests share one refresh. See
[Files and storage](/reference/files-and-storage/) for exact credential
paths.

## Models

Kiro serves Claude Opus, Sonnet, and Haiku alongside third-party models
(DeepSeek, Kimi, MiniMax, GLM, Qwen). `claude-code-proxy models` lists the
IDs the proxy knows. At request time the proxy also checks your account's
`ListAvailableModels` answer.

Several Kiro model IDs (for example `claude-sonnet-5-5`) are identical to
Anthropic-style aliases. Use the `kiro:` prefix to select a Kiro model
regardless of alias configuration.

Setting `CCP_ALIAS_PROVIDER=kiro` (or `"aliasProvider": "kiro"`) routes bare
Anthropic-style aliases to Kiro:

| Alias | Kiro model |
| --- | --- |
| `opus`, `claude-opus-5-5`, `fable`, `claude-fable-*` | `claude-opus-5-5` |
| `claude-opus-5` | `claude-opus-5` |
| `claude-opus-4-7`, `claude-opus-4-8` | `claude-opus-4-8` |
| `sonnet`, `claude-sonnet-5`, `claude-sonnet-5-5` | `claude-sonnet-5-5` |
| `claude-sonnet-4-6` | `claude-sonnet-4-6` |
| `haiku`, `claude-haiku-4-5`, `claude-haiku-4-5-20251001`, `claude-haiku-5-5` | `claude-haiku-5-5` |

Kiro does not serve Fable. See [Models and routing](/using/models-and-routing/).

## Reasoning

Reasoning-capable Kiro models stream `<thinking>`-style tags (four
recognized tag-pair variants), which the proxy parses incrementally into
Claude Code thinking blocks.

## Tools and multimodal input

- Claude function tools and tool results translate to Kiro's tool-call
  shape.
- Kiro requires strictly alternating `userInputMessage` /
  `assistantResponseMessage` history; tool results are wrapped in
  synthetic user messages to preserve that alternation.
- Images are passed through.

## Retry behavior

Kiro's error handling is more specific than a generic backoff:

- `401` and `403` both trigger one refresh-and-retry, sharing a retry
  budget with stream-stall and empty-stream retries.
- `INSUFFICIENT_MODEL_CAPACITY` is retried up to 3 times with its own
  separate, dedicated backoff budget.
- `MONTHLY_REQUEST_COUNT` (quota exhaustion) is never retried and surfaces
  immediately.
- A plain 429 or 5xx (not an auth or capacity error) is not retried
  internally; it propagates immediately with any `Retry-After` header
  forwarded.

## Limitations

- Native Google/GitHub social login is not implemented directly. If
  you've already signed in that way through kiro-cli, credential reuse
  picks up and refreshes those tokens; the proxy just can't initiate that
  login itself.
- Count-tokens is a heuristic estimate. Kiro only reports
  `contextUsagePercentage`, not exact token counts.

See [Compatibility and limitations](/reference/compatibility-and-limitations/)
for shared boundaries and [Configuration](/reference/configuration/) for
defaults.
