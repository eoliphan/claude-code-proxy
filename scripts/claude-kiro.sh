#!/usr/bin/env bash
# Run Claude Code on a Kiro subscription through a local claude-code-proxy.
#
# Usage: claude-kiro.sh [claude arguments...]
#
# Needs claude-code-proxy built with Kiro support, and a Kiro login from
# kiro-cli, the Kiro IDE, or `claude-code-proxy kiro auth login`.
# The environment applies to this Claude Code process only.
#
# Settings:
#   CLAUDE_KIRO_PORT  proxy port (default 18765)
#   CLAUDE_KIRO_BIN   proxy binary (default: claude-code-proxy on PATH)
set -euo pipefail

port="${CLAUDE_KIRO_PORT:-18765}"
proxy="${CLAUDE_KIRO_BIN:-claude-code-proxy}"

# The `kiro:` prefix forces Kiro routing. `[1m]` tells Claude Code to compact
# for a 1M context window; the proxy removes it.
opus='kiro:claude-opus-5-5[1m]'
sonnet='kiro:claude-sonnet-5-5[1m]'
haiku='kiro:claude-haiku-5-5[1m]'

port_open() {
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null
}

if ! command -v "$proxy" >/dev/null; then
  echo "claude-kiro: '$proxy' not found" >&2
  exit 1
fi

if ! "$proxy" kiro auth status >/dev/null 2>&1; then
  echo "claude-kiro: no Kiro login. Sign in with kiro-cli, or run:" >&2
  echo "  $proxy kiro auth login" >&2
  exit 1
fi

# A proxy already listening on the port is reused as it is.
if ! port_open; then
  nohup "$proxy" serve --no-monitor --port "$port" >/dev/null 2>&1 &
  for _ in {1..30}; do
    port_open && break
    sleep 0.5
  done
  if ! port_open; then
    echo "claude-kiro: proxy did not start. Run: $proxy serve --port $port" >&2
    exit 1
  fi
fi

export ANTHROPIC_BASE_URL="http://127.0.0.1:$port"
export ANTHROPIC_AUTH_TOKEN=unused
export ANTHROPIC_MODEL="$opus"
export ANTHROPIC_DEFAULT_OPUS_MODEL="$opus"
export ANTHROPIC_DEFAULT_SONNET_MODEL="$sonnet"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="$haiku"
export ANTHROPIC_DEFAULT_FABLE_MODEL="$opus"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK=1

exec claude "$@"
