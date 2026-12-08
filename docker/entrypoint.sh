#!/bin/sh
set -eu

# Docker-focused defaults aligned with Dockerfile's non-root /data volume.
: "${BACKDIT_CONFIG_DIR:=/data}"
: "${BACKDIT_DATA_DIR:=/data}"
: "${BACKDIT_CHUNKS_DIR:=/data/chunks}"
: "${BACKDIT_API_BIND:=0.0.0.0}"
: "${BACKDIT_API_PORT:=9011}"
: "${BACKDIT_P2P_PORT:=9010}"
: "${BACKDIT_AUTO_INIT:=0}"

# Honor BACKDIT_OFFERED_STORAGE_GB first, falling back to BACKDIT_QUOTA_GB for compatibility.
RESOLVED_QUOTA_GB="${BACKDIT_OFFERED_STORAGE_GB:-${BACKDIT_QUOTA_GB:-10}}"

export BACKDIT_CONFIG_DIR
export BACKDIT_DATA_DIR
export BACKDIT_CHUNKS_DIR
export BACKDIT_API_BIND
export BACKDIT_API_PORT
export BACKDIT_P2P_PORT
export BACKDIT_AUTO_INIT

# Fail fast with an actionable hint if a host bind mount is not writable by uid 10001.
for dir in "$BACKDIT_CONFIG_DIR" "$BACKDIT_DATA_DIR"; do
  if [ ! -d "$dir" ] || [ ! -w "$dir" ]; then
    echo "Backdit: ERROR - '$dir' is not writable by uid $(id -u):$(id -g)." >&2
    echo "If using a host bind mount (e.g. ./backdit-data:/data), run on the host first:" >&2
    echo "  sudo mkdir -p /path/to/backdit-data && sudo chown -R 10001:10001 /path/to/backdit-data" >&2
    exit 1
  fi
done

CONFIG_PATH="$BACKDIT_CONFIG_DIR/config.toml"
IDENTITY_PATH="$BACKDIT_CONFIG_DIR/identity.bundle"

# If not initialized, either recover from mnemonic or auto-init.
if [ ! -f "$CONFIG_PATH" ] || [ ! -f "$IDENTITY_PATH" ]; then
  echo "Backdit: node not initialized (missing config.toml or identity.bundle)" >&2

  if [ -n "${BACKDIT_MNEMONIC_FILE:-}" ]; then
    echo "Backdit: recovering node from BACKDIT_MNEMONIC_FILE" >&2
    backdit recover \
      --mnemonic-file "$BACKDIT_MNEMONIC_FILE" \
      --data-dir "$BACKDIT_DATA_DIR" \
      --chunks-dir "$BACKDIT_CHUNKS_DIR" \
      --quota-gb "$RESOLVED_QUOTA_GB" \
      --port "$BACKDIT_P2P_PORT"
  elif [ -n "${BACKDIT_MNEMONIC:-}" ]; then
    echo "Backdit: recovering node from BACKDIT_MNEMONIC via private temp file" >&2
    TMP_MNEMONIC=""
    cleanup_mnemonic() {
      if [ -n "$TMP_MNEMONIC" ] && [ -f "$TMP_MNEMONIC" ]; then
        rm -f "$TMP_MNEMONIC"
      fi
    }
    trap cleanup_mnemonic EXIT HUP INT TERM
    TMP_MNEMONIC=$(
      umask 077
      TMP_FILE=$(mktemp "${TMPDIR:-/tmp}/backdit-mnemonic.XXXXXX")
      printf '%s\n' "$BACKDIT_MNEMONIC" > "$TMP_FILE"
      printf '%s' "$TMP_FILE"
    )
    unset BACKDIT_MNEMONIC
    backdit recover \
      --mnemonic-file "$TMP_MNEMONIC" \
      --data-dir "$BACKDIT_DATA_DIR" \
      --chunks-dir "$BACKDIT_CHUNKS_DIR" \
      --quota-gb "$RESOLVED_QUOTA_GB" \
      --port "$BACKDIT_P2P_PORT"
    cleanup_mnemonic
    trap - EXIT HUP INT TERM
  elif [ "$BACKDIT_AUTO_INIT" = "1" ]; then
    echo "Backdit: auto-initializing node (BACKDIT_AUTO_INIT=1)" >&2
    echo "Backdit: IMPORTANT - capture recovery words from logs or $BACKDIT_CONFIG_DIR/recovery_words.txt" >&2
    backdit init \
      --non-interactive \
      --accept-recovery-words-risk \
      --data-dir "$BACKDIT_DATA_DIR" \
      --chunks-dir "$BACKDIT_CHUNKS_DIR" \
      --quota-gb "$RESOLVED_QUOTA_GB" \
      --port "$BACKDIT_P2P_PORT" \
      --print-mnemonic
  else
    echo "Backdit: initialization required." >&2
    echo "Set BACKDIT_AUTO_INIT=1 (auto-generate new recovery words), BACKDIT_MNEMONIC_FILE, OR BACKDIT_MNEMONIC (recover)." >&2
    echo "Then restart the container." >&2
    exit 1
  fi
fi

# Unconditionally clear BACKDIT_MNEMONIC so initialized container restarts never expose
# the recovery mnemonic in the running daemon's environment.
unset BACKDIT_MNEMONIC

exec backdit daemon "$@"
