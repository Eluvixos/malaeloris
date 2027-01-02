#!/usr/bin/env bash
# ==============================================================================
# malaeloris.sh — Single-command ZFS offline block-cloning launcher & preflight
# Repository: https://github.com/Eluvixos/malaeloris
# License: GPL-3.0-only
#
# Point at any ZFS dataset or directory path:
#   ./malaeloris.sh /tank/dataset
#   ./malaeloris.sh /tank/dataset --dry-run
#   ./malaeloris.sh /tank/dataset --allow-clone-fallback --listen 0.0.0.0:8443
#   ./malaeloris.sh /tank/dataset --once --allow-clone-fallback
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'EOF'
Usage:
  ./malaeloris.sh [TARGET_PATH] [MALAELORIS_OPTIONS...]

Examples:
  ./malaeloris.sh /tank/vms --dry-run
  ./malaeloris.sh /tank/data --allow-clone-fallback --listen 0.0.0.0:8443
  ./malaeloris.sh /tank/backups --mode file --allow-clone-fallback --once
  ./malaeloris.sh --reset-password

Behavior:
  1. Locates ./target/release/malaeloris (or builds it automatically via Cargo).
  2. Runs OpenZFS preflight checks on TARGET_PATH (block_cloning feature,
     zfs_bclone_enabled kernel param, recordsize, snapshot pin warnings, and
     baseline bclonesaved pool stats).
  3. Checks local nftables / EluvixOS Axonwall rules for the HTTPS listen port
     and warns immediately if inbound access is blocked.
  4. Auto-generates a 10-year ECDSA P-256 self-signed X.509v3 TLS certificate
     with all local interface IPs in SAN, plus a 24-character random admin
     password on first startup, strictly enforcing HTTPS.
EOF
  exit 0
fi

# Detect first non-flag argument as TARGET_PATH and parse --listen port for firewall check
TARGET_PATH=""
LISTEN_ADDR="0.0.0.0:8443"
SKIP_NEXT=""
for arg in "$@"; do
  if [[ -n "$SKIP_NEXT" ]]; then
    if [[ "$SKIP_NEXT" == "listen" ]]; then
      LISTEN_ADDR="$arg"
    fi
    SKIP_NEXT=""
    continue
  fi
  case "$arg" in
    -l|--listen)
      SKIP_NEXT="listen"
      ;;
    -s|--state-dir|-m|--mode|-b|--block-size|--min-size|-j|--threads|--allowed-root|--tls-cert|--tls-key)
      SKIP_NEXT="other"
      ;;
    -*)
      ;;
    serve|scan|reset-password)
      ;;
    *)
      if [[ -z "$TARGET_PATH" ]]; then
        TARGET_PATH="$arg"
      fi
      ;;
  esac
done

LISTEN_PORT="${LISTEN_ADDR##*:}"
LISTEN_HOST="${LISTEN_ADDR%:*}"

if [[ -n "$TARGET_PATH" ]]; then
  if [[ ! -e "$TARGET_PATH" ]]; then
    echo "[malaeloris.sh] Error: Target path does not exist: $TARGET_PATH" >&2
    exit 1
  fi

  echo "[malaeloris.sh] Preflight inspection on: $TARGET_PATH"
  if command -v df >/dev/null 2>&1; then
    FS_LINE="$(df -PT "$TARGET_PATH" 2>/dev/null | awk 'NR==2 {print $1, $2, $7}' || true)"
    if [[ -n "$FS_LINE" ]]; then
      read -r FS_SRC FS_TYPE FS_MNT <<<"$FS_LINE"
      echo "[malaeloris.sh] Backing filesystem: type=$FS_TYPE source=$FS_SRC mount=$FS_MNT"
      if [[ "$FS_TYPE" == "zfs" ]] && command -v zfs >/dev/null 2>&1 && command -v zpool >/dev/null 2>&1; then
        ZPOOL_NAME="${FS_SRC%%/*}"
        RECSIZE="$(zfs get -Hp -o value recordsize "$FS_SRC" 2>/dev/null || echo "unknown")"
        SNAP_CNT="$(zfs list -H -t snapshot -o name -d 1 "$FS_SRC" 2>/dev/null | wc -l | tr -d ' ')"
        BCLONE_FEAT="$(zpool get -Hp -o value feature@block_cloning "$ZPOOL_NAME" 2>/dev/null || echo "unknown")"
        BCLONE_SAVED="$(zpool get -H -o value bclonesaved "$ZPOOL_NAME" 2>/dev/null || echo "0")"
        echo "[malaeloris.sh] ZFS pool=$ZPOOL_NAME dataset=$FS_SRC recordsize=$RECSIZE feature@block_cloning=$BCLONE_FEAT bclonesaved=$BCLONE_SAVED snapshots=$SNAP_CNT"

        if [[ -r /sys/module/zfs/parameters/zfs_bclone_enabled ]]; then
          KMOD_BCLONE="$(tr -d '[:space:]' </sys/module/zfs/parameters/zfs_bclone_enabled)"
          if [[ "$KMOD_BCLONE" != "1" && "${KMOD_BCLONE^^}" != "Y" ]]; then
            echo "[malaeloris.sh] WARNING: /sys/module/zfs/parameters/zfs_bclone_enabled=$KMOD_BCLONE (enable it for block cloning)." >&2
          fi
        fi

        if [[ "$SNAP_CNT" -gt 0 ]]; then
          echo "[malaeloris.sh] NOTE: $SNAP_CNT snapshot(s) exist on $FS_SRC; blocks pinned by older snapshots only free space once expired." >&2
        fi
      fi
    fi
  fi
fi

# Non-interactive Axonwall / nftables preflight check for non-loopback HTTPS binds
if [[ "$LISTEN_HOST" != "127.0.0.1" && "$LISTEN_HOST" != "::1" && "$LISTEN_HOST" != "[::1]" && "$LISTEN_PORT" =~ ^[0-9]+$ ]]; then
  NFT_OUT=""
  if command -v nft >/dev/null 2>&1; then
    if [[ "$(id -u)" -eq 0 ]]; then
      NFT_OUT="$(nft list table inet axonwall 2>/dev/null || true)"
    elif command -v sudo >/dev/null 2>&1; then
      NFT_OUT="$(sudo -n nft list table inet axonwall 2>/dev/null || true)"
    fi
  fi
  if [[ -n "$NFT_OUT" ]] && echo "$NFT_OUT" | grep -q "policy drop"; then
    if ! echo "$NFT_OUT" | grep -E "dport.*accept" | grep -Eq "(^|[^0-9])${LISTEN_PORT}([^0-9]|$)"; then
      echo "[malaeloris.sh] WARNING: Axonwall firewall ('table inet axonwall') appears to drop TCP port ${LISTEN_PORT}." >&2
      echo "[malaeloris.sh]   Persistent fix: allow inbound TCP ${LISTEN_PORT} in EluvixOS Web Console (port 2966)." >&2
      echo "[malaeloris.sh]   Tunnel option : ssh -L ${LISTEN_PORT}:127.0.0.1:${LISTEN_PORT} ${USER:-user}@<host>" >&2
    fi
  fi
fi

# Locate or build the release binary
BIN=""
if [[ -x "$SCRIPT_DIR/target/release/malaeloris" ]]; then
  BIN="$SCRIPT_DIR/target/release/malaeloris"
elif command -v malaeloris >/dev/null 2>&1; then
  BIN="$(command -v malaeloris)"
elif [[ -f "$SCRIPT_DIR/Cargo.toml" ]]; then
  if command -v cargo >/dev/null 2>&1; then
    echo "[malaeloris.sh] Building optimized release binary with Cargo..."
    (cd "$SCRIPT_DIR" && cargo build --release)
    BIN="$SCRIPT_DIR/target/release/malaeloris"
  else
    echo "[malaeloris.sh] Error: 'malaeloris' binary not found and 'cargo' is not installed." >&2
    echo "Install Rust via https://rustup.rs and re-run ./malaeloris.sh" >&2
    exit 1
  fi
else
  echo "[malaeloris.sh] Error: Could not find 'malaeloris' binary or Cargo.toml in $SCRIPT_DIR." >&2
  exit 1
fi

exec "$BIN" "$@"
