# Malaeloris

High-throughput offline block-cloning deduplicator for **OpenZFS** (and CoW Linux filesystems), written in **Rust**, featuring an embedded **TLS-enforced HTTPS live telemetry console**, automatic multi-IP SAN self-signed X.509v3 certificate provisioning, SSE live streaming, persistent binary caching, and first-startup admin password generation.

## Key Capabilities

- **Multi-Stage Parallel BLAKE3 Engine**:
  1. Device & hardlink-inode deduplicated directory walk (skipping `.zfs` snapshot control directories and special files), with optional `-x` / `--one-file-system` boundary enforcement and per-dataset ZFS `recordsize` detection.
  2. `4 KiB` head + `4 KiB` tail BLAKE3 edge pre-filter across `(st_dev, size)` candidate buckets so unique files avoid full disk reads.
  3. Work-stealing `rayon` parallel full-file and `recordsize`-aligned sub-file block hashing with `POSIX_FADV_DONTNEED` cold-scan hints (protecting hot ZFS ARC), a lock-free 2-bit saturating counting filter, bounded disk spooling for multi-TB datasets, and a **merged binary hash cache (`hash_cache.v2.bin`)** that works in `auto` and `block` modes without clobbering entries from other datasets.
- **OpenZFS 2.2 – 2.5 Kernel Cloning Architecture**:
  - **Preflight Fail-Fast & Per-Device Capability Caching**: Checks `/sys/module/zfs/version` and filesystem type before hashing so unsupported runs without `--allow-clone-fallback` fail immediately instead of wasting hours hashing.
  - **Snapshot-Aware Donor Selection**: Uses `statx` birth time (`btime`), `mtime`, `ctime`, and link count to clone *from* the oldest (most likely snapshot-pinned) file *into* newer copies, maximizing physical space reclamation.
  - **Contiguous Extent Coalescing & `FIEMAP` + Dedup Ledger**: Merges adjacent matching `recordsize` blocks into single multi-megabyte extent runs, skips already-shared physical extents (`FS_IOC_FIEMAP` + `dedup_ledger.v1.bin`), and keeps target descriptors `O_RDONLY` until cloning is actually required (avoiding spurious `IN_CLOSE_WRITE` events).
  - **Tier 1 (`FIDEDUPERANGE`)**: Atomically verifies byte equality and clones blocks inside the kernel without touching `mtime` (OpenZFS 2.5+, Btrfs, XFS).
  - **Tier 2 (`FICLONE` / `FICLONERANGE` via `--allow-clone-fallback`)**: For stable OpenZFS 2.2.3 – 2.4.x where `FIDEDUPERANGE` returns `EOPNOTSUPP`, acquires non-blocking `flock` locks, re-verifies `(size, mtime)` and byte equality (dropping page cache), and restores timestamps via `futimens` once per target file.
  - **Tier 3 (`--mode hardlink`)**: Locked, metadata-safe (`uid`, `gid`, `mode`, and xattrs verified unless `--ignore-metadata` is passed) atomic temporary-sibling `link()` + `rename()`.
- **Zero-Touch TLS, Auth & Hardened HTTP Server**:
  - Auto-generates a 10-year **ECDSA P-256 X.509v3 SAN self-signed certificate** (`tls/cert.pem`) populated with all non-loopback local interface IPs (`getifaddrs`), plus `--tls-cert` / `--tls-key` / `--regenerate-cert` flags.
  - Auto-generates a **24-character CSPRNG admin password** on first startup (600,000-iteration PBKDF2-HMAC-SHA256 in `auth.json` mode `0600`), serialized PBKDF2 login checks with bounded per-IP rate limiting, and an in-UI **Change Password** modal that securely wipes `initial-admin-credentials.txt`.
  - Strictly enforces HTTPS (`HTTP 308 Permanent Redirect` + `HSTS` on plaintext TCP peek), supports **HTTP/1.1 Keep-Alive**, pushes live telemetry over **Server-Sent Events (`GET /api/events`)**, enforces CSRF + `HttpOnly; Secure; SameSite=Strict` cookies, and restricts protected system paths (plus repeatable `--allowed-root`).
- **Live Telemetry & Appliance UX**:
  - Smooth progress percentage + ETA, `Top Space Savers` & `Top Directories` leaderboards, persisted `job_history.json`, and downloadable JSON/CSV reports (`/api/report.json`, `/api/report.csv`).
  - Graceful `SIGINT`/`SIGTERM`/`SIGHUP` cancellation flushing hash caches, ledger, and history.
  - Automatic startup detection for **EluvixOS Axonwall** / `nftables` drop rules on the HTTPS listen port, printing actionable remediation and SSH tunnel commands.

## Quickstart (Single Script)

```bash
chmod +x malaeloris.sh

# Dry-run scan on /tank/dataset with live HTTPS dashboard
./malaeloris.sh /tank/dataset --dry-run

# Execute block-cloning dedup on quiescent OpenZFS 2.2.3 - 2.4.x dataset + serve HTTPS UI
./malaeloris.sh /tank/dataset --allow-clone-fallback --listen 0.0.0.0:8443

# Stay within a single ZFS dataset (do not cross child mounts)
./malaeloris.sh /tank/dataset --one-file-system --allow-clone-fallback

# Headless one-shot CLI run (no web server)
./malaeloris.sh /tank/dataset --allow-clone-fallback --once
```

## Installing as a `systemd` Service

A ready-to-use unit file is provided at [contrib/malaeloris.service](contrib/malaeloris.service):

```bash
sudo install -m 0755 target/release/malaeloris /usr/local/bin/malaeloris
sudo install -m 0644 contrib/malaeloris.service /etc/systemd/system/malaeloris.service
sudo systemctl daemon-reload
sudo systemctl enable --now malaeloris.service
```

## Building & Testing Directly with Cargo

Requires Rust 1.75+ and OpenSSL headers (`libssl-dev` on Debian/Ubuntu, `openssl-devel` on RHEL/Fedora, `openssl-dev` on Alpine) plus `pkg-config`:

```bash
cargo test
cargo build --release
./target/release/malaeloris --help
```

## Operational Notes for OpenZFS & EluvixOS / Axonwall

1. **Enable Block Cloning**: Ensure `zpool get feature@block_cloning <pool>` is `enabled` or `active`, and `/sys/module/zfs/parameters/zfs_bclone_enabled` is `1` (default on OpenZFS 2.3+).
2. **Prune Old Snapshots First**: Blocks pinned by pre-existing ZFS snapshots remain allocated until those snapshots expire.
3. **Firewall / Axonwall**: On EluvixOS hosts where `axonwalld` refreshes `table inet axonwall` periodically, allow inbound TCP `8443` persistently in the EluvixOS Web Console (port `2966`) or access the UI via SSH port forwarding:
   ```bash
   ssh -L 8443:127.0.0.1:8443 <user>@<host>
   ```
4. **Measuring Reclaimed Physical Space**: Cloned blocks still appear at full logical size in `du`. Malaeloris tracks `zpool get bcloneused,bclonesaved,bcloneratio <pool>` deltas directly in the web console.

## License

GNU General Public License v3.0 (`GPL-3.0-only`). See [LICENSE](LICENSE).
