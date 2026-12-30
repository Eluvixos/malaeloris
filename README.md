# Malaeloris

High-throughput offline block-cloning deduplicator for **OpenZFS** (and CoW Linux filesystems), written in **Rust**, featuring an embedded **TLS-enforced HTTPS live telemetry console**, automatic self-signed X.509v3 certificate provisioning, and first-startup admin password generation.

## Key Capabilities

- **Multi-Stage Parallel BLAKE3 Engine**:
  1. Device & hardlink-inode deduplicated directory walk (skipping `.zfs` snapshot control directories and special files).
  2. `4 KiB` head + `4 KiB` tail BLAKE3 edge pre-filter across `(st_dev, size)` candidate buckets so unique files avoid full disk reads.
  3. Work-stealing `rayon` parallel full-file and `recordsize`-aligned sub-file block hashing with `POSIX_FADV_DONTNEED` cold-scan hints (protecting hot ZFS ARC) and a persistent incremental hash cache (`hash_cache.tsv`).
- **OpenZFS 2.2 – 2.5 Kernel Cloning Architecture**:
  - **Tier 1 (`FIDEDUPERANGE`)**: Atomically verifies byte equality and clones blocks inside the kernel without touching `mtime` (supported on OpenZFS 2.5 / upstream `#18745`, Btrfs, and XFS).
  - **Tier 2 (`FICLONE` / `FICLONERANGE` via `--allow-clone-fallback`)**: For stable OpenZFS 2.2.3 – 2.4.x where `FIDEDUPERANGE` returns `EOPNOTSUPP`, acquires non-blocking `flock` locks, re-verifies `fstat` `(size, mtime)` and byte-for-byte range equality right before cloning, and restores original timestamps via `futimens`.
  - **Tier 3 (`--mode hardlink`)**: Atomic temporary-sibling `link()` + `rename()` for strictly immutable file stores with zero BRT metadata overhead.
- **Zero-Touch TLS & Authentication Security**:
  - Auto-generates a 10-year **ECDSA P-256 X.509v3 SAN self-signed certificate** (`tls/cert.pem`) and `0600` private key (`tls/key.pem`) on first startup.
  - Auto-generates a **24-character CSPRNG admin password** on first startup, stores only a **600,000-iteration PBKDF2-HMAC-SHA256** hash in `auth.json` (`0600`), and writes a one-time `0600` bootstrap notice in `initial-admin-credentials.txt`.
  - Strictly enforces HTTPS on the listening port: any accidental plaintext `http://` request on the port is detected via TCP peek before TLS handshake and redirected via `HTTP 308 Permanent Redirect` + `Strict-Transport-Security`. Sessions use `HttpOnly; Secure; SameSite=Strict` cookies, CSRF tokens (`X-CSRF-Token`), and per-IP login rate limiting.

## Quickstart (Single Script)

Point `./malaeloris.sh` at any ZFS dataset mountpoint or directory path:

```bash
chmod +x malaeloris.sh

# Dry-run scan on /tank/dataset with live HTTPS dashboard on https://0.0.0.0:8443
./malaeloris.sh /tank/dataset --dry-run

# Execute block-cloning dedup on quiescent OpenZFS 2.2.3 - 2.4.x dataset + serve HTTPS UI
./malaeloris.sh /tank/dataset --allow-clone-fallback --listen 0.0.0.0:8443

# Headless one-shot CLI run (no web server)
./malaeloris.sh /tank/dataset --allow-clone-fallback --once
```

## Building & Testing Directly with Cargo

Requires Rust 1.75+ and OpenSSL headers (`libssl-dev` on Debian/Ubuntu, `openssl-devel` on RHEL/Fedora, `openssl-dev` on Alpine) plus `pkg-config`:

```bash
cargo test
cargo build --release
./target/release/malaeloris --help
```

## Operational Notes for OpenZFS

1. **Enable Block Cloning**: Ensure `zpool get feature@block_cloning <pool>` is `enabled` or `active`, and `/sys/module/zfs/parameters/zfs_bclone_enabled` is `1` (default on OpenZFS 2.3+).
2. **Prune Old Snapshots First**: Blocks pinned by pre-existing ZFS snapshots remain allocated until those snapshots expire. Malaeloris automatically checks snapshot counts on the target ZFS dataset and warns in both CLI preflight and the HTTPS UI.
3. **Dataset Boundaries**: Linux VFS restricts `FICLONE` / `FICLONERANGE` / `FIDEDUPERANGE` to files within the same mounted ZFS dataset (`st_dev`) sharing the same `recordsize`.
4. **Measuring Reclaimed Physical Space**: Cloned blocks still appear at full logical size in `du`. Malaeloris tracks `zpool get bcloneused,bclonesaved,bcloneratio <pool>` deltas directly in the web console.

## License

GNU General Public License v3.0 (`GPL-3.0-only`). See [LICENSE](LICENSE).
