# Site Mover

Enterprise-grade clean migration, rebuild, and real-time one-way HMAC-SHA256 sync plugin for **WordPress** and **WooCommerce** (`v7.1.0`).

- **Repository:** https://github.com/diswebir/site-mover
- **Main plugin file:** `site-mover.php`
- **Text domain:** `site-mover`
- **Requirements:** WordPress 6.0+, PHP 7.4+, WooCommerce 7.0+ (optional for non-store sites)
- **License:** GPL-2.0-or-later

## Key Capabilities

- **Granular 5-Step Export Wizard & 2-Step Import Inspection** with live DB counts, reusable configuration profiles, date-range filters, and order-status filters.
- **Strict Role Guard** blocking `administrator` and `super_admin` migration by default.
- **AES-256-GCM Encrypted Backups** (`PBKDF2-HMAC-SHA256`, 100k iterations, passphrase verifier) across Export, Import, and WP-CLI.
- **Deterministic PII Anonymizer** for GDPR-safe staging imports while preserving relational joins across users, orders, and comments.
- **Smart Conflict Resolution Policy** (`skip` / `update` / `merge_meta`) and **1-Click Safe Rollback Journal** (deletes only records created by that import; never removes administrators).
- **Original-Only Media Filter & URL Remapper** excluding generated thumbnails/`-scaled` files, supporting nested Gutenberg blocks and Persian/UTF-8 paths.
- **Navigation Menus & Site Settings Migration** plus **301 Redirect Map Exporter** (`Redirection JSON`, `CSV`, `.htaccess`, `Nginx`).
- **One-Way Real-Time Live Sync & Diff Engine** (`HMAC-SHA256`, anti-replay nonce cache, multi-target profiles, coupons/reviews sync, destination orphan detection, and exponential-backoff retry queue).
- **WP-Cron Scheduled Backups, Retention Pruning & Email/Webhook Notifications**.
- **Post-Import Integrity Score (0–100%), RTL Printable HTML Audit Certificate & System Diagnostics Report**.
- **Zero-Footprint Uninstall** via `uninstall.php`.

## Installation

1. Copy or clone this repository into `wp-content/plugins/site-mover`:
   ```bash
   git clone https://github.com/diswebir/site-mover.git wp-content/plugins/site-mover
   ```
2. Activate **Site Mover** from **Plugins** in WordPress Admin.
3. Open **انتقال سایت (Site Mover)** from the WordPress dashboard sidebar.

> For large backups exceeding PHP upload limits, place ZIP files inside `wp-content/uploads/site-mover-inbox/` and select them directly in the Import tab.

## WP-CLI

```bash
wp site-mover health [--format=json] [--diagnostics]
wp site-mover export [--profile=slug] [--roles=customer] [--date-from=2026-01-01] [--passphrase=SECRET] [--anonymize=1] [--label=pre-redesign] [--published-only=1]
wp site-mover inspect --file=/path/to/export.zip [--passphrase=SECRET]
wp site-mover import --file=/path/to/export.zip [--roles=customer] [--conflict=skip|update|merge_meta] [--passphrase=SECRET] [--dry-run=1] [--export-redirects=redirection_json]
wp site-mover rollback [--list] [--journal=import_xxx] [--dry-run=1]
wp site-mover history [--limit=20] [--clear=1]
wp site-mover schedule [--run-now=1] [--enable=1|0] [--recurrence=daily|twicedaily|weekly] [--retention=5]
wp site-mover cleanup
wp site-mover sync_ping [--allow-local=1]
wp site-mover sync_diff [--allow-local=1]
wp site-mover sync_push --entity=product --id=123 [--taxonomy=product_cat] [--allow-local=1]
wp site-mover sync_retry [--allow-local=1] [--respect-backoff=1]
wp site-mover send_backup --file=/path/to/export.zip [--target=<id>] [--remote-url=<url> --secret=<secret>] [--chunk-kb=512] [--allow-local=1] [--ssl-verify=1] [--format=json]
```

## Automated Tests

Site Mover includes a standalone 113-test TDD suite that runs without a live WordPress database:

```bash
php -d error_reporting=E_ALL -d display_errors=1 tests/run-tests.php
```

## CI/CD & Automatic WordPress Releases

- **CI (`.github/workflows/ci.yml`):** Runs on every push/PR to `main`. Lints all PHP files and runs the 113-test suite across PHP `7.4`, `8.1`, `8.2`, `8.3`, and `8.4`, checks `assets/js/admin.js` syntax with Node.js, and builds/verifies a clean WordPress-installable ZIP artifact (`site-mover-wp-package`).
- **Release (`.github/workflows/release.yml`):** Automatically validates version parity across `site-mover.php` (`Version:` and `SM_VERSION`), `readme.txt` (`Stable tag:`), and `languages/site-mover.pot` (`Project-Id-Version`), runs lint & tests, builds `site-mover-<VERSION>.zip` (extracting strictly into `site-mover/`) plus its `.sha256` checksum, and publishes GitHub Release `v<VERSION>` with changelog notes extracted from `readme.txt`.
  - Pushing a version bump to `main` or pushing a matching tag (`vX.Y.Z`) automatically creates the release if it does not exist yet.
  - Trigger manually from **Actions → Release WordPress Plugin** with `force_rebuild: true` to rebuild and overwrite assets for an existing release.
- **Build locally:**
  ```bash
  php .github/scripts/build-wp-zip.php --output-dir=dist --notes-file=dist/release-notes.md
  ```
