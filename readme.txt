=== Site Mover ===
Contributors: diswebir
Tags: woocommerce, migration, export, import, rebuild
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 7.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Clean, granular, role-guarded WordPress & WooCommerce migration toolkit with original-only media extraction, interactive import checklists, and WP-CLI.

== Description ==

Site Mover helps developers and store owners rebuild bloated WordPress & WooCommerce sites onto a fresh, clean database without migrating legacy page-builder junk or cropped thumbnails.

**Key Capabilities (All Individually Toggleable on Both Export & Import):**

* **Granular Export & Import Checklists:** Choose exactly which modules and capabilities to include when exporting, and inspect any backup ZIP before importing to choose which items to restore.
* **Strict Role Guard:** Blocks privileged roles (`administrator`, `super_admin`) by default and verifies every exported and imported user.
* **Business-Key Relational Integrity:** Preserves relationships via Email & Normalized Mobile (users), SKU & Slug (products/variations), and original Order Numbers (`woocommerce_order_number`).
* **Financial & Legal Order Fidelity:** Preserves payment gateway transaction metadata (`_transaction_id`, `Authority`, `RefID`, `RRN`, etc.), postal tracking codes, order notes (`order_note`), refunds, fee/tax/coupon items, per-user coupon `_used_by` records, and customer wallet balances/ledgers.
* **Original-Only Media Filter:** Uses `wp_get_original_image_path()` to archive only original files (excluding WordPress/WooCommerce cropped and `-scaled` derivatives).
* **Row-Level Chunked AJAX, Server Inbox & WP-CLI:** Supports large stores with configurable batch sizes, server-side ZIP inbox (`uploads/site-mover-inbox/`), and `wp site-mover` CLI commands.
* **Live Inventory Protection:** Suppresses `woocommerce_can_reduce_order_stock` during historical order import.
* **Zero-Footprint Uninstall:** Cleanly removes plugin options and temporary workspaces via `uninstall.php`.

== Installation ==

1. Upload `site-mover.zip` via **Plugins > Add New > Upload Plugin** and activate it.
2. Vazirmatn variable fonts (`vazirmatn-arabic.woff2`, `vazirmatn-latin-ext.woff2`, `vazirmatn-latin.woff2`) are already bundled in `assets/fonts/vazirmatn/` for the RTL Persian interface.
3. Navigate to **Site Mover** in your WordPress Dashboard.

== Frequently Asked Questions ==

= Does this plugin modify my database schema? =
No. Site Mover uses standard WordPress and WooCommerce APIs (`wc_get_orders()`, `wc_create_order()`, `wp_insert_user()`, `wp_insert_post()`) and never runs `DROP`, `TRUNCATE`, or `ALTER TABLE`.

= Can I import a ZIP larger than my PHP upload_max_filesize? =
Yes. Upload the ZIP via FTP/File Manager into `wp-content/uploads/site-mover-inbox/` and select it directly inside the Import tab, or use `wp site-mover import --file=/path/to/export.zip`.

== Changelog ==

= 7.1.0 =
* **Direct Backup Transfer to Destination (`SM_Backup_Transfer`):** Added authenticated, chunked (`256 KB`–`2 MB`, default `512 KB`) backup ZIP transfer over the existing HMAC-SHA256 v2 signed REST channel (`POST /wp-json/site-mover/v1/upload-backup`) delivering backups directly into the destination site's protected `uploads/site-mover-inbox/`.
* **Integrity & Security Hardening:** Added per-chunk and full-file `SHA-256` verification, idempotent retry of the previous chunk on transient network drops, `init`/`chunk`/`finalize`/`abort` session ownership checks (bound to source host on destination and admin user transient on source), metadata-only ZIP validation (`manifest.json`, symlink, Zip Slip, and Zip Bomb guards), disk-space preflight check, collision-safe unique inbox naming (never overwrites existing backups), non-leaky server-side destination resolution (`active`, `target:<id>`, `custom`), and `sm_xfer_session_` transient cleanup in `uninstall.php`.
* **RTL Admin Modal & WP-CLI:** Added **Send to Destination** triggers in Export Wizard Step 5 and Tab 4 Managed Archives, an accessible RTL modal (`#sm-send-backup-modal`) with destination selector, masked secret input, connection test, chunk size selector, live progress bar, cancel/abort cleanup, and `backup_sent`/`backup_received` history labels, plus `wp site-mover send_backup`.
* **Tests:** Added 6 end-to-end and security unit tests (`test_xfer_01`–`test_xfer_06`), expanding the standalone TDD suite to 113 passing tests.

= 7.0.1 =
* **Security & Crypto Hardening:** Strengthened Anti-SSRF cloud metadata protection (`169.254.0.0/16`, `100.100.100.200`, obfuscated octal/hex/decimal/shorthand IPv4, IPv6 zone IDs, `fd00:ec2::254`, `fe80::/10`, `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, backslash/userinfo bypasses, and DNS A/AAAA resolution); added `SM_Security::is_privileged_user()` to block collisions against custom privileged roles across Importer and Live Sync; bound HMAC v2 signatures to endpoint with v1 backward compatibility; validated password hashes and suppressed email/password-change emails on user sync; enforced `http`/`https` webhook schemes and recursively redacted sensitive context keys; isolated ZIP download nonce, masked `shared_secret`, added `Referrer-Policy: no-referrer` and RFC 5987 UTF-8 download headers, and hardened GitHub Actions `release.yml`.
* **Data Integrity & Migration Fixes:** Added `_yoast_wpseo_desc` to allowed SEO meta; extracted bare and inline upload URLs in `SM_Media_Filter`; supported custom source upload prefixes, protocol-relative URLs, and percent-encoded UTF-8 media remapping; removed fatal private `SM_Meta_Filter::unwrap()` call in `SM_Exporter`, preserved line/fee `taxes`, shipping `meta`, and coupon `post_date_gmt`, and validated archive writes/checksums; sorted pages hierarchically before chunking, preserved existing `post_parent` under `merge_meta`, merged built-in post type custom taxonomies in `persist_imported_cpt_schema()`, verified `file_exists()` on media dedup, used single-save `new WC_Order()` with stock/coupon-usage guards and shipping tax key `1`, improved nav menu dedup and `nav_menu_locations` preservation, guarded `show_on_front='page'` when IDs are 0, moved rollback journal entities to split `sm_import_journal_*` options (with inline fallback and uninstall cleanup), and percent-encoded non-ASCII bytes in Apache/Nginx redirects per RFC 9110.
* **Sync & Fault-Tolerance Fixes:** Scoped failed-queue keys by target URL with `suppress_alert`, `page_path`, `max_retries_alerted` (alert once), and legacy key cleanup; added atomic token-locked retry/scheduler locks with SQL CAS stale cleanup and object-cache invalidation (`wp_cache_delete`); added `flush_queue()` 18s budget & circuit breaker and `retry_failed_queue()` 240s budget; prevented nested page slug fallback to root pages, rejected trashed/auto-draft coupons, hooked `woocommerce_order_note_added`, filtered `comment_type` in review sync with `trash`/`spam` propagation, stopped false orphans on truncated Live Diff scans, required `.zip` presence in scheduled retention pruning, and buffered unpersisted log entries in `SM_Logger` without drops or duplicates.
* **UI, Contracts & Runtime Verification:** Restored async custom meta selections via `pendingProfileMetaConfig`/`applyCustomMetaSelections()`, added Live Diff truncated warnings, re-validated wizard step 4 on export submit, stripped `www.` in profile origin keys, removed unsafe `innerHTML` and `+ err.message +` concatenations, eliminated PHP 8.2+ dynamic property deprecation in test mocks, and expanded the test suite to 107 passing tests across PHP 7.4–8.4 with zero warnings/deprecations.

= 7.0.0 =
* **22 Major New Professional Features:**
  1. Authenticated **AES-256-GCM Backup Encryption & Decryption** (`SM_Crypto`, PBKDF2-HMAC-SHA256 100k iterations, passphrase verifier) across Wizard, Import Inspect, and WP-CLI.
  2. **GDPR / Staging PII Anonymizer** (`SM_Crypto`) deterministically pseudonymizing emails, Iranian mobiles, customer names, billing/shipping addresses, and comments while preserving relational joins.
  3. **Smart Import Conflict Resolution Policy** (`skip` / `update` / `merge_meta`) across Users, Products, Posts, Pages, and CPTs.
  4. **1-Click Safe Import Rollback Journal** (`SM_Rollback`) tracking exact newly created IDs per real import and safely undoing only those records (strictly never deleting administrators/super_admins).
  5. **WordPress Navigation Menus & Theme Locations Migration** (`nav_menus` feature with full hierarchy, object ID remapping for pages/posts/products/terms, and URL remapping).
  6. **Essential Site & WooCommerce Settings Migration** (`site_settings` opt-in feature: currency, units, permalink structure, blog/reading/WC page ID references).
  7. **SEO-Safe 301 Redirect Map Collector & Multi-Format Exporter** (`SM_Redirects`: Redirection JSON, Rank Math/Yoast CSV, Apache `.htaccess`, Nginx).
  8. **Date-Range & Order-Status Filtered Export** (`export_date_from`, `export_date_to`, `export_order_statuses[]`) for incremental/yearly/completed-only migrations.
  9. **Reusable Export/Import Configuration Profiles** (`SM_Profiles`) selectable in both Export Wizard, Scheduled Backups, and WP-CLI (`--profile=`).
  10. **Multi-Target Live Sync Destination Profiles** (`SM_Profiles` — switch cleanly between Staging, New Production, and Mirror destinations).
  11. **Destination Orphan Detection & Safe Cleanup** (`orphan` diff state in `SM_Sync_Diff`, KPI card, filter pill, and 1-click safe remote trash for extra destination records).
  12. **WP-Cron Scheduled Clean Backups & Retention Pruning** (`SM_Scheduler` — daily/twicedaily/weekly with automatic retention cleanup).
  13. **Exponential-Backoff Automated Sync Queue Retry** (`SM_Scheduler` + `SM_Sync_Engine` — 1m/5m/15m/1h/3h backoff ladder).
  14. **Email & SSRF-Guarded JSON Webhook Notifications** (`SM_Scheduler` — Slack/Mattermost-compatible alerts on Export, Import, and repeated Sync failures).
  15. **Migration History & Audit Timeline Tab** (Tab 6: full run log with duration, actor, Integrity Score badge, redirect downloads, and 1-click rollback).
  16. **Post-Import Media & Internal-Link Integrity Audit + 0–100% Integrity Score** (`SM_Verifier::verify_media_and_link_integrity` & `compute_integrity_score`).
  17. **Client-Ready Printable RTL Persian HTML Audit Certificate** (`SM_Report_Builder::build_printable_html`) + 1-Click System Diagnostics Copy Report.
  18. **Live Sync Expansion for WooCommerce Coupons & Product Reviews** (hooks, diff sections, and receivers) + **Configurable Allowed User Roles** in Live Sync.
  19. **Expanded Pre-Flight Health Diagnostics** (7 new checks: GD/Imagick engine, OpenSSL AES-256-GCM, `max_input_vars`, REST Permalinks, WP-Cron status, Object Cache, DB charset).
  20. **Archive-to-Import Bridge** (1-click inspect/import directly from Export archives or copy Export ZIP to Server Inbox).
  21. **Expanded Enterprise WP-CLI Suite** (`inspect`, `rollback`, `history`, `schedule`, `sync_push`, `cleanup`, `--format=json`, `--passphrase`, `--anonymize`, `--conflict`, `--export-redirects`).
  22. **Full Internationalization (`.pot`) Catalog** populated for all plugin strings.
* **20+ Verified Bug Fixes:**
  * Fixed critical Live Sync bug where `product_type` was skipped, turning synced `variable` products into `simple` products on Destination; added explicit `product_type`, `product_visibility`, variation thumbnails (`wp_slash`), `pa_*` persistent `wc_create_attribute()`, and full Order Sync fidelity (`date_created`/`date_paid`/`date_completed`/`order_key`/`prices_include_tax`/`order_meta`/`order_notes`/`refunds`).
  * Fixed symlink-following directory deletion in `SM_Security::cleanup_directory()` & `directory_size_bytes()`, ZIP Unix symlink entry extraction & manifest checksum path-traversal guards.
  * Hardened Anti-SSRF validator (`is_safe_remote_url` + `is_public_ip`) against IPv6 `AAAA` DNS private records, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), CGNAT (`100.64.0.0/10`), `0.0.0.0/8`, shorthand IPv4 (`127.1`), and non-HTTP ports.
  * Fixed `SM_URL_Remapper` double-domain corruption bug on relative `/wp-content/uploads/` paths when matching `www.`/same-domain/CDN URLs, plus nested Gutenberg JSON `"id"` remapping and `rawurldecode()` (`+` filename preservation).
  * Fixed `SM_Media_Filter` `rawurldecode()`, nested Gutenberg JSON `"id"` extraction, and chained intermediate suffix resolution (`-e\d+`, `-scaled`, `-rotated`, `-WxH`).
  * Fixed `SM_Logger::load_log_file()` duplicating current-request entries and losing structured JSON context.
  * Fixed `SM_Sync_Diff` `shoe-1.jpg` vs `shoe-2.jpg` false equality, missing `_wp_page_template` & `post_parent` fingerprints, AIOSEO/SEOPress SEO diffing, hierarchical page slug collision via `path_key`, and `product_shipping_class` exclusion.
  * Fixed `SM_Sync_Engine::sync_single_item()` corrupting failed `trash`/`delete_term` retries to `'upsert'`, term meta array remapping, and clearing `post_parent`/`_wp_page_template`.
  * Fixed `SM_Importer` missing `'mobile'` business key lookup, `import_products()` missing `sanitize_post_status()`/`is_blocked_key()`/`apply_seo_meta_safe()`, `import_posts()` `_sm_source_post_id` check & 2nd-pass parents, `0000-00-00` comment/review date guards, `is_super_admin()` review guard, refund `set_date_created()`, coupon `post_status`, full order tax fields, and workspace existence checks.
  * Fixed `SM_Exporter` `SHOW TABLES LIKE` `$wpdb->esc_like()`, `product_shipping_class`/`product_visibility`, full order tax fields, `published_only` comment/review filtering, and UTF-8-resilient `SM_Security::safe_json_encode()`.
  * Fixed `SM_Admin` missing `$require_post = true` on mutating AJAX endpoints, `validate_existing_inbox_filename()` preserving spaces/Persian filenames, `'future'` status in Tab 2 live counts, unified 60s timeout cap, and `assets/js/admin.js` job vs background `AbortController` race and error display.

= 6.7.1 =
* Fixed HTTP 500 Fatal Error (`Call to undefined method SM_Sync_Engine::get_default_settings()`) triggered in `SM_Admin::ajax_sync_diff()` when clicking "اسکن و مقایسه زنده دو سایت" (`from_sync_form=1`).
* Added `SM_Admin::resolve_sync_settings_from_request()` and `SM_Sync_Engine::get_default_settings()` alias, wrapped Live Sync AJAX and REST endpoints in `Throwable` try/catch handlers, and forwarded active form fields on single/batch diff pushes.
* Hardened `SM_Sync_Diff` against non-scalar array/object post/user/term meta values (`scalar_str`), 3rd-party `WP_Term` object filters, and SQL query storms by leveraging WordPress's batched `get_the_terms()` cache.
* Improved `/inventory` REST response parsing to recover valid JSON if 3rd-party plugins emit PHP notices before the response payload and extended `/inventory` request timeout to >= 30s.

= 6.7.0 =
* Fixed Live Diff false `outdated` status on synced/imported records by ignoring internal `_sm_*` tracking meta keys and transient WooCommerce keys (`_product_version`, `_wc_attachment_source`) in `SM_Meta_Scanner::is_ignored_key()`, excluding `ALLOWED_PRODUCT_META` & `attribute_*` from product `custom_meta` fingerprints, and normalizing remapped/JSON-escaped site URLs inside custom meta hashes.
* Unified phone/mobile extraction via `SM_Security::extract_mobile_from_meta()` (`billing_phone`, `digits_phone`, `digits_phone_no`, `mobile`, `_sm_normalized_phone`) across Exporter, Importer, Verifier, Live Sync, and Live Diff.
* Added custom taxonomy export (`custom_taxonomies`), `post_excerpt` media scanning, and `post_parent` ID mapping for standard WordPress posts (`post`).
* Fixed `SM_Exporter::collect_media_urls_from_meta()` to safely unserialize array meta values before extracting `/uploads/` URLs, and added `wp_get_attachment_url()` alias registration in `SM_Media_Filter`.
* Added topological parent-before-child sorting (`sort_comments_hierarchically`) for nested post comments and product review replies, and blocked destination `administrator`/`super_admin` collisions when resolving order customers and review authors.
* Enhanced Live Sync (`SM_Sync_Engine`) to remap URLs inside `product_meta`/`custom_meta`, update existing product variation post fields (`post_status`, `post_title`, `menu_order`), resolve synced object terms via `_sm_source_term_id`, sync hierarchical `post_parent` across CPTs/pages/posts, respect `allow_local_sync` during image sideloading, and forward active entity filters to Live Diff inventory scans.
* Updated `SM_Verifier` and `SM_Importer` finalize audit to account for role-excluded users and skipped guest orders without false mismatch warnings.

= 6.6.0 =
* Hardened SM_Security::safe_unserialize() with recursive object and __PHP_Incomplete_Class rejection for nested serialized payloads.
* Eliminated untrusted error message innerHTML concatenation in assets/js/admin.js (replaced with safe DOM textContent rendering).
* Hardened ajax_download_zip() to stream from canonical realpath ($real_file) and sanitize Content-Disposition filenames against header injection.
* Extended SM_URL_Remapper to cover all http/https + www/non-www domain combinations cleanly in single-pass strtr().
* Added full WP-CLI flag parity (--label, --published-only, --include-empty-terms, --allow-local) and guarded optional payload keys in SM_Sync_Engine trash handling.
* Expanded standalone PHP TDD suite to 41 automated tests covering nested object rejection, URL remapper protocol/www variants, and client JS DOM safety.

= 6.5.0 =
* Fixed fatal PHP parse error in SM_Security::protect_directory() (unescaped quotes inside web.config XML string) and unified prepare_protected_workspace() to write valid XML web.config and Apache rules.
* Reordered SM_Sync_Engine::verify_incoming_signature() to verify HMAC-SHA256 signature and allowed_source_url BEFORE writing anti-replay nonces, preventing unauthenticated wp_options bloat; upgraded replay lock to external object cache (wp_cache_add) or atomic MySQL INSERT IGNORE with periodic 10-minute GC and uninstall.php cleanup.
* Added explicit Staging / Localhost / NAT-Loopback opt-in (`allow_local_sync` UI checkbox + `sm_sync_allow_local_targets` filter) with clear Persian SSRF diagnostic guidance when blocked.
* Passed feature context (`users_enabled`, `guest_orders_enabled`) from SM_Importer to SM_Verifier::verify_imported_users() and verify_relational_integrity() to eliminate false post-import failures on partial imports.
* Upgraded live order sync (`build_entity_payload` & `apply_incoming_payload`) to preserve variation ID/SKU matching, tax totals, shipping/fee/tax/coupon items, discount/shipping/cart totals, and customer notes.
* Hardened remaining metadata writes across SM_Importer and SM_Sync_Engine with SM_Security::safe_update_meta() + safe_unserialize(), added `digits_phone_no` matching in find_existing_user_by_business_key(), added `wp_insert_post_empty_content` + `wp_slash` + URL remapping to import_products(), tracked user batch `errors` separately from `blocked`, and deduplicated redundant loadArchives() AJAX calls in admin.js.
* Expanded standalone PHP TDD suite from 29 to 38 passing automated tests covering primitives/object safe_unserialize, nested meta unwrapping, dynamic capabilities blocking, IPv6/SSRF validation, Dry-Run posts, multi-entity Sync Diff, HMAC replay lock ordering, local sync opt-in, valid web.config XML, and digits_phone_no / verifier options.

= 6.4.0 =
* TDD Red->Green resolution of 19 critical/security/logic/UX bugs: Fixed undefined order vars in import_posts() dry-run, bypassed WC_Comments::exclude_order_comments for order_note export & import, added all 5 missing features to Export Wizard presetMap, fixed safe_unserialize() regex + wp_slash via safe_update_meta(), preserved 1-element nested meta arrays in unwrap(), protected Inbox directory + 24-char random_bytes job_id, hardened SSRF validator + wp_safe_remote_post(), blocked dynamic $wpdb->prefix capabilities/user_level keys, replaced blanket kses_remove_filters() with safe allowlist + atomic add_option() anti-replay lock, fixed failed-queue trash/delete_term retries, added product custom_meta & gallery diff + page template/parent + woocommerce_update_order, fixed hierarchical page duplication, variation SKU parent resolution & refund date_created, review ASC order + reply type preservation, AJAX audit-log.json reload + ZipArchive::close() checks, context-aware SM_Verifier, multi-role user preservation + Persian/digits_phone lookup, dynamic upload path in URL Remapper, and admin.js/Windows TestSuite fixes.

= 6.3.0 =
* Redesigned Tab 2 (Clean Export) into an executive 5-Step Guided Export Wizard (1: Categorized Capabilities + Quick Presets + Live DB Counts, 2: User Roles & Discovered CPTs, 3: Advanced Custom Meta Scanner, 4: Package Label & Publish/Empty-Terms Filters, 5: Live Review Summary & Launch).
* Wired export_label, export_published_only, and export_empty_terms end-to-end into SM_Exporter (AJAX & WP-CLI).
* Completed strict multi-pass debug sweep (Enter-key premature submit guard, accurate conditional review summary, wizard button locking during active export, zero broken static calls/DOM IDs/AJAX routes).

= 6.2.1 =
* Bundled authentic self-hosted Vazirmatn Variable WOFF2 font files (Arabic/Persian, Latin, Latin-Ext; weights 100-900) directly inside assets/fonts/vazirmatn/ with zero CDN dependencies.
* Synchronized the entire plugin WordPress Admin screen (headers, sidebar, admin bar, forms, inputs, selects, buttons, tables, accordions, and toasts) with Vazirmatn while preserving Dashicons and monospace log/code readability.

= 6.2.0 =
* Added First-Class Standalone Taxonomy & Term Live Sync + Live Diff Accordions (product_cat, product_tag, product_brand, pa_* attributes, category, post_tag, and all custom CPT taxonomies).
* Real-time WordPress term hooks (created_term, edited_term, pre_delete_term) with parent-child hierarchy preservation, category/brand thumbnail sideloading, term SEO & custom meta sync, and automatic parent-before-child ordering in batch reconciliation.

= 6.1.0 =
* Major UX & Usability Debug Pass (24 fixes): Fixed silent HTML5 URL validation blocking Sync Settings submit (added novalidate + auto-https normalization + Persian validation), added floating Toast notifications visible anywhere on screen, inline status feedback + unsaved dirty indicator next to Save Sync Settings, CSS loading spinner on all action buttons, Show/Hide secret toggle, Copy Endpoint button, Expand/Collapse All diff accordions, live counts on filter pills, automatic archive refresh after export, and confirmation guards on destructive actions.

= 6.0.2 =
* Second deep full-plugin audit (10 critical fixes): Destination admin/staff protection on live user sync, draft/trash product leak fix on WooCommerce hooks, checkout-draft order leak fix, full product gallery image live sync, decoded Persian media URL & www/non-www domain remapping, WP-CLI --dry-run=false boolean fix + new sync_ping/sync_diff/sync_retry commands, and Live Sync crypto health check.

= 6.0.1 =
* Deep full-plugin debug pass (15 critical real-world fixes): kses bypass during HMAC REST sync (prevents Gutenberg/iframe stripping & infinite diff loops), valid admin post_author on synced posts, WooCommerce lookup table refresh after product sync, featured-image -scaled/-1 basename normalization + deletion sync, empty taxonomy term clearing, full 6-hook order email suppression, resilient batch diff sync with instant AbortError stop, and requested_cpts Destination scanning.

= 6.0.0 =
* Upgraded One-Way Live Two-Site Sync with automatic SHA-256 Content Diff & Reconciliation Accordions (Products, Posts, Pages, CPTs, Users, Orders).
* Added 12 new Live Sync features: per-item Sync/Reconcile buttons, per-accordion & global batch sync with throttling + AbortController, Dead-Letter Failed Queue with 1-click retry, Emergency Pause toggle, Published-Only filter, configurable timeout, Ping telemetry & clock-skew check, full new order creation on Destination, diff search/filter pills, JSON diff export, anti-SSRF & 10MB anti-DoS hardening.
* Completed 50-item deep debug sweep across Live Sync and Core Migrator.

= 5.0.1 =
* Fixed 8 real-world live sync bugs: featured image sideloading inside REST API requests, product variation sync (price/stock/SKU), persistent CPT schema registration on live sync, in-place profile/meta updates for existing customers, self-sync loop prevention, custom meta sync for posts/pages, meta-only fast updates without redundant wp_update_post(), and strict server-side validation on sync settings save.

= 5.0.0 =
* Added Enterprise One-Way Real-Time Site-to-Site Sync (SM_Sync_Engine) with HMAC-SHA256 cryptographic signing, ±300s timestamp window, anti-replay nonce cache, optional source domain allowlist, shutdown request debouncing, granular entity & field-level controls, Ping connection tester, and live 50-event activity log.

= 4.2.0 =
* Added dedicated Managed Backups & Archives tab (Export ZIPs, Server Inbox ZIPs, and temporary Import workspaces) with download, 1-click import, and secure individual deletion.

= 4.1.0 =
* Redesigned Admin Dashboard UI to a minimal Daylight Studio Executive RTL interface with strict 8pt spacing tokens, monochrome 1.75px stroke SVG icons, segmented pill navigation, primary CTA isolation, crisp health metric cards, and zero emojis.

= 4.0.1 =
* Fixed missing pages count in finalize verify_import_summary() audit.
* Replaced final remaining maybe_unserialize in exporter with SM_Security::safe_unserialize().
* Unified all internal file version headers to 4.0.1 and packaged versioned archive.

= 4.0.0 =
* Major 5-Expert Audit Release (85 improvements): WordPress Pages (with hierarchy & _wp_page_template), nested article comments, product_brand & custom product taxonomies, grouped product _children & variation downloadable files, refund-adjusted purchase stats, order_key & prices_include_tax, verified reviews & replies.
* Hardened security: safe_unserialize (anti-PHP Object Injection), Zip Bomb guard, Multisite super_admin guard, password hash validation, realpath download verification, web.config + 24h stale workspace auto-cleanup, credential key hiding.
* Enhanced media & SEO: srcset & lazy-load URL discovery, mediaId & caption attachment ID remapping, caption/description preservation, expanded Yoast/Rank Math/AIOSEO/SEOPress + OG image & primary category ID remapping.
* UX & Scale: Abort/Cancel button, beforeunload guard, elapsed time & per-chunk processed/total progress, Copy Log button, Inbox file sizes, freed MB cleanup report, responsive mobile CSS & keyboard accessibility.

= 3.7.0 =
* Fixed critical double-domain URL replacement bug by switching SM_URL_Remapper to single-pass strtr() with JSON-escaped URL support.
* Added Gutenberg gallery "ids":[...] and classic [gallery ids="..."] attachment ID remapping.
* Hardened ZIP streaming download (1MB chunks + private no-cache headers), SVG metadata guard, WPML-safe media dedup, deferred term counting, automatic 502/503/504 AJAX retry, and smooth chunk progress.

= 3.6.3 =
* Fixed Persian slug decoding and integer term_id linking for hierarchical product_cat and category taxonomies.
* Added wp_slash() and 0000-00-00 date guards to products and posts import.
* Fixed Dry-Run preview counts for product reviews, product variations, and wallet transactions.
* Added --cpts support to WP-CLI export/import.

= 3.6.2 =
* Preserved extracted import workspace after Dry-Run so users can immediately launch the real import with 1 click without re-uploading the ZIP.
* Added prominent RTL status banners for Dry-Run, Real Import, and Export completion, dynamic submit button text, slim multi-phase import AJAX payloads, and accurate admin_collisions accounting in summary_audit.

= 3.6.1 =
* Fixed CPT & custom taxonomy import on clean destination sites: persistent fallback registration on init (priority 99), hierarchical taxonomy linking via integer term IDs, Persian URL-decoded taxonomy slugs, empty-content/zero-date guards for ACF/MetaBox CPTs, and explicit CPT error reporting.

= 3.6.0 =
* Auto-discovery, selective checklist, export, and chunked import for Custom Post Types (CPTs), their custom taxonomies, hierarchical parents, and custom metadata.
* Live reactive sync between individual CPT checkboxes and per-CPT meta accordions.


= 3.0.0 =
* Added centralized `SM_Feature_Registry` allowing every capability to be toggled individually on both Export and Import.
* Added 2-step Interactive Import Bundle Inspection (`wp_ajax_sm_inspect_zip`) showing exact backup contents & counts before importing.
* Upgraded to full WordPress.org Plugin Directory compliance (i18n textdomain + `.pot`, strict `sm_`/`SM_` prefixing, silence `index.php` files, GPLv2 headers).

= 2.5.0 =
* Added true row-level chunked AJAX (`offset` + `batch_size`), WP-CLI commands, Server-Local ZIP Inbox, live inventory protection, Custom Meta Whitelist UI, and `uninstall.php`.

= 2.0.0 =
* Added legal/financial gateway metadata, postal tracking codes, order notes, refunds, coupon `_used_by` remapping, and customer wallet ledger migration.

= 1.0.0 =
* Initial TDD release.
