<?php
/**
 * Enterprise One-Way Real-Time Site-to-Site Sync Engine (v7.0.0).
 * - Strict One-Way Architecture: Source (Push Only) -> Destination (Receive Only)
 * - Cryptographic HMAC-SHA256 Signing + Timestamp Window (±300s) + Anti-Replay Nonce Cache
 * - Request-Level Debouncing on `shutdown` (prevents duplicate WP/WC save_post storms)
 * - Field-Level Granular Sync Controls + Product Type/Visibility/Shipping Class + Coupons & Reviews
 * - Exponential-Backoff Dead-Letter Queue + Destination Orphan Cleanup + Multi-Target Ready
 * - Full Role Guard (never syncs administrators/super_admins) & Stock/Email Protection on Orders
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Sync_Engine {

	const OPTION_SETTINGS   = 'sm_sync_settings';
	const OPTION_LOG        = 'sm_sync_log';
	const OPTION_FAILED     = 'sm_sync_failed_queue';
	const REST_NAMESPACE    = 'site-mover/v1';
	const TIMESTAMP_SKEW    = 300; // ±5 minutes replay window
	const MAX_PAYLOAD_BYTES = 10485760; // 10MB anti-DoS cap

	/** @var bool Re-entrancy guard so destination applies never trigger outbound pushes */
	private static $is_applying_remote = false;

	/** @var array<string,array> Request-scoped debounce queue */
	private static $queue = array();

	/** @var bool */
	private static $shutdown_registered = false;

	/**
	 * Default sync settings.
	 */
	public static function get_defaults() {
		return array(
			'mode'               => 'disabled', // disabled | source | destination
			'remote_url'         => '',         // Destination site URL (when mode === source)
			'allowed_source_url' => '',         // Optional strict source domain allowlist (when mode === destination)
			'shared_secret'      => '',         // 64-char hex shared HMAC secret
			'ssl_verify'         => true,
			'allow_local_sync'   => false,      // Opt-in for local/staging/NAT-loopback sync targets
			'paused'             => false,      // Emergency pause real-time hooks without losing config
			'published_only'     => false,      // Only sync published posts/products/CPTs
			'timeout'            => 15,         // HTTP request timeout (5-60s)
			'batch_delay_ms'     => 150,        // Inter-item throttle delay for batch diff sync (0-2000ms)
			'active_target_id'   => '',         // Optional saved Multi-Target profile ID
			'sync_roles'         => array( 'customer', 'subscriber' ), // Configurable non-admin roles
			'custom_meta_keys'   => array(),    // Optional extra custom meta keys to include
			'entities'           => array(
				'products'          => true,
				'posts'             => true,
				'pages'             => false,
				'custom_post_types' => true,
				'taxonomies'        => true,
				'orders'            => false,
				'users'             => false,
				'coupons'           => false,
				'reviews'           => false,
				'deletions'         => false,
			),
			'sync_cpts'          => array(),    // Selected CPT slugs to sync (empty = all allowed CPTs)
			'fields'             => array(
				'title_content'  => true,
				'status_dates'   => true,
				'price_stock'    => true,
				'taxonomies'     => true,
				'featured_image' => true,
				'seo_meta'       => true,
				'custom_meta'    => true,
			),
		);
	}

	public static function get_default_settings() {
		return self::get_defaults();
	}

	/**
	 * Load merged sync settings.
	 */
	public static function get_settings() {
		$saved = function_exists( 'get_option' ) ? get_option( self::OPTION_SETTINGS, array() ) : array();
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		$defaults = self::get_defaults();
		$merged   = array_merge( $defaults, $saved );
		$merged['entities'] = array_merge( $defaults['entities'], isset( $saved['entities'] ) && is_array( $saved['entities'] ) ? $saved['entities'] : array() );
		$merged['fields']   = array_merge( $defaults['fields'], isset( $saved['fields'] ) && is_array( $saved['fields'] ) ? $saved['fields'] : array() );
		$merged['sync_roles'] = SM_Security::sanitize_allowed_roles(
			isset( $merged['sync_roles'] ) && is_array( $merged['sync_roles'] ) ? $merged['sync_roles'] : array( 'customer', 'subscriber' ),
			false
		);
		return $merged;
	}

	/**
	 * Sanitize and persist sync settings.
	 */
	public static function save_settings( $input ) {
		$defaults = self::get_defaults();
		$mode     = isset( $input['mode'] ) ? sanitize_key( (string) $input['mode'] ) : 'disabled';
		if ( ! in_array( $mode, array( 'disabled', 'source', 'destination' ), true ) ) {
			$mode = 'disabled';
		}

		$secret = isset( $input['shared_secret'] ) ? preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $input['shared_secret'] ) : '';
		$remote = isset( $input['remote_url'] ) ? rtrim( esc_url_raw( trim( (string) $input['remote_url'] ) ), '/' ) : '';
		$allow  = isset( $input['allowed_source_url'] ) ? rtrim( esc_url_raw( trim( (string) $input['allowed_source_url'] ) ), '/' ) : '';

		$entities = array();
		$in_ent   = isset( $input['entities'] ) && is_array( $input['entities'] ) ? $input['entities'] : array();
		foreach ( array_keys( $defaults['entities'] ) as $ek ) {
			$entities[ $ek ] = ! empty( $in_ent[ $ek ] );
		}

		$fields = array();
		$in_fld = isset( $input['fields'] ) && is_array( $input['fields'] ) ? $input['fields'] : array();
		foreach ( array_keys( $defaults['fields'] ) as $fk ) {
			$fields[ $fk ] = ! empty( $in_fld[ $fk ] );
		}

		$sync_cpts = array();
		if ( isset( $input['sync_cpts'] ) && is_array( $input['sync_cpts'] ) ) {
			foreach ( $input['sync_cpts'] as $s ) {
				$s = sanitize_key( (string) $s );
				if ( '' !== $s && SM_Meta_Scanner::is_allowed_cpt( $s ) ) {
					$sync_cpts[] = $s;
				}
			}
			$sync_cpts = array_values( array_unique( $sync_cpts ) );
		}

		$sync_roles = SM_Security::sanitize_allowed_roles(
			isset( $input['sync_roles'] ) && is_array( $input['sync_roles'] ) ? $input['sync_roles'] : array( 'customer', 'subscriber' ),
			false
		);

		$custom_meta_keys = array();
		if ( isset( $input['custom_meta_keys'] ) && is_array( $input['custom_meta_keys'] ) ) {
			foreach ( $input['custom_meta_keys'] as $cmk ) {
				$cmk = sanitize_key( (string) $cmk );
				if ( '' !== $cmk && ! SM_Meta_Filter::is_blocked_key( $cmk ) ) {
					$custom_meta_keys[] = $cmk;
				}
			}
			$custom_meta_keys = array_values( array_unique( $custom_meta_keys ) );
		}

		$clean = array(
			'mode'               => $mode,
			'remote_url'         => $remote,
			'allowed_source_url' => $allow,
			'shared_secret'      => $secret,
			'ssl_verify'         => ! isset( $input['ssl_verify'] ) || ! empty( $input['ssl_verify'] ),
			'allow_local_sync'   => ! empty( $input['allow_local_sync'] ),
			'paused'             => ! empty( $input['paused'] ),
			'published_only'     => ! empty( $input['published_only'] ),
			'timeout'            => max( 5, min( 60, isset( $input['timeout'] ) ? (int) $input['timeout'] : 15 ) ),
			'batch_delay_ms'     => max( 0, min( 2000, isset( $input['batch_delay_ms'] ) ? (int) $input['batch_delay_ms'] : 150 ) ),
			'active_target_id'   => isset( $input['active_target_id'] ) ? sanitize_key( (string) $input['active_target_id'] ) : '',
			'sync_roles'         => $sync_roles,
			'custom_meta_keys'   => $custom_meta_keys,
			'entities'           => $entities,
			'sync_cpts'          => $sync_cpts,
			'fields'             => $fields,
		);

		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_SETTINGS, $clean, false );
		}
		return $clean;
	}

	/**
	 * Generate a cryptographically secure 64-char hex (256-bit) shared secret.
	 */
	public static function generate_shared_secret() {
		try {
			return bin2hex( random_bytes( 32 ) );
		} catch ( Throwable $e ) {
			return hash( 'sha256', uniqid( 'sm_sync_', true ) . wp_rand() );
		}
	}

	/**
	 * Compute HMAC-SHA256 signature for a payload.
	 */
	public static function compute_signature( $timestamp, $nonce, $raw_body, $secret ) {
		return hash_hmac( 'sha256', (string) $timestamp . '.' . (string) $nonce . '.' . (string) $raw_body, (string) $secret );
	}

	/**
	 * Verify incoming HMAC signature, timestamp window, anti-replay nonce, and optional source allowlist.
	 */
	public static function verify_incoming_signature( $timestamp, $nonce, $signature, $source_url, $raw_body, $settings ) {
		if ( strlen( (string) $raw_body ) > self::MAX_PAYLOAD_BYTES ) {
			return array( 'valid' => false, 'code' => 413, 'error' => 'حجم بسته ارسالی بیش از حد مجاز (۱۰ مگابایت) است.' );
		}
		if ( 'destination' !== $settings['mode'] ) {
			return array( 'valid' => false, 'code' => 403, 'error' => 'این سایت در حالت مقصد (Destination) تنظیم نشده است.' );
		}
		$secret = (string) $settings['shared_secret'];
		if ( strlen( $secret ) < 24 ) {
			return array( 'valid' => false, 'code' => 403, 'error' => 'کلید مشترک روی سایت مقصد تنظیم نشده یا کوتاه است.' );
		}
		$ts = (int) $timestamp;
		if ( abs( time() - $ts ) > self::TIMESTAMP_SKEW ) {
			return array( 'valid' => false, 'code' => 401, 'error' => 'زمان درخواست منقضی شده یا ساعت سرورها هماهنگ نیست.' );
		}
		$nonce = preg_replace( '/[^a-zA-Z0-9]/', '', (string) $nonce );
		if ( strlen( $nonce ) < 16 ) {
			return array( 'valid' => false, 'code' => 401, 'error' => 'Nonce امنیتی نامعتبر است.' );
		}

		// 1. Verify HMAC-SHA256 signature BEFORE touching database/replay cache (prevents unauthenticated wp_options bloat)
		$expected = self::compute_signature( $ts, $nonce, $raw_body, $secret );
		if ( ! hash_equals( $expected, (string) $signature ) ) {
			return array( 'valid' => false, 'code' => 401, 'error' => 'امضای دیجیتال HMAC-SHA256 نامعتبر است (کلید مشترک مطابقت ندارد).' );
		}

		// 2. Verify optional source domain allowlist BEFORE recording replay nonce
		if ( ! empty( $settings['allowed_source_url'] ) ) {
			$allowed_host = preg_replace( '/^www\./i', '', strtolower( (string) parse_url( $settings['allowed_source_url'], PHP_URL_HOST ) ) );
			$actual_host  = preg_replace( '/^www\./i', '', strtolower( (string) parse_url( (string) $source_url, PHP_URL_HOST ) ) );
			if ( '' === $actual_host || $allowed_host !== $actual_host ) {
				return array( 'valid' => false, 'code' => 403, 'error' => 'دامنه ارسال‌کننده در لیست مجاز سایت مقصد نیست.' );
			}
		}

		// 3. Atomic Anti-Replay check strictly AFTER cryptographic authentication passes
		$replay_key = 'sm_sync_nonce_' . substr( hash( 'sha256', $nonce ), 0, 24 );
		if ( ! self::acquire_replay_lock( $replay_key ) ) {
			return array( 'valid' => false, 'code' => 409, 'error' => 'درخواست تکراری (Replay Attack) مسدود شد.' );
		}

		return array( 'valid' => true, 'code' => 200, 'error' => '' );
	}

	/**
	 * Atomic anti-replay lock using external object cache when available, or MySQL INSERT IGNORE / add_option
	 * with automatic TTL garbage collection so wp_options never bloats.
	 */
	public static function acquire_replay_lock( $replay_key ) {
		$now = time();
		$ttl = self::TIMESTAMP_SKEW * 2;

		// Fast path: external object cache (Redis/Memcached) with native TTL
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() && function_exists( 'wp_cache_add' ) ) {
			return (bool) wp_cache_add( $replay_key, $now, 'sm_sync_replay', $ttl );
		}

		// Atomic DB path via $wpdb->options INSERT IGNORE (no autoload bloat)
		global $wpdb;
		if ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->options ) && method_exists( $wpdb, 'prepare' ) && method_exists( $wpdb, 'query' ) ) {
			$inserted = $wpdb->query(
				$wpdb->prepare(
					"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
					$replay_key,
					(string) $now
				)
			);
			if ( 1 === (int) $inserted ) {
				self::maybe_cleanup_expired_replay_nonces( $now );
				return true;
			}
			// Check whether existing lock row has expired beyond TTL
			$prev = (int) $wpdb->get_var(
				$wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $replay_key )
			);
			if ( $prev > 0 && ( $now - $prev ) > $ttl ) {
				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s", $replay_key ) );
				$retry = $wpdb->query(
					$wpdb->prepare(
						"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
						$replay_key,
						(string) $now
					)
				);
				if ( 1 === (int) $retry ) {
					self::maybe_cleanup_expired_replay_nonces( $now );
					return true;
				}
			}
			return false;
		}

		// Fallback for unit-test / mock environments without $wpdb->options
		if ( function_exists( 'add_option' ) ) {
			if ( add_option( $replay_key, $now, '', false ) ) {
				return true;
			}
			$prev = function_exists( 'get_option' ) ? (int) get_option( $replay_key, 0 ) : $now;
			if ( $prev > 0 && ( $now - $prev ) > $ttl && function_exists( 'delete_option' ) ) {
				delete_option( $replay_key );
				return (bool) add_option( $replay_key, $now, '', false );
			}
			return false;
		}
		if ( function_exists( 'get_transient' ) && get_transient( $replay_key ) ) {
			return false;
		}
		if ( function_exists( 'set_transient' ) ) {
			set_transient( $replay_key, 1, $ttl );
		}
		return true;
	}

	/**
	 * Periodically purge expired sm_sync_nonce_* rows from wp_options (at most once every 10 minutes).
	 */
	public static function maybe_cleanup_expired_replay_nonces( $now = null, $force = false ) {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || empty( $wpdb->options ) || ! method_exists( $wpdb, 'prepare' ) || ! method_exists( $wpdb, 'query' ) ) {
			return 0;
		}
		$now = null === $now ? time() : (int) $now;
		if ( ! $force && function_exists( 'get_transient' ) && get_transient( 'sm_sync_nonce_gc_lock' ) ) {
			return 0;
		}
		if ( function_exists( 'set_transient' ) ) {
			set_transient( 'sm_sync_nonce_gc_lock', 1, 600 );
		}
		$cutoff = $now - ( self::TIMESTAMP_SKEW * 2 );
		$like   = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( 'sm_sync_nonce_' ) . '%' : 'sm_sync_nonce_%';
		return (int) $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d",
				$like,
				$cutoff
			)
		);
	}

	/**
	 * Append an entry to the live sync activity log (keeps last 50 events).
	 */
	public static function record_log( $direction, $entity, $label, $status, $message = '', $latency_ms = 0 ) {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) ) {
			return;
		}
		$log = get_option( self::OPTION_LOG, array() );
		if ( ! is_array( $log ) ) {
			$log = array();
		}
		array_unshift( $log, array(
			'time'       => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'direction'  => (string) $direction, // push | receive | ping
			'entity'     => (string) $entity,
			'label'      => (string) $label,
			'status'     => (string) $status,    // ok | error | skipped
			'message'    => (string) $message,
			'latency_ms' => (int) $latency_ms,
		) );
		$log = array_slice( $log, 0, 50 );
		update_option( self::OPTION_LOG, $log, false );
	}

	public static function get_logs() {
		$log = function_exists( 'get_option' ) ? get_option( self::OPTION_LOG, array() ) : array();
		return is_array( $log ) ? $log : array();
	}

	public static function clear_logs() {
		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_LOG, array(), false );
		}
	}

	/**
	 * Dead-Letter Queue: capture failed pushes so admins can retry them with 1 click.
	 */
	public static function get_failed_queue() {
		$q = function_exists( 'get_option' ) ? get_option( self::OPTION_FAILED, array() ) : array();
		return is_array( $q ) ? $q : array();
	}

	public static function add_to_failed_queue( $entity, $object_id, $action, $error_msg, $extra = array() ) {
		if ( ! function_exists( 'update_option' ) || (int) $object_id <= 0 ) {
			return;
		}
		$q   = self::get_failed_queue();
		$tax = ( is_array( $extra ) && ! empty( $extra['taxonomy'] ) ) ? sanitize_key( (string) $extra['taxonomy'] ) : '';
		$key = sanitize_key( (string) $entity ) . ( '' !== $tax ? ':' . $tax : '' ) . ':' . (int) $object_id;
		$retries        = isset( $q[ $key ]['retries'] ) ? (int) $q[ $key ]['retries'] + 1 : 1;
		$backoff_ladder = array( 60, 300, 900, 3600, 10800 ); // 1m, 5m, 15m, 1h, 3h
		$delay_sec      = $backoff_ladder[ min( $retries - 1, count( $backoff_ladder ) - 1 ) ];
		$now_ts         = time();
		$q[ $key ] = array(
			'key'           => $key,
			'entity'        => sanitize_key( (string) $entity ),
			'id'            => (int) $object_id,
			'taxonomy'      => $tax,
			'slug'          => ( is_array( $extra ) && ! empty( $extra['slug'] ) ) ? (string) $extra['slug'] : '',
			'post_type'     => ( is_array( $extra ) && ! empty( $extra['post_type'] ) ) ? sanitize_key( (string) $extra['post_type'] ) : '',
			'sku'           => ( is_array( $extra ) && ! empty( $extra['sku'] ) ) ? (string) $extra['sku'] : '',
			'action'        => sanitize_key( (string) $action ),
			'error'         => (string) $error_msg,
			'retries'       => $retries,
			'failed_at'     => gmdate( 'Y-m-d H:i:s', $now_ts ) . ' UTC',
			'last_error_at' => $now_ts,
			'next_retry_at' => $now_ts + $delay_sec,
		);
		if ( count( $q ) > 100 ) {
			$q = array_slice( $q, -100, 100, true );
		}
		update_option( self::OPTION_FAILED, $q, false );
		if ( 3 === $retries && class_exists( 'SM_Scheduler' ) ) {
			SM_Scheduler::send_notification(
				'sync_error',
				'خطای مکرر در همگام‌سازی زنده (' . $key . ')',
				sprintf( 'همگام‌سازی رکورد %s پس از %d تلاش ناموفق بود: %s', $key, $retries, (string) $error_msg ),
				array(
					'entity'  => $entity,
					'id'      => (int) $object_id,
					'action'  => $action,
					'retries' => $retries,
					'error'   => (string) $error_msg,
				)
			);
		}
	}

	public static function remove_from_failed_queue( $entity, $object_id, $extra = array() ) {
		if ( ! function_exists( 'update_option' ) ) {
			return;
		}
		$q   = self::get_failed_queue();
		$tax = ( is_array( $extra ) && ! empty( $extra['taxonomy'] ) ) ? sanitize_key( (string) $extra['taxonomy'] ) : '';
		$key = sanitize_key( (string) $entity ) . ( '' !== $tax ? ':' . $tax : '' ) . ':' . (int) $object_id;
		if ( isset( $q[ $key ] ) ) {
			unset( $q[ $key ] );
			update_option( self::OPTION_FAILED, $q, false );
		}
	}

	public static function clear_failed_queue() {
		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_FAILED, array(), false );
		}
	}

	/**
	 * Bootstrap REST API endpoints (always registered so Ping/Sync responds cleanly with proper 403 if wrong mode)
	 * and register real-time WordPress/WooCommerce hooks ONLY when mode === 'source'.
	 */
	public function init() {
		add_action( 'rest_api_init', array( $this, 'register_rest_routes' ) );

		$settings = self::get_settings();
		if ( 'source' !== $settings['mode'] || ! empty( $settings['paused'] ) || '' === $settings['remote_url'] || strlen( $settings['shared_secret'] ) < 24 ) {
			return;
		}

		$ent = $settings['entities'];

		// Posts, Pages, Products, Coupons & CPTs via save_post
		if ( ! empty( $ent['posts'] ) || ! empty( $ent['pages'] ) || ! empty( $ent['products'] ) || ! empty( $ent['custom_post_types'] ) || ! empty( $ent['coupons'] ) ) {
			add_action( 'save_post', array( $this, 'on_save_post' ), 25, 3 );
		}
		if ( ! empty( $ent['reviews'] ) ) {
			add_action( 'comment_post', array( $this, 'on_review_change' ), 25, 1 );
			add_action( 'wp_set_comment_status', array( $this, 'on_review_change' ), 25, 1 );
		}
		if ( ! empty( $ent['products'] ) ) {
			add_action( 'woocommerce_update_product', array( $this, 'on_wc_product_change' ), 25, 1 );
			add_action( 'woocommerce_new_product', array( $this, 'on_wc_product_change' ), 25, 1 );
			add_action( 'woocommerce_product_set_stock', array( $this, 'on_wc_stock_change' ), 25, 1 );
			add_action( 'woocommerce_variation_set_stock', array( $this, 'on_wc_stock_change' ), 25, 1 );
		}
		if ( ! empty( $ent['orders'] ) ) {
			add_action( 'woocommerce_new_order', array( $this, 'on_wc_order_change' ), 25, 1 );
			add_action( 'woocommerce_update_order', array( $this, 'on_wc_order_change' ), 25, 1 );
			add_action( 'woocommerce_order_status_changed', array( $this, 'on_wc_order_change' ), 25, 1 );
		}
		if ( ! empty( $ent['users'] ) ) {
			add_action( 'user_register', array( $this, 'on_user_change' ), 25, 1 );
			add_action( 'profile_update', array( $this, 'on_user_change' ), 25, 1 );
		}
		if ( ! empty( $ent['taxonomies'] ) ) {
			add_action( 'created_term', array( $this, 'on_term_change' ), 25, 3 );
			add_action( 'edited_term', array( $this, 'on_term_change' ), 25, 3 );
		}
		if ( ! empty( $ent['deletions'] ) ) {
			add_action( 'wp_trash_post', array( $this, 'on_trash_post' ), 25, 1 );
			if ( ! empty( $ent['taxonomies'] ) ) {
				add_action( 'pre_delete_term', array( $this, 'on_delete_term' ), 25, 2 );
			}
		}
	}

	/**
	 * Register REST API endpoints on /wp-json/site-mover/v1/{ping,sync}.
	 */
	public function register_rest_routes() {
		register_rest_route( self::REST_NAMESPACE, '/ping', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'rest_handle_ping' ),
			'permission_callback' => '__return_true', // Authenticated cryptographically via HMAC-SHA256 in handler
		) );
		register_rest_route( self::REST_NAMESPACE, '/sync', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'rest_handle_sync' ),
			'permission_callback' => '__return_true', // Authenticated cryptographically via HMAC-SHA256 in handler
		) );
		register_rest_route( self::REST_NAMESPACE, '/inventory', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'rest_handle_inventory' ),
			'permission_callback' => '__return_true', // Authenticated cryptographically via HMAC-SHA256 in handler
		) );
	}

	/**
	 * Queue an entity change for single-dispatch on `shutdown` (debounced per request).
	 */
	private function enqueue_change( $entity_type, $object_id, $action = 'upsert', $extra = array() ) {
		if ( self::$is_applying_remote ) {
			return;
		}
		$settings = self::get_settings();
		if ( 'source' !== $settings['mode'] || ! empty( $settings['paused'] ) ) {
			return;
		}
		$object_id = (int) $object_id;
		if ( $object_id <= 0 ) {
			return;
		}
		$tax                 = ( is_array( $extra ) && ! empty( $extra['taxonomy'] ) ) ? sanitize_key( (string) $extra['taxonomy'] ) : '';
		$key                 = $entity_type . ( '' !== $tax ? ':' . $tax : '' ) . ':' . $object_id;
		self::$queue[ $key ] = array(
			'entity' => $entity_type,
			'id'     => $object_id,
			'action' => $action,
			'extra'  => is_array( $extra ) ? $extra : array(),
		);
		if ( ! self::$shutdown_registered ) {
			self::$shutdown_registered = true;
			add_action( 'shutdown', array( $this, 'flush_queue' ), 5 );
		}
	}

	public function on_save_post( $post_id, $post, $update ) {
		if ( self::$is_applying_remote || wp_is_post_revision( $post_id ) || wp_is_post_autosave( $post_id ) ) {
			return;
		}
		if ( ! is_object( $post ) || 'auto-draft' === $post->post_status || 'trash' === $post->post_status ) {
			return;
		}
		$settings = self::get_settings();
		if ( ! empty( $settings['paused'] ) ) {
			return;
		}
		if ( ! empty( $settings['published_only'] ) && 'publish' !== $post->post_status ) {
			return;
		}
		$ent      = $settings['entities'];
		$pt       = (string) $post->post_type;

		if ( 'product' === $pt && ! empty( $ent['products'] ) ) {
			$this->enqueue_change( 'product', $post_id );
		} elseif ( 'post' === $pt && ! empty( $ent['posts'] ) ) {
			$this->enqueue_change( 'post', $post_id );
		} elseif ( 'page' === $pt && ! empty( $ent['pages'] ) ) {
			$this->enqueue_change( 'page', $post_id );
		} elseif ( 'shop_coupon' === $pt && ! empty( $ent['coupons'] ) ) {
			$this->enqueue_change( 'coupon', $post_id );
		} elseif ( ! empty( $ent['custom_post_types'] ) && SM_Meta_Scanner::is_allowed_cpt( $pt ) ) {
			$allowed_cpts = (array) $settings['sync_cpts'];
			if ( empty( $allowed_cpts ) || in_array( $pt, $allowed_cpts, true ) ) {
				$this->enqueue_change( 'cpt', $post_id );
			}
		}
	}

	public function on_review_change( $comment_id ) {
		if ( self::$is_applying_remote || ! function_exists( 'get_comment' ) ) {
			return;
		}
		$comment = get_comment( (int) $comment_id );
		if ( ! is_object( $comment ) || in_array( (string) $comment->comment_approved, array( 'trash', 'spam' ), true ) ) {
			return;
		}
		$post = function_exists( 'get_post' ) ? get_post( (int) $comment->comment_post_ID ) : null;
		if ( is_object( $post ) && 'product' === (string) $post->post_type ) {
			$this->enqueue_change( 'review', (int) $comment_id );
		}
	}

	private function is_post_sync_eligible( $post_id ) {
		$st = function_exists( 'get_post_status' ) ? (string) get_post_status( (int) $post_id ) : '';
		if ( '' === $st || 'auto-draft' === $st || 'trash' === $st ) {
			return false;
		}
		$settings = self::get_settings();
		if ( ! empty( $settings['published_only'] ) && 'publish' !== $st ) {
			return false;
		}
		return true;
	}

	public function on_wc_product_change( $product_id ) {
		$pid = (int) $product_id;
		if ( function_exists( 'get_post_type' ) && 'product_variation' === get_post_type( $pid ) && function_exists( 'wp_get_post_parent_id' ) ) {
			$parent = (int) wp_get_post_parent_id( $pid );
			if ( $parent <= 0 ) {
				return;
			}
			$pid = $parent;
		}
		if ( ! $this->is_post_sync_eligible( $pid ) ) {
			return;
		}
		$this->enqueue_change( 'product', $pid );
	}

	public function on_wc_stock_change( $product ) {
		if ( is_object( $product ) && method_exists( $product, 'get_id' ) ) {
			$pid = method_exists( $product, 'get_parent_id' ) && $product->get_parent_id() ? (int) $product->get_parent_id() : (int) $product->get_id();
			if ( ! $this->is_post_sync_eligible( $pid ) ) {
				return;
			}
			$this->enqueue_change( 'product', $pid );
		}
	}

	public function on_wc_order_change( $order_id ) {
		$oid = (int) $order_id;
		if ( $oid <= 0 ) {
			return;
		}
		if ( function_exists( 'wc_get_order' ) ) {
			$ord = wc_get_order( $oid );
			if ( ! $ord || in_array( preg_replace( '/^wc-/', '', (string) $ord->get_status() ), array( 'auto-draft', 'checkout-draft', 'trash' ), true ) ) {
				return;
			}
		}
		$this->enqueue_change( 'order', $oid );
	}

	public function on_user_change( $user_id ) {
		$user     = get_userdata( (int) $user_id );
		$settings = self::get_settings();
		$roles    = SM_Security::sanitize_allowed_roles( isset( $settings['sync_roles'] ) ? $settings['sync_roles'] : array( 'customer', 'subscriber' ), false );
		if ( $user && SM_Security::is_user_eligible_for_migration( $user, $roles ) ) {
			$this->enqueue_change( 'user', (int) $user_id );
		}
	}

	public function on_trash_post( $post_id ) {
		$post = get_post( (int) $post_id );
		if ( ! $post ) {
			return;
		}
		$pt = (string) $post->post_type;
		if ( in_array( $pt, array( 'product', 'post', 'page', 'shop_coupon' ), true ) || SM_Meta_Scanner::is_allowed_cpt( $pt ) ) {
			$this->enqueue_change( 'trash', (int) $post_id, 'trash', array(
				'post_type' => $pt,
				'slug'      => (string) $post->post_name,
				'sku'       => 'product' === $pt ? (string) get_post_meta( $post->ID, '_sku', true ) : '',
			) );
		}
	}

	public function on_term_change( $term_id, $tt_id, $taxonomy ) {
		$taxonomy = sanitize_key( (string) $taxonomy );
		if ( '' === $taxonomy || in_array( $taxonomy, SM_Sync_Diff::EXCLUDED_SYNC_TAXONOMIES, true ) || in_array( $taxonomy, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
			return;
		}
		$this->enqueue_change( 'term', (int) $term_id, 'upsert', array( 'taxonomy' => $taxonomy ) );
	}

	public function on_delete_term( $term_id, $taxonomy ) {
		$taxonomy = sanitize_key( (string) $taxonomy );
		if ( '' === $taxonomy || in_array( $taxonomy, SM_Sync_Diff::EXCLUDED_SYNC_TAXONOMIES, true ) || in_array( $taxonomy, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
			return;
		}
		$term = function_exists( 'get_term' ) ? get_term( (int) $term_id, $taxonomy ) : null;
		$slug = ( $term && ! is_wp_error( $term ) && isset( $term->slug ) ) ? (string) $term->slug : '';
		$this->enqueue_change( 'delete_term', (int) $term_id, 'delete', array( 'taxonomy' => $taxonomy, 'slug' => $slug ) );
	}

	/**
	 * Flush all queued entity changes on shutdown as signed HTTPS POST requests.
	 */
	public function flush_queue() {
		if ( empty( self::$queue ) ) {
			return;
		}
		$settings = self::get_settings();
		if ( 'source' !== $settings['mode'] || ! empty( $settings['paused'] ) ) {
			self::$queue = array();
			return;
		}
		$items       = self::$queue;
		self::$queue = array();

		foreach ( $items as $item ) {
			$extra   = isset( $item['extra'] ) && is_array( $item['extra'] ) ? $item['extra'] : array();
			$payload = $this->build_entity_payload( $item['entity'], $item['id'], $item['action'], $settings, $extra );
			if ( empty( $payload ) ) {
				continue;
			}
			$label = ! empty( $extra['taxonomy'] ) ? ( $extra['taxonomy'] . ' #' . $item['id'] ) : ( '#' . $item['id'] );
			$res   = $this->send_signed_request( '/sync', $payload, $settings, $item['entity'], $label );
			if ( empty( $res['success'] ) ) {
				self::add_to_failed_queue( $item['entity'], $item['id'], $item['action'], isset( $res['message'] ) ? $res['message'] : 'Sync failed', $extra );
			} else {
				self::remove_from_failed_queue( $item['entity'], $item['id'], $extra );
			}
		}
	}

	/**
	 * Send a cryptographically signed HMAC-SHA256 POST request to the destination site.
	 */
	public function send_signed_request( $endpoint, $payload, $settings, $log_entity = 'ping', $log_label = '' ) {
		$remote = rtrim( (string) $settings['remote_url'], '/' );
		$secret = (string) $settings['shared_secret'];
		if ( '' === $remote || strlen( $secret ) < 24 ) {
			return array( 'success' => false, 'message' => 'آدرس سایت مقصد یا کلید مشترک ناقص است (کلید باید حداقل ۲۴ کاراکتر باشد).' );
		}
		$local_host  = preg_replace( '/^www\./i', '', strtolower( (string) parse_url( (string) site_url(), PHP_URL_HOST ) ) );
		$remote_host = preg_replace( '/^www\./i', '', strtolower( (string) parse_url( $remote, PHP_URL_HOST ) ) );
		$local_path  = rtrim( (string) parse_url( (string) site_url(), PHP_URL_PATH ), '/' );
		$remote_path = rtrim( (string) parse_url( $remote, PHP_URL_PATH ), '/' );
		if ( '' !== $local_host && $local_host === $remote_host && $local_path === $remote_path ) {
			return array( 'success' => false, 'message' => 'آدرس سایت مقصد نمی‌تواند با آدرس سایت فعلی یکسان باشد (محافظت ضد حلقه).' );
		}

		$allow_local = ! empty( $settings['allow_local_sync'] );
		if ( function_exists( 'apply_filters' ) ) {
			$allow_local = (bool) apply_filters( 'sm_sync_allow_local_targets', $allow_local, $remote, $settings );
		}
		if ( ! $allow_local && ! SM_Security::is_safe_remote_url( $remote ) ) {
			return array(
				'success' => false,
				'message' => 'آدرس سایت مقصد به آی‌پی داخلی/محلی یا پورت غیراستاندارد اشاره دارد و توسط محافظت امنیتی SSRF مسدود شد. اگر در محیط لوکال، Staging یا هاست با NAT Loopback هستید، گزینه «اجازه به سرورهای محلی / Staging» را در تنظیمات همین صفحه فعال کنید.',
			);
		}
		if ( $allow_local ) {
			$scheme = strtolower( (string) parse_url( $remote, PHP_URL_SCHEME ) );
			if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || '' === $remote_host ) {
				return array( 'success' => false, 'message' => 'آدرس سایت مقصد باید با http:// یا https:// شروع شود.' );
			}
		}
		$url      = $remote . '/wp-json/' . self::REST_NAMESPACE . $endpoint;
		$raw_body = SM_Security::safe_json_encode( $payload );
		if ( false === $raw_body ) {
			return array( 'success' => false, 'message' => 'خطا در کدگذاری JSON بسته همگام‌سازی.' );
		}
		$timestamp = time();
		$nonce     = substr( self::generate_shared_secret(), 0, 32 );
		$signature = self::compute_signature( $timestamp, $nonce, $raw_body, $secret );
		$start_ms  = microtime( true );
		$timeout  = max( 5, min( 60, isset( $settings['timeout'] ) ? (int) $settings['timeout'] : 15 ) );
		if ( '/inventory' === $endpoint ) {
			$timeout = max( 30, $timeout );
		}

		$http_fn  = ( ! $allow_local && function_exists( 'wp_safe_remote_post' ) ) ? 'wp_safe_remote_post' : 'wp_remote_post';
		$response = $http_fn( $url, array(
			'timeout'   => $timeout,
			'sslverify' => ! empty( $settings['ssl_verify'] ),
			'headers'   => array(
				'Content-Type'    => 'application/json; charset=utf-8',
				'X-SM-Timestamp' => (string) $timestamp,
				'X-SM-Nonce'     => $nonce,
				'X-SM-Signature' => $signature,
				'X-SM-Source'    => site_url(),
			),
			'body'      => $raw_body,
		) );

		$latency = (int) round( ( microtime( true ) - $start_ms ) * 1000 );

		if ( is_wp_error( $response ) ) {
			$err = $response->get_error_message();
			self::record_log( 'push', $log_entity, $log_label, 'error', $err, $latency );
			return array( 'success' => false, 'message' => $err, 'latency_ms' => $latency );
		}

		$code     = (int) wp_remote_retrieve_response_code( $response );
		$raw_resp = (string) wp_remote_retrieve_body( $response );
		$body     = json_decode( $raw_resp, true );
		if ( ! is_array( $body ) && '' !== $raw_resp ) {
			// Recover JSON object if a noisy 3rd-party plugin on Destination emitted PHP notices/BOM before JSON
			$first_brace = strpos( $raw_resp, '{' );
			$last_brace  = strrpos( $raw_resp, '}' );
			if ( false !== $first_brace && false !== $last_brace && $last_brace > $first_brace ) {
				$extracted = substr( $raw_resp, $first_brace, $last_brace - $first_brace + 1 );
				$decoded   = json_decode( $extracted, true );
				if ( is_array( $decoded ) ) {
					$body = $decoded;
				}
			}
		}
		$ok  = ( $code >= 200 && $code < 300 && is_array( $body ) && ! empty( $body['success'] ) );
		$msg = ( is_array( $body ) && isset( $body['message'] ) ) ? (string) $body['message'] : ( 'HTTP ' . $code );
		if ( ! $ok && ! is_array( $body ) ) {
			if ( 404 === $code && '/inventory' === $endpoint ) {
				$msg = 'اندپوینت مقایسه زنده (/inventory) در سایت مقصد یافت نشد (HTTP 404). لطفاً مطمئن شوید آخرین نسخه افزونه روی سایت مقصد نیز نصب است و پیوندهای یکتا ذخیره شده‌اند.';
			} else {
				$stripped  = function_exists( 'wp_strip_all_tags' ) ? wp_strip_all_tags( $raw_resp ) : strip_tags( $raw_resp );
				$plain_err = trim( preg_replace( '/\s+/', ' ', $stripped ) );
				if ( '' !== $plain_err ) {
					$snippet = function_exists( 'mb_substr' ) ? mb_substr( $plain_err, 0, 220 ) : substr( $plain_err, 0, 220 );
					$msg     = sprintf( 'پاسخ غیرمنتظره از سایت مقصد (HTTP %d): %s', $code, $snippet );
				}
			}
		}

		self::record_log( '/ping' === $endpoint ? 'ping' : 'push', $log_entity, $log_label, $ok ? 'ok' : 'error', $msg, $latency );

		$clock_skew = ( is_array( $body ) && ! empty( $body['server_time'] ) ) ? abs( time() - (int) $body['server_time'] ) : 0;
		return array(
			'success'        => $ok,
			'http_code'      => $code,
			'message'        => $msg,
			'latency_ms'     => $latency,
			'clock_skew_sec' => $clock_skew,
			'remote'         => $body,
		);
	}

	/**
	 * Build a clean, field-filtered JSON payload for a single changed entity.
	 */
	private function build_entity_payload( $entity, $object_id, $action, $settings, $extra = array() ) {
		$fields = $settings['fields'];

		if ( 'trash' === $action || 'trash' === $entity ) {
			$post  = get_post( $object_id );
			$ptype = $post ? (string) $post->post_type : ( isset( $extra['post_type'] ) ? sanitize_key( (string) $extra['post_type'] ) : '' );
			$pname = $post ? (string) $post->post_name : ( isset( $extra['slug'] ) ? (string) $extra['slug'] : '' );
			$sku   = $post && 'product' === $ptype ? (string) get_post_meta( $post->ID, '_sku', true ) : ( isset( $extra['sku'] ) ? (string) $extra['sku'] : '' );
			if ( '' === $ptype ) {
				return array();
			}
			return array(
				'entity'    => 'trash',
				'action'    => 'trash',
				'old_id'    => (int) $object_id,
				'post_type' => $ptype,
				'post_name' => $pname,
				'sku'       => $sku,
			);
		}

		if ( in_array( $entity, array( 'product', 'post', 'page', 'cpt' ), true ) ) {
			$post = get_post( $object_id );
			if ( ! $post ) {
				return array();
			}
			$raw_meta  = get_post_meta( $post->ID );
			$thumb_id  = (int) get_post_meta( $post->ID, '_thumbnail_id', true );
			$thumb_url = ( ! empty( $fields['featured_image'] ) && $thumb_id > 0 && function_exists( 'wp_get_attachment_url' ) )
				? (string) wp_get_attachment_url( $thumb_id )
				: '';

			$data = array(
				'old_id'    => (int) $post->ID,
				'post_type' => (string) $post->post_type,
				'post_name' => (string) $post->post_name,
				'sku'       => 'product' === $post->post_type ? (string) get_post_meta( $post->ID, '_sku', true ) : '',
			);

			if ( ! empty( $fields['title_content'] ) ) {
				$data['post_title']   = (string) $post->post_title;
				$data['post_content'] = (string) $post->post_content;
				$data['post_excerpt'] = (string) $post->post_excerpt;
			}
			if ( ! empty( $fields['status_dates'] ) ) {
				$data['post_status']   = (string) $post->post_status;
				$data['post_date']     = (string) $post->post_date;
				$data['post_date_gmt'] = (string) $post->post_date_gmt;
				$data['menu_order']    = (int) $post->menu_order;
			}
			if ( 'page' === $post->post_type ) {
				$tpl = (string) get_post_meta( $post->ID, '_wp_page_template', true );
				$data['page_template'] = '' !== $tpl ? $tpl : 'default';
			}
			if ( ! empty( $post->post_parent ) ) {
				$pp_obj = get_post( (int) $post->post_parent );
				if ( $pp_obj ) {
					$data['parent_old_id'] = (int) $pp_obj->ID;
					$data['parent_slug']   = (string) $pp_obj->post_name;
				}
			} else {
				$data['parent_cleared'] = true;
			}
			$data['fallback_title'] = (string) $post->post_title;
			if ( ! empty( $fields['featured_image'] ) ) {
				if ( '' !== $thumb_url ) {
					$data['featured_image_url'] = $thumb_url;
					$data['featured_image_alt'] = (string) get_post_meta( $thumb_id, '_wp_attachment_image_alt', true );
				} else {
					$data['featured_image_cleared'] = true;
				}
			}
			if ( ! empty( $fields['seo_meta'] ) ) {
				$data['seo_meta'] = SM_Meta_Filter::filter_seo_meta( $raw_meta, true );
			}
			if ( 'product' === $post->post_type ) {
				$pmeta = SM_Meta_Filter::filter_product_meta( $raw_meta, false );
				if ( empty( $fields['price_stock'] ) ) {
					foreach ( array( '_regular_price', '_sale_price', '_price', '_manage_stock', '_stock', '_stock_status', '_backorders', '_sku' ) as $pk ) {
						unset( $pmeta[ $pk ] );
					}
				}
				if ( ! empty( $fields['featured_image'] ) && function_exists( 'wp_get_attachment_url' ) ) {
					$raw_gal  = (string) get_post_meta( $post->ID, '_product_image_gallery', true );
					$gal_urls = array();
					foreach ( array_slice( array_filter( array_map( 'intval', explode( ',', $raw_gal ) ) ), 0, 15 ) as $gid ) {
						$gu = (string) wp_get_attachment_url( $gid );
						if ( '' !== $gu ) {
							$gal_urls[] = array(
								'url' => $gu,
								'alt' => (string) get_post_meta( $gid, '_wp_attachment_image_alt', true ),
							);
						}
					}
					$data['gallery_image_urls'] = $gal_urls;
				}
				// Explicitly export WooCommerce product_type (simple/variable/grouped/external) & visibility
				$wc_product_type = 'simple';
				if ( function_exists( 'wp_get_object_terms' ) ) {
					$pt_slugs = wp_get_object_terms( $post->ID, 'product_type', array( 'fields' => 'slugs' ) );
					if ( ! is_wp_error( $pt_slugs ) && ! empty( $pt_slugs ) && is_array( $pt_slugs ) ) {
						$wc_product_type = sanitize_key( (string) reset( $pt_slugs ) );
					}
					$vis_slugs = wp_get_object_terms( $post->ID, 'product_visibility', array( 'fields' => 'slugs' ) );
					if ( ! is_wp_error( $vis_slugs ) && is_array( $vis_slugs ) ) {
						$data['product_visibility'] = array_values( array_map( 'sanitize_key', $vis_slugs ) );
					}
				}
				$data['product_type'] = $wc_product_type;
				unset( $pmeta['_thumbnail_id'], $pmeta['_product_image_gallery'] );
				$data['product_meta'] = $pmeta;
				// Sync variations price/stock/SKU/attributes/thumbnails cleanly
				$raw_vars = get_posts( array(
					'post_type'        => 'product_variation',
					'post_parent'      => $post->ID,
					'post_status'      => array( 'publish', 'private' ),
					'posts_per_page'   => -1,
					'suppress_filters' => true,
				) );
				$sync_vars = array();
				foreach ( (array) $raw_vars as $rv ) {
					$vm = SM_Meta_Filter::filter_product_meta( get_post_meta( $rv->ID ), false );
					if ( empty( $fields['price_stock'] ) ) {
						foreach ( array( '_regular_price', '_sale_price', '_price', '_manage_stock', '_stock', '_stock_status', '_backorders', '_sku' ) as $pk ) {
							unset( $vm[ $pk ] );
						}
					}
					$vthumb_id  = (int) get_post_meta( $rv->ID, '_thumbnail_id', true );
					$vthumb_url = ( ! empty( $fields['featured_image'] ) && $vthumb_id > 0 && function_exists( 'wp_get_attachment_url' ) )
						? (string) wp_get_attachment_url( $vthumb_id )
						: '';
					unset( $vm['_thumbnail_id'] );
					$vrow = array(
						'old_id'      => (int) $rv->ID,
						'sku'         => (string) get_post_meta( $rv->ID, '_sku', true ),
						'post_title'  => (string) $rv->post_title,
						'post_status' => (string) $rv->post_status,
						'menu_order'  => (int) $rv->menu_order,
						'meta'        => $vm,
					);
					if ( '' !== $vthumb_url ) {
						$vrow['thumbnail_url'] = $vthumb_url;
						$vrow['thumbnail_alt'] = (string) get_post_meta( $vthumb_id, '_wp_attachment_image_alt', true );
					}
					$sync_vars[] = $vrow;
				}
				if ( ! empty( $sync_vars ) ) {
					$data['variations'] = $sync_vars;
					if ( 'simple' === $data['product_type'] ) {
						$data['product_type'] = 'variable';
					}
				}
			}
			if ( ! empty( $fields['custom_meta'] ) ) {
				$extra_keys = isset( $settings['custom_meta_keys'] ) && is_array( $settings['custom_meta_keys'] ) ? $settings['custom_meta_keys'] : array();
				$cmeta      = SM_Meta_Filter::filter_cpt_meta( $raw_meta, $extra_keys, true );
				if ( 'product' === $post->post_type ) {
					foreach ( array_keys( $cmeta ) as $cmk ) {
						if ( in_array( $cmk, SM_Meta_Filter::ALLOWED_PRODUCT_META, true ) || strpos( (string) $cmk, 'attribute_' ) === 0 ) {
							unset( $cmeta[ $cmk ] );
						}
					}
				}
				$data['custom_meta'] = $cmeta;
			}

			if ( ! empty( $fields['taxonomies'] ) && function_exists( 'get_object_taxonomies' ) ) {
				$tax_payload = array();
				foreach ( (array) get_object_taxonomies( $post->post_type, 'objects' ) as $tx_slug => $tx_obj ) {
					if ( in_array( $tx_slug, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
						continue;
					}
					$terms = wp_get_object_terms( $post->ID, $tx_slug );
					if ( ! is_wp_error( $terms ) ) {
						$tlist = array();
						foreach ( (array) $terms as $t ) {
							$tlist[] = array(
								'old_id' => isset( $t->term_id ) ? (int) $t->term_id : 0,
								'name'   => (string) $t->name,
								'slug'   => (string) $t->slug,
							);
						}
						$tax_payload[ $tx_slug ] = array(
							'hierarchical' => is_object( $tx_obj ) && ! empty( $tx_obj->hierarchical ),
							'label'        => ( is_object( $tx_obj ) && isset( $tx_obj->labels->name ) ) ? (string) $tx_obj->labels->name : $tx_slug,
							'terms'        => $tlist,
						);
					}
				}
				$data['taxonomies'] = $tax_payload;
			}

			return array(
				'entity'      => $entity,
				'action'      => 'upsert',
				'fields'      => $fields,
				'source_site' => site_url(),
				'data'        => $data,
			);
		}

		if ( 'user' === $entity ) {
			$user  = get_userdata( $object_id );
			$roles = SM_Security::sanitize_allowed_roles( isset( $settings['sync_roles'] ) ? $settings['sync_roles'] : array( 'customer', 'subscriber' ), false );
			if ( ! $user || ! SM_Security::is_user_eligible_for_migration( $user, $roles ) ) {
				return array();
			}
			$clean_meta = SM_Meta_Filter::filter_user_meta( get_user_meta( $user->ID ), array(), true );
			return array(
				'entity'      => 'user',
				'action'      => 'upsert',
				'source_site' => site_url(),
				'data'        => array(
					'old_id'       => (int) $user->ID,
					'user_login'   => (string) $user->user_login,
					'user_email'   => (string) $user->user_email,
					'mobile'       => SM_Security::extract_mobile_from_meta( $clean_meta ),
					'user_pass'    => (string) $user->user_pass,
					'display_name' => (string) $user->display_name,
					'first_name'   => (string) $user->first_name,
					'last_name'    => (string) $user->last_name,
					'roles'        => array_values( (array) $user->roles ),
					'meta'         => $clean_meta,
				),
			);
		}

		if ( 'order' === $entity && function_exists( 'wc_get_order' ) ) {
			$order = wc_get_order( $object_id );
			if ( ! $order ) {
				return array();
			}
			$billing        = $order->get_address( 'billing' );
			$line_items     = array();
			$shipping_items = array();
			$fee_items      = array();
			$tax_items      = array();
			$coupon_items   = array();

			if ( method_exists( $order, 'get_items' ) ) {
				foreach ( (array) $order->get_items( 'line_item' ) as $li ) {
					if ( ! is_object( $li ) ) {
						continue;
					}
					$prod          = method_exists( $li, 'get_product' ) ? $li->get_product() : null;
					$product_id    = method_exists( $li, 'get_product_id' ) ? (int) $li->get_product_id() : 0;
					$variation_id  = method_exists( $li, 'get_variation_id' ) ? (int) $li->get_variation_id() : 0;
					$parent_sku    = $product_id > 0 ? (string) get_post_meta( $product_id, '_sku', true ) : '';
					$variation_sku = $variation_id > 0 ? (string) get_post_meta( $variation_id, '_sku', true ) : '';
					$resolved_sku  = '' !== $variation_sku ? $variation_sku : ( ( is_object( $prod ) && method_exists( $prod, 'get_sku' ) ) ? (string) $prod->get_sku() : $parent_sku );

					$line_items[] = array(
						'name'          => method_exists( $li, 'get_name' ) ? (string) $li->get_name() : '',
						'product_id'    => $product_id,
						'variation_id'  => $variation_id,
						'sku'           => $resolved_sku,
						'parent_sku'    => $parent_sku,
						'variation_sku' => $variation_sku,
						'qty'           => method_exists( $li, 'get_quantity' ) ? max( 1, (int) $li->get_quantity() ) : 1,
						'subtotal'      => method_exists( $li, 'get_subtotal' ) ? (string) $li->get_subtotal() : '0',
						'subtotal_tax'  => method_exists( $li, 'get_subtotal_tax' ) ? (string) $li->get_subtotal_tax() : '0',
						'total'         => method_exists( $li, 'get_total' ) ? (string) $li->get_total() : '0',
						'total_tax'     => method_exists( $li, 'get_total_tax' ) ? (string) $li->get_total_tax() : '0',
					);
				}

				foreach ( (array) $order->get_items( 'shipping' ) as $si ) {
					if ( ! is_object( $si ) ) {
						continue;
					}
					$shipping_items[] = array(
						'method_title' => method_exists( $si, 'get_method_title' ) ? (string) $si->get_method_title() : ( method_exists( $si, 'get_name' ) ? (string) $si->get_name() : '' ),
						'method_id'    => method_exists( $si, 'get_method_id' ) ? (string) $si->get_method_id() : '',
						'instance_id'  => method_exists( $si, 'get_instance_id' ) ? (string) $si->get_instance_id() : '',
						'total'        => method_exists( $si, 'get_total' ) ? (string) $si->get_total() : '0',
						'total_tax'    => method_exists( $si, 'get_total_tax' ) ? (string) $si->get_total_tax() : '0',
					);
				}

				foreach ( (array) $order->get_items( 'fee' ) as $fi ) {
					if ( ! is_object( $fi ) ) {
						continue;
					}
					$fee_items[] = array(
						'name'       => method_exists( $fi, 'get_name' ) ? (string) $fi->get_name() : '',
						'total'      => method_exists( $fi, 'get_total' ) ? (string) $fi->get_total() : '0',
						'total_tax'  => method_exists( $fi, 'get_total_tax' ) ? (string) $fi->get_total_tax() : '0',
						'tax_status' => method_exists( $fi, 'get_tax_status' ) ? (string) $fi->get_tax_status() : 'taxable',
						'tax_class'  => method_exists( $fi, 'get_tax_class' ) ? (string) $fi->get_tax_class() : '',
					);
				}

				foreach ( (array) $order->get_items( 'tax' ) as $ti ) {
					if ( ! is_object( $ti ) ) {
						continue;
					}
					$tax_items[] = array(
						'rate_code'          => method_exists( $ti, 'get_rate_code' ) ? (string) $ti->get_rate_code() : '',
						'rate_id'            => method_exists( $ti, 'get_rate_id' ) ? (int) $ti->get_rate_id() : 0,
						'label'              => method_exists( $ti, 'get_label' ) ? (string) $ti->get_label() : '',
						'compound'           => method_exists( $ti, 'get_compound' ) ? (bool) $ti->get_compound() : false,
						'tax_total'          => method_exists( $ti, 'get_tax_total' ) ? (string) $ti->get_tax_total() : '0',
						'shipping_tax_total' => method_exists( $ti, 'get_shipping_tax_total' ) ? (string) $ti->get_shipping_tax_total() : '0',
					);
				}

				foreach ( (array) $order->get_items( 'coupon' ) as $ci ) {
					if ( ! is_object( $ci ) ) {
						continue;
					}
					$coupon_items[] = array(
						'code'         => method_exists( $ci, 'get_code' ) ? (string) $ci->get_code() : ( method_exists( $ci, 'get_name' ) ? (string) $ci->get_name() : '' ),
						'discount'     => method_exists( $ci, 'get_discount' ) ? (string) $ci->get_discount() : '0',
						'discount_tax' => method_exists( $ci, 'get_discount_tax' ) ? (string) $ci->get_discount_tax() : '0',
					);
				}
			}

			// Full order fidelity: dates, order_key, prices_include_tax, safe order_meta, notes & refunds
			$fmt_date = function ( $dt ) {
				if ( is_object( $dt ) && method_exists( $dt, 'date' ) ) {
					return $dt->date( 'Y-m-d H:i:s' );
				}
				return is_string( $dt ) ? $dt : '';
			};
			$raw_ometa = array();
			if ( method_exists( $order, 'get_meta_data' ) ) {
				foreach ( (array) $order->get_meta_data() as $md ) {
					if ( is_object( $md ) && method_exists( $md, 'get_data' ) ) {
						$mdata = $md->get_data();
						if ( ! empty( $mdata['key'] ) ) {
							$raw_ometa[ $mdata['key'] ] = $mdata['value'];
						}
					}
				}
			}
			$safe_ometa  = SM_Meta_Filter::filter_order_meta( $raw_ometa, isset( $settings['custom_meta_keys'] ) ? $settings['custom_meta_keys'] : array(), true );
			$order_notes = array();
			if ( function_exists( 'wc_get_order_notes' ) ) {
				foreach ( (array) wc_get_order_notes( array( 'order_id' => $order->get_id() ) ) as $note ) {
					if ( is_object( $note ) && ! empty( $note->content ) ) {
						$order_notes[] = array(
							'content'       => (string) $note->content,
							'customer_note' => ! empty( $note->customer_note ),
							'added_by'      => isset( $note->added_by ) ? (string) $note->added_by : '',
							'date_created'  => isset( $note->date_created ) ? $fmt_date( $note->date_created ) : '',
						);
					}
				}
			}
			$refunds_out = array();
			if ( method_exists( $order, 'get_refunds' ) ) {
				foreach ( (array) $order->get_refunds() as $ref ) {
					if ( is_object( $ref ) && method_exists( $ref, 'get_amount' ) ) {
						$refunds_out[] = array(
							'old_id'       => method_exists( $ref, 'get_id' ) ? (int) $ref->get_id() : 0,
							'amount'       => (string) $ref->get_amount(),
							'reason'       => method_exists( $ref, 'get_reason' ) ? (string) $ref->get_reason() : '',
							'date_created' => method_exists( $ref, 'get_date_created' ) ? $fmt_date( $ref->get_date_created() ) : '',
						);
					}
				}
			}

			return array(
				'entity'      => 'order',
				'action'      => 'upsert',
				'source_site' => site_url(),
				'data'        => array(
					'old_id'             => (int) $order->get_id(),
					'order_number'       => (string) $order->get_order_number(),
					'order_key'          => method_exists( $order, 'get_order_key' ) ? (string) $order->get_order_key() : '',
					'status'             => (string) $order->get_status(),
					'currency'           => (string) $order->get_currency(),
					'prices_include_tax' => method_exists( $order, 'get_prices_include_tax' ) ? (bool) $order->get_prices_include_tax() : false,
					'date_created'       => method_exists( $order, 'get_date_created' ) ? $fmt_date( $order->get_date_created() ) : '',
					'date_paid'          => method_exists( $order, 'get_date_paid' ) ? $fmt_date( $order->get_date_paid() ) : '',
					'date_completed'     => method_exists( $order, 'get_date_completed' ) ? $fmt_date( $order->get_date_completed() ) : '',
					'total'              => (string) $order->get_total(),
					'shipping_total'     => method_exists( $order, 'get_shipping_total' ) ? (string) $order->get_shipping_total() : '0',
					'shipping_tax'       => method_exists( $order, 'get_shipping_tax' ) ? (string) $order->get_shipping_tax() : '0',
					'discount_total'     => method_exists( $order, 'get_discount_total' ) ? (string) $order->get_discount_total() : '0',
					'discount_tax'       => method_exists( $order, 'get_discount_tax' ) ? (string) $order->get_discount_tax() : '0',
					'cart_tax'           => method_exists( $order, 'get_cart_tax' ) ? (string) $order->get_cart_tax() : '0',
					'customer_note'      => method_exists( $order, 'get_customer_note' ) ? (string) $order->get_customer_note() : '',
					'payment_method'     => (string) $order->get_payment_method(),
					'payment_title'      => (string) $order->get_payment_method_title(),
					'transaction_id'     => method_exists( $order, 'get_transaction_id' ) ? (string) $order->get_transaction_id() : '',
					'billing'            => $billing,
					'shipping'           => $order->get_address( 'shipping' ),
					'customer_email'     => isset( $billing['email'] ) ? sanitize_email( $billing['email'] ) : '',
					'customer_mobile'    => isset( $billing['phone'] ) ? SM_Security::normalize_mobile( $billing['phone'] ) : '',
					'items'              => $line_items,
					'shipping_items'     => $shipping_items,
					'fee_items'          => $fee_items,
					'tax_items'          => $tax_items,
					'coupon_items'       => $coupon_items,
					'order_meta'         => $safe_ometa,
					'order_notes'        => $order_notes,
					'refunds'            => $refunds_out,
				),
			);
		}

		if ( 'coupon' === $entity ) {
			$c = get_post( $object_id );
			if ( ! $c || 'shop_coupon' !== (string) $c->post_type ) {
				return array();
			}
			$raw_cm   = get_post_meta( $c->ID );
			$safe_cm  = array();
			$allowed_c_keys = array(
				'discount_type', 'coupon_amount', 'individual_use', 'usage_limit', 'usage_limit_per_user',
				'limit_usage_to_x_items', 'usage_count', 'date_expires', 'free_shipping',
				'exclude_sale_items', 'minimum_amount', 'maximum_amount', 'customer_email',
			);
			foreach ( $allowed_c_keys as $ck ) {
				if ( isset( $raw_cm[ $ck ] ) ) {
					$safe_cm[ $ck ] = is_array( $raw_cm[ $ck ] ) ? $raw_cm[ $ck ][0] : $raw_cm[ $ck ];
				}
			}
			return array(
				'entity'      => 'coupon',
				'action'      => 'upsert',
				'source_site' => site_url(),
				'data'        => array(
					'old_id'        => (int) $c->ID,
					'code'          => (string) $c->post_title,
					'post_excerpt'  => (string) $c->post_excerpt,
					'post_status'   => (string) $c->post_status,
					'post_date'     => (string) $c->post_date,
					'post_date_gmt' => (string) $c->post_date_gmt,
					'meta'          => $safe_cm,
				),
			);
		}

		if ( 'review' === $entity && function_exists( 'get_comment' ) ) {
			$cm = get_comment( $object_id );
			if ( ! is_object( $cm ) || empty( $cm->comment_ID ) ) {
				return array();
			}
			$pid  = (int) $cm->comment_post_ID;
			$prod = get_post( $pid );
			if ( ! is_object( $prod ) || 'product' !== (string) $prod->post_type ) {
				return array();
			}
			return array(
				'entity'      => 'review',
				'action'      => 'upsert',
				'source_site' => site_url(),
				'data'        => array(
					'old_id'               => (int) $cm->comment_ID,
					'product_old_id'       => $pid,
					'product_sku'          => (string) get_post_meta( $pid, '_sku', true ),
					'product_slug'         => (string) $prod->post_name,
					'comment_author'       => (string) $cm->comment_author,
					'comment_author_email' => (string) $cm->comment_author_email,
					'comment_content'      => (string) $cm->comment_content,
					'comment_date'         => (string) $cm->comment_date,
					'comment_date_gmt'     => (string) $cm->comment_date_gmt,
					'comment_approved'     => (string) $cm->comment_approved,
					'rating'               => function_exists( 'get_comment_meta' ) ? (string) get_comment_meta( $cm->comment_ID, 'rating', true ) : '',
					'verified'             => function_exists( 'get_comment_meta' ) ? (string) get_comment_meta( $cm->comment_ID, 'verified', true ) : '',
				),
			);
		}

		if ( 'delete_term' === $entity ) {
			$taxonomy = isset( $extra['taxonomy'] ) ? sanitize_key( (string) $extra['taxonomy'] ) : '';
			if ( '' === $taxonomy ) {
				return array();
			}
			return array(
				'entity'      => 'delete_term',
				'action'      => 'delete',
				'source_site' => site_url(),
				'data'        => array(
					'old_id'   => (int) $object_id,
					'taxonomy' => $taxonomy,
					'slug'     => isset( $extra['slug'] ) ? (string) $extra['slug'] : '',
				),
			);
		}

		if ( 'term' === $entity && function_exists( 'get_term' ) ) {
			$taxonomy = isset( $extra['taxonomy'] ) ? sanitize_key( (string) $extra['taxonomy'] ) : '';
			$term     = '' !== $taxonomy ? get_term( (int) $object_id, $taxonomy ) : get_term( (int) $object_id );
			if ( ! $term || is_wp_error( $term ) ) {
				return array();
			}
			$taxonomy = (string) $term->taxonomy;
			$tx_obj   = function_exists( 'get_taxonomy' ) ? get_taxonomy( $taxonomy ) : null;
			$parent_slug   = '';
			$parent_name   = '';
			$parent_old_id = 0;
			if ( ! empty( $term->parent ) ) {
				$p_obj = get_term( (int) $term->parent, $taxonomy );
				if ( $p_obj && ! is_wp_error( $p_obj ) ) {
					$parent_slug   = (string) $p_obj->slug;
					$parent_name   = (string) $p_obj->name;
					$parent_old_id = (int) $p_obj->term_id;
				}
			}
			$thumb_id  = function_exists( 'get_term_meta' ) ? (int) get_term_meta( $term->term_id, 'thumbnail_id', true ) : 0;
			$thumb_url = ( $thumb_id > 0 && function_exists( 'wp_get_attachment_url' ) ) ? (string) wp_get_attachment_url( $thumb_id ) : '';
			$raw_tmeta = function_exists( 'get_term_meta' ) ? get_term_meta( $term->term_id ) : array();
			$tmeta     = SM_Meta_Filter::filter_term_meta( $raw_tmeta, array(), true );

			$tdata = array(
				'old_id'         => (int) $term->term_id,
				'taxonomy'       => $taxonomy,
				'taxonomy_label' => ( is_object( $tx_obj ) && isset( $tx_obj->labels->name ) ) ? (string) $tx_obj->labels->name : $taxonomy,
				'hierarchical'   => is_object( $tx_obj ) && ! empty( $tx_obj->hierarchical ),
				'object_types'   => ( is_object( $tx_obj ) && isset( $tx_obj->object_type ) ) ? array_values( (array) $tx_obj->object_type ) : array( 'post' ),
				'name'           => (string) $term->name,
				'slug'           => (string) $term->slug,
				'description'    => (string) $term->description,
				'parent_slug'    => $parent_slug,
				'parent_name'    => $parent_name,
				'parent_old_id'  => $parent_old_id,
				'term_meta'      => $tmeta,
			);
			if ( '' !== $thumb_url ) {
				$tdata['thumbnail_url'] = $thumb_url;
				$tdata['thumbnail_alt'] = (string) get_post_meta( $thumb_id, '_wp_attachment_image_alt', true );
			} else {
				$tdata['thumbnail_cleared'] = true;
			}

			return array(
				'entity'      => 'term',
				'action'      => 'upsert',
				'source_site' => site_url(),
				'data'        => $tdata,
			);
		}

		return array();
	}

	/**
	 * REST Handler: POST /wp-json/site-mover/v1/ping (Destination verifies HMAC & confirms readiness).
	 */
	public function rest_handle_ping( $request ) {
		$settings = self::get_settings();
		$raw_body = $request->get_body();
		$auth     = self::verify_incoming_signature(
			$request->get_header( 'x-sm-timestamp' ),
			$request->get_header( 'x-sm-nonce' ),
			$request->get_header( 'x-sm-signature' ),
			$request->get_header( 'x-sm-source' ),
			$raw_body,
			$settings
		);
		if ( ! $auth['valid'] ) {
			self::record_log( 'ping', 'auth', (string) $request->get_header( 'x-sm-source' ), 'error', $auth['error'] );
			return new WP_REST_Response( array( 'success' => false, 'message' => $auth['error'] ), $auth['code'] );
		}
		self::record_log( 'ping', 'connection', (string) $request->get_header( 'x-sm-source' ), 'ok', 'اتصال ایمن یک‌طرفه تأیید شد.' );
		$hpos_on = class_exists( '\Automattic\WooCommerce\Utilities\OrderUtil' )
			&& method_exists( '\Automattic\WooCommerce\Utilities\OrderUtil', 'custom_orders_table_usage_is_enabled' )
			&& \Automattic\WooCommerce\Utilities\OrderUtil::custom_orders_table_usage_is_enabled();
		return new WP_REST_Response( array(
			'success'      => true,
			'message'      => 'اتصال ایمن HMAC-SHA256 با سایت مقصد برقرار و تأیید شد.',
			'destination'  => site_url(),
			'version'      => defined( 'SM_VERSION' ) ? SM_VERSION : '7.0.0',
			'php_version'  => PHP_VERSION,
			'wp_version'   => function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'version' ) : '',
			'wc_active'    => class_exists( 'WooCommerce' ),
			'hpos_enabled' => $hpos_on,
			'server_time'  => time(),
		), 200 );
	}

	/**
	 * REST Handler: POST /wp-json/site-mover/v1/inventory
	 * Returns lightweight SHA-256 fingerprints of Destination content for Live Two-Site Diff.
	 */
	public function rest_handle_inventory( $request ) {
		$settings = self::get_settings();
		$raw_body = $request->get_body();
		$auth     = self::verify_incoming_signature(
			$request->get_header( 'x-sm-timestamp' ),
			$request->get_header( 'x-sm-nonce' ),
			$request->get_header( 'x-sm-signature' ),
			$request->get_header( 'x-sm-source' ),
			$raw_body,
			$settings
		);
		if ( ! $auth['valid'] ) {
			return new WP_REST_Response( array( 'success' => false, 'message' => $auth['error'] ), $auth['code'] );
		}
		$req            = json_decode( $raw_body, true );
		if ( json_last_error() !== JSON_ERROR_NONE || ! is_array( $req ) ) {
			$req = array();
		}
		$fields           = isset( $req['fields'] ) && is_array( $req['fields'] ) ? $req['fields'] : array();
		$published_only   = ! empty( $req['published_only'] );
		$allowed_cpts     = isset( $req['sync_cpts'] ) && is_array( $req['sync_cpts'] ) ? $req['sync_cpts'] : array();
		$req_taxes        = isset( $req['sync_taxonomies'] ) && is_array( $req['sync_taxonomies'] ) ? $req['sync_taxonomies'] : array();
		$enabled_entities = isset( $req['entities'] ) && is_array( $req['entities'] ) ? $req['entities'] : array();
		$allowed_roles    = isset( $req['sync_roles'] ) && is_array( $req['sync_roles'] ) ? $req['sync_roles'] : ( isset( $settings['sync_roles'] ) ? $settings['sync_roles'] : array( 'customer', 'subscriber' ) );
		try {
			$inventory = SM_Sync_Diff::build_local_inventory( $fields, $published_only, 1500, $allowed_cpts, $req_taxes, $enabled_entities, $allowed_roles );
		} catch ( Throwable $e ) {
			return new WP_REST_Response( array(
				'success' => false,
				'message' => 'خطا در اسکن محتوای سایت مقصد: ' . $e->getMessage(),
			), 500 );
		}

		return new WP_REST_Response( array(
			'success'     => true,
			'destination' => site_url(),
			'server_time' => time(),
			'sections'    => $inventory,
		), 200 );
	}

	/**
	 * Source-side: fetch Destination inventory over HMAC-SHA256 & compute full categorized diff report.
	 */
	public function fetch_remote_diff( $settings = null ) {
		$settings = is_array( $settings ) ? $settings : self::get_settings();
		if ( 'source' !== $settings['mode'] ) {
			return array( 'success' => false, 'message' => 'برای مقایسه زنده، این سایت باید در حالت «سایت مبدا (Source)» ذخیره شده باشد.' );
		}
		$req_cpts = (array) $settings['sync_cpts'];
		if ( empty( $req_cpts ) ) {
			foreach ( SM_Meta_Scanner::discover_custom_post_types() as $dcpt ) {
				$req_cpts[] = $dcpt['slug'];
			}
		}
		$req_taxes = array();
		foreach ( SM_Sync_Diff::discover_syncable_taxonomies() as $dtx ) {
			$req_taxes[] = $dtx['slug'];
		}
		$enabled_entities = isset( $settings['entities'] ) && is_array( $settings['entities'] ) ? $settings['entities'] : array();
		$sync_roles       = SM_Security::sanitize_allowed_roles( isset( $settings['sync_roles'] ) ? $settings['sync_roles'] : array( 'customer', 'subscriber' ), false );
		$req_payload      = array(
			'fields'          => $settings['fields'],
			'entities'        => $enabled_entities,
			'published_only'  => ! empty( $settings['published_only'] ),
			'sync_cpts'       => array_values( array_unique( $req_cpts ) ),
			'sync_taxonomies' => array_values( array_unique( $req_taxes ) ),
			'sync_roles'      => $sync_roles,
		);
		$remote = $this->send_signed_request( '/inventory', $req_payload, $settings, 'diff', 'inventory-scan' );
		if ( empty( $remote['success'] ) || ! isset( $remote['remote']['sections'] ) || ! is_array( $remote['remote']['sections'] ) ) {
			return array(
				'success' => false,
				'message' => isset( $remote['message'] ) ? $remote['message'] : 'دریافت فهرست محتوای سایت مقصد ناموفق بود.',
			);
		}
		$local_sections = SM_Sync_Diff::build_local_inventory(
			$settings['fields'],
			! empty( $settings['published_only'] ),
			1500,
			(array) $settings['sync_cpts'],
			array(),
			$enabled_entities,
			$sync_roles
		);
		$diff = SM_Sync_Diff::compare_inventories( $local_sections, $remote['remote']['sections'] );
		return array(
			'success'        => true,
			'source_site'    => site_url(),
			'destination'    => isset( $remote['remote']['destination'] ) ? (string) $remote['remote']['destination'] : $settings['remote_url'],
			'latency_ms'     => isset( $remote['latency_ms'] ) ? (int) $remote['latency_ms'] : 0,
			'clock_skew_sec' => isset( $remote['clock_skew_sec'] ) ? (int) $remote['clock_skew_sec'] : 0,
			'scanned_at'     => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'summary'        => $diff['summary'],
			'sections'       => $diff['sections'],
			'failed_count'   => count( self::get_failed_queue() ),
		);
	}

	/**
	 * Source-side: manually push a single item on demand (from Live Diff Accordions or Failed Queue).
	 */
	public function sync_single_item( $entity, $object_id, $settings = null, $extra = array() ) {
		$settings  = is_array( $settings ) ? $settings : self::get_settings();
		$entity    = sanitize_key( (string) $entity );
		$object_id = (int) $object_id;
		$extra     = is_array( $extra ) ? $extra : array();
		if ( ! in_array( $entity, array( 'product', 'post', 'page', 'cpt', 'user', 'order', 'term', 'coupon', 'review', 'trash', 'delete_term' ), true ) || $object_id <= 0 ) {
			return array( 'success' => false, 'message' => 'شناسه یا نوع رکورد برای همگام‌سازی نامعتبر است.' );
		}
		$action  = isset( $extra['action'] ) && '' !== (string) $extra['action'] ? sanitize_key( (string) $extra['action'] ) : ( 'trash' === $entity ? 'trash' : ( 'delete_term' === $entity ? 'delete' : 'upsert' ) );
		$payload = $this->build_entity_payload( $entity, $object_id, $action, $settings, $extra );
		if ( empty( $payload ) ) {
			return array( 'success' => false, 'message' => 'رکورد در سایت مبدا یافت نشد یا مجاز به انتقال نیست.' );
		}
		$label = ! empty( $extra['taxonomy'] ) ? ( $extra['taxonomy'] . ' #' . $object_id ) : ( '#' . $object_id );
		$res   = $this->send_signed_request( '/sync', $payload, $settings, $entity, $label );
		if ( empty( $res['success'] ) ) {
			self::add_to_failed_queue( $entity, $object_id, $action, isset( $res['message'] ) ? $res['message'] : 'Sync failed', $extra );
		} else {
			self::remove_from_failed_queue( $entity, $object_id, $extra );
		}
		$res['failed_count'] = count( self::get_failed_queue() );
		return $res;
	}

	/**
	 * Source-side: safely trash/delete a Destination-only orphan item identified by Destination ID.
	 */
	public function trash_remote_orphan( $entity, $dest_id, $post_type_or_tax = '', $settings = null ) {
		$settings = is_array( $settings ) ? $settings : self::get_settings();
		$entity   = sanitize_key( (string) $entity );
		$dest_id  = (int) $dest_id;
		if ( $dest_id <= 0 || ! in_array( $entity, array( 'product', 'post', 'page', 'cpt', 'term', 'coupon', 'review' ), true ) ) {
			return array( 'success' => false, 'message' => 'پاکسازی رکورد اضافی برای این نوع موجودیت مجاز نیست (کاربران و سفارش‌ها محافظت شده‌اند).' );
		}
		$payload = array(
			'entity'        => 'trash_orphan',
			'action'        => 'trash_orphan',
			'source_site'   => site_url(),
			'data'          => array(
				'target_entity' => $entity,
				'dest_id'       => $dest_id,
				'post_type'     => 'term' !== $entity ? sanitize_key( (string) $post_type_or_tax ) : '',
				'taxonomy'      => 'term' === $entity ? sanitize_key( (string) $post_type_or_tax ) : '',
			),
		);
		return $this->send_signed_request( '/sync', $payload, $settings, 'trash_orphan', $entity . ' #' . $dest_id );
	}

	/**
	 * Retry items currently in the Dead-Letter Failed Queue.
	 * When $respect_backoff is true (automated cron), skips items whose exponential backoff timer has not elapsed
	 * or items that exceeded $max_retries.
	 */
	public function retry_failed_queue( $respect_backoff = false, $max_retries = 5 ) {
		$settings = self::get_settings();
		$queue    = self::get_failed_queue();
		if ( empty( $queue ) ) {
			return array( 'success' => true, 'retried' => 0, 'succeeded' => 0, 'skipped_backoff' => 0, 'permanent_failures' => 0, 'remaining' => 0, 'message' => 'صف خطا خالی است.' );
		}
		$now                = time();
		$retried            = 0;
		$succeeded          = 0;
		$skipped_backoff    = 0;
		$permanent_failures = 0;
		$max_retries        = max( 1, (int) $max_retries );
		foreach ( $queue as $item ) {
			$item_retries = isset( $item['retries'] ) ? (int) $item['retries'] : 1;
			if ( $respect_backoff ) {
				if ( $item_retries >= $max_retries ) {
					$permanent_failures++;
					continue;
				}
				$next_at = isset( $item['next_retry_at'] ) ? (int) $item['next_retry_at'] : 0;
				if ( $next_at > $now ) {
					$skipped_backoff++;
					continue;
				}
			}
			$retried++;
			$ex  = array(
				'taxonomy'  => isset( $item['taxonomy'] ) ? (string) $item['taxonomy'] : '',
				'slug'      => isset( $item['slug'] ) ? (string) $item['slug'] : '',
				'post_type' => isset( $item['post_type'] ) ? (string) $item['post_type'] : '',
				'sku'       => isset( $item['sku'] ) ? (string) $item['sku'] : '',
				'action'    => isset( $item['action'] ) ? (string) $item['action'] : 'upsert',
			);
			$res = $this->sync_single_item( $item['entity'], $item['id'], $settings, $ex );
			if ( ! empty( $res['success'] ) ) {
				$succeeded++;
			}
		}
		$rem = count( self::get_failed_queue() );
		return array(
			'success'            => true,
			'retried'            => $retried,
			'succeeded'          => $succeeded,
			'skipped_backoff'    => $skipped_backoff,
			'permanent_failures' => $permanent_failures,
			'remaining'          => $rem,
			'message'            => sprintf( 'تلاش مجدد انجام شد: %d مورد موفق از %d مورد (باقیمانده در صف خطا: %d).', $succeeded, $retried, $rem ),
		);
	}

	/**
	 * REST Handler: POST /wp-json/site-mover/v1/sync (Destination applies incoming change safely).
	 */
	public function rest_handle_sync( $request ) {
		$settings = self::get_settings();
		$raw_body = $request->get_body();
		$auth     = self::verify_incoming_signature(
			$request->get_header( 'x-sm-timestamp' ),
			$request->get_header( 'x-sm-nonce' ),
			$request->get_header( 'x-sm-signature' ),
			$request->get_header( 'x-sm-source' ),
			$raw_body,
			$settings
		);
		if ( ! $auth['valid'] ) {
			self::record_log( 'receive', 'auth', (string) $request->get_header( 'x-sm-source' ), 'error', $auth['error'] );
			return new WP_REST_Response( array( 'success' => false, 'message' => $auth['error'] ), $auth['code'] );
		}

		$payload = json_decode( $raw_body, true );
		if ( json_last_error() !== JSON_ERROR_NONE || ! is_array( $payload ) || empty( $payload['entity'] ) ) {
			return new WP_REST_Response( array( 'success' => false, 'message' => 'ساختار JSON ارسالی نامعتبر است.' ), 400 );
		}

		self::$is_applying_remote = true;
		add_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
		$safe_kses_cb = function ( $tags ) {
			// Allow safe layout/embed tags (iframe, svg, style attrs) while strictly stripping <script> & event handlers
			$tags['iframe'] = array( 'src' => true, 'width' => true, 'height' => true, 'frameborder' => true, 'allowfullscreen' => true, 'loading' => true, 'title' => true, 'class' => true );
			unset( $tags['script'] );
			return $tags;
		};
		add_filter( 'wp_kses_allowed_html', $safe_kses_cb, 999, 1 );
		try {
			$res = $this->apply_incoming_payload( $payload );
		} catch ( Throwable $e ) {
			$res = array(
				'success' => false,
				'label'   => isset( $payload['data']['old_id'] ) ? ( '#' . (int) $payload['data']['old_id'] ) : '',
				'message' => 'خطا در اعمال تغییر روی سایت مقصد: ' . $e->getMessage(),
			);
		} finally {
			remove_filter( 'wp_kses_allowed_html', $safe_kses_cb, 999 );
			remove_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
			self::$is_applying_remote = false;
		}

		self::record_log(
			'receive',
			(string) $payload['entity'],
			isset( $res['label'] ) ? $res['label'] : '',
			! empty( $res['success'] ) ? 'ok' : 'error',
			isset( $res['message'] ) ? $res['message'] : ''
		);

		return new WP_REST_Response( $res, ! empty( $res['success'] ) ? 200 : 422 );
	}

	/**
	 * Apply a verified incoming sync payload onto the Destination WordPress/WooCommerce database.
	 */
	private function apply_incoming_payload( $payload ) {
		$entity      = sanitize_key( (string) $payload['entity'] );
		$source_site = isset( $payload['source_site'] ) ? (string) $payload['source_site'] : '';
		$remapper    = new SM_URL_Remapper( $source_site, site_url() );

		if ( 'trash_orphan' === $entity ) {
			$d             = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$target_entity = sanitize_key( isset( $d['target_entity'] ) ? (string) $d['target_entity'] : '' );
			$dest_id       = isset( $d['dest_id'] ) ? (int) $d['dest_id'] : 0;
			if ( $dest_id <= 0 ) {
				return array( 'success' => false, 'message' => 'شناسه مقصد نامعتبر است.' );
			}
			if ( in_array( $target_entity, array( 'product', 'post', 'page', 'cpt', 'coupon' ), true ) ) {
				$post_obj = function_exists( 'get_post' ) ? get_post( $dest_id ) : null;
				if ( ! is_object( $post_obj ) ) {
					return array( 'success' => true, 'label' => $target_entity . ' #' . $dest_id, 'message' => 'رکورد قبلاً حذف شده است.' );
				}
				if ( in_array( (string) $post_obj->post_type, array( 'attachment', 'shop_order', 'shop_order_refund', 'revision' ), true ) ) {
					return array( 'success' => false, 'message' => 'حذف این نوع رکورد محافظت‌شده مجاز نیست.' );
				}
				if ( function_exists( 'wp_trash_post' ) ) {
					wp_trash_post( $dest_id );
				}
				return array( 'success' => true, 'label' => $post_obj->post_type . ' #' . $dest_id, 'message' => 'رکورد اضافی مقصد به زباله‌دان منتقل شد.' );
			}
			if ( 'term' === $target_entity ) {
				$tax = sanitize_key( isset( $d['taxonomy'] ) ? (string) $d['taxonomy'] : '' );
				if ( '' === $tax || in_array( $tax, SM_Sync_Diff::EXCLUDED_SYNC_TAXONOMIES, true ) ) {
					return array( 'success' => false, 'message' => 'تاکسونومی نامعتبر است.' );
				}
				if ( function_exists( 'wp_delete_term' ) ) {
					wp_delete_term( $dest_id, $tax );
				}
				return array( 'success' => true, 'label' => $tax . ' #' . $dest_id, 'message' => 'ترم اضافی مقصد حذف شد.' );
			}
			if ( 'review' === $target_entity && function_exists( 'wp_trash_comment' ) ) {
				wp_trash_comment( $dest_id );
				return array( 'success' => true, 'label' => 'review #' . $dest_id, 'message' => 'نظر اضافی به زباله‌دان منتقل شد.' );
			}
			return array( 'success' => false, 'message' => 'پاکسازی این نوع موجودیت مجاز نیست.' );
		}

		if ( 'trash' === $entity ) {
			$ptype     = sanitize_key( isset( $payload['post_type'] ) ? (string) $payload['post_type'] : '' );
			$old_id    = isset( $payload['old_id'] ) ? (int) $payload['old_id'] : 0;
			$target_id = $this->find_local_post_by_sync_key( $ptype, $old_id, isset( $payload['sku'] ) ? $payload['sku'] : '', isset( $payload['post_name'] ) ? $payload['post_name'] : '' );
			if ( $target_id > 0 && function_exists( 'wp_trash_post' ) ) {
				wp_trash_post( $target_id );
				return array( 'success' => true, 'label' => $ptype . ' #' . $target_id, 'message' => 'رکورد به زباله‌دان منتقل شد.' );
			}
			return array( 'success' => true, 'label' => $ptype, 'message' => 'رکورد متناظر برای حذف یافت نشد.' );
		}

		if ( in_array( $entity, array( 'product', 'post', 'page', 'cpt' ), true ) ) {
			$d     = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$ptype = sanitize_key( isset( $d['post_type'] ) ? (string) $d['post_type'] : $entity );
			if ( 'cpt' === $entity && ! SM_Meta_Scanner::is_allowed_cpt( $ptype ) ) {
				return array( 'success' => false, 'message' => 'پست‌تایپ غیرمجاز است.' );
			}
			if ( ! post_type_exists( $ptype ) && SM_Meta_Scanner::is_allowed_cpt( $ptype ) ) {
				register_post_type( $ptype, array( 'public' => true, 'show_ui' => true, 'show_in_menu' => true, 'show_in_rest' => true ) );
				$sync_tx_schema = array();
				foreach ( (array) ( isset( $d['taxonomies'] ) ? $d['taxonomies'] : array() ) as $txs => $txi ) {
					$sync_tx_schema[] = array( 'slug' => sanitize_key( (string) $txs ), 'label' => ! empty( $txi['label'] ) ? $txi['label'] : $txs, 'hierarchical' => ! empty( $txi['hierarchical'] ) );
				}
				$tmp_imp = new SM_Importer();
				$tmp_imp->persist_imported_cpt_schema( array( array( 'slug' => $ptype, 'label' => $ptype, 'hierarchical' => false, 'taxonomies' => $sync_tx_schema ) ) );
			}

			$existing_id = $this->find_local_post_by_sync_key( $ptype, (int) $d['old_id'], isset( $d['sku'] ) ? $d['sku'] : '', isset( $d['post_name'] ) ? $d['post_name'] : '' );
			$post_args   = array( 'post_type' => $ptype );
			if ( $existing_id > 0 ) {
				$post_args['ID'] = $existing_id;
			} else {
				$post_args['post_status'] = 'publish';
				$post_args['post_name']   = urldecode( (string) ( isset( $d['post_name'] ) ? $d['post_name'] : '' ) );
				if ( ! isset( $d['post_title'] ) && ! empty( $d['fallback_title'] ) ) {
					$post_args['post_title'] = sanitize_text_field( (string) $d['fallback_title'] );
				}
				if ( function_exists( 'get_users' ) ) {
					$admins = get_users( array( 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ) );
					if ( ! empty( $admins ) ) {
						$post_args['post_author'] = (int) $admins[0];
					}
				}
			}
			if ( isset( $d['post_title'] ) ) {
				$post_args['post_title'] = sanitize_text_field( (string) $d['post_title'] );
			}
			if ( isset( $d['post_content'] ) ) {
				$post_args['post_content'] = $remapper->remap_content( (string) $d['post_content'] );
			}
			if ( isset( $d['post_excerpt'] ) ) {
				$post_args['post_excerpt'] = $remapper->remap_content( (string) $d['post_excerpt'] );
			}
			if ( isset( $d['post_status'] ) ) {
				$post_args['post_status'] = SM_Security::sanitize_post_status( $d['post_status'] );
			}
			if ( isset( $d['menu_order'] ) ) {
				$post_args['menu_order'] = (int) $d['menu_order'];
			}
			if ( ! empty( $d['post_date'] ) && '0000-00-00 00:00:00' !== $d['post_date'] ) {
				$post_args['post_date'] = sanitize_text_field( (string) $d['post_date'] );
			}
			if ( ! empty( $d['post_date_gmt'] ) && '0000-00-00 00:00:00' !== $d['post_date_gmt'] ) {
				$post_args['post_date_gmt'] = sanitize_text_field( (string) $d['post_date_gmt'] );
			}

			$needs_post_write = ( $existing_id <= 0 ) || count( $post_args ) > 2;
			if ( $needs_post_write ) {
				add_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
				try {
					$post_args = function_exists( 'wp_slash' ) ? wp_slash( $post_args ) : $post_args;
					$dest_id   = $existing_id > 0 ? wp_update_post( $post_args, true ) : wp_insert_post( $post_args, true );
				} finally {
					remove_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
				}
			} else {
				$dest_id = $existing_id;
			}

			if ( is_wp_error( $dest_id ) || ! $dest_id ) {
				return array( 'success' => false, 'message' => is_wp_error( $dest_id ) ? $dest_id->get_error_message() : 'خطا در ذخیره پست.' );
			}

			$src_meta_key = ( 'product' === $ptype ) ? '_sm_source_product_id' : ( ( 'page' === $ptype ) ? '_sm_source_page_id' : '_sm_source_post_id' );
			update_post_meta( $dest_id, $src_meta_key, (int) $d['old_id'] );

			if ( 'page' === $ptype && isset( $d['page_template'] ) ) {
				$tpl_val = trim( sanitize_text_field( (string) $d['page_template'] ) );
				SM_Security::safe_update_meta( 'post', $dest_id, '_wp_page_template', '' !== $tpl_val ? $tpl_val : 'default' );
			}
			if ( ! empty( $d['parent_old_id'] ) || ! empty( $d['parent_slug'] ) ) {
				$dest_parent = $this->find_local_post_by_sync_key( $ptype, isset( $d['parent_old_id'] ) ? (int) $d['parent_old_id'] : 0, '', isset( $d['parent_slug'] ) ? (string) $d['parent_slug'] : '' );
				if ( $dest_parent > 0 && $dest_parent !== (int) $dest_id && function_exists( 'wp_update_post' ) ) {
					wp_update_post( array( 'ID' => (int) $dest_id, 'post_parent' => $dest_parent ) );
				}
			} elseif ( ! empty( $d['parent_cleared'] ) && $existing_id > 0 && function_exists( 'wp_update_post' ) ) {
				wp_update_post( array( 'ID' => (int) $dest_id, 'post_parent' => 0 ) );
			}
			// Explicitly apply WooCommerce product_type & product_visibility so variable/grouped/external products stay intact
			if ( 'product' === $ptype && function_exists( 'wp_set_object_terms' ) ) {
				$wc_pt = ! empty( $d['product_type'] ) ? sanitize_key( (string) $d['product_type'] ) : ( ! empty( $d['variations'] ) ? 'variable' : '' );
				if ( '' !== $wc_pt && in_array( $wc_pt, array( 'simple', 'variable', 'grouped', 'external' ), true ) ) {
					wp_set_object_terms( $dest_id, array( $wc_pt ), 'product_type', false );
				}
				if ( isset( $d['product_visibility'] ) && is_array( $d['product_visibility'] ) ) {
					$vis_clean = array_values( array_filter( array_map( 'sanitize_key', $d['product_visibility'] ) ) );
					wp_set_object_terms( $dest_id, $vis_clean, 'product_visibility', false );
				}
			}
			// Apply product meta (with URL remapping for downloadable files / product URLs)
			if ( ! empty( $d['product_meta'] ) && is_array( $d['product_meta'] ) ) {
				foreach ( $d['product_meta'] as $mk => $mv ) {
					if ( ! SM_Meta_Filter::is_blocked_key( $mk ) ) {
						$mval = SM_Security::safe_unserialize( $mv );
						SM_Security::safe_update_meta( 'post', $dest_id, $mk, $this->remap_sync_meta_value( $mval, $remapper ) );
					}
				}
			}
			// Apply custom meta (CPTs, products, posts, pages) with URL remapping
			if ( ! empty( $d['custom_meta'] ) && is_array( $d['custom_meta'] ) ) {
				foreach ( $d['custom_meta'] as $cmk => $cmv ) {
					if ( ! SM_Meta_Filter::is_blocked_key( $cmk ) ) {
						$cval = SM_Security::safe_unserialize( $cmv );
						SM_Security::safe_update_meta( 'post', $dest_id, $cmk, $this->remap_sync_meta_value( $cval, $remapper ) );
					}
				}
			}
			// Apply SEO meta (slash-safe)
			if ( ! empty( $d['seo_meta'] ) && is_array( $d['seo_meta'] ) ) {
				foreach ( $d['seo_meta'] as $sk => $sv ) {
					$val = SM_Security::safe_unserialize( $sv );
					SM_Security::safe_update_meta( 'post', $dest_id, $sk, $this->remap_sync_meta_value( $val, $remapper ) );
				}
			}
			// Apply Taxonomies (create missing terms safely & link by integer term_id for hierarchical)
			if ( ! empty( $d['taxonomies'] ) && is_array( $d['taxonomies'] ) ) {
				foreach ( $d['taxonomies'] as $tx_slug => $tx_info ) {
					$tx_slug = sanitize_key( (string) $tx_slug );
					if ( '' === $tx_slug ) {
						continue;
					}
					if ( ! taxonomy_exists( $tx_slug ) ) {
						$this->ensure_wc_attribute_persisted( $tx_slug, ! empty( $tx_info['label'] ) ? (string) $tx_info['label'] : $tx_slug );
						register_taxonomy( $tx_slug, $ptype, array(
							'label'        => ! empty( $tx_info['label'] ) ? (string) $tx_info['label'] : $tx_slug,
							'public'       => true,
							'show_ui'      => true,
							'hierarchical' => ! empty( $tx_info['hierarchical'] ),
						) );
					}
					$term_ids = array();
					foreach ( (array) ( isset( $tx_info['terms'] ) ? $tx_info['terms'] : array() ) as $t_item ) {
						$tslug     = sanitize_title( urldecode( isset( $t_item['slug'] ) ? (string) $t_item['slug'] : '' ) );
						$t_old_id  = isset( $t_item['old_id'] ) ? (int) $t_item['old_id'] : 0;
						$found_tid = $this->find_local_term_by_sync_key( $tx_slug, $t_old_id, $tslug );
						if ( $found_tid > 0 ) {
							$term_ids[] = $found_tid;
						} else {
							$ins     = wp_insert_term( sanitize_text_field( isset( $t_item['name'] ) ? (string) $t_item['name'] : $tslug ), $tx_slug, array( 'slug' => $tslug ) );
							$new_tid = 0;
							if ( ! is_wp_error( $ins ) && isset( $ins['term_id'] ) ) {
								$new_tid = (int) $ins['term_id'];
							} elseif ( is_wp_error( $ins ) && 'term_exists' === $ins->get_error_code() && is_numeric( $ins->get_error_data() ) ) {
								$new_tid = (int) $ins->get_error_data();
							}
							if ( $new_tid > 0 ) {
								if ( $t_old_id > 0 && function_exists( 'update_term_meta' ) ) {
									update_term_meta( $new_tid, '_sm_source_term_id', $t_old_id );
								}
								$term_ids[] = $new_tid;
							}
						}
					}
					wp_set_object_terms( $dest_id, $term_ids, $tx_slug );
				}
			}

			// Sideload or clear featured image (deduped by source URL hash)
			if ( ! empty( $d['featured_image_url'] ) ) {
				$img_url = esc_url_raw( (string) $d['featured_image_url'] );
				$att_id  = $this->sideload_deduped_image( $img_url, $dest_id, isset( $d['featured_image_alt'] ) ? (string) $d['featured_image_alt'] : '' );
				if ( $att_id > 0 ) {
					update_post_meta( $dest_id, '_thumbnail_id', $att_id );
				}
			} elseif ( ! empty( $d['featured_image_cleared'] ) ) {
				delete_post_meta( $dest_id, '_thumbnail_id' );
			}
			if ( 'product' === $ptype && isset( $d['gallery_image_urls'] ) && is_array( $d['gallery_image_urls'] ) ) {
				$new_gal_ids = array();
				foreach ( array_slice( $d['gallery_image_urls'], 0, 15 ) as $gitem ) {
					if ( empty( $gitem['url'] ) ) {
						continue;
					}
					$gatt = $this->sideload_deduped_image( esc_url_raw( (string) $gitem['url'] ), $dest_id, isset( $gitem['alt'] ) ? (string) $gitem['alt'] : '' );
					if ( $gatt > 0 ) {
						$new_gal_ids[] = $gatt;
					}
				}
				update_post_meta( $dest_id, '_product_image_gallery', implode( ',', $new_gal_ids ) );
			}

			if ( 'product' === $ptype && ! empty( $d['variations'] ) && is_array( $d['variations'] ) ) {
				foreach ( $d['variations'] as $v ) {
					$v_dest = 0;
					if ( ! empty( $v['sku'] ) && function_exists( 'wc_get_product_id_by_sku' ) ) {
						$v_dest = (int) wc_get_product_id_by_sku( $v['sku'] );
					}
					if ( $v_dest <= 0 && ! empty( $v['old_id'] ) ) {
						$vf = get_posts( array( 'post_type' => 'product_variation', 'post_parent' => $dest_id, 'meta_key' => '_sm_source_variation_id', 'meta_value' => (int) $v['old_id'], 'posts_per_page' => 1, 'fields' => 'ids', 'suppress_filters' => true ) );
						if ( ! empty( $vf ) ) {
							$v_dest = (int) $vf[0];
						}
					}
					if ( $v_dest <= 0 ) {
						$v_ins_args = array(
							'post_type'   => 'product_variation',
							'post_parent' => $dest_id,
							'post_title'  => sanitize_text_field( (string) $v['post_title'] ),
							'post_status' => SM_Security::sanitize_post_status( $v['post_status'] ),
							'menu_order'  => (int) $v['menu_order'],
						);
						$v_dest = wp_insert_post( function_exists( 'wp_slash' ) ? wp_slash( $v_ins_args ) : $v_ins_args, true );
						if ( is_wp_error( $v_dest ) ) {
							continue;
						}
						update_post_meta( $v_dest, '_sm_source_variation_id', (int) $v['old_id'] );
					} else {
						if ( function_exists( 'wp_update_post' ) ) {
							$v_upd_args = array(
								'ID'          => $v_dest,
								'post_parent' => $dest_id,
								'post_title'  => sanitize_text_field( (string) $v['post_title'] ),
								'post_status' => SM_Security::sanitize_post_status( $v['post_status'] ),
								'menu_order'  => (int) $v['menu_order'],
							);
							wp_update_post( function_exists( 'wp_slash' ) ? wp_slash( $v_upd_args ) : $v_upd_args );
						}
						if ( ! empty( $v['old_id'] ) ) {
							update_post_meta( $v_dest, '_sm_source_variation_id', (int) $v['old_id'] );
						}
					}
					foreach ( (array) ( isset( $v['meta'] ) ? $v['meta'] : array() ) as $vmk => $vmv ) {
						if ( ! SM_Meta_Filter::is_blocked_key( $vmk ) ) {
							$vval = SM_Security::safe_unserialize( $vmv );
							SM_Security::safe_update_meta( 'post', $v_dest, $vmk, $this->remap_sync_meta_value( $vval, $remapper ) );
						}
					}
					if ( ! empty( $v['thumbnail_url'] ) ) {
						$vatt = $this->sideload_deduped_image( esc_url_raw( (string) $v['thumbnail_url'] ), $v_dest, isset( $v['thumbnail_alt'] ) ? (string) $v['thumbnail_alt'] : '' );
						if ( $vatt > 0 ) {
							update_post_meta( $v_dest, '_thumbnail_id', $vatt );
						}
					}
				}
				if ( class_exists( 'WC_Product_Variable' ) && method_exists( 'WC_Product_Variable', 'sync' ) ) {
					WC_Product_Variable::sync( $dest_id );
				}
			}
			if ( function_exists( 'clean_post_cache' ) ) {
				clean_post_cache( $dest_id );
			}
			if ( 'product' === $ptype ) {
				if ( function_exists( 'wc_get_product' ) ) {
					$wc_p = wc_get_product( $dest_id );
					if ( is_object( $wc_p ) && method_exists( $wc_p, 'save' ) ) {
						$wc_p->save();
					}
				}
				if ( function_exists( 'wc_delete_product_transients' ) ) {
					wc_delete_product_transients( $dest_id );
				}
			}

			return array(
				'success' => true,
				'dest_id' => (int) $dest_id,
				'label'   => $ptype . ' #' . $dest_id,
				'message' => $existing_id > 0 ? 'رکورد با موفقیت به‌روزرسانی شد.' : 'رکورد جدید با موفقیت ایجاد شد.',
			);
		}

		if ( 'user' === $entity ) {
			$u          = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$settings   = self::get_settings();
			$sync_roles = SM_Security::sanitize_allowed_roles( isset( $settings['sync_roles'] ) ? $settings['sync_roles'] : array( 'customer', 'subscriber' ), false );
			$importer   = new SM_Importer();
			$res        = $importer->import_single_user( $u, $sync_roles, false, array(), true, true );
			if ( 'skipped_duplicate' === $res['action'] && ! empty( $res['new_id'] ) ) {
				$uid       = (int) $res['new_id'];
				$dest_user = function_exists( 'get_userdata' ) ? get_userdata( $uid ) : null;
				if ( $dest_user && ! SM_Security::is_user_eligible_for_migration( $dest_user, $sync_roles ) ) {
					return array(
						'success' => false,
						'label'   => isset( $u['user_email'] ) ? (string) $u['user_email'] : 'user',
						'message' => 'کاربر متناظر در مقصد نقش مدیریتی دارد و برای امنیت مسدود شد.',
					);
				}
				if ( function_exists( 'wp_update_user' ) ) {
					wp_update_user( array(
						'ID'           => $uid,
						'display_name' => isset( $u['display_name'] ) ? sanitize_text_field( (string) $u['display_name'] ) : '',
						'first_name'   => isset( $u['first_name'] ) ? sanitize_text_field( (string) $u['first_name'] ) : '',
						'last_name'    => isset( $u['last_name'] ) ? sanitize_text_field( (string) $u['last_name'] ) : '',
					) );
				}
				if ( ! empty( $u['old_id'] ) ) {
					update_user_meta( $uid, '_sm_source_user_id', (int) $u['old_id'] );
				}
				$u_mobile = SM_Security::extract_mobile_from_meta(
					isset( $u['meta'] ) && is_array( $u['meta'] ) ? $u['meta'] : array(),
					isset( $u['mobile'] ) ? (string) $u['mobile'] : ''
				);
				if ( '' !== $u_mobile ) {
					update_user_meta( $uid, '_sm_normalized_phone', $u_mobile );
				}
				if ( ! empty( $u['meta'] ) && is_array( $u['meta'] ) ) {
					$clean_um = SM_Meta_Filter::filter_user_meta( $u['meta'], array(), true );
					foreach ( $clean_um as $umk => $umv ) {
						SM_Security::safe_update_meta( 'user', $uid, $umk, SM_Security::safe_unserialize( $umv ) );
					}
				}
				return array(
					'success' => true,
					'dest_id' => $uid,
					'label'   => isset( $u['user_email'] ) ? (string) $u['user_email'] : 'user',
					'message' => 'پروفایل مشتری موجود با موفقیت به‌روزرسانی شد.',
				);
			}
			return array(
				'success' => ( 'created' === $res['action'] ),
				'dest_id' => isset( $res['new_id'] ) ? (int) $res['new_id'] : 0,
				'label'   => isset( $u['user_email'] ) ? (string) $u['user_email'] : 'user',
				'message' => 'وضعیت همگام‌سازی کاربر: ' . $res['action'],
			);
		}

		if ( 'order' === $entity && function_exists( 'wc_get_orders' ) ) {
			$d            = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$order_number = isset( $d['order_number'] ) ? (string) $d['order_number'] : (string) $d['old_id'];
			$existing     = wc_get_orders( array(
				'limit'      => 1,
				'meta_query' => array(
					'relation' => 'OR',
					array( 'key' => '_sm_source_order_id', 'value' => (int) $d['old_id'] ),
					array( 'key' => '_sm_source_order_number', 'value' => $order_number ),
				),
			) );
			$clean_status = preg_replace( '/^wc-/', '', sanitize_key( (string) $d['status'] ) );
			if ( ! empty( $existing ) && is_object( $existing[0] ) ) {
				$upd_email_hooks = array(
					'woocommerce_email_enabled_customer_processing_order',
					'woocommerce_email_enabled_customer_completed_order',
					'woocommerce_email_enabled_customer_on_hold_order',
					'woocommerce_email_enabled_customer_refunded_order',
					'woocommerce_email_enabled_cancelled_order',
					'woocommerce_email_enabled_failed_order',
				);
				foreach ( $upd_email_hooks as $ueh ) {
					add_filter( $ueh, '__return_false', 999 );
				}
				try {
					$existing[0]->set_status( $clean_status );
					if ( isset( $d['total'] ) && '' !== (string) $d['total'] ) {
						$existing[0]->set_total( (float) $d['total'] );
					}
					if ( ! empty( $d['billing'] ) && is_array( $d['billing'] ) && method_exists( $existing[0], 'set_address' ) ) {
						$existing[0]->set_address( $d['billing'], 'billing' );
					}
					if ( ! empty( $d['shipping'] ) && is_array( $d['shipping'] ) && method_exists( $existing[0], 'set_address' ) ) {
						$existing[0]->set_address( $d['shipping'], 'shipping' );
					}
					if ( ! empty( $d['transaction_id'] ) && method_exists( $existing[0], 'set_transaction_id' ) ) {
						$existing[0]->set_transaction_id( sanitize_text_field( (string) $d['transaction_id'] ) );
					}
					if ( isset( $d['customer_note'] ) && method_exists( $existing[0], 'set_customer_note' ) ) {
						$existing[0]->set_customer_note( sanitize_textarea_field( (string) $d['customer_note'] ) );
					}
					if ( ! empty( $d['date_paid'] ) && method_exists( $existing[0], 'set_date_paid' ) ) {
						$existing[0]->set_date_paid( (string) $d['date_paid'] );
					}
					if ( ! empty( $d['date_completed'] ) && method_exists( $existing[0], 'set_date_completed' ) ) {
						$existing[0]->set_date_completed( (string) $d['date_completed'] );
					}
					if ( ! empty( $d['order_meta'] ) && is_array( $d['order_meta'] ) ) {
						foreach ( $d['order_meta'] as $omk => $omv ) {
							if ( ! SM_Meta_Filter::is_blocked_key( $omk ) ) {
								$existing[0]->update_meta_data( sanitize_key( (string) $omk ), SM_Security::safe_unserialize( $omv ) );
							}
						}
					}
					$existing[0]->update_meta_data( '_sm_source_order_id', (int) $d['old_id'] );
					$existing[0]->save();
					$this->sync_order_notes_and_refunds( $existing[0], $d );
				} finally {
					foreach ( $upd_email_hooks as $ueh ) {
						remove_filter( $ueh, '__return_false', 999 );
					}
				}
				return array( 'success' => true, 'dest_id' => (int) $existing[0]->get_id(), 'label' => 'Order #' . $order_number, 'message' => 'وضعیت سفارش به ' . $clean_status . ' همگام شد.' );
			}
			if ( ! function_exists( 'wc_create_order' ) ) {
				return array( 'success' => false, 'label' => 'Order #' . $order_number, 'message' => 'ووکامرس روی سایت مقصد فعال نیست.' );
			}
			$email_hooks = array(
				'woocommerce_email_enabled_new_order',
				'woocommerce_email_enabled_customer_processing_order',
				'woocommerce_email_enabled_customer_completed_order',
				'woocommerce_email_enabled_customer_on_hold_order',
				'woocommerce_email_enabled_customer_invoice',
				'woocommerce_can_reduce_order_stock',
			);
			foreach ( $email_hooks as $eh ) {
				add_filter( $eh, '__return_false', 999 );
			}
			try {
				$new_order = wc_create_order( array( 'status' => $clean_status ) );
				if ( is_wp_error( $new_order ) || ! is_object( $new_order ) ) {
					return array( 'success' => false, 'label' => 'Order #' . $order_number, 'message' => 'خطا در ایجاد سفارش جدید روی سایت مقصد.' );
				}
				$tmp_imp = new SM_Importer();
				$cu      = $tmp_imp->find_existing_user_by_business_key(
					isset( $d['customer_email'] ) ? (string) $d['customer_email'] : '',
					isset( $d['customer_mobile'] ) ? (string) $d['customer_mobile'] : ''
				);
				if ( $cu && ! empty( $cu->ID ) ) {
					$cu_roles = isset( $cu->roles ) ? (array) $cu->roles : array();
					if ( empty( array_intersect( $cu_roles, SM_Security::FORBIDDEN_DEFAULT_ROLES ) ) ) {
						$new_order->set_customer_id( (int) $cu->ID );
					}
				}
				if ( ! empty( $d['billing'] ) && is_array( $d['billing'] ) ) {
					$new_order->set_address( $d['billing'], 'billing' );
				}
				if ( ! empty( $d['shipping'] ) && is_array( $d['shipping'] ) ) {
					$new_order->set_address( $d['shipping'], 'shipping' );
				}
				if ( ! empty( $d['currency'] ) ) {
					$new_order->set_currency( sanitize_text_field( (string) $d['currency'] ) );
				}
				if ( ! empty( $d['payment_method'] ) ) {
					$new_order->set_payment_method( sanitize_text_field( (string) $d['payment_method'] ) );
				}
				if ( ! empty( $d['payment_title'] ) ) {
					$new_order->set_payment_method_title( sanitize_text_field( (string) $d['payment_title'] ) );
				}
				if ( ! empty( $d['transaction_id'] ) && method_exists( $new_order, 'set_transaction_id' ) ) {
					$new_order->set_transaction_id( sanitize_text_field( (string) $d['transaction_id'] ) );
				}
				if ( ! empty( $d['customer_note'] ) && method_exists( $new_order, 'set_customer_note' ) ) {
					$new_order->set_customer_note( sanitize_textarea_field( (string) $d['customer_note'] ) );
				}
				if ( ! empty( $d['order_key'] ) && method_exists( $new_order, 'set_order_key' ) ) {
					$new_order->set_order_key( sanitize_text_field( (string) $d['order_key'] ) );
				}
				if ( isset( $d['prices_include_tax'] ) && method_exists( $new_order, 'set_prices_include_tax' ) ) {
					$new_order->set_prices_include_tax( (bool) $d['prices_include_tax'] );
				}
				if ( ! empty( $d['date_created'] ) && method_exists( $new_order, 'set_date_created' ) ) {
					$new_order->set_date_created( (string) $d['date_created'] );
				}
				if ( ! empty( $d['date_paid'] ) && method_exists( $new_order, 'set_date_paid' ) ) {
					$new_order->set_date_paid( (string) $d['date_paid'] );
				}
				if ( ! empty( $d['date_completed'] ) && method_exists( $new_order, 'set_date_completed' ) ) {
					$new_order->set_date_completed( (string) $d['date_completed'] );
				}
				if ( ! empty( $d['items'] ) && is_array( $d['items'] ) && class_exists( 'WC_Order_Item_Product' ) ) {
					foreach ( $d['items'] as $li ) {
						$item_obj = new WC_Order_Item_Product();
						$item_obj->set_name( sanitize_text_field( isset( $li['name'] ) ? (string) $li['name'] : 'Product' ) );
						$item_obj->set_quantity( max( 1, isset( $li['qty'] ) ? (int) $li['qty'] : 1 ) );
						$item_obj->set_subtotal( isset( $li['subtotal'] ) ? (float) $li['subtotal'] : 0 );
						$item_obj->set_total( isset( $li['total'] ) ? (float) $li['total'] : 0 );
						if ( isset( $li['subtotal_tax'] ) && method_exists( $item_obj, 'set_subtotal_tax' ) ) {
							$item_obj->set_subtotal_tax( (float) $li['subtotal_tax'] );
						}
						if ( isset( $li['total_tax'] ) && method_exists( $item_obj, 'set_total_tax' ) ) {
							$item_obj->set_total_tax( (float) $li['total_tax'] );
						}

						$resolved_pid = 0;
						$resolved_vid = 0;

						// Resolve variation first if present
						if ( ! empty( $li['variation_sku'] ) && function_exists( 'wc_get_product_id_by_sku' ) ) {
							$resolved_vid = (int) wc_get_product_id_by_sku( (string) $li['variation_sku'] );
						}
						if ( $resolved_vid <= 0 && ! empty( $li['variation_id'] ) && function_exists( 'get_posts' ) ) {
							$vf = get_posts( array(
								'post_type'        => 'product_variation',
								'post_status'      => 'any',
								'meta_key'         => '_sm_source_variation_id',
								'meta_value'       => (int) $li['variation_id'],
								'posts_per_page'   => 1,
								'fields'           => 'ids',
								'suppress_filters' => true,
							) );
							if ( ! empty( $vf ) ) {
								$resolved_vid = (int) $vf[0];
							}
						}

						// Resolve parent product
						$lookup_sku = ! empty( $li['parent_sku'] ) ? (string) $li['parent_sku'] : ( ! empty( $li['sku'] ) ? (string) $li['sku'] : '' );
						if ( '' !== $lookup_sku && function_exists( 'wc_get_product_id_by_sku' ) ) {
							$by_sku = (int) wc_get_product_id_by_sku( $lookup_sku );
							if ( $by_sku > 0 ) {
								if ( function_exists( 'get_post_type' ) && 'product_variation' === get_post_type( $by_sku ) ) {
									$resolved_vid = $resolved_vid > 0 ? $resolved_vid : $by_sku;
									if ( function_exists( 'wp_get_post_parent_id' ) ) {
										$resolved_pid = (int) wp_get_post_parent_id( $by_sku );
									}
								} else {
									$resolved_pid = $by_sku;
								}
							}
						}
						if ( $resolved_pid <= 0 && $resolved_vid > 0 && function_exists( 'wp_get_post_parent_id' ) ) {
							$resolved_pid = (int) wp_get_post_parent_id( $resolved_vid );
						}
						if ( $resolved_pid <= 0 && ! empty( $li['product_id'] ) ) {
							$resolved_pid = $this->find_local_post_by_sync_key( 'product', (int) $li['product_id'], '', '' );
						}

						if ( $resolved_pid > 0 ) {
							$item_obj->set_product_id( $resolved_pid );
						}
						if ( $resolved_vid > 0 && method_exists( $item_obj, 'set_variation_id' ) ) {
							$item_obj->set_variation_id( $resolved_vid );
						}
						$new_order->add_item( $item_obj );
					}
				}
				if ( ! empty( $d['shipping_items'] ) && is_array( $d['shipping_items'] ) && class_exists( 'WC_Order_Item_Shipping' ) ) {
					foreach ( $d['shipping_items'] as $si ) {
						$ship_obj = new WC_Order_Item_Shipping();
						if ( method_exists( $ship_obj, 'set_method_title' ) ) {
							$ship_obj->set_method_title( sanitize_text_field( isset( $si['method_title'] ) ? (string) $si['method_title'] : 'Shipping' ) );
						}
						if ( ! empty( $si['method_id'] ) && method_exists( $ship_obj, 'set_method_id' ) ) {
							$ship_obj->set_method_id( sanitize_text_field( (string) $si['method_id'] ) );
						}
						if ( isset( $si['instance_id'] ) && '' !== (string) $si['instance_id'] && method_exists( $ship_obj, 'set_instance_id' ) ) {
							$ship_obj->set_instance_id( sanitize_text_field( (string) $si['instance_id'] ) );
						}
						if ( method_exists( $ship_obj, 'set_total' ) ) {
							$ship_obj->set_total( isset( $si['total'] ) ? (float) $si['total'] : 0 );
						}
						$new_order->add_item( $ship_obj );
					}
				}
				if ( ! empty( $d['fee_items'] ) && is_array( $d['fee_items'] ) && class_exists( 'WC_Order_Item_Fee' ) ) {
					foreach ( $d['fee_items'] as $fi ) {
						$fee_obj = new WC_Order_Item_Fee();
						if ( method_exists( $fee_obj, 'set_name' ) ) {
							$fee_obj->set_name( sanitize_text_field( isset( $fi['name'] ) ? (string) $fi['name'] : 'Fee' ) );
						}
						if ( method_exists( $fee_obj, 'set_total' ) ) {
							$fee_obj->set_total( isset( $fi['total'] ) ? (float) $fi['total'] : 0 );
						}
						if ( isset( $fi['total_tax'] ) && method_exists( $fee_obj, 'set_total_tax' ) ) {
							$fee_obj->set_total_tax( (float) $fi['total_tax'] );
						}
						if ( ! empty( $fi['tax_status'] ) && method_exists( $fee_obj, 'set_tax_status' ) ) {
							$fee_obj->set_tax_status( sanitize_key( (string) $fi['tax_status'] ) );
						}
						if ( isset( $fi['tax_class'] ) && method_exists( $fee_obj, 'set_tax_class' ) ) {
							$fee_obj->set_tax_class( sanitize_text_field( (string) $fi['tax_class'] ) );
						}
						$new_order->add_item( $fee_obj );
					}
				}
				if ( ! empty( $d['tax_items'] ) && is_array( $d['tax_items'] ) && class_exists( 'WC_Order_Item_Tax' ) ) {
					foreach ( $d['tax_items'] as $ti ) {
						$tax_obj = new WC_Order_Item_Tax();
						if ( ! empty( $ti['rate_code'] ) && method_exists( $tax_obj, 'set_rate_code' ) ) {
							$tax_obj->set_rate_code( sanitize_text_field( (string) $ti['rate_code'] ) );
						}
						if ( ! empty( $ti['rate_id'] ) && method_exists( $tax_obj, 'set_rate_id' ) ) {
							$tax_obj->set_rate_id( (int) $ti['rate_id'] );
						}
						if ( ! empty( $ti['label'] ) && method_exists( $tax_obj, 'set_label' ) ) {
							$tax_obj->set_label( sanitize_text_field( (string) $ti['label'] ) );
						}
						if ( isset( $ti['compound'] ) && method_exists( $tax_obj, 'set_compound' ) ) {
							$tax_obj->set_compound( (bool) $ti['compound'] );
						}
						if ( isset( $ti['tax_total'] ) && method_exists( $tax_obj, 'set_tax_total' ) ) {
							$tax_obj->set_tax_total( (float) $ti['tax_total'] );
						}
						if ( isset( $ti['shipping_tax_total'] ) && method_exists( $tax_obj, 'set_shipping_tax_total' ) ) {
							$tax_obj->set_shipping_tax_total( (float) $ti['shipping_tax_total'] );
						}
						$new_order->add_item( $tax_obj );
					}
				}
				if ( ! empty( $d['coupon_items'] ) && is_array( $d['coupon_items'] ) && class_exists( 'WC_Order_Item_Coupon' ) ) {
					foreach ( $d['coupon_items'] as $ci ) {
						$cp_obj = new WC_Order_Item_Coupon();
						if ( ! empty( $ci['code'] ) && method_exists( $cp_obj, 'set_code' ) ) {
							$cp_obj->set_code( sanitize_text_field( (string) $ci['code'] ) );
						}
						if ( isset( $ci['discount'] ) && method_exists( $cp_obj, 'set_discount' ) ) {
							$cp_obj->set_discount( (float) $ci['discount'] );
						}
						if ( isset( $ci['discount_tax'] ) && method_exists( $cp_obj, 'set_discount_tax' ) ) {
							$cp_obj->set_discount_tax( (float) $ci['discount_tax'] );
						}
						$new_order->add_item( $cp_obj );
					}
				}
				if ( isset( $d['shipping_total'] ) && '' !== (string) $d['shipping_total'] && method_exists( $new_order, 'set_shipping_total' ) ) {
					$new_order->set_shipping_total( (float) $d['shipping_total'] );
				}
				if ( isset( $d['shipping_tax'] ) && '' !== (string) $d['shipping_tax'] && method_exists( $new_order, 'set_shipping_tax' ) ) {
					$new_order->set_shipping_tax( (float) $d['shipping_tax'] );
				}
				if ( isset( $d['discount_total'] ) && '' !== (string) $d['discount_total'] && method_exists( $new_order, 'set_discount_total' ) ) {
					$new_order->set_discount_total( (float) $d['discount_total'] );
				}
				if ( isset( $d['discount_tax'] ) && '' !== (string) $d['discount_tax'] && method_exists( $new_order, 'set_discount_tax' ) ) {
					$new_order->set_discount_tax( (float) $d['discount_tax'] );
				}
				if ( isset( $d['cart_tax'] ) && '' !== (string) $d['cart_tax'] && method_exists( $new_order, 'set_cart_tax' ) ) {
					$new_order->set_cart_tax( (float) $d['cart_tax'] );
				}
				if ( isset( $d['total'] ) && '' !== (string) $d['total'] ) {
					$new_order->set_total( (float) $d['total'] );
				}
				if ( ! empty( $d['order_meta'] ) && is_array( $d['order_meta'] ) ) {
					foreach ( $d['order_meta'] as $omk => $omv ) {
						if ( ! SM_Meta_Filter::is_blocked_key( $omk ) ) {
							$new_order->update_meta_data( sanitize_key( (string) $omk ), SM_Security::safe_unserialize( $omv ) );
						}
					}
				}
				$new_order->update_meta_data( '_sm_source_order_id', (int) $d['old_id'] );
				$new_order->update_meta_data( '_sm_source_order_number', $order_number );
				$new_order->update_meta_data( '_order_stock_reduced', 'yes' );
				$new_order->save();
				$this->sync_order_notes_and_refunds( $new_order, $d );
				return array( 'success' => true, 'dest_id' => (int) $new_order->get_id(), 'label' => 'Order #' . $order_number, 'message' => 'سفارش جدید با موفقیت روی سایت مقصد ایجاد شد.' );
			} finally {
				foreach ( $email_hooks as $eh ) {
					remove_filter( $eh, '__return_false', 999 );
				}
			}
		}

		if ( 'delete_term' === $entity ) {
			$d        = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$taxonomy = sanitize_key( isset( $d['taxonomy'] ) ? (string) $d['taxonomy'] : '' );
			if ( '' === $taxonomy || ! taxonomy_exists( $taxonomy ) ) {
				return array( 'success' => true, 'label' => $taxonomy, 'message' => 'تاکسونومی در مقصد وجود ندارد.' );
			}
			$target_tid = $this->find_local_term_by_sync_key( $taxonomy, isset( $d['old_id'] ) ? (int) $d['old_id'] : 0, isset( $d['slug'] ) ? (string) $d['slug'] : '' );
			if ( $target_tid > 0 && function_exists( 'wp_delete_term' ) ) {
				wp_delete_term( $target_tid, $taxonomy );
				return array( 'success' => true, 'label' => $taxonomy . ' #' . $target_tid, 'message' => 'ترم تاکسونومی با موفقیت حذف شد.' );
			}
			return array( 'success' => true, 'label' => $taxonomy, 'message' => 'ترم متناظر برای حذف یافت نشد.' );
		}

		if ( 'term' === $entity ) {
			$d        = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$taxonomy = sanitize_key( isset( $d['taxonomy'] ) ? (string) $d['taxonomy'] : '' );
			if ( '' === $taxonomy || in_array( $taxonomy, SM_Sync_Diff::EXCLUDED_SYNC_TAXONOMIES, true ) ) {
				return array( 'success' => false, 'message' => 'تاکسونومی نامعتبر یا غیرمجاز است.' );
			}
			if ( ! taxonomy_exists( $taxonomy ) ) {
				$this->ensure_wc_attribute_persisted( $taxonomy, ! empty( $d['taxonomy_label'] ) ? (string) $d['taxonomy_label'] : $taxonomy );
				$obj_types = ! empty( $d['object_types'] ) && is_array( $d['object_types'] ) ? array_map( 'sanitize_key', $d['object_types'] ) : array( 'post' );
				register_taxonomy( $taxonomy, $obj_types, array(
					'label'             => ! empty( $d['taxonomy_label'] ) ? sanitize_text_field( (string) $d['taxonomy_label'] ) : $taxonomy,
					'public'            => true,
					'show_ui'           => true,
					'show_admin_column' => true,
					'show_in_rest'      => true,
					'hierarchical'      => ! empty( $d['hierarchical'] ),
				) );
			}

			$name = sanitize_text_field( isset( $d['name'] ) ? (string) $d['name'] : '' );
			$slug = sanitize_title( urldecode( isset( $d['slug'] ) ? (string) $d['slug'] : $name ) );
			$desc = isset( $d['description'] ) ? $remapper->remap_content( (string) $d['description'] ) : '';

			// Resolve parent term on Destination if hierarchical
			$parent_dest_id = 0;
			if ( ! empty( $d['parent_slug'] ) ) {
				$parent_dest_id = $this->find_local_term_by_sync_key( $taxonomy, isset( $d['parent_old_id'] ) ? (int) $d['parent_old_id'] : 0, (string) $d['parent_slug'] );
				if ( $parent_dest_id <= 0 && function_exists( 'wp_insert_term' ) ) {
					$p_ins = wp_insert_term(
						sanitize_text_field( ! empty( $d['parent_name'] ) ? (string) $d['parent_name'] : (string) $d['parent_slug'] ),
						$taxonomy,
						array( 'slug' => sanitize_title( urldecode( (string) $d['parent_slug'] ) ) )
					);
					if ( ! is_wp_error( $p_ins ) && ! empty( $p_ins['term_id'] ) ) {
						$parent_dest_id = (int) $p_ins['term_id'];
					}
				}
			}

			$existing_tid = $this->find_local_term_by_sync_key( $taxonomy, isset( $d['old_id'] ) ? (int) $d['old_id'] : 0, $slug );
			if ( $existing_tid > 0 ) {
				$upd = wp_update_term( $existing_tid, $taxonomy, array(
					'name'        => $name,
					'slug'        => $slug,
					'description' => $desc,
					'parent'      => ( $parent_dest_id !== $existing_tid ) ? $parent_dest_id : 0,
				) );
				if ( is_wp_error( $upd ) ) {
					return array( 'success' => false, 'label' => $taxonomy . ':' . $slug, 'message' => $upd->get_error_message() );
				}
				$dest_tid = $existing_tid;
			} else {
				$ins = wp_insert_term( $name, $taxonomy, array(
					'slug'        => $slug,
					'description' => $desc,
					'parent'      => $parent_dest_id,
				) );
				if ( is_wp_error( $ins ) ) {
					if ( 'term_exists' === $ins->get_error_code() && is_numeric( $ins->get_error_data() ) ) {
						$dest_tid = (int) $ins->get_error_data();
					} else {
						return array( 'success' => false, 'label' => $taxonomy . ':' . $slug, 'message' => $ins->get_error_message() );
					}
				} else {
					$dest_tid = (int) $ins['term_id'];
				}
			}

			if ( function_exists( 'update_term_meta' ) ) {
				if ( ! empty( $d['old_id'] ) ) {
					update_term_meta( $dest_tid, '_sm_source_term_id', (int) $d['old_id'] );
				}
				if ( ! empty( $d['term_meta'] ) && is_array( $d['term_meta'] ) ) {
					foreach ( $d['term_meta'] as $tmk => $tmv ) {
						if ( ! SM_Meta_Filter::is_blocked_key( $tmk ) ) {
							$val = SM_Security::safe_unserialize( $tmv );
							SM_Security::safe_update_meta( 'term', $dest_tid, $tmk, $this->remap_sync_meta_value( $val, $remapper ) );
						}
					}
				}
				if ( ! empty( $d['thumbnail_url'] ) ) {
					$att_id = $this->sideload_deduped_image( esc_url_raw( (string) $d['thumbnail_url'] ), 0, isset( $d['thumbnail_alt'] ) ? (string) $d['thumbnail_alt'] : '' );
					if ( $att_id > 0 ) {
						update_term_meta( $dest_tid, 'thumbnail_id', $att_id );
					}
				} elseif ( ! empty( $d['thumbnail_cleared'] ) && function_exists( 'delete_term_meta' ) ) {
					delete_term_meta( $dest_tid, 'thumbnail_id' );
				}
			}
			if ( function_exists( 'clean_term_cache' ) ) {
				clean_term_cache( $dest_tid, $taxonomy );
			}

			return array(
				'success' => true,
				'dest_id' => $dest_tid,
				'label'   => $taxonomy . ':' . $slug,
				'message' => $existing_tid > 0 ? 'ترم تاکسونومی با موفقیت به‌روزرسانی شد.' : 'ترم جدید تاکسونومی با موفقیت ایجاد شد.',
			);
		}

		if ( 'coupon' === $entity ) {
			$d    = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$code = trim( sanitize_text_field( isset( $d['code'] ) ? (string) $d['code'] : '' ) );
			if ( '' === $code ) {
				return array( 'success' => false, 'message' => 'کد تخفیف خالی است.' );
			}
			$existing_cid = 0;
			if ( ! empty( $d['old_id'] ) && function_exists( 'get_posts' ) ) {
				$cf = get_posts( array( 'post_type' => 'shop_coupon', 'post_status' => 'any', 'meta_key' => '_sm_source_coupon_id', 'meta_value' => (int) $d['old_id'], 'posts_per_page' => 1, 'fields' => 'ids', 'suppress_filters' => true ) );
				if ( ! empty( $cf ) ) {
					$existing_cid = (int) $cf[0];
				}
			}
			if ( $existing_cid <= 0 && function_exists( 'wc_get_coupon_id_by_code' ) ) {
				$existing_cid = (int) wc_get_coupon_id_by_code( $code );
			}
			$c_args = array(
				'post_type'    => 'shop_coupon',
				'post_title'   => $code,
				'post_excerpt' => isset( $d['post_excerpt'] ) ? sanitize_textarea_field( (string) $d['post_excerpt'] ) : '',
				'post_status'  => SM_Security::sanitize_post_status( isset( $d['post_status'] ) ? $d['post_status'] : 'publish' ),
			);
			if ( $existing_cid > 0 ) {
				$c_args['ID'] = $existing_cid;
				$dest_cid     = wp_update_post( function_exists( 'wp_slash' ) ? wp_slash( $c_args ) : $c_args, true );
			} else {
				$dest_cid = wp_insert_post( function_exists( 'wp_slash' ) ? wp_slash( $c_args ) : $c_args, true );
			}
			if ( is_wp_error( $dest_cid ) || ! $dest_cid ) {
				return array( 'success' => false, 'label' => 'coupon:' . $code, 'message' => is_wp_error( $dest_cid ) ? $dest_cid->get_error_message() : 'خطا در ذخیره کد تخفیف.' );
			}
			if ( ! empty( $d['old_id'] ) ) {
				update_post_meta( $dest_cid, '_sm_source_coupon_id', (int) $d['old_id'] );
			}
			if ( ! empty( $d['meta'] ) && is_array( $d['meta'] ) ) {
				foreach ( $d['meta'] as $cmk => $cmv ) {
					if ( ! SM_Meta_Filter::is_blocked_key( $cmk ) ) {
						SM_Security::safe_update_meta( 'post', $dest_cid, $cmk, SM_Security::safe_unserialize( $cmv ) );
					}
				}
			}
			return array(
				'success' => true,
				'dest_id' => (int) $dest_cid,
				'label'   => 'coupon:' . $code,
				'message' => $existing_cid > 0 ? 'کد تخفیف به‌روزرسانی شد.' : 'کد تخفیف ایجاد شد.',
			);
		}

		if ( 'review' === $entity && function_exists( 'wp_insert_comment' ) ) {
			$d        = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
			$dest_pid = $this->find_local_post_by_sync_key(
				'product',
				isset( $d['product_old_id'] ) ? (int) $d['product_old_id'] : 0,
				isset( $d['product_sku'] ) ? (string) $d['product_sku'] : '',
				isset( $d['product_slug'] ) ? (string) $d['product_slug'] : ''
			);
			if ( $dest_pid <= 0 ) {
				return array( 'success' => false, 'label' => 'review', 'message' => 'محصول مرتبط با این نظر در سایت مقصد یافت نشد.' );
			}
			$existing_rid = 0;
			if ( ! empty( $d['old_id'] ) && function_exists( 'get_comments' ) ) {
				$rf = get_comments( array( 'post_id' => $dest_pid, 'meta_key' => '_sm_source_review_id', 'meta_value' => (int) $d['old_id'], 'number' => 1, 'fields' => 'ids', 'status' => 'all' ) );
				if ( ! empty( $rf ) ) {
					$existing_rid = (int) $rf[0];
				}
			}
			$cm_args = array(
				'comment_post_ID'      => $dest_pid,
				'comment_author'       => sanitize_text_field( isset( $d['comment_author'] ) ? (string) $d['comment_author'] : 'کاربر' ),
				'comment_author_email' => sanitize_email( isset( $d['comment_author_email'] ) ? (string) $d['comment_author_email'] : '' ),
				'comment_content'      => wp_kses_post( $remapper->remap_content( isset( $d['comment_content'] ) ? (string) $d['comment_content'] : '' ) ),
				'comment_type'         => 'review',
				'comment_approved'     => isset( $d['comment_approved'] ) ? sanitize_key( (string) $d['comment_approved'] ) : '1',
			);
			if ( ! empty( $d['comment_date'] ) && '0000-00-00 00:00:00' !== $d['comment_date'] ) {
				$cm_args['comment_date'] = sanitize_text_field( (string) $d['comment_date'] );
			}
			if ( ! empty( $d['comment_date_gmt'] ) && '0000-00-00 00:00:00' !== $d['comment_date_gmt'] ) {
				$cm_args['comment_date_gmt'] = sanitize_text_field( (string) $d['comment_date_gmt'] );
			}
			if ( $existing_rid > 0 && function_exists( 'wp_update_comment' ) ) {
				$cm_args['comment_ID'] = $existing_rid;
				wp_update_comment( $cm_args );
				$dest_rid = $existing_rid;
			} else {
				$dest_rid = (int) wp_insert_comment( $cm_args );
			}
			if ( $dest_rid <= 0 ) {
				return array( 'success' => false, 'label' => 'review', 'message' => 'خطا در ذخیره نظر محصول.' );
			}
			if ( function_exists( 'update_comment_meta' ) ) {
				if ( ! empty( $d['old_id'] ) ) {
					update_comment_meta( $dest_rid, '_sm_source_review_id', (int) $d['old_id'] );
				}
				if ( isset( $d['rating'] ) && '' !== (string) $d['rating'] ) {
					update_comment_meta( $dest_rid, 'rating', max( 1, min( 5, (int) $d['rating'] ) ) );
				}
				if ( isset( $d['verified'] ) && '' !== (string) $d['verified'] ) {
					update_comment_meta( $dest_rid, 'verified', (int) $d['verified'] );
				}
			}
			return array(
				'success' => true,
				'dest_id' => $dest_rid,
				'label'   => 'review #' . $dest_rid,
				'message' => $existing_rid > 0 ? 'نظر محصول به‌روزرسانی شد.' : 'نظر محصول ایجاد شد.',
			);
		}

		return array( 'success' => false, 'message' => 'نوع موجودیت پشتیبانی نمی‌شود.' );
	}

	/**
	 * Ensure a pa_* WooCommerce product attribute is persisted in WooCommerce's attribute taxonomy table.
	 */
	private function ensure_wc_attribute_persisted( $taxonomy, $label = '' ) {
		if ( 0 !== strpos( (string) $taxonomy, 'pa_' ) ) {
			return;
		}
		$attr_slug = substr( (string) $taxonomy, 3 );
		if ( '' === $attr_slug || ! function_exists( 'wc_create_attribute' ) ) {
			return;
		}
		if ( function_exists( 'wc_attribute_taxonomy_id_by_name' ) && wc_attribute_taxonomy_id_by_name( $attr_slug ) > 0 ) {
			return;
		}
		wc_create_attribute( array(
			'name'         => '' !== $label ? $label : ucfirst( str_replace( '-', ' ', $attr_slug ) ),
			'slug'         => $attr_slug,
			'type'         => 'select',
			'order_by'     => 'menu_order',
			'has_archives' => false,
		) );
		if ( function_exists( 'delete_transient' ) ) {
			delete_transient( 'wc_attribute_taxonomies' );
		}
	}

	/**
	 * Sync deduped order notes & refunds onto a destination WooCommerce order.
	 */
	private function sync_order_notes_and_refunds( $order, $data ) {
		if ( ! is_object( $order ) || ! method_exists( $order, 'get_id' ) ) {
			return;
		}
		if ( ! empty( $data['order_notes'] ) && is_array( $data['order_notes'] ) && method_exists( $order, 'add_order_note' ) ) {
			$existing_hashes = array();
			if ( function_exists( 'wc_get_order_notes' ) ) {
				foreach ( (array) wc_get_order_notes( array( 'order_id' => $order->get_id() ) ) as $en ) {
					if ( is_object( $en ) && isset( $en->content ) ) {
						$existing_hashes[ md5( trim( (string) $en->content ) ) ] = true;
					}
				}
			}
			foreach ( $data['order_notes'] as $note ) {
				$content = isset( $note['content'] ) ? trim( (string) $note['content'] ) : '';
				if ( '' === $content || isset( $existing_hashes[ md5( $content ) ] ) ) {
					continue;
				}
				$order->add_order_note( $content, ! empty( $note['customer_note'] ) ? 1 : 0, false );
				$existing_hashes[ md5( $content ) ] = true;
			}
		}
		if ( ! empty( $data['refunds'] ) && is_array( $data['refunds'] ) && function_exists( 'wc_create_refund' ) ) {
			$synced_ref_ids = $order->get_meta( '_sm_synced_refund_ids', true );
			if ( ! is_array( $synced_ref_ids ) ) {
				$synced_ref_ids = array();
			}
			$changed = false;
			foreach ( $data['refunds'] as $ref ) {
				$ref_key = ! empty( $ref['old_id'] ) ? (string) $ref['old_id'] : md5( ( isset( $ref['amount'] ) ? $ref['amount'] : '' ) . '|' . ( isset( $ref['date_created'] ) ? $ref['date_created'] : '' ) );
				if ( in_array( $ref_key, $synced_ref_ids, true ) ) {
					continue;
				}
				$amt = isset( $ref['amount'] ) ? (float) $ref['amount'] : 0;
				if ( $amt <= 0 ) {
					continue;
				}
				$created_ref = wc_create_refund( array(
					'amount'         => $amt,
					'reason'         => isset( $ref['reason'] ) ? sanitize_text_field( (string) $ref['reason'] ) : '',
					'order_id'       => (int) $order->get_id(),
					'refund_payment' => false,
					'restock_items'  => false,
				) );
				if ( ! is_wp_error( $created_ref ) && is_object( $created_ref ) ) {
					if ( ! empty( $ref['date_created'] ) && method_exists( $created_ref, 'set_date_created' ) ) {
						$created_ref->set_date_created( (string) $ref['date_created'] );
						if ( method_exists( $created_ref, 'save' ) ) {
							$created_ref->save();
						}
					}
					$synced_ref_ids[] = $ref_key;
					$changed          = true;
				}
			}
			if ( $changed ) {
				$order->update_meta_data( '_sm_synced_refund_ids', $synced_ref_ids );
				$order->save();
			}
		}
	}

	private function find_local_term_by_sync_key( $taxonomy, $old_id, $slug = '' ) {
		if ( $old_id > 0 && function_exists( 'get_terms' ) ) {
			$found = get_terms( array(
				'taxonomy'   => $taxonomy,
				'hide_empty' => false,
				'meta_key'   => '_sm_source_term_id',
				'meta_value' => (int) $old_id,
				'fields'     => 'ids',
				'number'     => 1,
			) );
			if ( ! is_wp_error( $found ) && ! empty( $found ) ) {
				return (int) $found[0];
			}
		}
		$decoded = sanitize_title( urldecode( (string) $slug ) );
		if ( '' !== $decoded && function_exists( 'get_term_by' ) ) {
			$by_slug = get_term_by( 'slug', $decoded, $taxonomy );
			if ( ! $by_slug ) {
				$by_slug = get_term_by( 'slug', rawurlencode( $decoded ), $taxonomy );
			}
			if ( $by_slug && ! is_wp_error( $by_slug ) && ! empty( $by_slug->term_id ) ) {
				return (int) $by_slug->term_id;
			}
		}
		return 0;
	}

	private function find_local_post_by_sync_key( $ptype, $old_id, $sku = '', $slug = '' ) {
		if ( 'product' === $ptype && '' !== (string) $sku && function_exists( 'wc_get_product_id_by_sku' ) ) {
			$by_sku = (int) wc_get_product_id_by_sku( $sku );
			if ( $by_sku > 0 ) {
				return $by_sku;
			}
		}
		$meta_key = ( 'product' === $ptype ) ? '_sm_source_product_id' : ( ( 'page' === $ptype ) ? '_sm_source_page_id' : '_sm_source_post_id' );
		if ( $old_id > 0 && function_exists( 'get_posts' ) ) {
			$found = get_posts( array(
				'post_type'        => $ptype,
				'post_status'      => 'any',
				'meta_key'         => $meta_key,
				'meta_value'       => (int) $old_id,
				'posts_per_page'   => 1,
				'fields'           => 'ids',
				'suppress_filters' => true,
			) );
			if ( ! empty( $found ) ) {
				return (int) $found[0];
			}
		}
		$decoded = sanitize_title( urldecode( (string) $slug ) );
		if ( '' !== $decoded && function_exists( 'get_page_by_path' ) ) {
			$by_path = get_page_by_path( $decoded, OBJECT, $ptype );
			if ( ! $by_path ) {
				$by_path = get_page_by_path( rawurlencode( $decoded ), OBJECT, $ptype );
			}
			if ( $by_path && ! empty( $by_path->ID ) ) {
				return (int) $by_path->ID;
			}
		}
		return 0;
	}

	private function remap_sync_meta_value( $val, $remapper ) {
		if ( is_string( $val ) ) {
			return $remapper->remap_content( $val );
		}
		if ( is_array( $val ) ) {
			$out = array();
			foreach ( $val as $k => $v ) {
				$out[ $k ] = $this->remap_sync_meta_value( $v, $remapper );
			}
			return $out;
		}
		return $val;
	}

	private function sideload_deduped_image( $img_url, $post_id, $alt = '' ) {
		$settings    = self::get_settings();
		$allow_local = ! empty( $settings['allow_local_sync'] );
		if ( function_exists( 'apply_filters' ) ) {
			$allow_local = (bool) apply_filters( 'sm_sync_allow_local_targets', $allow_local, $img_url, $settings );
		}
		if ( ! $allow_local && ! SM_Security::is_safe_remote_url( $img_url ) ) {
			return 0;
		}
		if ( $allow_local ) {
			$scheme = strtolower( (string) parse_url( $img_url, PHP_URL_SCHEME ) );
			$host   = (string) parse_url( $img_url, PHP_URL_HOST );
			if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || '' === $host ) {
				return 0;
			}
		}
		$url_hash = hash( 'sha256', $img_url );
		$existing = get_posts( array(
			'post_type'        => 'attachment',
			'post_status'      => 'any',
			'meta_key'         => '_sm_sync_source_url_hash',
			'meta_value'       => $url_hash,
			'posts_per_page'   => 1,
			'fields'           => 'ids',
			'suppress_filters' => true,
		) );
		if ( ! empty( $existing ) ) {
			return (int) $existing[0];
		}
		if ( defined( 'ABSPATH' ) ) {
			foreach ( array( 'wp-admin/includes/file.php', 'wp-admin/includes/media.php', 'wp-admin/includes/image.php' ) as $inc ) {
				if ( file_exists( ABSPATH . $inc ) ) {
					require_once ABSPATH . $inc;
				}
			}
		}
		if ( ! function_exists( 'media_sideload_image' ) ) {
			return 0;
		}
		$att_id = media_sideload_image( $img_url, $post_id, null, 'id' );
		if ( ! is_wp_error( $att_id ) && (int) $att_id > 0 ) {
			update_post_meta( (int) $att_id, '_sm_sync_source_url_hash', $url_hash );
			$src_bn = strtolower( basename( (string) parse_url( $img_url, PHP_URL_PATH ) ) );
			if ( '' !== $src_bn ) {
				update_post_meta( (int) $att_id, '_sm_sync_source_img_basename', $src_bn );
			}
			if ( '' !== $alt ) {
				SM_Security::safe_update_meta( 'post', (int) $att_id, '_wp_attachment_image_alt', sanitize_text_field( $alt ) );
			}
			return (int) $att_id;
		}
		return 0;
	}
}
