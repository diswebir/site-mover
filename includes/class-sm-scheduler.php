<?php
/**
 * WP-Cron Automation Engine: Scheduled Clean Backups, Exponential-Backoff Sync Retry & Webhook/Email Alerts (v7.0.0).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Scheduler {

	const OPTION_SCHEDULE      = 'sm_schedule_settings';
	const OPTION_NOTIFICATIONS = 'sm_notification_settings';
	const HOOK_BACKUP          = 'sm_cron_scheduled_export';
	const HOOK_RETRY_SYNC      = 'sm_cron_retry_failed_sync';

	public static function get_schedule_defaults() {
		return array(
			'enabled'              => false,
			'recurrence'           => 'daily', // daily | weekly
			'retention_count'      => 5,       // keep last N scheduled archives
			'profile_slug'         => '',      // optional saved profile slug
			'published_only'       => false,
			'auto_retry_sync'      => true,
			'max_sync_retries'     => 5,
			'last_run_at'          => '',
			'last_run_status'      => '',
			'last_run_file'        => '',
		);
	}

	public static function get_schedule_settings() {
		$saved = function_exists( 'get_option' ) ? get_option( self::OPTION_SCHEDULE, array() ) : array();
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return array_merge( self::get_schedule_defaults(), $saved );
	}

	public static function save_schedule_settings( $input ) {
		$cur = self::get_schedule_settings();
		$rec = isset( $input['recurrence'] ) ? sanitize_key( (string) $input['recurrence'] ) : $cur['recurrence'];
		if ( ! in_array( $rec, array( 'daily', 'weekly', 'twicedaily' ), true ) ) {
			$rec = 'daily';
		}
		$clean = array(
			'enabled'          => ! empty( $input['enabled'] ),
			'recurrence'       => $rec,
			'retention_count'  => max( 1, min( 30, isset( $input['retention_count'] ) ? (int) $input['retention_count'] : (int) $cur['retention_count'] ) ),
			'profile_slug'     => isset( $input['profile_slug'] ) ? sanitize_key( (string) $input['profile_slug'] ) : $cur['profile_slug'],
			'published_only'   => ! empty( $input['published_only'] ),
			'auto_retry_sync'  => ! isset( $input['auto_retry_sync'] ) || ! empty( $input['auto_retry_sync'] ),
			'max_sync_retries' => max( 1, min( 20, isset( $input['max_sync_retries'] ) ? (int) $input['max_sync_retries'] : (int) $cur['max_sync_retries'] ) ),
			'last_run_at'      => $cur['last_run_at'],
			'last_run_status'  => $cur['last_run_status'],
			'last_run_file'    => $cur['last_run_file'],
		);
		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_SCHEDULE, $clean, false );
		}
		self::sync_cron_events( $clean );
		return $clean;
	}

	public static function get_notification_defaults() {
		return array(
			'email_enabled'       => false,
			'email_to'            => '',
			'webhook_enabled'     => false,
			'webhook_url'         => '',
			'allow_local_webhook' => false,
			'on_export'           => true,
			'on_import'           => true,
			'on_sync_error'       => true,
		);
	}

	public static function get_notification_settings() {
		$saved = function_exists( 'get_option' ) ? get_option( self::OPTION_NOTIFICATIONS, array() ) : array();
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return array_merge( self::get_notification_defaults(), $saved );
	}

	public static function save_notification_settings( $input ) {
		$raw_wh = isset( $input['webhook_url'] ) ? trim( (string) $input['webhook_url'] ) : '';
		if ( '' !== $raw_wh && ! preg_match( '#^https?://#i', $raw_wh ) ) {
			$raw_wh = 'https://' . ltrim( $raw_wh, '/' );
		}
		$clean = array(
			'email_enabled'       => ! empty( $input['email_enabled'] ),
			'email_to'            => isset( $input['email_to'] ) ? sanitize_email( (string) $input['email_to'] ) : '',
			'webhook_enabled'     => ! empty( $input['webhook_enabled'] ),
			'webhook_url'         => '' !== $raw_wh ? esc_url_raw( $raw_wh ) : '',
			'allow_local_webhook' => ! empty( $input['allow_local_webhook'] ),
			'on_export'           => ! isset( $input['on_export'] ) || ! empty( $input['on_export'] ),
			'on_import'           => ! isset( $input['on_import'] ) || ! empty( $input['on_import'] ),
			'on_sync_error'       => ! isset( $input['on_sync_error'] ) || ! empty( $input['on_sync_error'] ),
		);
		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_NOTIFICATIONS, $clean, false );
		}
		return $clean;
	}

	public static function init() {
		add_filter( 'cron_schedules', array( __CLASS__, 'register_custom_schedules' ) );
		add_action( self::HOOK_BACKUP, array( __CLASS__, 'run_scheduled_export' ) );
		add_action( self::HOOK_RETRY_SYNC, array( __CLASS__, 'run_scheduled_sync_retry' ) );

		if ( function_exists( 'add_action' ) ) {
			add_action( 'init', function () {
				$cfg = self::get_schedule_settings();
				if ( ! empty( $cfg['auto_retry_sync'] ) && function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_event' ) ) {
					if ( ! wp_next_scheduled( self::HOOK_RETRY_SYNC ) ) {
						wp_schedule_event( time() + 600, 'sm_every_15min', self::HOOK_RETRY_SYNC );
					}
				}
			}, 20 );
		}
	}

	public static function register_custom_schedules( $schedules ) {
		if ( ! isset( $schedules['sm_every_15min'] ) ) {
			$schedules['sm_every_15min'] = array(
				'interval' => 900,
				'display'  => 'هر ۱۵ دقیقه (Site Mover)',
			);
		}
		if ( ! isset( $schedules['weekly'] ) ) {
			$schedules['weekly'] = array(
				'interval' => 604800,
				'display'  => 'هفتگی (Weekly)',
			);
		}
		return $schedules;
	}

	public static function sync_cron_events( $cfg = null ) {
		if ( ! function_exists( 'wp_clear_scheduled_hook' ) || ! function_exists( 'wp_schedule_event' ) ) {
			return;
		}
		$cfg = is_array( $cfg ) ? $cfg : self::get_schedule_settings();
		if ( ! empty( $cfg['enabled'] ) ) {
			$rec          = in_array( $cfg['recurrence'], array( 'daily', 'weekly', 'twicedaily' ), true ) ? $cfg['recurrence'] : 'daily';
			$cur_schedule = function_exists( 'wp_get_schedule' ) ? wp_get_schedule( self::HOOK_BACKUP ) : false;
			$has_next     = function_exists( 'wp_next_scheduled' ) ? (bool) wp_next_scheduled( self::HOOK_BACKUP ) : false;
			if ( ! $has_next || $cur_schedule !== $rec ) {
				wp_clear_scheduled_hook( self::HOOK_BACKUP );
				wp_schedule_event( time() + 300, $rec, self::HOOK_BACKUP );
			}
		} else {
			wp_clear_scheduled_hook( self::HOOK_BACKUP );
		}

		if ( ! empty( $cfg['auto_retry_sync'] ) ) {
			$cur_retry = function_exists( 'wp_get_schedule' ) ? wp_get_schedule( self::HOOK_RETRY_SYNC ) : false;
			$has_retry = function_exists( 'wp_next_scheduled' ) ? (bool) wp_next_scheduled( self::HOOK_RETRY_SYNC ) : false;
			if ( ! $has_retry || 'sm_every_15min' !== $cur_retry ) {
				wp_clear_scheduled_hook( self::HOOK_RETRY_SYNC );
				wp_schedule_event( time() + 600, 'sm_every_15min', self::HOOK_RETRY_SYNC );
			}
		} else {
			wp_clear_scheduled_hook( self::HOOK_RETRY_SYNC );
		}
	}

	public static function clear_all_crons() {
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::HOOK_BACKUP );
			wp_clear_scheduled_hook( self::HOOK_RETRY_SYNC );
		}
	}

	private static function acquire_sched_lock() {
		$lock_key = 'sm_sched_export_lock';
		$now      = time();
		$token    = $now . ':' . SM_Crypto::secure_random_hex( 12 );
		if ( function_exists( 'add_option' ) && add_option( $lock_key, $token, '', false ) ) {
			return $token;
		}
		if ( ! function_exists( 'get_option' ) ) {
			return $token;
		}
		$raw         = (string) get_option( $lock_key, '' );
		$existing_ts = (int) strtok( $raw, ':' );
		if ( $existing_ts > 0 && ( $now - $existing_ts ) <= 3600 ) {
			return false;
		}
		global $wpdb;
		if ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->options ) && method_exists( $wpdb, 'query' ) && method_exists( $wpdb, 'prepare' ) ) {
			$deleted = $wpdb->query( $wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
				$lock_key,
				$raw
			) );
			if ( ! $deleted ) {
				return false;
			}
			if ( function_exists( 'wp_cache_delete' ) ) {
				wp_cache_delete( $lock_key, 'options' );
				wp_cache_delete( 'notoptions', 'options' );
			}
			return ( function_exists( 'add_option' ) && add_option( $lock_key, $token, '', false ) ) ? $token : false;
		}
		if ( function_exists( 'delete_option' ) ) {
			delete_option( $lock_key );
		}
		return ( function_exists( 'add_option' ) && add_option( $lock_key, $token, '', false ) ) ? $token : false;
	}

	private static function release_sched_lock( $token ) {
		if ( ! is_string( $token ) || '' === $token ) {
			return;
		}
		$lock_key = 'sm_sched_export_lock';
		global $wpdb;
		if ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->options ) && method_exists( $wpdb, 'query' ) && method_exists( $wpdb, 'prepare' ) ) {
			$wpdb->query( $wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
				$lock_key,
				$token
			) );
			if ( function_exists( 'wp_cache_delete' ) ) {
				wp_cache_delete( $lock_key, 'options' );
				wp_cache_delete( 'notoptions', 'options' );
			}
			return;
		}
		if ( function_exists( 'get_option' ) && function_exists( 'delete_option' ) && (string) get_option( $lock_key, '' ) === $token ) {
			delete_option( $lock_key );
		}
	}

	/**
	 * Execute a scheduled clean export and enforce retention pruning.
	 */
	public static function run_scheduled_export() {
		$lock_token = self::acquire_sched_lock();
		if ( false === $lock_token ) {
			return array( 'success' => false, 'error' => 'یک بکاپ زمان‌بندی‌شده دیگر در حال اجرا است.' );
		}

		try {
			$cfg     = self::get_schedule_settings();
			$options = array(
				'export_label'          => 'scheduled',
				'export_published_only' => ! empty( $cfg['published_only'] ),
				'export_empty_terms'    => true,
				'is_scheduled'          => true,
			);
			if ( ! empty( $cfg['profile_slug'] ) ) {
				$prof = SM_Profiles::get( $cfg['profile_slug'] );
				if ( $prof && ! empty( $prof['config'] ) ) {
					$options = array_merge( $options, $prof['config'] );
					$options['export_label'] = ! empty( $prof['config']['export_label'] ) ? ( 'sched-' . $prof['config']['export_label'] ) : 'scheduled';
				}
			}

			$start = microtime( true );
			try {
				$exporter = new SM_Exporter();
				$res      = $exporter->build_export_zip( $options );
			} catch ( Throwable $e ) {
				$res = array( 'success' => false, 'error' => $e->getMessage() );
			}
			$dur = round( microtime( true ) - $start, 2 );

			if ( empty( $res['success'] ) && ! empty( $res['job_id'] ) && function_exists( 'wp_upload_dir' ) ) {
				$up = wp_upload_dir();
				if ( ! empty( $up['basedir'] ) ) {
					$fail_dir = rtrim( SM_Security::normalize_path( $up['basedir'] ), '/' ) . '/site-mover-tmp/' . sanitize_key( (string) $res['job_id'] );
					$f_zips   = is_dir( $fail_dir ) ? glob( $fail_dir . '/*.zip' ) : array();
					if ( is_dir( $fail_dir ) && ( ! is_array( $f_zips ) || empty( $f_zips ) ) ) {
						SM_Security::cleanup_directory( $fail_dir );
					}
				}
			}

			$latest                    = self::get_schedule_settings();
			$latest['last_run_at']     = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
			$latest['last_run_status'] = ! empty( $res['success'] ) ? 'success' : 'error';
			$latest['last_run_file']   = ! empty( $res['zip_filename'] ) ? (string) $res['zip_filename'] : '';
			if ( function_exists( 'update_option' ) ) {
				update_option( self::OPTION_SCHEDULE, $latest, false );
			}

			self::prune_scheduled_archives( (int) $latest['retention_count'] );

			SM_Rollback::record_history( array(
				'type'         => 'scheduled_export',
				'status'       => ! empty( $res['success'] ) ? 'success' : 'error',
				'duration_sec' => $dur,
				'source_site'  => function_exists( 'site_url' ) ? (string) site_url() : '',
				'summary'      => ! empty( $res['success'] )
					? sprintf( 'بکاپ زمان‌بندی‌شده ساخته شد: %s', isset( $res['zip_filename'] ) ? $res['zip_filename'] : '' )
					: ( isset( $res['error'] ) ? (string) $res['error'] : 'خطا در بکاپ زمان‌بندی‌شده' ),
				'counts'       => isset( $res['manifest']['counts'] ) ? $res['manifest']['counts'] : array(),
			) );

			self::send_notification(
				'export',
				! empty( $res['success'] ) ? 'بکاپ زمان‌بندی‌شده Site Mover تکمیل شد' : 'خطا در بکاپ زمان‌بندی‌شده Site Mover',
				! empty( $res['success'] )
					? sprintf( 'بسته %s با موفقیت در %s ثانیه ایجاد شد.', isset( $res['zip_filename'] ) ? $res['zip_filename'] : '', $dur )
					: ( isset( $res['error'] ) ? (string) $res['error'] : 'خطای نامشخص' ),
				array( 'duration_sec' => $dur, 'file' => $latest['last_run_file'], 'success' => ! empty( $res['success'] ) )
			);

			return $res;
		} finally {
			self::release_sched_lock( $lock_token );
		}
	}

	/**
	 * Keep only the newest $keep scheduled export directories containing ZIP files under tmp/.
	 */
	public static function prune_scheduled_archives( $keep = 5 ) {
		$keep   = max( 1, (int) $keep );
		$upload = wp_upload_dir();
		if ( empty( $upload['basedir'] ) ) {
			return 0;
		}
		$root = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) . '/site-mover-tmp';
		if ( ! is_dir( $root ) ) {
			return 0;
		}
		$dirs = glob( $root . '/export_*', GLOB_ONLYDIR );
		if ( ! is_array( $dirs ) ) {
			return 0;
		}
		$sched_dirs = array();
		$now        = time();
		foreach ( $dirs as $dir ) {
			$has_marker = file_exists( $dir . '/.sm-scheduled' );
			$any_zips   = glob( $dir . '/*.zip' );
			$has_zip    = is_array( $any_zips ) && ! empty( $any_zips );
			$sched_zips = glob( $dir . '/site-mover-export-sched*.zip' );
			if ( ( $has_marker && $has_zip ) || ( is_array( $sched_zips ) && ! empty( $sched_zips ) ) ) {
				$sched_dirs[] = array( 'dir' => $dir, 'mtime' => (int) @filemtime( $dir ) );
			} elseif ( $has_marker && ! $has_zip && ( $now - (int) @filemtime( $dir ) ) > 3600 ) {
				SM_Security::cleanup_directory( $dir );
			}
		}
		if ( count( $sched_dirs ) <= $keep ) {
			return 0;
		}
		usort( $sched_dirs, function ( $a, $b ) {
			return $b['mtime'] <=> $a['mtime'];
		} );
		$pruned = 0;
		foreach ( array_slice( $sched_dirs, $keep ) as $old ) {
			if ( SM_Security::cleanup_directory( $old['dir'] ) ) {
				$pruned++;
			}
		}
		return $pruned;
	}

	/**
	 * Exponential-backoff automatic retry for transient Dead-Letter Queue failures.
	 * Backoff schedule: 1m, 5m, 15m, 60m, 180m based on item retry count.
	 */
	public static function run_scheduled_sync_retry() {
		$cfg = self::get_schedule_settings();
		if ( empty( $cfg['auto_retry_sync'] ) ) {
			return array( 'retried' => 0, 'succeeded' => 0 );
		}
		$sync_cfg = SM_Sync_Engine::get_settings();
		if ( 'source' !== $sync_cfg['mode'] || ! empty( $sync_cfg['paused'] ) ) {
			return array( 'retried' => 0, 'succeeded' => 0 );
		}
		$max_retries = max( 1, (int) $cfg['max_sync_retries'] );
		$engine      = new SM_Sync_Engine();
		$res         = $engine->retry_failed_queue( true, $max_retries );
		if ( ! empty( $res['permanent_failures'] ) ) {
			self::send_notification(
				'sync_error',
				'هشدار خطای تکراری در همگام‌سازی زنده Site Mover',
				sprintf( '%d مورد در صف خطای همگام‌سازی به سقف %d تلاش مجدد رسیدند و نیازمند بررسی دستی هستند.', (int) $res['permanent_failures'], $max_retries ),
				$res
			);
		}
		return $res;
	}

	/**
	 * Recursively redact secret/credential values from webhook context payloads.
	 */
	private static function redact_sensitive_context( $data ) {
		if ( ! is_array( $data ) ) {
			return $data;
		}
		$out = array();
		foreach ( $data as $k => $v ) {
			if ( is_string( $k ) && preg_match( '/(?:secret|passphrase|password|token|authorization|signature|api_key|private_key)/i', $k ) ) {
				$out[ $k ] = '[REDACTED]';
			} elseif ( is_array( $v ) ) {
				$out[ $k ] = self::redact_sensitive_context( $v );
			} else {
				$out[ $k ] = $v;
			}
		}
		return $out;
	}

	/**
	 * Dispatch admin Email and/or SSRF-checked JSON Webhook notifications.
	 */
	public static function send_notification( $event, $title, $message, $context = array(), $force = false, $override_cfg = null ) {
		$cfg = is_array( $override_cfg ) ? array_merge( self::get_notification_defaults(), $override_cfg ) : self::get_notification_settings();
		if ( ! $force ) {
			if ( 'export' === $event && empty( $cfg['on_export'] ) ) {
				return array( 'sent' => false );
			}
			if ( 'import' === $event && empty( $cfg['on_import'] ) ) {
				return array( 'sent' => false );
			}
			if ( 'sync_error' === $event && empty( $cfg['on_sync_error'] ) ) {
				return array( 'sent' => false );
			}
		}

		$results = array( 'email' => false, 'webhook' => false, 'errors' => array() );

		if ( ! empty( $cfg['email_enabled'] ) && function_exists( 'wp_mail' ) ) {
			$to = '' !== $cfg['email_to'] ? $cfg['email_to'] : ( function_exists( 'get_option' ) ? (string) get_option( 'admin_email', '' ) : '' );
			if ( is_email( $to ) ) {
				$body = $title . "\n\n" . $message . "\n\nSite: " . ( function_exists( 'site_url' ) ? site_url() : '' ) . "\nTime: " . gmdate( 'Y-m-d H:i:s' ) . ' UTC';
				$results['email'] = (bool) wp_mail( $to, '[Site Mover] ' . $title, $body );
				if ( ! $results['email'] ) {
					$results['errors'][] = 'ارسال ایمیل با wp_mail() ناموفق بود.';
				}
			}
		}

		if ( ! empty( $cfg['webhook_enabled'] ) && ! empty( $cfg['webhook_url'] ) ) {
			$wh_url      = trim( (string) $cfg['webhook_url'] );
			$allow_local = ! empty( $cfg['allow_local_webhook'] );
			$wh_parts    = @parse_url( $wh_url );
			$wh_scheme   = isset( $wh_parts['scheme'] ) ? strtolower( (string) $wh_parts['scheme'] ) : '';
			if ( ! in_array( $wh_scheme, array( 'http', 'https' ), true ) ) {
				$results['errors'][] = 'پروتکل آدرس وب‌هوک نامعتبر است (فقط http/https مجاز است).';
			} elseif ( SM_Security::is_cloud_metadata_url( $wh_url ) ) {
				$results['errors'][] = 'آدرس وب‌هوک متادیتای ابری توسط محافظت SSRF مسدود شد.';
			} elseif ( ! $allow_local && ! SM_Security::is_safe_remote_url( $wh_url ) ) {
				$results['errors'][] = 'آدرس وب‌هوک توسط محافظت SSRF مسدود شد.';
			} else {
				$http_fn = ( ! $allow_local && function_exists( 'wp_safe_remote_post' ) ) ? 'wp_safe_remote_post' : 'wp_remote_post';
				if ( function_exists( $http_fn ) ) {
					$payload = array(
						'plugin'    => 'site-mover',
						'version'   => defined( 'SM_VERSION' ) ? SM_VERSION : '7.0.1',
						'event'     => (string) $event,
						'site'      => function_exists( 'site_url' ) ? (string) site_url() : '',
						'title'     => (string) $title,
						'text'      => $title . ' — ' . $message, // Slack / Mattermost compatible field
						'message'   => (string) $message,
						'timestamp' => gmdate( 'c' ),
						'context'   => self::redact_sensitive_context( (array) $context ),
					);
					$resp = $http_fn( $wh_url, array(
						'timeout'     => 10,
						'redirection' => 0,
						'headers'     => array( 'Content-Type' => 'application/json; charset=utf-8' ),
						'body'        => SM_Security::safe_json_encode( $payload ),
					) );
					if ( is_wp_error( $resp ) ) {
						$results['errors'][] = $resp->get_error_message();
					} else {
						$code = (int) wp_remote_retrieve_response_code( $resp );
						$results['webhook'] = ( $code >= 200 && $code < 300 );
						if ( ! $results['webhook'] ) {
							$results['errors'][] = 'Webhook HTTP ' . $code;
						}
					}
				}
			}
		}

		return $results;
	}
}
