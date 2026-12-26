<?php
/**
 * Authenticated Chunked Backup Transfer Engine (Source -> Destination Inbox).
 *
 * Transfers Site Mover ZIP archives in SHA-256-verified base64 chunks over the
 * existing HMAC-SHA256 v2 signed REST channel (`/wp-json/site-mover/v1/upload-backup`)
 * straight into the destination site's protected `uploads/site-mover-inbox/`.
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Backup_Transfer {

	const REST_ENDPOINT       = '/upload-backup';
	const DEFAULT_CHUNK_BYTES = 524288;     // 512 KB raw (~683 KB base64)
	const MIN_CHUNK_BYTES     = 65536;      // 64 KB raw
	const MAX_CHUNK_BYTES     = 2097152;    // 2 MB raw (~2.67 MB base64, well under 10 MB cap)
	const MAX_BACKUP_BYTES    = 2147483648; // 2 GB safety ceiling
	const MAX_TOTAL_CHUNKS    = 20000;
	const TRANSFER_PREFIX     = 'xfer_';
	const SESSION_TTL         = 3600;       // 1 hour

	/** @var array In-memory session fallback when WP transients are unavailable */
	private static $ephemeral_sessions = array();

	/**
	 * Normalize a URL host (lowercase, strip leading www. and trailing dot).
	 */
	public static function normalize_host( $url ) {
		$host = (string) parse_url( (string) $url, PHP_URL_HOST );
		$host = rtrim( strtolower( trim( $host, " \t\n\r\0\x0B[]" ) ), '.' );
		return (string) preg_replace( '/^www\./i', '', $host );
	}

	/**
	 * Normalize a destination URL input (ensure http/https scheme, strip trailing slash).
	 */
	public static function normalize_url( $raw ) {
		$u = trim( (string) $raw );
		if ( '' === $u ) {
			return '';
		}
		if ( 0 !== preg_match( '#^[a-z][a-z0-9+\-.]*://#i', $u ) ) {
			return rtrim( esc_url_raw( $u ), '/' );
		}
		return rtrim( esc_url_raw( 'https://' . ltrim( $u, '/' ) ), '/' );
	}

	/**
	 * Clamp chunk size to safe byte bounds.
	 */
	public static function sanitize_chunk_size( $raw_bytes ) {
		$bytes = (int) $raw_bytes;
		if ( $bytes <= 0 ) {
			return self::DEFAULT_CHUNK_BYTES;
		}
		return max( self::MIN_CHUNK_BYTES, min( self::MAX_CHUNK_BYTES, $bytes ) );
	}

	/**
	 * Compute the allowed maximum backup upload size in bytes.
	 */
	public static function get_max_backup_bytes() {
		$max = self::MAX_BACKUP_BYTES;
		if ( function_exists( 'apply_filters' ) ) {
			$filtered = (int) apply_filters( 'sm_max_backup_upload_bytes', $max );
			if ( $filtered >= 1048576 ) {
				$max = $filtered;
			}
		}
		return $max;
	}

	/**
	 * Build a safe, non-sensitive list of destination choices for the Admin UI.
	 * Never exposes shared secrets to the browser.
	 */
	public static function get_ui_target_options() {
		$options  = array();
		$sync_cfg = SM_Sync_Engine::get_settings();
		if ( ! empty( $sync_cfg['remote_url'] ) && strlen( (string) $sync_cfg['shared_secret'] ) >= 24 ) {
			$options[] = array(
				'ref'              => 'active',
				'label'            => 'تنظیمات فعال تب همگام‌سازی',
				'host'             => preg_replace( '#^https?://#i', '', rtrim( (string) $sync_cfg['remote_url'], '/' ) ),
				'ssl_verify'       => ! empty( $sync_cfg['ssl_verify'] ),
				'allow_local_sync' => ! empty( $sync_cfg['allow_local_sync'] ),
			);
		}
		foreach ( SM_Profiles::get_sync_targets() as $tid => $t ) {
			if ( ! is_array( $t ) || empty( $t['remote_url'] ) || strlen( (string) ( isset( $t['shared_secret'] ) ? $t['shared_secret'] : '' ) ) < 24 ) {
				continue;
			}
			$options[] = array(
				'ref'              => 'target:' . sanitize_key( (string) ( isset( $t['id'] ) ? $t['id'] : $tid ) ),
				'label'            => isset( $t['label'] ) ? (string) $t['label'] : (string) $tid,
				'host'             => preg_replace( '#^https?://#i', '', rtrim( (string) $t['remote_url'], '/' ) ),
				'ssl_verify'       => ! isset( $t['ssl_verify'] ) || ! empty( $t['ssl_verify'] ),
				'allow_local_sync' => ! empty( $t['allow_local_sync'] ),
			);
		}
		return $options;
	}

	/**
	 * Resolve destination connection settings server-side without exposing saved secrets to the browser.
	 *
	 * @param string $target_ref 'active' | 'target:<id>' | 'custom'
	 * @param array  $override   Manual overrides (used when $target_ref === 'custom' or CLI).
	 * @return array { success: bool, settings?: array, message?: string }
	 */
	public static function resolve_destination_settings( $target_ref, $override = array() ) {
		$ref      = trim( (string) $target_ref );
		$override = is_array( $override ) ? $override : array();
		$defaults = SM_Sync_Engine::get_defaults();

		if ( 'active' === $ref ) {
			$cfg = SM_Sync_Engine::get_settings();
			if ( empty( $cfg['remote_url'] ) || strlen( (string) $cfg['shared_secret'] ) < 24 ) {
				return array( 'success' => false, 'message' => 'تنظیمات فعال تب همگام‌سازی ناقص است (آدرس مقصد یا کلید مشترک ۲۴+ کاراکتری تنظیم نشده).' );
			}
			$settings = array_merge( $defaults, $cfg );
		} elseif ( 0 === strpos( $ref, 'target:' ) ) {
			$tid     = sanitize_key( substr( $ref, 7 ) );
			$targets = SM_Profiles::get_sync_targets();
			if ( '' === $tid || empty( $targets[ $tid ] ) || ! is_array( $targets[ $tid ] ) ) {
				return array( 'success' => false, 'message' => 'مقصد ذخیره‌شده انتخاب‌شده یافت نشد.' );
			}
			$t = $targets[ $tid ];
			if ( empty( $t['remote_url'] ) || strlen( (string) ( isset( $t['shared_secret'] ) ? $t['shared_secret'] : '' ) ) < 24 ) {
				return array( 'success' => false, 'message' => 'اطلاعات اتصال مقصد ذخیره‌شده ناقص است.' );
			}
			$settings = array_merge( $defaults, array(
				'remote_url'       => self::normalize_url( $t['remote_url'] ),
				'shared_secret'    => (string) preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $t['shared_secret'] ),
				'ssl_verify'       => ! isset( $t['ssl_verify'] ) || ! empty( $t['ssl_verify'] ),
				'allow_local_sync' => ! empty( $t['allow_local_sync'] ),
				'timeout'          => isset( $override['timeout'] ) ? max( 15, min( 60, (int) $override['timeout'] ) ) : 45,
			) );
		} elseif ( 'custom' === $ref || '' === $ref ) {
			$remote_url = isset( $override['remote_url'] ) ? self::normalize_url( $override['remote_url'] ) : '';
			$secret     = isset( $override['shared_secret'] ) ? (string) preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $override['shared_secret'] ) : '';
			if ( '' === $remote_url || strlen( $secret ) < 24 ) {
				return array( 'success' => false, 'message' => 'آدرس سایت مقصد معتبر و کلید مشترک حداقل ۲۴ کاراکتری الزامی است.' );
			}
			$settings = array_merge( $defaults, array(
				'remote_url'       => $remote_url,
				'shared_secret'    => $secret,
				'ssl_verify'       => ! isset( $override['ssl_verify'] ) || ! empty( $override['ssl_verify'] ),
				'allow_local_sync' => ! empty( $override['allow_local_sync'] ),
				'timeout'          => isset( $override['timeout'] ) ? max( 15, min( 60, (int) $override['timeout'] ) ) : 45,
			) );
		} else {
			return array( 'success' => false, 'message' => 'مقصد انتخاب‌شده نامعتبر است.' );
		}

		// Multisite non-super-admins cannot opt into local/internal SSRF targets.
		if ( function_exists( 'is_multisite' ) && is_multisite() && ( ! function_exists( 'is_super_admin' ) || ! is_super_admin() ) ) {
			$settings['allow_local_sync'] = false;
		}

		$settings['timeout'] = max( 30, min( 60, isset( $settings['timeout'] ) ? (int) $settings['timeout'] : 45 ) );
		return array( 'success' => true, 'settings' => $settings );
	}

	/**
	 * Safely resolve an existing local archive path inside site-mover-tmp or site-mover-inbox.
	 */
	public static function resolve_source_archive_path( $scope, $job, $raw_filename ) {
		$scope = sanitize_key( (string) $scope );
		$job   = sanitize_key( (string) $job );
		$file  = SM_Security::validate_existing_inbox_filename( $raw_filename );
		if ( '' === $file ) {
			return array( 'success' => false, 'message' => 'نام فایل بکاپ نامعتبر است.' );
		}

		$upload  = wp_upload_dir();
		$basedir = ! empty( $upload['basedir'] ) ? rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) : '';
		if ( '' === $basedir ) {
			return array( 'success' => false, 'message' => 'مسیر پوشه آپلود وردپرس در دسترس نیست.' );
		}

		if ( 'export' === $scope ) {
			if ( '' === $job || 0 !== strpos( $job, 'export_' ) ) {
				return array( 'success' => false, 'message' => 'شناسه خروجی نامعتبر است.' );
			}
			$root   = realpath( $basedir . '/site-mover-tmp' );
			$target = realpath( $basedir . '/site-mover-tmp/' . $job . '/' . $file );
		} elseif ( 'inbox' === $scope ) {
			$root   = realpath( $basedir . '/site-mover-inbox' );
			$target = realpath( $basedir . '/site-mover-inbox/' . $file );
		} else {
			return array( 'success' => false, 'message' => 'نوع فایل بکاپ برای ارسال پشتیبانی نمی‌شود.' );
		}

		if ( ! $root || ! $target || ! is_file( $target ) || ! is_readable( $target ) ) {
			return array( 'success' => false, 'message' => 'فایل بکاپ انتخاب‌شده یافت نشد یا قابل خواندن نیست.' );
		}
		if ( 0 !== strpos( SM_Security::normalize_path( $target ), SM_Security::normalize_path( $root ) . '/' ) ) {
			return array( 'success' => false, 'message' => 'مسیر فایل بکاپ خارج از دایرکتوری مجاز است.' );
		}

		return array(
			'success'  => true,
			'path'     => $target,
			'filename' => basename( $target ),
			'size'     => (int) filesize( $target ),
		);
	}

	/**
	 * Validate that a file is a safe, intact Site Mover ZIP archive containing a valid manifest.json.
	 * Uses metadata-only ZipArchive scanning (no extraction) so it is fast even on large backups.
	 */
	public static function validate_backup_zip( $filepath ) {
		if ( ! is_string( $filepath ) || '' === $filepath || ! is_file( $filepath ) || ! is_readable( $filepath ) ) {
			return array( 'valid' => false, 'error' => 'فایل بکاپ قابل خواندن نیست.' );
		}
		$size = (int) @filesize( $filepath );
		if ( $size < 22 ) {
			return array( 'valid' => false, 'error' => 'فایل ZIP خالی یا خراب است.' );
		}
		$fh    = @fopen( $filepath, 'rb' );
		$magic = $fh ? fread( $fh, 4 ) : '';
		if ( $fh ) {
			fclose( $fh );
		}
		if ( 0 !== strpos( (string) $magic, "PK\x03\x04" ) && 0 !== strpos( (string) $magic, "PK\x05\x06" ) ) {
			return array( 'valid' => false, 'error' => 'ساختار باینری فایل معتبر نیست (فایل ZIP واقعی نیست).' );
		}
		if ( ! class_exists( 'ZipArchive' ) ) {
			return array( 'valid' => true, 'error' => '' );
		}

		$zip = new ZipArchive();
		if ( true !== $zip->open( $filepath ) ) {
			return array( 'valid' => false, 'error' => 'باز کردن فایل ZIP ناموفق بود (آرشیو آسیب‌دیده است).' );
		}
		try {
			$num_files = (int) $zip->numFiles;
			if ( $num_files <= 0 ) {
				return array( 'valid' => false, 'error' => 'فایل ZIP خالی است.' );
			}
			if ( $num_files > SM_Security::MAX_ZIP_ENTRIES ) {
				return array( 'valid' => false, 'error' => 'تعداد فایل‌های داخل ZIP بیش از سقف امنیتی است (محافظت ضد Zip Bomb).' );
			}

			$total_uncompressed = 0;
			$has_manifest       = false;
			for ( $i = 0; $i < $num_files; $i++ ) {
				if ( SM_Security::is_zip_entry_symlink( $zip, $i ) ) {
					return array( 'valid' => false, 'error' => 'فایل ZIP شامل پیوند نمادین (Symlink) غیرمجاز است.' );
				}
				$stat = $zip->statIndex( $i );
				if ( ! is_array( $stat ) || ! isset( $stat['name'] ) ) {
					continue;
				}
				$entry_name = (string) $stat['name'];
				if ( ! SM_Security::is_safe_zip_entry_path( $entry_name ) ) {
					return array( 'valid' => false, 'error' => 'مسیر یا پسوند غیرمجاز درون فایل ZIP شناسایی شد: ' . $entry_name );
				}
				$total_uncompressed += isset( $stat['size'] ) ? (int) $stat['size'] : 0;
				if ( $total_uncompressed > SM_Security::MAX_ZIP_UNCOMPRESSED_BYTES ) {
					return array( 'valid' => false, 'error' => 'حجم استخراج‌شده فایل ZIP بیش از سقف امنیتی است (محافظت ضد Zip Bomb).' );
				}
				if ( 'manifest.json' === $entry_name ) {
					$has_manifest = true;
				}
			}

			if ( ! $has_manifest ) {
				return array( 'valid' => false, 'error' => 'فایل manifest.json در آرشیو یافت نشد؛ این فایل یک بکاپ معتبر Site Mover نیست.' );
			}
			$manifest_raw = $zip->getFromName( 'manifest.json' );
			$manifest     = is_string( $manifest_raw ) ? json_decode( $manifest_raw, true ) : null;
			if ( ! is_array( $manifest ) || empty( $manifest['checksums'] ) || ! is_array( $manifest['checksums'] ) ) {
				return array( 'valid' => false, 'error' => 'ساختار manifest.json یا امضاهای SHA-256 آن نامعتبر است.' );
			}
		} finally {
			$zip->close();
		}

		return array( 'valid' => true, 'error' => '' );
	}

	/**
	 * Build a safe, collision-free destination filename inside uploads/site-mover-inbox/.
	 */
	public static function choose_unique_inbox_filename( $inbox_dir, $desired_filename ) {
		$clean = SM_Security::validate_existing_inbox_filename( $desired_filename );
		if ( '' === $clean ) {
			$clean = 'site-mover-backup-' . gmdate( 'Ymd-His' ) . '.zip';
		}
		if ( strlen( $clean ) > 180 ) {
			$stem  = substr( pathinfo( $clean, PATHINFO_FILENAME ), 0, 140 );
			$clean = $stem . '.zip';
		}
		$inbox_dir = rtrim( SM_Security::normalize_path( $inbox_dir ), '/' );
		if ( ! file_exists( $inbox_dir . '/' . $clean ) ) {
			return $clean;
		}
		$stem      = (string) pathinfo( $clean, PATHINFO_FILENAME );
		$timestamp = gmdate( 'Ymd-His' );
		$candidate = $stem . '-' . $timestamp . '.zip';
		if ( ! file_exists( $inbox_dir . '/' . $candidate ) ) {
			return $candidate;
		}
		for ( $n = 2; $n <= 999; $n++ ) {
			$try = $stem . '-' . $timestamp . '-' . $n . '.zip';
			if ( ! file_exists( $inbox_dir . '/' . $try ) ) {
				return $try;
			}
		}
		return $stem . '-' . $timestamp . '-' . SM_Crypto::secure_random_hex( 4 ) . '.zip';
	}

	/**
	 * Validate a destination transfer_id and resolve its protected workspace directory.
	 */
	private static function resolve_transfer_workspace( $transfer_id ) {
		$tid = sanitize_key( (string) $transfer_id );
		if ( '' === $tid || 0 !== strpos( $tid, self::TRANSFER_PREFIX ) || ! preg_match( '/^xfer_[a-z0-9_]{8,80}$/', $tid ) ) {
			return '';
		}
		$upload  = wp_upload_dir();
		$basedir = ! empty( $upload['basedir'] ) ? rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) : '';
		if ( '' === $basedir ) {
			return '';
		}
		$root = realpath( $basedir . '/site-mover-tmp' );
		$dir  = realpath( $basedir . '/site-mover-tmp/' . $tid );
		if ( ! $root || ! $dir || ! is_dir( $dir ) ) {
			return '';
		}
		if ( 0 !== strpos( SM_Security::normalize_path( $dir ), SM_Security::normalize_path( $root ) . '/' ) ) {
			return '';
		}
		return SM_Security::normalize_path( $dir );
	}

	/**
	 * Write all bytes to an open file handle safely (handles short writes).
	 */
	private static function fwrite_all( $fh, $bytes ) {
		$total   = strlen( $bytes );
		$written = 0;
		while ( $written < $total ) {
			$n = @fwrite( $fh, substr( $bytes, $written ) );
			if ( false === $n || 0 === $n ) {
				return false;
			}
			$written += $n;
		}
		return true;
	}

	/**
	 * Destination REST dispatcher for POST /wp-json/site-mover/v1/upload-backup.
	 * Caller MUST verify HMAC-SHA256 signature before invoking this method.
	 */
	public static function handle_incoming_action( $payload, $source_url = '' ) {
		if ( ! is_array( $payload ) || empty( $payload['action'] ) ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'درخواست ارسال بکاپ ناقص است.' );
		}
		$action      = sanitize_key( (string) $payload['action'] );
		$source_host = self::normalize_host( '' !== $source_url ? $source_url : ( isset( $payload['source_site'] ) ? $payload['source_site'] : '' ) );

		if ( 'init' === $action ) {
			return self::dest_handle_init( $payload, $source_url, $source_host );
		}
		if ( 'chunk' === $action ) {
			return self::dest_handle_chunk( $payload, $source_host );
		}
		if ( 'finalize' === $action ) {
			return self::dest_handle_finalize( $payload, $source_host );
		}
		if ( 'abort' === $action ) {
			return self::dest_handle_abort( $payload, $source_host );
		}
		return array( 'success' => false, 'code' => 400, 'message' => 'عملیات ارسال بکاپ ناشناخته است.' );
	}

	private static function dest_handle_init( $payload, $source_url, $source_host ) {
		$raw_name     = isset( $payload['filename'] ) ? (string) $payload['filename'] : '';
		$filename     = SM_Security::validate_existing_inbox_filename( $raw_name );
		$file_size    = isset( $payload['file_size'] ) ? (int) $payload['file_size'] : 0;
		$chunk_size   = isset( $payload['chunk_size'] ) ? (int) $payload['chunk_size'] : self::DEFAULT_CHUNK_BYTES;
		$total_chunks = isset( $payload['total_chunks'] ) ? (int) $payload['total_chunks'] : 0;
		$file_sha256  = isset( $payload['file_sha256'] ) ? strtolower( trim( (string) $payload['file_sha256'] ) ) : '';

		if ( '' === $filename ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'نام فایل بکاپ باید با پسوند .zip و بدون کاراکترهای خطرناک باشد.' );
		}
		if ( strlen( $filename ) > 180 ) {
			$filename = substr( pathinfo( $filename, PATHINFO_FILENAME ), 0, 140 ) . '.zip';
		}
		$max_bytes = self::get_max_backup_bytes();
		if ( $file_size < 22 || $file_size > $max_bytes ) {
			return array( 'success' => false, 'code' => 413, 'message' => sprintf( 'حجم فایل بکاپ خارج از محدوده مجاز (۲۲ بایت تا %d مگابایت) است.', (int) round( $max_bytes / 1048576 ) ) );
		}
		if ( $chunk_size < self::MIN_CHUNK_BYTES || $chunk_size > self::MAX_CHUNK_BYTES ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'اندازه قطعه (chunk_size) خارج از بازه مجاز است.' );
		}
		$expected_chunks = (int) ceil( $file_size / $chunk_size );
		if ( $total_chunks <= 0 || $total_chunks > self::MAX_TOTAL_CHUNKS || $total_chunks !== $expected_chunks ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'تعداد قطعات فایل با حجم اعلام‌شده مطابقت ندارد.' );
		}
		if ( ! preg_match( '/^[a-f0-9]{64}$/', $file_sha256 ) ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'امضای SHA-256 فایل نامعتبر است.' );
		}

		$upload  = wp_upload_dir();
		$basedir = ! empty( $upload['basedir'] ) ? rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) : '';
		if ( '' === $basedir ) {
			return array( 'success' => false, 'code' => 500, 'message' => 'پوشه آپلود سایت مقصد در دسترس نیست.' );
		}
		if ( function_exists( 'disk_free_space' ) ) {
			$check_dir = is_dir( $basedir ) ? $basedir : dirname( $basedir );
			$free      = @disk_free_space( $check_dir );
			if ( is_numeric( $free ) && $free > 0 && $free < ( $file_size + 10485760 ) ) {
				return array( 'success' => false, 'code' => 507, 'message' => 'فضای خالی دیسک در سایت مقصد برای دریافت این بکاپ کافی نیست.' );
			}
		}

		SM_Security::cleanup_stale_workspaces( 86400 );
		$transfer_id = self::TRANSFER_PREFIX . gmdate( 'Ymd_His' ) . '_' . SM_Crypto::secure_random_hex( 10 );
		$workspace   = SM_Security::prepare_protected_workspace( $transfer_id );
		$part_path   = $workspace . '/upload.part';

		$state = array(
			'transfer_id'       => $transfer_id,
			'source_site'       => '' !== (string) $source_url ? (string) $source_url : ( isset( $payload['source_site'] ) ? (string) $payload['source_site'] : '' ),
			'source_host'       => $source_host,
			'filename'          => $filename,
			'file_size'         => $file_size,
			'chunk_size'        => $chunk_size,
			'total_chunks'      => $total_chunks,
			'file_sha256'       => $file_sha256,
			'next_chunk_index'  => 0,
			'bytes_received'    => 0,
			'last_chunk_sha256' => '',
			'finalized'         => false,
			'started_at'        => time(),
			'updated_at'        => time(),
		);

		if ( false === @file_put_contents( $part_path, '', LOCK_EX ) || false === @file_put_contents( $workspace . '/state.json', SM_Security::safe_json_encode( $state ), LOCK_EX ) ) {
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'code' => 500, 'message' => 'خطا در ایجاد فضای موقت دریافت بکاپ روی سایت مقصد.' );
		}

		$inbox_dir = $basedir . '/site-mover-inbox';
		SM_Security::protect_directory( $inbox_dir );

		return array(
			'success'         => true,
			'code'            => 200,
			'message'         => 'نشست دریافت بکاپ در سایت مقصد آماده شد.',
			'transfer_id'     => $transfer_id,
			'inbox_filename'  => $filename,
			'max_chunk_bytes' => self::MAX_CHUNK_BYTES,
			'destination'     => site_url(),
			'server_time'     => time(),
		);
	}

	private static function dest_handle_chunk( $payload, $source_host ) {
		$transfer_id  = isset( $payload['transfer_id'] ) ? (string) $payload['transfer_id'] : '';
		$chunk_index  = isset( $payload['chunk_index'] ) ? (int) $payload['chunk_index'] : -1;
		$chunk_b64    = isset( $payload['chunk_data'] ) ? (string) $payload['chunk_data'] : '';
		$chunk_sha256 = isset( $payload['chunk_sha256'] ) ? strtolower( trim( (string) $payload['chunk_sha256'] ) ) : '';

		$workspace = self::resolve_transfer_workspace( $transfer_id );
		if ( '' === $workspace || ! file_exists( $workspace . '/state.json' ) ) {
			return array( 'success' => false, 'code' => 404, 'message' => 'نشست ارسال بکاپ یافت نشد یا منقضی شده است.' );
		}
		$state = json_decode( (string) @file_get_contents( $workspace . '/state.json' ), true );
		if ( ! is_array( $state ) || ! empty( $state['finalized'] ) ) {
			return array( 'success' => false, 'code' => 409, 'message' => 'وضعیت نشست ارسال نامعتبر است یا قبلاً نهایی شده.' );
		}
		if ( '' !== $state['source_host'] && $state['source_host'] !== $source_host ) {
			return array( 'success' => false, 'code' => 403, 'message' => 'دامنه ارسال‌کننده با نشست آغازشده مطابقت ندارد.' );
		}
		if ( ! preg_match( '/^[a-f0-9]{64}$/', $chunk_sha256 ) ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'هش SHA-256 قطعه نامعتبر است.' );
		}
		if ( $chunk_index < 0 || $chunk_index >= (int) $state['total_chunks'] ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'شماره قطعه خارج از محدوده است.' );
		}

		$raw = base64_decode( $chunk_b64, true );
		if ( false === $raw || '' === $raw ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'داده باینری قطعه (Base64) نامعتبر یا خالی است.' );
		}
		$chunk_len = strlen( $raw );
		if ( $chunk_len > min( (int) $state['chunk_size'], self::MAX_CHUNK_BYTES ) ) {
			return array( 'success' => false, 'code' => 413, 'message' => 'حجم قطعه ارسالی بیش از مقدار مجاز نشست است.' );
		}
		$actual_sha = hash( 'sha256', $raw );
		if ( ! hash_equals( $chunk_sha256, $actual_sha ) ) {
			return array( 'success' => false, 'code' => 422, 'message' => 'عدم تطابق امضای SHA-256 در قطعه #' . $chunk_index );
		}

		// Idempotent replay handling for the immediately preceding chunk on flaky networks.
		$next_idx = (int) $state['next_chunk_index'];
		if ( $chunk_index === $next_idx - 1 && '' !== (string) $state['last_chunk_sha256'] && hash_equals( (string) $state['last_chunk_sha256'], $actual_sha ) ) {
			$pct = (int) round( ( (int) $state['bytes_received'] / max( 1, (int) $state['file_size'] ) ) * 100 );
			return array(
				'success'        => true,
				'code'           => 200,
				'message'        => 'قطعه تکراری تأیید شد.',
				'transfer_id'    => $transfer_id,
				'chunk_index'    => $chunk_index,
				'bytes_received' => (int) $state['bytes_received'],
				'total_bytes'    => (int) $state['file_size'],
				'progress'       => min( 99, $pct ),
				'duplicate'      => true,
			);
		}
		if ( $chunk_index !== $next_idx ) {
			return array( 'success' => false, 'code' => 409, 'message' => sprintf( 'ترتیب قطعه نامعتبر است (انتظار: %d، دریافتی: %d).', $next_idx, $chunk_index ) );
		}

		$expected_offset = $chunk_index * (int) $state['chunk_size'];
		if ( $expected_offset + $chunk_len > (int) $state['file_size'] ) {
			return array( 'success' => false, 'code' => 400, 'message' => 'مجموع حجم قطعات از حجم کل فایل اعلام‌شده فراتر رفت.' );
		}
		if ( (int) $state['bytes_received'] !== $expected_offset ) {
			return array( 'success' => false, 'code' => 409, 'message' => 'عدم تطابق بایت دریافتی در فایل موقت.' );
		}

		$part_path = $workspace . '/upload.part';
		$fh        = @fopen( $part_path, 'c+b' );
		if ( ! $fh ) {
			return array( 'success' => false, 'code' => 500, 'message' => 'خطا در باز کردن فایل موقت روی سایت مقصد.' );
		}
		try {
			if ( ! @flock( $fh, LOCK_EX ) ) {
				return array( 'success' => false, 'code' => 500, 'message' => 'خطا در قفل‌گذاری فایل موقت روی سایت مقصد.' );
			}
			if ( 0 !== @fseek( $fh, $expected_offset, SEEK_SET ) ) {
				return array( 'success' => false, 'code' => 500, 'message' => 'خطا در موقعیت‌دهی فایل موقت روی سایت مقصد.' );
			}
			if ( ! self::fwrite_all( $fh, $raw ) ) {
				return array( 'success' => false, 'code' => 500, 'message' => 'خطا در نوشتن قطعه بکاپ روی دیسک سایت مقصد.' );
			}
			@fflush( $fh );
			@flock( $fh, LOCK_UN );
		} finally {
			@fclose( $fh );
		}

		$state['next_chunk_index']  = $next_idx + 1;
		$state['bytes_received']    = $expected_offset + $chunk_len;
		$state['last_chunk_sha256'] = $actual_sha;
		$state['updated_at']        = time();
		if ( false === @file_put_contents( $workspace . '/state.json', SM_Security::safe_json_encode( $state ), LOCK_EX ) ) {
			return array( 'success' => false, 'code' => 500, 'message' => 'خطا در به‌روزرسانی وضعیت نشست دریافت.' );
		}

		$pct = (int) round( ( (int) $state['bytes_received'] / max( 1, (int) $state['file_size'] ) ) * 100 );
		return array(
			'success'        => true,
			'code'           => 200,
			'message'        => 'قطعه با موفقیت دریافت و تأیید شد.',
			'transfer_id'    => $transfer_id,
			'chunk_index'    => $chunk_index,
			'bytes_received' => (int) $state['bytes_received'],
			'total_bytes'    => (int) $state['file_size'],
			'progress'       => min( 99, $pct ),
		);
	}

	private static function dest_handle_finalize( $payload, $source_host ) {
		$transfer_id = isset( $payload['transfer_id'] ) ? (string) $payload['transfer_id'] : '';
		$workspace   = self::resolve_transfer_workspace( $transfer_id );
		if ( '' === $workspace || ! file_exists( $workspace . '/state.json' ) ) {
			return array( 'success' => false, 'code' => 404, 'message' => 'نشست ارسال بکاپ یافت نشد یا منقضی شده است.' );
		}
		$state = json_decode( (string) @file_get_contents( $workspace . '/state.json' ), true );
		if ( ! is_array( $state ) || ! empty( $state['finalized'] ) ) {
			return array( 'success' => false, 'code' => 409, 'message' => 'این نشست قبلاً نهایی شده یا وضعیت آن نامعتبر است.' );
		}
		if ( '' !== $state['source_host'] && $state['source_host'] !== $source_host ) {
			return array( 'success' => false, 'code' => 403, 'message' => 'دامنه ارسال‌کننده با نشست آغازشده مطابقت ندارد.' );
		}

		$part_path = $workspace . '/upload.part';
		if ( (int) $state['next_chunk_index'] !== (int) $state['total_chunks'] || (int) $state['bytes_received'] !== (int) $state['file_size'] ) {
			return array( 'success' => false, 'code' => 409, 'message' => 'تمامی قطعات فایل هنوز دریافت نشده‌اند.' );
		}
		clearstatcache( true, $part_path );
		if ( ! is_file( $part_path ) || (int) @filesize( $part_path ) !== (int) $state['file_size'] ) {
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'code' => 422, 'message' => 'حجم نهایی فایل دریافت‌شده با مقدار اعلام‌شده مطابقت ندارد.' );
		}
		if ( ! SM_Security::verify_file_sha256( $part_path, (string) $state['file_sha256'] ) ) {
			SM_Security::cleanup_directory( $workspace );
			SM_Sync_Engine::record_log( 'receive', 'backup', (string) $state['filename'], 'error', 'عدم تطابق SHA-256 نهایی فایل بکاپ.' );
			return array( 'success' => false, 'code' => 422, 'message' => 'عدم تطابق امضای SHA-256 نهایی فایل بکاپ — فایل حذف شد.' );
		}

		$zip_check = self::validate_backup_zip( $part_path );
		if ( empty( $zip_check['valid'] ) ) {
			SM_Security::cleanup_directory( $workspace );
			SM_Sync_Engine::record_log( 'receive', 'backup', (string) $state['filename'], 'error', $zip_check['error'] );
			return array( 'success' => false, 'code' => 422, 'message' => $zip_check['error'] );
		}

		$upload    = wp_upload_dir();
		$basedir   = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );
		$inbox_dir = $basedir . '/site-mover-inbox';
		SM_Security::protect_directory( $inbox_dir );
		if ( ! is_dir( $inbox_dir ) ) {
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'code' => 500, 'message' => 'امکان ایجاد پوشه Inbox در سایت مقصد وجود ندارد.' );
		}

		$saved_filename = self::choose_unique_inbox_filename( $inbox_dir, (string) $state['filename'] );
		$dest_path      = $inbox_dir . '/' . $saved_filename;
		$moved          = @rename( $part_path, $dest_path );
		if ( ! $moved ) {
			if ( @copy( $part_path, $dest_path ) && SM_Security::verify_file_sha256( $dest_path, (string) $state['file_sha256'] ) ) {
				@unlink( $part_path );
				$moved = true;
			} else {
				@unlink( $dest_path );
			}
		}
		if ( ! $moved ) {
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'code' => 500, 'message' => 'انتقال فایل نهایی به پوشه Inbox سایت مقصد ناموفق بود.' );
		}

		$state['finalized'] = true;
		@file_put_contents( $workspace . '/state.json', SM_Security::safe_json_encode( $state ), LOCK_EX );
		SM_Security::cleanup_directory( $workspace );

		$size_mb = round( (int) $state['file_size'] / 1048576, 2 );
		SM_Sync_Engine::record_log(
			'receive',
			'backup',
			$saved_filename,
			'ok',
			sprintf( 'بکاپ (%s MB) از %s دریافت، تأیید SHA-256 و در Inbox ذخیره شد.', $size_mb, (string) $state['source_site'] )
		);
		SM_Rollback::record_history( array(
			'id'           => $transfer_id,
			'type'         => 'backup_received',
			'status'       => 'success',
			'duration_sec' => max( 0, time() - (int) $state['started_at'] ),
			'source_site'  => (string) $state['source_site'],
			'summary'      => sprintf( 'بکاپ %s (%s MB) از سایت مبدا دریافت و در پوشه Inbox ذخیره شد.', $saved_filename, $size_mb ),
			'counts'       => array( 'bytes' => (int) $state['file_size'] ),
		) );

		return array(
			'success'        => true,
			'code'           => 200,
			'message'        => sprintf( 'بکاپ «%s» با موفقیت در Inbox سایت مقصد ذخیره و امضای SHA-256 آن تأیید شد.', $saved_filename ),
			'saved_filename' => $saved_filename,
			'size_bytes'     => (int) $state['file_size'],
			'size_mb'        => $size_mb,
			'sha256'         => (string) $state['file_sha256'],
			'destination'    => site_url(),
			'server_time'    => time(),
		);
	}

	private static function dest_handle_abort( $payload, $source_host ) {
		$transfer_id = isset( $payload['transfer_id'] ) ? (string) $payload['transfer_id'] : '';
		$workspace   = self::resolve_transfer_workspace( $transfer_id );
		if ( '' === $workspace ) {
			return array( 'success' => true, 'code' => 200, 'message' => 'نشست قبلاً پاک‌سازی شده است.' );
		}
		if ( file_exists( $workspace . '/state.json' ) ) {
			$state = json_decode( (string) @file_get_contents( $workspace . '/state.json' ), true );
			if ( is_array( $state ) && ! empty( $state['source_host'] ) && $state['source_host'] !== $source_host ) {
				return array( 'success' => false, 'code' => 403, 'message' => 'دامنه درخواست‌کننده با نشست مطابقت ندارد.' );
			}
			if ( is_array( $state ) && ! empty( $state['filename'] ) ) {
				SM_Sync_Engine::record_log( 'receive', 'backup', (string) $state['filename'], 'skipped', 'ارسال بکاپ توسط مبدا لغو و فایل موقت پاک‌سازی شد.' );
			}
		}
		SM_Security::cleanup_directory( $workspace );
		return array( 'success' => true, 'code' => 200, 'message' => 'نشست موقت ارسال بکاپ لغو و پاک‌سازی شد.' );
	}

	/**
	 * Source helper: initiate a chunked backup transfer to the destination site.
	 */
	public static function start_remote_transfer( $zip_path, $dest_settings, $chunk_bytes = self::DEFAULT_CHUNK_BYTES, $override_filename = '' ) {
		$zip_check = self::validate_backup_zip( $zip_path );
		if ( empty( $zip_check['valid'] ) ) {
			return array( 'success' => false, 'message' => $zip_check['error'] );
		}
		$file_size = (int) filesize( $zip_path );
		$max_bytes = self::get_max_backup_bytes();
		if ( $file_size < 22 || $file_size > $max_bytes ) {
			return array( 'success' => false, 'message' => sprintf( 'حجم فایل بکاپ خارج از محدوده مجاز (%d مگابایت) است.', (int) round( $max_bytes / 1048576 ) ) );
		}
		$chunk_size   = self::sanitize_chunk_size( $chunk_bytes );
		$total_chunks = (int) ceil( $file_size / $chunk_size );
		while ( $total_chunks > self::MAX_TOTAL_CHUNKS && $chunk_size < self::MAX_CHUNK_BYTES ) {
			$chunk_size   = min( self::MAX_CHUNK_BYTES, $chunk_size * 2 );
			$total_chunks = (int) ceil( $file_size / $chunk_size );
		}
		if ( $total_chunks > self::MAX_TOTAL_CHUNKS ) {
			return array( 'success' => false, 'message' => 'تعداد قطعات فایل بیش از سقف مجاز است.' );
		}
		$file_sha256 = SM_Security::file_sha256( $zip_path );
		if ( '' === $file_sha256 ) {
			return array( 'success' => false, 'message' => 'محاسبه هش SHA-256 فایل بکاپ ناموفق بود.' );
		}
		$filename = '' !== trim( (string) $override_filename )
			? SM_Security::validate_existing_inbox_filename( $override_filename )
			: SM_Security::validate_existing_inbox_filename( basename( $zip_path ) );
		if ( '' === $filename ) {
			$filename = 'site-mover-export-' . gmdate( 'Ymd-His' ) . '.zip';
		}

		$engine = new SM_Sync_Engine();
		$res    = $engine->send_signed_request(
			self::REST_ENDPOINT,
			array(
				'action'       => 'init',
				'source_site'  => site_url(),
				'filename'     => $filename,
				'file_size'    => $file_size,
				'chunk_size'   => $chunk_size,
				'total_chunks' => $total_chunks,
				'file_sha256'  => $file_sha256,
			),
			$dest_settings,
			'backup',
			$filename
		);
		if ( empty( $res['success'] ) || empty( $res['remote']['transfer_id'] ) ) {
			$msg = ! empty( $res['message'] ) ? (string) $res['message'] : 'شروع نشست ارسال بکاپ در سایت مقصد ناموفق بود.';
			if ( isset( $res['http_code'] ) && 404 === (int) $res['http_code'] ) {
				$msg = 'اندپوینت دریافت بکاپ (/upload-backup) در سایت مقصد یافت نشد (HTTP 404). لطفاً مطمئن شوید آخرین نسخه Site Mover روی سایت مقصد نصب است و پیوندهای یکتا ذخیره شده‌اند.';
			}
			return array( 'success' => false, 'http_code' => isset( $res['http_code'] ) ? (int) $res['http_code'] : 0, 'message' => $msg );
		}

		return array(
			'success'      => true,
			'transfer_id'  => (string) $res['remote']['transfer_id'],
			'filename'     => $filename,
			'file_size'    => $file_size,
			'file_sha256'  => $file_sha256,
			'chunk_size'   => $chunk_size,
			'total_chunks' => $total_chunks,
			'destination'  => isset( $res['remote']['destination'] ) ? (string) $res['remote']['destination'] : (string) $dest_settings['remote_url'],
			'message'      => isset( $res['message'] ) ? (string) $res['message'] : 'آماده ارسال قطعات.',
		);
	}

	/**
	 * Source helper: send a single SHA-256-verified chunk to the destination site.
	 */
	public static function send_remote_chunk( $zip_path, $transfer_id, $chunk_index, $chunk_bytes, $total_chunks, $file_size, $dest_settings ) {
		$chunk_index  = (int) $chunk_index;
		$chunk_bytes  = self::sanitize_chunk_size( $chunk_bytes );
		$total_chunks = (int) $total_chunks;
		$file_size    = (int) $file_size;
		if ( $chunk_index < 0 || $chunk_index >= $total_chunks ) {
			return array( 'success' => false, 'message' => 'شماره قطعه نامعتبر است.' );
		}
		if ( ! is_file( $zip_path ) || ! is_readable( $zip_path ) ) {
			return array( 'success' => false, 'message' => 'فایل بکاپ مبدأ در دسترس نیست.' );
		}
		$offset = $chunk_index * $chunk_bytes;
		$to_read = min( $chunk_bytes, max( 0, $file_size - $offset ) );
		if ( $to_read <= 0 ) {
			return array( 'success' => false, 'message' => 'محدوده خواندن فایل بکاپ نامعتبر است.' );
		}
		$fh = @fopen( $zip_path, 'rb' );
		if ( ! $fh ) {
			return array( 'success' => false, 'message' => 'خطا در باز کردن فایل بکاپ مبدأ.' );
		}
		$raw = '';
		try {
			if ( 0 !== @fseek( $fh, $offset, SEEK_SET ) ) {
				return array( 'success' => false, 'message' => 'خطا در موقعیت‌دهی فایل بکاپ مبدأ.' );
			}
			while ( strlen( $raw ) < $to_read && ! feof( $fh ) ) {
				$part = @fread( $fh, $to_read - strlen( $raw ) );
				if ( false === $part || '' === $part ) {
					break;
				}
				$raw .= $part;
			}
		} finally {
			@fclose( $fh );
		}
		if ( strlen( $raw ) !== $to_read ) {
			return array( 'success' => false, 'message' => 'خواندن قطعه فایل بکاپ کامل انجام نشد.' );
		}

		$chunk_sha = hash( 'sha256', $raw );
		$engine    = new SM_Sync_Engine();
		$res       = $engine->send_signed_request(
			self::REST_ENDPOINT,
			array(
				'action'       => 'chunk',
				'source_site'  => site_url(),
				'transfer_id'  => (string) $transfer_id,
				'chunk_index'  => $chunk_index,
				'chunk_sha256' => $chunk_sha,
				'chunk_data'   => base64_encode( $raw ),
			),
			$dest_settings,
			'', // Avoid flooding the 50-row sync activity log with intermediate chunks
			''
		);

		if ( empty( $res['success'] ) ) {
			return array(
				'success'     => false,
				'http_code'   => isset( $res['http_code'] ) ? (int) $res['http_code'] : 0,
				'chunk_index' => $chunk_index,
				'message'     => isset( $res['message'] ) ? (string) $res['message'] : ( 'خطا در ارسال قطعه ' . ( $chunk_index + 1 ) ),
			);
		}

		$bytes_sent = $offset + strlen( $raw );
		$progress   = (int) round( ( $bytes_sent / max( 1, $file_size ) ) * 95 );
		return array(
			'success'      => true,
			'chunk_index'  => $chunk_index,
			'bytes_sent'   => $bytes_sent,
			'total_bytes'  => $file_size,
			'progress'     => min( 95, max( 5, $progress ) ),
			'latency_ms'   => isset( $res['latency_ms'] ) ? (int) $res['latency_ms'] : 0,
		);
	}

	/**
	 * Source helper: finalize and verify the backup inside destination's Inbox.
	 */
	public static function finalize_remote_transfer( $transfer_id, $filename, $file_size, $dest_settings, $duration_sec = 0 ) {
		$engine = new SM_Sync_Engine();
		$res    = $engine->send_signed_request(
			self::REST_ENDPOINT,
			array(
				'action'      => 'finalize',
				'source_site' => site_url(),
				'transfer_id' => (string) $transfer_id,
			),
			$dest_settings,
			'backup',
			$filename
		);
		if ( empty( $res['success'] ) ) {
			return array(
				'success'   => false,
				'http_code' => isset( $res['http_code'] ) ? (int) $res['http_code'] : 0,
				'message'   => isset( $res['message'] ) ? (string) $res['message'] : 'نهایی‌سازی بکاپ در سایت مقصد ناموفق بود.',
			);
		}
		$saved_name = isset( $res['remote']['saved_filename'] ) ? (string) $res['remote']['saved_filename'] : (string) $filename;
		$dest_url   = isset( $res['remote']['destination'] ) ? (string) $res['remote']['destination'] : (string) $dest_settings['remote_url'];
		$size_mb    = round( (int) $file_size / 1048576, 2 );

		SM_Rollback::record_history( array(
			'id'           => sanitize_key( (string) $transfer_id ),
			'type'         => 'backup_sent',
			'status'       => 'success',
			'duration_sec' => round( (float) $duration_sec, 2 ),
			'source_site'  => $dest_url,
			'summary'      => sprintf( 'بکاپ %s (%s MB) با موفقیت به Inbox سایت مقصد (%s) ارسال شد.', $saved_name, $size_mb, preg_replace( '#^https?://#i', '', rtrim( $dest_url, '/' ) ) ),
			'counts'       => array( 'bytes' => (int) $file_size ),
		) );

		return array(
			'success'        => true,
			'saved_filename' => $saved_name,
			'size_bytes'     => (int) $file_size,
			'size_mb'        => $size_mb,
			'destination'    => $dest_url,
			'duration_sec'   => round( (float) $duration_sec, 2 ),
			'message'        => isset( $res['message'] ) ? (string) $res['message'] : sprintf( 'بکاپ «%s» با موفقیت به سایت مقصد ارسال و تأیید شد.', $saved_name ),
		);
	}

	/**
	 * Source helper: best-effort cleanup of an incomplete transfer on the destination site.
	 */
	public static function abort_remote_transfer( $transfer_id, $dest_settings ) {
		if ( '' === trim( (string) $transfer_id ) ) {
			return array( 'success' => true, 'message' => 'هیچ نشست فعالی برای لغو وجود ندارد.' );
		}
		$engine = new SM_Sync_Engine();
		return $engine->send_signed_request(
			self::REST_ENDPOINT,
			array(
				'action'      => 'abort',
				'source_site' => site_url(),
				'transfer_id' => (string) $transfer_id,
			),
			$dest_settings,
			'',
			''
		);
	}

	/**
	 * Complete synchronous transfer (used by WP-CLI and automated tests).
	 */
	public static function push_backup_file( $zip_path, $dest_settings, $chunk_bytes = self::DEFAULT_CHUNK_BYTES, $on_progress = null ) {
		$started = microtime( true );
		$init    = self::start_remote_transfer( $zip_path, $dest_settings, $chunk_bytes );
		if ( empty( $init['success'] ) ) {
			return $init;
		}
		$transfer_id  = $init['transfer_id'];
		$total_chunks = (int) $init['total_chunks'];
		$chunk_size   = (int) $init['chunk_size'];
		$file_size    = (int) $init['file_size'];
		$filename     = $init['filename'];

		for ( $i = 0; $i < $total_chunks; $i++ ) {
			$chunk_res = self::send_remote_chunk( $zip_path, $transfer_id, $i, $chunk_size, $total_chunks, $file_size, $dest_settings );
			if ( empty( $chunk_res['success'] ) ) {
				// Retry transient failures once (destination handles duplicate chunk idempotently).
				$code = isset( $chunk_res['http_code'] ) ? (int) $chunk_res['http_code'] : 0;
				if ( 0 === $code || $code >= 500 || 429 === $code ) {
					$chunk_res = self::send_remote_chunk( $zip_path, $transfer_id, $i, $chunk_size, $total_chunks, $file_size, $dest_settings );
				}
			}
			if ( empty( $chunk_res['success'] ) ) {
				self::abort_remote_transfer( $transfer_id, $dest_settings );
				SM_Sync_Engine::record_log( 'push', 'backup', $filename, 'error', isset( $chunk_res['message'] ) ? (string) $chunk_res['message'] : 'Transfer aborted' );
				return $chunk_res;
			}
			if ( is_callable( $on_progress ) ) {
				call_user_func( $on_progress, $i + 1, $total_chunks, $chunk_res['bytes_sent'], $file_size );
			}
		}

		$dur = microtime( true ) - $started;
		$fin = self::finalize_remote_transfer( $transfer_id, $filename, $file_size, $dest_settings, $dur );
		if ( empty( $fin['success'] ) ) {
			self::abort_remote_transfer( $transfer_id, $dest_settings );
		}
		return $fin;
	}

	/**
	 * Persist a server-side source transfer session (keeps secrets & paths off the browser).
	 */
	public static function save_session( $session_id, $data ) {
		$key = 'sm_xfer_session_' . sanitize_key( (string) $session_id );
		if ( function_exists( 'set_transient' ) ) {
			return (bool) set_transient( $key, $data, self::SESSION_TTL );
		}
		self::$ephemeral_sessions[ $key ] = $data;
		return true;
	}

	/**
	 * Load a server-side source transfer session.
	 */
	public static function load_session( $session_id ) {
		$key = 'sm_xfer_session_' . sanitize_key( (string) $session_id );
		if ( function_exists( 'get_transient' ) ) {
			$val = get_transient( $key );
			if ( is_array( $val ) ) {
				return $val;
			}
		}
		return isset( self::$ephemeral_sessions[ $key ] ) && is_array( self::$ephemeral_sessions[ $key ] )
			? self::$ephemeral_sessions[ $key ]
			: null;
	}

	/**
	 * Delete a server-side source transfer session.
	 */
	public static function delete_session( $session_id ) {
		$key = 'sm_xfer_session_' . sanitize_key( (string) $session_id );
		unset( self::$ephemeral_sessions[ $key ] );
		if ( function_exists( 'delete_transient' ) ) {
			delete_transient( $key );
		}
	}
}
