<?php
/**
 * Security Guard, Safe Unserializer & Normalizer (v7.0.0 — WordPress.org Compliant).
 * Implements SEC-01..SEC-22 & MED-15:
 * - Safe PHP Object-Injection-free unserialize (allowed_classes => false)
 * - Zip Bomb, Zip Slip, Unix Symlink entry & extension guard
 * - Multisite is_super_admin() guard & password hash format validation
 * - Unicode bidi/ZWJ stripping in Iranian mobile normalizer
 * - Hardened Anti-SSRF (IPv4 + IPv6 AAAA DNS, CGNAT, IPv4-mapped IPv6, shorthand IP, port whitelist)
 * - Symlink-safe recursive directory cleanup & UTF-8-resilient JSON encoder
 * - .htaccess + web.config workspace protection & 24h stale workspace auto-cleanup
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Security {

	const FORBIDDEN_DEFAULT_ROLES = array(
		'administrator',
		'super_admin',
	);

	const PRIVILEGED_CAPABILITIES = array(
		'manage_options', 'activate_plugins', 'install_plugins',
		'edit_plugins', 'promote_users', 'delete_users', 'create_users',
	);

	const BLOCKED_EXTENSIONS = array(
		'php', 'php1', 'php2', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phtml', 'phtm', 'pgif',
		'pht', 'phar', 'shtml', 'shtm', 'inc', 'htpasswd', 'ini', 'config',
		'sh', 'bash', 'exe', 'bat', 'cmd', 'com', 'cgi', 'pl', 'py', 'jsp', 'asp', 'aspx',
		'asa', 'asax', 'ashx', 'asmx', 'cfm', 'vbs', 'dll', 'htaccess',
		'html', 'htm', 'xhtml', 'mhtml', 'hta', 'js', 'mjs', 'swf',
	);

	const ALLOWED_POST_STATUSES = array(
		'publish', 'draft', 'pending', 'private', 'future',
	);

	const MAX_ZIP_ENTRIES = 50000;
	const MAX_ZIP_UNCOMPRESSED_BYTES = 5368709120; // 5 GB safety ceiling against Zip Bombs

	public static function verify_admin_request( $nonce_action = 'sm_admin_nonce', $query_arg = 'nonce', $require_post = false ) {
		if ( function_exists( 'is_user_logged_in' ) && ! is_user_logged_in() ) {
			return false;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return false;
		}
		if ( $require_post && isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' !== strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) ) {
			return false;
		}
		$valid = check_ajax_referer( $nonce_action, $query_arg, false );
		return (bool) $valid;
	}

	/**
	 * Strictly prefixed random password helper (replaces global wp_* helper for WP.org compliance).
	 */
	public static function generate_safe_password() {
		if ( function_exists( 'wp_generate_password' ) ) {
			return wp_generate_password( 24, true, true );
		}
		return bin2hex( random_bytes( 16 ) );
	}

	/**
	 * Safe unserialize that blocks PHP Object Injection (SEC-18).
	 */
	public static function safe_unserialize( $data ) {
		if ( ! is_string( $data ) ) {
			return $data;
		}
		$trimmed = trim( $data );
		if ( '' === $trimmed ) {
			return $data;
		}
		if ( 'N;' === $trimmed ) {
			return null;
		}
		// Reject serialized objects/enums explicitly before unserializing (including signed lengths)
		if ( preg_match( '/(^|[;{])(O|C|E):[+-]?\d+:/', $trimmed ) ) {
			return $data;
		}
		if ( preg_match( '/^(?:b:[01];|i:-?\d+;|d:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?;|a:\d+:|s:\d+:)/', $trimmed ) ) {
			$res = @unserialize( $trimmed, array( 'allowed_classes' => false ) );
			if ( false !== $res || 'b:0;' === $trimmed ) {
				if ( self::contains_php_object( $res ) ) {
					return $data;
				}
				return $res;
			}
		}
		return $data;
	}

	private static function contains_php_object( $val, $depth = 0 ) {
		if ( $depth > 32 ) {
			return true;
		}
		if ( is_object( $val ) ) {
			return true;
		}
		if ( is_array( $val ) ) {
			foreach ( $val as $item ) {
				if ( self::contains_php_object( $item, $depth + 1 ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Validate that a password hash matches known WordPress/bcrypt/argon2/phpass/md5 formats (SEC-11).
	 */
	public static function is_valid_password_hash( $hash ) {
		$hash = (string) $hash;
		if ( '' === $hash || strlen( $hash ) < 32 || strlen( $hash ) > 255 ) {
			return false;
		}
		return (bool) preg_match( '/^(\$P\$|\$H\$|\$2[ayb]\$|\$wp\$|\$argon2|[a-f0-9]{32}$)/i', $hash );
	}

	/**
	 * Whitelist post status to safe WordPress statuses (SEC-13).
	 */
	public static function sanitize_post_status( $status, $fallback = 'publish' ) {
		$s = sanitize_key( (string) $status );
		return in_array( $s, self::ALLOWED_POST_STATUSES, true ) ? $s : $fallback;
	}

	public static function normalize_path( $path ) {
		$path = str_replace( '\\', '/', (string) $path );
		return preg_replace( '#/+#', '/', $path );
	}

	public static function validate_uploaded_zip( $file_entry ) {
		if ( empty( $file_entry ) || ! is_array( $file_entry ) || empty( $file_entry['tmp_name'] ) ) {
			return array( 'valid' => false, 'error' => 'فایلی برای بارگذاری ارسال نشده است.' );
		}
		if ( isset( $file_entry['error'] ) && UPLOAD_ERR_OK !== (int) $file_entry['error'] ) {
			return array( 'valid' => false, 'error' => 'خطا در آپلود فایل (کد خطای PHP: ' . (int) $file_entry['error'] . ').' );
		}
		$name = isset( $file_entry['name'] ) ? strtolower( (string) $file_entry['name'] ) : '';
		if ( substr( $name, -4 ) !== '.zip' ) {
			return array( 'valid' => false, 'error' => 'فقط فایل با پسوند .zip مجاز است.' );
		}
		$tmp = $file_entry['tmp_name'];
		if ( ! is_readable( $tmp ) || filesize( $tmp ) < 22 ) {
			return array( 'valid' => false, 'error' => 'فایل ZIP خالی یا خراب است.' );
		}
		$fh    = @fopen( $tmp, 'rb' );
		$magic = $fh ? fread( $fh, 4 ) : '';
		if ( $fh ) {
			fclose( $fh );
		}
		if ( 0 !== strpos( (string) $magic, "PK\x03\x04" ) && 0 !== strpos( (string) $magic, "PK\x05\x06" ) ) {
			return array( 'valid' => false, 'error' => 'ساختار باینری فایل ارسال‌شده معتبر نیست (فایل ZIP واقعی نیست).' );
		}
		return array( 'valid' => true, 'error' => '' );
	}

	/**
	 * Normalize Iranian & international mobile numbers, stripping hidden Unicode bidi/ZWJ characters (MED-15).
	 */
	public static function normalize_mobile( $phone ) {
		$phone = (string) $phone;
		// Strip invisible Unicode bidi/formatting/ZWJ characters common in copy-pasted Persian phones
		$phone = preg_replace( '/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]/u', '', $phone );
		if ( '' === trim( (string) $phone ) ) {
			return '';
		}
		$persian = array( '۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹' );
		$arabic  = array( '٠', '١', '٢', '٣', '٤', '٥', '٦', '٧', '٨', '٩' );
		$ascii   = array( '0', '1', '2', '3', '4', '5', '6', '7', '8', '9' );
		$phone   = str_replace( $persian, $ascii, $phone );
		$phone   = str_replace( $arabic, $ascii, $phone );
		$digits  = preg_replace( '/\D+/', '', $phone );

		if ( preg_match( '/^(?:0098|98)(9\d{9})$/', $digits, $m ) ) {
			return '0' . $m[1];
		}
		if ( preg_match( '/^(9\d{9})$/', $digits, $m ) ) {
			return '0' . $m[1];
		}
		return $digits;
	}

	/**
	 * Extract and normalize a customer mobile phone number from user meta array
	 * (supports WooCommerce billing_phone, Digits digits_phone / digits_phone_no, mobile, and _sm_normalized_phone).
	 */
	public static function extract_mobile_from_meta( $meta, $explicit_mobile = '' ) {
		if ( is_string( $explicit_mobile ) && '' !== trim( $explicit_mobile ) ) {
			$norm = self::normalize_mobile( $explicit_mobile );
			if ( '' !== $norm ) {
				return $norm;
			}
		}
		if ( ! is_array( $meta ) ) {
			return '';
		}
		$candidate_keys = array( 'billing_phone', 'digits_phone', 'digits_phone_no', 'mobile', '_sm_normalized_phone' );
		foreach ( $candidate_keys as $k ) {
			if ( empty( $meta[ $k ] ) ) {
				continue;
			}
			$val = $meta[ $k ];
			if ( is_array( $val ) ) {
				$val = reset( $val );
			}
			if ( is_scalar( $val ) && '' !== trim( (string) $val ) ) {
				$norm = self::normalize_mobile( (string) $val );
				if ( '' !== $norm ) {
					return $norm;
				}
			}
		}
		return '';
	}

	public static function sanitize_allowed_roles( $roles, $allow_privileged = false ) {
		$wp_roles_obj = ( ! $allow_privileged && function_exists( 'wp_roles' ) ) ? wp_roles() : null;
		$clean        = array();
		foreach ( (array) $roles as $role ) {
			$slug = sanitize_key( $role );
			if ( '' === $slug ) {
				continue;
			}
			if ( ! $allow_privileged && in_array( $slug, self::FORBIDDEN_DEFAULT_ROLES, true ) ) {
				continue;
			}
			if ( ! $allow_privileged && is_object( $wp_roles_obj ) && method_exists( $wp_roles_obj, 'get_role' ) ) {
				$role_obj = $wp_roles_obj->get_role( $slug );
				if ( is_object( $role_obj ) && ! empty( $role_obj->capabilities ) && is_array( $role_obj->capabilities ) ) {
					$has_priv = false;
					foreach ( self::PRIVILEGED_CAPABILITIES as $cap ) {
						if ( ! empty( $role_obj->capabilities[ $cap ] ) ) {
							$has_priv = true;
							break;
						}
					}
					if ( $has_priv ) {
						continue;
					}
				}
			}
			$clean[] = $slug;
		}
		$clean = array_values( array_unique( $clean ) );
		if ( empty( $clean ) ) {
			return array( 'customer' );
		}
		return $clean;
	}

	public static function is_user_eligible_for_migration( $user, $allowed_roles ) {
		// SEC-10: Block Multisite Super Admins even if they hold a local customer role
		if ( is_object( $user ) && ! empty( $user->ID ) && function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && is_super_admin( $user->ID ) ) {
			return false;
		}
		// Block users directly granted privileged admin capabilities regardless of role slug
		if ( is_object( $user ) && function_exists( 'user_can' ) ) {
			foreach ( self::PRIVILEGED_CAPABILITIES as $cap ) {
				if ( user_can( $user, $cap ) ) {
					return false;
				}
			}
		}

		$user_roles = array();
		if ( is_object( $user ) && isset( $user->roles ) ) {
			$user_roles = (array) $user->roles;
		} elseif ( is_array( $user ) && isset( $user['roles'] ) ) {
			$user_roles = (array) $user['roles'];
		}

		$user_roles = array_values( array_filter( array_map( 'sanitize_key', $user_roles ) ) );
		if ( empty( $user_roles ) ) {
			return false;
		}

		foreach ( $user_roles as $r ) {
			if ( ! in_array( $r, $allowed_roles, true ) ) {
				return false;
			}
		}

		return true;
	}

	public static function is_safe_zip_entry_path( $entry_path ) {
		$path = str_replace( '\\', '/', (string) $entry_path );
		if ( '' === $path || preg_match( '/[\x00-\x1F\x7F]/', $path ) ) {
			return false;
		}
		if ( '/' === $path[0] || preg_match( '/^[a-zA-Z]:\//', $path ) ) {
			return false;
		}
		$segments = explode( '/', trim( $path, '/' ) );
		foreach ( $segments as $seg ) {
			if ( '..' === $seg || '.' === $seg || ( '' !== $seg && '.' === $seg[0] ) ) {
				return false;
			}
			if ( $seg !== trim( $seg ) || substr( $seg, -1 ) === '.' ) {
				return false;
			}
		}
		if ( substr( $path, -1 ) === '/' ) {
			return true;
		}
		$basename = basename( $path );
		if ( 'web.config' === strtolower( $basename ) ) {
			return false;
		}
		$ext = strtolower( pathinfo( $basename, PATHINFO_EXTENSION ) );
		if ( '' !== $ext && in_array( $ext, self::BLOCKED_EXTENSIONS, true ) ) {
			return false;
		}
		if ( preg_match( '/\.(php\d*|phps|phtml|phtm|phar|pht|pgif|shtml|shtm|cgi|asp|aspx|jsp)\./i', $basename ) ) {
			return false;
		}
		return true;
	}

	public static function file_sha256( $filepath ) {
		if ( ! is_readable( $filepath ) ) {
			return '';
		}
		return hash_file( 'sha256', $filepath );
	}

	public static function verify_file_sha256( $filepath, $expected_hash ) {
		$actual = self::file_sha256( $filepath );
		if ( '' === $actual || '' === $expected_hash ) {
			return false;
		}
		return hash_equals( strtolower( (string) $expected_hash ), strtolower( $actual ) );
	}

	public static function prepare_protected_workspace( $job_id ) {
		$upload = wp_upload_dir();
		$safe   = sanitize_key( $job_id );
		if ( '' === $safe ) {
			$safe = 'job_' . time();
		}
		$root = rtrim( self::normalize_path( $upload['basedir'] ), '/' ) . '/site-mover-tmp';
		$dir  = $root . '/' . $safe;
		wp_mkdir_p( $dir );

		foreach ( array( $root, $dir ) as $target ) {
			self::protect_directory( $target );
		}

		return $dir;
	}

	/**
	 * Auto-cleanup stale temp workspaces older than $max_age_seconds (default 24h) (SEC-15).
	 */
	public static function cleanup_stale_workspaces( $max_age_seconds = 86400 ) {
		$upload = wp_upload_dir();
		if ( empty( $upload['basedir'] ) ) {
			return 0;
		}
		$root = rtrim( self::normalize_path( $upload['basedir'] ), '/' ) . '/site-mover-tmp';
		if ( ! is_dir( $root ) ) {
			return 0;
		}
		$dirs = glob( $root . '/*', GLOB_ONLYDIR );
		if ( ! is_array( $dirs ) ) {
			return 0;
		}
		$removed = 0;
		$now     = time();
		foreach ( $dirs as $sub ) {
			// Never prune finalized scheduled backups here; SM_Scheduler::prune_scheduled_archives() owns their retention.
			if ( file_exists( $sub . '/.sm-scheduled' ) ) {
				continue;
			}
			$sched_zips = glob( $sub . '/site-mover-export-sched*.zip' );
			if ( is_array( $sched_zips ) && ! empty( $sched_zips ) ) {
				continue;
			}
			$mtime = @filemtime( $sub );
			if ( $mtime && ( $now - $mtime ) > (int) $max_age_seconds ) {
				if ( self::cleanup_directory( $sub ) ) {
					$removed++;
				}
			}
		}
		return $removed;
	}

	/**
	 * Calculate total directory size in bytes before cleanup (UX-21) — symlink-safe & exception-resilient.
	 */
	public static function directory_size_bytes( $dir ) {
		if ( ! is_dir( $dir ) ) {
			return 0;
		}
		$bytes = 0;
		try {
			$items = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $items as $item ) {
				if ( ! $item->isLink() && $item->isFile() ) {
					$bytes += (int) $item->getSize();
				}
			}
		} catch ( Throwable $e ) {
			return $bytes;
		}
		return $bytes;
	}

	/**
	 * Symlink-safe recursive directory cleanup (never follows symlinks via getRealPath()).
	 */
	public static function cleanup_directory( $dir ) {
		if ( is_link( $dir ) ) {
			return @unlink( $dir );
		}
		if ( ! is_dir( $dir ) ) {
			return true;
		}
		try {
			$items = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::CHILD_FIRST
			);
			foreach ( $items as $item ) {
				$path = $item->getPathname();
				if ( $item->isLink() ) {
					@unlink( $path );
				} elseif ( $item->isDir() ) {
					@rmdir( $path );
				} else {
					@unlink( $path );
				}
			}
		} catch ( Throwable $e ) {
			// Best-effort cleanup even on partially unreadable subdirectories
		}
		return @rmdir( $dir );
	}

	/**
	 * Verify whether an IPv4 or IPv6 address is strictly public (blocks RFC1918, loopback, link-local,
	 * cloud metadata, CGNAT 100.64.0.0/10, multicast, benchmarking, NAT64, 6to4, IPv4-mapped/compatible/translated IPv6, and reserved ranges).
	 */
	public static function is_public_ip( $ip ) {
		$ip = trim( (string) $ip, " \t\n\r\0\x0B[]" );
		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		// Inspect packed 16-byte IPv6 addresses to unwrap embedded IPv4 and block special ranges
		$packed = @inet_pton( $ip );
		if ( false !== $packed && 16 === strlen( $packed ) ) {
			$prefix12 = substr( $packed, 0, 12 );
			// Unspecified (::) and loopback (::1)
			if ( str_repeat( "\x00", 16 ) === $packed || ( str_repeat( "\x00", 15 ) . "\x01" ) === $packed ) {
				return false;
			}
			// IPv4-mapped ::ffff:0:0/96
			if ( "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" === $prefix12 ) {
				$mapped_v4 = @inet_ntop( substr( $packed, 12, 4 ) );
				return false !== $mapped_v4 && self::is_public_ip( $mapped_v4 );
			}
			// Deprecated IPv4-compatible ::/96
			if ( str_repeat( "\x00", 12 ) === $prefix12 ) {
				$compat_v4 = @inet_ntop( substr( $packed, 12, 4 ) );
				return false !== $compat_v4 && self::is_public_ip( $compat_v4 );
			}
			// IPv4-translated ::ffff:0:0:0/96
			if ( "\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00" === $prefix12 ) {
				$trans_v4 = @inet_ntop( substr( $packed, 12, 4 ) );
				return false !== $trans_v4 && self::is_public_ip( $trans_v4 );
			}
			// NAT64 well-known 64:ff9b::/96
			if ( "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00" === $prefix12 ) {
				$nat64_v4 = @inet_ntop( substr( $packed, 12, 4 ) );
				return false !== $nat64_v4 && self::is_public_ip( $nat64_v4 );
			}
			// NAT64 local-use 64:ff9b:1::/48
			if ( "\x00\x64\xff\x9b\x00\x01" === substr( $packed, 0, 6 ) ) {
				return false;
			}
			// 6to4 2002::/16
			if ( "\x20\x02" === substr( $packed, 0, 2 ) ) {
				$six_v4 = @inet_ntop( substr( $packed, 2, 4 ) );
				return false !== $six_v4 && self::is_public_ip( $six_v4 );
			}
			$b0 = ord( $packed[0] );
			$b1 = ord( $packed[1] );
			// Multicast ff00::/8, link-local fe80::/10, ULA fc00::/7
			if ( 0xff === $b0 || ( 0xfe === $b0 && ( $b1 & 0xc0 ) === 0x80 ) || ( $b0 & 0xfe ) === 0xfc ) {
				return false;
			}
		}
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}
		// Explicitly block special IPv4 ranges not always excluded by FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$long = ip2long( $ip );
			if ( false === $long ) {
				return false;
			}
			$u = (int) sprintf( '%u', $long );
			// 0.0.0.0/8
			if ( $u <= 16777215 ) {
				return false;
			}
			// 100.64.0.0/10 (RFC 6598 CGNAT)
			if ( $u >= 1681915904 && $u <= 1686110207 ) {
				return false;
			}
			// 192.0.0.0/24 (IETF Protocol Assignments)
			if ( $u >= 3221225472 && $u <= 3221225727 ) {
				return false;
			}
			// 198.18.0.0/15 (Benchmarking)
			if ( $u >= 3323068416 && $u <= 3323199487 ) {
				return false;
			}
			// 224.0.0.0/4 (Multicast & Reserved)
			if ( $u >= 3758096384 ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Check whether a canonical IPv4 or IPv6 literal belongs to cloud metadata / link-local ranges.
	 */
	private static function is_cloud_metadata_ip( $ip ) {
		$ip = trim( (string) $ip, '[]' );
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$long = ip2long( $ip );
			if ( false !== $long ) {
				$u = (int) sprintf( '%u', $long );
				// 169.254.0.0/16 link-local or Alibaba Cloud 100.100.100.200
				if ( ( $u >= 2851995648 && $u <= 2852061183 ) || '100.100.100.200' === $ip ) {
					return true;
				}
			}
			return false;
		}
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$packed = @inet_pton( $ip );
			if ( false !== $packed && 16 === strlen( $packed ) ) {
				$ec2_meta = @inet_pton( 'fd00:ec2::254' );
				if ( false !== $ec2_meta && $packed === $ec2_meta ) {
					return true;
				}
				// fe80::/10 link-local
				if ( 0xfe === ord( $packed[0] ) && ( ord( $packed[1] ) & 0xc0 ) === 0x80 ) {
					return true;
				}
				// IPv4-mapped ::ffff:0:0/96
				if ( "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" === substr( $packed, 0, 12 ) ) {
					$mapped_v4 = @inet_ntop( substr( $packed, 12, 4 ) );
					if ( false !== $mapped_v4 ) {
						return self::is_cloud_metadata_ip( $mapped_v4 );
					}
				}
				// NAT64 well-known prefix 64:ff9b::/96
				if ( "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00" === substr( $packed, 0, 12 ) ) {
					$nat64_v4 = @inet_ntop( substr( $packed, 12, 4 ) );
					if ( false !== $nat64_v4 ) {
						return self::is_cloud_metadata_ip( $nat64_v4 );
					}
				}
			}
		}
		return false;
	}

	/**
	 * Strictly block cloud instance metadata endpoints & link-local addresses
	 * EVEN when allow_local_sync or allow_local_webhook opt-in is enabled.
	 */
	public static function is_cloud_metadata_url( $url ) {
		$url = trim( (string) $url );
		if ( '' === $url ) {
			return false;
		}
		if ( false !== strpos( $url, '\\' ) || preg_match( '/[\x00-\x1F\x7F]/', $url ) ) {
			return true;
		}
		$parts = @parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
			return false;
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return true;
		}
		$raw_host = trim( (string) $parts['host'], '[]' );
		if ( false !== strpos( $raw_host, '%' ) ) {
			return true;
		}
		$host          = rtrim( strtolower( $raw_host ), '.' );
		$blocked_hosts = array(
			'169.254.169.254',
			'169.254.170.2',
			'100.100.100.200',
			'fd00:ec2::254',
			'metadata.google.internal',
			'metadata.goog',
			'metadata',
		);
		if ( in_array( $host, $blocked_hosts, true ) || substr( $host, -25 ) === '.metadata.google.internal' ) {
			return true;
		}
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) || false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return self::is_cloud_metadata_ip( $host );
		}
		// Reject obfuscated numeric IPv4 notations (octal, hex, decimal, shorthand) even in local mode
		if ( preg_match( '/^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)){0,3}$/i', $host ) ) {
			return true;
		}
		if ( in_array( $host, array( 'localhost', 'localhost.localdomain' ), true ) || substr( $host, -6 ) === '.local' || substr( $host, -10 ) === '.localhost' ) {
			return false;
		}
		if ( function_exists( 'gethostbynamel' ) ) {
			$v4_list = @gethostbynamel( $host );
			if ( is_array( $v4_list ) ) {
				foreach ( $v4_list as $ip ) {
					if ( self::is_cloud_metadata_ip( $ip ) ) {
						return true;
					}
				}
			}
		}
		if ( function_exists( 'dns_get_record' ) && defined( 'DNS_AAAA' ) ) {
			$aaaa = @dns_get_record( $host, DNS_AAAA );
			if ( is_array( $aaaa ) ) {
				foreach ( $aaaa as $rec ) {
					if ( ! empty( $rec['ipv6'] ) && self::is_cloud_metadata_ip( $rec['ipv6'] ) ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/**
	 * Determine whether a user (object or ID) holds a forbidden role or any privileged capability,
	 * including custom roles granted admin-level capabilities.
	 */
	public static function is_privileged_user( $user ) {
		$uid  = 0;
		$uobj = null;
		if ( is_numeric( $user ) ) {
			$uid = (int) $user;
			if ( $uid <= 0 ) {
				return false;
			}
			if ( function_exists( 'get_userdata' ) ) {
				$uobj = get_userdata( $uid );
			} elseif ( function_exists( 'get_user_by' ) ) {
				$uobj = get_user_by( 'id', $uid );
			}
		} elseif ( is_object( $user ) ) {
			$uobj = $user;
			$uid  = isset( $user->ID ) ? (int) $user->ID : 0;
		}
		if ( ! is_object( $uobj ) ) {
			return false;
		}
		if ( $uid > 0 && function_exists( 'is_super_admin' ) && is_super_admin( $uid ) ) {
			return true;
		}
		$roles = isset( $uobj->roles ) ? (array) $uobj->roles : array();
		if ( ! empty( array_intersect( $roles, self::FORBIDDEN_DEFAULT_ROLES ) ) ) {
			return true;
		}
		$allcaps = isset( $uobj->allcaps ) && is_array( $uobj->allcaps ) ? $uobj->allcaps : array();
		$caps    = isset( $uobj->caps ) && is_array( $uobj->caps ) ? $uobj->caps : array();
		foreach ( self::PRIVILEGED_CAPABILITIES as $cap ) {
			if ( ! empty( $allcaps[ $cap ] ) || ! empty( $caps[ $cap ] ) ) {
				return true;
			}
			if ( function_exists( 'user_can' ) && user_can( $uobj, $cap ) ) {
				return true;
			}
		}
		if ( ! empty( $roles ) && function_exists( 'wp_roles' ) ) {
			$wp_roles = wp_roles();
			if ( is_object( $wp_roles ) && method_exists( $wp_roles, 'get_role' ) ) {
				foreach ( $roles as $r ) {
					$role_obj = $wp_roles->get_role( (string) $r );
					if ( is_object( $role_obj ) && isset( $role_obj->capabilities ) && is_array( $role_obj->capabilities ) ) {
						foreach ( self::PRIVILEGED_CAPABILITIES as $cap ) {
							if ( ! empty( $role_obj->capabilities[ $cap ] ) ) {
								return true;
							}
						}
					}
				}
			}
		}
		return false;
	}

	/**
	 * Anti-SSRF validator: allows only public http/https URLs on standard web ports
	 * (blocks localhost, userinfo, backslashes, trailing dots, cloud metadata, RFC1918, CGNAT,
	 * IPv6 special ranges, obfuscated IPs, non-web ports, and fails closed on DNS failure).
	 */
	public static function is_safe_remote_url( $url ) {
		$url = trim( (string) $url );
		if ( '' === $url || false !== strpos( $url, '\\' ) || preg_match( '/[\x00-\x1F\x7F]/', $url ) ) {
			return false;
		}
		$parts = @parse_url( $url );
		if ( ! is_array( $parts ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return false;
		}
		$scheme = isset( $parts['scheme'] ) ? strtolower( (string) $parts['scheme'] ) : '';
		$host   = isset( $parts['host'] ) ? rtrim( strtolower( trim( (string) $parts['host'], '[]' ) ), '.' ) : '';
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || '' === $host || false !== strpos( $host, '%' ) ) {
			return false;
		}
		// Block non-standard internal service ports (e.g. Redis 6379, MySQL 3306, SSH 22)
		if ( isset( $parts['port'] ) ) {
			$port = (int) $parts['port'];
			if ( ! in_array( $port, array( 80, 443, 8080, 8443 ), true ) ) {
				return false;
			}
		}
		if ( self::is_cloud_metadata_url( $url ) ) {
			return false;
		}
		if ( in_array( $host, array( 'localhost', 'localhost.localdomain', '127.0.0.1', '::1', '0.0.0.0', '::', 'metadata.google.internal' ), true )
			|| substr( $host, -6 ) === '.local'
			|| substr( $host, -9 ) === '.internal'
			|| substr( $host, -10 ) === '.localhost' ) {
			return false;
		}
		// Direct IP check (IPv4 & IPv6 including IPv4-mapped, NAT64, 6to4 & CGNAT)
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return self::is_public_ip( $host );
		}
		// Reject decimal/octal/hex/shorthand/4-octet mixed-radix numeric IP obfuscation (e.g. 2130706433, 0177.0.0.1, 0x7f.0.0.1, 127.1, 169.254.169.0xfe)
		if ( preg_match( '/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$/i', $host ) ) {
			return false;
		}
		// Resolve IPv4 A & IPv6 AAAA records and fail closed if nothing resolves or any IP is non-public
		$resolved_any = false;
		if ( function_exists( 'gethostbynamel' ) ) {
			$ips = @gethostbynamel( $host );
			if ( is_array( $ips ) && ! empty( $ips ) ) {
				$resolved_any = true;
				foreach ( $ips as $ip ) {
					if ( ! self::is_public_ip( $ip ) ) {
						return false;
					}
				}
			}
		}
		if ( ! $resolved_any && function_exists( 'dns_get_record' ) && defined( 'DNS_A' ) ) {
			$arecs = @dns_get_record( $host, DNS_A );
			if ( is_array( $arecs ) && ! empty( $arecs ) ) {
				$resolved_any = true;
				foreach ( $arecs as $rec ) {
					if ( empty( $rec['ip'] ) || ! self::is_public_ip( $rec['ip'] ) ) {
						return false;
					}
				}
			}
		}
		if ( function_exists( 'dns_get_record' ) && defined( 'DNS_AAAA' ) ) {
			$aaaa = @dns_get_record( $host, DNS_AAAA );
			if ( is_array( $aaaa ) && ! empty( $aaaa ) ) {
				$resolved_any = true;
				foreach ( $aaaa as $rec ) {
					if ( ! empty( $rec['ipv6'] ) && ! self::is_public_ip( $rec['ipv6'] ) ) {
						return false;
					}
				}
			}
		}
		return $resolved_any;
	}

	/**
	 * Detect Unix symlink entries inside a ZipArchive (external_attributes S_IFLNK = 0120000 / 0xA000).
	 */
	public static function is_zip_entry_symlink( $zip, $index ) {
		if ( ! is_object( $zip ) ) {
			return false;
		}
		if ( method_exists( $zip, 'getExternalAttributesIndex' ) ) {
			$opsys = 0;
			$attr  = 0;
			if ( $zip->getExternalAttributesIndex( (int) $index, $opsys, $attr ) ) {
				if ( defined( 'ZipArchive::OPSYS_UNIX' ) && ZipArchive::OPSYS_UNIX === (int) $opsys ) {
					$mode = ( (int) $attr >> 16 ) & 0xF000;
					if ( 0xA000 === $mode ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/**
	 * Validate an existing Server Inbox ZIP filename without mangling spaces or UTF-8 characters.
	 * Prevents path traversal while allowing legitimate FTP-uploaded filenames like "My Backup 2026.zip".
	 */
	public static function validate_existing_inbox_filename( $raw_name ) {
		$name = trim( (string) $raw_name );
		if ( '' === $name || preg_match( '/[\x00-\x1F\x7F\/\\\\]/', $name ) ) {
			return '';
		}
		if ( '.' === $name[0] || strpos( $name, '..' ) !== false ) {
			return '';
		}
		if ( strtolower( substr( $name, -4 ) ) !== '.zip' ) {
			return '';
		}
		return basename( $name );
	}

	/**
	 * UTF-8-resilient JSON encoder so legacy latin1/corrupt bytes in old WP posts never cause silent 0-byte exports.
	 */
	public static function safe_json_encode( $data, $flags = 0 ) {
		$opt = $flags | JSON_UNESCAPED_UNICODE;
		if ( defined( 'JSON_INVALID_UTF8_SUBSTITUTE' ) ) {
			$opt |= JSON_INVALID_UTF8_SUBSTITUTE;
		}
		$encoded = json_encode( $data, $opt );
		if ( false !== $encoded ) {
			return $encoded;
		}
		$clean   = self::sanitize_utf8_recursive( $data );
		$encoded = json_encode( $clean, $opt );
		return false !== $encoded ? $encoded : '[]';
	}

	private static function sanitize_utf8_recursive( $val ) {
		if ( is_string( $val ) ) {
			if ( function_exists( 'mb_convert_encoding' ) ) {
				return mb_convert_encoding( $val, 'UTF-8', 'UTF-8' );
			}
			return preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $val );
		}
		if ( is_array( $val ) ) {
			$out = array();
			foreach ( $val as $k => $v ) {
				$out[ is_string( $k ) ? self::sanitize_utf8_recursive( $k ) : $k ] = self::sanitize_utf8_recursive( $v );
			}
			return $out;
		}
		return $val;
	}

	/**
	 * Slash-safe metadata writer: prevents WordPress update_*_meta() from stripping backslashes in JSON/paths/Unicode.
	 */
	public static function safe_update_meta( $type, $object_id, $meta_key, $meta_value ) {
		$slashed_key = function_exists( 'wp_slash' ) ? wp_slash( (string) $meta_key ) : (string) $meta_key;
		$slashed_val = function_exists( 'wp_slash' ) ? wp_slash( $meta_value ) : $meta_value;
		if ( 'user' === $type && function_exists( 'update_user_meta' ) ) {
			return update_user_meta( (int) $object_id, $slashed_key, $slashed_val );
		}
		if ( 'term' === $type && function_exists( 'update_term_meta' ) ) {
			return update_term_meta( (int) $object_id, $slashed_key, $slashed_val );
		}
		if ( function_exists( 'update_post_meta' ) ) {
			return update_post_meta( (int) $object_id, $slashed_key, $slashed_val );
		}
		return false;
	}

	/**
	 * Protect a server directory (tmp or inbox) against direct public HTTP downloads (Apache, IIS, directory listing).
	 */
	public static function protect_directory( $dir ) {
		$dir = rtrim( self::normalize_path( (string) $dir ), '/' );
		if ( '' === $dir ) {
			return;
		}
		if ( ! is_dir( $dir ) && function_exists( 'wp_mkdir_p' ) ) {
			wp_mkdir_p( $dir );
		}
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$ht = $dir . '/.htaccess';
		if ( ! file_exists( $ht ) ) {
			@file_put_contents(
				$ht,
				"Options -Indexes\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n"
			);
		}
		$wc = $dir . '/web.config';
		if ( ! file_exists( $wc ) ) {
			@file_put_contents(
				$wc,
				'<?xml version="1.0" encoding="UTF-8"?>' . "\n" . '<configuration><system.webServer><security><authorization><remove users="*" roles="" verbs="" /><add accessType="Deny" users="*" /></authorization></security></system.webServer></configuration>' . "\n"
			);
		}
		$idx = $dir . '/index.php';
		if ( ! file_exists( $idx ) ) {
			@file_put_contents( $idx, "<?php\n// Silence is golden.\n" );
		}
	}
}
