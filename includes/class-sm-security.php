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

	const BLOCKED_EXTENSIONS = array(
		'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar',
		'pht', 'shtml', 'htpasswd', 'ini',
		'sh', 'bash', 'exe', 'bat', 'cmd', 'com', 'cgi', 'pl', 'py', 'jsp', 'asp', 'aspx', 'htaccess',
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
		// Reject serialized objects/enums explicitly before unserializing
		if ( preg_match( '/(^|[;{])(O|C|E):\d+:/', $trimmed ) ) {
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

	private static function contains_php_object( $val ) {
		if ( is_object( $val ) ) {
			return true;
		}
		if ( is_array( $val ) ) {
			foreach ( $val as $item ) {
				if ( self::contains_php_object( $item ) ) {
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
		$clean = array();
		foreach ( (array) $roles as $role ) {
			$slug = sanitize_key( $role );
			if ( '' === $slug ) {
				continue;
			}
			if ( ! $allow_privileged && in_array( $slug, self::FORBIDDEN_DEFAULT_ROLES, true ) ) {
				continue;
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
		}
		if ( substr( $path, -1 ) === '/' ) {
			return true;
		}
		$basename = basename( $path );
		$ext      = strtolower( pathinfo( $basename, PATHINFO_EXTENSION ) );
		if ( '' !== $ext && in_array( $ext, self::BLOCKED_EXTENSIONS, true ) ) {
			return false;
		}
		if ( preg_match( '/\.(php\d*|phtml|phar|pht)\./i', $basename ) ) {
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
		$removed = 0;
		$now     = time();
		foreach ( (array) glob( $root . '/*', GLOB_ONLYDIR ) as $sub ) {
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
	 * cloud metadata, CGNAT 100.64.0.0/10, IPv4-mapped IPv6, and reserved ranges).
	 */
	public static function is_public_ip( $ip ) {
		$ip = trim( (string) $ip, " \t\n\r\0\x0B[]" );
		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		// Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
		$packed = @inet_pton( $ip );
		if ( false !== $packed && 16 === strlen( $packed ) ) {
			if ( substr( $packed, 0, 12 ) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" ) {
				$mapped_v4 = @inet_ntop( substr( $packed, 12, 4 ) );
				return false !== $mapped_v4 && self::is_public_ip( $mapped_v4 );
			}
		}
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}
		// Explicitly block Carrier-Grade NAT 100.64.0.0/10 (RFC 6598) and 0.0.0.0/8
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$long = ip2long( $ip );
			if ( false === $long ) {
				return false;
			}
			$u = (int) sprintf( '%u', $long );
			// 100.64.0.0 - 100.127.255.255
			if ( $u >= 1681915904 && $u <= 1686110207 ) {
				return false;
			}
			// 0.0.0.0 - 0.255.255.255
			if ( $u <= 16777215 ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Anti-SSRF validator: allows only public http/https URLs on standard web ports
	 * (blocks localhost, RFC1918, CGNAT, link-local, IPv6 AAAA private records, shorthand IPs & non-web ports).
	 */
	public static function is_safe_remote_url( $url ) {
		$url    = trim( (string) $url );
		$parts  = @parse_url( $url );
		if ( ! is_array( $parts ) ) {
			return false;
		}
		$scheme = isset( $parts['scheme'] ) ? strtolower( (string) $parts['scheme'] ) : '';
		$host   = isset( $parts['host'] ) ? strtolower( trim( (string) $parts['host'], '[]' ) ) : '';
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || '' === $host ) {
			return false;
		}
		// Block non-standard internal service ports (e.g. Redis 6379, MySQL 3306, SSH 22)
		if ( isset( $parts['port'] ) ) {
			$port = (int) $parts['port'];
			if ( ! in_array( $port, array( 80, 443, 8080, 8443 ), true ) ) {
				return false;
			}
		}
		if ( in_array( $host, array( 'localhost', 'localhost.localdomain', '127.0.0.1', '::1', '0.0.0.0', '::', 'metadata.google.internal' ), true )
			|| substr( $host, -6 ) === '.local'
			|| substr( $host, -9 ) === '.internal'
			|| substr( $host, -10 ) === '.localhost' ) {
			return false;
		}
		// Reject decimal/octal/hex/shorthand numeric IP obfuscation (e.g. 2130706433, 0177.0.0.1, 0x7f000001, 127.1, 10.0.1)
		if ( ctype_digit( $host ) || preg_match( '/^0x[0-9a-f]+$/i', $host ) || preg_match( '/^(?:0[0-7]+|0x[0-9a-f]+|\d+)(?:\.(?:0[0-7]+|0x[0-9a-f]+|\d+)){1,2}$/i', $host ) || preg_match( '/(?:^|\.)0[0-7]+(?:\.|$)/', $host ) ) {
			return false;
		}
		// Direct IP check (IPv4 & IPv6 including IPv4-mapped & CGNAT)
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return self::is_public_ip( $host );
		}
		// Resolve IPv4 A records & IPv6 AAAA records to block internal-pointing DNS domains
		if ( function_exists( 'gethostbynamel' ) ) {
			$ips = @gethostbynamel( $host );
			if ( is_array( $ips ) ) {
				foreach ( $ips as $ip ) {
					if ( ! self::is_public_ip( $ip ) ) {
						return false;
					}
				}
			}
		}
		if ( function_exists( 'dns_get_record' ) && defined( 'DNS_AAAA' ) ) {
			$aaaa = @dns_get_record( $host, DNS_AAAA );
			if ( is_array( $aaaa ) ) {
				foreach ( $aaaa as $rec ) {
					if ( ! empty( $rec['ipv6'] ) && ! self::is_public_ip( $rec['ipv6'] ) ) {
						return false;
					}
				}
			}
		}
		return true;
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
