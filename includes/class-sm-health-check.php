<?php
/**
 * Comprehensive Pre-Flight Environment Health Check (v7.0.0).
 * Checks PHP, WP, DB version & charset, ZipArchive, WooCommerce/HPOS, memory/exec/upload limits,
 * free disk space, OpenSSL AES-256-GCM, GD/Imagick, WP-Cron, REST/Permalinks, max_input_vars, and Object Cache.
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Health_Check {

	/**
	 * Convert PHP shorthand size strings (e.g. 256M, 1G, -1) to megabytes.
	 */
	public static function parse_size_mb( $val, $zero_is_unlimited = false ) {
		$val = trim( (string) $val );
		if ( '-1' === $val || '' === $val || ( $zero_is_unlimited && '0' === $val ) ) {
			return -1;
		}
		if ( preg_match( '/^([\d.]+)\s*([gmk])?b?$/i', $val, $m ) ) {
			$num  = (float) $m[1];
			$unit = isset( $m[2] ) ? strtolower( $m[2] ) : '';
			if ( 'g' === $unit ) {
				return $num * 1024;
			}
			if ( 'm' === $unit ) {
				return $num;
			}
			if ( 'k' === $unit ) {
				return $num / 1024;
			}
			return $num / 1048576;
		}
		return ( (float) $val ) / 1048576;
	}

	/**
	 * Run all environment checks before export or import.
	 *
	 * @return array
	 */
	public static function run() {
		global $wpdb, $wp_version;
		$upload       = wp_upload_dir();
		$upload_dir   = isset( $upload['basedir'] ) ? $upload['basedir'] : '';
		$memory_limit = (string) ini_get( 'memory_limit' );
		$mem_mb       = self::parse_size_mb( $memory_limit );
		$max_exec     = (int) ini_get( 'max_execution_time' );
		$upload_max   = (string) ini_get( 'upload_max_filesize' );
		$post_max     = (string) ini_get( 'post_max_size' );
		$upload_mb    = self::parse_size_mb( $upload_max, true );
		$post_mb      = self::parse_size_mb( $post_max, true );

		$free_bytes = ( '' !== $upload_dir && is_dir( $upload_dir ) && function_exists( 'disk_free_space' ) ) ? @disk_free_space( $upload_dir ) : false;
		$free_gb    = false !== $free_bytes ? round( $free_bytes / 1073741824, 2 ) : null;

		$hpos_enabled = class_exists( '\Automattic\WooCommerce\Utilities\OrderUtil' )
			&& method_exists( '\Automattic\WooCommerce\Utilities\OrderUtil', 'custom_orders_table_usage_is_enabled' )
			&& \Automattic\WooCommerce\Utilities\OrderUtil::custom_orders_table_usage_is_enabled();

		$db_ver     = ( isset( $wpdb ) && method_exists( $wpdb, 'db_version' ) ) ? (string) $wpdb->db_version() : 'نامشخص';
		$db_charset = ( isset( $wpdb ) && ! empty( $wpdb->charset ) ) ? (string) $wpdb->charset : 'utf8mb4';
		$has_imagick = extension_loaded( 'imagick' ) && class_exists( 'Imagick' );
		$has_gd      = extension_loaded( 'gd' ) && function_exists( 'gd_info' );
		$img_engine  = $has_imagick && $has_gd ? 'Imagick + GD' : ( $has_imagick ? 'Imagick' : ( $has_gd ? 'GD' : 'غیرفعال' ) );
		$aes_ready   = class_exists( 'SM_Crypto' ) && SM_Crypto::is_available();
		$cron_off    = defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON;
		$permalinks  = function_exists( 'get_option' ) ? (string) get_option( 'permalink_structure', '' ) : '';
		$input_vars  = (int) ini_get( 'max_input_vars' );
		$ext_cache   = function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache();
		$http_ext_blocked = defined( 'WP_HTTP_BLOCK_EXTERNAL' ) && WP_HTTP_BLOCK_EXTERNAL;
		$sync_ready  = function_exists( 'hash_hmac' )
			&& in_array( 'sha256', hash_algos(), true )
			&& function_exists( 'wp_remote_post' )
			&& ( extension_loaded( 'curl' ) || (bool) ini_get( 'allow_url_fopen' ) )
			&& ! $http_ext_blocked;

		return array(
			'php_version'     => array(
				'label'  => 'نسخه PHP (حداقل 7.4)',
				'value'  => PHP_VERSION,
				'passed' => version_compare( PHP_VERSION, '7.4.0', '>=' ),
			),
			'wp_version'      => array(
				'label'  => 'نسخه وردپرس (حداقل 6.0)',
				'value'  => ! empty( $wp_version ) ? (string) $wp_version : 'نامشخص',
				'passed' => empty( $wp_version ) || version_compare( $wp_version, '6.0', '>=' ),
			),
			'db_version'      => array(
				'label'  => 'نسخه و کدگذاری دیتابیس (MySQL / MariaDB)',
				'value'  => $db_ver . ' (' . $db_charset . ')',
				'passed' => ( stripos( $db_charset, 'utf8' ) !== false ),
			),
			'zip_archive'     => array(
				'label'  => 'افزونه ZipArchive',
				'value'  => class_exists( 'ZipArchive' ) ? 'فعال' : 'غیرفعال',
				'passed' => class_exists( 'ZipArchive' ),
			),
			'woocommerce'     => array(
				'label'  => 'ووکامرس و موتور سفارش (HPOS)',
				'value'  => class_exists( 'WooCommerce' ) ? ( $hpos_enabled ? 'فعال (HPOS فعال)' : 'فعال (کلاسیک)' ) : 'غیرفعال',
				'passed' => class_exists( 'WooCommerce' ),
			),
			'image_engine'    => array(
				'label'  => 'موتور پردازش تصویر (Imagick / GD)',
				'value'  => $img_engine,
				'passed' => ( $has_imagick || $has_gd ),
			),
			'openssl_aes_gcm' => array(
				'label'  => 'رمزنگاری بکاپ (OpenSSL AES-256-GCM)',
				'value'  => $aes_ready ? 'فعال و آماده' : 'غیرفعال',
				'passed' => $aes_ready,
			),
			'memory_limit'    => array(
				'label'  => 'حافظه PHP (پیشنهادی حداقل 256M)',
				'value'  => $memory_limit,
				'passed' => ( -1 === $mem_mb || $mem_mb >= 256 ),
			),
			'max_exec_time'   => array(
				'label'  => 'زمان اجرای PHP (max_execution_time)',
				'value'  => $max_exec <= 0 ? 'نامحدود (' . $max_exec . ')' : $max_exec . ' ثانیه',
				'passed' => ( $max_exec <= 0 || $max_exec >= 60 ),
			),
			'max_input_vars'  => array(
				'label'  => 'سقف فیلدهای فرم (max_input_vars)',
				'value'  => $input_vars > 0 ? (string) $input_vars : 'نامشخص',
				'passed' => ( 0 === $input_vars || $input_vars >= 2000 ),
			),
			'upload_limits'   => array(
				'label'  => 'سقف آپلود (upload / post_max)',
				'value'  => $upload_max . ' / ' . $post_max,
				'passed' => ( ( $upload_mb < 0 || $upload_mb >= 32 ) && ( $post_mb < 0 || $post_mb >= 32 ) ),
			),
			'disk_free_space' => array(
				'label'  => 'فضای آزاد دیسک هاست',
				'value'  => null !== $free_gb ? ( $free_gb . ' گیگابایت' ) : 'نامشخص',
				'passed' => ( null === $free_gb || $free_gb >= 0.5 ),
			),
			'upload_writable' => array(
				'label'  => 'دسترسی نوشتن در پوشه Uploads',
				'value'  => ( empty( $upload['error'] ) && '' !== $upload_dir && is_writable( $upload_dir ) ) ? 'قابل نوشتن' : 'غیرقابل نوشتن',
				'passed' => ( empty( $upload['error'] ) && '' !== $upload_dir && is_writable( $upload_dir ) ),
			),
			'rest_permalinks' => array(
				'label'  => 'پیوندهای یکتا و آمادگی REST API',
				'value'  => '' !== $permalinks ? 'پیوندهای زیبا فعال' : 'ساده (پیشنهاد: پیوند زیبا)',
				'passed' => '' !== $permalinks || ! function_exists( 'get_option' ),
			),
			'wp_cron'         => array(
				'label'  => 'زمان‌بندی خودکار (WP-Cron)',
				'value'  => $cron_off ? 'غیرفعال (DISABLE_WP_CRON)' : 'فعال',
				'passed' => ! $cron_off,
			),
			'object_cache'    => array(
				'label'  => 'کش اشیا (Object Cache / Redis)',
				'value'  => $ext_cache ? 'کش خارجی فعال (سریع)' : 'پیش‌فرض دیتابیس',
				'passed' => true,
			),
			'live_sync_crypto' => array(
				'label'  => 'آمادگی اتصال زنده (HMAC-SHA256 / cURL)',
				'value'  => $http_ext_blocked ? 'مسدود (WP_HTTP_BLOCK_EXTERNAL)' : ( $sync_ready ? 'فعال و آماده' : 'ناقص' ),
				'passed' => $sync_ready,
			),
		);
	}
}
