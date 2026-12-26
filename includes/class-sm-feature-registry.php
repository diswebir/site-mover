<?php
/**
 * Centralized Feature Registry (v7.0.0).
 * Single source of truth for all granular toggleable Export & Import capabilities,
 * including auto-discovered Custom Post Types (CPTs), their custom taxonomies, and metadata.
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Feature_Registry {

	/**
	 * Return all toggleable features with labels, groups, defaults, and export/import scope.
	 *
	 * @return array<string,array>
	 */
	public static function get_features() {
		$t = function ( $text ) {
			return function_exists( '__' ) ? __( $text, 'site-mover' ) : $text;
		};

		$features = array(
			'users'                 => array(
				'label'       => $t( 'کاربران و مشتریان (با فیلتر نقش کاربری)' ),
				'group'       => 'users',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'users',
			),
			'hashed_passwords'      => array(
				'label'       => $t( 'حفظ رمزهای عبور هش‌شده مشتریان (ورود بدون ریست رمز)' ),
				'group'       => 'users',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'wallet'                => array(
				'label'       => $t( 'موجودی کیف‌پول و دفترکل تراکنش‌های مشتریان' ),
				'group'       => 'users',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'wallet',
			),
			'products'              => array(
				'label'       => $t( 'محصولات ووکامرس، متغیرها، SKU و محصولات مرتبط' ),
				'group'       => 'catalog',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'products',
			),
			'taxonomies'            => array(
				'label'       => $t( 'دسته‌بندی‌ها، برچسب‌ها و ویژگی‌های سراسری (pa_*)' ),
				'group'       => 'catalog',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'taxonomies',
			),
			'posts'                 => array(
				'label'       => $t( 'مقالات (نوشته‌ها) همراه با دسته‌بندی و برچسب' ),
				'group'       => 'content',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'posts',
			),
			'pages'                 => array(
				'label'       => $t( 'برگه‌ها (Pages) با ساختار والد/فرزند و قالب برگه' ),
				'group'       => 'content',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'pages',
			),
			'post_comments'         => array(
				'label'       => $t( 'دیدگاه‌های مقالات و پاسخ‌های تودرتو' ),
				'group'       => 'content',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'post_comments',
			),
			'custom_post_types'     => array(
				'label'       => $t( 'پست‌تایپ‌های سفارشی (CPT)، تاکسونومی‌ها و متادیتای اختصاصی آن‌ها' ),
				'group'       => 'content',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'custom_posts',
			),
			'nav_menus'             => array(
				'label'       => $t( 'فهرست‌های ناوبری (Navigation Menus) و جایگاه منوها با بازنگاشت خودکار ID' ),
				'group'       => 'content',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'nav_menus',
			),
			'original_media'        => array(
				'label'       => $t( 'رسانه‌های فقط اصلی (حذف کامل سایزهای برش‌خورده و scaled)' ),
				'group'       => 'content',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'media',
			),
			'orders'                => array(
				'label'       => $t( 'سفارش‌ها، شماره سفارش اصلی و آمار خرید مشتریان' ),
				'group'       => 'orders',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'orders',
			),
			'guest_orders'          => array(
				'label'       => $t( 'سفارش‌های مشتریان مهمان (Guest Orders)' ),
				'group'       => 'orders',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'gateway_tracking_meta' => array(
				'label'       => $t( 'کد رهگیری درگاه پرداخت (Authority/RefID) و کد مرسوله پستی' ),
				'group'       => 'orders',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'order_notes'           => array(
				'label'       => $t( 'یادداشت‌های سفارش (wp_comments از نوع order_note)' ),
				'group'       => 'orders',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'refunds'               => array(
				'label'       => $t( 'بازپرداخت‌ها و مبالغ مستردشده سفارش‌ها (Refunds)' ),
				'group'       => 'orders',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'reviews'               => array(
				'label'       => $t( 'دیدگاه‌ها و امتیاز ستاره‌ای محصولات' ),
				'group'       => 'extras',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'reviews',
			),
			'coupons'               => array(
				'label'       => $t( 'کوپن‌های فعال به همراه سابقه مصرف هر کاربر (_used_by)' ),
				'group'       => 'extras',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => 'coupons',
			),
			'seo_meta'              => array(
				'label'       => $t( 'پل متادیتای سئو (Yoast SEO / Rank Math)' ),
				'group'       => 'extras',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'remap_urls'            => array(
				'label'       => $t( 'بازنویسی هوشمند لینک‌های داخلی و تصاویر محتوا به دامنه جدید' ),
				'group'       => 'system',
				'export'      => false,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'protect_stock'         => array(
				'label'       => $t( 'محافظت موجودی انبار (جلوگیری از کسر مجدد موجودی بابت سفارش‌های قدیمی)' ),
				'group'       => 'system',
				'export'      => false,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'sync_wc_stats'         => array(
				'label'       => $t( 'همگام‌سازی شمارنده دسته‌ها، جداول تحلیلی ووکامرس و پیوندهای یکتا' ),
				'group'       => 'system',
				'export'      => false,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'site_settings'         => array(
				'label'       => $t( 'تنظیمات تمیز وردپرس و ووکامرس (برگه اصلی، واحد پول، صفحات فروشگاه — بدون دست‌کاری دامنه)' ),
				'group'       => 'system',
				'export'      => true,
				'import'      => true,
				'default'     => false,
				'count_key'   => 'site_settings',
			),
			'redirect_map'          => array(
				'label'       => $t( 'تولید خودکار نقشه ریدایرکت ۳۰۱ سئو (Redirection / Rank Math / .htaccess / Nginx)' ),
				'group'       => 'system',
				'export'      => false,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
			'audit_verification'    => array(
				'label'       => $t( 'اجرای ممیزی و تست جامع کاربران و یکپارچگی ارتباطی' ),
				'group'       => 'system',
				'export'      => true,
				'import'      => true,
				'default'     => true,
				'count_key'   => '',
			),
		);

		return function_exists( 'apply_filters' ) ? apply_filters( 'sm_registered_features', $features ) : $features;
	}

	/**
	 * Normalize a submitted feature checklist into a clean boolean map.
	 *
	 * @param array|null $submitted Selected feature keys (or associative bool map).
	 * @param string     $scope     'export' or 'import'.
	 * @return array<string,bool>
	 */
	public static function normalize_selection( $submitted, $scope = 'export' ) {
		$scope = in_array( $scope, array( 'export', 'import' ), true ) ? $scope : 'export';
		$all   = self::get_features();
		$out   = array();

		// If caller passed null (e.g. CLI or programmatic default), use default values.
		if ( null === $submitted ) {
			foreach ( $all as $key => $meta ) {
				if ( ! empty( $meta[ $scope ] ) ) {
					$out[ $key ] = ! empty( $meta['default'] );
				}
			}
			return $out;
		}

		$arr     = (array) $submitted;
		$is_list = empty( array_filter( array_keys( $arr ), 'is_string' ) );
		foreach ( $all as $key => $meta ) {
			if ( empty( $meta[ $scope ] ) ) {
				continue;
			}
			if ( $is_list ) {
				$out[ $key ] = in_array( $key, $arr, true );
			} else {
				$out[ $key ] = ! empty( $arr[ $key ] );
			}
		}

		return $out;
	}
}
