<?php
/**
 * Meta Whitelist & Bloat Filter (v5.0.1):
 * Supports dynamic Custom Whitelist Meta Keys for Users, Products, Posts, Orders, Terms,
 * and Auto-Safe / Explicit Metadata Filtering for Custom Post Types (CPTs).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Meta_Filter {

	const ALLOWED_PRODUCT_META = array(
		'_sku', '_regular_price', '_sale_price', '_price',
		'_sale_price_dates_from', '_sale_price_dates_to',
		'_tax_status', '_tax_class', '_manage_stock', '_stock',
		'_stock_status', '_backorders', '_low_stock_amount',
		'_sold_individually', '_weight', '_length', '_width', '_height',
		'_upsell_ids', '_crosssell_ids', '_purchase_note',
		'_default_attributes', '_virtual', '_downloadable',
		'_download_limit', '_download_expiry', '_downloadable_files',
		'_product_attributes', '_product_image_gallery', '_thumbnail_id',
		'_wc_average_rating', '_wc_rating_count', '_wc_review_count', 'total_sales',
		'_children', '_product_url', '_button_text', '_variation_description', '_global_unique_id',
	);

	const ALLOWED_USER_META = array(
		'first_name', 'last_name', 'nickname', 'description',
		'billing_first_name', 'billing_last_name', 'billing_company',
		'billing_address_1', 'billing_address_2', 'billing_city',
		'billing_postcode', 'billing_country', 'billing_state',
		'billing_email', 'billing_phone',
		'shipping_first_name', 'shipping_last_name', 'shipping_company',
		'shipping_address_1', 'shipping_address_2', 'shipping_city',
		'shipping_postcode', 'shipping_country', 'shipping_state',
		'shipping_phone', 'paying_customer',
		'digits_phone', 'digits_phone_no', 'mobile',
	);

	const ALLOWED_WALLET_USER_META = array(
		'_current_woo_wallet_balance',
		'_yith_funds',
		'_wallet_balance',
		'wallet_balance',
	);

	const ALLOWED_ORDER_META = array(
		'_transaction_id', 'Authority', '_authority', 'authority',
		'RefID', '_ref_id', 'ref_id', 'SaleReferenceId', 'SaleOrderId',
		'CardHash', 'CardNumber', 'RRN', 'TraceNo', 'ResCode',
		'bank_ref_id', 'gateway_transaction_id', '_payment_tokens',
		'_tracking_number', '_wc_shipment_tracking_items',
		'_post_tracking_code', '_tipax_tracking_code', '_chapar_tracking_code',
		'_mahex_tracking_code', '_shipping_tracking_code', 'tracking_code', 'post_barcode',
		'_via_wallet_payment', '_wallet_partial_payment_amount', '_woo_wallet_purchase_cashback_amount',
		'_persian_post_barcode', '_tapin_barcode', '_podro_tracking_code',
	);

	const ALLOWED_ORDER_META_PREFIXES = array(
		'zarinpal_', '_zarinpal_', 'mellat_', '_mellat_', 'saman_', '_saman_',
		'pasargad_', '_pasargad_', 'parsian_', '_parsian_', 'zibal_', '_zibal_',
		'idpay_', '_idpay_', 'payping_', '_payping_', 'nextpay_', '_nextpay_',
		'bitpay_', '_bitpay_', 'snapppay_', '_snapppay_', 'digipay_', '_digipay_',
		'tara_', '_tara_', '_stripe_', '_paypal_',
		'_pws_', 'persian_woocommerce_shipping_', '_wc_shipment_tracking_', '_woo_wallet_',
		'_sep_', 'sep_', 'behpardakht_', '_behpardakht_', 'sadad_', '_sadad_', 'novin_', 'payir_', 'vandar_', 'sizpay_', 'asanpardakht_',
	);

	const ALLOWED_SEO_META = array(
		'_yoast_wpseo_title', '_yoast_wpseo_desc', '_yoast_wpseo_metadesc', '_yoast_wpseo_focuskw', '_yoast_wpseo_canonical',
		'_yoast_wpseo_opengraph-title', '_yoast_wpseo_opengraph-description', '_yoast_wpseo_opengraph-image',
		'_yoast_wpseo_meta-robots-noindex', '_yoast_wpseo_meta-robots-nofollow',
		'_yoast_wpseo_primary_product_cat', '_yoast_wpseo_primary_category',
		'rank_math_title', 'rank_math_description', 'rank_math_focus_keyword', 'rank_math_canonical_url',
		'rank_math_robots', 'rank_math_facebook_title', 'rank_math_facebook_description', 'rank_math_facebook_image',
		'rank_math_primary_product_cat', 'rank_math_primary_category', 'rank_math_seo_score',
		'_seopress_titles_title', '_seopress_titles_desc', '_seopress_analysis_target_kw', '_seopress_robots_canonical',
		'_aioseo_title', '_aioseo_description', '_aioseo_canonical_url',
	);

	const BLOCKED_PREFIXES = array(
		'_elementor_', '_wpb_', '_vc_', '_edit_lock', '_edit_last',
		'session_tokens', '_oembed_', '_transient_',
		'_woocommerce_persistent_cart_', 'wp_user-settings', '_wp_session_',
		'two_factor_', 'itsec_', 'wordfence_', 'wfls_', '_application_passwords',
		'wp_capabilities', 'wp_user_level',
	);

	public static function parse_custom_keys( $input ) {
		if ( is_array( $input ) ) {
			$raw = $input;
		} else {
			$raw = preg_split( '/[\r\n,]+/', (string) $input );
		}
		$out = array();
		foreach ( (array) $raw as $k ) {
			$clean = trim( (string) preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $k ) );
			if ( '' !== $clean && ! self::is_blocked_key( $clean ) ) {
				$out[] = $clean;
			}
		}
		return array_values( array_unique( $out ) );
	}

	public static function is_blocked_key( $key ) {
		$key = (string) $key;
		foreach ( self::BLOCKED_PREFIXES as $prefix ) {
			if ( strpos( $key, $prefix ) === 0 ) {
				return true;
			}
		}
		// Block dynamic $wpdb->prefix & Multisite role/privilege keys (e.g. ese_capabilities, wp_2_capabilities)
		if ( preg_match( '/^[a-z0-9_]+_(capabilities|user_level|autosave_draft_ids|dashboard_quick_press_last_post_id|user-settings|user-settings-time)$/i', $key ) ) {
			return true;
		}
		return false;
	}

	private static function unwrap( $val, $is_raw_wp_meta = true ) {
		if ( ! $is_raw_wp_meta ) {
			return $val;
		}
		// Unwrap raw get_*_meta($id) scalar rows (including duplicate multi-row entries -> $val[0]),
		// while preserving nested array/object rows (e.g. _wc_shipment_tracking_items).
		if ( is_array( $val ) && array_key_exists( 0, $val ) && ! is_array( $val[0] ) && ! is_object( $val[0] ) ) {
			$all_scalar = true;
			foreach ( $val as $k => $item ) {
				if ( ! is_int( $k ) || is_array( $item ) || is_object( $item ) ) {
					$all_scalar = false;
					break;
				}
			}
			if ( $all_scalar ) {
				return $val[0];
			}
		}
		return $val;
	}

	public static function filter_product_meta( $raw_meta, $include_seo = false, $extra_keys = array() ) {
		$extra = self::parse_custom_keys( $extra_keys );
		$clean = array();
		foreach ( (array) $raw_meta as $key => $val ) {
			if ( self::is_blocked_key( $key ) ) {
				continue;
			}
			$is_variation_attr = ( strpos( $key, 'attribute_' ) === 0 );
			$is_allowed        = in_array( $key, self::ALLOWED_PRODUCT_META, true ) || in_array( $key, $extra, true );
			$is_seo            = $include_seo && in_array( $key, self::ALLOWED_SEO_META, true );
			if ( $is_allowed || $is_variation_attr || $is_seo ) {
				$clean[ $key ] = self::unwrap( $val, true );
			}
		}
		return $clean;
	}

	public static function filter_user_meta( $raw_meta, $extra_keys = array(), $include_wallet = true, $is_raw_wp_meta = true ) {
		$extra = self::parse_custom_keys( $extra_keys );
		$clean = array();
		foreach ( (array) $raw_meta as $key => $val ) {
			if ( self::is_blocked_key( $key ) ) {
				continue;
			}
			$is_wallet  = $include_wallet && in_array( $key, self::ALLOWED_WALLET_USER_META, true );
			$is_allowed = in_array( $key, self::ALLOWED_USER_META, true ) || in_array( $key, $extra, true );
			if ( $is_allowed || $is_wallet ) {
				$clean[ $key ] = self::unwrap( $val, $is_raw_wp_meta );
			}
		}
		return $clean;
	}

	public static function filter_order_meta( $raw_meta, $extra_keys = array(), $is_raw_wp_meta = true ) {
		$extra = self::parse_custom_keys( $extra_keys );
		$clean = array();
		foreach ( (array) $raw_meta as $key => $val ) {
			$key = (string) $key;
			if ( self::is_blocked_key( $key ) ) {
				continue;
			}
			$matched = in_array( $key, self::ALLOWED_ORDER_META, true ) || in_array( $key, $extra, true );
			if ( ! $matched ) {
				foreach ( self::ALLOWED_ORDER_META_PREFIXES as $prefix ) {
					if ( stripos( $key, $prefix ) === 0 ) {
						$matched = true;
						break;
					}
				}
			}
			if ( $matched ) {
				$clean[ $key ] = self::unwrap( $val, $is_raw_wp_meta );
			}
		}
		return $clean;
	}

	/**
	 * Filter custom post meta keys selected in the Accordion Meta Scanner.
	 */
	public static function filter_post_meta( $raw_meta, $extra_keys = array() ) {
		$extra = self::parse_custom_keys( $extra_keys );
		if ( empty( $extra ) ) {
			return array();
		}
		$clean = array();
		foreach ( (array) $raw_meta as $key => $val ) {
			if ( ! self::is_blocked_key( $key ) && in_array( $key, $extra, true ) ) {
				$clean[ $key ] = self::unwrap( $val, true );
			}
		}
		return $clean;
	}

	/**
	 * Filter metadata for Custom Post Types (CPTs).
	 * When $auto_all_safe is true (default smart mode), automatically preserves all non-bloat,
	 * non-internal custom fields (ACF, MetaBox, JetEngine, custom theme fields).
	 * When $auto_all_safe is false (advanced custom meta toggle ON), keeps only explicitly selected keys.
	 */
	public static function filter_cpt_meta( $raw_meta, $extra_keys = array(), $auto_all_safe = false ) {
		$extra = self::parse_custom_keys( $extra_keys );
		$clean = array();
		foreach ( (array) $raw_meta as $key => $val ) {
			$key = (string) $key;
			if ( '' === $key || '_thumbnail_id' === $key || self::is_blocked_key( $key ) ) {
				continue;
			}
			if ( in_array( $key, self::ALLOWED_SEO_META, true ) ) {
				continue;
			}
			if ( class_exists( 'SM_Meta_Scanner' ) && SM_Meta_Scanner::is_ignored_key( $key ) ) {
				continue;
			}
			if ( $auto_all_safe || in_array( $key, $extra, true ) ) {
				$clean[ $key ] = self::unwrap( $val, true );
			}
		}
		return $clean;
	}

	/**
	 * Filter custom taxonomy/term meta keys selected in the Accordion Meta Scanner,
	 * or auto-safe term meta for CPT custom taxonomies.
	 */
	public static function filter_term_meta( $raw_meta, $extra_keys = array(), $auto_all_safe = false ) {
		$extra = self::parse_custom_keys( $extra_keys );
		if ( ! $auto_all_safe && empty( $extra ) ) {
			return array();
		}
		$clean = array();
		foreach ( (array) $raw_meta as $key => $val ) {
			$key = (string) $key;
			if ( '' === $key || 'thumbnail_id' === $key || self::is_blocked_key( $key ) ) {
				continue;
			}
			if ( class_exists( 'SM_Meta_Scanner' ) && SM_Meta_Scanner::is_ignored_key( $key ) ) {
				continue;
			}
			if ( $auto_all_safe || in_array( $key, $extra, true ) ) {
				$clean[ $key ] = self::unwrap( $val, true );
			}
		}
		return $clean;
	}

	public static function filter_seo_meta( $raw_meta, $enabled = true ) {
		if ( ! $enabled ) {
			return array();
		}
		$clean = array();
		foreach ( (array) $raw_meta as $key => $val ) {
			if ( in_array( $key, self::ALLOWED_SEO_META, true ) ) {
				$clean[ $key ] = self::unwrap( $val, true );
			}
		}
		return $clean;
	}
}
