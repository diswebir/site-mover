<?php
/**
 * Automatic Database Meta-Key & Custom Post Type (CPT) Scanner (v7.0.0).
 * Discovers all non-builtin Custom Post Types along with their custom taxonomies and counts,
 * and scans live WordPress & WooCommerce tables (usermeta, postmeta per post type,
 * HPOS wc_orders_meta + legacy shop_order postmeta, and termmeta per taxonomy)
 * to discover custom meta keys with occurrence counts, excluding bloat & classifying core keys.
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Meta_Scanner {

	/**
	 * Built-in, WooCommerce-managed, and internal/page-builder post types excluded from generic CPT migration.
	 */
	const EXCLUDED_CPTS = array(
		'post', 'page', 'attachment', 'revision', 'nav_menu_item', 'custom_css',
		'customize_changeset', 'oembed_cache', 'user_request', 'wp_block',
		'wp_template', 'wp_template_part', 'wp_global_styles', 'wp_navigation',
		'wp_font_family', 'wp_font_face',
		'product', 'product_variation', 'shop_order', 'shop_order_refund',
		'shop_order_placehold', 'shop_coupon', 'shop_webhook',
		'elementor_library', 'e-landing-page', 'e-floating-buttons',
		'acf-field-group', 'acf-field', 'acf-post-type', 'acf-taxonomy',
		'wpcf7_contact_form', 'scheduled-action', 'cookielawinfo',
		'jp_pay_order', 'jp_pay_product', 'flamingo_inbound', 'flamingo_outbound',
	);

	/**
	 * Internal or WC-managed taxonomies excluded from generic CPT taxonomy discovery.
	 */
	const EXCLUDED_CPT_TAXONOMIES = array(
		'post_format', 'product_type', 'product_visibility',
		'elementor_library_type', 'elementor_library_category', 'wp_theme', 'wp_template_part_area',
	);

	/**
	 * Internal WordPress keys that should never be offered as custom migration keys.
	 */
	const INTERNAL_IGNORE_KEYS = array(
		'_wp_page_template',
		'_wp_old_slug',
		'_wp_old_date',
		'_pingme',
		'_encloseme',
		'_wp_trash_meta_status',
		'_wp_trash_meta_time',
		'_wp_desired_post_slug',
		'wp_capabilities',
		'wp_user_level',
		'dismissed_wp_pointers',
		'rich_editing',
		'syntax_highlighting',
		'comment_shortcuts',
		'admin_color',
		'use_ssl',
		'show_admin_bar_front',
		'locale',
		'community-events-location',
		'managenav-menuscolumnshidden',
		'metaboxhidden_dashboard',
		'closedpostboxes_dashboard',
	);

	/**
	 * Check whether a post type slug is eligible for generic CPT migration.
	 */
	public static function is_allowed_cpt( $slug ) {
		$slug = sanitize_key( (string) $slug );
		if ( '' === $slug || in_array( $slug, self::EXCLUDED_CPTS, true ) ) {
			return false;
		}
		if ( strpos( $slug, 'wp_' ) === 0 || strpos( $slug, 'elementor_' ) === 0 || strpos( $slug, 'acf-' ) === 0 ) {
			return false;
		}
		return true;
	}

	/**
	 * Auto-discover all migratable Custom Post Types (CPTs) on the current site,
	 * including their post counts and attached custom taxonomies.
	 *
	 * @return array<int,array>
	 */
	public static function discover_custom_post_types() {
		global $wpdb;
		if ( ! function_exists( 'get_post_types' ) ) {
			return array();
		}

		$all_custom = get_post_types( array( '_builtin' => false ), 'objects' );
		$discovered = array();

		foreach ( (array) $all_custom as $cpt_slug => $cpt_obj ) {
			if ( ! self::is_allowed_cpt( $cpt_slug ) ) {
				continue;
			}
			// Include public CPTs or CPTs with admin UI (covers courses, portfolios, FAQs, branches, doctors, etc.)
			$is_visible = ! empty( $cpt_obj->public ) || ! empty( $cpt_obj->show_ui );
			if ( ! $is_visible ) {
				continue;
			}

			$post_count = 0;
			if ( isset( $wpdb ) && ! empty( $wpdb->posts ) && method_exists( $wpdb, 'get_var' ) ) {
				$post_count = (int) $wpdb->get_var(
					$wpdb->prepare(
						"SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = %s AND post_status IN ('publish','draft','pending','private','future')",
						$cpt_slug
					)
				);
			} elseif ( function_exists( 'wp_count_posts' ) ) {
				$counts = wp_count_posts( $cpt_slug );
				foreach ( array( 'publish', 'draft', 'pending', 'private', 'future' ) as $st ) {
					if ( isset( $counts->$st ) ) {
						$post_count += (int) $counts->$st;
					}
				}
			}

			$tax_list = array();
			if ( function_exists( 'get_object_taxonomies' ) ) {
				$tax_objs = get_object_taxonomies( $cpt_slug, 'objects' );
				foreach ( (array) $tax_objs as $tax_slug => $tax_obj ) {
					if ( in_array( $tax_slug, self::EXCLUDED_CPT_TAXONOMIES, true ) ) {
						continue;
					}
					$term_count = 0;
					if ( function_exists( 'wp_count_terms' ) ) {
						$tc = wp_count_terms( array( 'taxonomy' => $tax_slug, 'hide_empty' => false ) );
						if ( ! is_wp_error( $tc ) ) {
							$term_count = (int) $tc;
						}
					}
					$tax_list[] = array(
						'slug'         => (string) $tax_slug,
						'label'        => ( is_object( $tax_obj ) && isset( $tax_obj->labels->name ) ) ? (string) $tax_obj->labels->name : (string) $tax_slug,
						'hierarchical' => is_object( $tax_obj ) && ! empty( $tax_obj->hierarchical ),
						'term_count'   => $term_count,
					);
				}
			}

			$label = ( is_object( $cpt_obj ) && isset( $cpt_obj->labels->name ) ) ? (string) $cpt_obj->labels->name : (string) $cpt_slug;

			$discovered[] = array(
				'slug'         => (string) $cpt_slug,
				'label'        => $label,
				'hierarchical' => is_object( $cpt_obj ) && ! empty( $cpt_obj->hierarchical ),
				'post_count'   => $post_count,
				'taxonomies'   => $tax_list,
			);
		}

		return function_exists( 'apply_filters' ) ? apply_filters( 'sm_discoverable_custom_post_types', $discovered ) : $discovered;
	}

	/**
	 * Check whether a meta key is internal WP noise or blocked bloat.
	 */
	public static function is_ignored_key( $key ) {
		$key = (string) $key;
		if ( '' === $key || SM_Meta_Filter::is_blocked_key( $key ) ) {
			return true;
		}
		if ( strpos( $key, '_sm_' ) === 0 ) {
			return true;
		}
		if ( in_array( $key, self::INTERNAL_IGNORE_KEYS, true ) || in_array( $key, array( '_product_version', '_wc_attachment_source', '_wp_old_date' ), true ) ) {
			return true;
		}
		if ( preg_match( '/^(closedpostboxes_|metaboxhidden_|meta-box-order_|screen_layout_|manage.+columnshidden|_wp_attachment_|_oembed_|_transient_|_site_transient_)/', $key ) ) {
			return true;
		}
		// SEC-14: Never surface credential/secret/token keys in the custom meta scanner
		if ( preg_match( '/^[a-z0-9_]+_(capabilities|user_level|autosave_draft_ids|user-settings|user-settings-time)$/i', $key ) ) {
			return true;
		}
		if ( preg_match( '/(password|secret_key|private_key|api_secret|access_token|refresh_token|auth_key)/i', $key ) ) {
			return true;
		}
		return false;
	}

	/**
	 * Classify rows from a DB query into clean structured entries for the Accordion UI.
	 */
	private static function format_rows( $rows, $core_keys = array(), $core_prefixes = array() ) {
		$items = array();
		foreach ( (array) $rows as $row ) {
			$key = isset( $row['meta_key'] ) ? (string) $row['meta_key'] : '';
			$cnt = isset( $row['cnt'] ) ? (int) $row['cnt'] : 0;
			if ( self::is_ignored_key( $key ) ) {
				continue;
			}
			$is_core = in_array( $key, $core_keys, true );
			if ( ! $is_core && ! empty( $core_prefixes ) ) {
				foreach ( $core_prefixes as $pref ) {
					if ( stripos( $key, $pref ) === 0 ) {
						$is_core = true;
						break;
					}
				}
			}
			$items[] = array(
				'key'     => $key,
				'count'   => $cnt,
				'is_core' => $is_core,
			);
		}
		return $items;
	}

	/**
	 * Scan all sections (Users, Products, Posts, Orders [HPOS+Legacy], Taxonomies/Terms, and Custom Post Types).
	 *
	 * @param int $limit_per_section Maximum keys returned per section (default 200).
	 * @return array Structured list of accordion sections.
	 */
	public static function scan_all( $limit_per_section = 200 ) {
		global $wpdb;
		$limit    = max( 20, min( 500, (int) $limit_per_section ) );
		$sections = array();

		if ( ! isset( $wpdb ) || ! method_exists( $wpdb, 'get_results' ) ) {
			return $sections;
		}

		// 1. Users (usermeta)
		if ( ! empty( $wpdb->usermeta ) ) {
			$rows       = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT meta_key, COUNT(*) AS cnt FROM {$wpdb->usermeta} GROUP BY meta_key ORDER BY cnt DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
			$user_core  = array_merge( SM_Meta_Filter::ALLOWED_USER_META, SM_Meta_Filter::ALLOWED_WALLET_USER_META );
			$sections[] = array(
				'id'         => 'user',
				'field_name' => 'custom_user_meta[]',
				'title'      => 'متادیتای کاربران و مشتریان (Users)',
				'items'      => self::format_rows( $rows, $user_core ),
			);
		}

		// 2. Products & Variations (postmeta)
		if ( ! empty( $wpdb->postmeta ) && ! empty( $wpdb->posts ) ) {
			$rows       = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT pm.meta_key, COUNT(*) AS cnt FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.post_type IN ('product','product_variation') GROUP BY pm.meta_key ORDER BY cnt DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
			$prod_core  = array_merge( SM_Meta_Filter::ALLOWED_PRODUCT_META, SM_Meta_Filter::ALLOWED_SEO_META );
			$sections[] = array(
				'id'         => 'product',
				'field_name' => 'custom_product_meta[]',
				'title'      => 'متادیتای محصولات و متغیرها (Products & Variations)',
				'items'      => self::format_rows( $rows, $prod_core, array( 'attribute_' ) ),
			);

			// 3. Articles / Posts (postmeta)
			$post_rows  = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT pm.meta_key, COUNT(*) AS cnt FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.post_type = 'post' GROUP BY pm.meta_key ORDER BY cnt DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
			$sections[] = array(
				'id'         => 'post',
				'field_name' => 'custom_post_meta[]',
				'title'      => 'متادیتای مقالات و نوشته‌ها (Posts)',
				'items'      => self::format_rows( $post_rows, array_merge( array( '_thumbnail_id' ), SM_Meta_Filter::ALLOWED_SEO_META ) ),
			);

			// 3b. Pages (postmeta) — WP-14
			$page_rows  = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT pm.meta_key, COUNT(*) AS cnt FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.post_type = 'page' GROUP BY pm.meta_key ORDER BY cnt DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
			$sections[] = array(
				'id'         => 'page',
				'field_name' => 'custom_post_meta[]',
				'title'      => 'متادیتای برگه‌ها (Pages)',
				'items'      => self::format_rows( $page_rows, array_merge( array( '_thumbnail_id', '_wp_page_template' ), SM_Meta_Filter::ALLOWED_SEO_META ) ),
			);
		}

		// 4. Orders (HPOS wc_orders_meta + Legacy shop_order postmeta)
		$order_rows_merged = array();
		$hpos_table        = $wpdb->prefix . 'wc_orders_meta';
		$hpos_like         = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( $hpos_table ) : $hpos_table;
		if ( method_exists( $wpdb, 'get_var' ) && $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $hpos_like ) ) === $hpos_table ) {
			$hpos_rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT meta_key, COUNT(*) AS cnt FROM {$hpos_table} GROUP BY meta_key ORDER BY cnt DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
			foreach ( (array) $hpos_rows as $hr ) {
				$order_rows_merged[ $hr['meta_key'] ] = (int) $hr['cnt'];
			}
		}
		if ( ! empty( $wpdb->postmeta ) && ! empty( $wpdb->posts ) ) {
			$leg_rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT pm.meta_key, COUNT(*) AS cnt FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.post_type = 'shop_order' GROUP BY pm.meta_key ORDER BY cnt DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
			foreach ( (array) $leg_rows as $lr ) {
				$k = $lr['meta_key'];
				$order_rows_merged[ $k ] = max( isset( $order_rows_merged[ $k ] ) ? $order_rows_merged[ $k ] : 0, (int) $lr['cnt'] );
			}
		}
		arsort( $order_rows_merged );
		$order_rows_list = array();
		foreach ( $order_rows_merged as $mk => $mc ) {
			$order_rows_list[] = array( 'meta_key' => $mk, 'cnt' => $mc );
		}
		$sections[] = array(
			'id'         => 'order',
			'field_name' => 'custom_order_meta[]',
			'title'      => 'متادیتای سفارش‌ها و درگاه پرداخت (Orders — HPOS & Legacy)',
			'items'      => self::format_rows( $order_rows_list, SM_Meta_Filter::ALLOWED_ORDER_META, SM_Meta_Filter::ALLOWED_ORDER_META_PREFIXES ),
		);

		// 5. Taxonomies / Categories (termmeta grouped across all taxonomies including CPT custom taxonomies)
		if ( ! empty( $wpdb->termmeta ) && ! empty( $wpdb->term_taxonomy ) ) {
			$tax_rows   = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT tm.meta_key, COUNT(*) AS cnt FROM {$wpdb->termmeta} tm INNER JOIN {$wpdb->term_taxonomy} tt ON tt.term_id = tm.term_id GROUP BY tm.meta_key ORDER BY cnt DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
			$sections[] = array(
				'id'         => 'term',
				'field_name' => 'custom_term_meta[]',
				'title'      => 'متادیتای دسته‌بندی‌ها، برچسب‌ها، ویژگی‌ها و تاکسونومی‌های سفارشی (Taxonomies & Terms)',
				'items'      => self::format_rows( $tax_rows, array( 'thumbnail_id', 'order', 'display_type' ) ),
			);
		}

		// 6. Auto-Discovered Custom Post Types (each CPT gets its own dedicated meta accordion synced to its checkbox)
		if ( ! empty( $wpdb->postmeta ) && ! empty( $wpdb->posts ) ) {
			$cpts = self::discover_custom_post_types();
			foreach ( $cpts as $cpt ) {
				$cpt_slug = $cpt['slug'];
				$cpt_rows = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT pm.meta_key, COUNT(*) AS cnt FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.post_type = %s GROUP BY pm.meta_key ORDER BY cnt DESC LIMIT %d",
						$cpt_slug,
						$limit
					),
					ARRAY_A
				);
				$formatted = self::format_rows( $cpt_rows, array_merge( array( '_thumbnail_id' ), SM_Meta_Filter::ALLOWED_SEO_META ) );
				if ( ! empty( $formatted ) ) {
					$sections[] = array(
						'id'         => 'cpt_' . sanitize_key( $cpt_slug ),
						'cpt_slug'   => $cpt_slug,
						'field_name' => 'custom_cpt_meta[' . sanitize_key( $cpt_slug ) . '][]',
						'title'      => sprintf( 'متادیتای پست‌تایپ سفارشی: %s (%s)', $cpt['label'], $cpt_slug ),
						'items'      => $formatted,
					);
				}
			}
		}

		return $sections;
	}
}
