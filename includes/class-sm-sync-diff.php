<?php
/**
 * Live Two-Site Content Diff & Reconciliation Engine (v7.0.0).
 * Generates deterministic, domain-agnostic SHA-256 fingerprints for Products, Posts, Pages,
 * Custom Post Types, Taxonomies, Coupons, Reviews, Non-Admin Users, and WooCommerce Orders
 * on both Source & Destination, then computes exact per-item status:
 *   - 'synced'   (exists on destination & fingerprint matches)
 *   - 'outdated' (exists on destination, but price/stock/title/content/status/tax/seo/meta changed)
 *   - 'missing'  (exists on source, missing on destination)
 *   - 'orphan'   (exists on destination, missing on source)
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Sync_Diff {

	const EXCLUDED_SYNC_TAXONOMIES = array(
		'nav_menu',
		'link_category',
		'post_format',
		'wp_theme',
		'wp_template_part_area',
		'wp_pattern_category',
		'product_type',
		'product_visibility',
		'elementor_library_type',
		'elementor_library_category',
		'elementor_font_type',
		'wpcode_type',
		'wpcode_location',
		'wpcode_tags',
		'action-group',
		'translation_priority',
	);

	/**
	 * Discover all syncable taxonomies (WooCommerce categories/tags/brands/attributes, WP categories/tags, and CPT taxonomies).
	 *
	 * @return array<int,array{slug:string,label:string,hierarchical:bool,object_types:array}>
	 */
	public static function discover_syncable_taxonomies() {
		if ( ! function_exists( 'get_taxonomies' ) ) {
			return array();
		}
		$excluded = array_unique( array_merge( self::EXCLUDED_SYNC_TAXONOMIES, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES ) );
		$taxes    = get_taxonomies( array(), 'objects' );
		$list     = array();
		foreach ( (array) $taxes as $slug => $obj ) {
			$slug = sanitize_key( (string) $slug );
			if ( '' === $slug || in_array( $slug, $excluded, true ) ) {
				continue;
			}
			if ( ! is_object( $obj ) ) {
				continue;
			}
			$is_pa = ( strpos( $slug, 'pa_' ) === 0 );
			if ( empty( $obj->public ) && empty( $obj->show_ui ) && ! $is_pa ) {
				continue;
			}
			$label = ( isset( $obj->labels ) && ! empty( $obj->labels->name ) ) ? (string) $obj->labels->name : $slug;
			$list[ $slug ] = array(
				'slug'         => $slug,
				'label'        => $label,
				'hierarchical' => ! empty( $obj->hierarchical ),
				'object_types' => isset( $obj->object_type ) ? array_values( (array) $obj->object_type ) : array(),
			);
		}
		return array_values( $list );
	}

	/**
	 * Normalize an image basename for deterministic diffing.
	 * Only strips WordPress auto-generated -scaled/-rotated suffixes; preserves numbered filenames (e.g. shoe-1.jpg vs shoe-2.jpg).
	 */
	public static function normalize_image_basename( $raw_bn ) {
		$bn = strtolower( trim( self::scalar_str( $raw_bn ) ) );
		if ( '' === $bn ) {
			return '';
		}
		return (string) preg_replace( '/(?:-(?:scaled|rotated))+(?=\.[^.]+$)/', '', $bn );
	}

	/**
	 * Compute deterministic SHA-256 fingerprint for a taxonomy term (name, slug, description, parent hierarchy, thumbnail, SEO).
	 */
	public static function compute_term_fingerprint( $term, $taxonomy, $fields = array() ) {
		$tid         = (int) $term->term_id;
		$name_norm   = self::normalize_text_for_hash( $term->name );
		$desc_norm   = self::normalize_text_for_hash( $term->description );
		$slug_norm   = sanitize_title( urldecode( (string) $term->slug ) );
		$parent_slug = '';
		if ( ! empty( $term->parent ) && function_exists( 'get_term' ) ) {
			$p_obj = get_term( (int) $term->parent, $taxonomy );
			if ( $p_obj && ! is_wp_error( $p_obj ) && isset( $p_obj->slug ) ) {
				$parent_slug = sanitize_title( urldecode( (string) $p_obj->slug ) );
			}
		}

		$thumb_bn = '';
		if ( ( ! isset( $fields['featured_image'] ) || ! empty( $fields['featured_image'] ) ) && function_exists( 'get_term_meta' ) ) {
			$thumb_id = (int) self::scalar_str( get_term_meta( $tid, 'thumbnail_id', true ) );
			if ( $thumb_id > 0 ) {
				$orig_bn = self::scalar_str( get_post_meta( $thumb_id, '_sm_sync_source_img_basename', true ) );
				if ( '' !== $orig_bn ) {
					$thumb_bn = self::normalize_image_basename( $orig_bn );
				} elseif ( function_exists( 'wp_get_attachment_url' ) ) {
					$turl     = (string) wp_get_attachment_url( $thumb_id );
					$thumb_bn = self::normalize_image_basename( basename( (string) parse_url( $turl, PHP_URL_PATH ) ) );
				}
			}
		}

		$seo_sig = '';
		if ( ( ! isset( $fields['seo_meta'] ) || ! empty( $fields['seo_meta'] ) ) && function_exists( 'get_term_meta' ) ) {
			$seo_parts = array(
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, 'rank_math_title', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, 'rank_math_description', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, 'rank_math_focus_keyword', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, '_yoast_wpseo_title', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, '_yoast_wpseo_desc', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, '_aioseo_title', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, '_aioseo_description', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, '_seopress_titles_title', true ) ) ),
				self::normalize_text_for_hash( self::scalar_str( get_term_meta( $tid, '_seopress_titles_desc', true ) ) ),
			);
			$seo_sig = substr( md5( implode( '|', $seo_parts ) ), 0, 8 );
		}

		$bucket = array(
			'tx'  => (string) $taxonomy,
			'n'   => $name_norm,
			's'   => $slug_norm,
			'd'   => md5( $desc_norm ),
			'p'   => $parent_slug,
			'img' => $thumb_bn,
			'seo' => $seo_sig,
		);
		$encoded = SM_Security::safe_json_encode( $bucket );
		if ( false === $encoded ) {
			$encoded = serialize( $bucket ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
		}

		return array(
			'hash'        => substr( hash( 'sha256', (string) $encoded ), 0, 16 ),
			'name_hash'   => substr( md5( $name_norm . '|' . md5( $desc_norm ) ), 0, 8 ),
			'parent_hash' => substr( md5( $parent_slug ), 0, 8 ),
			'img_hash'    => substr( md5( $thumb_bn ), 0, 8 ),
			'seo_hash'    => $seo_sig,
			'parent_slug' => $parent_slug,
		);
	}

	private static function collect_taxonomy_inventory( $taxonomy, $fields, $limit, &$truncated = false, &$total_count = 0 ) {
		$truncated   = false;
		$total_count = 0;
		if ( ! function_exists( 'get_terms' ) || ! function_exists( 'taxonomy_exists' ) ) {
			return array();
		}
		if ( ! taxonomy_exists( $taxonomy ) ) {
			return array();
		}
		$terms = get_terms( array(
			'taxonomy'   => $taxonomy,
			'hide_empty' => false,
			'number'     => $limit + 1,
			'orderby'    => 'parent',
			'order'      => 'ASC',
		) );
		if ( is_wp_error( $terms ) || empty( $terms ) ) {
			return array();
		}
		$terms = array_values( (array) $terms );
		if ( count( $terms ) > $limit ) {
			$truncated = true;
			$terms     = array_slice( $terms, 0, $limit );
		}
		$total_count = count( $terms );
		if ( $truncated && function_exists( 'wp_count_terms' ) ) {
			$cnt = wp_count_terms( array( 'taxonomy' => $taxonomy, 'hide_empty' => false ) );
			if ( ! is_wp_error( $cnt ) && is_numeric( $cnt ) ) {
				$total_count = max( $total_count, (int) $cnt );
			} else {
				$total_count = $limit + 1;
			}
		} elseif ( $truncated ) {
			$total_count = $limit + 1;
		}
		$items = array();
		foreach ( $terms as $t ) {
			if ( ! is_object( $t ) || empty( $t->term_id ) ) {
				continue;
			}
			$fp    = self::compute_term_fingerprint( $t, $taxonomy, $fields );
			$slug  = sanitize_title( urldecode( (string) $t->slug ) );
			$src_id = function_exists( 'get_term_meta' ) ? (int) get_term_meta( $t->term_id, '_sm_source_term_id', true ) : 0;
			$items[] = array(
				'id'           => (int) $t->term_id,
				'source_id'    => $src_id,
				'taxonomy'     => (string) $taxonomy,
				'title'        => ( '' !== $fp['parent_slug'] ? '↳ ' : '' ) . (string) $t->name,
				'slug'         => $slug,
				'parent_slug'  => $fp['parent_slug'],
				'business_key' => $taxonomy . ':' . $slug,
				'status'       => (int) $t->count . ' رکورد',
				'hash'         => $fp['hash'],
				'name_hash'    => $fp['name_hash'],
				'parent_hash'  => $fp['parent_hash'],
				'img_hash'     => $fp['img_hash'],
				'seo_hash'     => $fp['seo_hash'],
			);
		}
		return $items;
	}

	/**
	 * Safely convert any metadata value (scalar, array, or object) into a string without throwing PHP 8 TypeError/Error.
	 */
	public static function scalar_str( $val ) {
		if ( is_string( $val ) ) {
			return $val;
		}
		if ( is_int( $val ) || is_float( $val ) ) {
			return (string) $val;
		}
		if ( is_bool( $val ) ) {
			return $val ? '1' : '';
		}
		if ( is_array( $val ) ) {
			$first = reset( $val );
			return is_scalar( $first ) ? (string) $first : '';
		}
		if ( is_object( $val ) && method_exists( $val, '__toString' ) ) {
			return (string) $val;
		}
		return '';
	}

	/**
	 * Normalize text across Persian/Arabic character variants, line endings, and local site URL
	 * so remapped internal links or CRLF/LF differences never trigger false 'outdated' diffs.
	 */
	public static function normalize_text_for_hash( $text ) {
		$s = str_replace( array( "\r\n", "\r" ), "\n", trim( self::scalar_str( $text ) ) );
		$s = str_replace( array( 'ي', 'ك', 'ة' ), array( 'ی', 'ک', 'ه' ), $s );
		if ( function_exists( 'site_url' ) ) {
			$local = rtrim( (string) site_url(), '/' );
			if ( '' !== $local ) {
				$local_no_proto = preg_replace( '#^https?://(?:www\.)?#i', '', $local );
				$escaped_no_proto = str_replace( '/', '\\/', $local_no_proto );
				$s = str_ireplace(
					array(
						'https://www.' . $local_no_proto,
						'http://www.' . $local_no_proto,
						'https://' . $local_no_proto,
						'http://' . $local_no_proto,
						'https:\\/\\/www.' . $escaped_no_proto,
						'http:\\/\\/www.' . $escaped_no_proto,
						'https:\\/\\/' . $escaped_no_proto,
						'http:\\/\\/' . $escaped_no_proto,
					),
					'__SM_SITE__',
					$s
				);
			}
		}
		return $s;
	}

	/**
	 * Normalize numeric strings (prices, stock, totals) so '150000' === '150000.00'.
	 */
	public static function normalize_numeric_str( $val ) {
		$v = trim( self::scalar_str( $val ) );
		if ( '' === $v ) {
			return '';
		}
		return is_numeric( $v ) ? rtrim( rtrim( number_format( (float) $v, 4, '.', '' ), '0' ), '.' ) : $v;
	}

	/**
	 * Compute deterministic SHA-256 fingerprint for a post/product/page/CPT record.
	 */
	public static function compute_post_fingerprint( $post, $fields = array() ) {
		$pt     = (string) $post->post_type;
		$bucket = array( 'pt' => $pt );

		$title_norm   = self::normalize_text_for_hash( $post->post_title );
		$content_norm = self::normalize_text_for_hash( $post->post_content );
		$excerpt_norm = self::normalize_text_for_hash( $post->post_excerpt );

		if ( ! isset( $fields['title_content'] ) || ! empty( $fields['title_content'] ) ) {
			$bucket['t'] = $title_norm;
			$bucket['c'] = md5( $content_norm );
			$bucket['e'] = md5( $excerpt_norm );
		}
		$parent_slug = '';
		if ( ! empty( $post->post_parent ) && function_exists( 'get_post' ) ) {
			$p_parent = get_post( (int) $post->post_parent );
			if ( is_object( $p_parent ) && ! empty( $p_parent->post_name ) ) {
				$parent_slug = sanitize_title( urldecode( (string) $p_parent->post_name ) );
			}
		}
		if ( ! isset( $fields['status_dates'] ) || ! empty( $fields['status_dates'] ) ) {
			$bucket['st'] = (string) $post->post_status;
			$bucket['mo'] = (int) $post->menu_order;
			$bucket['pp'] = $parent_slug;
			if ( 'page' === $pt ) {
				$tpl = trim( self::scalar_str( get_post_meta( $post->ID, '_wp_page_template', true ) ) );
				$bucket['tpl'] = ( '' === $tpl || 'default' === $tpl ) ? 'default' : $tpl;
			}
		}

		$price_sig = '';
		if ( 'product' === $pt && ( ! isset( $fields['price_stock'] ) || ! empty( $fields['price_stock'] ) ) ) {
			$prod_type = 'simple';
			if ( function_exists( 'get_the_terms' ) ) {
				$pt_terms = get_the_terms( $post->ID, 'product_type' );
				if ( ! is_wp_error( $pt_terms ) && ! empty( $pt_terms ) && is_array( $pt_terms ) ) {
					$first_pt = reset( $pt_terms );
					if ( is_object( $first_pt ) && ! empty( $first_pt->slug ) ) {
						$prod_type = sanitize_key( (string) $first_pt->slug );
					}
				}
			} elseif ( function_exists( 'wp_get_object_terms' ) ) {
				$pt_terms = wp_get_object_terms( $post->ID, 'product_type', array( 'fields' => 'slugs' ) );
				if ( ! is_wp_error( $pt_terms ) && ! empty( $pt_terms ) && is_array( $pt_terms ) ) {
					$prod_type = sanitize_key( (string) reset( $pt_terms ) );
				}
			}
			$sku  = trim( self::scalar_str( get_post_meta( $post->ID, '_sku', true ) ) );
			$rp   = self::normalize_numeric_str( get_post_meta( $post->ID, '_regular_price', true ) );
			$sp   = self::normalize_numeric_str( get_post_meta( $post->ID, '_sale_price', true ) );
			$p    = self::normalize_numeric_str( get_post_meta( $post->ID, '_price', true ) );
			$stk  = self::normalize_numeric_str( get_post_meta( $post->ID, '_stock', true ) );
			$stks = self::scalar_str( get_post_meta( $post->ID, '_stock_status', true ) );

			$var_sig = '';
			if ( function_exists( 'get_posts' ) ) {
				$vars = get_posts( array(
					'post_type'        => 'product_variation',
					'post_parent'      => $post->ID,
					'post_status'      => array( 'publish', 'private' ),
					'posts_per_page'   => -1,
					'orderby'          => 'menu_order',
					'order'            => 'ASC',
					'fields'           => 'ids',
					'no_found_rows'    => true,
					'suppress_filters' => true,
				) );
				if ( ! empty( $vars ) ) {
					$vparts = array();
					foreach ( $vars as $vid ) {
						$vstatus = function_exists( 'get_post_status' ) ? (string) get_post_status( $vid ) : '';
						$vmeta   = get_post_meta( $vid );
						$vattrs  = array();
						if ( is_array( $vmeta ) ) {
							foreach ( $vmeta as $vmk => $vmv ) {
								if ( 0 === strpos( (string) $vmk, 'attribute_' ) ) {
									$vattrs[ (string) $vmk ] = self::scalar_str( $vmv );
								}
							}
							ksort( $vattrs );
						}
						$vattr_str = '';
						if ( ! empty( $vattrs ) ) {
							$ap = array();
							foreach ( $vattrs as $ak => $av ) {
								$ap[] = $ak . '=' . $av;
							}
							$vattr_str = implode( '&', $ap );
						}
						$vparts[] = trim( self::scalar_str( get_post_meta( $vid, '_sku', true ) ) ) . ':'
							. self::normalize_numeric_str( get_post_meta( $vid, '_regular_price', true ) ) . ':'
							. self::normalize_numeric_str( get_post_meta( $vid, '_sale_price', true ) ) . ':'
							. self::normalize_numeric_str( get_post_meta( $vid, '_stock', true ) ) . ':'
							. self::scalar_str( get_post_meta( $vid, '_stock_status', true ) ) . ':'
							. $vstatus . ':'
							. $vattr_str;
					}
					sort( $vparts );
					$var_sig = md5( implode( '|', $vparts ) );
				}
			}

			$bucket['ptype'] = $prod_type;
			$bucket['sku']   = $sku;
			$bucket['rp']    = $rp;
			$bucket['sp']    = $sp;
			$bucket['p']     = $p;
			$bucket['stk']   = $stk;
			$bucket['stks']  = $stks;
			$bucket['vars']  = $var_sig;
			$price_sig       = substr( md5( $prod_type . '|' . $sku . '|' . $rp . '|' . $sp . '|' . $stk . '|' . $stks . '|' . $var_sig ), 0, 8 );
		}

		$tax_sig = '';
		if ( ( ! isset( $fields['taxonomies'] ) || ! empty( $fields['taxonomies'] ) ) && function_exists( 'get_object_taxonomies' ) && ( function_exists( 'get_the_terms' ) || function_exists( 'wp_get_object_terms' ) ) ) {
			$tx_parts = array();
			foreach ( (array) get_object_taxonomies( $pt ) as $tx_slug ) {
				if ( in_array( $tx_slug, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
					continue;
				}
				$terms = function_exists( 'get_the_terms' )
					? get_the_terms( $post->ID, $tx_slug )
					: wp_get_object_terms( $post->ID, $tx_slug, array( 'fields' => 'slugs' ) );
				if ( ! is_wp_error( $terms ) && ! empty( $terms ) && is_array( $terms ) ) {
					$decoded = array();
					foreach ( $terms as $s ) {
						$raw_slug = ( is_object( $s ) && isset( $s->slug ) ) ? self::scalar_str( $s->slug ) : self::scalar_str( $s );
						if ( '' !== $raw_slug ) {
							$decoded[] = sanitize_title( urldecode( $raw_slug ) );
						}
					}
					if ( ! empty( $decoded ) ) {
						sort( $decoded );
						$tx_parts[] = $tx_slug . ':' . implode( ',', $decoded );
					}
				}
			}
			sort( $tx_parts );
			$tax_sig       = substr( md5( implode( ';', $tx_parts ) ), 0, 8 );
			$bucket['tax'] = $tax_sig;
		}

		if ( ! isset( $fields['featured_image'] ) || ! empty( $fields['featured_image'] ) ) {
			$thumb_id = (int) self::scalar_str( get_post_meta( $post->ID, '_thumbnail_id', true ) );
			$thumb_bn = '';
			if ( $thumb_id > 0 ) {
				$orig_bn = self::scalar_str( get_post_meta( $thumb_id, '_sm_sync_source_img_basename', true ) );
				if ( '' !== $orig_bn ) {
					$thumb_bn = self::normalize_image_basename( $orig_bn );
				} elseif ( function_exists( 'wp_get_attachment_url' ) ) {
					$turl     = (string) wp_get_attachment_url( $thumb_id );
					$thumb_bn = self::normalize_image_basename( basename( (string) parse_url( $turl, PHP_URL_PATH ) ) );
				}
			}
			$bucket['img'] = $thumb_bn;
		}

		if ( 'product' === $pt && ( ! isset( $fields['featured_image'] ) || ! empty( $fields['featured_image'] ) ) ) {
			$gal_raw = self::scalar_str( get_post_meta( $post->ID, '_product_image_gallery', true ) );
			$gal_bns = array();
			foreach ( array_slice( array_filter( array_map( 'intval', explode( ',', $gal_raw ) ) ), 0, 15 ) as $gid ) {
				$gbn = self::scalar_str( get_post_meta( $gid, '_sm_sync_source_img_basename', true ) );
				if ( '' === $gbn && function_exists( 'wp_get_attachment_url' ) ) {
					$gbn = basename( (string) parse_url( (string) wp_get_attachment_url( $gid ), PHP_URL_PATH ) );
				}
				$gal_bns[] = self::normalize_image_basename( $gbn );
			}
			$bucket['gal'] = implode( ',', $gal_bns );
		}
		if ( ! isset( $fields['custom_meta'] ) || ! empty( $fields['custom_meta'] ) ) {
			$cm_clean = SM_Meta_Filter::filter_cpt_meta( get_post_meta( $post->ID ), array(), true );
			if ( 'product' === $pt ) {
				foreach ( array_keys( $cm_clean ) as $cmk ) {
					if ( in_array( $cmk, SM_Meta_Filter::ALLOWED_PRODUCT_META, true ) || strpos( (string) $cmk, 'attribute_' ) === 0 ) {
						unset( $cm_clean[ $cmk ] );
					}
				}
			}
			$sort_recursive = function ( $arr ) use ( &$sort_recursive ) {
				if ( ! is_array( $arr ) ) {
					return $arr;
				}
				$is_list = ( array_keys( $arr ) === range( 0, count( $arr ) - 1 ) );
				foreach ( $arr as $k => $v ) {
					$arr[ $k ] = $sort_recursive( $v );
				}
				if ( ! $is_list ) {
					ksort( $arr );
				}
				return $arr;
			};
			foreach ( $cm_clean as $cmk => $cmv ) {
				$cm_clean[ $cmk ] = $sort_recursive( SM_Security::safe_unserialize( $cmv ) );
			}
			ksort( $cm_clean );
			$bucket['cm'] = substr( md5( self::normalize_text_for_hash( (string) SM_Security::safe_json_encode( $cm_clean ) ) ), 0, 12 );
		}
		$seo_sig = '';
		if ( ! isset( $fields['seo_meta'] ) || ! empty( $fields['seo_meta'] ) ) {
			$seo_keys = array(
				'_yoast_wpseo_title', '_yoast_wpseo_metadesc', '_yoast_wpseo_focuskw', '_yoast_wpseo_canonical',
				'rank_math_title', 'rank_math_description', 'rank_math_focus_keyword', 'rank_math_canonical_url',
				'_aioseo_title', '_aioseo_description', '_aioseo_canonical_url',
				'_seopress_titles_title', '_seopress_titles_desc', '_seopress_analysis_target_kw', '_seopress_robots_canonical',
			);
			$seo_vals = array();
			foreach ( $seo_keys as $sk ) {
				$seo_vals[] = self::normalize_text_for_hash( self::scalar_str( get_post_meta( $post->ID, $sk, true ) ) );
			}
			$bucket['seo'] = implode( '|', $seo_vals );
			$seo_sig       = substr( md5( $bucket['seo'] ), 0, 8 );
		}

		$encoded = SM_Security::safe_json_encode( $bucket );
		if ( false === $encoded ) {
			$encoded = serialize( $bucket ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
		}

		return array(
			'hash'        => substr( hash( 'sha256', (string) $encoded ), 0, 16 ),
			'price_hash'  => $price_sig,
			'title_hash'  => substr( md5( ( isset( $bucket['t'] ) ? $bucket['t'] : '' ) . '|' . ( isset( $bucket['c'] ) ? $bucket['c'] : '' ) ), 0, 8 ),
			'tax_hash'    => $tax_sig,
			'seo_hash'    => $seo_sig,
			'parent_slug' => $parent_slug,
			'parent_hash' => substr( md5( $parent_slug . '|' . ( isset( $bucket['tpl'] ) ? $bucket['tpl'] : '' ) ), 0, 8 ),
			'status'      => (string) $post->post_status,
		);
	}

	/**
	 * Build a lightweight inventory snapshot of the current site (runs identically on Source and Destination).
	 *
	 * @param array $fields            Active sync field flags.
	 * @param bool  $published_only    Restrict posts/products/CPTs to published only.
	 * @param int   $limit_per_section Safety ceiling per section (default 1500).
	 * @param array $allowed_cpts      Optional list of CPT slugs to include (empty = all allowed CPTs).
	 * @return array<string,array>
	 */
	public static function build_local_inventory( $fields = array(), $published_only = false, $limit_per_section = 1500, $allowed_cpts = array(), $requested_taxonomies = array(), $enabled_entities = array(), $allowed_roles = array() ) {
		if ( function_exists( 'wp_raise_memory_limit' ) ) {
			wp_raise_memory_limit( 'admin' );
		}
		if ( function_exists( 'set_time_limit' ) && ! ini_get( 'safe_mode' ) ) {
			@set_time_limit( 120 );
		}
		$limit    = max( 50, min( 5000, (int) $limit_per_section ) );
		$statuses = $published_only ? array( 'publish' ) : array( 'publish', 'draft', 'pending', 'private', 'future' );
		$sections = array();
		$is_ent_on = function ( $key ) use ( $enabled_entities ) {
			if ( empty( $enabled_entities ) || ! is_array( $enabled_entities ) ) {
				return true;
			}
			return ! isset( $enabled_entities[ $key ] ) || ! empty( $enabled_entities[ $key ] );
		};

		// 1. Products
		if ( $is_ent_on( 'products' ) ) {
			$tr  = false;
			$tot = 0;
			$it  = self::collect_post_inventory( 'product', $statuses, $fields, $limit, $tr, $tot );
			$sections['product'] = array(
				'id'          => 'product',
				'entity'      => 'product',
				'title'       => 'محصولات ووکامرس (Products)',
				'items'       => $it,
				'truncated'   => $tr,
				'total_count' => $tot,
			);
		}

		// 2. Posts
		if ( $is_ent_on( 'posts' ) ) {
			$tr  = false;
			$tot = 0;
			$it  = self::collect_post_inventory( 'post', $statuses, $fields, $limit, $tr, $tot );
			$sections['post'] = array(
				'id'          => 'post',
				'entity'      => 'post',
				'title'       => 'مقالات و نوشته‌ها (Posts)',
				'items'       => $it,
				'truncated'   => $tr,
				'total_count' => $tot,
			);
		}

		// 3. Pages
		if ( $is_ent_on( 'pages' ) ) {
			$tr  = false;
			$tot = 0;
			$it  = self::collect_post_inventory( 'page', $statuses, $fields, $limit, $tr, $tot );
			$sections['page'] = array(
				'id'          => 'page',
				'entity'      => 'page',
				'title'       => 'برگه‌ها (Pages)',
				'items'       => $it,
				'truncated'   => $tr,
				'total_count' => $tot,
			);
		}

		// 4. Auto-Discovered Custom Post Types (each CPT in its own dedicated accordion)
		if ( $is_ent_on( 'custom_post_types' ) ) {
			$allowed_cpts   = array_values( array_filter( array_map( 'sanitize_key', (array) $allowed_cpts ) ) );
			$discovered_map = array();
			foreach ( SM_Meta_Scanner::discover_custom_post_types() as $cpt ) {
				$slug = $cpt['slug'];
				if ( ! empty( $allowed_cpts ) && ! in_array( $slug, $allowed_cpts, true ) ) {
					continue;
				}
				$discovered_map[ $slug ] = true;
				$tr  = false;
				$tot = 0;
				$it  = self::collect_post_inventory( $slug, $statuses, $fields, $limit, $tr, $tot );
				$sections[ 'cpt_' . $slug ] = array(
					'id'          => 'cpt_' . $slug,
					'entity'      => 'cpt',
					'cpt_slug'    => $slug,
					'title'       => sprintf( 'پست‌تایپ سفارشی: %s (%s)', $cpt['label'], $slug ),
					'items'       => $it,
					'truncated'   => $tr,
					'total_count' => $tot,
				);
			}
			// Also scan explicitly requested CPT slugs even if CPT plugin is inactive on Destination
			foreach ( $allowed_cpts as $req_slug ) {
				if ( ! isset( $discovered_map[ $req_slug ] ) && SM_Meta_Scanner::is_allowed_cpt( $req_slug ) ) {
					$tr  = false;
					$tot = 0;
					$it  = self::collect_post_inventory( $req_slug, $statuses, $fields, $limit, $tr, $tot );
					$sections[ 'cpt_' . $req_slug ] = array(
						'id'          => 'cpt_' . $req_slug,
						'entity'      => 'cpt',
						'cpt_slug'    => $req_slug,
						'title'       => sprintf( 'پست‌تایپ سفارشی: %s (%s)', $req_slug, $req_slug ),
						'items'       => $it,
						'truncated'   => $tr,
						'total_count' => $tot,
					);
				}
			}
		}

		// 5. Non-Admin Users (Configurable allowed roles, strictly never administrator/super_admin)
		if ( $is_ent_on( 'users' ) ) {
			$safe_roles = SM_Security::sanitize_allowed_roles(
				! empty( $allowed_roles ) && is_array( $allowed_roles ) ? $allowed_roles : array( 'customer', 'subscriber' ),
				false
			);
			$user_items = array();
			$u_trunc    = false;
			$u_total    = 0;
			if ( function_exists( 'get_users' ) ) {
				$users = get_users( array(
					'role__in' => $safe_roles,
					'number'   => $limit + 1,
					'orderby'  => 'ID',
					'order'    => 'DESC',
				) );
				$users = array_values( (array) $users );
				if ( count( $users ) > $limit ) {
					$u_trunc = true;
					$users   = array_slice( $users, 0, $limit );
				}
				$u_total = $u_trunc ? ( $limit + 1 ) : count( $users );
				foreach ( $users as $u ) {
					if ( ! SM_Security::is_user_eligible_for_migration( $u, $safe_roles ) ) {
						continue;
					}
					$raw_umeta = function_exists( 'get_user_meta' ) ? get_user_meta( $u->ID ) : array();
					$phone     = SM_Security::extract_mobile_from_meta( $raw_umeta );
					$email     = strtolower( sanitize_email( (string) $u->user_email ) );
					$u_json    = SM_Security::safe_json_encode( array(
						'dn' => self::normalize_text_for_hash( $u->display_name ),
						'fn' => self::normalize_text_for_hash( $u->first_name ),
						'ln' => self::normalize_text_for_hash( $u->last_name ),
						'ph' => $phone,
						'ad' => self::normalize_text_for_hash( self::scalar_str( get_user_meta( $u->ID, 'billing_address_1', true ) ) ),
						'ct' => self::normalize_text_for_hash( self::scalar_str( get_user_meta( $u->ID, 'billing_city', true ) ) ),
					) );
					$fp = substr( hash( 'sha256', false !== $u_json ? $u_json : $email ), 0, 16 );
					$user_items[] = array(
						'id'           => (int) $u->ID,
						'source_id'    => (int) self::scalar_str( get_user_meta( $u->ID, '_sm_source_user_id', true ) ),
						'title'        => '' !== trim( (string) $u->display_name ) ? (string) $u->display_name : $email,
						'business_key' => '' !== $email ? $email : $phone,
						'email'        => $email,
						'mobile'       => $phone,
						'status'       => implode( ',', (array) $u->roles ),
						'modified'     => (string) $u->user_registered,
						'hash'         => $fp,
					);
				}
			}
			$sections['user'] = array(
				'id'          => 'user',
				'entity'      => 'user',
				'title'       => 'کاربران و مشتریان (Customers)',
				'items'       => $user_items,
				'truncated'   => $u_trunc,
				'total_count' => $u_total,
			);
		}

		// 6. WooCommerce Orders (HPOS & Legacy compatible)
		if ( $is_ent_on( 'orders' ) ) {
			$order_items = array();
			$o_limit     = min( 500, $limit );
			$o_trunc     = false;
			$o_total     = 0;
			if ( function_exists( 'wc_get_orders' ) ) {
				$oq = array(
					'limit'   => $o_limit + 1,
					'orderby' => 'ID',
					'order'   => 'DESC',
					'type'    => 'shop_order',
				);
				if ( function_exists( 'wc_get_order_statuses' ) ) {
					$oq['status'] = array_keys( wc_get_order_statuses() );
				}
				try {
					$orders_list = wc_get_orders( $oq );
				} catch ( Throwable $e ) {
					$orders_list = array();
				}
				$orders_list = array_values( (array) $orders_list );
				if ( count( $orders_list ) > $o_limit ) {
					$o_trunc     = true;
					$orders_list = array_slice( $orders_list, 0, $o_limit );
				}
				$o_total = $o_trunc ? ( $o_limit + 1 ) : count( $orders_list );
				foreach ( $orders_list as $ord ) {
					if ( ! is_object( $ord ) || ! method_exists( $ord, 'get_id' ) ) {
						continue;
					}
					try {
						$onum = method_exists( $ord, 'get_order_number' ) ? (string) $ord->get_order_number() : (string) $ord->get_id();
						$ost  = method_exists( $ord, 'get_status' ) ? preg_replace( '/^wc-/', '', (string) $ord->get_status() ) : '';
						$tot  = method_exists( $ord, 'get_total' ) ? self::normalize_numeric_str( $ord->get_total() ) : '0';
						$curr = method_exists( $ord, 'get_currency' ) ? (string) $ord->get_currency() : '';
						$fp   = substr( hash( 'sha256', $onum . '|' . $ost . '|' . $tot ), 0, 16 );
						$mod  = '';
						if ( method_exists( $ord, 'get_date_modified' ) ) {
							$dm = $ord->get_date_modified();
							if ( is_object( $dm ) && method_exists( $dm, 'date' ) ) {
								$mod = $dm->date( 'Y-m-d H:i' );
							}
						}
						$order_items[] = array(
							'id'           => (int) $ord->get_id(),
							'source_id'    => method_exists( $ord, 'get_meta' ) ? (int) self::scalar_str( $ord->get_meta( '_sm_source_order_id', true ) ) : 0,
							'order_number' => $onum,
							'title'        => 'سفارش #' . $onum . ' (' . $tot . ( '' !== $curr ? ' ' . $curr : '' ) . ')',
							'business_key' => $onum,
							'status'       => $ost,
							'modified'     => $mod,
							'hash'         => $fp,
						);
					} catch ( Throwable $e ) {
						continue;
					}
				}
			}
			$sections['order'] = array(
				'id'          => 'order',
				'entity'      => 'order',
				'title'       => 'سفارش‌ها و فروش (WooCommerce Orders)',
				'items'       => $order_items,
				'truncated'   => $o_trunc,
				'total_count' => $o_total,
			);
		}

		// 7. Taxonomies & Terms (each taxonomy in its own dedicated accordion!)
		if ( $is_ent_on( 'taxonomies' ) ) {
			$req_taxes    = array_values( array_filter( array_map( 'sanitize_key', (array) $requested_taxonomies ) ) );
			$seen_taxes   = array();
			foreach ( self::discover_syncable_taxonomies() as $tx ) {
				$tx_slug = $tx['slug'];
				$seen_taxes[ $tx_slug ] = true;
				$tr     = false;
				$tot    = 0;
				$titems = self::collect_taxonomy_inventory( $tx_slug, $fields, $limit, $tr, $tot );
				// Skip empty attribute taxonomies unless explicitly requested
				if ( empty( $titems ) && empty( $req_taxes ) && strpos( $tx_slug, 'pa_' ) === 0 ) {
					continue;
				}
				$sections[ 'tax_' . $tx_slug ] = array(
					'id'          => 'tax_' . $tx_slug,
					'entity'      => 'term',
					'taxonomy'    => $tx_slug,
					'title'       => sprintf( 'تاکسونومی: %s (%s)', $tx['label'], $tx_slug ),
					'items'       => $titems,
					'truncated'   => $tr,
					'total_count' => $tot,
				);
			}
			foreach ( $req_taxes as $rtx ) {
				if ( ! isset( $seen_taxes[ $rtx ] ) && ! in_array( $rtx, self::EXCLUDED_SYNC_TAXONOMIES, true ) ) {
					$tr     = false;
					$tot    = 0;
					$titems = self::collect_taxonomy_inventory( $rtx, $fields, $limit, $tr, $tot );
					$sections[ 'tax_' . $rtx ] = array(
						'id'          => 'tax_' . $rtx,
						'entity'      => 'term',
						'taxonomy'    => $rtx,
						'title'       => sprintf( 'تاکسونومی: %s (%s)', $rtx, $rtx ),
						'items'       => $titems,
						'truncated'   => $tr,
						'total_count' => $tot,
					);
				}
			}
		}

		// 8. WooCommerce Coupons (opt-in entity)
		if ( is_array( $enabled_entities ) && ! empty( $enabled_entities['coupons'] ) ) {
			$tr  = false;
			$tot = 0;
			$it  = self::collect_coupon_inventory( $statuses, $limit, $tr, $tot );
			$sections['coupon'] = array(
				'id'          => 'coupon',
				'entity'      => 'coupon',
				'title'       => 'کدهای تخفیف (Coupons)',
				'items'       => $it,
				'truncated'   => $tr,
				'total_count' => $tot,
			);
		}

		// 9. Product Reviews (opt-in entity)
		if ( is_array( $enabled_entities ) && ! empty( $enabled_entities['reviews'] ) ) {
			$tr  = false;
			$tot = 0;
			$it  = self::collect_review_inventory( $limit, $tr, $tot );
			$sections['review'] = array(
				'id'          => 'review',
				'entity'      => 'review',
				'title'       => 'نظرات و امتیاز محصولات (Reviews)',
				'items'       => $it,
				'truncated'   => $tr,
				'total_count' => $tot,
			);
		}

		return $sections;
	}

	private static function collect_coupon_inventory( $statuses, $limit, &$truncated = false, &$total_count = 0 ) {
		$truncated   = false;
		$total_count = 0;
		if ( ! function_exists( 'get_posts' ) ) {
			return array();
		}
		$coupons = get_posts( array(
			'post_type'        => 'shop_coupon',
			'post_status'      => $statuses,
			'posts_per_page'   => $limit + 1,
			'orderby'          => 'ID',
			'order'            => 'DESC',
			'no_found_rows'    => true,
			'suppress_filters' => true,
		) );
		$coupons = array_values( (array) $coupons );
		if ( count( $coupons ) > $limit ) {
			$truncated = true;
			$coupons   = array_slice( $coupons, 0, $limit );
		}
		$total_count = $truncated ? ( $limit + 1 ) : count( $coupons );
		$items = array();
		foreach ( $coupons as $c ) {
			if ( ! is_object( $c ) || empty( $c->ID ) ) {
				continue;
			}
			$code   = strtolower( trim( (string) $c->post_title ) );
			$bucket = array(
				'code'   => $code,
				'status' => (string) $c->post_status,
				'desc'   => self::normalize_text_for_hash( $c->post_excerpt ),
				'type'   => self::scalar_str( get_post_meta( $c->ID, 'discount_type', true ) ),
				'amount' => self::normalize_numeric_str( get_post_meta( $c->ID, 'coupon_amount', true ) ),
				'limit'  => self::scalar_str( get_post_meta( $c->ID, 'usage_limit', true ) ),
				'exp'    => self::scalar_str( get_post_meta( $c->ID, 'date_expires', true ) ),
				'min'    => self::normalize_numeric_str( get_post_meta( $c->ID, 'minimum_amount', true ) ),
				'max'    => self::normalize_numeric_str( get_post_meta( $c->ID, 'maximum_amount', true ) ),
				'free'   => self::scalar_str( get_post_meta( $c->ID, 'free_shipping', true ) ),
			);
			$fp = substr( hash( 'sha256', (string) SM_Security::safe_json_encode( $bucket ) ), 0, 16 );
			$items[] = array(
				'id'           => (int) $c->ID,
				'source_id'    => (int) self::scalar_str( get_post_meta( $c->ID, '_sm_source_coupon_id', true ) ),
				'post_type'    => 'shop_coupon',
				'title'        => strtoupper( $code ),
				'business_key' => 'coupon:' . $code,
				'status'       => (string) $c->post_status,
				'modified'     => (string) $c->post_modified,
				'hash'         => $fp,
			);
		}
		return $items;
	}

	private static function collect_review_inventory( $limit, &$truncated = false, &$total_count = 0 ) {
		$truncated   = false;
		$total_count = 0;
		if ( ! function_exists( 'get_comments' ) ) {
			return array();
		}
		$comments = get_comments( array(
			'type'      => 'review',
			'post_type' => 'product',
			'status'    => 'all',
			'number'    => $limit + 1,
			'orderby'   => 'comment_ID',
			'order'     => 'DESC',
		) );
		$comments = array_values( (array) $comments );
		if ( count( $comments ) > $limit ) {
			$truncated = true;
			$comments  = array_slice( $comments, 0, $limit );
		}
		$total_count = $truncated ? ( $limit + 1 ) : count( $comments );
		$items = array();
		foreach ( $comments as $cm ) {
			if ( ! is_object( $cm ) || empty( $cm->comment_ID ) ) {
				continue;
			}
			$pid   = (int) $cm->comment_post_ID;
			$sku   = $pid > 0 ? trim( self::scalar_str( get_post_meta( $pid, '_sku', true ) ) ) : '';
			$pslug = '';
			if ( '' === $sku && $pid > 0 && function_exists( 'get_post' ) ) {
				$pp = get_post( $pid );
				if ( is_object( $pp ) ) {
					$pslug = sanitize_title( urldecode( (string) $pp->post_name ) );
				}
			}
			$prod_key = '' !== $sku ? 'sku:' . strtolower( $sku ) : 'slug:' . $pslug;
			$email    = strtolower( sanitize_email( (string) $cm->comment_author_email ) );
			$rating   = function_exists( 'get_comment_meta' ) ? self::scalar_str( get_comment_meta( $cm->comment_ID, 'rating', true ) ) : '';
			$src_rid  = function_exists( 'get_comment_meta' ) ? (int) self::scalar_str( get_comment_meta( $cm->comment_ID, '_sm_source_review_id', true ) ) : 0;
			if ( $src_rid <= 0 && function_exists( 'get_comment_meta' ) ) {
				$src_rid = (int) self::scalar_str( get_comment_meta( $cm->comment_ID, '_sm_source_comment_id', true ) );
			}
			$bkey     = 'review:' . $prod_key . '|' . $email . '|' . trim( (string) $cm->comment_date_gmt );
			$bucket   = array(
				'p'   => $prod_key,
				'a'   => self::normalize_text_for_hash( $cm->comment_author ),
				'e'   => $email,
				'c'   => md5( self::normalize_text_for_hash( $cm->comment_content ) ),
				'ap'  => (string) $cm->comment_approved,
				'r'   => $rating,
			);
			$fp = substr( hash( 'sha256', (string) SM_Security::safe_json_encode( $bucket ) ), 0, 16 );
			$items[] = array(
				'id'           => (int) $cm->comment_ID,
				'source_id'    => $src_rid,
				'title'        => (string) $cm->comment_author . ( '' !== $rating ? ' (' . $rating . '/5)' : '' ),
				'business_key' => $bkey,
				'status'       => ( '1' === (string) $cm->comment_approved ) ? 'approved' : (string) $cm->comment_approved,
				'modified'     => (string) $cm->comment_date,
				'hash'         => $fp,
			);
		}
		return $items;
	}

	private static function collect_post_inventory( $post_type, $statuses, $fields, $limit, &$truncated = false, &$total_count = 0 ) {
		$truncated   = false;
		$total_count = 0;
		if ( ! function_exists( 'get_posts' ) ) {
			return array();
		}
		$posts = get_posts( array(
			'post_type'        => $post_type,
			'post_status'      => $statuses,
			'posts_per_page'   => $limit + 1,
			'orderby'          => 'ID',
			'order'            => 'DESC',
			'no_found_rows'    => true,
			'suppress_filters' => true,
		) );
		$posts = array_values( (array) $posts );
		if ( count( $posts ) > $limit ) {
			$truncated = true;
			$posts     = array_slice( $posts, 0, $limit );
		}
		$total_count  = $truncated ? ( $limit + 1 ) : count( $posts );
		$src_meta_key = ( 'product' === $post_type ) ? '_sm_source_product_id' : ( ( 'page' === $post_type ) ? '_sm_source_page_id' : '_sm_source_post_id' );
		$items        = array();
		foreach ( $posts as $p ) {
			if ( ! is_object( $p ) || empty( $p->ID ) ) {
				continue;
			}
			try {
				$fp          = self::compute_post_fingerprint( $p, $fields );
				$sku         = ( 'product' === $post_type ) ? trim( self::scalar_str( get_post_meta( $p->ID, '_sku', true ) ) ) : '';
				$slug        = sanitize_title( urldecode( (string) $p->post_name ) );
				$parent_slug = isset( $fp['parent_slug'] ) ? (string) $fp['parent_slug'] : '';
				$path_key    = ( '' === $slug ) ? '' : ( '' !== $parent_slug ? ( $parent_slug . '/' . $slug ) : $slug );
				$bkey        = '' !== $sku ? ( 'sku:' . strtolower( $sku ) ) : ( '' !== $path_key ? ( 'slug:' . $path_key ) : ( 'id:' . (int) $p->ID ) );
				$items[]     = array(
					'id'           => (int) $p->ID,
					'source_id'    => (int) self::scalar_str( get_post_meta( $p->ID, $src_meta_key, true ) ),
					'post_type'    => (string) $post_type,
					'title'        => '' !== trim( (string) $p->post_title ) ? (string) $p->post_title : ( '#' . $p->ID ),
					'slug'         => $slug,
					'parent_slug'  => $parent_slug,
					'path_key'     => $path_key,
					'sku'          => $sku,
					'business_key' => $bkey,
					'status'       => $fp['status'],
					'modified'     => (string) $p->post_modified,
					'hash'         => $fp['hash'],
					'price_hash'   => $fp['price_hash'],
					'title_hash'   => $fp['title_hash'],
					'tax_hash'     => $fp['tax_hash'],
					'seo_hash'     => $fp['seo_hash'],
					'parent_hash'  => isset( $fp['parent_hash'] ) ? $fp['parent_hash'] : '',
				);
			} catch ( Throwable $e ) {
				continue;
			}
		}
		return $items;
	}

	/**
	 * Compare Source inventory against Destination inventory and classify every item into
	 * 'synced', 'outdated' (with human-readable Persian diff reason), 'missing', or 'orphan' (destination-only).
	 */
	public static function compare_inventories( $source_sections, $dest_sections ) {
		$source_sections = is_array( $source_sections ) ? $source_sections : array();
		$dest_sections   = is_array( $dest_sections ) ? $dest_sections : array();
		$all_sec_ids     = array_values( array_unique( array_merge( array_keys( $source_sections ), array_keys( $dest_sections ) ) ) );

		$report  = array();
		$summary = array(
			'total'              => 0,
			'synced'             => 0,
			'outdated'           => 0,
			'missing'            => 0,
			'orphans'            => 0,
			'truncated_sections' => 0,
		);

		foreach ( $all_sec_ids as $sec_id ) {
			$dest_sec = isset( $dest_sections[ $sec_id ] ) && is_array( $dest_sections[ $sec_id ] ) ? $dest_sections[ $sec_id ] : array();
			if ( isset( $source_sections[ $sec_id ] ) && is_array( $source_sections[ $sec_id ] ) ) {
				$src_sec = $source_sections[ $sec_id ];
			} else {
				$src_sec = array(
					'id'          => $sec_id,
					'entity'      => isset( $dest_sec['entity'] ) ? (string) $dest_sec['entity'] : '',
					'cpt_slug'    => isset( $dest_sec['cpt_slug'] ) ? (string) $dest_sec['cpt_slug'] : '',
					'taxonomy'    => isset( $dest_sec['taxonomy'] ) ? (string) $dest_sec['taxonomy'] : '',
					'title'       => isset( $dest_sec['title'] ) ? (string) $dest_sec['title'] : (string) $sec_id,
					'items'       => array(),
					'truncated'   => false,
					'total_count' => 0,
				);
			}
			$dest_items = ( isset( $dest_sec['items'] ) && is_array( $dest_sec['items'] ) ) ? $dest_sec['items'] : array();
			$src_items  = ( isset( $src_sec['items'] ) && is_array( $src_sec['items'] ) ) ? $src_sec['items'] : array();

			$is_truncated = ! empty( $src_sec['truncated'] ) || ! empty( $dest_sec['truncated'] );
			if ( $is_truncated ) {
				$summary['truncated_sections']++;
			}

			$by_src_id = array();
			$by_sku    = array();
			$by_path   = array();
			$by_slug   = array();
			$by_email  = array();
			$by_mobile = array();
			$by_onum   = array();
			$by_bkey   = array();

			foreach ( $dest_items as $di ) {
				if ( ! empty( $di['source_id'] ) ) {
					$by_src_id[ (int) $di['source_id'] ][] = $di;
				}
				if ( ! empty( $di['sku'] ) ) {
					$by_sku[ strtolower( (string) $di['sku'] ) ][] = $di;
				}
				if ( ! empty( $di['path_key'] ) ) {
					$by_path[ strtolower( (string) $di['path_key'] ) ][] = $di;
				} elseif ( ! empty( $di['slug'] ) ) {
					$d_parent = ! empty( $di['parent_slug'] ) ? strtolower( (string) $di['parent_slug'] ) . '/' : '';
					$by_path[ $d_parent . strtolower( (string) $di['slug'] ) ][] = $di;
				}
				if ( ! empty( $di['slug'] ) ) {
					$by_slug[ strtolower( (string) $di['slug'] ) ][] = $di;
				}
				if ( ! empty( $di['email'] ) ) {
					$by_email[ strtolower( (string) $di['email'] ) ][] = $di;
				}
				if ( ! empty( $di['mobile'] ) ) {
					$by_mobile[ (string) $di['mobile'] ][] = $di;
				}
				if ( ! empty( $di['order_number'] ) ) {
					$by_onum[ (string) $di['order_number'] ][] = $di;
				}
				if ( ! empty( $di['business_key'] ) ) {
					$by_bkey[ strtolower( (string) $di['business_key'] ) ][] = $di;
				}
			}

			$sec_stats        = array( 'total' => 0, 'synced' => 0, 'outdated' => 0, 'missing' => 0, 'orphans' => 0 );
			$rows             = array();
			$matched_dest_ids = array();
			$pick_unmatched   = function ( $candidates, $require_root = false ) use ( &$matched_dest_ids ) {
				foreach ( (array) $candidates as $cand ) {
					$cid = isset( $cand['id'] ) ? (int) $cand['id'] : 0;
					if ( $cid > 0 && isset( $matched_dest_ids[ $cid ] ) ) {
						continue;
					}
					if ( $require_root && ! empty( $cand['parent_slug'] ) ) {
						continue;
					}
					return $cand;
				}
				return null;
			};

			foreach ( $src_items as $si ) {
				$match     = null;
				$si_path   = ! empty( $si['path_key'] )
					? strtolower( (string) $si['path_key'] )
					: ( ! empty( $si['slug'] ) ? ( ( ! empty( $si['parent_slug'] ) ? strtolower( (string) $si['parent_slug'] ) . '/' : '' ) . strtolower( (string) $si['slug'] ) ) : '' );
				$is_nested = ( false !== strpos( $si_path, '/' ) );

				if ( isset( $by_src_id[ (int) $si['id'] ] ) ) {
					$match = $pick_unmatched( $by_src_id[ (int) $si['id'] ] );
				}
				if ( null === $match && ! empty( $si['sku'] ) && isset( $by_sku[ strtolower( (string) $si['sku'] ) ] ) ) {
					$match = $pick_unmatched( $by_sku[ strtolower( (string) $si['sku'] ) ] );
				}
				if ( null === $match && '' !== $si_path && isset( $by_path[ $si_path ] ) ) {
					$match = $pick_unmatched( $by_path[ $si_path ] );
				}
				if ( null === $match && ! $is_nested && ! empty( $si['slug'] ) && isset( $by_slug[ strtolower( (string) $si['slug'] ) ] ) ) {
					$match = $pick_unmatched( $by_slug[ strtolower( (string) $si['slug'] ) ], true );
				}
				if ( null === $match && ! empty( $si['email'] ) && isset( $by_email[ strtolower( (string) $si['email'] ) ] ) ) {
					$match = $pick_unmatched( $by_email[ strtolower( (string) $si['email'] ) ] );
				}
				if ( null === $match && ! empty( $si['mobile'] ) && isset( $by_mobile[ (string) $si['mobile'] ] ) ) {
					$match = $pick_unmatched( $by_mobile[ (string) $si['mobile'] ] );
				}
				if ( null === $match && ! empty( $si['order_number'] ) && isset( $by_onum[ (string) $si['order_number'] ] ) ) {
					$match = $pick_unmatched( $by_onum[ (string) $si['order_number'] ] );
				}
				if ( null === $match && in_array( $src_sec['entity'], array( 'coupon', 'review' ), true ) && ! empty( $si['business_key'] ) && isset( $by_bkey[ strtolower( (string) $si['business_key'] ) ] ) ) {
					$match = $pick_unmatched( $by_bkey[ strtolower( (string) $si['business_key'] ) ] );
				}

				$diff_state  = 'missing';
				$diff_reason = 'ناموجود در سایت مقصد';
				$dest_id     = 0;

				if ( null !== $match ) {
					$dest_id                      = (int) $match['id'];
					$matched_dest_ids[ $dest_id ] = true;
					if ( $si['hash'] === $match['hash'] ) {
						$diff_state  = 'synced';
						$diff_reason = 'هماهنگ و یکسان';
					} else {
						$diff_state = 'outdated';
						$reasons    = array();
						if ( ! empty( $si['price_hash'] ) && isset( $match['price_hash'] ) && $si['price_hash'] !== $match['price_hash'] ) {
							$reasons[] = 'تغییر قیمت/موجودی/نوع محصول';
						}
						if ( ! empty( $si['title_hash'] ) && isset( $match['title_hash'] ) && $si['title_hash'] !== $match['title_hash'] ) {
							$reasons[] = 'تغییر عنوان/محتوا';
						}
						if ( ! empty( $si['tax_hash'] ) && isset( $match['tax_hash'] ) && $si['tax_hash'] !== $match['tax_hash'] ) {
							$reasons[] = 'تغییر دسته‌بندی/تاکسونومی';
						}
						if ( ! empty( $si['seo_hash'] ) && isset( $match['seo_hash'] ) && $si['seo_hash'] !== $match['seo_hash'] ) {
							$reasons[] = 'تغییر متای سئو';
						}
						if ( ! empty( $si['name_hash'] ) && isset( $match['name_hash'] ) && $si['name_hash'] !== $match['name_hash'] ) {
							$reasons[] = 'تغییر نام/توضیحات';
						}
						if ( ! empty( $si['parent_hash'] ) && isset( $match['parent_hash'] ) && $si['parent_hash'] !== $match['parent_hash'] ) {
							$reasons[] = 'تغییر والد/قالب برگه';
						}
						if ( ! empty( $si['img_hash'] ) && isset( $match['img_hash'] ) && $si['img_hash'] !== $match['img_hash'] ) {
							$reasons[] = 'تغییر تصویر دسته‌بندی';
						}
						if ( 'term' !== $src_sec['entity'] && isset( $si['status'], $match['status'] ) && $si['status'] !== $match['status'] ) {
							$reasons[] = 'تغییر وضعیت (' . $si['status'] . ' ← ' . $match['status'] . ')';
						}
						$diff_reason = ! empty( $reasons ) ? implode( '، ', $reasons ) : 'تغییر متادیتا/تصویر';
					}
				}

				$sec_stats['total']++;
				$sec_stats[ $diff_state ]++;
				$summary['total']++;
				$summary[ $diff_state ]++;

				$rows[] = array(
					'id'           => (int) $si['id'],
					'dest_id'      => $dest_id,
					'entity'       => $src_sec['entity'],
					'post_type'    => isset( $si['post_type'] ) ? (string) $si['post_type'] : ( isset( $src_sec['cpt_slug'] ) ? (string) $src_sec['cpt_slug'] : '' ),
					'taxonomy'     => isset( $si['taxonomy'] ) ? (string) $si['taxonomy'] : ( isset( $src_sec['taxonomy'] ) ? (string) $src_sec['taxonomy'] : '' ),
					'slug'         => isset( $si['slug'] ) ? (string) $si['slug'] : '',
					'parent_slug'  => isset( $si['parent_slug'] ) ? (string) $si['parent_slug'] : '',
					'title'        => $si['title'],
					'business_key' => isset( $si['business_key'] ) ? $si['business_key'] : '',
					'status'       => isset( $si['status'] ) ? $si['status'] : '',
					'diff_state'   => $diff_state,
					'diff_reason'  => $diff_reason,
				);
			}

			// Detect Destination Orphans only when neither Source nor Destination was truncated
			if ( ! $is_truncated ) {
				foreach ( $dest_items as $di ) {
					$did = isset( $di['id'] ) ? (int) $di['id'] : 0;
					if ( $did <= 0 || isset( $matched_dest_ids[ $did ] ) ) {
						continue;
					}
					$sec_stats['orphans']++;
					$summary['orphans']++;
					$rows[] = array(
						'id'           => 0,
						'dest_id'      => $did,
						'entity'       => $src_sec['entity'],
						'post_type'    => isset( $di['post_type'] ) ? (string) $di['post_type'] : ( isset( $src_sec['cpt_slug'] ) ? (string) $src_sec['cpt_slug'] : '' ),
						'taxonomy'     => isset( $di['taxonomy'] ) ? (string) $di['taxonomy'] : ( isset( $src_sec['taxonomy'] ) ? (string) $src_sec['taxonomy'] : '' ),
						'slug'         => isset( $di['slug'] ) ? (string) $di['slug'] : '',
						'parent_slug'  => isset( $di['parent_slug'] ) ? (string) $di['parent_slug'] : '',
						'title'        => isset( $di['title'] ) ? (string) $di['title'] : ( '#' . $did ),
						'business_key' => isset( $di['business_key'] ) ? (string) $di['business_key'] : '',
						'status'       => isset( $di['status'] ) ? (string) $di['status'] : '',
						'diff_state'   => 'orphan',
						'diff_reason'  => 'اضافی در مقصد (در مبدا وجود ندارد)',
					);
				}
			}

			// Precompute hierarchy depths (parents before children) for terms, pages, and hierarchical CPTs
			$parent_map = array();
			foreach ( $rows as $r ) {
				$rs = ! empty( $r['slug'] ) ? strtolower( (string) $r['slug'] ) : '';
				if ( '' !== $rs && ! empty( $r['parent_slug'] ) ) {
					$parent_map[ $rs ] = strtolower( (string) $r['parent_slug'] );
				}
			}
			$depth_cache = array();
			$get_depth   = function ( $row ) use ( $parent_map, &$depth_cache ) {
				$ps = ! empty( $row['parent_slug'] ) ? strtolower( (string) $row['parent_slug'] ) : '';
				if ( '' === $ps ) {
					return 0;
				}
				$slug_key = ! empty( $row['slug'] ) ? strtolower( (string) $row['slug'] ) : ( '__p:' . $ps );
				if ( isset( $depth_cache[ $slug_key ] ) ) {
					return $depth_cache[ $slug_key ];
				}
				$depth   = 0;
				$curr    = $ps;
				$visited = array( $slug_key => true );
				while ( '' !== $curr && $depth < 32 ) {
					$depth++;
					if ( isset( $visited[ $curr ] ) ) {
						break;
					}
					$visited[ $curr ] = true;
					$curr = isset( $parent_map[ $curr ] ) ? $parent_map[ $curr ] : '';
				}
				$depth_cache[ $slug_key ] = $depth;
				return $depth;
			};

			// Sort rows: missing first, then outdated, then orphans, then synced; parents before children within state
			$order_weight = array( 'missing' => 0, 'outdated' => 1, 'orphan' => 2, 'synced' => 3 );
			usort( $rows, function ( $a, $b ) use ( $order_weight, $get_depth ) {
				$wa = isset( $order_weight[ $a['diff_state'] ] ) ? $order_weight[ $a['diff_state'] ] : 3;
				$wb = isset( $order_weight[ $b['diff_state'] ] ) ? $order_weight[ $b['diff_state'] ] : 3;
				if ( $wa !== $wb ) {
					return $wa <=> $wb;
				}
				$da = $get_depth( $a );
				$db = $get_depth( $b );
				if ( $da !== $db ) {
					return $da <=> $db;
				}
				if ( 'term' === $a['entity'] ) {
					return $a['id'] <=> $b['id'];
				}
				return $b['id'] <=> $a['id'];
			} );

			$report[] = array(
				'id'           => $sec_id,
				'entity'       => $src_sec['entity'],
				'cpt_slug'     => isset( $src_sec['cpt_slug'] ) ? $src_sec['cpt_slug'] : '',
				'title'        => $src_sec['title'],
				'truncated'    => $is_truncated,
				'source_total' => isset( $src_sec['total_count'] ) ? (int) $src_sec['total_count'] : count( $src_items ),
				'dest_total'   => isset( $dest_sec['total_count'] ) ? (int) $dest_sec['total_count'] : count( $dest_items ),
				'stats'        => $sec_stats,
				'items'        => $rows,
			);
		}

		return array(
			'summary'  => $summary,
			'sections' => $report,
		);
	}
}
