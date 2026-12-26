<?php
/**
 * Post-Export & Post-Import Verification / Audit Engine (v7.0.0).
 * Verifies users, relational integrity, aggregate entity counts, broken media references,
 * unremapped legacy URLs, and computes a composite Migration Integrity Score (0-100%).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Verifier {

	public function verify_export_bundle( $expected, $bundle, $allowed_roles ) {
		$errors        = array();
		$allowed_roles = SM_Security::sanitize_allowed_roles( $allowed_roles, false );
		$users         = isset( $bundle['users'] ) ? (array) $bundle['users'] : array();

		if ( isset( $expected['expected_users'] ) && count( $users ) !== (int) $expected['expected_users'] ) {
			$errors[] = sprintf( 'تعداد کاربران استخراج‌شده (%d) با تعداد مورد انتظار (%d) مطابقت ندارد.', count( $users ), (int) $expected['expected_users'] );
		}

		foreach ( $users as $u ) {
			$has_email  = ! empty( $u['user_email'] ) && is_email( $u['user_email'] );
			$has_mobile = ! empty( $u['mobile'] );
			if ( ! $has_email && ! $has_mobile ) {
				$errors[] = 'کاربر بدون ایمیل و شماره موبایل معتبر با شناسه مبدا: ' . (int) $u['old_id'];
			}
			if ( ! SM_Security::is_user_eligible_for_migration( $u, $allowed_roles ) ) {
				$errors[] = 'نقش غیرمجاز در خروجی برای کاربر شناسایی شد: ' . (int) $u['old_id'];
			}
		}

		foreach ( array( 'products', 'posts', 'pages', 'custom_posts', 'orders' ) as $entity ) {
			$exp_key = 'expected_' . $entity;
			$actual  = isset( $bundle[ $entity ] ) ? count( (array) $bundle[ $entity ] ) : 0;
			if ( isset( $expected[ $exp_key ] ) && $actual !== (int) $expected[ $exp_key ] ) {
				$errors[] = sprintf( 'عدم تطابق تعداد %s: استخراج‌شده=%d، مورد انتظار=%d', $entity, $actual, (int) $expected[ $exp_key ] );
			}
		}

		return array(
			'status'         => empty( $errors ) ? 'PASSED' : 'FAILED',
			'verified_users' => count( $users ),
			'errors'         => $errors,
		);
	}

	public function verify_imported_users( $source_users, $allowed_roles, $options = array() ) {
		$users_enabled = ! isset( $options['users_enabled'] ) || ! empty( $options['users_enabled'] );
		if ( ! $users_enabled ) {
			return array( 'status' => 'SKIPPED', 'verified_count' => 0, 'total_checked' => 0, 'errors' => array(), 'warnings' => array() );
		}
		$errors         = array();
		$warnings       = array();
		$verified_count = 0;
		$checked_count  = 0;
		$allowed_roles  = SM_Security::sanitize_allowed_roles( $allowed_roles, false );
		$importer       = new SM_Importer();

		foreach ( (array) $source_users as $su ) {
			// Skip source users whose roles were intentionally excluded by import_roles selection (including role-less users)
			$src_roles = isset( $su['roles'] ) ? (array) $su['roles'] : array();
			if ( ! SM_Security::is_user_eligible_for_migration( (object) array( 'roles' => $src_roles ), $allowed_roles ) ) {
				continue;
			}
			$email  = sanitize_email( isset( $su['user_email'] ) ? $su['user_email'] : '' );
			$mobile = SM_Security::extract_mobile_from_meta(
				isset( $su['meta'] ) && is_array( $su['meta'] ) ? $su['meta'] : array(),
				isset( $su['mobile'] ) ? (string) $su['mobile'] : ''
			);
			if ( ! is_email( $email ) && '' === $mobile ) {
				continue;
			}
			$checked_count++;
			$dest_user = $importer->find_existing_user_by_business_key( $email, $mobile );
			if ( ! $dest_user ) {
				$errors[] = 'کاربر در سایت مقصد یافت نشد: ' . ( '' !== $email ? $email : $mobile );
				continue;
			}
			if ( ! SM_Security::is_user_eligible_for_migration( $dest_user, $allowed_roles ) ) {
				// Existing destination admin/staff sharing same email was intentionally preserved (not an import failure)
				$warnings[] = 'کاربر موجود در مقصد نقش مدیریتی دارد و بدون تغییر حفظ شد: ' . ( '' !== $email ? $email : $mobile );
				continue;
			}
			$verified_count++;
		}

		return array(
			'status'         => empty( $errors ) ? 'PASSED' : 'FAILED',
			'verified_count' => $verified_count,
			'total_checked'  => $checked_count,
			'warnings'       => $warnings,
			'errors'         => $errors,
		);
	}

	public function verify_relational_integrity( $orders, $mapper, $options = array() ) {
		$users_enabled         = ! isset( $options['users_enabled'] ) || ! empty( $options['users_enabled'] );
		$guest_orders_enabled  = ! isset( $options['guest_orders_enabled'] ) || ! empty( $options['guest_orders_enabled'] );
		$has_eligible_filter   = isset( $options['eligible_customer_ids'] ) && is_array( $options['eligible_customer_ids'] );
		$eligible_customer_map = array();
		if ( $has_eligible_filter ) {
			foreach ( $options['eligible_customer_ids'] as $ecid ) {
				$eligible_customer_map[ (int) $ecid ] = true;
			}
		}
		$errors         = array();
		$warnings       = array();
		$checked_orders = 0;

		foreach ( (array) $orders as $ord ) {
			$is_guest = empty( $ord['customer_id'] );
			if ( $is_guest && ! $guest_orders_enabled ) {
				continue;
			}
			$checked_orders++;
			$new_order_id = $mapper->get( 'order', $ord['old_id'] );
			if ( $new_order_id <= 0 ) {
				$errors[] = 'سفارش در سایت مقصد نگاشت نشد (شماره سفارش: ' . ( isset( $ord['order_number'] ) ? $ord['order_number'] : $ord['old_id'] ) . ')';
				continue;
			}
			if ( $users_enabled && ! $is_guest && $mapper->get( 'user', $ord['customer_id'] ) <= 0 ) {
				$cid = (int) $ord['customer_id'];
				if ( $has_eligible_filter && empty( $eligible_customer_map[ $cid ] ) ) {
					$warnings[] = 'سفارش متعلق به کاربر فیلترشده/مدیر مبدا به صورت مهمان ثبت شد (شماره سفارش: ' . ( isset( $ord['order_number'] ) ? $ord['order_number'] : $ord['old_id'] ) . ')';
				} else {
					$errors[] = 'مشتری سفارش نگاشت نشد (شماره سفارش: ' . ( isset( $ord['order_number'] ) ? $ord['order_number'] : $ord['old_id'] ) . ')';
				}
			}
		}

		return array(
			'status'         => empty( $errors ) ? 'PASSED' : 'FAILED',
			'checked_orders' => $checked_orders,
			'warnings'       => $warnings,
			'errors'         => $errors,
		);
	}

	/**
	 * Verify aggregate entity counts strictly for features the user actually enabled on import.
	 */
	public function verify_import_summary( $manifest_counts, $actual_counts, $selected_features = array() ) {
		$feature_map = array(
			'users'         => 'users',
			'products'      => 'products',
			'posts'         => 'posts',
			'pages'         => 'pages',
			'custom_posts'  => 'custom_post_types',
			'orders'        => 'orders',
			'media'         => 'original_media',
			'reviews'       => 'reviews',
			'coupons'       => 'coupons',
			'post_comments' => 'post_comments',
			'nav_menus'     => 'nav_menus',
		);
		$mismatches = array();
		foreach ( $feature_map as $count_key => $feat_key ) {
			if ( ! empty( $selected_features ) && empty( $selected_features[ $feat_key ] ) ) {
				continue;
			}
			if ( ! isset( $manifest_counts[ $count_key ] ) && ! isset( $actual_counts[ $count_key ] ) ) {
				continue;
			}
			$exp = isset( $manifest_counts[ $count_key ] ) ? (int) $manifest_counts[ $count_key ] : 0;
			$act = isset( $actual_counts[ $count_key ] ) ? (int) $actual_counts[ $count_key ] : 0;
			if ( $exp !== $act ) {
				$mismatches[ $count_key ] = array( 'expected' => $exp, 'actual' => $act );
			}
		}
		return array(
			'status'     => empty( $mismatches ) ? 'PASSED' : 'WARNING',
			'mismatches' => $mismatches,
		);
	}

	/**
	 * Scan newly imported posts/products/pages/CPTs for broken _thumbnail_id references
	 * and leftover unremapped source-site URLs, returning a structured health audit.
	 */
	public function verify_media_and_link_integrity( $source_site, $imported_post_ids = array(), $remap_urls_enabled = true ) {
		$broken_thumbs  = array();
		$leftover_urls  = array();
		$checked_posts  = 0;
		$src_host       = strtolower( (string) preg_replace( '/^www\./i', '', (string) parse_url( (string) $source_site, PHP_URL_HOST ) ) );
		$dest_host      = function_exists( 'site_url' ) ? strtolower( (string) preg_replace( '/^www\./i', '', (string) parse_url( (string) site_url(), PHP_URL_HOST ) ) ) : '';
		$check_domain   = ( $remap_urls_enabled && '' !== $src_host && '' !== $dest_host && $src_host !== $dest_host );
		$upload_baseurl = function_exists( 'wp_upload_dir' ) ? (string) ( isset( wp_upload_dir()['baseurl'] ) ? wp_upload_dir()['baseurl'] : '' ) : '';
		$norm_base      = (string) preg_replace( '#^https?://#i', '', $upload_baseurl );

		$sample_ids = array_slice( array_values( array_unique( array_filter( array_map( 'intval', (array) $imported_post_ids ) ) ) ), 0, 300 );
		foreach ( $sample_ids as $pid ) {
			$post = function_exists( 'get_post' ) ? get_post( $pid ) : null;
			if ( ! is_object( $post ) ) {
				continue;
			}
			$checked_posts++;
			if ( function_exists( 'get_post_meta' ) ) {
				$tid = (int) get_post_meta( $pid, '_thumbnail_id', true );
				if ( $tid > 0 ) {
					$att_file = function_exists( 'get_attached_file' ) ? get_attached_file( $tid ) : '';
					$att_post = function_exists( 'get_post' ) ? get_post( $tid ) : null;
					$broken   = false;
					if ( is_object( $att_post ) && ( ( isset( $att_post->post_type ) && 'attachment' !== $att_post->post_type ) || ( isset( $att_post->post_status ) && 'trash' === $att_post->post_status ) ) ) {
						$broken = true;
					} elseif ( ! is_object( $att_post ) && ( ! $att_file || ! file_exists( $att_file ) ) ) {
						$broken = true;
					} elseif ( is_object( $att_post ) && function_exists( 'get_attached_file' ) ) {
						$file_missing = ( ! is_string( $att_file ) || '' === $att_file || ! file_exists( $att_file ) );
						if ( $file_missing ) {
							$att_url  = function_exists( 'wp_get_attachment_url' ) ? (string) wp_get_attachment_url( $tid ) : '';
							$norm_att = (string) preg_replace( '#^https?://#i', '', $att_url );
							if ( '' === $att_url || ( '' !== $norm_base && 0 === stripos( $norm_att, $norm_base ) ) ) {
								$broken = true;
							}
						}
					}
					if ( $broken ) {
						$broken_thumbs[] = $pid;
					}
				}
			}
			if ( $check_domain ) {
				$scan_blob    = ( isset( $post->post_content ) ? (string) $post->post_content : '' ) . "\n" . ( isset( $post->post_excerpt ) ? (string) $post->post_excerpt : '' );
				$host_pattern = '#(?:https?:)?(?:\\\\/|/){2}(?:www\.)?' . preg_quote( $src_host, '#' ) . '(?:[:/\\\\?\#"\'\s<)]|$)#i';
				if ( '' !== trim( $scan_blob ) && preg_match( $host_pattern, $scan_blob ) ) {
					$leftover_urls[] = $pid;
				}
			}
		}

		$issues = count( $broken_thumbs ) + count( $leftover_urls );
		return array(
			'status'             => 0 === $issues ? 'PASSED' : 'WARNING',
			'checked_posts'      => $checked_posts,
			'broken_thumbnails'  => array_slice( $broken_thumbs, 0, 25 ),
			'leftover_old_urls'  => array_slice( $leftover_urls, 0, 25 ),
			'broken_thumb_count' => count( $broken_thumbs ),
			'leftover_url_count' => count( $leftover_urls ),
		);
	}

	/**
	 * Compute composite Migration Integrity Score (0..100).
	 */
	public static function compute_integrity_score( $user_audit, $relational_audit, $summary_audit, $integrity_audit = array() ) {
		$score = 100;
		if ( isset( $user_audit['status'] ) && 'FAILED' === $user_audit['status'] ) {
			$score -= min( 35, 10 + 5 * count( isset( $user_audit['errors'] ) ? (array) $user_audit['errors'] : array() ) );
		}
		if ( isset( $relational_audit['status'] ) && 'FAILED' === $relational_audit['status'] ) {
			$score -= min( 35, 10 + 5 * count( isset( $relational_audit['errors'] ) ? (array) $relational_audit['errors'] : array() ) );
		}
		if ( isset( $summary_audit['status'] ) && 'WARNING' === $summary_audit['status'] ) {
			$score -= min( 20, 5 * count( isset( $summary_audit['mismatches'] ) ? (array) $summary_audit['mismatches'] : array() ) );
		}
		if ( ! empty( $integrity_audit['broken_thumb_count'] ) ) {
			$score -= min( 15, 3 * (int) $integrity_audit['broken_thumb_count'] );
		}
		if ( ! empty( $integrity_audit['leftover_url_count'] ) ) {
			$score -= min( 10, 2 * (int) $integrity_audit['leftover_url_count'] );
		}
		return max( 0, min( 100, (int) $score ) );
	}
}
