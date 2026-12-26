<?php
/**
 * Site Mover Importer Engine (v7.0.0 — Conflict Policies, AES-256-GCM Decryption,
 * Nav Menus, Clean Site Settings, 301 Redirects, Rollback Journal & Deep Integrity Audit).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Importer {

	/** @var SM_Logger */
	private $logger;

	/** @var SM_ID_Mapper */
	private $mapper;

	/** @var string skip | update | merge_meta */
	private $conflict_policy = 'skip';

	/** @var bool */
	private $anonymize_pii = false;

	/** @var array|null Active rollback journal */
	private $journal = null;

	/** @var SM_Redirects|null Active 301 redirect collector */
	private $redirects = null;

	/** @var array|null Deferred 301 redirect entries resolved at finalize after parents/taxonomies/settings */
	private $pending_redirects = null;

	public function __construct( $logger = null, $mapper = null ) {
		$this->logger = $logger instanceof SM_Logger ? $logger : new SM_Logger();
		$this->mapper = $mapper instanceof SM_ID_Mapper ? $mapper : new SM_ID_Mapper();
	}

	public function set_conflict_policy( $policy ) {
		$p = sanitize_key( (string) $policy );
		$this->conflict_policy = in_array( $p, array( 'skip', 'update', 'merge_meta' ), true ) ? $p : 'skip';
	}

	public function set_anonymize_pii( $enabled ) {
		$this->anonymize_pii = (bool) $enabled;
	}

	private function track_created( $bucket, $value ) {
		if ( ! is_array( $this->journal ) || ! isset( $this->journal['entities'][ $bucket ] ) ) {
			return;
		}
		$this->journal['entities'][ $bucket ][] = $value;
	}

	private function is_meta_empty( $val ) {
		return '' === $val || null === $val || array() === $val;
	}

	private function track_post_redirect( $old_permalink_path, $new_post_id, $entity_type ) {
		if ( ! ( $this->redirects instanceof SM_Redirects ) || '' === (string) $old_permalink_path || (int) $new_post_id <= 0 ) {
			return;
		}
		$old_path = '/' . ltrim( (string) $old_permalink_path, '/' );
		if ( '/' === $old_path || false !== strpos( $old_path, '?' ) ) {
			return;
		}
		if ( is_array( $this->pending_redirects ) ) {
			$this->pending_redirects[] = array(
				'old_path'    => $old_path,
				'post_id'     => (int) $new_post_id,
				'entity_type' => (string) $entity_type,
			);
			return;
		}
		if ( function_exists( 'get_post_status' ) ) {
			$st = get_post_status( (int) $new_post_id );
			if ( $st && 'publish' !== $st ) {
				return;
			}
		}
		if ( function_exists( 'get_permalink' ) ) {
			$new_url = (string) get_permalink( (int) $new_post_id );
			$query   = '' !== $new_url ? parse_url( $new_url, PHP_URL_QUERY ) : null;
			if ( '' !== $new_url && ( null === $query || '' === (string) $query ) ) {
				$this->redirects->record( $old_path, $new_url, $entity_type, 301 );
			}
		}
	}

	public static function sort_terms_hierarchically( $terms ) {
		$by_id = array();
		foreach ( (array) $terms as $t ) {
			$by_id[ (int) $t['old_id'] ] = $t;
		}
		$depth_cache = array();
		$get_depth   = function ( $id ) use ( &$by_id, &$depth_cache, &$get_depth ) {
			if ( isset( $depth_cache[ $id ] ) ) {
				return $depth_cache[ $id ];
			}
			$depth   = 0;
			$curr    = $id;
			$visited = array();
			while ( isset( $by_id[ $curr ] ) && (int) $by_id[ $curr ]['parent'] > 0 && ! isset( $visited[ $curr ] ) ) {
				$visited[ $curr ] = true;
				$curr             = (int) $by_id[ $curr ]['parent'];
				$depth++;
			}
			$depth_cache[ $id ] = $depth;
			return $depth;
		};

		usort( $terms, function ( $a, $b ) use ( $get_depth ) {
			$da = $get_depth( (int) $a['old_id'] );
			$db = $get_depth( (int) $b['old_id'] );
			return $da === $db ? ( (int) $a['old_id'] <=> (int) $b['old_id'] ) : ( $da <=> $db );
		} );

		return $terms;
	}

	public function resolve_safe_author_id( $old_author_id, $mapper, $fallback_id = 1 ) {
		$mapped = $mapper->get( 'user', $old_author_id );
		if ( $mapped > 0 ) {
			return $mapped;
		}
		$fallback = (int) $fallback_id;
		if ( $fallback > 0 ) {
			return $fallback;
		}
		if ( function_exists( 'get_users' ) ) {
			$admins = get_users( array(
				'role'   => 'administrator',
				'number' => 1,
				'fields' => 'ID',
			) );
			if ( ! empty( $admins ) ) {
				$aid = is_object( $admins[0] ) ? (int) $admins[0]->ID : (int) $admins[0];
				if ( $aid > 0 ) {
					return $aid;
				}
			}
		}
		return 1;
	}

	public function restore_hashed_password( $user_id, $hashed_pass ) {
		global $wpdb;
		if ( $user_id <= 0 || ! SM_Security::is_valid_password_hash( $hashed_pass ) || ! isset( $wpdb ) ) {
			return false;
		}
		$sql = $wpdb->prepare(
			"UPDATE {$wpdb->users} SET user_pass = %s WHERE ID = %d",
			$hashed_pass,
			(int) $user_id
		);
		$ok = ( false !== $wpdb->query( $sql ) );
		if ( $ok && function_exists( 'clean_user_cache' ) ) {
			clean_user_cache( (int) $user_id );
		}
		return $ok;
	}

	public function find_existing_user_by_business_key( $email, $mobile = '' ) {
		$email          = sanitize_email( (string) $email );
		$is_real_email  = ( '' !== $email && is_email( $email ) );
		$is_placeholder = $is_real_email && (bool) preg_match( '/@(migrated\.local|example\.invalid)$/i', $email );
		if ( $is_real_email ) {
			$by_email = get_user_by( 'email', $email );
			if ( $by_email ) {
				return $by_email;
			}
		}

		$norm_mobile = SM_Security::normalize_mobile( $mobile );
		if ( strlen( $norm_mobile ) >= 7 && ! preg_match( '/^(\d)\1+$/', $norm_mobile ) ) {
			$tail10     = strlen( $norm_mobile ) >= 10 ? substr( $norm_mobile, -10 ) : $norm_mobile;
			$fa_digits  = array( '۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹' );
			$en_digits  = array( '0', '1', '2', '3', '4', '5', '6', '7', '8', '9' );
			$fa_tail10  = str_replace( $en_digits, $fa_digits, $tail10 );
			$candidates = get_users( array(
				'meta_query' => array(
					'relation' => 'OR',
					array( 'key' => '_sm_normalized_phone', 'value' => $norm_mobile ),
					array( 'key' => 'billing_phone', 'value' => $norm_mobile ),
					array( 'key' => 'billing_phone', 'value' => $tail10, 'compare' => 'LIKE' ),
					array( 'key' => 'billing_phone', 'value' => $fa_tail10, 'compare' => 'LIKE' ),
					array( 'key' => 'digits_phone', 'value' => $tail10, 'compare' => 'LIKE' ),
					array( 'key' => 'digits_phone_no', 'value' => $tail10, 'compare' => 'LIKE' ),
					array( 'key' => 'mobile', 'value' => $tail10, 'compare' => 'LIKE' ),
				),
				'number'     => 10,
			) );
			if ( ! empty( $candidates ) ) {
				foreach ( $candidates as $cand ) {
					$cand_norm   = SM_Security::normalize_mobile( get_user_meta( $cand->ID, '_sm_normalized_phone', true ) );
					$cand_bill   = SM_Security::normalize_mobile( get_user_meta( $cand->ID, 'billing_phone', true ) );
					$cand_dig    = SM_Security::normalize_mobile( get_user_meta( $cand->ID, 'digits_phone', true ) );
					$cand_dig_no = SM_Security::normalize_mobile( get_user_meta( $cand->ID, 'digits_phone_no', true ) );
					$cand_mob    = SM_Security::normalize_mobile( get_user_meta( $cand->ID, 'mobile', true ) );
					if ( $cand_norm === $norm_mobile || $cand_bill === $norm_mobile || $cand_dig === $norm_mobile || $cand_dig_no === $norm_mobile || $cand_mob === $norm_mobile ) {
						if ( $is_real_email && ! $is_placeholder && ! empty( $cand->user_email ) ) {
							$cand_email       = strtolower( trim( (string) $cand->user_email ) );
							$cand_placeholder = (bool) preg_match( '/@(migrated\.local|example\.invalid)$/i', $cand_email );
							if ( ! $cand_placeholder && $cand_email !== strtolower( $email ) ) {
								continue;
							}
						}
						return $cand;
					}
				}
			}
		}

		return false;
	}

	public function import_single_user( $record, $allowed_roles, $dry_run = false, $extra_user_meta = array(), $restore_passwords = true, $include_wallet = true ) {
		if ( $this->anonymize_pii && is_array( $record ) ) {
			$record            = SM_Crypto::anonymize_user_record( $record );
			$restore_passwords = false;
		}
		$allowed_roles = SM_Security::sanitize_allowed_roles( $allowed_roles, false );
		if ( ! SM_Security::is_user_eligible_for_migration( $record, $allowed_roles ) ) {
			$this->logger->warning( 'Blocked user import due to unapproved role', array( 'email' => isset( $record['user_email'] ) ? $record['user_email'] : '' ) );
			return array( 'action' => 'blocked_role', 'new_id' => 0 );
		}

		$email  = sanitize_email( isset( $record['user_email'] ) ? $record['user_email'] : '' );
		$mobile = SM_Security::extract_mobile_from_meta(
			isset( $record['meta'] ) && is_array( $record['meta'] ) ? $record['meta'] : array(),
			isset( $record['mobile'] ) ? (string) $record['mobile'] : ''
		);

		if ( ! is_email( $email ) && '' === $mobile ) {
			return array( 'action' => 'invalid_identity', 'new_id' => 0 );
		}

		$existing = $this->find_existing_user_by_business_key( $email, $mobile );
		if ( $existing ) {
			// BUG-07 fix: Never link a migrated customer record to an existing destination administrator or custom privileged role!
			if ( SM_Security::is_privileged_user( $existing ) ) {
				$this->logger->warning( 'Blocked admin email/mobile collision on destination user', array( 'email' => $email ) );
				return array( 'action' => 'admin_collision_blocked', 'new_id' => 0 );
			}
			$this->mapper->set( 'user', $record['old_id'], $existing->ID );
			if ( 'skip' === $this->conflict_policy || $dry_run ) {
				return array( 'action' => ( 'skip' === $this->conflict_policy ? 'skipped_duplicate' : 'dry_run_update' ), 'new_id' => (int) $existing->ID );
			}
			if ( 'update' === $this->conflict_policy && function_exists( 'wp_update_user' ) ) {
				wp_update_user( array(
					'ID'           => (int) $existing->ID,
					'display_name' => isset( $record['display_name'] ) ? sanitize_text_field( (string) $record['display_name'] ) : (string) $existing->display_name,
					'first_name'   => isset( $record['first_name'] ) ? sanitize_text_field( (string) $record['first_name'] ) : '',
					'last_name'    => isset( $record['last_name'] ) ? sanitize_text_field( (string) $record['last_name'] ) : '',
				) );
			}
			if ( ! empty( $record['meta'] ) && is_array( $record['meta'] ) ) {
				$clean_meta = SM_Meta_Filter::filter_user_meta( $record['meta'], $extra_user_meta, $include_wallet, false );
				foreach ( $clean_meta as $mk => $mv ) {
					if ( 'merge_meta' === $this->conflict_policy && ! $this->is_meta_empty( get_user_meta( $existing->ID, $mk, true ) ) ) {
						continue;
					}
					SM_Security::safe_update_meta( 'user', $existing->ID, $mk, SM_Security::safe_unserialize( $mv ) );
				}
			}
			update_user_meta( $existing->ID, '_sm_source_user_id', (int) $record['old_id'] );
			if ( '' !== $mobile ) {
				update_user_meta( $existing->ID, '_sm_normalized_phone', $mobile );
			}
			return array( 'action' => 'updated', 'new_id' => (int) $existing->ID );
		}

		if ( $dry_run ) {
			return array( 'action' => 'dry_run_create', 'new_id' => 0 );
		}

		$clean_roles = array();
		if ( ! empty( $record['roles'] ) ) {
			foreach ( array_values( array_filter( array_map( 'sanitize_key', (array) $record['roles'] ) ) ) as $rk ) {
				if ( in_array( $rk, $allowed_roles, true ) && ! in_array( $rk, SM_Security::FORBIDDEN_DEFAULT_ROLES, true ) ) {
					$clean_roles[] = $rk;
				}
			}
		}
		$clean_roles = array_values( array_unique( $clean_roles ) );
		if ( empty( $clean_roles ) ) {
			return array( 'action' => 'blocked_role', 'new_id' => 0 );
		}

		$raw_login = ! empty( $record['user_login'] ) ? $record['user_login'] : ( '' !== $mobile ? $mobile : $email );
		$login     = function_exists( 'sanitize_user' ) ? sanitize_user( $raw_login, true ) : sanitize_text_field( $raw_login );
		if ( '' === $login ) {
			$login = 'customer_' . (int) $record['old_id'];
		}
		$login = substr( $login, 0, 60 );
		if ( get_user_by( 'login', $login ) ) {
			$suffix = '_' . (int) $record['old_id'];
			$base   = substr( $login, 0, max( 1, 60 - strlen( $suffix ) ) );
			$login  = $base . $suffix;
			$idx    = 1;
			while ( get_user_by( 'login', $login ) && $idx <= 50 ) {
				$idx_suf = '_' . (int) $record['old_id'] . '_' . $idx;
				$login   = substr( $base, 0, max( 1, 60 - strlen( $idx_suf ) ) ) . $idx_suf;
				$idx++;
			}
		}

		// BUG-08 fix: Guard empty or 0000-00-00 registration dates under MySQL strict mode
		$registered = isset( $record['user_registered'] ) ? trim( (string) $record['user_registered'] ) : '';
		if ( '' === $registered || strpos( $registered, '0000-00-00' ) === 0 ) {
			$registered = gmdate( 'Y-m-d H:i:s' );
		}

		if ( function_exists( 'add_filter' ) ) {
			add_filter( 'send_password_change_email', '__return_false', 999 );
			add_filter( 'send_email_change_email', '__return_false', 999 );
		}

		try {
			$primary_role = $clean_roles[0];
			$new_id       = wp_insert_user( array(
				'user_login'      => $login,
				'user_email'      => is_email( $email ) ? $email : ( $mobile . '@migrated.local' ),
				'user_pass'       => SM_Security::generate_safe_password(),
				'display_name'    => isset( $record['display_name'] ) ? sanitize_text_field( $record['display_name'] ) : $login,
				'first_name'      => isset( $record['first_name'] ) ? sanitize_text_field( $record['first_name'] ) : '',
				'last_name'       => isset( $record['last_name'] ) ? sanitize_text_field( $record['last_name'] ) : '',
				'user_registered' => $registered,
				'role'            => $primary_role,
			) );
		} finally {
			if ( function_exists( 'remove_filter' ) ) {
				remove_filter( 'send_password_change_email', '__return_false', 999 );
				remove_filter( 'send_email_change_email', '__return_false', 999 );
			}
		}

		if ( is_wp_error( $new_id ) ) {
			$this->logger->warning( 'user_insert_error: ' . $new_id->get_error_message(), array( 'old_id' => $record['old_id'], 'login' => $login ) );
			return array( 'action' => 'error', 'new_id' => 0, 'error' => $new_id->get_error_message() );
		}

		// Preserve secondary eligible roles beyond $clean_roles[0]
		if ( count( $clean_roles ) > 1 && function_exists( 'get_userdata' ) ) {
			$uobj = get_userdata( $new_id );
			if ( $uobj && method_exists( $uobj, 'add_role' ) ) {
				foreach ( array_slice( $clean_roles, 1 ) as $sec_role ) {
					$uobj->add_role( $sec_role );
				}
			}
		}

		if ( $restore_passwords && ! empty( $record['user_pass'] ) ) {
			$this->restore_hashed_password( $new_id, $record['user_pass'] );
		}

		if ( ! empty( $record['meta'] ) && is_array( $record['meta'] ) ) {
			$clean_meta = SM_Meta_Filter::filter_user_meta( $record['meta'], $extra_user_meta, $include_wallet, false );
			foreach ( $clean_meta as $mk => $mv ) {
				$val = SM_Security::safe_unserialize( $mv );
				SM_Security::safe_update_meta( 'user', $new_id, $mk, $val );
			}
		}

		update_user_meta( $new_id, '_sm_source_user_id', (int) $record['old_id'] );
		if ( '' !== $mobile ) {
			update_user_meta( $new_id, '_sm_normalized_phone', $mobile );
		}

		$this->mapper->set( 'user', $record['old_id'], $new_id );
		$this->track_created( 'users', (int) $new_id );
		return array( 'action' => 'created', 'new_id' => (int) $new_id );
	}

	public function import_wallet_transactions( $transactions, $dry_run = false ) {
		global $wpdb;
		$imported = 0;
		if ( empty( $transactions ) || ! isset( $wpdb ) || ! method_exists( $wpdb, 'get_var' ) ) {
			return $imported;
		}
		$table = $wpdb->prefix . 'woo_wallet_transactions';
		$like  = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( $table ) : $table;
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $like ) );
		if ( $found !== $table ) {
			return $imported;
		}
		foreach ( (array) $transactions as $tx ) {
			$old_uid = isset( $tx['user_old_id'] ) ? (int) $tx['user_old_id'] : 0;
			$new_uid = $this->mapper->get( 'user', $old_uid );
			if ( $dry_run ) {
				if ( $old_uid > 0 ) {
					$imported++;
				}
				continue;
			}
			if ( $new_uid <= 0 ) {
				continue;
			}
			$marker = '[SM-TX#' . (int) $tx['old_transaction_id'] . ']';
			$exists = (int) $wpdb->get_var( $wpdb->prepare(
				"SELECT COUNT(*) FROM {$table} WHERE user_id = %d AND details LIKE %s",
				$new_uid,
				'%' . $marker . '%'
			) );
			if ( $exists > 0 ) {
				continue;
			}
			$details = trim( (string) $tx['details'] . ' ' . $marker );
			if ( method_exists( $wpdb, 'insert' ) ) {
				$ins_res = $wpdb->insert(
					$table,
					array(
						'user_id'    => $new_uid,
						'type'       => sanitize_key( $tx['type'] ),
						'amount'     => (float) $tx['amount'],
						'balance'    => (float) $tx['balance'],
						'currency'   => sanitize_text_field( $tx['currency'] ),
						'details'    => $details,
						'created_by' => 0,
						'deleted'    => (int) $tx['deleted'],
						'date'       => sanitize_text_field( $tx['date'] ),
					),
					array( '%d', '%s', '%f', '%f', '%s', '%s', '%d', '%d', '%s' )
				);
				if ( false !== $ins_res && (int) $ins_res > 0 ) {
					if ( ! empty( $wpdb->insert_id ) ) {
						$this->track_created( 'wallet_tx', (int) $wpdb->insert_id );
					}
					$imported++;
				}
			}
		}
		return $imported;
	}

	private function ensure_wp_image_includes() {
		if ( defined( 'ABSPATH' ) ) {
			foreach ( array( 'wp-admin/includes/file.php', 'wp-admin/includes/media.php', 'wp-admin/includes/image.php' ) as $rel_inc ) {
				$p = ABSPATH . $rel_inc;
				if ( file_exists( $p ) ) {
					require_once $p;
				}
			}
		}
	}

	public function register_media_attachment( $dest_file, $title = '', $alt = '', $sha256 = '', $caption = '', $description = '', &$was_created = false ) {
		$was_created = false;
		if ( ! file_exists( $dest_file ) ) {
			return 0;
		}
		if ( '' !== $sha256 && function_exists( 'get_posts' ) ) {
			$existing = get_posts( array(
				'post_type'        => 'attachment',
				'post_status'      => array( 'inherit', 'private' ),
				'meta_key'         => '_sm_source_media_hash',
				'meta_value'       => $sha256,
				'posts_per_page'   => 1,
				'fields'           => 'ids',
				'suppress_filters' => true,
			) );
			if ( ! empty( $existing ) ) {
				$dup_id   = (int) $existing[0];
				$dup_file = function_exists( 'get_attached_file' ) ? get_attached_file( $dup_id ) : '';
				if ( is_string( $dup_file ) && '' !== $dup_file && file_exists( $dup_file ) ) {
					return $dup_id;
				}
			}
		}

		$this->ensure_wp_image_includes();

		$filetype = function_exists( 'wp_check_filetype' ) ? wp_check_filetype( basename( $dest_file ), null ) : array( 'type' => 'image/jpeg' );
		$mime     = ! empty( $filetype['type'] ) ? $filetype['type'] : '';
		if ( '' === $mime ) {
			$ext_map = array( 'webp' => 'image/webp', 'avif' => 'image/avif', 'svg' => 'image/svg+xml', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif', 'pdf' => 'application/pdf' );
			$ext_low = strtolower( pathinfo( $dest_file, PATHINFO_EXTENSION ) );
			$mime    = isset( $ext_map[ $ext_low ] ) ? $ext_map[ $ext_low ] : 'application/octet-stream';
		}
		$upload       = wp_upload_dir();
		$norm_base    = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) . '/';
		$norm_dest    = SM_Security::normalize_path( $dest_file );
		$rel_for_guid = ( 0 === stripos( $norm_dest, $norm_base ) )
			? ltrim( substr( $norm_dest, strlen( $norm_base ) ), '/' )
			: basename( $norm_dest );
		$guid    = rtrim( (string) $upload['baseurl'], '/' ) . '/' . $rel_for_guid;
		$att_id  = wp_insert_attachment( array(
			'guid'           => $guid,
			'post_mime_type' => $mime,
			'post_title'     => '' !== $title ? sanitize_text_field( $title ) : basename( $dest_file ),
			'post_excerpt'   => '' !== $caption ? sanitize_text_field( $caption ) : '',
			'post_content'   => '' !== $description ? ( function_exists( 'wp_kses_post' ) ? wp_kses_post( $description ) : sanitize_text_field( $description ) ) : '',
			'post_status'    => 'inherit',
		), $dest_file );

		if ( is_wp_error( $att_id ) || ! $att_id ) {
			return 0;
		}
		$was_created = true;

		if ( 'image/svg+xml' !== $mime && function_exists( 'wp_generate_attachment_metadata' ) ) {
			$meta = wp_generate_attachment_metadata( $att_id, $dest_file );
			if ( function_exists( 'wp_update_attachment_metadata' ) && ! empty( $meta ) ) {
				wp_update_attachment_metadata( $att_id, $meta );
			}
		}

		if ( '' !== $alt ) {
			SM_Security::safe_update_meta( 'post', $att_id, '_wp_attachment_image_alt', sanitize_text_field( $alt ) );
		}
		if ( '' !== $sha256 ) {
			SM_Security::safe_update_meta( 'post', $att_id, '_sm_source_media_hash', $sha256 );
		}

		return (int) $att_id;
	}

	public function ensure_attribute_taxonomies( $attributes, $dry_run = false ) {
		if ( $dry_run || ! function_exists( 'wc_create_attribute' ) ) {
			return;
		}
		foreach ( (array) $attributes as $attr ) {
			$slug     = sanitize_key( $attr['slug'] );
			$taxonomy = 'pa_' . $slug;
			if ( function_exists( 'taxonomy_exists' ) && taxonomy_exists( $taxonomy ) ) {
				continue;
			}
			wc_create_attribute( array(
				'name'         => sanitize_text_field( $attr['name'] ),
				'slug'         => $slug,
				'type'         => ! empty( $attr['type'] ) ? sanitize_key( $attr['type'] ) : 'select',
				'order_by'     => ! empty( $attr['order_by'] ) ? sanitize_key( $attr['order_by'] ) : 'menu_order',
				'has_archives' => ! empty( $attr['has_archives'] ),
			) );
			if ( function_exists( 'register_taxonomy' ) ) {
				register_taxonomy( $taxonomy, array( 'product' ), array( 'hierarchical' => false, 'show_ui' => false ) );
			}
		}
		if ( function_exists( 'delete_transient' ) ) {
			delete_transient( 'wc_attribute_taxonomies' );
		}
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'wc_attribute_taxonomies', 'woocommerce' );
		}
	}

	public function resolve_product_id_by_business_key( $old_id, $sku = '', $slug = '', $is_variation = false ) {
		$map_type = $is_variation ? 'variation' : 'product';
		$mapped   = $this->mapper->get( $map_type, $old_id );
		if ( $mapped > 0 ) {
			return $mapped;
		}
		$expected_ptype = $is_variation ? 'product_variation' : 'product';
		if ( (int) $old_id > 0 && function_exists( 'get_posts' ) ) {
			$by_src = get_posts( array(
				'post_type'        => $expected_ptype,
				'post_status'      => $is_variation ? array( 'publish', 'private' ) : 'any',
				'meta_key'         => $is_variation ? '_sm_source_variation_id' : '_sm_source_product_id',
				'meta_value'       => (int) $old_id,
				'posts_per_page'   => 1,
				'fields'           => 'ids',
				'suppress_filters' => true,
			) );
			if ( ! empty( $by_src ) ) {
				$found_src = (int) $by_src[0];
				$this->mapper->set( $map_type, $old_id, $found_src );
				return $found_src;
			}
		}
		if ( '' !== (string) $sku && function_exists( 'wc_get_product_id_by_sku' ) ) {
			$by_sku = (int) wc_get_product_id_by_sku( $sku );
			if ( $by_sku > 0 ) {
				$sku_pt = function_exists( 'get_post_type' ) ? (string) get_post_type( $by_sku ) : '';
				if ( '' === $sku_pt || $sku_pt === $expected_ptype ) {
					$this->mapper->set( $map_type, $old_id, $by_sku );
					return $by_sku;
				}
			}
		}
		if ( ! $is_variation && '' !== trim( (string) $slug ) && function_exists( 'get_page_by_path' ) ) {
			$decoded = $this->safe_slug( $slug );
			$by_slug = '' !== $decoded ? get_page_by_path( $decoded, OBJECT, 'product' ) : null;
			if ( ! $by_slug && $decoded !== (string) $slug ) {
				$by_slug = get_page_by_path( $slug, OBJECT, 'product' );
			}
			if ( $by_slug && ! empty( $by_slug->ID ) ) {
				$this->mapper->set( 'product', $old_id, (int) $by_slug->ID );
				return (int) $by_slug->ID;
			}
		}
		return 0;
	}

	/**
	 * Safely normalize Persian/UTF-8 or already URL-encoded slugs without double-encoding (BUG-11).
	 */
	private function safe_slug( $raw_slug ) {
		$decoded = urldecode( (string) $raw_slug );
		return function_exists( 'sanitize_title' ) ? sanitize_title( $decoded ) : $decoded;
	}

	/**
	 * Safely assign taxonomy terms to a post/product:
	 * Resolves integer term_ids for hierarchical taxonomies (product_cat, category, etc.)
	 * and decoded Persian slugs for flat taxonomies so duplicate garbage terms are never created.
	 */
	private function set_object_terms_safe( $object_id, $slugs, $taxonomy ) {
		if ( empty( $slugs ) || ! function_exists( 'wp_set_object_terms' ) ) {
			return;
		}
		$is_hier = function_exists( 'is_taxonomy_hierarchical' ) ? is_taxonomy_hierarchical( $taxonomy ) : in_array( $taxonomy, array( 'product_cat', 'category' ), true );
		if ( $is_hier && function_exists( 'get_term_by' ) ) {
			$resolved_ids = array();
			foreach ( (array) $slugs as $s ) {
				$dec  = $this->safe_slug( $s );
				$tobj = '' !== $dec ? get_term_by( 'slug', $dec, $taxonomy ) : false;
				if ( ! $tobj && '' !== (string) $s ) {
					$tobj = get_term_by( 'slug', (string) $s, $taxonomy );
				}
				if ( $tobj && ! is_wp_error( $tobj ) ) {
					$resolved_ids[] = (int) $tobj->term_id;
				}
			}
			if ( ! empty( $resolved_ids ) ) {
				wp_set_object_terms( $object_id, array_values( array_unique( $resolved_ids ) ), $taxonomy );
				return;
			}
		}
		$decoded_slugs = array_map( array( $this, 'safe_slug' ), (array) $slugs );
		wp_set_object_terms( $object_id, $decoded_slugs, $taxonomy );
	}


	/**
	 * Safely apply SEO metadata: remaps OpenGraph image & canonical URLs (MED-10)
	 * and remaps primary category term IDs (MED-11).
	 */
	private function apply_seo_meta_safe( $post_id, $seo_meta, $remapper, $remap_urls, $merge_only = false ) {
		$url_keys  = array( '_yoast_wpseo_canonical', '_yoast_wpseo_opengraph-image', 'rank_math_canonical_url', 'rank_math_facebook_image', '_seopress_robots_canonical', '_aioseo_canonical_url' );
		$term_keys = array( '_yoast_wpseo_primary_product_cat', '_yoast_wpseo_primary_category', 'rank_math_primary_product_cat', 'rank_math_primary_category' );
		foreach ( (array) $seo_meta as $sk => $sv ) {
			if ( SM_Meta_Filter::is_blocked_key( $sk ) ) {
				continue;
			}
			if ( $merge_only && function_exists( 'get_post_meta' ) && ! $this->is_meta_empty( get_post_meta( $post_id, $sk, true ) ) ) {
				continue;
			}
			$sv = SM_Security::safe_unserialize( $sv );
			if ( in_array( $sk, $term_keys, true ) && is_numeric( $sv ) ) {
				$nt = $this->mapper->get( 'term', (int) $sv );
				if ( $nt > 0 ) {
					$sv = $nt;
				}
			} elseif ( $remap_urls && $remapper && in_array( $sk, $url_keys, true ) && is_string( $sv ) ) {
				$sv = $remapper->remap_content( $sv );
			}
			SM_Security::safe_update_meta( 'post', $post_id, $sk, $sv );
		}
	}

	public function import_products( $products, $remapper, $dry_run = false, &$pending_relations = array(), $features = array() ) {
		$stats      = array( 'created' => 0, 'updated' => 0, 'skipped' => 0, 'variations' => 0 );
		$remap_urls = ! isset( $features['remap_urls'] ) || ! empty( $features['remap_urls'] );
		$import_seo = ! isset( $features['seo_meta'] ) || ! empty( $features['seo_meta'] );

		if ( function_exists( 'add_filter' ) ) {
			add_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
			add_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
		}
		if ( function_exists( 'wp_defer_term_counting' ) ) {
			wp_defer_term_counting( true );
		}

		try {
			foreach ( (array) $products as $prod ) {
				$sku      = ! empty( $prod['sku'] ) ? (string) $prod['sku'] : ( isset( $prod['meta']['_sku'] ) ? (string) $prod['meta']['_sku'] : '' );
				$existing = $this->resolve_product_id_by_business_key( $prod['old_id'], $sku, $prod['post_name'], false );

				if ( $existing > 0 && 'skip' === $this->conflict_policy ) {
					$stats['skipped']++;
					foreach ( (array) ( isset( $prod['variations'] ) ? $prod['variations'] : array() ) as $var ) {
						$v_sku = ! empty( $var['sku'] ) ? (string) $var['sku'] : ( isset( $var['meta']['_sku'] ) ? (string) $var['meta']['_sku'] : '' );
						$this->resolve_product_id_by_business_key( $var['old_id'], $v_sku, '', true );
					}
					continue;
				}
				if ( $dry_run ) {
					if ( $existing > 0 ) {
						$stats['updated']++;
					} else {
						$stats['created']++;
					}
					$stats['variations'] += count( (array) ( isset( $prod['variations'] ) ? $prod['variations'] : array() ) );
					continue;
				}
				if ( ! function_exists( 'wp_insert_post' ) ) {
					continue;
				}

				$is_update = ( $existing > 0 );
				if ( $is_update ) {
					$new_id = $existing;
					if ( 'update' === $this->conflict_policy && function_exists( 'wp_update_post' ) ) {
						$upd_args = array(
							'ID'           => $new_id,
							'post_title'   => sanitize_text_field( $prod['post_title'] ),
							'post_content' => $remap_urls ? $remapper->remap_content( $prod['post_content'] ) : $prod['post_content'],
							'post_excerpt' => $remap_urls ? $remapper->remap_content( $prod['post_excerpt'] ) : $prod['post_excerpt'],
							'post_status'  => SM_Security::sanitize_post_status( isset( $prod['post_status'] ) ? $prod['post_status'] : 'publish' ),
							'menu_order'   => (int) $prod['menu_order'],
						);
						if ( function_exists( 'wp_slash' ) ) {
							$upd_args = wp_slash( $upd_args );
						}
						wp_update_post( $upd_args );
					}
					$stats['updated']++;
				} else {
					$prod_args = array(
						'post_type'      => 'product',
						'post_title'     => sanitize_text_field( $prod['post_title'] ),
						'post_name'      => $this->safe_slug( $prod['post_name'] ),
						'post_content'   => $remap_urls ? $remapper->remap_content( $prod['post_content'] ) : $prod['post_content'],
						'post_excerpt'   => $remap_urls ? $remapper->remap_content( $prod['post_excerpt'] ) : $prod['post_excerpt'],
						'post_status'    => SM_Security::sanitize_post_status( isset( $prod['post_status'] ) ? $prod['post_status'] : 'publish' ),
						'menu_order'     => isset( $prod['menu_order'] ) ? (int) $prod['menu_order'] : 0,
						'comment_status' => ! empty( $prod['comment_status'] ) ? sanitize_key( (string) $prod['comment_status'] ) : 'open',
					);
					if ( ! empty( $prod['post_date'] ) && strpos( (string) $prod['post_date'], '0000-00-00' ) !== 0 ) {
						$prod_args['post_date'] = (string) $prod['post_date'];
					}
					if ( ! empty( $prod['post_date_gmt'] ) && strpos( (string) $prod['post_date_gmt'], '0000-00-00' ) !== 0 ) {
						$prod_args['post_date_gmt'] = (string) $prod['post_date_gmt'];
					}
					if ( function_exists( 'wp_slash' ) ) {
						$prod_args = wp_slash( $prod_args );
					}
					$new_id = wp_insert_post( $prod_args, true );

					if ( is_wp_error( $new_id ) ) {
						$this->logger->warning( 'Product import error: ' . $new_id->get_error_message(), array( 'old_id' => $prod['old_id'] ) );
						continue;
					}
					$this->mapper->set( 'product', $prod['old_id'], $new_id );
					$this->track_created( 'products', (int) $new_id );
					$stats['created']++;
				}
				update_post_meta( $new_id, '_sm_source_product_id', (int) $prod['old_id'] );
				if ( ! empty( $prod['permalink_path'] ) ) {
					$this->track_post_redirect( $prod['permalink_path'], $new_id, 'product' );
				}

				if ( ! $is_update || 'update' === $this->conflict_policy ) {
					$taxonomies = isset( $prod['taxonomies'] ) && is_array( $prod['taxonomies'] ) ? $prod['taxonomies'] : array();
					if ( empty( $taxonomies['product_type'] ) ) {
						$taxonomies['product_type'] = ! empty( $prod['variations'] ) ? array( 'variable' ) : array( 'simple' );
					}
					foreach ( $taxonomies as $tax => $slugs ) {
						if ( ! empty( $slugs ) && function_exists( 'wp_set_object_terms' ) ) {
							if ( function_exists( 'taxonomy_exists' ) && ! taxonomy_exists( $tax ) && function_exists( 'register_taxonomy' ) ) {
								$is_pa = ( 0 === strpos( (string) $tax, 'pa_' ) );
								register_taxonomy( $tax, array( 'product' ), array( 'public' => ! $is_pa, 'hierarchical' => ! $is_pa && 'product_tag' !== $tax, 'show_ui' => ! $is_pa ) );
							}
							$this->set_object_terms_safe( $new_id, $slugs, $tax );
						}
					}
				}
				$merge_only        = ( $is_update && 'merge_meta' === $this->conflict_policy );
				$product_seo_batch = array();
				if ( $import_seo && ! empty( $prod['seo_meta'] ) && is_array( $prod['seo_meta'] ) ) {
					foreach ( $prod['seo_meta'] as $smk => $smv ) {
						if ( ! SM_Meta_Filter::is_blocked_key( $smk ) ) {
							$product_seo_batch[ $smk ] = $smv;
						}
					}
				}
				foreach ( (array) ( isset( $prod['meta'] ) ? $prod['meta'] : array() ) as $mk => $mv ) {
					if ( SM_Meta_Filter::is_blocked_key( $mk ) ) {
						continue;
					}
					if ( in_array( $mk, SM_Meta_Filter::ALLOWED_SEO_META, true ) ) {
						if ( $import_seo ) {
							$product_seo_batch[ $mk ] = $mv;
						}
						continue;
					}
					if ( in_array( $mk, array( '_thumbnail_id', '_product_image_gallery', '_upsell_ids', '_crosssell_ids', '_children' ), true ) ) {
						if ( '_upsell_ids' === $mk || '_crosssell_ids' === $mk || '_children' === $mk ) {
							$pending_relations[ $new_id ][ $mk ] = SM_Security::safe_unserialize( $mv );
						}
						continue;
					}
					if ( $merge_only && ! $this->is_meta_empty( get_post_meta( $new_id, $mk, true ) ) ) {
						continue;
					}
					$val = SM_Security::safe_unserialize( $mv );
					if ( $remap_urls && '_downloadable_files' === $mk && is_array( $val ) ) {
						foreach ( $val as &$dl ) {
							if ( ! empty( $dl['file'] ) ) {
								$dl['file'] = $remapper->remap_content( $dl['file'] );
							}
						}
						unset( $dl );
					} elseif ( $remap_urls && $remapper ) {
						$val = $this->remap_meta_value( $val, $remapper, true );
					}
					SM_Security::safe_update_meta( 'post', $new_id, $mk, $val );
				}
				if ( $import_seo && ! empty( $product_seo_batch ) ) {
					$this->apply_seo_meta_safe( $new_id, $product_seo_batch, $remapper, $remap_urls, $merge_only );
				}
				if ( ! empty( $prod['thumbnail_id'] ) ) {
					$new_thumb = $this->mapper->get( 'media', $prod['thumbnail_id'] );
					if ( $new_thumb > 0 && ( ! $merge_only || $this->is_meta_empty( get_post_meta( $new_id, '_thumbnail_id', true ) ) ) ) {
						update_post_meta( $new_id, '_thumbnail_id', $new_thumb );
					}
				}
				if ( ! empty( $prod['gallery_ids'] ) ) {
					$new_gal = array();
					foreach ( (array) $prod['gallery_ids'] as $old_gid ) {
						$ng = $this->mapper->get( 'media', $old_gid );
						if ( $ng > 0 ) {
							$new_gal[] = $ng;
						}
					}
					if ( ! empty( $new_gal ) && ( ! $merge_only || $this->is_meta_empty( get_post_meta( $new_id, '_product_image_gallery', true ) ) ) ) {
						update_post_meta( $new_id, '_product_image_gallery', implode( ',', $new_gal ) );
					}
				}
				foreach ( (array) ( isset( $prod['variations'] ) ? $prod['variations'] : array() ) as $var ) {
					$v_sku      = ! empty( $var['sku'] ) ? (string) $var['sku'] : ( isset( $var['meta']['_sku'] ) ? (string) $var['meta']['_sku'] : '' );
					$existing_v = 0;
					if ( ! empty( $var['old_id'] ) && function_exists( 'get_posts' ) ) {
						$by_vsrc = get_posts( array(
							'post_type'        => 'product_variation',
							'post_status'      => array( 'publish', 'private' ),
							'post_parent'      => $new_id,
							'meta_key'         => '_sm_source_variation_id',
							'meta_value'       => (int) $var['old_id'],
							'posts_per_page'   => 1,
							'fields'           => 'ids',
							'suppress_filters' => true,
						) );
						if ( ! empty( $by_vsrc ) ) {
							$existing_v = (int) $by_vsrc[0];
						}
					}
					if ( $existing_v <= 0 && '' !== $v_sku && function_exists( 'wc_get_product_id_by_sku' ) ) {
						$cand_v = (int) wc_get_product_id_by_sku( $v_sku );
						if ( $cand_v > 0 ) {
							$cand_pt  = function_exists( 'get_post_type' ) ? (string) get_post_type( $cand_v ) : '';
							$cand_par = function_exists( 'wp_get_post_parent_id' ) ? (int) wp_get_post_parent_id( $cand_v ) : $new_id;
							if ( ( '' === $cand_pt || 'product_variation' === $cand_pt ) && ( $cand_par <= 0 || $cand_par === $new_id ) ) {
								$existing_v = $cand_v;
							}
						}
					}
					if ( $existing_v > 0 && 'skip' === $this->conflict_policy ) {
						$this->mapper->set( 'variation', $var['old_id'], $existing_v );
						continue;
					}
					if ( $existing_v > 0 ) {
						$vid = $existing_v;
						if ( 'update' === $this->conflict_policy && function_exists( 'wp_update_post' ) ) {
							$vupd = array(
								'ID'          => $vid,
								'post_title'  => sanitize_text_field( $var['post_title'] ),
								'post_status' => SM_Security::sanitize_post_status( isset( $var['post_status'] ) ? $var['post_status'] : 'publish' ),
								'menu_order'  => (int) $var['menu_order'],
							);
							if ( function_exists( 'wp_slash' ) ) {
								$vupd = wp_slash( $vupd );
							}
							wp_update_post( $vupd );
						}
						$this->mapper->set( 'variation', $var['old_id'], $vid );
					} else {
						$var_args = array(
							'post_type'   => 'product_variation',
							'post_parent' => $new_id,
							'post_title'  => sanitize_text_field( $var['post_title'] ),
							'post_status' => SM_Security::sanitize_post_status( isset( $var['post_status'] ) ? $var['post_status'] : 'publish' ),
							'menu_order'  => (int) $var['menu_order'],
						);
						if ( function_exists( 'wp_slash' ) ) {
							$var_args = wp_slash( $var_args );
						}
						$vid = wp_insert_post( $var_args, true );
						if ( is_wp_error( $vid ) ) {
							continue;
						}
						$this->mapper->set( 'variation', $var['old_id'], $vid );
						$this->track_created( 'variations', (int) $vid );
						$stats['variations']++;
					}
					update_post_meta( $vid, '_sm_source_variation_id', (int) $var['old_id'] );
					$v_merge = ( $existing_v > 0 && 'merge_meta' === $this->conflict_policy );
					foreach ( (array) $var['meta'] as $vmk => $vmv ) {
						if ( SM_Meta_Filter::is_blocked_key( $vmk ) ) {
							continue;
						}
						if ( '_thumbnail_id' === $vmk ) {
							$vt = $this->mapper->get( 'media', $vmv );
							if ( $vt > 0 && ( ! $v_merge || $this->is_meta_empty( get_post_meta( $vid, '_thumbnail_id', true ) ) ) ) {
								update_post_meta( $vid, '_thumbnail_id', $vt );
							}
							continue;
						}
						if ( $v_merge && ! $this->is_meta_empty( get_post_meta( $vid, $vmk, true ) ) ) {
							continue;
						}
						$val = SM_Security::safe_unserialize( $vmv );
						if ( $remap_urls && '_downloadable_files' === $vmk && is_array( $val ) ) {
							foreach ( $val as &$dl ) {
								if ( ! empty( $dl['file'] ) ) {
									$dl['file'] = $remapper->remap_content( $dl['file'] );
								}
							}
							unset( $dl );
						} elseif ( $remap_urls && $remapper ) {
							$val = $this->remap_meta_value( $val, $remapper, true );
						}
						SM_Security::safe_update_meta( 'post', $vid, $vmk, $val );
					}
				}
				if ( ! empty( $prod['variations'] ) && class_exists( 'WC_Product_Variable' ) && method_exists( 'WC_Product_Variable', 'sync' ) ) {
					WC_Product_Variable::sync( $new_id );
				}
			}
		} finally {
			if ( function_exists( 'remove_filter' ) ) {
				remove_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
				remove_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
			}
			if ( function_exists( 'wp_defer_term_counting' ) ) {
				wp_defer_term_counting( false );
			}
		}

		return $stats;
	}

	public function apply_pending_product_relations( $pending_relations ) {
		foreach ( (array) $pending_relations as $new_pid => $rel_map ) {
			foreach ( (array) $rel_map as $meta_key => $old_ids ) {
				if ( 'merge_meta' === $this->conflict_policy && function_exists( 'get_post_meta' ) && ! $this->is_meta_empty( get_post_meta( (int) $new_pid, $meta_key, true ) ) ) {
					continue;
				}
				$remapped = array();
				foreach ( (array) $old_ids as $oid ) {
					$nid = $this->mapper->get( 'product', $oid );
					if ( $nid > 0 ) {
						$remapped[] = $nid;
					}
				}
				if ( ! empty( $remapped ) ) {
					SM_Security::safe_update_meta( 'post', (int) $new_pid, $meta_key, $remapped );
				}
			}
		}
	}

	public function import_posts( $posts, $remapper, $fallback_author = 1, $dry_run = false, $features = array(), &$pending_parents = array() ) {
		$stats      = array( 'created' => 0, 'updated' => 0, 'skipped' => 0 );
		$remap_urls = ! isset( $features['remap_urls'] ) || ! empty( $features['remap_urls'] );
		$import_seo = ! isset( $features['seo_meta'] ) || ! empty( $features['seo_meta'] );

		if ( function_exists( 'add_filter' ) ) {
			add_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
			add_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
		}
		try {
			foreach ( (array) $posts as $post ) {
				$raw_slug     = isset( $post['post_name'] ) ? trim( (string) $post['post_name'] ) : '';
				$decoded_slug = '' !== $raw_slug ? $this->safe_slug( $raw_slug ) : '';
				$existing_id  = 0;
				if ( ! empty( $post['old_id'] ) && function_exists( 'get_posts' ) ) {
					$by_src = get_posts( array(
						'post_type'        => 'post',
						'post_status'      => 'any',
						'meta_key'         => '_sm_source_post_id',
						'meta_value'       => (int) $post['old_id'],
						'posts_per_page'   => 1,
						'fields'           => 'ids',
						'suppress_filters' => true,
					) );
					if ( ! empty( $by_src ) ) {
						$existing_id = (int) $by_src[0];
					}
				}
				if ( $existing_id <= 0 && '' !== $decoded_slug && function_exists( 'get_page_by_path' ) ) {
					$existing = get_page_by_path( $decoded_slug, OBJECT, 'post' );
					if ( ! $existing && $raw_slug !== $decoded_slug ) {
						$existing = get_page_by_path( $raw_slug, OBJECT, 'post' );
					}
					if ( $existing && ! empty( $existing->ID ) ) {
						$existing_id = (int) $existing->ID;
					}
				}
				if ( $existing_id > 0 && 'skip' === $this->conflict_policy ) {
					$this->mapper->set( 'post', $post['old_id'], $existing_id );
					$stats['skipped']++;
					continue;
				}
				if ( $dry_run ) {
					if ( $existing_id > 0 ) {
						$stats['updated']++;
					} else {
						$stats['created']++;
					}
					continue;
				}
				if ( ! function_exists( 'wp_insert_post' ) ) {
					continue;
				}
				$is_update     = ( $existing_id > 0 );
				$mapped_parent = ! empty( $post['post_parent'] ) ? $this->mapper->get( 'post', (int) $post['post_parent'] ) : 0;
				if ( $is_update ) {
					$new_id = $existing_id;
					if ( 'update' === $this->conflict_policy && function_exists( 'wp_update_post' ) ) {
						$upd_args = array(
							'ID'           => $new_id,
							'post_title'   => sanitize_text_field( (string) $post['post_title'] ),
							'post_content' => $remap_urls ? $remapper->remap_content( (string) $post['post_content'] ) : (string) $post['post_content'],
							'post_excerpt' => $remap_urls ? $remapper->remap_content( (string) $post['post_excerpt'] ) : (string) $post['post_excerpt'],
							'post_status'  => SM_Security::sanitize_post_status( isset( $post['post_status'] ) ? $post['post_status'] : 'publish' ),
							'menu_order'   => isset( $post['menu_order'] ) ? (int) $post['menu_order'] : 0,
						);
						if ( function_exists( 'wp_slash' ) ) {
							$upd_args = wp_slash( $upd_args );
						}
						wp_update_post( $upd_args );
					}
					$this->mapper->set( 'post', $post['old_id'], $new_id );
					$stats['updated']++;
				} else {
					$post_args = array(
						'post_type'      => 'post',
						'post_title'     => sanitize_text_field( (string) $post['post_title'] ),
						'post_name'      => $decoded_slug,
						'post_content'   => $remap_urls ? $remapper->remap_content( (string) $post['post_content'] ) : (string) $post['post_content'],
						'post_excerpt'   => $remap_urls ? $remapper->remap_content( (string) $post['post_excerpt'] ) : (string) $post['post_excerpt'],
						'post_status'    => SM_Security::sanitize_post_status( isset( $post['post_status'] ) ? $post['post_status'] : 'publish' ),
						'post_author'    => $this->resolve_safe_author_id( $post['post_author'], $this->mapper, $fallback_author ),
						'comment_status' => ! empty( $post['comment_status'] ) ? sanitize_key( (string) $post['comment_status'] ) : 'open',
						'ping_status'    => ! empty( $post['ping_status'] ) ? sanitize_key( (string) $post['ping_status'] ) : 'closed',
						'menu_order'     => isset( $post['menu_order'] ) ? (int) $post['menu_order'] : 0,
						'post_parent'    => $mapped_parent,
					);
					if ( ! empty( $post['post_date'] ) && strpos( (string) $post['post_date'], '0000-00-00' ) !== 0 ) {
						$post_args['post_date'] = (string) $post['post_date'];
					}
					if ( ! empty( $post['post_date_gmt'] ) && strpos( (string) $post['post_date_gmt'], '0000-00-00' ) !== 0 ) {
						$post_args['post_date_gmt'] = (string) $post['post_date_gmt'];
					}
					if ( function_exists( 'wp_slash' ) ) {
						$post_args = wp_slash( $post_args );
					}
					$new_id = wp_insert_post( $post_args, true );

					if ( is_wp_error( $new_id ) ) {
						$this->logger->warning( 'Post import error: ' . $new_id->get_error_message(), array( 'old_id' => $post['old_id'] ) );
						continue;
					}
					$this->mapper->set( 'post', $post['old_id'], $new_id );
					$this->track_created( 'posts', (int) $new_id );
					$stats['created']++;
				}
				update_post_meta( $new_id, '_sm_source_post_id', (int) $post['old_id'] );
				if ( ! empty( $post['post_parent'] ) && $mapped_parent <= 0 && ( ! $is_update || 'update' === $this->conflict_policy ) ) {
					$pending_parents[ $new_id ] = (int) $post['post_parent'];
				}
				if ( ! empty( $post['permalink_path'] ) ) {
					$this->track_post_redirect( $post['permalink_path'], $new_id, 'post' );
				}

				if ( ! $is_update || 'update' === $this->conflict_policy ) {
					if ( ! empty( $post['categories'] ) ) {
						$this->set_object_terms_safe( $new_id, $post['categories'], 'category' );
					}
					if ( ! empty( $post['tags'] ) ) {
						$this->set_object_terms_safe( $new_id, $post['tags'], 'post_tag' );
					}
					if ( ! empty( $post['custom_taxonomies'] ) && is_array( $post['custom_taxonomies'] ) ) {
						foreach ( $post['custom_taxonomies'] as $ctx => $ct_slugs ) {
							$ctx_key = sanitize_key( (string) $ctx );
							if ( '' === $ctx_key ) {
								continue;
							}
							if ( function_exists( 'taxonomy_exists' ) && ! taxonomy_exists( $ctx_key ) && function_exists( 'register_taxonomy' ) ) {
								register_taxonomy( $ctx_key, array( 'post' ), array( 'public' => true, 'show_ui' => true, 'hierarchical' => false ) );
							} elseif ( function_exists( 'register_taxonomy_for_object_type' ) ) {
								register_taxonomy_for_object_type( $ctx_key, 'post' );
							}
							$this->set_object_terms_safe( $new_id, $ct_slugs, $ctx_key );
						}
					}
				}
				$post_merge = ( $is_update && 'merge_meta' === $this->conflict_policy );
				if ( ! empty( $post['thumbnail_id'] ) ) {
					$new_thumb = $this->mapper->get( 'media', $post['thumbnail_id'] );
					if ( $new_thumb > 0 && ( ! $post_merge || $this->is_meta_empty( get_post_meta( $new_id, '_thumbnail_id', true ) ) ) ) {
						update_post_meta( $new_id, '_thumbnail_id', $new_thumb );
					}
				}
				if ( $import_seo && ! empty( $post['seo_meta'] ) ) {
					$this->apply_seo_meta_safe( $new_id, $post['seo_meta'], $remapper, $remap_urls, $post_merge );
				}
				if ( ! empty( $post['custom_meta'] ) && is_array( $post['custom_meta'] ) ) {
					foreach ( $post['custom_meta'] as $cmk => $cmv ) {
						if ( SM_Meta_Filter::is_blocked_key( $cmk ) ) {
							continue;
						}
						if ( $post_merge && ! $this->is_meta_empty( get_post_meta( $new_id, $cmk, true ) ) ) {
							continue;
						}
						$val = SM_Security::safe_unserialize( $cmv );
						SM_Security::safe_update_meta( 'post', $new_id, $cmk, $this->remap_meta_value( $val, $remapper, $remap_urls ) );
					}
				}
			}
		} finally {
			if ( function_exists( 'remove_filter' ) ) {
				remove_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
				remove_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
			}
		}
		return $stats;
	}

	public function apply_pending_post_parents( $pending_parents ) {
		if ( ! function_exists( 'wp_update_post' ) ) {
			return;
		}
		foreach ( (array) $pending_parents as $new_id => $old_parent_id ) {
			$np = $this->mapper->get( 'post', (int) $old_parent_id );
			if ( $np > 0 && $np !== (int) $new_id ) {
				wp_update_post( array( 'ID' => (int) $new_id, 'post_parent' => $np ) );
			}
		}
	}


	/**
	 * Recursively remap source site / media URLs inside custom meta strings or arrays.
	 */
	private function remap_meta_value( $val, $remapper, $remap_urls ) {
		if ( ! $remap_urls || ! $remapper ) {
			return $val;
		}
		if ( is_string( $val ) ) {
			return $remapper->remap_content( $val );
		}
		if ( is_array( $val ) ) {
			$out = array();
			foreach ( $val as $k => $v ) {
				$out[ $k ] = $this->remap_meta_value( $v, $remapper, $remap_urls );
			}
			return $out;
		}
		return $val;
	}

	/**
	 * Ensure selected CPTs and their custom taxonomies are registered in runtime during import
	 * so wp_insert_term() and wp_set_object_terms() never fail with invalid_taxonomy if the
	 * CPT plugin/theme has not been activated on the destination site yet.
	 */
	/**
	 * Persist imported CPT & taxonomy schema into an option so a clean destination WordPress site
	 * immediately displays imported CPTs and taxonomies in WP Admin (fallback at init priority 99).
	 */
	public function persist_imported_cpt_schema( $cpt_schema, $selected_cpts = null ) {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) ) {
			return;
		}
		$existing = get_option( 'sm_imported_cpt_schema', array() );
		if ( ! is_array( $existing ) ) {
			$existing = array();
		}
		$builtin_pts = array( 'post', 'page', 'product' );
		foreach ( (array) $cpt_schema as $cpt ) {
			$slug = isset( $cpt['slug'] ) ? sanitize_key( (string) $cpt['slug'] ) : '';
			if ( '' === $slug || ( ! in_array( $slug, $builtin_pts, true ) && ! SM_Meta_Scanner::is_allowed_cpt( $slug ) ) ) {
				continue;
			}
			if ( is_array( $selected_cpts ) && ! in_array( $slug, $selected_cpts, true ) ) {
				continue;
			}
			$prev_label = ( isset( $existing[ $slug ]['label'] ) && '' !== (string) $existing[ $slug ]['label'] ) ? (string) $existing[ $slug ]['label'] : '';
			$cand_label = ! empty( $cpt['label'] ) ? sanitize_text_field( (string) $cpt['label'] ) : '';
			$new_label  = ( '' !== $cand_label && $cand_label !== $slug ) ? $cand_label : ( '' !== $prev_label ? $prev_label : $slug );
			$merged_tx  = array();
			if ( isset( $existing[ $slug ]['taxonomies'] ) && is_array( $existing[ $slug ]['taxonomies'] ) ) {
				foreach ( $existing[ $slug ]['taxonomies'] as $etx ) {
					$eslug = isset( $etx['slug'] ) ? sanitize_key( (string) $etx['slug'] ) : '';
					if ( '' !== $eslug ) {
						$merged_tx[ $eslug ] = $etx;
					}
				}
			}
			if ( isset( $cpt['taxonomies'] ) && is_array( $cpt['taxonomies'] ) ) {
				foreach ( $cpt['taxonomies'] as $ntx ) {
					$nslug = isset( $ntx['slug'] ) ? sanitize_key( (string) $ntx['slug'] ) : '';
					if ( '' !== $nslug ) {
						$merged_tx[ $nslug ] = $ntx;
					}
				}
			}
			$existing[ $slug ] = array(
				'slug'         => $slug,
				'label'        => $new_label,
				'hierarchical' => ! empty( $cpt['hierarchical'] ) || ! empty( $existing[ $slug ]['hierarchical'] ),
				'taxonomies'   => array_values( $merged_tx ),
			);
		}
		update_option( 'sm_imported_cpt_schema', $existing, false );
	}

	/**
	 * Ensure selected CPTs and their custom taxonomies are registered in runtime during import
	 * AND linked via register_taxonomy_for_object_type() so wp_insert_term() and wp_set_object_terms()
	 * never fail with invalid_taxonomy on a clean destination site.
	 */
	public function ensure_cpt_registrations( $cpt_schema, $selected_cpts = null, $cpt_terms_fallback = array() ) {
		$allowed_taxes   = array();
		$registered_cpts = array();

		foreach ( (array) $cpt_schema as $cpt ) {
			$slug = isset( $cpt['slug'] ) ? sanitize_key( (string) $cpt['slug'] ) : '';
			if ( '' === $slug || ! SM_Meta_Scanner::is_allowed_cpt( $slug ) ) {
				continue;
			}
			if ( is_array( $selected_cpts ) && ! in_array( $slug, $selected_cpts, true ) ) {
				continue;
			}
			$registered_cpts[] = $slug;
			if ( function_exists( 'post_type_exists' ) && function_exists( 'register_post_type' ) && ! post_type_exists( $slug ) ) {
				register_post_type( $slug, array(
					'label'        => ! empty( $cpt['label'] ) ? sanitize_text_field( wp_strip_all_tags( (string) $cpt['label'] ) ) : $slug,
					'public'       => true,
					'show_ui'      => true,
					'show_in_menu' => true,
					'show_in_rest' => true,
					'hierarchical' => ! empty( $cpt['hierarchical'] ),
					'supports'     => array( 'title', 'editor', 'thumbnail', 'excerpt', 'custom-fields', 'page-attributes' ),
				) );
			}
			foreach ( (array) ( isset( $cpt['taxonomies'] ) ? $cpt['taxonomies'] : array() ) as $tx ) {
				$tx_slug = isset( $tx['slug'] ) ? sanitize_key( (string) $tx['slug'] ) : '';
				if ( '' === $tx_slug || in_array( $tx_slug, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
					continue;
				}
				$allowed_taxes[] = $tx_slug;
				if ( function_exists( 'taxonomy_exists' ) && function_exists( 'register_taxonomy' ) && ! taxonomy_exists( $tx_slug ) ) {
					register_taxonomy( $tx_slug, $slug, array(
						'label'             => ! empty( $tx['label'] ) ? sanitize_text_field( wp_strip_all_tags( (string) $tx['label'] ) ) : $tx_slug,
						'public'            => true,
						'show_ui'           => true,
						'show_admin_column' => true,
						'show_in_rest'      => true,
						'hierarchical'      => ! empty( $tx['hierarchical'] ),
					) );
				} elseif ( function_exists( 'register_taxonomy_for_object_type' ) ) {
					register_taxonomy_for_object_type( $tx_slug, $slug );
				}
			}
		}

		// Fallback: only bind taxonomies absent from schema when all CPTs are imported or schema was empty.
		if ( ! empty( $registered_cpts ) && ! empty( $cpt_terms_fallback ) && ( null === $selected_cpts || empty( $cpt_schema ) ) ) {
			foreach ( (array) $cpt_terms_fallback as $t ) {
				$tx_slug = isset( $t['taxonomy'] ) ? sanitize_key( (string) $t['taxonomy'] ) : '';
				if ( '' === $tx_slug || in_array( $tx_slug, $allowed_taxes, true ) || in_array( $tx_slug, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
					continue;
				}
				if ( empty( $allowed_taxes ) || ( function_exists( 'taxonomy_exists' ) && taxonomy_exists( $tx_slug ) ) ) {
					$allowed_taxes[] = $tx_slug;
					if ( function_exists( 'taxonomy_exists' ) && function_exists( 'register_taxonomy' ) && ! taxonomy_exists( $tx_slug ) ) {
						register_taxonomy( $tx_slug, $registered_cpts, array(
							'public'       => true,
							'show_ui'      => true,
							'hierarchical' => true,
						) );
					}
				}
			}
		}

		return array_values( array_unique( $allowed_taxes ) );
	}

	/**
	 * Import custom taxonomy terms belonging to selected Custom Post Types (hierarchically + Persian slug safe + term meta).
	 */
	public function import_cpt_taxonomies( $terms, $allowed_taxonomies, $remapper, $dry_run = false, $features = array(), &$errors = array() ) {
		$count = 0;
		if ( empty( $terms ) || ( is_array( $allowed_taxonomies ) && empty( $allowed_taxonomies ) ) ) {
			return $count;
		}
		$remap_urls = ! isset( $features['remap_urls'] ) || ! empty( $features['remap_urls'] );
		foreach ( self::sort_terms_hierarchically( $terms ) as $t ) {
			$tax = isset( $t['taxonomy'] ) ? sanitize_key( (string) $t['taxonomy'] ) : '';
			if ( '' === $tax || ( is_array( $allowed_taxonomies ) && ! in_array( $tax, $allowed_taxonomies, true ) ) ) {
				continue;
			}
			if ( $dry_run ) {
				$count++;
				continue;
			}
			if ( ! function_exists( 'wp_insert_term' ) ) {
				continue;
			}
			$decoded_slug      = $this->safe_slug( isset( $t['slug'] ) ? $t['slug'] : '' );
			$parent_new        = ! empty( $t['parent'] ) ? $this->mapper->get( 'cpt_term', $t['parent'] ) : 0;
			$term_id           = 0;
			$was_existing_term = false;
			$inserted          = wp_insert_term( $t['name'], $tax, array(
				'slug'        => $decoded_slug,
				'parent'      => $parent_new,
				'description' => $remap_urls ? $remapper->remap_content( $t['description'] ) : $t['description'],
			) );
			if ( ! is_wp_error( $inserted ) && isset( $inserted['term_id'] ) ) {
				$term_id = (int) $inserted['term_id'];
				$this->track_created( 'terms', array( 'term_id' => $term_id, 'taxonomy' => $tax ) );
			} elseif ( is_wp_error( $inserted ) && 'term_exists' === $inserted->get_error_code() ) {
				$was_existing_term = true;
				$err_data          = $inserted->get_error_data();
				if ( is_numeric( $err_data ) && (int) $err_data > 0 ) {
					$term_id = (int) $err_data;
				} elseif ( function_exists( 'get_term_by' ) ) {
					$existing_term = get_term_by( 'slug', $decoded_slug, $tax );
					if ( ! $existing_term && '' !== (string) $t['slug'] ) {
						$existing_term = get_term_by( 'slug', $t['slug'], $tax );
					}
					if ( $existing_term && ! is_wp_error( $existing_term ) ) {
						$term_id = (int) $existing_term->term_id;
					}
				}
				if ( $term_id > 0 && 'update' === $this->conflict_policy && function_exists( 'wp_update_term' ) ) {
					wp_update_term( $term_id, $tax, array(
						'name'        => $t['name'],
						'parent'      => $parent_new !== $term_id ? $parent_new : 0,
						'description' => $remap_urls ? $remapper->remap_content( $t['description'] ) : $t['description'],
					) );
				}
			} elseif ( is_wp_error( $inserted ) ) {
				$msg = sprintf( 'خطا در ایجاد ترم [%s] در تاکسونومی [%s]: %s', (string) $t['name'], $tax, $inserted->get_error_message() );
				if ( count( $errors ) < 50 ) {
					$errors[] = $msg;
				}
				$this->logger->warning( $msg );
			}
			if ( $term_id > 0 ) {
				$this->mapper->set( 'cpt_term', $t['old_id'], $term_id );
				$this->mapper->set( 'term', $t['old_id'], $term_id );
				if ( $was_existing_term && 'skip' === $this->conflict_policy ) {
					$count++;
					continue;
				}
				$t_merge = ( $was_existing_term && 'merge_meta' === $this->conflict_policy );
				if ( ! empty( $t['thumbnail_id'] ) && function_exists( 'update_term_meta' ) ) {
					$nt = $this->mapper->get( 'media', $t['thumbnail_id'] );
					if ( $nt > 0 && ( ! $t_merge || $this->is_meta_empty( get_term_meta( $term_id, 'thumbnail_id', true ) ) ) ) {
						update_term_meta( $term_id, 'thumbnail_id', $nt );
					}
				}
				if ( ! empty( $t['custom_meta'] ) && is_array( $t['custom_meta'] ) ) {
					foreach ( $t['custom_meta'] as $tmk => $tmv ) {
						if ( SM_Meta_Filter::is_blocked_key( $tmk ) ) {
							continue;
						}
						if ( $t_merge && function_exists( 'get_term_meta' ) && ! $this->is_meta_empty( get_term_meta( $term_id, $tmk, true ) ) ) {
							continue;
						}
						$val = SM_Security::safe_unserialize( $tmv );
						SM_Security::safe_update_meta( 'term', $term_id, $tmk, $this->remap_meta_value( $val, $remapper, $remap_urls ) );
					}
				}
				$count++;
			}
		}
		return $count;
	}

	/**
	 * Import Custom Post Type records (chunked, idempotent, Persian-slug & hierarchical-taxonomy safe,
	 * empty-content safe for ACF/MetaBox CPTs, with full error reporting).
	 */
	public function import_custom_posts( $posts, $selected_cpts, $remapper, $fallback_author = 1, $dry_run = false, $features = array(), &$pending_parents = array(), &$errors = array() ) {
		$stats      = array( 'created' => 0, 'updated' => 0, 'skipped' => 0 );
		$remap_urls = ! isset( $features['remap_urls'] ) || ! empty( $features['remap_urls'] );
		$import_seo = ! isset( $features['seo_meta'] ) || ! empty( $features['seo_meta'] );

		if ( function_exists( 'add_filter' ) ) {
			add_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
			add_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
		}
		try {
			foreach ( (array) $posts as $post ) {
				$ptype = isset( $post['post_type'] ) ? sanitize_key( (string) $post['post_type'] ) : '';
				if ( '' === $ptype || ! SM_Meta_Scanner::is_allowed_cpt( $ptype ) ) {
					continue;
				}
				if ( is_array( $selected_cpts ) && ! in_array( $ptype, $selected_cpts, true ) ) {
					continue;
				}

				// Ensure post type is registered right before insert
				if ( ! $dry_run && function_exists( 'post_type_exists' ) && function_exists( 'register_post_type' ) && ! post_type_exists( $ptype ) ) {
					register_post_type( $ptype, array( 'public' => true, 'show_ui' => true, 'show_in_menu' => true ) );
				}

				$raw_slug     = isset( $post['post_name'] ) ? trim( (string) $post['post_name'] ) : '';
				$decoded_slug = '' !== $raw_slug ? $this->safe_slug( $raw_slug ) : '';

				// Idempotency check 1: by _sm_source_post_id + post_type
				$existing_id = 0;
				if ( function_exists( 'get_posts' ) && ! empty( $post['old_id'] ) ) {
					$found_by_src = get_posts( array(
						'post_type'        => $ptype,
						'post_status'      => 'any',
						'meta_key'         => '_sm_source_post_id',
						'meta_value'       => (int) $post['old_id'],
						'posts_per_page'   => 1,
						'fields'           => 'ids',
						'suppress_filters' => true,
					) );
					if ( ! empty( $found_by_src ) ) {
						$existing_id = (int) $found_by_src[0];
					}
				}
				// Idempotency check 2: by non-empty slug
				if ( $existing_id <= 0 && '' !== $decoded_slug && function_exists( 'get_page_by_path' ) ) {
					$existing = get_page_by_path( $decoded_slug, OBJECT, $ptype );
					if ( ! $existing && $raw_slug !== $decoded_slug ) {
						$existing = get_page_by_path( $raw_slug, OBJECT, $ptype );
					}
					if ( $existing && ! empty( $existing->ID ) ) {
						$existing_id = (int) $existing->ID;
					}
				}

				if ( $existing_id > 0 && 'skip' === $this->conflict_policy ) {
					$this->mapper->set( 'cpt_' . $ptype, $post['old_id'], $existing_id );
					$this->mapper->set( 'post', $post['old_id'], $existing_id );
					$stats['skipped']++;
					continue;
				}

				if ( $dry_run ) {
					if ( $existing_id > 0 ) {
						$stats['updated']++;
					} else {
						$stats['created']++;
					}
					continue;
				}
				if ( ! function_exists( 'wp_insert_post' ) ) {
					continue;
				}

				$is_update = ( $existing_id > 0 );
				if ( $is_update ) {
					$new_id = $existing_id;
					if ( 'update' === $this->conflict_policy && function_exists( 'wp_update_post' ) ) {
						$upd_args = array(
							'ID'           => $new_id,
							'post_title'   => sanitize_text_field( isset( $post['post_title'] ) ? (string) $post['post_title'] : '' ),
							'post_content' => $remap_urls ? $remapper->remap_content( (string) $post['post_content'] ) : (string) $post['post_content'],
							'post_excerpt' => $remap_urls ? $remapper->remap_content( (string) $post['post_excerpt'] ) : (string) $post['post_excerpt'],
							'post_status'  => SM_Security::sanitize_post_status( isset( $post['post_status'] ) ? $post['post_status'] : 'publish' ),
							'menu_order'   => isset( $post['menu_order'] ) ? (int) $post['menu_order'] : 0,
						);
						if ( function_exists( 'wp_slash' ) ) {
							$upd_args = wp_slash( $upd_args );
						}
						wp_update_post( $upd_args );
					}
					$this->mapper->set( 'cpt_' . $ptype, $post['old_id'], $new_id );
					$this->mapper->set( 'post', $post['old_id'], $new_id );
					$stats['updated']++;
				} else {
					$post_args = array(
						'post_type'      => $ptype,
						'post_title'     => sanitize_text_field( isset( $post['post_title'] ) ? (string) $post['post_title'] : '' ),
						'post_name'      => $decoded_slug,
						'post_content'   => $remap_urls ? $remapper->remap_content( (string) $post['post_content'] ) : (string) $post['post_content'],
						'post_excerpt'   => $remap_urls ? $remapper->remap_content( (string) $post['post_excerpt'] ) : (string) $post['post_excerpt'],
						'post_status'    => SM_Security::sanitize_post_status( isset( $post['post_status'] ) ? $post['post_status'] : 'publish' ),
						'post_author'    => $this->resolve_safe_author_id( isset( $post['post_author'] ) ? $post['post_author'] : 0, $this->mapper, $fallback_author ),
						'menu_order'     => isset( $post['menu_order'] ) ? (int) $post['menu_order'] : 0,
						'comment_status' => ! empty( $post['comment_status'] ) ? sanitize_key( (string) $post['comment_status'] ) : 'closed',
					);

					// Guard 0000-00-00 dates (common on drafts) so MySQL strict mode / WP never rejects the insert
					if ( ! empty( $post['post_date'] ) && strpos( (string) $post['post_date'], '0000-00-00' ) !== 0 ) {
						$post_args['post_date'] = (string) $post['post_date'];
					}
					if ( ! empty( $post['post_date_gmt'] ) && strpos( (string) $post['post_date_gmt'], '0000-00-00' ) !== 0 ) {
						$post_args['post_date_gmt'] = (string) $post['post_date_gmt'];
					}
					if ( function_exists( 'wp_slash' ) ) {
						$post_args = wp_slash( $post_args );
					}

					$new_id = wp_insert_post( $post_args, true );

					if ( is_wp_error( $new_id ) || ! $new_id ) {
						$err_msg = is_wp_error( $new_id ) ? $new_id->get_error_message() : 'شناسه پست ۰ برگشت داده شد.';
						$msg     = sprintf( 'خطا در درون‌ریزی پست‌تایپ [%s] (شناسه مبدا %d — %s): %s', $ptype, (int) $post['old_id'], (string) $post['post_title'], $err_msg );
						if ( count( $errors ) < 50 ) {
							$errors[] = $msg;
						}
						$this->logger->warning( $msg );
						continue;
					}

					$this->mapper->set( 'cpt_' . $ptype, $post['old_id'], $new_id );
					$this->mapper->set( 'post', $post['old_id'], $new_id );
					$this->track_created( 'custom_posts', (int) $new_id );
					$stats['created']++;
				}
				update_post_meta( $new_id, '_sm_source_post_id', (int) $post['old_id'] );
				if ( ! empty( $post['permalink_path'] ) ) {
					$this->track_post_redirect( $post['permalink_path'], $new_id, $ptype );
				}

				if ( ! empty( $post['post_parent'] ) && ( ! $is_update || 'update' === $this->conflict_policy ) ) {
					$pending_parents[ $new_id ] = array(
						'post_type'     => $ptype,
						'old_parent_id' => (int) $post['post_parent'],
					);
				}

				// Attach taxonomies using mapped integer term_ids (required for hierarchical taxonomies & Persian slugs!)
				if ( ( ! $is_update || 'update' === $this->conflict_policy ) && function_exists( 'wp_set_object_terms' ) ) {
					$tax_id_map = isset( $post['taxonomy_term_ids'] ) && is_array( $post['taxonomy_term_ids'] ) ? $post['taxonomy_term_ids'] : array();
					$tax_sl_map = isset( $post['taxonomies'] ) && is_array( $post['taxonomies'] ) ? $post['taxonomies'] : array();
					$all_post_taxes = array_unique( array_merge( array_keys( $tax_id_map ), array_keys( $tax_sl_map ) ) );

					foreach ( $all_post_taxes as $tax_slug_raw ) {
						$tax_slug = sanitize_key( (string) $tax_slug_raw );
						if ( '' === $tax_slug ) {
							continue;
						}
						if ( function_exists( 'taxonomy_exists' ) && ! taxonomy_exists( $tax_slug ) && function_exists( 'register_taxonomy' ) ) {
							register_taxonomy( $tax_slug, $ptype, array( 'public' => true, 'show_ui' => true, 'hierarchical' => true ) );
						} elseif ( function_exists( 'register_taxonomy_for_object_type' ) ) {
							register_taxonomy_for_object_type( $tax_slug, $ptype );
						}

						$resolved_term_ids = array();
						if ( ! empty( $tax_id_map[ $tax_slug_raw ] ) ) {
							foreach ( (array) $tax_id_map[ $tax_slug_raw ] as $old_tid ) {
								$mapped_tid = $this->mapper->get( 'cpt_term', (int) $old_tid );
								if ( $mapped_tid <= 0 ) {
									$mapped_tid = $this->mapper->get( 'term', (int) $old_tid );
								}
								if ( $mapped_tid > 0 ) {
									$resolved_term_ids[] = (int) $mapped_tid;
								}
							}
						}
						if ( empty( $resolved_term_ids ) && ! empty( $tax_sl_map[ $tax_slug_raw ] ) && function_exists( 'get_term_by' ) ) {
							foreach ( (array) $tax_sl_map[ $tax_slug_raw ] as $tslug ) {
								$tobj = get_term_by( 'slug', $this->safe_slug( $tslug ), $tax_slug );
								if ( ! $tobj ) {
									$tobj = get_term_by( 'slug', (string) $tslug, $tax_slug );
								}
								if ( $tobj && ! is_wp_error( $tobj ) ) {
									$resolved_term_ids[] = (int) $tobj->term_id;
								}
							}
						}

						if ( ! empty( $resolved_term_ids ) ) {
							$set_res = wp_set_object_terms( $new_id, array_values( array_unique( $resolved_term_ids ) ), $tax_slug );
						} elseif ( ! empty( $tax_sl_map[ $tax_slug_raw ] ) ) {
							$decoded_slugs = array_map( array( $this, 'safe_slug' ), (array) $tax_sl_map[ $tax_slug_raw ] );
							$set_res       = wp_set_object_terms( $new_id, $decoded_slugs, $tax_slug );
						} else {
							$set_res = null;
						}

						if ( is_wp_error( $set_res ) ) {
							$msg = sprintf( 'خطا در اتصال تاکسونومی [%s] به پست [%d]: %s', $tax_slug, $new_id, $set_res->get_error_message() );
							if ( count( $errors ) < 50 ) {
								$errors[] = $msg;
							}
							$this->logger->warning( $msg );
						}
					}
				}

				$cpt_merge = ( $is_update && 'merge_meta' === $this->conflict_policy );
				if ( ! empty( $post['page_template'] ) && 'default' !== $post['page_template'] ) {
					if ( ! $cpt_merge || $this->is_meta_empty( get_post_meta( $new_id, '_wp_page_template', true ) ) ) {
						SM_Security::safe_update_meta( 'post', $new_id, '_wp_page_template', sanitize_text_field( (string) $post['page_template'] ) );
					}
				}
				if ( ! empty( $post['thumbnail_id'] ) ) {
					$new_thumb = $this->mapper->get( 'media', $post['thumbnail_id'] );
					if ( $new_thumb > 0 && ( ! $cpt_merge || $this->is_meta_empty( get_post_meta( $new_id, '_thumbnail_id', true ) ) ) ) {
						update_post_meta( $new_id, '_thumbnail_id', $new_thumb );
					}
				}

				if ( $import_seo && ! empty( $post['seo_meta'] ) ) {
					$this->apply_seo_meta_safe( $new_id, $post['seo_meta'], $remapper, $remap_urls, $cpt_merge );
				}

				if ( ! empty( $post['custom_meta'] ) && is_array( $post['custom_meta'] ) ) {
					foreach ( $post['custom_meta'] as $cmk => $cmv ) {
						if ( SM_Meta_Filter::is_blocked_key( $cmk ) ) {
							continue;
						}
						if ( $cpt_merge && ! $this->is_meta_empty( get_post_meta( $new_id, $cmk, true ) ) ) {
							continue;
						}
						$val = SM_Security::safe_unserialize( $cmv );
						SM_Security::safe_update_meta( 'post', $new_id, $cmk, $this->remap_meta_value( $val, $remapper, $remap_urls ) );
					}
				}
			}
		} finally {
			if ( function_exists( 'remove_filter' ) ) {
				remove_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
				remove_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
			}
		}
		return $stats;
	}

	/**
	 * 2nd-pass hierarchical parent restoration for Custom Post Types.
	 */
	public function apply_pending_cpt_parents( $pending_parents ) {
		if ( ! function_exists( 'wp_update_post' ) ) {
			return;
		}
		foreach ( (array) $pending_parents as $new_id => $info ) {
			$ptype         = isset( $info['post_type'] ) ? $info['post_type'] : '';
			$old_parent_id = isset( $info['old_parent_id'] ) ? (int) $info['old_parent_id'] : 0;
			$new_parent_id = $this->mapper->get( 'cpt_' . $ptype, $old_parent_id );
			if ( $new_parent_id <= 0 ) {
				$new_parent_id = $this->mapper->get( 'post', $old_parent_id );
			}
			if ( $new_parent_id <= 0 ) {
				$new_parent_id = $this->mapper->get( 'page', $old_parent_id );
			}
			if ( $new_parent_id > 0 && $new_parent_id !== (int) $new_id ) {
				wp_update_post( array(
					'ID'          => (int) $new_id,
					'post_parent' => $new_parent_id,
				) );
			}
		}
	}


	/**
	 * Import WordPress Pages with hierarchy (2nd-pass post_parent), _wp_page_template, SEO, and custom meta (WP-01).
	 */
	/**
	 * Topologically sort pages so parent pages always precede their descendants.
	 */
	public static function sort_pages_hierarchically( $pages ) {
		$pages_arr = array_values( (array) $pages );
		if ( count( $pages_arr ) <= 1 ) {
			return $pages_arr;
		}
		$by_oid = array();
		foreach ( $pages_arr as $pg_item ) {
			if ( isset( $pg_item['old_id'] ) ) {
				$by_oid[ (int) $pg_item['old_id'] ] = $pg_item;
			}
		}
		$depth_cache = array();
		$get_pdepth  = function ( $id ) use ( &$by_oid, &$depth_cache, &$get_pdepth ) {
			if ( isset( $depth_cache[ $id ] ) ) {
				return $depth_cache[ $id ];
			}
			$d       = 0;
			$curr    = $id;
			$visited = array();
			while ( isset( $by_oid[ $curr ] ) && ! empty( $by_oid[ $curr ]['post_parent'] ) && ! isset( $visited[ $curr ] ) ) {
				$visited[ $curr ] = true;
				$curr             = (int) $by_oid[ $curr ]['post_parent'];
				$d++;
			}
			$depth_cache[ $id ] = $d;
			return $d;
		};
		usort( $pages_arr, function ( $a, $b ) use ( $get_pdepth ) {
			$ida = isset( $a['old_id'] ) ? (int) $a['old_id'] : 0;
			$idb = isset( $b['old_id'] ) ? (int) $b['old_id'] : 0;
			$da  = $get_pdepth( $ida );
			$db  = $get_pdepth( $idb );
			return $da === $db ? ( $ida <=> $idb ) : ( $da <=> $db );
		} );
		return $pages_arr;
	}

	public function import_pages( $pages, $remapper, $fallback_author = 1, $dry_run = false, $features = array(), &$pending_parents = array() ) {
		$stats      = array( 'created' => 0, 'updated' => 0, 'skipped' => 0 );
		$remap_urls = ! isset( $features['remap_urls'] ) || ! empty( $features['remap_urls'] );
		$import_seo = ! isset( $features['seo_meta'] ) || ! empty( $features['seo_meta'] );
		$pages_arr  = self::sort_pages_hierarchically( $pages );

		if ( function_exists( 'add_filter' ) ) {
			add_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
			add_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
		}
		try {
			foreach ( $pages_arr as $page ) {
				$raw_slug     = isset( $page['post_name'] ) ? trim( (string) $page['post_name'] ) : '';
				$decoded_slug = '' !== $raw_slug ? $this->safe_slug( $raw_slug ) : '';
				$existing_id  = 0;
				if ( ! empty( $page['old_id'] ) && function_exists( 'get_posts' ) ) {
					$by_src = get_posts( array(
						'post_type'        => 'page',
						'post_status'      => 'any',
						'meta_key'         => '_sm_source_page_id',
						'meta_value'       => (int) $page['old_id'],
						'posts_per_page'   => 1,
						'fields'           => 'ids',
						'suppress_filters' => true,
					) );
					if ( ! empty( $by_src ) ) {
						$existing_id = (int) $by_src[0];
					}
				}
				if ( $existing_id <= 0 && '' !== $decoded_slug && function_exists( 'get_posts' ) ) {
					$old_parent    = ! empty( $page['post_parent'] ) ? (int) $page['post_parent'] : 0;
					$mapped_parent = $old_parent > 0 ? $this->mapper->get( 'page', $old_parent ) : 0;
					if ( 0 === $old_parent || $mapped_parent > 0 ) {
						$by_name = get_posts( array(
							'post_type'        => 'page',
							'post_status'      => 'any',
							'name'             => $decoded_slug,
							'post_parent'      => $mapped_parent,
							'posts_per_page'   => 1,
							'fields'           => 'ids',
							'suppress_filters' => true,
						) );
						if ( ! empty( $by_name ) ) {
							$existing_id = (int) $by_name[0];
						}
					}
				}
				if ( $existing_id > 0 && 'skip' === $this->conflict_policy ) {
					$this->mapper->set( 'page', $page['old_id'], $existing_id );
					$stats['skipped']++;
					continue;
				}
				if ( $dry_run ) {
					if ( $existing_id > 0 ) {
						$stats['updated']++;
					} else {
						$stats['created']++;
					}
					continue;
				}
				if ( ! function_exists( 'wp_insert_post' ) ) {
					continue;
				}
				$is_update = ( $existing_id > 0 );
				if ( $is_update ) {
					$new_id = $existing_id;
					if ( 'update' === $this->conflict_policy && function_exists( 'wp_update_post' ) ) {
						$upd_args = array(
							'ID'           => $new_id,
							'post_title'   => sanitize_text_field( isset( $page['post_title'] ) ? (string) $page['post_title'] : '' ),
							'post_content' => $remap_urls ? $remapper->remap_content( (string) $page['post_content'] ) : (string) $page['post_content'],
							'post_excerpt' => $remap_urls ? $remapper->remap_content( (string) $page['post_excerpt'] ) : (string) $page['post_excerpt'],
							'post_status'  => SM_Security::sanitize_post_status( isset( $page['post_status'] ) ? $page['post_status'] : 'publish' ),
							'menu_order'   => isset( $page['menu_order'] ) ? (int) $page['menu_order'] : 0,
						);
						if ( function_exists( 'wp_slash' ) ) {
							$upd_args = wp_slash( $upd_args );
						}
						wp_update_post( $upd_args );
					}
					$this->mapper->set( 'page', $page['old_id'], $new_id );
					$stats['updated']++;
				} else {
					$args = array(
						'post_type'      => 'page',
						'post_title'     => sanitize_text_field( isset( $page['post_title'] ) ? (string) $page['post_title'] : '' ),
						'post_name'      => $decoded_slug,
						'post_content'   => $remap_urls ? $remapper->remap_content( (string) $page['post_content'] ) : (string) $page['post_content'],
						'post_excerpt'   => $remap_urls ? $remapper->remap_content( (string) $page['post_excerpt'] ) : (string) $page['post_excerpt'],
						'post_status'    => SM_Security::sanitize_post_status( isset( $page['post_status'] ) ? $page['post_status'] : 'publish' ),
						'post_author'    => $this->resolve_safe_author_id( isset( $page['post_author'] ) ? $page['post_author'] : 0, $this->mapper, $fallback_author ),
						'menu_order'     => isset( $page['menu_order'] ) ? (int) $page['menu_order'] : 0,
						'comment_status' => ! empty( $page['comment_status'] ) ? sanitize_key( (string) $page['comment_status'] ) : 'closed',
					);
					if ( ! empty( $page['post_date'] ) && strpos( (string) $page['post_date'], '0000-00-00' ) !== 0 ) {
						$args['post_date'] = (string) $page['post_date'];
					}
					if ( ! empty( $page['post_date_gmt'] ) && strpos( (string) $page['post_date_gmt'], '0000-00-00' ) !== 0 ) {
						$args['post_date_gmt'] = (string) $page['post_date_gmt'];
					}
					if ( function_exists( 'wp_slash' ) ) {
						$args = wp_slash( $args );
					}
					$new_id = wp_insert_post( $args, true );
					if ( is_wp_error( $new_id ) || ! $new_id ) {
						continue;
					}
					$this->mapper->set( 'page', $page['old_id'], $new_id );
					$this->track_created( 'pages', (int) $new_id );
					$stats['created']++;
				}
				update_post_meta( $new_id, '_sm_source_page_id', (int) $page['old_id'] );
				if ( ! empty( $page['permalink_path'] ) ) {
					$this->track_post_redirect( $page['permalink_path'], $new_id, 'page' );
				}

				if ( ! empty( $page['post_parent'] ) && ( ! $is_update || 'update' === $this->conflict_policy ) ) {
					$pending_parents[ $new_id ] = (int) $page['post_parent'];
				}
				$page_merge = ( $is_update && 'merge_meta' === $this->conflict_policy );
				if ( ! empty( $page['page_template'] ) && 'default' !== $page['page_template'] ) {
					if ( ! $page_merge || $this->is_meta_empty( get_post_meta( $new_id, '_wp_page_template', true ) ) ) {
						SM_Security::safe_update_meta( 'post', $new_id, '_wp_page_template', sanitize_text_field( (string) $page['page_template'] ) );
					}
				}
				if ( ! empty( $page['thumbnail_id'] ) ) {
					$nt = $this->mapper->get( 'media', $page['thumbnail_id'] );
					if ( $nt > 0 && ( ! $page_merge || $this->is_meta_empty( get_post_meta( $new_id, '_thumbnail_id', true ) ) ) ) {
						update_post_meta( $new_id, '_thumbnail_id', $nt );
					}
				}
				if ( $import_seo && ! empty( $page['seo_meta'] ) ) {
					$this->apply_seo_meta_safe( $new_id, $page['seo_meta'], $remapper, $remap_urls, $page_merge );
				}
				if ( ! empty( $page['custom_meta'] ) && is_array( $page['custom_meta'] ) ) {
					foreach ( $page['custom_meta'] as $cmk => $cmv ) {
						if ( SM_Meta_Filter::is_blocked_key( $cmk ) ) {
							continue;
						}
						if ( $page_merge && ! $this->is_meta_empty( get_post_meta( $new_id, $cmk, true ) ) ) {
							continue;
						}
						$val = SM_Security::safe_unserialize( $cmv );
						SM_Security::safe_update_meta( 'post', $new_id, $cmk, $this->remap_meta_value( $val, $remapper, $remap_urls ) );
					}
				}
			}
		} finally {
			if ( function_exists( 'remove_filter' ) ) {
				remove_filter( 'wp_revisions_to_keep', '__return_zero', 999 );
				remove_filter( 'wp_insert_post_empty_content', '__return_false', 999 );
			}
		}
		return $stats;
	}

	public function apply_pending_page_parents( $pending_parents ) {
		if ( ! function_exists( 'wp_update_post' ) ) {
			return;
		}
		foreach ( (array) $pending_parents as $new_id => $old_parent_id ) {
			$np = $this->mapper->get( 'page', (int) $old_parent_id );
			if ( $np > 0 && $np !== (int) $new_id ) {
				wp_update_post( array( 'ID' => (int) $new_id, 'post_parent' => $np ) );
			}
		}
	}

	/**
	 * Sort comments/reviews topologically so parent comments are always inserted before child replies.
	 */
	public static function sort_comments_hierarchically( $comments ) {
		$comments = array_values( (array) $comments );
		if ( count( $comments ) <= 1 ) {
			return $comments;
		}
		$by_id = array();
		foreach ( $comments as $c ) {
			if ( ! empty( $c['old_id'] ) ) {
				$by_id[ (int) $c['old_id'] ] = $c;
			}
		}
		$sorted  = array();
		$visited = array();
		$visit   = function ( $c ) use ( &$visit, &$sorted, &$visited, $by_id ) {
			$cid = isset( $c['old_id'] ) ? (int) $c['old_id'] : 0;
			if ( $cid > 0 && isset( $visited[ $cid ] ) ) {
				return;
			}
			if ( $cid > 0 ) {
				$visited[ $cid ] = true;
			}
			$pid = isset( $c['parent_old_id'] ) ? (int) $c['parent_old_id'] : 0;
			if ( $pid > 0 && isset( $by_id[ $pid ] ) && ! isset( $visited[ $pid ] ) ) {
				$visit( $by_id[ $pid ] );
			}
			$sorted[] = $c;
		};
		foreach ( $comments as $c ) {
			$visit( $c );
		}
		return $sorted;
	}

	/**
	 * Import approved article comments with nested parent hierarchy (WP-02).
	 */
	public function import_post_comments( $comments, $dry_run = false, &$skipped = 0 ) {
		$created = 0;
		$skipped = 0;
		if ( empty( $comments ) ) {
			return $created;
		}
		if ( ! $dry_run && ! function_exists( 'wp_insert_comment' ) ) {
			return $created;
		}
		foreach ( self::sort_comments_hierarchically( $comments ) as $c ) {
			if ( function_exists( 'get_comments' ) && ! empty( $c['old_id'] ) ) {
				$dup_ids = get_comments( array(
					'meta_key'   => '_sm_source_post_comment_id',
					'meta_value' => (int) $c['old_id'],
					'fields'     => 'ids',
					'number'     => 1,
				) );
				if ( ! empty( $dup_ids ) ) {
					// dup_comment_mapped: record existing comment ID in mapper so replies link cleanly on re-import
					$this->mapper->set( 'comment', (int) $c['old_id'], (int) $dup_ids[0] );
					$skipped++;
					continue;
				}
			}
			if ( $dry_run ) {
				$created++;
				continue;
			}
			if ( $this->anonymize_pii ) {
				$c = SM_Crypto::anonymize_comment_record( $c );
			}
			$pid = $this->mapper->get( 'post', (int) $c['post_old_id'] );
			if ( $pid <= 0 && ! empty( $c['post_old_id'] ) && function_exists( 'get_posts' ) ) {
				$pf = get_posts( array(
					'post_type'        => 'any',
					'post_status'      => 'any',
					'meta_key'         => '_sm_source_post_id',
					'meta_value'       => (int) $c['post_old_id'],
					'posts_per_page'   => 1,
					'fields'           => 'ids',
					'suppress_filters' => true,
				) );
				if ( ! empty( $pf ) ) {
					$pid = (int) $pf[0];
				}
			}
			if ( $pid <= 0 ) {
				$this->logger->warning( 'Comment skipped because parent post was not found', array( 'old_comment_id' => isset( $c['old_id'] ) ? (int) $c['old_id'] : 0, 'post_old_id' => isset( $c['post_old_id'] ) ? (int) $c['post_old_id'] : 0 ) );
				continue;
			}
			$parent_id = ! empty( $c['parent_old_id'] ) ? $this->mapper->get( 'comment', (int) $c['parent_old_id'] ) : 0;
			$uid       = ! empty( $c['user_old_id'] ) ? $this->mapper->get( 'user', (int) $c['user_old_id'] ) : 0;
			$cdate     = ( ! empty( $c['comment_date'] ) && strpos( (string) $c['comment_date'], '0000-00-00' ) !== 0 ) ? (string) $c['comment_date'] : gmdate( 'Y-m-d H:i:s' );
			$cdate_gmt = ( ! empty( $c['comment_date_gmt'] ) && strpos( (string) $c['comment_date_gmt'], '0000-00-00' ) !== 0 ) ? (string) $c['comment_date_gmt'] : $cdate;
			$cid       = wp_insert_comment( array(
				'comment_post_ID'      => $pid,
				'comment_parent'       => $parent_id,
				'user_id'              => $uid,
				'comment_author'       => sanitize_text_field( (string) $c['comment_author'] ),
				'comment_author_email' => sanitize_email( (string) $c['comment_author_email'] ),
				'comment_author_url'   => esc_url_raw( isset( $c['comment_author_url'] ) ? (string) $c['comment_author_url'] : '' ),
				'comment_content'      => function_exists( 'wp_kses_post' ) ? wp_kses_post( (string) $c['comment_content'] ) : sanitize_text_field( (string) $c['comment_content'] ),
				'comment_date'         => $cdate,
				'comment_date_gmt'     => $cdate_gmt,
				'comment_approved'     => 1,
			) );
			if ( $cid ) {
				$this->mapper->set( 'comment', (int) $c['old_id'], $cid );
				$this->track_created( 'comments', (int) $cid );
				update_comment_meta( $cid, '_sm_source_post_comment_id', (int) $c['old_id'] );
				$created++;
			}
		}
		return $created;
	}

	public function resolve_order_customer_id( $ord ) {
		$mapped = ! empty( $ord['customer_id'] ) ? $this->mapper->get( 'user', $ord['customer_id'] ) : 0;
		if ( $mapped > 0 ) {
			return $mapped;
		}
		$email  = ! empty( $ord['customer_email'] ) ? $ord['customer_email'] : ( isset( $ord['billing']['email'] ) ? $ord['billing']['email'] : '' );
		$mobile = ! empty( $ord['customer_mobile'] ) ? $ord['customer_mobile'] : ( isset( $ord['billing']['phone'] ) ? $ord['billing']['phone'] : '' );
		$found  = $this->find_existing_user_by_business_key( $email, $mobile );
		if ( $found ) {
			if ( SM_Security::is_privileged_user( $found ) ) {
				return 0;
			}
			return (int) $found->ID;
		}
		return 0;
	}

	public function import_order_notes( $new_order_id, $notes ) {
		if ( ! function_exists( 'wp_insert_comment' ) || empty( $notes ) ) {
			return 0;
		}
		$count = 0;
		foreach ( (array) $notes as $note ) {
			if ( function_exists( 'get_comments' ) && ! empty( $note['old_note_id'] ) ) {
				$had_wcf = class_exists( 'WC_Comments' ) && function_exists( 'remove_filter' );
				if ( $had_wcf ) {
					remove_filter( 'comments_clauses', array( 'WC_Comments', 'exclude_order_comments' ), 10 );
				}
				try {
					$dup = get_comments( array(
						'post_id'    => (int) $new_order_id,
						'type'       => 'order_note',
						'meta_key'   => '_sm_source_note_id',
						'meta_value' => (int) $note['old_note_id'],
						'count'      => true,
					) );
				} finally {
					if ( $had_wcf && function_exists( 'add_filter' ) ) {
						add_filter( 'comments_clauses', array( 'WC_Comments', 'exclude_order_comments' ), 10, 1 );
					}
				}
				if ( (int) $dup > 0 ) {
					continue;
				}
			}
			$ndate     = ( ! empty( $note['date'] ) && strpos( (string) $note['date'], '0000-00-00' ) !== 0 ) ? (string) $note['date'] : gmdate( 'Y-m-d H:i:s' );
			$ndate_gmt = ( ! empty( $note['date_gmt'] ) && strpos( (string) $note['date_gmt'], '0000-00-00' ) !== 0 ) ? (string) $note['date_gmt'] : $ndate;
			$nid       = wp_insert_comment( array(
				'comment_post_ID'      => (int) $new_order_id,
				'comment_author'       => sanitize_text_field( ! empty( $note['author'] ) ? $note['author'] : 'WooCommerce' ),
				'comment_author_email' => sanitize_email( isset( $note['author_email'] ) ? $note['author_email'] : '' ),
				'comment_content'      => function_exists( 'wp_kses_post' ) ? wp_kses_post( $note['content'] ) : sanitize_text_field( $note['content'] ),
				'comment_date'         => $ndate,
				'comment_date_gmt'     => $ndate_gmt,
				'comment_approved'     => 1,
				'comment_type'         => 'order_note',
				'comment_agent'        => 'WooCommerce',
			) );
			if ( $nid ) {
				update_comment_meta( $nid, '_sm_source_note_id', (int) $note['old_note_id'] );
				if ( ! empty( $note['is_customer_note'] ) ) {
					update_comment_meta( $nid, 'is_customer_note', 1 );
				}
				$count++;
			}
		}
		return $count;
	}

	public function import_orders( $orders, $dry_run = false, $extra_order_meta = array(), $features = array() ) {
		$stats = array( 'created' => 0, 'skipped' => 0, 'notes' => 0, 'refunds' => 0 );
		if ( ! function_exists( 'wc_create_order' ) ) {
			return $stats;
		}

		$include_guests       = ! isset( $features['guest_orders'] ) || ! empty( $features['guest_orders'] );
		$include_gw_meta      = ! isset( $features['gateway_tracking_meta'] ) || ! empty( $features['gateway_tracking_meta'] );
		$include_notes        = ! isset( $features['order_notes'] ) || ! empty( $features['order_notes'] );
		$include_refunds      = ! isset( $features['refunds'] ) || ! empty( $features['refunds'] );
		$protect_stock        = ! isset( $features['protect_stock'] ) || ! empty( $features['protect_stock'] );
		$non_reduced_statuses = array( 'pending', 'failed', 'cancelled', 'refunded', 'checkout-draft' );

		$suppressed_hooks = array(
			'woocommerce_email_enabled_new_order',
			'woocommerce_email_enabled_customer_processing_order',
			'woocommerce_email_enabled_customer_completed_order',
			'woocommerce_email_enabled_customer_on_hold_order',
			'woocommerce_email_enabled_cancelled_order',
			'woocommerce_email_enabled_failed_order',
			'woocommerce_email_enabled_customer_failed_order',
			'woocommerce_email_enabled_customer_note',
			'woocommerce_email_enabled_customer_refunded_order',
		);
		if ( $protect_stock ) {
			$suppressed_hooks[] = 'woocommerce_can_reduce_order_stock';
			$suppressed_hooks[] = 'woocommerce_can_restore_order_stock';
		}

		$coupon_hooks_detached = array();
		$coupon_hook_names     = array(
			'woocommerce_order_status_pending',
			'woocommerce_order_status_completed',
			'woocommerce_order_status_processing',
			'woocommerce_order_status_on-hold',
			'woocommerce_order_status_cancelled',
		);
		if ( function_exists( 'add_filter' ) ) {
			foreach ( $suppressed_hooks as $hook ) {
				add_filter( $hook, '__return_false', 999 );
			}
		}
		if ( function_exists( 'has_action' ) && function_exists( 'remove_action' ) ) {
			foreach ( $coupon_hook_names as $chk ) {
				$prio = has_action( $chk, 'wc_update_coupon_usage_counts' );
				if ( false !== $prio ) {
					$prio_int = true === $prio ? 10 : (int) $prio;
					remove_action( $chk, 'wc_update_coupon_usage_counts', $prio_int );
					$coupon_hooks_detached[ $chk ] = $prio_int;
				}
			}
		}
		if ( function_exists( 'wp_defer_comment_counting' ) ) {
			wp_defer_comment_counting( true );
		}

		$touched_customers = array();

		try {
			foreach ( (array) $orders as $ord ) {
				try {
					if ( $this->anonymize_pii ) {
						$ord = SM_Crypto::anonymize_order_record( $ord );
					}
					if ( 0 === (int) $ord['customer_id'] && ! $include_guests ) {
						$stats['skipped']++;
						continue;
					}
					$order_number = ! empty( $ord['order_number'] ) ? (string) $ord['order_number'] : (string) $ord['old_id'];

					if ( function_exists( 'wc_get_orders' ) ) {
						$existing_oid = 0;
						$lookup_pairs = array(
							array( '_sm_source_order_number', $order_number ),
							array( '_sm_source_order_id', (string) (int) $ord['old_id'] ),
						);
						foreach ( $lookup_pairs as $lp ) {
							$cands = wc_get_orders( array(
								'type'       => 'shop_order',
								'limit'      => 5,
								'return'     => 'ids',
								'meta_key'   => $lp[0],
								'meta_value' => $lp[1],
							) );
							foreach ( (array) $cands as $cand_id ) {
								$cand_id = (int) $cand_id;
								if ( $cand_id <= 0 ) {
									continue;
								}
								if ( function_exists( 'wc_get_order' ) ) {
									$cand_obj = wc_get_order( $cand_id );
									if ( is_object( $cand_obj ) && method_exists( $cand_obj, 'get_meta' ) ) {
										if ( (string) $cand_obj->get_meta( $lp[0], true ) === $lp[1] ) {
											$existing_oid = $cand_id;
											break 2;
										}
										continue;
									}
								}
								$existing_oid = $cand_id;
								break 2;
							}
						}
						if ( $existing_oid > 0 ) {
							$this->mapper->set( 'order', $ord['old_id'], $existing_oid );
							$stats['skipped']++;
							continue;
						}
					}
					if ( $dry_run ) {
						$stats['created']++;
						continue;
					}

					$new_customer_id = $this->resolve_order_customer_id( $ord );
					// BUG-05 fix: Normalize status by stripping leading wc- prefix
					$clean_status    = preg_replace( '/^wc-/', '', strtolower( (string) $ord['status'] ) );
					$final_status    = '' !== $clean_status ? $clean_status : 'pending';
					$use_single_save = class_exists( 'WC_Order' );
					if ( $use_single_save ) {
						$order = new WC_Order();
						if ( $new_customer_id > 0 && method_exists( $order, 'set_customer_id' ) ) {
							$order->set_customer_id( $new_customer_id );
						}
						if ( method_exists( $order, 'set_created_via' ) ) {
							$order->set_created_via( 'site-mover' );
						}
					} else {
						$order = wc_create_order( array(
							'customer_id' => $new_customer_id,
							'status'      => 'pending',
						) );
					}
					if ( is_wp_error( $order ) || ! is_object( $order ) ) {
						continue;
					}
					if ( ! empty( $ord['billing'] ) && is_array( $ord['billing'] ) ) {
						$billing = $ord['billing'];
						if ( isset( $billing['email'] ) && '' !== (string) $billing['email'] ) {
							$be = sanitize_email( (string) $billing['email'] );
							$billing['email'] = is_email( $be ) ? $be : '';
						}
						$order->set_address( $billing, 'billing' );
					}
					if ( ! empty( $ord['shipping'] ) && is_array( $ord['shipping'] ) ) {
						$order->set_address( $ord['shipping'], 'shipping' );
					}
					if ( ! empty( $ord['currency'] ) ) {
						try {
							$order->set_currency( $ord['currency'] );
						} catch ( Throwable $ce ) {
							$this->logger->warning( 'Order currency skipped: ' . $ce->getMessage(), array( 'old_id' => $ord['old_id'] ) );
						}
					}
					if ( ! empty( $ord['order_key'] ) && method_exists( $order, 'set_order_key' ) ) {
						$order->set_order_key( sanitize_text_field( (string) $ord['order_key'] ) );
					}
					if ( isset( $ord['prices_include_tax'] ) && method_exists( $order, 'set_prices_include_tax' ) ) {
						$order->set_prices_include_tax( (bool) $ord['prices_include_tax'] );
					}
					// BUG-25 fix: Guard invalid 0000-00-00 dates
					if ( ! empty( $ord['date_created'] ) && strpos( (string) $ord['date_created'], '0000-00-00' ) !== 0 ) {
						try { $order->set_date_created( $ord['date_created'] ); } catch ( Throwable $e ) {}
					}
					if ( ! empty( $ord['date_paid'] ) && strpos( (string) $ord['date_paid'], '0000-00-00' ) !== 0 && method_exists( $order, 'set_date_paid' ) ) {
						try { $order->set_date_paid( $ord['date_paid'] ); } catch ( Throwable $e ) {}
					}
					if ( ! empty( $ord['date_completed'] ) && strpos( (string) $ord['date_completed'], '0000-00-00' ) !== 0 && method_exists( $order, 'set_date_completed' ) ) {
						try { $order->set_date_completed( $ord['date_completed'] ); } catch ( Throwable $e ) {}
					}
					if ( $include_gw_meta && ! empty( $ord['transaction_id'] ) && method_exists( $order, 'set_transaction_id' ) ) {
						$order->set_transaction_id( $ord['transaction_id'] );
					}
					if ( ! empty( $ord['customer_ip'] ) && method_exists( $order, 'set_customer_ip_address' ) ) {
						$order->set_customer_ip_address( $ord['customer_ip'] );
					}
					if ( ! empty( $ord['customer_user_agent'] ) && method_exists( $order, 'set_customer_user_agent' ) ) {
						$order->set_customer_user_agent( $ord['customer_user_agent'] );
					}
					if ( ! empty( $ord['payment_method'] ) ) {
						$order->set_payment_method( $ord['payment_method'] );
					}
					if ( ! empty( $ord['payment_title'] ) ) {
						$order->set_payment_method_title( $ord['payment_title'] );
					}
					if ( ! empty( $ord['customer_note'] ) ) {
						$order->set_customer_note( $ord['customer_note'] );
					}
					foreach ( (array) ( isset( $ord['items'] ) ? $ord['items'] : array() ) as $it ) {
						$item   = new WC_Order_Item_Product();
						$it_sku = isset( $it['sku'] ) ? (string) $it['sku'] : '';
						$vid    = ! empty( $it['variation_id'] ) ? $this->resolve_product_id_by_business_key( $it['variation_id'], $it_sku, '', true ) : 0;
						$pid    = $this->resolve_product_id_by_business_key( $it['product_id'], $vid > 0 ? '' : $it_sku, '', false );
						if ( $pid > 0 && function_exists( 'get_post_type' ) ) {
							$p_type = (string) get_post_type( $pid );
							if ( 'product_variation' === $p_type && function_exists( 'wp_get_post_parent_id' ) ) {
								$parent_pid = (int) wp_get_post_parent_id( $pid );
								if ( $vid <= 0 ) {
									$vid = $pid;
								}
								$pid = $parent_pid > 0 ? $parent_pid : 0;
							} elseif ( '' !== $p_type && 'product' !== $p_type ) {
								$pid = 0;
							}
						} elseif ( $pid <= 0 && $vid > 0 && function_exists( 'wp_get_post_parent_id' ) ) {
							$pid = (int) wp_get_post_parent_id( $vid );
						}
						if ( $vid > 0 && function_exists( 'get_post_type' ) ) {
							$v_type = (string) get_post_type( $vid );
							if ( '' !== $v_type && 'product_variation' !== $v_type ) {
								$vid = 0;
							}
						}

						$item->set_name( $it['name'] );
						$item->set_product_id( $pid );
						$item->set_variation_id( $vid );
						$item->set_quantity( (int) $it['quantity'] );
						$item->set_subtotal( $it['subtotal'] );
						if ( isset( $it['subtotal_tax'] ) && method_exists( $item, 'set_subtotal_tax' ) ) {
							$item->set_subtotal_tax( $it['subtotal_tax'] );
						}
						$item->set_total( $it['total'] );
						if ( isset( $it['total_tax'] ) && method_exists( $item, 'set_total_tax' ) ) {
							$item->set_total_tax( $it['total_tax'] );
						}
						if ( ! empty( $it['taxes'] ) && is_array( $it['taxes'] ) && method_exists( $item, 'set_taxes' ) ) {
							$item->set_taxes( $it['taxes'] );
						}
						if ( ! empty( $it['meta'] ) && is_array( $it['meta'] ) && method_exists( $item, 'add_meta_data' ) ) {
							foreach ( $it['meta'] as $imk => $imv ) {
								$item->add_meta_data( $imk, $imv, true );
							}
						}
						$order->add_item( $item );
					}
					if ( class_exists( 'WC_Order_Item_Shipping' ) && isset( $ord['shipping_items'] ) && is_array( $ord['shipping_items'] ) ) {
						foreach ( $ord['shipping_items'] as $sh ) {
							$ship = new WC_Order_Item_Shipping();
							$ship->set_method_title( $sh['method_title'] );
							$ship->set_method_id( $sh['method_id'] );
							if ( isset( $sh['instance_id'] ) && '' !== (string) $sh['instance_id'] && method_exists( $ship, 'set_instance_id' ) ) {
								$ship->set_instance_id( $sh['instance_id'] );
							}
							$ship->set_total( $sh['total'] );
							if ( is_callable( array( $ship, 'set_taxes' ) ) ) {
								if ( ! empty( $sh['taxes'] ) && is_array( $sh['taxes'] ) ) {
									$ship->set_taxes( $sh['taxes'] );
								} elseif ( isset( $sh['total_tax'] ) && (float) $sh['total_tax'] != 0.0 ) {
									$ship->set_taxes( array( 'total' => array( 1 => (float) $sh['total_tax'] ) ) );
								}
							}
							if ( ! empty( $sh['meta'] ) && is_array( $sh['meta'] ) && method_exists( $ship, 'add_meta_data' ) ) {
								foreach ( $sh['meta'] as $smk => $smv ) {
									$ship->add_meta_data( $smk, $smv, true );
								}
							}
							$order->add_item( $ship );
						}
					}
					if ( class_exists( 'WC_Order_Item_Fee' ) && ! empty( $ord['fee_items'] ) ) {
						foreach ( (array) $ord['fee_items'] as $fi ) {
							$fee = new WC_Order_Item_Fee();
							$fee->set_name( $fi['name'] );
							$fee->set_total( $fi['total'] );
							if ( isset( $fi['total_tax'] ) && method_exists( $fee, 'set_total_tax' ) ) {
								$fee->set_total_tax( $fi['total_tax'] );
							}
							if ( isset( $fi['tax_status'] ) && method_exists( $fee, 'set_tax_status' ) ) {
								$fee->set_tax_status( $fi['tax_status'] );
							}
							if ( isset( $fi['tax_class'] ) && method_exists( $fee, 'set_tax_class' ) ) {
								$fee->set_tax_class( $fi['tax_class'] );
							}
							if ( ! empty( $fi['taxes'] ) && is_array( $fi['taxes'] ) && method_exists( $fee, 'set_taxes' ) ) {
								$fee->set_taxes( $fi['taxes'] );
							}
							$order->add_item( $fee );
						}
					}
					if ( class_exists( 'WC_Order_Item_Tax' ) && ! empty( $ord['tax_items'] ) ) {
						foreach ( (array) $ord['tax_items'] as $tx ) {
							$tax_item = new WC_Order_Item_Tax();
							if ( method_exists( $tax_item, 'set_rate_code' ) ) {
								$tax_item->set_rate_code( $tx['rate_code'] );
							}
							if ( method_exists( $tax_item, 'set_label' ) ) {
								$tax_item->set_label( $tx['label'] );
							}
							if ( method_exists( $tax_item, 'set_tax_total' ) ) {
								$tax_item->set_tax_total( $tx['tax_total'] );
							}
							if ( method_exists( $tax_item, 'set_shipping_tax_total' ) ) {
								$tax_item->set_shipping_tax_total( $tx['shipping_tax_total'] );
							}
							$order->add_item( $tax_item );
						}
					}
					if ( class_exists( 'WC_Order_Item_Coupon' ) && ! empty( $ord['coupon_items'] ) ) {
						foreach ( (array) $ord['coupon_items'] as $cp ) {
							$cp_item = new WC_Order_Item_Coupon();
							$cp_item->set_code( $cp['code'] );
							$cp_item->set_discount( $cp['discount'] );
							if ( isset( $cp['discount_tax'] ) && method_exists( $cp_item, 'set_discount_tax' ) ) {
								$cp_item->set_discount_tax( $cp['discount_tax'] );
							}
							$order->add_item( $cp_item );
						}
					}
					if ( isset( $ord['discount_total'] ) && method_exists( $order, 'set_discount_total' ) ) {
						$order->set_discount_total( $ord['discount_total'] );
					}
					if ( isset( $ord['discount_tax'] ) && method_exists( $order, 'set_discount_tax' ) ) {
						$order->set_discount_tax( $ord['discount_tax'] );
					}
					if ( isset( $ord['shipping_total'] ) && method_exists( $order, 'set_shipping_total' ) ) {
						$order->set_shipping_total( $ord['shipping_total'] );
					}
					if ( isset( $ord['shipping_tax'] ) && method_exists( $order, 'set_shipping_tax' ) ) {
						$order->set_shipping_tax( $ord['shipping_tax'] );
					}
					// Restore cart_tax accurately without double-counting shipping_tax
					if ( method_exists( $order, 'set_cart_tax' ) ) {
						if ( isset( $ord['cart_tax'] ) && '' !== (string) $ord['cart_tax'] ) {
							$order->set_cart_tax( $ord['cart_tax'] );
						} elseif ( isset( $ord['total_tax'] ) ) {
							$ship_tx  = isset( $ord['shipping_tax'] ) ? (float) $ord['shipping_tax'] : 0.0;
							$cart_tax = max( 0.0, (float) $ord['total_tax'] - $ship_tx );
							$order->set_cart_tax( $cart_tax );
						}
					}
					$order->set_total( $ord['total'] );

					// always_extra_order_meta: apply custom order meta even if gateway_tracking_meta toggle is disabled
					if ( ! empty( $ord['order_meta'] ) && is_array( $ord['order_meta'] ) ) {
						$safe_om = $include_gw_meta
							? SM_Meta_Filter::filter_order_meta( $ord['order_meta'], $extra_order_meta, false )
							: array_intersect_key( $ord['order_meta'], array_flip( SM_Meta_Filter::parse_custom_keys( $extra_order_meta ) ) );
						foreach ( $safe_om as $omk => $omv ) {
							if ( ! SM_Meta_Filter::is_blocked_key( $omk ) ) {
								$order->update_meta_data( $omk, SM_Security::safe_unserialize( $omv ) );
							}
						}
					}

					$should_mark_reduced = array_key_exists( 'stock_reduced', $ord )
						? ( true === $ord['stock_reduced'] )
						: ( ! in_array( $final_status, $non_reduced_statuses, true ) );
					if ( $protect_stock && $should_mark_reduced ) {
						$order->update_meta_data( '_order_stock_reduced', 'yes' );
					}
					$order->update_meta_data( '_sm_source_order_id', (int) $ord['old_id'] );
					$order->update_meta_data( '_sm_source_order_number', $order_number );
					$order->update_meta_data( '_order_number', $order_number );
					if ( $use_single_save ) {
						if ( method_exists( $order, 'set_status' ) ) {
							$order->set_status( $final_status );
						}
						$order->save();
					} else {
						$order->save();
						if ( 'pending' !== $final_status && method_exists( $order, 'set_status' ) ) {
							$order->set_status( $final_status );
							$order->save();
						}
					}

					$new_order_id = $order->get_id();
					$this->mapper->set( 'order', $ord['old_id'], $new_order_id );
					$this->track_created( 'orders', (int) $new_order_id );
					$stats['created']++;
					if ( $new_customer_id > 0 ) {
						$touched_customers[ $new_customer_id ] = true;
					}

					if ( $include_notes && ! empty( $ord['order_notes'] ) ) {
						$stats['notes'] += $this->import_order_notes( $new_order_id, $ord['order_notes'] );
					}

					if ( $include_refunds && ! empty( $ord['refunds'] ) && function_exists( 'wc_create_refund' ) ) {
						foreach ( (array) $ord['refunds'] as $ref ) {
							// BUG-03 fix: Explicitly set restock_items => false so historical refunds never inflate live stock!
							$ref_args = array(
								'order_id'      => $new_order_id,
								'amount'        => (float) $ref['amount'],
								'reason'        => sanitize_text_field( $ref['reason'] ),
								'restock_items' => false,
							);
							$ref_date = ! empty( $ref['date_created'] ) && strpos( (string) $ref['date_created'], '0000-00-00' ) !== 0 ? (string) $ref['date_created'] : '';
							if ( '' !== $ref_date ) {
								$ref_args['date_created'] = $ref_date;
							}
							$refund_obj = wc_create_refund( $ref_args );
							if ( ! is_wp_error( $refund_obj ) && is_object( $refund_obj ) ) {
								if ( '' !== $ref_date && method_exists( $refund_obj, 'set_date_created' ) ) {
									try { $refund_obj->set_date_created( $ref_date ); } catch ( Throwable $e ) {}
								}
								$refund_obj->update_meta_data( '_sm_source_refund_id', (int) $ref['old_refund_id'] );
								$refund_obj->save();
								$stats['refunds']++;
							}
						}
					}

					if ( class_exists( '\Automattic\WooCommerce\Admin\API\Reports\Orders\Stats\DataStore' ) ) {
						\Automattic\WooCommerce\Admin\API\Reports\Orders\Stats\DataStore::sync_order( $new_order_id );
					}
				} catch ( Throwable $oe ) {
					$this->logger->warning( 'Order import failed: ' . $oe->getMessage(), array( 'old_id' => isset( $ord['old_id'] ) ? (int) $ord['old_id'] : 0 ) );
					continue;
				}
			}

			// BUG-04 fix: Clear WooCommerce cached _order_count and _money_spent on all migrated customers!
			if ( function_exists( 'delete_user_meta' ) ) {
				foreach ( array_keys( $touched_customers ) as $uid ) {
					delete_user_meta( $uid, '_order_count' );
					delete_user_meta( $uid, '_money_spent' );
				}
			}
		} finally {
			if ( function_exists( 'add_action' ) && ! empty( $coupon_hooks_detached ) ) {
				foreach ( $coupon_hooks_detached as $chk => $prio_int ) {
					add_action( $chk, 'wc_update_coupon_usage_counts', $prio_int );
				}
			}
			if ( function_exists( 'remove_filter' ) ) {
				foreach ( $suppressed_hooks as $hook ) {
					remove_filter( $hook, '__return_false', 999 );
				}
			}
			if ( function_exists( 'wp_defer_comment_counting' ) ) {
				wp_defer_comment_counting( false );
			}
		}

		return $stats;
	}

	public function import_reviews( $reviews, $dry_run = false, &$skipped = 0 ) {
		$created = 0;
		$skipped = 0;
		if ( ! function_exists( 'wp_insert_comment' ) ) {
			return $created;
		}
		$touched_products = array();
		foreach ( self::sort_comments_hierarchically( $reviews ) as $rev ) {
			if ( function_exists( 'get_comments' ) && ! empty( $rev['old_id'] ) ) {
				$existing_ids = get_comments( array(
					'meta_key'   => '_sm_source_comment_id',
					'meta_value' => (int) $rev['old_id'],
					'fields'     => 'ids',
					'number'     => 1,
				) );
				if ( empty( $existing_ids ) ) {
					$existing_ids = get_comments( array(
						'meta_key'   => '_sm_source_review_id',
						'meta_value' => (int) $rev['old_id'],
						'fields'     => 'ids',
						'number'     => 1,
					) );
				}
				if ( ! empty( $existing_ids ) ) {
					$this->mapper->set( 'comment', (int) $rev['old_id'], (int) $existing_ids[0] );
					$skipped++;
					continue;
				}
			}
			if ( $dry_run ) {
				$created++;
				continue;
			}
			if ( $this->anonymize_pii ) {
				$rev = SM_Crypto::anonymize_comment_record( $rev );
			}
			$pid = $this->resolve_product_id_by_business_key(
				$rev['product_old_id'],
				isset( $rev['product_sku'] ) ? $rev['product_sku'] : '',
				'',
				false
			);
			if ( $pid <= 0 ) {
				$this->logger->warning( 'Review skipped because parent product was not found', array( 'old_review_id' => isset( $rev['old_id'] ) ? (int) $rev['old_id'] : 0, 'product_old_id' => isset( $rev['product_old_id'] ) ? (int) $rev['product_old_id'] : 0 ) );
				continue;
			}
			$uid = $this->mapper->get( 'user', $rev['user_old_id'] );
			if ( $uid <= 0 && ! empty( $rev['comment_author_email'] ) ) {
				$u_found = $this->find_existing_user_by_business_key( $rev['comment_author_email'], '' );
				if ( $u_found && ! SM_Security::is_privileged_user( $u_found ) ) {
					$uid = (int) $u_found->ID;
				}
			}
			$parent_rev = ! empty( $rev['parent_old_id'] ) ? $this->mapper->get( 'comment', (int) $rev['parent_old_id'] ) : 0;
			$rdate      = ( ! empty( $rev['comment_date'] ) && strpos( (string) $rev['comment_date'], '0000-00-00' ) !== 0 ) ? (string) $rev['comment_date'] : gmdate( 'Y-m-d H:i:s' );
			$rdate_gmt  = ( ! empty( $rev['comment_date_gmt'] ) && strpos( (string) $rev['comment_date_gmt'], '0000-00-00' ) !== 0 ) ? (string) $rev['comment_date_gmt'] : $rdate;
			$cid = wp_insert_comment( array(
				'comment_post_ID'      => $pid,
				'comment_parent'       => $parent_rev,
				'user_id'              => $uid,
				'comment_author'       => sanitize_text_field( $rev['comment_author'] ),
				'comment_author_email' => sanitize_email( $rev['comment_author_email'] ),
				'comment_content'      => function_exists( 'wp_kses_post' ) ? wp_kses_post( $rev['comment_content'] ) : sanitize_text_field( $rev['comment_content'] ),
				'comment_date'         => $rdate,
				'comment_date_gmt'     => $rdate_gmt,
				'comment_approved'     => 1,
				'comment_type'         => ( $parent_rev > 0 ) ? 'comment' : ( ! empty( $rev['comment_type'] ) ? sanitize_key( (string) $rev['comment_type'] ) : 'review' ),
			) );
			if ( $cid ) {
				$this->mapper->set( 'comment', (int) $rev['old_id'], $cid );
				$this->track_created( 'comments', (int) $cid );
				update_comment_meta( $cid, '_sm_source_comment_id', (int) $rev['old_id'] );
				update_comment_meta( $cid, '_sm_source_review_id', (int) $rev['old_id'] );
				if ( ! empty( $rev['verified'] ) ) {
					update_comment_meta( $cid, 'verified', 1 );
				}
				// BUG-26 fix: Clamp rating strictly to 1..5
				$rating = (int) ( isset( $rev['rating'] ) ? $rev['rating'] : 0 );
				if ( $rating > 0 ) {
					update_comment_meta( $cid, 'rating', max( 1, min( 5, $rating ) ) );
				}
				$touched_products[ $pid ] = true;
				$created++;
			}
		}
		if ( ! $dry_run && class_exists( 'WC_Comments' ) && method_exists( 'WC_Comments', 'clear_transients' ) ) {
			foreach ( array_keys( $touched_products ) as $tpid ) {
				WC_Comments::clear_transients( (int) $tpid );
			}
		}
		return $created;
	}

	public function import_coupons( $coupons, $dry_run = false, &$skipped = 0 ) {
		$created = 0;
		$skipped = 0;
		if ( ! function_exists( 'wp_insert_post' ) ) {
			return $created;
		}
		foreach ( (array) $coupons as $cp ) {
			if ( $this->anonymize_pii ) {
				$cp = SM_Crypto::anonymize_coupon_record( $cp );
			}
			$existing_cid = 0;
			if ( function_exists( 'wc_get_coupon_id_by_code' ) ) {
				$existing_cid = (int) wc_get_coupon_id_by_code( $cp['code'] );
			}
			if ( $existing_cid <= 0 && ! empty( $cp['old_id'] ) && function_exists( 'get_posts' ) ) {
				$by_csrc = get_posts( array(
					'post_type'        => 'shop_coupon',
					'post_status'      => 'any',
					'meta_key'         => '_sm_source_coupon_id',
					'meta_value'       => (int) $cp['old_id'],
					'posts_per_page'   => 1,
					'fields'           => 'ids',
					'suppress_filters' => true,
				) );
				if ( ! empty( $by_csrc ) ) {
					$existing_cid = (int) $by_csrc[0];
				}
			}
			if ( $existing_cid <= 0 && ! empty( $cp['code'] ) && function_exists( 'get_posts' ) ) {
				$by_ctitle = get_posts( array(
					'post_type'        => 'shop_coupon',
					'post_status'      => 'any',
					'title'            => (string) $cp['code'],
					'posts_per_page'   => 1,
					'fields'           => 'ids',
					'suppress_filters' => true,
				) );
				if ( ! empty( $by_ctitle ) ) {
					$existing_cid = (int) $by_ctitle[0];
				}
			}
			if ( $existing_cid > 0 ) {
				// BUG-13 fix: Record existing coupon ID in mapper
				$this->mapper->set( 'coupon', $cp['old_id'], $existing_cid );
				$skipped++;
				continue;
			}
			if ( $dry_run ) {
				$created++;
				continue;
			}

			$cp_meta            = isset( $cp['meta'] ) && is_array( $cp['meta'] ) ? $cp['meta'] : array();
			$downgrade_to_draft = false;
			$prepared_meta      = array();
			foreach ( $cp_meta as $mk => $mv ) {
				if ( SM_Meta_Filter::is_blocked_key( $mk ) ) {
					continue;
				}
				if ( 'product_ids' === $mk || 'exclude_product_ids' === $mk ) {
					$orig_ids = array_values( array_filter( array_map( 'intval', explode( ',', (string) $mv ) ) ) );
					$remapped = array();
					foreach ( $orig_ids as $old_pid ) {
						$np = $this->mapper->get( 'product', $old_pid );
						if ( $np <= 0 ) {
							$np = $this->mapper->get( 'variation', $old_pid );
						}
						if ( $np > 0 ) {
							$remapped[] = $np;
						}
					}
					if ( 'product_ids' === $mk && ! empty( $orig_ids ) && empty( $remapped ) ) {
						$downgrade_to_draft = true;
					} elseif ( 'exclude_product_ids' === $mk && count( $remapped ) < count( $orig_ids ) ) {
						$downgrade_to_draft = true;
					}
					$mv = implode( ',', $remapped );
				} elseif ( 'product_categories' === $mk || 'exclude_product_categories' === $mk ) {
					$orig_tids = array_values( array_filter( array_map( 'intval', (array) SM_Security::safe_unserialize( $mv ) ) ) );
					$remapped  = array();
					foreach ( $orig_tids as $old_tid ) {
						$nt = $this->mapper->get( 'term', $old_tid );
						if ( $nt > 0 ) {
							$remapped[] = $nt;
						}
					}
					if ( 'product_categories' === $mk && ! empty( $orig_tids ) && empty( $remapped ) ) {
						$downgrade_to_draft = true;
					} elseif ( 'exclude_product_categories' === $mk && count( $remapped ) < count( $orig_tids ) ) {
						$downgrade_to_draft = true;
					}
					$mv = $remapped;
				} else {
					$mv = SM_Security::safe_unserialize( $mv );
				}
				$prepared_meta[ $mk ] = $mv;
			}

			$cp_status = SM_Security::sanitize_post_status( isset( $cp['post_status'] ) ? $cp['post_status'] : 'publish' );
			if ( $downgrade_to_draft && 'publish' === $cp_status ) {
				$cp_status = 'draft';
				$this->logger->warning( 'Coupon downgraded to draft because product/category restrictions could not be fully remapped', array( 'code' => (string) $cp['code'] ) );
			}

			$cp_args = array(
				'post_type'    => 'shop_coupon',
				'post_title'   => sanitize_text_field( $cp['code'] ),
				'post_excerpt' => sanitize_text_field( $cp['description'] ),
				'post_status'  => $cp_status,
			);
			if ( ! empty( $cp['post_date'] ) && strpos( (string) $cp['post_date'], '0000-00-00' ) !== 0 ) {
				$cp_args['post_date'] = (string) $cp['post_date'];
			}
			if ( ! empty( $cp['post_date_gmt'] ) && strpos( (string) $cp['post_date_gmt'], '0000-00-00' ) !== 0 ) {
				$cp_args['post_date_gmt'] = (string) $cp['post_date_gmt'];
			}
			if ( function_exists( 'wp_slash' ) ) {
				$cp_args = wp_slash( $cp_args );
			}
			$cid = wp_insert_post( $cp_args, true );
			if ( ! is_wp_error( $cid ) && $cid ) {
				$this->mapper->set( 'coupon', $cp['old_id'], $cid );
				$this->track_created( 'coupons', (int) $cid );
				update_post_meta( $cid, '_sm_source_coupon_id', (int) $cp['old_id'] );
				foreach ( $prepared_meta as $mk => $mv ) {
					SM_Security::safe_update_meta( 'post', $cid, $mk, $mv );
				}
				if ( ! empty( $cp['used_by'] ) && function_exists( 'add_post_meta' ) ) {
					foreach ( (array) $cp['used_by'] as $entry ) {
						if ( is_numeric( $entry ) ) {
							$mapped_uid = $this->mapper->get( 'user', (int) $entry );
							if ( $mapped_uid > 0 ) {
								add_post_meta( $cid, '_used_by', (string) $mapped_uid, false );
							}
						} else {
							add_post_meta( $cid, '_used_by', sanitize_text_field( (string) $entry ), false );
						}
					}
				}
				$created++;
			}
		}
		return $created;
	}

	/**
	 * Import WordPress Navigation Menus, items (with parent hierarchy & remapped object IDs), and menu locations (v7.0.0).
	 */
	public function import_nav_menus( $menus_bundle, $remapper, $dry_run = false, $features = array(), &$skipped = 0 ) {
		$stats   = array( 'menus' => 0, 'items' => 0 );
		$skipped = 0;
		if ( ! is_array( $menus_bundle ) || empty( $menus_bundle['menus'] ) ) {
			return $stats;
		}
		$remap_urls = is_array( $features ) ? ( ! isset( $features['remap_urls'] ) || ! empty( $features['remap_urls'] ) ) : (bool) $features;
		$menus_list = (array) $menus_bundle['menus'];

		foreach ( $menus_list as $m ) {
			if ( ! is_array( $m ) || empty( $m['name'] ) ) {
				continue;
			}
			if ( $dry_run ) {
				$stats['menus']++;
				$stats['items'] += isset( $m['items'] ) && is_array( $m['items'] ) ? count( $m['items'] ) : 0;
				continue;
			}
			if ( ! function_exists( 'wp_create_nav_menu' ) || ! function_exists( 'wp_update_nav_menu_item' ) ) {
				continue;
			}
			$existing_menu     = function_exists( 'wp_get_nav_menu_object' ) ? wp_get_nav_menu_object( $m['name'] ) : false;
			$is_existing_menu  = false;
			$existing_item_sig = array();
			$build_menu_sig = function ( $type, $object, $object_id, $url, $title ) {
				$t_norm = strtolower( trim( (string) $title ) );
				if ( in_array( $type, array( 'post_type', 'taxonomy' ), true ) && (int) $object_id > 0 ) {
					return $type . '|' . $object . '|' . (int) $object_id . '|' . $t_norm;
				}
				return $type . '|' . rtrim( strtolower( trim( (string) $url ) ), '/' ) . '|' . $t_norm;
			};
			if ( $existing_menu && ! empty( $existing_menu->term_id ) ) {
				$menu_id          = (int) $existing_menu->term_id;
				$is_existing_menu = true;
				if ( 'skip' === $this->conflict_policy ) {
					$this->mapper->set( 'nav_menu', (int) $m['old_id'], $menu_id );
					$skipped++;
					continue;
				}
				if ( 'update' === $this->conflict_policy && function_exists( 'wp_get_nav_menu_items' ) && function_exists( 'wp_delete_post' ) ) {
					foreach ( (array) wp_get_nav_menu_items( $menu_id ) as $old_mi ) {
						if ( is_object( $old_mi ) && ! empty( $old_mi->ID ) ) {
							wp_delete_post( (int) $old_mi->ID, true );
						}
					}
				} elseif ( 'merge_meta' === $this->conflict_policy && function_exists( 'wp_get_nav_menu_items' ) ) {
					foreach ( (array) wp_get_nav_menu_items( $menu_id ) as $ex_mi ) {
						if ( is_object( $ex_mi ) ) {
							$ex_type = isset( $ex_mi->type ) ? sanitize_key( (string) $ex_mi->type ) : 'custom';
							$ex_obj  = isset( $ex_mi->object ) ? sanitize_key( (string) $ex_mi->object ) : 'custom';
							$ex_oid  = isset( $ex_mi->object_id ) ? (int) $ex_mi->object_id : 0;
							$ex_url  = isset( $ex_mi->url ) ? (string) $ex_mi->url : '';
							$ex_ttl  = isset( $ex_mi->title ) ? (string) $ex_mi->title : '';
							$sig     = $build_menu_sig( $ex_type, $ex_obj, $ex_oid, $ex_url, $ex_ttl );
							$existing_item_sig[ $sig ] = isset( $ex_mi->ID ) ? (int) $ex_mi->ID : 0;
						}
					}
				}
			} else {
				$menu_id = wp_create_nav_menu( sanitize_text_field( (string) $m['name'] ) );
				if ( is_wp_error( $menu_id ) || ! $menu_id ) {
					continue;
				}
				$menu_id = (int) $menu_id;
				$this->track_created( 'nav_menus', $menu_id );
			}
			$this->mapper->set( 'nav_menu', (int) $m['old_id'], $menu_id );
			$stats['menus']++;

			// Topological sort so parent menu items always exist before child items
			$raw_items = isset( $m['items'] ) && is_array( $m['items'] ) ? $m['items'] : array();
			$sorted    = self::sort_comments_hierarchically( $raw_items );
			foreach ( $sorted as $it ) {
				$item_type   = isset( $it['type'] ) ? sanitize_key( (string) $it['type'] ) : 'custom';
				$item_object = isset( $it['object'] ) ? sanitize_key( (string) $it['object'] ) : 'custom';
				$old_obj_id  = isset( $it['object_id'] ) ? (int) $it['object_id'] : 0;
				$new_obj_id  = 0;

				if ( 'post_type' === $item_type && $old_obj_id > 0 ) {
					if ( 'page' === $item_object ) {
						$new_obj_id = $this->mapper->get( 'page', $old_obj_id );
					} elseif ( 'product' === $item_object ) {
						$new_obj_id = $this->mapper->get( 'product', $old_obj_id );
					} elseif ( 'post' === $item_object ) {
						$new_obj_id = $this->mapper->get( 'post', $old_obj_id );
					} else {
						$new_obj_id = $this->mapper->get( 'cpt_' . $item_object, $old_obj_id );
						if ( $new_obj_id <= 0 ) {
							$new_obj_id = $this->mapper->get( 'post', $old_obj_id );
						}
					}
				} elseif ( 'taxonomy' === $item_type && $old_obj_id > 0 ) {
					$new_obj_id = $this->mapper->get( 'term', $old_obj_id );
					if ( $new_obj_id <= 0 ) {
						$new_obj_id = $this->mapper->get( 'cpt_term', $old_obj_id );
					}
				}

				$url = isset( $it['url'] ) ? (string) $it['url'] : '';
				if ( $remap_urls && $remapper && '' !== $url ) {
					$url = $remapper->remap_content( $url );
				}

				// Fallback to custom link if target post/term wasn't included in this import
				$final_type   = $item_type;
				$final_object = $item_object;
				if ( in_array( $item_type, array( 'post_type', 'taxonomy' ), true ) && $new_obj_id <= 0 ) {
					$final_type   = 'custom';
					$final_object = 'custom';
				}

				$clean_title = sanitize_text_field( isset( $it['title'] ) ? (string) $it['title'] : '' );
				$clean_url   = esc_url_raw( $url );
				if ( $is_existing_menu && 'merge_meta' === $this->conflict_policy ) {
					$cand_sig = $build_menu_sig( $final_type, $final_object, $new_obj_id, $clean_url, $clean_title );
					if ( isset( $existing_item_sig[ $cand_sig ] ) ) {
						if ( $existing_item_sig[ $cand_sig ] > 0 ) {
							$this->mapper->set( 'menu_item', (int) $it['old_id'], (int) $existing_item_sig[ $cand_sig ] );
						}
						continue;
					}
				}

				$parent_item = ! empty( $it['parent_old_id'] ) ? $this->mapper->get( 'menu_item', (int) $it['parent_old_id'] ) : 0;
				$new_item_id = wp_update_nav_menu_item( $menu_id, 0, array(
					'menu-item-title'       => $clean_title,
					'menu-item-type'        => $final_type,
					'menu-item-object'      => $final_object,
					'menu-item-object-id'   => $new_obj_id,
					'menu-item-parent-id'   => $parent_item,
					'menu-item-position'    => isset( $it['menu_order'] ) ? (int) $it['menu_order'] : 0,
					'menu-item-url'         => $clean_url,
					'menu-item-target'      => isset( $it['target'] ) ? sanitize_text_field( (string) $it['target'] ) : '',
					'menu-item-attr-title'  => isset( $it['attr_title'] ) ? sanitize_text_field( (string) $it['attr_title'] ) : '',
					'menu-item-description' => isset( $it['description'] ) ? sanitize_text_field( (string) $it['description'] ) : '',
					'menu-item-classes'     => isset( $it['classes'] ) && is_array( $it['classes'] ) ? implode( ' ', array_map( 'sanitize_html_class', $it['classes'] ) ) : '',
					'menu-item-xfn'         => isset( $it['xfn'] ) ? sanitize_text_field( (string) $it['xfn'] ) : '',
					'menu-item-status'      => 'publish',
				) );
				if ( ! is_wp_error( $new_item_id ) && $new_item_id ) {
					$this->mapper->set( 'menu_item', (int) $it['old_id'], (int) $new_item_id );
					$this->track_created( 'menu_items', (int) $new_item_id );
					$stats['items']++;
				}
			}
		}

		if ( ! $dry_run && ! empty( $menus_bundle['locations'] ) && is_array( $menus_bundle['locations'] ) && function_exists( 'set_theme_mod' ) ) {
			$current_locs = function_exists( 'get_nav_menu_locations' ) ? (array) get_nav_menu_locations() : array();
			$changed      = false;
			foreach ( $menus_bundle['locations'] as $loc_key => $old_menu_id ) {
				$clean_loc = sanitize_key( (string) $loc_key );
				if ( in_array( $this->conflict_policy, array( 'skip', 'merge_meta' ), true ) && ! empty( $current_locs[ $clean_loc ] ) ) {
					continue;
				}
				$new_mid = $this->mapper->get( 'nav_menu', (int) $old_menu_id );
				if ( $new_mid > 0 ) {
					$current_locs[ $clean_loc ] = $new_mid;
					$changed = true;
				}
			}
			if ( $changed ) {
				set_theme_mod( 'nav_menu_locations', $current_locs );
			}
		}

		return $stats;
	}

	/**
	 * Import safe WordPress & WooCommerce settings with automatic page ID remapping (v7.0.0).
	 * Strictly blocks siteurl, home, admin_email, and any credential options.
	 */
	public function import_site_settings( $settings_data, $dry_run = false ) {
		$applied = 0;
		if ( ! is_array( $settings_data ) ) {
			return $applied;
		}
		$allowed_scalar = array(
			'blogdescription', 'show_on_front', 'posts_per_page', 'permalink_structure',
			'timezone_string', 'date_format', 'time_format', 'start_of_week', 'default_comment_status',
			'woocommerce_currency', 'woocommerce_currency_pos', 'woocommerce_price_thousand_sep',
			'woocommerce_price_decimal_sep', 'woocommerce_price_num_decimals',
			'woocommerce_weight_unit', 'woocommerce_dimension_unit',
			'woocommerce_calc_taxes', 'woocommerce_prices_include_tax', 'woocommerce_manage_stock',
			'woocommerce_notify_low_stock_amount', 'woocommerce_stock_format',
			'woocommerce_enable_guest_checkout', 'woocommerce_enable_coupons',
		);
		$allowed_page_refs = array(
			'page_on_front', 'page_for_posts',
			'woocommerce_shop_page_id', 'woocommerce_cart_page_id',
			'woocommerce_checkout_page_id', 'woocommerce_myaccount_page_id',
			'woocommerce_terms_page_id',
		);

		// Process page_refs before show_on_front so front-page mode points to valid remapped IDs.
		if ( ! empty( $settings_data['page_refs'] ) && is_array( $settings_data['page_refs'] ) ) {
			foreach ( $settings_data['page_refs'] as $pk => $ref ) {
				if ( ! in_array( (string) $pk, $allowed_page_refs, true ) || ! is_array( $ref ) ) {
					continue;
				}
				if ( $dry_run ) {
					$applied++;
					continue;
				}
				$new_pid = ! empty( $ref['old_id'] ) ? $this->mapper->get( 'page', (int) $ref['old_id'] ) : 0;
				if ( $new_pid <= 0 && ! empty( $ref['slug'] ) && function_exists( 'get_page_by_path' ) ) {
					$pg = get_page_by_path( $this->safe_slug( $ref['slug'] ), OBJECT, 'page' );
					if ( $pg && ! empty( $pg->ID ) ) {
						$new_pid = (int) $pg->ID;
					}
				}
				if ( $new_pid > 0 && function_exists( 'update_option' ) ) {
					update_option( (string) $pk, $new_pid );
					$applied++;
				}
			}
		}

		$permalink_changed = false;
		if ( ! empty( $settings_data['options'] ) && is_array( $settings_data['options'] ) ) {
			$prev_permalink = function_exists( 'get_option' ) ? (string) get_option( 'permalink_structure', '' ) : '';
			foreach ( $settings_data['options'] as $k => $v ) {
				$k = (string) $k;
				if ( ! in_array( $k, $allowed_scalar, true ) ) {
					continue;
				}
				if ( 'show_on_front' === $k && 'page' === strtolower( trim( (string) $v ) ) && ! $dry_run ) {
					$front_id = function_exists( 'get_option' ) ? (int) get_option( 'page_on_front', 0 ) : 0;
					$posts_id = function_exists( 'get_option' ) ? (int) get_option( 'page_for_posts', 0 ) : 0;
					if ( $front_id <= 0 && $posts_id <= 0 ) {
						$this->logger->warning( 'Skipped setting show_on_front=page because neither page_on_front nor page_for_posts is set' );
						continue;
					}
				}
				if ( 'permalink_structure' === $k ) {
					$clean_v = function_exists( 'sanitize_option' )
						? (string) sanitize_option( 'permalink_structure', (string) $v )
						: trim( strip_tags( (string) preg_replace( '/[\x00-\x1F\x7F]/', '', (string) $v ) ) );
					if ( ! $dry_run && function_exists( 'update_option' ) ) {
						update_option( $k, $clean_v );
						if ( $clean_v !== $prev_permalink ) {
							$permalink_changed = true;
						}
					}
					$applied++;
					continue;
				}
				if ( 'woocommerce_price_thousand_sep' === $k || 'woocommerce_price_decimal_sep' === $k ) {
					$clean_sep = ( ' ' === (string) $v ) ? ' ' : ( is_string( $v ) ? sanitize_text_field( $v ) : $v );
					if ( ! $dry_run && function_exists( 'update_option' ) ) {
						update_option( $k, $clean_sep );
					}
					$applied++;
					continue;
				}
				if ( ! $dry_run && function_exists( 'update_option' ) ) {
					update_option( $k, is_string( $v ) ? sanitize_text_field( $v ) : $v );
				}
				$applied++;
			}
		}

		if ( ! $dry_run && $permalink_changed && function_exists( 'flush_rewrite_rules' ) ) {
			flush_rewrite_rules( false );
		}

		return $applied;
	}

	public function recalculate_woocommerce_stats( $extra_taxonomies = array() ) {
		if ( function_exists( 'get_terms' ) && function_exists( 'wp_update_term_count_now' ) ) {
			$all_taxes = array_values( array_unique( array_merge( array( 'product_cat', 'product_tag', 'product_shipping_class', 'category', 'post_tag' ), (array) $extra_taxonomies ) ) );
			foreach ( $all_taxes as $tax ) {
				$tids = get_terms( array( 'taxonomy' => $tax, 'hide_empty' => false, 'fields' => 'tt_ids' ) );
				if ( ! is_wp_error( $tids ) && ! empty( $tids ) ) {
					wp_update_term_count_now( $tids, $tax );
				}
			}
		}
		if ( function_exists( 'wc_delete_product_transients' ) ) {
			wc_delete_product_transients();
		}
		if ( function_exists( 'wc_update_product_lookup_tables' ) ) {
			wc_update_product_lookup_tables();
		}
		if ( function_exists( 'flush_rewrite_rules' ) ) {
			flush_rewrite_rules( false );
		}
		if ( function_exists( 'wp_cache_flush' ) ) {
			wp_cache_flush();
		}
	}

	public function inspect_zip_bundle( $zip_file_path, $passphrase = '' ) {
		if ( ! class_exists( 'ZipArchive' ) ) {
			return array( 'success' => false, 'error' => 'افزونه ZipArchive فعال نیست.' );
		}
		$rand_hex  = SM_Crypto::secure_random_hex( 12 );
		$job_id    = 'import_' . gmdate( 'Ymd_His' ) . '_' . $rand_hex;
		$workspace = SM_Security::prepare_protected_workspace( $job_id );

		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_file_path ) ) {
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'error' => 'بازگشایی فایل ZIP ناموفق بود.' );
		}
		SM_Security::cleanup_stale_workspaces( 86400 );
		if ( $zip->numFiles > SM_Security::MAX_ZIP_ENTRIES ) {
			$zip->close();
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'error' => 'تعداد فایل‌های داخل آرشیو بیش از حد مجاز امنیتی است.' );
		}
		$total_uncompressed = 0;
		for ( $i = 0; $i < $zip->numFiles; $i++ ) {
			$entry = $zip->getNameIndex( $i );
			if ( ! SM_Security::is_safe_zip_entry_path( $entry ) ) {
				$zip->close();
				SM_Security::cleanup_directory( $workspace );
				return array( 'success' => false, 'error' => 'فایل غیرمجاز یا خطرناک در آرشیو شناسایی شد: ' . $entry );
			}
			if ( SM_Security::is_zip_entry_symlink( $zip, $i ) ) {
				$zip->close();
				SM_Security::cleanup_directory( $workspace );
				return array( 'success' => false, 'error' => 'ورودی Symlink غیرمجاز در آرشیو شناسایی و مسدود شد: ' . $entry );
			}
			$st_i = $zip->statIndex( $i );
			if ( is_array( $st_i ) && isset( $st_i['size'] ) ) {
				$total_uncompressed += (int) $st_i['size'];
				if ( $total_uncompressed > SM_Security::MAX_ZIP_UNCOMPRESSED_BYTES ) {
					$zip->close();
					SM_Security::cleanup_directory( $workspace );
					return array( 'success' => false, 'error' => 'حجم استخراج‌نشده آرشیو بیش از سقف امنیتی (Zip Bomb Guard) است.' );
				}
			}
		}
		if ( ! $zip->extractTo( $workspace ) ) {
			$zip->close();
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'error' => 'استخراج فایل‌های ZIP روی دیسک با خطا مواجه شد (فضای دیسک یا دسترسی نوشتن را بررسی کنید).' );
		}
		$zip->close();

		$manifest_file = $workspace . '/manifest.json';
		if ( ! file_exists( $manifest_file ) ) {
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'error' => 'فایل manifest.json در بسته یافت نشد.' );
		}
		$manifest = json_decode( (string) file_get_contents( $manifest_file ), true );
		// BUG-02 fix: Reject empty or missing checksums map
		if ( ! is_array( $manifest ) || empty( $manifest['checksums'] ) || ! is_array( $manifest['checksums'] ) ) {
			SM_Security::cleanup_directory( $workspace );
			return array( 'success' => false, 'error' => 'فایل manifest.json فاقد امضاهای SHA-256 معتبر است.' );
		}
		foreach ( $manifest['checksums'] as $rel => $expected_hash ) {
			if ( ! SM_Security::is_safe_zip_entry_path( (string) $rel ) ) {
				SM_Security::cleanup_directory( $workspace );
				return array( 'success' => false, 'error' => 'مسیر فایل نامعتبر در manifest.json شناسایی شد: ' . (string) $rel );
			}
			if ( ! SM_Security::verify_file_sha256( $workspace . '/' . $rel, $expected_hash ) ) {
				SM_Security::cleanup_directory( $workspace );
				return array( 'success' => false, 'error' => 'عدم تطابق امضای SHA-256 برای فایل: ' . $rel );
			}
		}

		// Handle AES-256-GCM encrypted bundles
		$is_encrypted = ! empty( $manifest['encrypted'] );
		if ( $is_encrypted ) {
			$pass = (string) $passphrase;
			if ( '' === $pass ) {
				SM_Security::cleanup_directory( $workspace );
				return array(
					'success'   => false,
					'encrypted' => true,
					'error'     => 'این بسته بکاپ با رمزنگاری AES-256-GCM قفل شده است. لطفاً رمز عبور بسته را در کادر مربوطه وارد کرده و دوباره بررسی کنید.',
				);
			}
			if ( ! empty( $manifest['encryption'] ) && ! SM_Crypto::verify_passphrase( $pass, $manifest['encryption'] ) ) {
				SM_Security::cleanup_directory( $workspace );
				return array(
					'success'   => false,
					'encrypted' => true,
					'error'     => 'رمز عبور واردشده برای رمزگشایی بسته اشتباه است.',
				);
			}
			$data_files = glob( $workspace . '/data/*.json' );
			if ( is_array( $data_files ) ) {
				foreach ( $data_files as $df ) {
					$raw = @file_get_contents( $df );
					if ( is_string( $raw ) && SM_Crypto::is_encrypted_payload( $raw ) ) {
						$plain = SM_Crypto::decrypt_string( $raw, $pass );
						if ( false === $plain ) {
							SM_Security::cleanup_directory( $workspace );
							return array( 'success' => false, 'encrypted' => true, 'error' => 'رمزگشایی فایل ناموفق بود: ' . basename( $df ) );
						}
						if ( false === file_put_contents( $df, $plain, LOCK_EX ) ) {
							SM_Security::cleanup_directory( $workspace );
							return array( 'success' => false, 'encrypted' => true, 'error' => 'ذخیره فایل رمزگشایی‌شده ناموفق بود: ' . basename( $df ) );
						}
					}
				}
			}
		}

		$all_features = SM_Feature_Registry::get_features();
		$included     = isset( $manifest['included_features'] ) ? (array) $manifest['included_features'] : array();
		$counts       = isset( $manifest['counts'] ) ? (array) $manifest['counts'] : array();
		$checklist    = array();

		foreach ( $all_features as $key => $meta ) {
			if ( empty( $meta['import'] ) ) {
				continue;
			}
			$ck        = $meta['count_key'];
			$cnt       = ( '' !== $ck && isset( $counts[ $ck ] ) ) ? (int) $counts[ $ck ] : null;
			$available = ( '' === $ck || null === $cnt || $cnt > 0 );
			if ( 'custom_post_types' === $key && ! $available ) {
				$available = ( ! empty( $counts['cpt_taxonomies'] ) || ! empty( $manifest['cpt_summary'] ) );
			}
			if ( isset( $included[ $key ] ) && ! $included[ $key ] ) {
				$available = false;
			}
			$checklist[] = array(
				'key'       => $key,
				'label'     => $meta['label'],
				'group'     => $meta['group'],
				'count'     => $cnt,
				'available' => $available,
				'default'   => $available && ! empty( $meta['default'] ),
			);
		}

		return array(
			'success'        => true,
			'job_id'         => $job_id,
			'source_site'    => isset( $manifest['source_site'] ) ? $manifest['source_site'] : '',
			'generated'      => isset( $manifest['generated_at'] ) ? $manifest['generated_at'] : '',
			'schema_version' => isset( $manifest['schema_version'] ) ? (string) $manifest['schema_version'] : '',
			'encrypted'      => $is_encrypted,
			'anonymized'     => ! empty( $manifest['anonymized'] ),
			'date_range'     => isset( $manifest['date_range'] ) ? $manifest['date_range'] : array(),
			'counts'         => $counts,
			'checklist'      => $checklist,
			'cpt_list'       => isset( $manifest['cpt_summary'] ) ? (array) $manifest['cpt_summary'] : array(),
		);
	}

	/**
	 * Row-Level Chunked Import Phases:
	 * extract -> users (chunked) -> media_tax (chunked) -> products (chunked) -> posts (chunked) -> pages (chunked) -> custom_posts (chunked) -> extras -> orders (chunked) -> finalize
	 */
	public function run_import_phase( $job_id, $phase, $options = array(), $zip_file_path = '' ) {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 );
		}
		$allowed_roles   = SM_Security::sanitize_allowed_roles( isset( $options['allowed_roles'] ) ? $options['allowed_roles'] : array( 'customer' ), false );
		$dry_run         = ! empty( $options['dry_run'] );
		$offset          = isset( $options['offset'] ) ? max( 0, (int) $options['offset'] ) : 0;
		$batch_size      = isset( $options['batch_size'] ) ? max( 10, min( 500, (int) $options['batch_size'] ) ) : 50;
		$conflict_policy = isset( $options['conflict_policy'] ) ? sanitize_key( (string) $options['conflict_policy'] ) : 'skip';
		if ( ! in_array( $conflict_policy, array( 'skip', 'update', 'merge_meta' ), true ) ) {
			$conflict_policy = 'skip';
		}

		if ( 'extract' === $phase ) {
			if ( '' === $job_id ) {
				$pass      = isset( $options['passphrase'] ) ? (string) $options['passphrase'] : '';
				$inspected = $this->inspect_zip_bundle( $zip_file_path, $pass );
				if ( empty( $inspected['success'] ) ) {
					return $inspected;
				}
				$job_id = $inspected['job_id'];
			}
			$workspace = SM_Security::prepare_protected_workspace( $job_id );
			if ( ! file_exists( $workspace . '/manifest.json' ) ) {
				return array( 'success' => false, 'error' => 'فضای موقت بسته استخراج‌شده یافت نشد یا منقضی شده است. لطفاً فایل ZIP را مجدداً بررسی (Inspect) کنید.' );
			}
			$manifest_init = (array) json_decode( (string) file_get_contents( $workspace . '/manifest.json' ), true );
			$features      = SM_Feature_Registry::normalize_selection(
				isset( $options['features'] ) ? $options['features'] : null,
				'import'
			);
			$selected_cpts = ( isset( $options['selected_cpts'] ) && is_array( $options['selected_cpts'] ) )
				? array_values( array_filter( array_map( 'sanitize_key', $options['selected_cpts'] ) ) )
				: null;
			$anon_enabled  = ! empty( $options['anonymize_pii'] );
			$anon_key      = $anon_enabled ? SM_Crypto::generate_anonymization_key() : '';
			$init_ok       = file_put_contents( $workspace . '/import-state.json', SM_Security::safe_json_encode( array(
				'started_at'               => microtime( true ),
				'allowed_roles'            => $allowed_roles,
				'dry_run'                  => $dry_run,
				'batch_size'               => $batch_size,
				'conflict_policy'          => $conflict_policy,
				'anonymize_pii'            => $anon_enabled,
				'anonymization_key'        => $anon_key,
				'features'                 => $features,
				'selected_cpts'            => $selected_cpts,
				'admin_collision_user_ids' => array(),
				'stats'                    => array(
					'users'                 => array( 'created' => 0, 'updated' => 0, 'skipped' => 0, 'blocked' => 0, 'admin_collisions' => 0, 'errors' => 0 ),
					'wallet'                => 0,
					'media'                 => 0,
					'products'              => array( 'created' => 0, 'updated' => 0, 'skipped' => 0, 'variations' => 0 ),
					'posts'                 => array( 'created' => 0, 'updated' => 0, 'skipped' => 0 ),
					'pages'                 => array( 'created' => 0, 'updated' => 0, 'skipped' => 0 ),
					'post_comments'         => 0,
					'post_comments_skipped' => 0,
					'custom_posts'          => array( 'created' => 0, 'updated' => 0, 'skipped' => 0, 'terms' => 0, 'errors' => array() ),
					'reviews'               => 0,
					'reviews_skipped'       => 0,
					'coupons'               => 0,
					'coupons_skipped'       => 0,
					'nav_menus'             => array( 'menus' => 0, 'items' => 0 ),
					'nav_menus_skipped'     => 0,
					'site_settings'         => 0,
					'orders'                => array( 'created' => 0, 'skipped' => 0, 'notes' => 0, 'refunds' => 0 ),
				),
				'media_urls'               => array(),
				'attachment_id_map'        => array(),
				'pending_relations'        => array(),
				'pending_post_parents'     => array(),
				'pending_page_parents'     => array(),
				'pending_cpt_parents'      => array(),
				'pending_redirects'        => array(),
				'imported_cpt_taxonomies'  => array(),
			) ), LOCK_EX );
			if ( false === $init_ok || ! $this->mapper->save_to_file( $workspace . '/mapper-state.json' ) ) {
				return array( 'success' => false, 'error' => 'خطا در ایجاد فایل وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			$init_journal = SM_Rollback::empty_journal( $job_id, isset( $manifest_init['source_site'] ) ? (string) $manifest_init['source_site'] : '' );
			file_put_contents( $workspace . '/rollback-journal.json', SM_Security::safe_json_encode( $init_journal ), LOCK_EX );
			$init_red = new SM_Redirects();
			$init_red->save_to_file( $workspace . '/redirects.json' );
			return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'extract', 'next_phase' => 'users', 'next_offset' => 0, 'progress' => 10 );
		}

		$upload_probe = wp_upload_dir();
		$safe_jid     = sanitize_key( $job_id );
		$probe_dir    = '' !== $safe_jid ? rtrim( SM_Security::normalize_path( $upload_probe['basedir'] ), '/' ) . '/site-mover-tmp/' . $safe_jid : '';
		if ( '' === $probe_dir || ! file_exists( $probe_dir . '/import-state.json' ) ) {
			return array( 'success' => false, 'error' => 'وضعیت عملیات درون‌ریزی یافت نشد یا منقضی شده است.' );
		}
		$workspace = SM_Security::prepare_protected_workspace( $job_id );
		$state     = (array) json_decode( (string) file_get_contents( $workspace . '/import-state.json' ), true );
		$manifest  = file_exists( $workspace . '/manifest.json' ) ? (array) json_decode( (string) file_get_contents( $workspace . '/manifest.json' ), true ) : array();
		if ( file_exists( $workspace . '/mapper-state.json' ) && ! $this->mapper->load_from_file( $workspace . '/mapper-state.json' ) ) {
			return array( 'success' => false, 'error' => 'فایل نگاشت شناسه‌ها (mapper-state.json) آسیب دیده یا قابل خواندن نیست.' );
		}

		$this->journal = file_exists( $workspace . '/rollback-journal.json' )
			? (array) json_decode( (string) file_get_contents( $workspace . '/rollback-journal.json' ), true )
			: SM_Rollback::empty_journal( $job_id, isset( $manifest['source_site'] ) ? (string) $manifest['source_site'] : '' );

		$this->redirects = new SM_Redirects();
		if ( file_exists( $workspace . '/redirects.json' ) ) {
			$this->redirects->load_from_file( $workspace . '/redirects.json' );
		}

		$allowed_roles   = isset( $state['allowed_roles'] ) ? $state['allowed_roles'] : $allowed_roles;
		$dry_run         = ! empty( $state['dry_run'] );
		$batch_size      = isset( $state['batch_size'] ) ? (int) $state['batch_size'] : $batch_size;
		$features        = isset( $state['features'] ) ? (array) $state['features'] : SM_Feature_Registry::normalize_selection( null, 'import' );
		$this->set_conflict_policy( isset( $state['conflict_policy'] ) ? $state['conflict_policy'] : 'skip' );
		$this->set_anonymize_pii( ! empty( $state['anonymize_pii'] ) );
		if ( ! empty( $state['anonymization_key'] ) ) {
			SM_Crypto::set_anonymization_key( (string) $state['anonymization_key'] );
		}
		if ( empty( $features['redirect_map'] ) ) {
			$this->redirects         = null;
			$this->pending_redirects = null;
		} else {
			$this->pending_redirects = isset( $state['pending_redirects'] ) && is_array( $state['pending_redirects'] ) ? $state['pending_redirects'] : array();
		}
		$extra_user_meta = isset( $manifest['custom_meta']['user'] ) ? (array) $manifest['custom_meta']['user'] : array();
		$extra_ord_meta  = isset( $manifest['custom_meta']['order'] ) ? (array) $manifest['custom_meta']['order'] : array();

		$save_runtime = function () use ( $workspace, &$state ) {
			if ( is_array( $this->pending_redirects ) ) {
				$state['pending_redirects'] = $this->pending_redirects;
			}
			$ok = ( false !== file_put_contents( $workspace . '/import-state.json', SM_Security::safe_json_encode( $state ), LOCK_EX ) );
			$ok = $this->mapper->save_to_file( $workspace . '/mapper-state.json' ) && $ok;
			if ( is_array( $this->journal ) ) {
				$ok = ( false !== file_put_contents( $workspace . '/rollback-journal.json', SM_Security::safe_json_encode( $this->journal ), LOCK_EX ) ) && $ok;
			}
			if ( $this->redirects instanceof SM_Redirects ) {
				$ok = ( false !== $this->redirects->save_to_file( $workspace . '/redirects.json' ) ) && $ok;
			}
			return $ok;
		};

		$read_json = function ( $rel ) use ( $workspace ) {
			$p = $workspace . '/' . $rel;
			return file_exists( $p ) ? (array) json_decode( (string) file_get_contents( $p ), true ) : array();
		};

		if ( 'users' === $phase ) {
			if ( empty( $features['users'] ) ) {
				return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'users', 'next_phase' => 'media_tax', 'next_offset' => 0, 'progress' => 25 );
			}
			$all   = $read_json( 'data/users.json' );
			$chunk = SM_Exporter::slice_batch( $all, $offset, $batch_size );
			foreach ( $chunk['items'] as $u ) {
				$res = $this->import_single_user( $u, $allowed_roles, $dry_run, $extra_user_meta, ! empty( $features['hashed_passwords'] ), ! empty( $features['wallet'] ) );
				if ( 'created' === $res['action'] || 'dry_run_create' === $res['action'] ) {
					$state['stats']['users']['created']++;
				} elseif ( 'updated' === $res['action'] || 'dry_run_update' === $res['action'] ) {
					$state['stats']['users']['updated'] = ( isset( $state['stats']['users']['updated'] ) ? (int) $state['stats']['users']['updated'] : 0 ) + 1;
				} elseif ( 'skipped_duplicate' === $res['action'] ) {
					$state['stats']['users']['skipped']++;
				} elseif ( 'admin_collision_blocked' === $res['action'] ) {
					$state['stats']['users']['admin_collisions']++;
					if ( ! empty( $u['old_id'] ) ) {
						$state['admin_collision_user_ids'][] = (int) $u['old_id'];
					}
				} elseif ( 'error' === $res['action'] ) {
					$state['stats']['users']['errors'] = ( isset( $state['stats']['users']['errors'] ) ? (int) $state['stats']['users']['errors'] : 0 ) + 1;
				} else {
					$state['stats']['users']['blocked']++;
				}
			}
			if ( $chunk['done'] && ! empty( $features['wallet'] ) ) {
				$state['stats']['wallet'] = $this->import_wallet_transactions( $read_json( 'data/wallet.json' ), $dry_run );
			}
			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array(
				'success'     => true,
				'job_id'      => $job_id,
				'phase'       => 'users',
				'processed'   => $chunk['next_offset'],
				'total'       => $chunk['total'],
				'next_phase'  => $chunk['done'] ? 'media_tax' : 'users',
				'next_offset' => $chunk['done'] ? 0 : $chunk['next_offset'],
				'progress'    => $chunk['done'] ? 25 : 18,
			);
		}

		if ( 'media_tax' === $phase ) {
			$all_media   = ! empty( $features['original_media'] ) ? $read_json( 'data/media.json' ) : array();
			$media_limit = min( 10, $batch_size );
			$chunk       = SM_Exporter::slice_batch( $all_media, $offset, $media_limit );
			$upload      = wp_upload_dir();
			$remapper    = new SM_URL_Remapper( isset( $manifest['source_site'] ) ? $manifest['source_site'] : '', site_url() );

			foreach ( $chunk['items'] as $m ) {
				$src = $workspace . '/' . $m['zip_path'];
				if ( ! file_exists( $src ) ) {
					continue;
				}
				if ( $dry_run ) {
					$state['stats']['media']++;
					continue;
				}
				$rel_path = ltrim( SM_Security::normalize_path( $m['rel_path'] ), '/' );
				if ( ! SM_Security::is_safe_zip_entry_path( 'media/' . $rel_path ) ) {
					continue;
				}
				$sha = isset( $m['sha256'] ) ? (string) $m['sha256'] : '';
				// Deduplicate by media hash BEFORE copying a duplicate file to uploads.
				$new_att_id  = 0;
				$was_created = false;
				if ( '' !== $sha && function_exists( 'get_posts' ) ) {
					$dup_att = get_posts( array(
						'post_type'        => 'attachment',
						'post_status'      => array( 'inherit', 'private' ),
						'meta_key'         => '_sm_source_media_hash',
						'meta_value'       => $sha,
						'posts_per_page'   => 1,
						'fields'           => 'ids',
						'suppress_filters' => true,
					) );
					if ( ! empty( $dup_att ) ) {
						$cand_att_id = (int) $dup_att[0];
						$cand_file   = function_exists( 'get_attached_file' ) ? get_attached_file( $cand_att_id ) : '';
						if ( is_string( $cand_file ) && '' !== $cand_file && file_exists( $cand_file ) ) {
							$new_att_id = $cand_att_id;
						}
					}
				}
				if ( $new_att_id <= 0 ) {
					$dest = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) . '/' . $rel_path;
					wp_mkdir_p( dirname( $dest ) );
					if ( file_exists( $dest ) && '' !== $sha && ! SM_Security::verify_file_sha256( $dest, $sha ) ) {
						$info     = pathinfo( $rel_path );
						$rel_path = ( '.' !== $info['dirname'] ? $info['dirname'] . '/' : '' ) . $info['filename'] . '-' . substr( $sha, 0, 8 ) . ( ! empty( $info['extension'] ) ? '.' . $info['extension'] : '' );
						$dest     = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) . '/' . $rel_path;
					}
					if ( ! file_exists( $dest ) && ! @copy( $src, $dest ) ) {
						$this->logger->warning( 'Media copy failed', array( 'rel_path' => $rel_path ) );
						continue;
					}
					$new_att_id = $this->register_media_attachment( $dest, $m['title'], $m['alt'], $sha, isset( $m['caption'] ) ? $m['caption'] : '', isset( $m['description'] ) ? $m['description'] : '', $was_created );
				}
				if ( $new_att_id > 0 ) {
					if ( $was_created ) {
						$this->track_created( 'media', (int) $new_att_id );
					}
					$old_ids_list = ! empty( $m['old_attachment_ids'] ) ? (array) $m['old_attachment_ids'] : ( ! empty( $m['old_attachment_id'] ) ? array( $m['old_attachment_id'] ) : array() );
					foreach ( $old_ids_list as $oid_att ) {
						$this->mapper->set( 'media', (int) $oid_att, $new_att_id );
						$state['attachment_id_map'][ (int) $oid_att ] = $new_att_id;
					}
					$new_url = ( function_exists( 'wp_get_attachment_url' ) && wp_get_attachment_url( $new_att_id ) )
						? wp_get_attachment_url( $new_att_id )
						: ( rtrim( $upload['baseurl'], '/' ) . '/' . $rel_path );
					$state['media_urls'][ $m['original_url'] ] = $new_url;
					foreach ( (array) $m['aliases'] as $alias_url ) {
						$state['media_urls'][ $alias_url ] = $new_url;
					}
					$state['stats']['media']++;
				}
			}

			if ( $chunk['done'] && ! empty( $features['taxonomies'] ) ) {
				foreach ( (array) $state['media_urls'] as $ou => $nu ) {
					$remapper->register_media_url( $ou, $nu );
				}
				foreach ( (array) ( isset( $state['attachment_id_map'] ) ? $state['attachment_id_map'] : array() ) as $oaid => $naid ) {
					$remapper->register_attachment_id( $oaid, $naid );
				}
				$this->ensure_attribute_taxonomies( $read_json( 'data/attributes.json' ), $dry_run );
				if ( ! $dry_run && function_exists( 'wp_insert_term' ) ) {
					if ( function_exists( 'wp_defer_term_counting' ) ) {
						wp_defer_term_counting( true );
					}
					try {
					foreach ( self::sort_terms_hierarchically( $read_json( 'data/taxonomies.json' ) ) as $t ) {
						$t_tax = sanitize_key( (string) $t['taxonomy'] );
						if ( '' === $t_tax ) {
							continue;
						}
						if ( function_exists( 'taxonomy_exists' ) && ! taxonomy_exists( $t_tax ) && function_exists( 'register_taxonomy' ) ) {
							register_taxonomy( $t_tax, array( 'post', 'product' ), array( 'public' => true, 'show_ui' => true, 'hierarchical' => 'post_tag' !== $t_tax && 'product_tag' !== $t_tax ) );
						}
						$parent_new        = $t['parent'] > 0 ? $this->mapper->get( 'term', $t['parent'] ) : 0;
						$term_id           = 0;
						$was_existing_term = false;
						$decoded_slug      = $this->safe_slug( isset( $t['slug'] ) ? $t['slug'] : '' );
						$inserted          = wp_insert_term( $t['name'], $t_tax, array(
							'slug'        => $decoded_slug,
							'parent'      => $parent_new,
							'description' => ! empty( $features['remap_urls'] ) ? $remapper->remap_content( $t['description'] ) : $t['description'],
						) );
						if ( ! is_wp_error( $inserted ) && isset( $inserted['term_id'] ) ) {
							$term_id = (int) $inserted['term_id'];
							$this->track_created( 'terms', array( 'term_id' => $term_id, 'taxonomy' => $t_tax ) );
						} elseif ( is_wp_error( $inserted ) && 'term_exists' === $inserted->get_error_code() ) {
							$was_existing_term = true;
							$err_tid           = $inserted->get_error_data();
							if ( is_numeric( $err_tid ) && (int) $err_tid > 0 ) {
								$term_id = (int) $err_tid;
							} elseif ( function_exists( 'get_term_by' ) ) {
								$existing_term = get_term_by( 'slug', $decoded_slug, $t_tax );
								if ( ! $existing_term && '' !== (string) $t['slug'] ) {
									$existing_term = get_term_by( 'slug', $t['slug'], $t_tax );
								}
								if ( $existing_term && ! is_wp_error( $existing_term ) ) {
									$term_id = (int) $existing_term->term_id;
								}
							}
							if ( $term_id > 0 && 'update' === $this->conflict_policy && function_exists( 'wp_update_term' ) ) {
								wp_update_term( $term_id, $t_tax, array(
									'name'        => $t['name'],
									'parent'      => $parent_new !== $term_id ? $parent_new : 0,
									'description' => ! empty( $features['remap_urls'] ) ? $remapper->remap_content( $t['description'] ) : $t['description'],
								) );
							}
						}
						if ( $term_id > 0 ) {
							$this->mapper->set( 'term', $t['old_id'], $term_id );
							if ( $was_existing_term && 'skip' === $this->conflict_policy ) {
								continue;
							}
							$t_merge = ( $was_existing_term && 'merge_meta' === $this->conflict_policy );
							if ( ! empty( $t['thumbnail_id'] ) && function_exists( 'update_term_meta' ) ) {
								$nt = $this->mapper->get( 'media', $t['thumbnail_id'] );
								if ( $nt > 0 && ( ! $t_merge || $this->is_meta_empty( get_term_meta( $term_id, 'thumbnail_id', true ) ) ) ) {
									update_term_meta( $term_id, 'thumbnail_id', $nt );
								}
							}
							if ( ! empty( $t['custom_meta'] ) && is_array( $t['custom_meta'] ) ) {
								foreach ( $t['custom_meta'] as $tmk => $tmv ) {
									if ( SM_Meta_Filter::is_blocked_key( $tmk ) ) {
										continue;
									}
									if ( $t_merge && function_exists( 'get_term_meta' ) && ! $this->is_meta_empty( get_term_meta( $term_id, $tmk, true ) ) ) {
										continue;
									}
									$tval = SM_Security::safe_unserialize( $tmv );
									SM_Security::safe_update_meta( 'term', $term_id, $tmk, $this->remap_meta_value( $tval, $remapper, ! empty( $features['remap_urls'] ) ) );
								}
							}
						}
					}
					} finally {
						if ( function_exists( 'wp_defer_term_counting' ) ) {
							wp_defer_term_counting( false );
						}
					}
				}
			}

			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array(
				'success'     => true,
				'job_id'      => $job_id,
				'phase'       => 'media_tax',
				'processed'   => $chunk['next_offset'],
				'total'       => $chunk['total'],
				'next_phase'  => $chunk['done'] ? 'products' : 'media_tax',
				'next_offset' => $chunk['done'] ? 0 : $chunk['next_offset'],
				'progress'    => $chunk['done'] ? 48 : ( 26 + ( $chunk['total'] > 0 ? (int) round( 20 * ( $chunk['next_offset'] / $chunk['total'] ) ) : 0 ) ),
			);
		}

		if ( 'products' === $phase ) {
			if ( empty( $features['products'] ) ) {
				return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'products', 'next_phase' => 'posts', 'next_offset' => 0, 'progress' => 58 );
			}
			$all      = $read_json( 'data/products.json' );
			$chunk    = SM_Exporter::slice_batch( $all, $offset, $batch_size );
			$remapper = new SM_URL_Remapper( isset( $manifest['source_site'] ) ? $manifest['source_site'] : '', site_url() );
			foreach ( (array) $state['media_urls'] as $ou => $nu ) {
				$remapper->register_media_url( $ou, $nu );
			}
			foreach ( (array) ( isset( $state['attachment_id_map'] ) ? $state['attachment_id_map'] : array() ) as $oaid => $naid ) {
				$remapper->register_attachment_id( $oaid, $naid );
			}
			$pending = isset( $state['pending_relations'] ) ? (array) $state['pending_relations'] : array();
			$ps      = $this->import_products( $chunk['items'], $remapper, $dry_run, $pending, $features );
			$state['stats']['products']['created']    += $ps['created'];
			$state['stats']['products']['updated']    += isset( $ps['updated'] ) ? (int) $ps['updated'] : 0;
			$state['stats']['products']['skipped']    += $ps['skipped'];
			$state['stats']['products']['variations'] += $ps['variations'];
			$state['pending_relations']                = $pending;

			if ( $chunk['done'] && ! $dry_run ) {
				$this->apply_pending_product_relations( $pending );
			}
			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array(
				'success'     => true,
				'job_id'      => $job_id,
				'phase'       => 'products',
				'processed'   => $chunk['next_offset'],
				'total'       => $chunk['total'],
				'next_phase'  => $chunk['done'] ? 'posts' : 'products',
				'next_offset' => $chunk['done'] ? 0 : $chunk['next_offset'],
				'progress'    => $chunk['done'] ? 58 : 50,
			);
		}

		if ( 'posts' === $phase ) {
			if ( empty( $features['posts'] ) ) {
				return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'posts', 'next_phase' => 'pages', 'next_offset' => 0, 'progress' => 64 );
			}
			$all_posts = $read_json( 'data/posts.json' );
			$chunk     = SM_Exporter::slice_batch( $all_posts, $offset, $batch_size );
			$remapper  = new SM_URL_Remapper( isset( $manifest['source_site'] ) ? $manifest['source_site'] : '', site_url() );
			foreach ( (array) $state['media_urls'] as $ou => $nu ) {
				$remapper->register_media_url( $ou, $nu );
			}
			foreach ( (array) ( isset( $state['attachment_id_map'] ) ? $state['attachment_id_map'] : array() ) as $oaid => $naid ) {
				$remapper->register_attachment_id( $oaid, $naid );
			}
			$pending_post_p = isset( $state['pending_post_parents'] ) ? (array) $state['pending_post_parents'] : array();
			$pst            = $this->import_posts( $chunk['items'], $remapper, function_exists( 'get_current_user_id' ) ? get_current_user_id() : 1, $dry_run, $features, $pending_post_p );
			$state['stats']['posts']['created'] += $pst['created'];
			$state['stats']['posts']['updated'] += isset( $pst['updated'] ) ? (int) $pst['updated'] : 0;
			$state['stats']['posts']['skipped'] += $pst['skipped'];
			$state['pending_post_parents']       = $pending_post_p;
			if ( $chunk['done'] && ! $dry_run ) {
				$this->apply_pending_post_parents( $pending_post_p );
			}
			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array(
				'success'     => true,
				'job_id'      => $job_id,
				'phase'       => 'posts',
				'processed'   => $chunk['next_offset'],
				'total'       => $chunk['total'],
				'next_phase'  => $chunk['done'] ? 'pages' : 'posts',
				'next_offset' => $chunk['done'] ? 0 : $chunk['next_offset'],
				'progress'    => $chunk['done'] ? 64 : 61,
			);
		}

		if ( 'pages' === $phase ) {
			if ( empty( $features['pages'] ) ) {
				return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'pages', 'next_phase' => 'custom_posts', 'next_offset' => 0, 'progress' => 68 );
			}
			$all_pages = self::sort_pages_hierarchically( $read_json( 'data/pages.json' ) );
			$chunk     = SM_Exporter::slice_batch( $all_pages, $offset, $batch_size );
			$remapper  = new SM_URL_Remapper( isset( $manifest['source_site'] ) ? $manifest['source_site'] : '', site_url() );
			foreach ( (array) $state['media_urls'] as $ou => $nu ) {
				$remapper->register_media_url( $ou, $nu );
			}
			foreach ( (array) ( isset( $state['attachment_id_map'] ) ? $state['attachment_id_map'] : array() ) as $oaid => $naid ) {
				$remapper->register_attachment_id( $oaid, $naid );
			}
			$pending_pp = isset( $state['pending_page_parents'] ) ? (array) $state['pending_page_parents'] : array();
			$pgs = $this->import_pages( $chunk['items'], $remapper, function_exists( 'get_current_user_id' ) ? get_current_user_id() : 1, $dry_run, $features, $pending_pp );
			$state['stats']['pages']['created'] += $pgs['created'];
			$state['stats']['pages']['updated'] += isset( $pgs['updated'] ) ? (int) $pgs['updated'] : 0;
			$state['stats']['pages']['skipped'] += $pgs['skipped'];
			$state['pending_page_parents']       = $pending_pp;
			if ( $chunk['done'] && ! $dry_run ) {
				$this->apply_pending_page_parents( $pending_pp );
			}
			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array(
				'success'     => true,
				'job_id'      => $job_id,
				'phase'       => 'pages',
				'processed'   => $chunk['next_offset'],
				'total'       => $chunk['total'],
				'next_phase'  => $chunk['done'] ? 'custom_posts' : 'pages',
				'next_offset' => $chunk['done'] ? 0 : $chunk['next_offset'],
				'progress'    => $chunk['done'] ? 68 : 66,
			);
		}

		if ( 'custom_posts' === $phase ) {
			if ( empty( $features['custom_post_types'] ) ) {
				return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'custom_posts', 'next_phase' => 'extras', 'next_offset' => 0, 'progress' => 72 );
			}
			$selected_cpts = array_key_exists( 'selected_cpts', $state ) ? $state['selected_cpts'] : null;
			$cpt_schema    = $read_json( 'data/cpt_schema.json' );
			$cpt_terms_all = $read_json( 'data/cpt_taxonomies.json' );
			$allowed_taxes = $this->ensure_cpt_registrations( $cpt_schema, $selected_cpts, $cpt_terms_all );
			$cpt_errors    = isset( $state['stats']['custom_posts']['errors'] ) ? (array) $state['stats']['custom_posts']['errors'] : array();
			$remapper      = new SM_URL_Remapper( isset( $manifest['source_site'] ) ? $manifest['source_site'] : '', site_url() );
			foreach ( (array) $state['media_urls'] as $ou => $nu ) {
				$remapper->register_media_url( $ou, $nu );
			}
			foreach ( (array) ( isset( $state['attachment_id_map'] ) ? $state['attachment_id_map'] : array() ) as $oaid => $naid ) {
				$remapper->register_attachment_id( $oaid, $naid );
			}
			if ( 0 === $offset ) {
				if ( ! $dry_run ) {
					$this->persist_imported_cpt_schema( $cpt_schema, $selected_cpts );
				}
				$state['imported_cpt_taxonomies']        = $allowed_taxes;
				$state['stats']['custom_posts']['terms'] = $this->import_cpt_taxonomies( $cpt_terms_all, $allowed_taxes, $remapper, $dry_run, $features, $cpt_errors );
			}
			$all_cpts        = $read_json( 'data/custom_posts.json' );
			$chunk           = SM_Exporter::slice_batch( $all_cpts, $offset, $batch_size );
			$pending_parents = isset( $state['pending_cpt_parents'] ) ? (array) $state['pending_cpt_parents'] : array();
			$cst = $this->import_custom_posts( $chunk['items'], $selected_cpts, $remapper, function_exists( 'get_current_user_id' ) ? get_current_user_id() : 1, $dry_run, $features, $pending_parents, $cpt_errors );
			$state['stats']['custom_posts']['created'] += $cst['created'];
			$state['stats']['custom_posts']['updated'] += isset( $cst['updated'] ) ? (int) $cst['updated'] : 0;
			$state['stats']['custom_posts']['skipped'] += $cst['skipped'];
			$state['stats']['custom_posts']['errors']   = $cpt_errors;
			$state['pending_cpt_parents']               = $pending_parents;
			if ( $chunk['done'] && ! $dry_run ) {
				$this->apply_pending_cpt_parents( $pending_parents );
			}
			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array(
				'success'     => true,
				'job_id'      => $job_id,
				'phase'       => 'custom_posts',
				'processed'   => $chunk['next_offset'],
				'total'       => $chunk['total'],
				'next_phase'  => $chunk['done'] ? 'extras' : 'custom_posts',
				'next_offset' => $chunk['done'] ? 0 : $chunk['next_offset'],
				'progress'    => $chunk['done'] ? 72 : 69,
			);
		}

		if ( 'extras' === $phase ) {
			$remapper = new SM_URL_Remapper( isset( $manifest['source_site'] ) ? $manifest['source_site'] : '', site_url() );
			foreach ( (array) $state['media_urls'] as $ou => $nu ) {
				$remapper->register_media_url( $ou, $nu );
			}
			if ( ! empty( $features['reviews'] ) ) {
				$rev_skip = 0;
				$state['stats']['reviews']         = $this->import_reviews( $read_json( 'data/reviews.json' ), $dry_run, $rev_skip );
				$state['stats']['reviews_skipped'] = $rev_skip;
			}
			if ( ! empty( $features['post_comments'] ) ) {
				$pc_skip = 0;
				$state['stats']['post_comments']         = $this->import_post_comments( $read_json( 'data/post_comments.json' ), $dry_run, $pc_skip );
				$state['stats']['post_comments_skipped'] = $pc_skip;
			}
			if ( ! empty( $features['coupons'] ) ) {
				$cp_skip = 0;
				$state['stats']['coupons']         = $this->import_coupons( $read_json( 'data/coupons.json' ), $dry_run, $cp_skip );
				$state['stats']['coupons_skipped'] = $cp_skip;
			}
			if ( ! empty( $features['nav_menus'] ) ) {
				$nm_skip = 0;
				$state['stats']['nav_menus']         = $this->import_nav_menus( $read_json( 'data/nav_menus.json' ), $remapper, $dry_run, $features, $nm_skip );
				$state['stats']['nav_menus_skipped'] = $nm_skip;
			}
			if ( ! empty( $features['site_settings'] ) ) {
				$state['stats']['site_settings'] = $this->import_site_settings( $read_json( 'data/site_settings.json' ), $dry_run );
			}
			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'extras', 'next_phase' => 'orders', 'next_offset' => 0, 'progress' => 78 );
		}

		if ( 'orders' === $phase ) {
			if ( empty( $features['orders'] ) ) {
				return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'orders', 'next_phase' => 'finalize', 'next_offset' => 0, 'progress' => 92 );
			}
			$all   = $read_json( 'data/orders.json' );
			$chunk = SM_Exporter::slice_batch( $all, $offset, $batch_size );
			$os    = $this->import_orders( $chunk['items'], $dry_run, $extra_ord_meta, $features );
			$state['stats']['orders']['created'] += $os['created'];
			$state['stats']['orders']['skipped'] += $os['skipped'];
			$state['stats']['orders']['notes']   += $os['notes'];
			$state['stats']['orders']['refunds'] += $os['refunds'];
			if ( ! $save_runtime() ) {
				return array( 'success' => false, 'error' => 'خطا در ذخیره وضعیت موقت درون‌ریزی روی دیسک.' );
			}
			return array(
				'success'     => true,
				'job_id'      => $job_id,
				'phase'       => 'orders',
				'processed'   => $chunk['next_offset'],
				'total'       => $chunk['total'],
				'next_phase'  => $chunk['done'] ? 'finalize' : 'orders',
				'next_offset' => $chunk['done'] ? 0 : $chunk['next_offset'],
				'progress'    => $chunk['done'] ? 92 : 85,
			);
		}

		if ( ! $dry_run && ! empty( $features['sync_wc_stats'] ) ) {
			$this->recalculate_woocommerce_stats( isset( $state['imported_cpt_taxonomies'] ) ? (array) $state['imported_cpt_taxonomies'] : array() );
		}

		// Resolve deferred 301 redirects AFTER parents, taxonomies, site_settings, and rewrite flush.
		if ( $this->redirects instanceof SM_Redirects && ! empty( $this->pending_redirects ) && is_array( $this->pending_redirects ) ) {
			$deferred = $this->pending_redirects;
			$this->pending_redirects = null;
			foreach ( $deferred as $pr ) {
				if ( is_array( $pr ) && ! empty( $pr['old_path'] ) && ! empty( $pr['post_id'] ) ) {
					$this->track_post_redirect( (string) $pr['old_path'], (int) $pr['post_id'], isset( $pr['entity_type'] ) ? (string) $pr['entity_type'] : 'post' );
				}
			}
		}

		$st               = isset( $state['stats'] ) ? $state['stats'] : array();
		$user_audit       = array( 'status' => 'SKIPPED', 'errors' => array() );
		$relational_audit = array( 'status' => 'SKIPPED', 'errors' => array() );
		$summary_audit    = array( 'status' => 'SKIPPED', 'mismatches' => array() );
		$integrity_audit  = array( 'status' => 'SKIPPED', 'checked_posts' => 0, 'broken_thumb_count' => 0, 'leftover_url_count' => 0 );
		$integrity_score  = 100;

		if ( ! empty( $features['audit_verification'] ) ) {
			$verifier    = new SM_Verifier();
			$users_data  = $read_json( 'data/users.json' );
			$orders_data = $read_json( 'data/orders.json' );
			if ( $this->anonymize_pii ) {
				$users_data = array_map( array( 'SM_Crypto', 'anonymize_user_record' ), (array) $users_data );
			}
			$user_audit  = $dry_run
				? array( 'status' => 'DRY_RUN', 'verified_count' => (int) $st['users']['created'] + ( isset( $st['users']['updated'] ) ? (int) $st['users']['updated'] : 0 ) + (int) $st['users']['skipped'], 'errors' => array() )
				: $verifier->verify_imported_users( $users_data, $allowed_roles, array( 'users_enabled' => ! empty( $features['users'] ) ) );

			$collision_set = array_flip( array_map( 'intval', isset( $state['admin_collision_user_ids'] ) ? (array) $state['admin_collision_user_ids'] : array() ) );
			$eligible_cids = array();
			foreach ( (array) $users_data as $ud ) {
				$u_oid = ! empty( $ud['old_id'] ) ? (int) $ud['old_id'] : 0;
				if ( $u_oid > 0 && ! isset( $collision_set[ $u_oid ] ) && SM_Security::is_user_eligible_for_migration( $ud, $allowed_roles ) ) {
					$eligible_cids[] = $u_oid;
				}
			}

			$relational_audit = $dry_run
				? array( 'status' => 'DRY_RUN', 'errors' => array() )
				: ( ! empty( $features['orders'] ) ? $verifier->verify_relational_integrity(
					$orders_data,
					$this->mapper,
					array(
						'users_enabled'         => ! empty( $features['users'] ),
						'guest_orders_enabled'  => ! empty( $features['guest_orders'] ),
						'eligible_customer_ids' => $eligible_cids,
					)
				) : array( 'status' => 'SKIPPED', 'errors' => array() ) );

			$expected_counts = isset( $manifest['counts'] ) && is_array( $manifest['counts'] ) ? $manifest['counts'] : array();
			if ( array_key_exists( 'selected_cpts', $state ) && is_array( $state['selected_cpts'] ) ) {
				$sel_set  = array_flip( $state['selected_cpts'] );
				$sel_cnt  = 0;
				foreach ( $read_json( 'data/custom_posts.json' ) as $cp_row ) {
					$cp_pt = isset( $cp_row['post_type'] ) ? sanitize_key( (string) $cp_row['post_type'] ) : '';
					if ( isset( $sel_set[ $cp_pt ] ) ) {
						$sel_cnt++;
					}
				}
				$expected_counts['custom_posts'] = $sel_cnt;
			}

			$summary_audit = $verifier->verify_import_summary(
				$expected_counts,
				array(
					'users'         => (int) $st['users']['created'] + ( isset( $st['users']['updated'] ) ? (int) $st['users']['updated'] : 0 ) + (int) $st['users']['skipped'] + ( isset( $st['users']['blocked'] ) ? (int) $st['users']['blocked'] : 0 ) + ( isset( $st['users']['admin_collisions'] ) ? (int) $st['users']['admin_collisions'] : 0 ),
					'products'      => (int) $st['products']['created'] + ( isset( $st['products']['updated'] ) ? (int) $st['products']['updated'] : 0 ) + (int) $st['products']['skipped'],
					'posts'         => (int) $st['posts']['created'] + ( isset( $st['posts']['updated'] ) ? (int) $st['posts']['updated'] : 0 ) + (int) $st['posts']['skipped'],
					'pages'         => isset( $st['pages'] ) ? (int) $st['pages']['created'] + ( isset( $st['pages']['updated'] ) ? (int) $st['pages']['updated'] : 0 ) + (int) $st['pages']['skipped'] : 0,
					'custom_posts'  => isset( $st['custom_posts'] ) ? (int) $st['custom_posts']['created'] + ( isset( $st['custom_posts']['updated'] ) ? (int) $st['custom_posts']['updated'] : 0 ) + (int) $st['custom_posts']['skipped'] : 0,
					'orders'        => (int) $st['orders']['created'] + (int) $st['orders']['skipped'],
					'media'         => (int) $st['media'],
					'reviews'       => ( isset( $st['reviews'] ) ? (int) $st['reviews'] : 0 ) + ( isset( $st['reviews_skipped'] ) ? (int) $st['reviews_skipped'] : 0 ),
					'coupons'       => ( isset( $st['coupons'] ) ? (int) $st['coupons'] : 0 ) + ( isset( $st['coupons_skipped'] ) ? (int) $st['coupons_skipped'] : 0 ),
					'post_comments' => ( isset( $st['post_comments'] ) ? (int) $st['post_comments'] : 0 ) + ( isset( $st['post_comments_skipped'] ) ? (int) $st['post_comments_skipped'] : 0 ),
					'nav_menus'     => ( isset( $st['nav_menus']['menus'] ) ? (int) $st['nav_menus']['menus'] : 0 ) + ( isset( $st['nav_menus_skipped'] ) ? (int) $st['nav_menus_skipped'] : 0 ),
				),
				$features
			);

			if ( ! $dry_run ) {
				$imported_post_ids = array_merge(
					isset( $this->journal['entities']['products'] ) ? (array) $this->journal['entities']['products'] : array(),
					isset( $this->journal['entities']['posts'] ) ? (array) $this->journal['entities']['posts'] : array(),
					isset( $this->journal['entities']['pages'] ) ? (array) $this->journal['entities']['pages'] : array(),
					isset( $this->journal['entities']['custom_posts'] ) ? (array) $this->journal['entities']['custom_posts'] : array()
				);
				$integrity_audit = $verifier->verify_media_and_link_integrity(
					isset( $manifest['source_site'] ) ? (string) $manifest['source_site'] : '',
					$imported_post_ids,
					! empty( $features['remap_urls'] )
				);
			}
			$integrity_score = SM_Verifier::compute_integrity_score( $user_audit, $relational_audit, $summary_audit, $integrity_audit );
		}

		$saved_journal_id = '';
		$redirect_rules   = ( $this->redirects instanceof SM_Redirects ) ? $this->redirects->get_rules() : array();
		$dur              = ! empty( $state['started_at'] ) ? round( microtime( true ) - (float) $state['started_at'], 2 ) : 0;

		if ( ! $dry_run && is_array( $this->journal ) ) {
			$total_tracked = 0;
			foreach ( (array) $this->journal['entities'] as $blist ) {
				$total_tracked += is_array( $blist ) ? count( $blist ) : 0;
			}
			if ( $total_tracked > 0 ) {
				if ( SM_Rollback::save_journal( $this->journal ) ) {
					$saved_journal_id = (string) $this->journal['journal_id'];
				} else {
					$this->logger->warning( 'Rollback journal could not be saved', array( 'journal_id' => (string) $this->journal['journal_id'] ) );
				}
			}
		}

		SM_Rollback::record_history( array(
			'id'              => $job_id . ( $dry_run ? '_dry' : '' ),
			'type'            => $dry_run ? 'dry_run' : 'import',
			'status'          => ( $integrity_score < 85 ) ? 'warning' : 'success',
			'duration_sec'    => $dur,
			'source_site'     => isset( $manifest['source_site'] ) ? (string) $manifest['source_site'] : '',
			'integrity_score' => $integrity_score,
			'summary'         => sprintf(
				'%s (%s): %d کاربر، %d محصول، %d نوشته، %d برگه، %d سفارش، %d رسانه — امتیاز یکپارچگی %d%%',
				$dry_run ? 'شبیه‌سازی Dry-Run' : 'درون‌ریزی واقعی',
				$this->conflict_policy,
				(int) $st['users']['created'],
				(int) $st['products']['created'],
				(int) $st['posts']['created'],
				isset( $st['pages']['created'] ) ? (int) $st['pages']['created'] : 0,
				(int) $st['orders']['created'],
				(int) $st['media'],
				$integrity_score
			),
			'counts'          => $st,
			'journal_id'      => $saved_journal_id,
			'redirect_count'  => count( $redirect_rules ),
			'redirects'       => $redirect_rules,
		) );

		if ( ! $dry_run ) {
			SM_Scheduler::send_notification(
				'import',
				'درون‌ریزی تمیز Site Mover تکمیل شد',
				sprintf( 'درون‌ریزی از %s با امتیاز یکپارچگی %d%% در %s ثانیه پایان یافت.', isset( $manifest['source_site'] ) ? $manifest['source_site'] : '-', $integrity_score, $dur ),
				array( 'integrity_score' => $integrity_score, 'journal_id' => $saved_journal_id )
			);
		}

		if ( $dry_run ) {
			foreach ( array( 'import-state.json', 'mapper-state.json', 'rollback-journal.json', 'redirects.json' ) as $stf ) {
				if ( file_exists( $workspace . '/' . $stf ) ) {
					@unlink( $workspace . '/' . $stf );
				}
			}
		} else {
			SM_Security::cleanup_directory( $workspace );
		}

		return array(
			'success'           => true,
			'done'              => true,
			'phase'             => 'finalize',
			'progress'          => 100,
			'job_id'            => $job_id,
			'journal_id'        => $saved_journal_id,
			'dry_run'           => $dry_run,
			'conflict_policy'   => $this->conflict_policy,
			'selected_features' => $features,
			'stats'             => $st,
			'user_audit'        => $user_audit,
			'relational_audit'  => $relational_audit,
			'summary_audit'     => $summary_audit,
			'integrity_audit'   => $integrity_audit,
			'integrity_score'   => $integrity_score,
			'redirect_count'    => count( $redirect_rules ),
			'redirects'         => $redirect_rules,
		);
	}

	public function run_zip_import( $zip_file_path, $options = array() ) {
		$res = $this->run_import_phase( '', 'extract', $options, $zip_file_path );
		if ( empty( $res['success'] ) ) {
			return $res;
		}
		$jid   = $res['job_id'];
		$phase = $res['next_phase'];
		$off   = 0;
		while ( $phase ) {
			$opts           = $options;
			$opts['offset'] = $off;
			$res            = $this->run_import_phase( $jid, $phase, $opts );
			if ( empty( $res['success'] ) || ! empty( $res['done'] ) ) {
				return $res;
			}
			$phase = isset( $res['next_phase'] ) ? $res['next_phase'] : '';
			$off   = isset( $res['next_offset'] ) ? (int) $res['next_offset'] : 0;
		}
		return $res;
	}
}
