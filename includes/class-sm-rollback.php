<?php
/**
 * Safe Migration History & 1-Click Import Rollback Journal Engine (v7.0.0).
 * Tracks every Export, Dry-Run, Import, Scheduled Backup, and Rollback run,
 * and stores exact newly-created entity IDs per real import so admins can safely undo an import
 * without touching pre-existing site content.
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Rollback {

	const OPTION_HISTORY        = 'sm_migration_history';
	const OPTION_JOURNALS       = 'sm_import_journals';
	const OPTION_JOURNAL_PREFIX = 'sm_import_journal_';
	const MAX_HISTORY           = 50;
	const MAX_JOURNALS          = 15;

	/**
	 * Append a run entry to the persistent Migration History log.
	 */
	public static function record_history( $entry ) {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) ) {
			return;
		}
		$history = get_option( self::OPTION_HISTORY, array() );
		if ( ! is_array( $history ) ) {
			$history = array();
		}
		$actor = 'system';
		if ( function_exists( 'wp_get_current_user' ) ) {
			$u = wp_get_current_user();
			if ( is_object( $u ) && ! empty( $u->user_login ) ) {
				$actor = (string) $u->user_login;
			}
		}
		if ( 'system' === $actor && defined( 'WP_CLI' ) && WP_CLI ) {
			$actor = 'wp-cli';
		}

		$record = array(
			'id'              => isset( $entry['id'] ) && '' !== (string) $entry['id'] ? sanitize_key( (string) $entry['id'] ) : ( 'run_' . gmdate( 'Ymd_His' ) . '_' . substr( md5( uniqid( '', true ) ), 0, 6 ) ),
			'type'            => isset( $entry['type'] ) ? sanitize_key( (string) $entry['type'] ) : 'import', // export | import | dry_run | scheduled_export | rollback
			'status'          => isset( $entry['status'] ) ? sanitize_key( (string) $entry['status'] ) : 'success', // success | warning | error | rolled_back
			'actor'           => $actor,
			'time'            => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'duration_sec'    => isset( $entry['duration_sec'] ) ? round( (float) $entry['duration_sec'], 2 ) : 0,
			'source_site'     => isset( $entry['source_site'] ) ? (string) $entry['source_site'] : '',
			'integrity_score' => isset( $entry['integrity_score'] ) ? (int) $entry['integrity_score'] : null,
			'summary'         => isset( $entry['summary'] ) ? (string) $entry['summary'] : '',
			'counts'          => isset( $entry['counts'] ) && is_array( $entry['counts'] ) ? $entry['counts'] : array(),
			'journal_id'      => isset( $entry['journal_id'] ) ? sanitize_key( (string) $entry['journal_id'] ) : '',
			'redirect_count'  => isset( $entry['redirect_count'] ) ? (int) $entry['redirect_count'] : 0,
			'redirects'       => isset( $entry['redirects'] ) && is_array( $entry['redirects'] ) ? array_slice( $entry['redirects'], 0, 2000 ) : array(),
		);

		array_unshift( $history, $record );
		$history = array_slice( $history, 0, self::MAX_HISTORY );
		update_option( self::OPTION_HISTORY, $history, false );
		return $record;
	}

	public static function get_history( $limit = 50 ) {
		$history = function_exists( 'get_option' ) ? get_option( self::OPTION_HISTORY, array() ) : array();
		if ( ! is_array( $history ) ) {
			return array();
		}
		return array_slice( $history, 0, max( 1, (int) $limit ) );
	}

	public static function clear_history() {
		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_HISTORY, array(), false );
		}
	}

	/**
	 * Initialize an empty rollback journal structure.
	 */
	public static function empty_journal( $job_id, $source_site = '' ) {
		return array(
			'journal_id'   => sanitize_key( (string) $job_id ),
			'created_at'   => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'source_site'  => (string) $source_site,
			'rolled_back'  => false,
			'rolled_at'    => '',
			'entities'     => array(
				'users'       => array(),
				'media'       => array(),
				'terms'       => array(), // each item: array('term_id' => int, 'taxonomy' => string)
				'products'    => array(),
				'variations'  => array(),
				'posts'       => array(),
				'pages'       => array(),
				'custom_posts'=> array(),
				'coupons'     => array(),
				'nav_menus'   => array(),
				'menu_items'  => array(),
				'comments'    => array(),
				'orders'      => array(),
				'wallet_tx'   => array(),
			),
		);
	}

	/**
	 * Persist a rollback journal so the user can undo the import later.
	 * Stores heavy entity ID lists in per-journal options to avoid bloating OPTION_JOURNALS.
	 */
	public static function save_journal( $journal ) {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) || ! is_array( $journal ) || empty( $journal['journal_id'] ) ) {
			return false;
		}
		$all = get_option( self::OPTION_JOURNALS, array() );
		if ( ! is_array( $all ) ) {
			$all = array();
		}
		$jid      = sanitize_key( (string) $journal['journal_id'] );
		$entities = isset( $journal['entities'] ) && is_array( $journal['entities'] ) ? $journal['entities'] : array();
		$counts   = array();
		$total    = 0;
		foreach ( $entities as $k => $list ) {
			$c            = is_array( $list ) ? count( $list ) : 0;
			$counts[ $k ] = $c;
			$total       += $c;
		}
		$ent_key  = self::OPTION_JOURNAL_PREFIX . $jid;
		$ent_ok   = (bool) update_option( $ent_key, $entities, false ) || ( get_option( $ent_key, null ) === $entities );
		if ( ! $ent_ok ) {
			return false;
		}
		$summary_entry = array(
			'journal_id'  => $jid,
			'created_at'  => isset( $journal['created_at'] ) ? (string) $journal['created_at'] : gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'source_site' => isset( $journal['source_site'] ) ? (string) $journal['source_site'] : '',
			'rolled_back' => ! empty( $journal['rolled_back'] ),
			'rolled_at'   => isset( $journal['rolled_at'] ) ? (string) $journal['rolled_at'] : '',
			'total_items' => $total,
			'counts'      => $counts,
			'split'       => true,
		);
		$prev_keys   = array_keys( $all );
		$all[ $jid ] = $summary_entry;
		if ( count( $all ) > self::MAX_JOURNALS ) {
			$all = array_slice( $all, -self::MAX_JOURNALS, self::MAX_JOURNALS, true );
		}
		$kept_keys = array_keys( $all );
		$evicted   = array_diff( $prev_keys, $kept_keys );
		$idx_ok    = (bool) update_option( self::OPTION_JOURNALS, $all, false ) || ( get_option( self::OPTION_JOURNALS, null ) === $all );
		if ( $idx_ok && function_exists( 'delete_option' ) ) {
			foreach ( $evicted as $ejid ) {
				delete_option( self::OPTION_JOURNAL_PREFIX . sanitize_key( (string) $ejid ) );
			}
		}
		return $idx_ok;
	}

	public static function get_journal( $journal_id ) {
		$all = function_exists( 'get_option' ) ? get_option( self::OPTION_JOURNALS, array() ) : array();
		$jid = sanitize_key( (string) $journal_id );
		if ( ! is_array( $all ) || ! isset( $all[ $jid ] ) || ! is_array( $all[ $jid ] ) ) {
			return null;
		}
		$journal = $all[ $jid ];
		if ( ! empty( $journal['split'] ) || ! isset( $journal['entities'] ) ) {
			$split_ent = get_option( self::OPTION_JOURNAL_PREFIX . $jid, null );
			if ( is_array( $split_ent ) ) {
				$journal['entities'] = $split_ent;
			} elseif ( ! isset( $journal['entities'] ) ) {
				$journal['entities'] = array();
			}
		}
		return $journal;
	}

	public static function list_journals() {
		$all = function_exists( 'get_option' ) ? get_option( self::OPTION_JOURNALS, array() ) : array();
		if ( ! is_array( $all ) ) {
			return array();
		}
		$out = array();
		foreach ( array_reverse( $all, true ) as $jid => $j ) {
			if ( isset( $j['counts'], $j['total_items'] ) && ! isset( $j['entities'] ) ) {
				$counts = is_array( $j['counts'] ) ? $j['counts'] : array();
				$total  = (int) $j['total_items'];
			} else {
				$ent    = isset( $j['entities'] ) && is_array( $j['entities'] ) ? $j['entities'] : array();
				$counts = array();
				$total  = 0;
				foreach ( $ent as $k => $list ) {
					$c            = is_array( $list ) ? count( $list ) : 0;
					$counts[ $k ] = $c;
					$total       += $c;
				}
			}
			$out[] = array(
				'journal_id'  => $jid,
				'created_at'  => isset( $j['created_at'] ) ? (string) $j['created_at'] : '',
				'source_site' => isset( $j['source_site'] ) ? (string) $j['source_site'] : '',
				'rolled_back' => ! empty( $j['rolled_back'] ),
				'rolled_at'   => isset( $j['rolled_at'] ) ? (string) $j['rolled_at'] : '',
				'total_items' => $total,
				'counts'      => $counts,
			);
		}
		return $out;
	}

	/**
	 * Safely undo ONLY the newly created entities recorded in a specific import journal.
	 * Never deletes administrators or entities that pre-existed before the import.
	 */
	public static function execute_rollback( $journal_id, $dry_run = false ) {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 );
		}
		$journal = self::get_journal( $journal_id );
		if ( ! $journal ) {
			return array( 'success' => false, 'message' => 'ژورنال بازگردانی با این شناسه یافت نشد.' );
		}
		if ( ! empty( $journal['rolled_back'] ) ) {
			return array( 'success' => false, 'message' => 'این عملیات درون‌ریزی قبلاً بازگردانی (Rollback) شده است.' );
		}

		$ent     = isset( $journal['entities'] ) && is_array( $journal['entities'] ) ? $journal['entities'] : array();
		$removed = array(
			'orders'       => 0,
			'comments'     => 0,
			'menu_items'   => 0,
			'nav_menus'    => 0,
			'coupons'      => 0,
			'variations'   => 0,
			'products'     => 0,
			'posts'        => 0,
			'pages'        => 0,
			'custom_posts' => 0,
			'terms'        => 0,
			'media'        => 0,
			'users'        => 0,
			'wallet_tx'    => 0,
		);

		$touched_customers = array();

		// 1. Orders (HPOS & Legacy safe via wc_get_order; never call wp_delete_post on non-order post IDs)
		foreach ( (array) ( isset( $ent['orders'] ) ? $ent['orders'] : array() ) as $oid ) {
			$oid = (int) $oid;
			if ( $oid <= 0 ) {
				continue;
			}
			if ( $dry_run ) {
				$removed['orders']++;
				continue;
			}
			if ( function_exists( 'wc_get_order' ) ) {
				$ord = wc_get_order( $oid );
				if ( is_object( $ord ) && method_exists( $ord, 'delete' ) ) {
					if ( method_exists( $ord, 'get_customer_id' ) ) {
						$ocid = (int) $ord->get_customer_id();
						if ( $ocid > 0 ) {
							$touched_customers[ $ocid ] = true;
						}
					}
					if ( method_exists( $ord, 'get_refunds' ) ) {
						foreach ( (array) $ord->get_refunds() as $ref ) {
							if ( is_object( $ref ) && method_exists( $ref, 'delete' ) ) {
								$ref->delete( true );
							}
						}
					}
					if ( $ord->delete( true ) ) {
						$removed['orders']++;
					}
					continue;
				}
			}
			if ( function_exists( 'wp_delete_post' ) && function_exists( 'get_post_type' ) && 'shop_order' === get_post_type( $oid ) && wp_delete_post( $oid, true ) ) {
				$removed['orders']++;
			}
		}
		if ( ! $dry_run && ! empty( $touched_customers ) && function_exists( 'delete_user_meta' ) ) {
			foreach ( array_keys( $touched_customers ) as $ocid ) {
				delete_user_meta( $ocid, '_order_count' );
				delete_user_meta( $ocid, '_money_spent' );
			}
		}

		// 1b. Wallet transactions
		$wallet_tx_list = (array) ( isset( $ent['wallet_tx'] ) ? $ent['wallet_tx'] : array() );
		if ( ! empty( $wallet_tx_list ) ) {
			global $wpdb;
			$has_wt = false;
			$wtbl   = '';
			if ( ! $dry_run && isset( $wpdb ) && method_exists( $wpdb, 'get_var' ) && method_exists( $wpdb, 'query' ) ) {
				$wtbl   = $wpdb->prefix . 'woo_wallet_transactions';
				$wlike  = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( $wtbl ) : $wtbl;
				$has_wt = ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wlike ) ) === $wtbl );
			}
			foreach ( $wallet_tx_list as $tx_id ) {
				$tx_id = (int) $tx_id;
				if ( $tx_id <= 0 ) {
					continue;
				}
				if ( $dry_run ) {
					$removed['wallet_tx']++;
					continue;
				}
				if ( $has_wt ) {
					$safe_wtbl = esc_sql( $wtbl );
					$del       = $wpdb->query( $wpdb->prepare( "DELETE FROM `{$safe_wtbl}` WHERE transaction_id = %d", $tx_id ) );
					if ( $del && $del > 0 ) {
						$removed['wallet_tx']++;
					}
				}
			}
		}

		// 2. Comments / Reviews
		foreach ( (array) ( isset( $ent['comments'] ) ? $ent['comments'] : array() ) as $cid ) {
			$cid = (int) $cid;
			if ( $cid <= 0 ) {
				continue;
			}
			if ( $dry_run ) {
				$removed['comments']++;
				continue;
			}
			if ( function_exists( 'wp_delete_comment' ) && wp_delete_comment( $cid, true ) ) {
				$removed['comments']++;
			}
		}

		// 3. Menu items, Coupons, Variations, Products, Posts, Pages, CPTs
		foreach ( array( 'menu_items', 'coupons', 'variations', 'products', 'posts', 'pages', 'custom_posts' ) as $bucket ) {
			foreach ( (array) ( isset( $ent[ $bucket ] ) ? $ent[ $bucket ] : array() ) as $pid ) {
				$pid = (int) $pid;
				if ( $pid <= 0 ) {
					continue;
				}
				if ( $dry_run ) {
					$removed[ $bucket ]++;
					continue;
				}
				if ( function_exists( 'wp_delete_post' ) && wp_delete_post( $pid, true ) ) {
					$removed[ $bucket ]++;
				}
			}
		}

		// 4. Nav Menus
		foreach ( (array) ( isset( $ent['nav_menus'] ) ? $ent['nav_menus'] : array() ) as $mid ) {
			$mid = (int) $mid;
			if ( $mid <= 0 ) {
				continue;
			}
			if ( $dry_run ) {
				$removed['nav_menus']++;
				continue;
			}
			if ( function_exists( 'wp_delete_nav_menu' ) ) {
				if ( true === wp_delete_nav_menu( $mid ) ) {
					$removed['nav_menus']++;
				}
			} elseif ( function_exists( 'wp_delete_term' ) ) {
				if ( true === wp_delete_term( $mid, 'nav_menu' ) ) {
					$removed['nav_menus']++;
				}
			}
		}

		// 5. Taxonomy Terms (reverse order so children delete before parents)
		$terms_list = array_reverse( (array) ( isset( $ent['terms'] ) ? $ent['terms'] : array() ) );
		foreach ( $terms_list as $tinfo ) {
			$tid = is_array( $tinfo ) && ! empty( $tinfo['term_id'] ) ? (int) $tinfo['term_id'] : 0;
			$tax = is_array( $tinfo ) && ! empty( $tinfo['taxonomy'] ) ? sanitize_key( (string) $tinfo['taxonomy'] ) : '';
			if ( $tid <= 0 || '' === $tax ) {
				continue;
			}
			if ( $dry_run ) {
				$removed['terms']++;
				continue;
			}
			if ( function_exists( 'wp_delete_term' ) && true === wp_delete_term( $tid, $tax ) ) {
				$removed['terms']++;
			}
		}

		// 6. Media attachments
		foreach ( (array) ( isset( $ent['media'] ) ? $ent['media'] : array() ) as $aid ) {
			$aid = (int) $aid;
			if ( $aid <= 0 ) {
				continue;
			}
			if ( $dry_run ) {
				$removed['media']++;
				continue;
			}
			if ( function_exists( 'wp_delete_attachment' ) ) {
				if ( wp_delete_attachment( $aid, true ) ) {
					$removed['media']++;
				}
			} elseif ( function_exists( 'wp_delete_post' ) && ( ! function_exists( 'get_post_type' ) || 'attachment' === get_post_type( $aid ) ) && wp_delete_post( $aid, true ) ) {
				$removed['media']++;
			}
		}

		// 7. Non-admin Users ONLY (strict role/capability/current-user/Multisite guard)
		$users_list = (array) ( isset( $ent['users'] ) ? $ent['users'] : array() );
		$is_ms      = function_exists( 'is_multisite' ) && is_multisite();
		if ( ! $dry_run && ! empty( $users_list ) && defined( 'ABSPATH' ) ) {
			if ( ! function_exists( 'wp_delete_user' ) ) {
				$user_inc = ABSPATH . 'wp-admin/includes/user.php';
				if ( file_exists( $user_inc ) ) {
					require_once $user_inc;
				}
			}
			if ( $is_ms && ! function_exists( 'wpmu_delete_user' ) ) {
				$ms_inc = ABSPATH . 'wp-admin/includes/ms.php';
				if ( file_exists( $ms_inc ) ) {
					require_once $ms_inc;
				}
			}
		}
		$current_uid = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		$reassign_id = $current_uid > 0 ? $current_uid : 0;
		if ( ! $dry_run && ! $is_ms && $reassign_id <= 0 && ! empty( $users_list ) && function_exists( 'get_users' ) ) {
			$admins = get_users( array(
				'role'   => 'administrator',
				'number' => 1,
				'fields' => 'ID',
			) );
			if ( ! empty( $admins ) ) {
				$reassign_id = is_object( $admins[0] ) ? (int) $admins[0]->ID : (int) $admins[0];
			}
		}
		foreach ( $users_list as $uid ) {
			$uid = (int) $uid;
			if ( $uid <= 0 ) {
				continue;
			}
			if ( $current_uid > 0 && $uid === $current_uid ) {
				continue;
			}
			$lookup_exists = function_exists( 'get_userdata' ) || function_exists( 'get_user_by' );
			$uobj          = function_exists( 'get_userdata' ) ? get_userdata( $uid ) : ( function_exists( 'get_user_by' ) ? get_user_by( 'id', $uid ) : null );
			if ( $lookup_exists && ! $uobj ) {
				continue;
			}
			if ( $uobj ) {
				$uroles = isset( $uobj->roles ) ? (array) $uobj->roles : array();
				if ( ! empty( array_intersect( $uroles, SM_Security::FORBIDDEN_DEFAULT_ROLES ) ) ) {
					continue;
				}
				if ( function_exists( 'user_can' ) && user_can( $uid, 'manage_options' ) ) {
					continue;
				}
				if ( $is_ms && function_exists( 'is_super_admin' ) && is_super_admin( $uid ) ) {
					continue;
				}
			}
			if ( $dry_run ) {
				$removed['users']++;
				continue;
			}
			if ( $is_ms ) {
				$blogs = function_exists( 'get_blogs_of_user' ) ? get_blogs_of_user( $uid ) : array();
				if ( is_array( $blogs ) && count( $blogs ) > 1 && function_exists( 'remove_user_from_blog' ) && function_exists( 'get_current_blog_id' ) ) {
					if ( true === remove_user_from_blog( $uid, get_current_blog_id() ) ) {
						$removed['users']++;
					}
				} elseif ( function_exists( 'wpmu_delete_user' ) && wpmu_delete_user( $uid ) ) {
					$removed['users']++;
				} elseif ( function_exists( 'remove_user_from_blog' ) && function_exists( 'get_current_blog_id' ) && true === remove_user_from_blog( $uid, get_current_blog_id() ) ) {
					$removed['users']++;
				}
			} elseif ( function_exists( 'wp_delete_user' ) ) {
				$safe_reassign = ( $reassign_id > 0 && $reassign_id !== $uid ) ? $reassign_id : null;
				if ( wp_delete_user( $uid, $safe_reassign ) ) {
					$removed['users']++;
				}
			}
		}

		$total_removed = array_sum( $removed );
		if ( ! $dry_run ) {
			$journal['rolled_back'] = true;
			$journal['rolled_at']   = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
			self::save_journal( $journal );

			// Update matching history record status
			if ( function_exists( 'get_option' ) && function_exists( 'update_option' ) ) {
				$history = get_option( self::OPTION_HISTORY, array() );
				if ( is_array( $history ) ) {
					foreach ( $history as &$h ) {
						if ( isset( $h['journal_id'] ) && $h['journal_id'] === $journal['journal_id'] ) {
							$h['status'] = 'rolled_back';
						}
					}
					unset( $h );
					update_option( self::OPTION_HISTORY, $history, false );
				}
			}

			self::record_history( array(
				'type'    => 'rollback',
				'status'  => 'success',
				'summary' => sprintf( 'بازگردانی امن ژورنال %s انجام شد (%d رکورد حذف شد).', $journal['journal_id'], $total_removed ),
				'counts'  => $removed,
			) );
		}

		return array(
			'success'       => true,
			'dry_run'       => (bool) $dry_run,
			'journal_id'    => $journal['journal_id'],
			'removed'       => $removed,
			'total_removed' => $total_removed,
			'message'       => $dry_run
				? sprintf( 'شبیه‌سازی بازگردانی: %d رکورد آماده حذف امن است.', $total_removed )
				: sprintf( 'بازگردانی با موفقیت انجام شد و %d رکورد تازه‌واردشده با امنیت کامل حذف شدند.', $total_removed ),
		);
	}
}
