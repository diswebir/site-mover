<?php
/**
 * Site Mover Exporter Engine (v7.0.0 — Full Custom Meta, Nav Menus, Clean Settings,
 * Shipping Classes, Date/Status Filters, AES-256-GCM Encryption & PII Anonymization).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Exporter {

	/** @var SM_Logger */
	private $logger;

	/** @var bool */
	private $published_only = false;

	/** @var bool */
	private $include_empty_terms = true;

	/** @var string YYYY-MM-DD optional start date filter */
	private $date_from = '';

	/** @var string YYYY-MM-DD optional end date filter */
	private $date_to = '';

	/** @var array Optional WooCommerce order status filter */
	private $order_statuses = array();

	/** @var bool Staging PII anonymizer */
	private $anonymize_pii = false;

	/** @var SM_Media_Filter */
	private $media_filter;

	/** @var array In-memory passphrase fallback when WP transients are unavailable */
	private static $ephemeral_passphrases = array();

	public function __construct( $logger = null ) {
		$this->logger       = $logger instanceof SM_Logger ? $logger : new SM_Logger();
		$this->media_filter = new SM_Media_Filter();
	}

	private function build_date_query() {
		$q = array();
		if ( '' !== $this->date_from && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $this->date_from ) ) {
			$q['after'] = $this->date_from;
		}
		if ( '' !== $this->date_to && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $this->date_to ) ) {
			$q['before'] = $this->date_to;
		}
		if ( empty( $q ) ) {
			return array();
		}
		$q['inclusive'] = true;
		return array( $q );
	}

	private function extract_permalink_path( $post_id ) {
		if ( ! function_exists( 'get_permalink' ) ) {
			return '';
		}
		if ( function_exists( 'get_post_status' ) ) {
			$st = get_post_status( (int) $post_id );
			if ( $st && 'publish' !== $st ) {
				return '';
			}
		}
		$url = (string) get_permalink( (int) $post_id );
		if ( '' === $url ) {
			return '';
		}
		$query = parse_url( $url, PHP_URL_QUERY );
		if ( null !== $query && '' !== (string) $query ) {
			return '';
		}
		$path = (string) parse_url( $url, PHP_URL_PATH );
		$rel  = '' !== $path ? '/' . ltrim( rawurldecode( $path ), '/' ) : '';
		return ( '' !== $rel && '/' !== $rel ) ? $rel : '';
	}

	public static function slice_batch( $all_items, $offset = 0, $limit = 50 ) {
		$all_items = array_values( (array) $all_items );
		$total     = count( $all_items );
		$offset    = max( 0, (int) $offset );
		$limit     = max( 1, (int) $limit );
		$slice     = array_slice( $all_items, $offset, $limit );
		$next      = $offset + count( $slice );

		return array(
			'items'       => $slice,
			'total'       => $total,
			'offset'      => $offset,
			'next_offset' => $next,
			'done'        => $next >= $total,
		);
	}

	public function compute_customer_purchase_summary( $orders ) {
		$paid_statuses = array( 'completed', 'processing', 'wc-completed', 'wc-processing' );
		$summary       = array();

		foreach ( (array) $orders as $order ) {
			$cid = isset( $order['customer_id'] ) ? (int) $order['customer_id'] : 0;
			if ( $cid <= 0 ) {
				continue;
			}
			if ( ! isset( $summary[ $cid ] ) ) {
				$summary[ $cid ] = array(
					'total_order_count' => 0,
					'paid_order_count'  => 0,
					'total_spent'       => 0.0,
				);
			}
			$summary[ $cid ]['total_order_count']++;
			$status = isset( $order['status'] ) ? strtolower( (string) $order['status'] ) : '';
			if ( in_array( $status, $paid_statuses, true ) ) {
				$summary[ $cid ]['paid_order_count']++;
				$net = (float) ( isset( $order['total'] ) ? $order['total'] : 0 );
				if ( ! empty( $order['refunds'] ) && is_array( $order['refunds'] ) ) {
					foreach ( $order['refunds'] as $rf ) {
						$net -= abs( (float) ( isset( $rf['amount'] ) ? $rf['amount'] : 0 ) );
					}
				}
				$summary[ $cid ]['total_spent'] += max( 0.0, $net );
			}
		}

		return $summary;
	}

	public function count_expected_eligible_users( $allowed_roles ) {
		$allowed_roles = SM_Security::sanitize_allowed_roles( $allowed_roles, false );
		$raw_users     = get_users( array( 'role__in' => $allowed_roles ) );
		$eligible      = 0;
		foreach ( $raw_users as $u ) {
			if ( SM_Security::is_user_eligible_for_migration( $u, $allowed_roles ) ) {
				$eligible++;
			}
		}
		return $eligible;
	}

	public function export_users( $allowed_roles, $extra_user_meta = array(), $include_passwords = true, $include_wallet = true ) {
		$allowed_roles = SM_Security::sanitize_allowed_roles( $allowed_roles, false );
		$raw_users     = get_users( array( 'role__in' => $allowed_roles ) );
		$exported      = array();

		foreach ( $raw_users as $user ) {
			if ( ! SM_Security::is_user_eligible_for_migration( $user, $allowed_roles ) ) {
				$this->logger->warning( 'Skipped user with non-allowed or privileged role', array( 'user_id' => $user->ID ) );
				continue;
			}
			$raw_meta   = get_user_meta( $user->ID );
			$clean_meta = SM_Meta_Filter::filter_user_meta( $raw_meta, $extra_user_meta, $include_wallet );
			$mobile     = SM_Security::extract_mobile_from_meta( $clean_meta );

			$rec = array(
				'old_id'          => (int) $user->ID,
				'user_login'      => (string) $user->user_login,
				'user_email'      => (string) $user->user_email,
				'mobile'          => $mobile,
				'user_pass'       => $include_passwords ? (string) $user->user_pass : '',
				'display_name'    => (string) $user->display_name,
				'first_name'      => (string) $user->first_name,
				'last_name'       => (string) $user->last_name,
				'user_registered' => (string) $user->user_registered,
				'roles'           => array_values( (array) $user->roles ),
				'meta'            => $clean_meta,
			);
			if ( $this->anonymize_pii ) {
				$rec = SM_Crypto::anonymize_user_record( $rec );
			}
			$exported[] = $rec;
		}

		return $exported;
	}

	public function export_wallet_transactions( $eligible_user_ids = array(), $filter_by_users = false ) {
		if ( $filter_by_users && empty( $eligible_user_ids ) ) {
			return array();
		}
		global $wpdb;
		if ( ! isset( $wpdb ) || ! method_exists( $wpdb, 'get_var' ) || ! method_exists( $wpdb, 'get_results' ) ) {
			return array();
		}
		$table = $wpdb->prefix . 'woo_wallet_transactions';
		$like  = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( $table ) : $table;
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $like ) );
		if ( $found !== $table ) {
			return array();
		}
		$safe_tbl = esc_sql( $table );
		$rows     = $wpdb->get_results( "SELECT * FROM `{$safe_tbl}` ORDER BY transaction_id ASC", ARRAY_A );
		$exported = array();
		foreach ( (array) $rows as $row ) {
			$uid = isset( $row['user_id'] ) ? (int) $row['user_id'] : 0;
			if ( ( $filter_by_users || ! empty( $eligible_user_ids ) ) && ! in_array( $uid, $eligible_user_ids, true ) ) {
				continue;
			}
			$exported[] = array(
				'old_transaction_id' => isset( $row['transaction_id'] ) ? (int) $row['transaction_id'] : 0,
				'user_old_id'        => $uid,
				'type'               => isset( $row['type'] ) ? (string) $row['type'] : 'credit',
				'amount'             => isset( $row['amount'] ) ? (string) $row['amount'] : '0',
				'balance'            => isset( $row['balance'] ) ? (string) $row['balance'] : '0',
				'currency'           => isset( $row['currency'] ) ? (string) $row['currency'] : '',
				'details'            => isset( $row['details'] ) ? (string) $row['details'] : '',
				'created_by'         => isset( $row['created_by'] ) ? (int) $row['created_by'] : 0,
				'deleted'            => isset( $row['deleted'] ) ? (int) $row['deleted'] : 0,
				'date'               => isset( $row['date'] ) ? (string) $row['date'] : gmdate( 'Y-m-d H:i:s' ),
			);
		}
		return $exported;
	}

	public function export_order_notes( $order_id ) {
		if ( ! function_exists( 'get_comments' ) ) {
			return array();
		}
		$had_wc_filter = class_exists( 'WC_Comments' ) && function_exists( 'remove_filter' );
		if ( $had_wc_filter ) {
			remove_filter( 'comments_clauses', array( 'WC_Comments', 'exclude_order_comments' ), 10 );
		}
		try {
			$notes = get_comments( array(
				'post_id' => (int) $order_id,
				'type'    => 'order_note',
				'status'  => 'any',
				'orderby' => 'comment_ID',
				'order'   => 'ASC',
			) );
		} finally {
			if ( $had_wc_filter && function_exists( 'add_filter' ) ) {
				add_filter( 'comments_clauses', array( 'WC_Comments', 'exclude_order_comments' ), 10, 1 );
			}
		}
		$out = array();
		foreach ( (array) $notes as $n ) {
			$out[] = array(
				'old_note_id'      => (int) $n->comment_ID,
				'author'           => '' !== trim( (string) $n->comment_author ) ? (string) $n->comment_author : 'WooCommerce',
				'author_email'     => (string) $n->comment_author_email,
				'content'          => (string) $n->comment_content,
				'date'             => (string) $n->comment_date,
				'date_gmt'         => (string) $n->comment_date_gmt,
				'is_customer_note' => (int) get_comment_meta( $n->comment_ID, 'is_customer_note', true ),
			);
		}
		return $out;
	}

	public function export_orders( $eligible_user_ids = array(), $features = array(), $extra_order_meta = array(), $filter_by_users = false ) {
		if ( ! function_exists( 'wc_get_orders' ) ) {
			return array();
		}

		$include_guests  = ! isset( $features['guest_orders'] ) || ! empty( $features['guest_orders'] );
		$include_gw_meta = ! isset( $features['gateway_tracking_meta'] ) || ! empty( $features['gateway_tracking_meta'] );
		$include_notes   = ! isset( $features['order_notes'] ) || ! empty( $features['order_notes'] );
		$include_refunds = ! isset( $features['refunds'] ) || ! empty( $features['refunds'] );

		$orders   = array();
		$page     = 1;
		$per_page = 100;

		do {
			$order_query = array(
				'limit'   => $per_page,
				'page'    => $page,
				'orderby' => 'ID',
				'order'   => 'ASC',
				'type'    => 'shop_order',
			);
			if ( ! empty( $this->order_statuses ) ) {
				$order_query['status'] = $this->order_statuses;
			} elseif ( function_exists( 'wc_get_order_statuses' ) ) {
				$order_query['status'] = array_keys( wc_get_order_statuses() );
			}
			$batch = wc_get_orders( $order_query );

			foreach ( $batch as $order ) {
				if ( ! is_object( $order ) ) {
					continue;
				}
				if ( ( '' !== $this->date_from || '' !== $this->date_to ) && method_exists( $order, 'get_date_created' ) && $order->get_date_created() ) {
					$odate = $order->get_date_created()->date( 'Y-m-d' );
					if ( '' !== $this->date_from && $odate < $this->date_from ) {
						continue;
					}
					if ( '' !== $this->date_to && $odate > $this->date_to ) {
						continue;
					}
				}
				$cid = (int) $order->get_customer_id();
				if ( 0 === $cid && ! $include_guests ) {
					continue;
				}
				if ( $cid > 0 && ( $filter_by_users || ! empty( $eligible_user_ids ) ) && ! in_array( $cid, $eligible_user_ids, true ) ) {
					continue;
				}

				$items = array();
				foreach ( $order->get_items( 'line_item' ) as $item ) {
					$pid = (int) $item->get_product_id();
					$vid = (int) $item->get_variation_id();
					$sku = '';
					if ( method_exists( $item, 'get_product' ) ) {
						$prod_obj = $item->get_product();
						if ( is_object( $prod_obj ) && method_exists( $prod_obj, 'get_sku' ) ) {
							$sku = (string) $prod_obj->get_sku();
						}
					}
					$item_meta = array();
					if ( method_exists( $item, 'get_meta_data' ) ) {
						foreach ( (array) $item->get_meta_data() as $md ) {
							$d = $md->get_data();
							if ( ! empty( $d['key'] ) && strpos( (string) $d['key'], '_reduced_stock' ) !== 0 ) {
								$item_meta[ (string) $d['key'] ] = $d['value'];
							}
						}
					}
					$items[] = array(
						'product_id'   => $pid,
						'variation_id' => $vid,
						'sku'          => $sku,
						'name'         => (string) $item->get_name(),
						'quantity'     => (int) $item->get_quantity(),
						'subtotal'     => (string) $item->get_subtotal(),
						'subtotal_tax' => method_exists( $item, 'get_subtotal_tax' ) ? (string) $item->get_subtotal_tax() : '0',
						'total'        => (string) $item->get_total(),
						'total_tax'    => method_exists( $item, 'get_total_tax' ) ? (string) $item->get_total_tax() : '0',
						'taxes'        => method_exists( $item, 'get_taxes' ) ? $item->get_taxes() : array(),
						'meta'         => $item_meta,
					);
				}

				$shipping_items = array();
				foreach ( $order->get_items( 'shipping' ) as $ship ) {
					$ship_meta = array();
					if ( method_exists( $ship, 'get_meta_data' ) ) {
						foreach ( (array) $ship->get_meta_data() as $smd ) {
							$sd = $smd->get_data();
							if ( ! empty( $sd['key'] ) ) {
								$ship_meta[ (string) $sd['key'] ] = $sd['value'];
							}
						}
					}
					$shipping_items[] = array(
						'method_title' => (string) $ship->get_method_title(),
						'method_id'    => (string) $ship->get_method_id(),
						'instance_id'  => method_exists( $ship, 'get_instance_id' ) ? (string) $ship->get_instance_id() : '',
						'total'        => (string) $ship->get_total(),
						'total_tax'    => method_exists( $ship, 'get_total_tax' ) ? (string) $ship->get_total_tax() : '0',
						'taxes'        => method_exists( $ship, 'get_taxes' ) ? $ship->get_taxes() : array(),
						'meta'         => $ship_meta,
					);
				}

				$fee_items = array();
				foreach ( $order->get_items( 'fee' ) as $fee ) {
					$fee_items[] = array(
						'name'       => (string) $fee->get_name(),
						'total'      => (string) $fee->get_total(),
						'total_tax'  => method_exists( $fee, 'get_total_tax' ) ? (string) $fee->get_total_tax() : '0',
						'tax_status' => method_exists( $fee, 'get_tax_status' ) ? (string) $fee->get_tax_status() : 'taxable',
						'tax_class'  => method_exists( $fee, 'get_tax_class' ) ? (string) $fee->get_tax_class() : '',
						'taxes'      => method_exists( $fee, 'get_taxes' ) ? $fee->get_taxes() : array(),
					);
				}

				$tax_items = array();
				foreach ( $order->get_items( 'tax' ) as $tx ) {
					$tax_items[] = array(
						'rate_code'          => method_exists( $tx, 'get_rate_code' ) ? (string) $tx->get_rate_code() : '',
						'label'              => method_exists( $tx, 'get_label' ) ? (string) $tx->get_label() : '',
						'tax_total'          => method_exists( $tx, 'get_tax_total' ) ? (string) $tx->get_tax_total() : '0',
						'shipping_tax_total' => method_exists( $tx, 'get_shipping_tax_total' ) ? (string) $tx->get_shipping_tax_total() : '0',
					);
				}

				$coupon_items = array();
				foreach ( $order->get_items( 'coupon' ) as $cp_item ) {
					$coupon_items[] = array(
						'code'         => (string) $cp_item->get_code(),
						'discount'     => (string) $cp_item->get_discount(),
						'discount_tax' => method_exists( $cp_item, 'get_discount_tax' ) ? (string) $cp_item->get_discount_tax() : '0',
					);
				}

				$filtered_order_meta = array();
				if ( ( $include_gw_meta || ! empty( $extra_order_meta ) ) && method_exists( $order, 'get_meta_data' ) ) {
					$raw_order_meta = array();
					foreach ( (array) $order->get_meta_data() as $om ) {
						$md = $om->get_data();
						if ( isset( $md['key'] ) ) {
							$raw_order_meta[ (string) $md['key'] ] = $md['value'];
						}
					}
					if ( $include_gw_meta ) {
						$filtered_order_meta = SM_Meta_Filter::filter_order_meta( $raw_order_meta, $extra_order_meta, false );
					} else {
						$extra_keys = SM_Meta_Filter::parse_custom_keys( $extra_order_meta );
						foreach ( $extra_keys as $ek ) {
							if ( array_key_exists( $ek, $raw_order_meta ) && ! SM_Meta_Filter::is_blocked_key( $ek ) ) {
								$filtered_order_meta[ $ek ] = $raw_order_meta[ $ek ];
							}
						}
					}
				}

				$fmt_dt = function ( $dt_obj ) {
					if ( ! is_object( $dt_obj ) ) {
						return '';
					}
					if ( method_exists( $dt_obj, 'format' ) ) {
						return (string) $dt_obj->format( DATE_ATOM );
					}
					return method_exists( $dt_obj, 'date' ) ? (string) $dt_obj->date( 'Y-m-d H:i:s' ) : '';
				};

				$refunds = array();
				if ( $include_refunds && method_exists( $order, 'get_refunds' ) ) {
					foreach ( (array) $order->get_refunds() as $ref ) {
						$refunds[] = array(
							'old_refund_id' => (int) $ref->get_id(),
							'amount'        => (string) $ref->get_amount(),
							'reason'        => (string) $ref->get_reason(),
							'date_created'  => $ref->get_date_created() ? $fmt_dt( $ref->get_date_created() ) : '',
						);
					}
				}

				$stock_reduced_meta = method_exists( $order, 'get_meta' ) ? $order->get_meta( '_order_stock_reduced', true ) : '';
				$stock_reduced      = ( 'yes' === $stock_reduced_meta || '1' === (string) $stock_reduced_meta );

				$billing  = $order->get_address( 'billing' );
				$ord_rec  = array(
					'old_id'              => (int) $order->get_id(),
					'order_number'        => method_exists( $order, 'get_order_number' ) ? (string) $order->get_order_number() : (string) $order->get_id(),
					'order_key'           => method_exists( $order, 'get_order_key' ) ? (string) $order->get_order_key() : '',
					'prices_include_tax'  => method_exists( $order, 'get_prices_include_tax' ) ? (bool) $order->get_prices_include_tax() : false,
					'transaction_id'      => $include_gw_meta && method_exists( $order, 'get_transaction_id' ) ? (string) $order->get_transaction_id() : '',
					'customer_id'         => $cid,
					'customer_email'      => isset( $billing['email'] ) ? sanitize_email( $billing['email'] ) : '',
					'customer_mobile'     => isset( $billing['phone'] ) ? SM_Security::normalize_mobile( $billing['phone'] ) : '',
					'customer_ip'         => method_exists( $order, 'get_customer_ip_address' ) ? (string) $order->get_customer_ip_address() : '',
					'customer_user_agent' => method_exists( $order, 'get_customer_user_agent' ) ? (string) $order->get_customer_user_agent() : '',
					'status'              => (string) $order->get_status(),
					'currency'            => (string) $order->get_currency(),
					'date_created'        => $order->get_date_created() ? $fmt_dt( $order->get_date_created() ) : '',
					'date_paid'           => method_exists( $order, 'get_date_paid' ) && $order->get_date_paid() ? $fmt_dt( $order->get_date_paid() ) : '',
					'date_completed'      => method_exists( $order, 'get_date_completed' ) && $order->get_date_completed() ? $fmt_dt( $order->get_date_completed() ) : '',
					'total'               => (string) $order->get_total(),
					'discount_total'      => (string) $order->get_discount_total(),
					'discount_tax'        => method_exists( $order, 'get_discount_tax' ) ? (string) $order->get_discount_tax() : '0',
					'shipping_total'      => (string) $order->get_shipping_total(),
					'shipping_tax'        => method_exists( $order, 'get_shipping_tax' ) ? (string) $order->get_shipping_tax() : '0',
					'cart_tax'            => method_exists( $order, 'get_cart_tax' ) ? (string) $order->get_cart_tax() : '',
					'total_tax'           => (string) $order->get_total_tax(),
					'stock_reduced'       => $stock_reduced,
					'payment_method'      => (string) $order->get_payment_method(),
					'payment_title'       => (string) $order->get_payment_method_title(),
					'billing'             => $billing,
					'shipping'            => $order->get_address( 'shipping' ),
					'customer_note'       => (string) $order->get_customer_note(),
					'items'               => $items,
					'shipping_items'      => $shipping_items,
					'fee_items'           => $fee_items,
					'tax_items'           => $tax_items,
					'coupon_items'        => $coupon_items,
					'coupons'             => $order->get_coupon_codes(),
					'order_meta'          => $filtered_order_meta,
					'order_notes'         => $include_notes ? $this->export_order_notes( $order->get_id() ) : array(),
					'refunds'             => $refunds,
				);
				if ( $this->anonymize_pii ) {
					$ord_rec = SM_Crypto::anonymize_order_record( $ord_rec );
				}
				$orders[] = $ord_rec;
			}
			$page++;
		} while ( count( $batch ) === $per_page );

		return $orders;
	}

	public function export_attribute_taxonomies() {
		if ( ! function_exists( 'wc_get_attribute_taxonomies' ) ) {
			return array();
		}
		$out = array();
		foreach ( (array) wc_get_attribute_taxonomies() as $attr ) {
			$out[] = array(
				'name'         => (string) $attr->attribute_label,
				'slug'         => (string) $attr->attribute_name,
				'type'         => (string) $attr->attribute_type,
				'order_by'     => (string) $attr->attribute_orderby,
				'has_archives' => (bool) $attr->attribute_public,
			);
		}
		return $out;
	}

	public function export_taxonomies( &$attachment_ids = array(), &$html_blobs = array(), $extra_term_meta = array() ) {
		if ( ! function_exists( 'get_terms' ) ) {
			return array();
		}
		$taxonomies = array( 'product_cat', 'product_tag', 'product_shipping_class', 'category', 'post_tag' );
		if ( function_exists( 'wc_get_attribute_taxonomy_names' ) ) {
			$taxonomies = array_merge( $taxonomies, (array) wc_get_attribute_taxonomy_names() );
		}
		if ( function_exists( 'get_object_taxonomies' ) ) {
			foreach ( array( 'product', 'post' ) as $ot ) {
				foreach ( (array) get_object_taxonomies( $ot, 'objects' ) as $tx_s => $tx_o ) {
					if ( is_object( $tx_o ) && ( ! empty( $tx_o->public ) || ( 'post' === $ot && ! empty( $tx_o->show_ui ) ) ) && ! in_array( $tx_s, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
						$taxonomies[] = $tx_s;
					}
				}
			}
		}

		$term_meta_keys = array_values( array_unique( array_merge( array( 'order', 'display_type' ), SM_Meta_Filter::parse_custom_keys( $extra_term_meta ) ) ) );
		$exported       = array();
		foreach ( array_unique( $taxonomies ) as $tax ) {
			$terms = get_terms( array( 'taxonomy' => $tax, 'hide_empty' => ! $this->include_empty_terms ) );
			if ( is_wp_error( $terms ) || empty( $terms ) ) {
				continue;
			}
			foreach ( $terms as $term ) {
				$thumb_id    = function_exists( 'get_term_meta' ) ? (int) get_term_meta( $term->term_id, 'thumbnail_id', true ) : 0;
				$custom_meta = function_exists( 'get_term_meta' )
					? SM_Meta_Filter::filter_term_meta( get_term_meta( $term->term_id ), $term_meta_keys )
					: array();
				if ( $thumb_id > 0 ) {
					$attachment_ids[] = $thumb_id;
				}
				if ( ! empty( $term->description ) ) {
					$html_blobs[] = $term->description;
				}
				$this->collect_media_urls_from_meta( $custom_meta, $html_blobs );
				$exported[] = array(
					'old_id'       => (int) $term->term_id,
					'taxonomy'     => (string) $tax,
					'name'         => (string) $term->name,
					'slug'         => (string) $term->slug,
					'parent'       => (int) $term->parent,
					'description'  => (string) $term->description,
					'thumbnail_id' => $thumb_id,
					'custom_meta'  => $custom_meta,
				);
			}
		}

		return $exported;
	}

	public function export_products( $include_seo = true, &$attachment_ids = array(), &$html_blobs = array(), $extra_product_meta = array() ) {
		if ( ! function_exists( 'get_posts' ) ) {
			return array();
		}

		$prod_q = array(
			'post_type'        => 'product',
			'post_status'      => $this->published_only ? array( 'publish' ) : array( 'publish', 'draft', 'pending', 'private', 'future' ),
			'suppress_filters' => true,
			'posts_per_page'   => -1,
			'orderby'          => 'ID',
			'order'            => 'ASC',
		);
		$dq = $this->build_date_query();
		if ( ! empty( $dq ) ) {
			$prod_q['date_query'] = $dq;
		}
		$products = get_posts( $prod_q );

		$scalar_of = function ( $v ) {
			if ( is_array( $v ) ) {
				$v = reset( $v );
			}
			return is_scalar( $v ) ? (string) $v : '';
		};

		$exported = array();
		foreach ( $products as $p ) {
			$raw_meta   = get_post_meta( $p->ID );
			$clean_meta = SM_Meta_Filter::filter_product_meta( $raw_meta, $include_seo, $extra_product_meta );
			$thumb_id   = isset( $clean_meta['_thumbnail_id'] ) ? (int) $scalar_of( $clean_meta['_thumbnail_id'] ) : 0;
			$gal_raw    = isset( $clean_meta['_product_image_gallery'] ) ? $scalar_of( $clean_meta['_product_image_gallery'] ) : '';
			$gallery    = '' !== $gal_raw ? array_filter( array_map( 'intval', explode( ',', $gal_raw ) ) ) : array();
			$sku_val    = isset( $clean_meta['_sku'] ) ? $scalar_of( $clean_meta['_sku'] ) : '';

			if ( $thumb_id > 0 ) {
				$attachment_ids[] = $thumb_id;
			}
			foreach ( $gallery as $gid ) {
				$attachment_ids[] = $gid;
			}
			$html_blobs[] = $p->post_content;
			$html_blobs[] = $p->post_excerpt;
			if ( ! empty( $clean_meta['_downloadable_files'] ) ) {
				$dl_files = SM_Security::safe_unserialize( $clean_meta['_downloadable_files'] );
				if ( is_array( $dl_files ) ) {
					foreach ( $dl_files as $dlf ) {
						if ( ! empty( $dlf['file'] ) ) {
							$html_blobs[] = (string) $dlf['file'];
						}
					}
				}
			}

			$this->collect_media_urls_from_meta( $clean_meta, $html_blobs );
			$tax_terms = array();
			$prod_tax_list = array( 'product_type', 'product_cat', 'product_tag', 'product_shipping_class', 'product_visibility' );
			if ( function_exists( 'get_object_taxonomies' ) ) {
				foreach ( (array) get_object_taxonomies( 'product', 'objects' ) as $ptx_s => $ptx_o ) {
					if ( is_object( $ptx_o ) && ! empty( $ptx_o->public ) && ! in_array( $ptx_s, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
						$prod_tax_list[] = $ptx_s;
					}
				}
			}
			foreach ( array_unique( $prod_tax_list ) as $tax ) {
				$tids = wp_get_object_terms( $p->ID, $tax, array( 'fields' => 'slugs' ) );
				if ( ! is_wp_error( $tids ) ) {
					$tax_terms[ $tax ] = $tids;
				}
			}
			if ( function_exists( 'wc_get_attribute_taxonomy_names' ) ) {
				foreach ( (array) wc_get_attribute_taxonomy_names() as $attr_tax ) {
					$tids = wp_get_object_terms( $p->ID, $attr_tax, array( 'fields' => 'slugs' ) );
					if ( ! is_wp_error( $tids ) && ! empty( $tids ) ) {
						$tax_terms[ $attr_tax ] = $tids;
					}
				}
			}

			$variations     = array();
			$raw_variations = get_posts( array(
				'post_type'        => 'product_variation',
				'post_parent'      => $p->ID,
				'post_status'      => array( 'publish', 'private' ),
				'posts_per_page'   => -1,
				'suppress_filters' => true,
				'orderby'          => 'menu_order ID',
				'order'            => 'ASC',
			) );
			foreach ( $raw_variations as $var ) {
				$v_meta = SM_Meta_Filter::filter_product_meta( get_post_meta( $var->ID ), false, $extra_product_meta );
				if ( ! empty( $v_meta['_thumbnail_id'] ) ) {
					$attachment_ids[] = (int) $scalar_of( $v_meta['_thumbnail_id'] );
				}
				$var_desc = function_exists( 'get_post_meta' ) ? (string) get_post_meta( $var->ID, '_variation_description', true ) : '';
				if ( '' !== $var_desc ) {
					$html_blobs[] = $var_desc;
				}
				$this->collect_media_urls_from_meta( $v_meta, $html_blobs );
				if ( ! empty( $v_meta['_downloadable_files'] ) ) {
					$vdl = SM_Security::safe_unserialize( $v_meta['_downloadable_files'] );
					if ( is_array( $vdl ) ) {
						foreach ( $vdl as $dlf ) {
							if ( ! empty( $dlf['file'] ) ) {
								$html_blobs[] = (string) $dlf['file'];
							}
						}
					}
				}
				$variations[] = array(
					'old_id'      => (int) $var->ID,
					'sku'         => isset( $v_meta['_sku'] ) ? $scalar_of( $v_meta['_sku'] ) : '',
					'post_title'  => (string) $var->post_title,
					'post_status' => (string) $var->post_status,
					'menu_order'  => (int) $var->menu_order,
					'meta'        => $v_meta,
				);
			}

			$exported[] = array(
				'old_id'         => (int) $p->ID,
				'sku'            => $sku_val,
				'permalink_path' => $this->extract_permalink_path( $p->ID ),
				'post_title'     => (string) $p->post_title,
				'post_name'      => (string) $p->post_name,
				'post_content'   => (string) $p->post_content,
				'post_excerpt'   => (string) $p->post_excerpt,
				'post_status'    => (string) $p->post_status,
				'post_date'      => (string) $p->post_date,
				'post_date_gmt'  => (string) $p->post_date_gmt,
				'menu_order'     => (int) $p->menu_order,
				'comment_status' => (string) $p->comment_status,
				'thumbnail_id'   => $thumb_id,
				'gallery_ids'    => $gallery,
				'taxonomies'     => $tax_terms,
				'meta'           => $clean_meta,
				'variations'     => $variations,
			);
		}

		return $exported;
	}

	public function export_posts( $include_seo = true, &$attachment_ids = array(), &$html_blobs = array(), $extra_post_meta = array() ) {
		if ( ! function_exists( 'get_posts' ) ) {
			return array();
		}

		$post_q = array(
			'post_type'        => 'post',
			'post_status'      => $this->published_only ? array( 'publish' ) : array( 'publish', 'draft', 'pending', 'private', 'future' ),
			'suppress_filters' => true,
			'posts_per_page'   => -1,
			'orderby'          => 'ID',
			'order'            => 'ASC',
		);
		$dq = $this->build_date_query();
		if ( ! empty( $dq ) ) {
			$post_q['date_query'] = $dq;
		}
		$posts = get_posts( $post_q );

		$custom_post_taxes = array();
		if ( function_exists( 'get_object_taxonomies' ) ) {
			foreach ( (array) get_object_taxonomies( 'post', 'objects' ) as $tx_slug => $tx_obj ) {
				if ( in_array( $tx_slug, array( 'category', 'post_tag', 'post_format' ), true ) || in_array( $tx_slug, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
					continue;
				}
				if ( is_object( $tx_obj ) && empty( $tx_obj->public ) && empty( $tx_obj->show_ui ) ) {
					continue;
				}
				$custom_post_taxes[] = (string) $tx_slug;
			}
		}

		$exported = array();
		foreach ( $posts as $post ) {
			$raw_meta = get_post_meta( $post->ID );
			$thumb_id = (int) get_post_meta( $post->ID, '_thumbnail_id', true );
			if ( $thumb_id > 0 ) {
				$attachment_ids[] = $thumb_id;
			}
			$html_blobs[] = $post->post_content;
			$html_blobs[] = $post->post_excerpt;

			$cats = wp_get_object_terms( $post->ID, 'category', array( 'fields' => 'slugs' ) );
			$tags = wp_get_object_terms( $post->ID, 'post_tag', array( 'fields' => 'slugs' ) );

			$custom_tax_terms = array();
			foreach ( $custom_post_taxes as $ctx_slug ) {
				$c_slugs = wp_get_object_terms( $post->ID, $ctx_slug, array( 'fields' => 'slugs' ) );
				if ( ! is_wp_error( $c_slugs ) && ! empty( $c_slugs ) ) {
					$custom_tax_terms[ $ctx_slug ] = array_values( $c_slugs );
				}
			}

			$post_seo_meta    = SM_Meta_Filter::filter_seo_meta( $raw_meta, $include_seo );
			$post_custom_meta = SM_Meta_Filter::filter_post_meta( $raw_meta, $extra_post_meta );
			$this->collect_media_urls_from_meta( $post_seo_meta, $html_blobs );
			$this->collect_media_urls_from_meta( $post_custom_meta, $html_blobs );
			$exported[] = array(
				'old_id'            => (int) $post->ID,
				'permalink_path'    => $this->extract_permalink_path( $post->ID ),
				'post_parent'       => (int) $post->post_parent,
				'menu_order'        => (int) $post->menu_order,
				'ping_status'       => isset( $post->ping_status ) ? (string) $post->ping_status : 'closed',
				'post_title'        => (string) $post->post_title,
				'post_name'         => (string) $post->post_name,
				'post_content'      => (string) $post->post_content,
				'post_excerpt'      => (string) $post->post_excerpt,
				'post_status'       => (string) $post->post_status,
				'post_author'       => (int) $post->post_author,
				'post_date'         => (string) $post->post_date,
				'post_date_gmt'     => (string) $post->post_date_gmt,
				'comment_status'    => (string) $post->comment_status,
				'thumbnail_id'      => $thumb_id,
				'categories'        => is_wp_error( $cats ) ? array() : $cats,
				'tags'              => is_wp_error( $tags ) ? array() : $tags,
				'custom_taxonomies' => $custom_tax_terms,
				'seo_meta'          => $post_seo_meta,
				'custom_meta'       => $post_custom_meta,
			);
		}

		return $exported;
	}


	/**
	 * Collect any upload URLs embedded inside custom metadata strings or serialized arrays so media export catches CPT/meta images.
	 */
	private function collect_media_urls_from_meta( $val, &$html_blobs ) {
		if ( is_string( $val ) ) {
			$unserialized = SM_Security::safe_unserialize( $val );
			if ( is_array( $unserialized ) ) {
				foreach ( $unserialized as $uv ) {
					$this->collect_media_urls_from_meta( $uv, $html_blobs );
				}
				return;
			}
			$matched_marker = ( stripos( $val, '/uploads/' ) !== false );
			if ( ! $matched_marker && function_exists( 'wp_upload_dir' ) ) {
				$ud = wp_upload_dir();
				if ( ! empty( $ud['baseurl'] ) ) {
					$up = (string) parse_url( (string) $ud['baseurl'], PHP_URL_PATH );
					$up = '/' . trim( $up, '/' ) . '/';
					if ( '//' !== $up && stripos( $val, $up ) !== false ) {
						$matched_marker = true;
					}
				}
			}
			if ( $matched_marker ) {
				$html_blobs[] = $val;
			}
			return;
		}
		if ( is_array( $val ) ) {
			foreach ( $val as $v ) {
				$this->collect_media_urls_from_meta( $v, $html_blobs );
			}
		}
	}

	/**
	 * Export selected Custom Post Types (CPTs), their attached custom taxonomies (with terms & term meta),
	 * and their custom metadata (auto-safe when advanced toggle is OFF, explicit whitelist when ON).
	 *
	 * @return array{posts:array,taxonomies:array,schema:array}
	 */
	public function export_custom_post_types( $selected_cpts = array(), $include_seo = true, &$attachment_ids = array(), &$html_blobs = array(), $custom_cpt_meta_map = array(), $extra_term_meta = array(), $auto_all_safe_meta = true ) {
		if ( ! function_exists( 'get_posts' ) ) {
			return array( 'posts' => array(), 'taxonomies' => array(), 'schema' => array() );
		}

		$discovered   = SM_Meta_Scanner::discover_custom_post_types();
		$discovered_by_slug = array();
		foreach ( $discovered as $d ) {
			$discovered_by_slug[ $d['slug'] ] = $d;
		}

		// If caller passed empty list explicitly (user unchecked all CPTs), export nothing.
		// If caller passed null, default to all discovered CPTs (CLI / programmatic default).
		if ( null === $selected_cpts ) {
			$target_slugs = array_keys( $discovered_by_slug );
		} else {
			$target_slugs = array();
			foreach ( (array) $selected_cpts as $s ) {
				$s = sanitize_key( (string) $s );
				if ( '' !== $s && SM_Meta_Scanner::is_allowed_cpt( $s ) ) {
					$target_slugs[] = $s;
				}
			}
			$target_slugs = array_values( array_unique( $target_slugs ) );
		}

		if ( empty( $target_slugs ) ) {
			return array( 'posts' => array(), 'taxonomies' => array(), 'schema' => array() );
		}

		$exported_posts = array();
		$exported_terms = array();
		$schema         = array();
		$seen_taxes     = array();
		$core_taxes     = array( 'category', 'post_tag', 'product_cat', 'product_tag', 'product_shipping_class' );

		foreach ( $target_slugs as $cpt_slug ) {
			$cpt_info = isset( $discovered_by_slug[ $cpt_slug ] ) ? $discovered_by_slug[ $cpt_slug ] : array(
				'slug'         => $cpt_slug,
				'label'        => $cpt_slug,
				'hierarchical' => false,
				'taxonomies'   => array(),
			);

			$tax_slugs = array();
			foreach ( (array) $cpt_info['taxonomies'] as $tx_info ) {
				$tax_slugs[] = $tx_info['slug'];
			}
			if ( empty( $tax_slugs ) && function_exists( 'get_object_taxonomies' ) ) {
				$fallback_taxes = array_values( array_diff( (array) get_object_taxonomies( $cpt_slug, 'names' ), SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES ) );
				$tax_slugs      = $fallback_taxes;
				$fb_objs        = array();
				foreach ( $fallback_taxes as $ftx ) {
					$tobj_meta = function_exists( 'get_taxonomy' ) ? get_taxonomy( $ftx ) : null;
					$fb_objs[] = array(
						'slug'         => (string) $ftx,
						'label'        => ( is_object( $tobj_meta ) && ! empty( $tobj_meta->label ) ) ? (string) $tobj_meta->label : (string) $ftx,
						'hierarchical' => is_object( $tobj_meta ) && ! empty( $tobj_meta->hierarchical ),
					);
				}
				$cpt_info['taxonomies'] = $fb_objs;
			}

			// Export custom taxonomy terms attached to this CPT (avoiding duplicates across CPTs).
			if ( function_exists( 'get_terms' ) ) {
				foreach ( $tax_slugs as $tax_slug ) {
					if ( isset( $seen_taxes[ $tax_slug ] ) || in_array( $tax_slug, $core_taxes, true ) ) {
						continue;
					}
					$seen_taxes[ $tax_slug ] = true;
					$terms = get_terms( array( 'taxonomy' => $tax_slug, 'hide_empty' => ! $this->include_empty_terms ) );
					if ( is_wp_error( $terms ) || empty( $terms ) ) {
						continue;
					}
					foreach ( $terms as $term ) {
						$thumb_id    = function_exists( 'get_term_meta' ) ? (int) get_term_meta( $term->term_id, 'thumbnail_id', true ) : 0;
						$custom_meta = function_exists( 'get_term_meta' )
							? SM_Meta_Filter::filter_term_meta( get_term_meta( $term->term_id ), $extra_term_meta, $auto_all_safe_meta )
							: array();
						if ( $thumb_id > 0 ) {
							$attachment_ids[] = $thumb_id;
						}
						if ( ! empty( $term->description ) ) {
							$html_blobs[] = $term->description;
						}
						$this->collect_media_urls_from_meta( $custom_meta, $html_blobs );
						$exported_terms[] = array(
							'old_id'       => (int) $term->term_id,
							'taxonomy'     => (string) $tax_slug,
							'name'         => (string) $term->name,
							'slug'         => (string) $term->slug,
							'parent'       => (int) $term->parent,
							'description'  => (string) $term->description,
							'thumbnail_id' => $thumb_id,
							'custom_meta'  => $custom_meta,
						);
					}
				}
			}

			$cpt_q = array(
				'post_type'        => $cpt_slug,
				'post_status'      => $this->published_only ? array( 'publish' ) : array( 'publish', 'draft', 'pending', 'private', 'future' ),
				'posts_per_page'   => -1,
				'orderby'          => 'ID',
				'order'            => 'ASC',
				'suppress_filters' => true,
			);
			$dq = $this->build_date_query();
			if ( ! empty( $dq ) ) {
				$cpt_q['date_query'] = $dq;
			}
			$posts = get_posts( $cpt_q );

			$cpt_extra_keys = isset( $custom_cpt_meta_map[ $cpt_slug ] ) ? (array) $custom_cpt_meta_map[ $cpt_slug ] : array();
			$cpt_count      = 0;

			foreach ( (array) $posts as $post ) {
				$raw_meta = get_post_meta( $post->ID );
				$thumb_id = (int) get_post_meta( $post->ID, '_thumbnail_id', true );
				$template = function_exists( 'get_post_meta' ) ? (string) get_post_meta( $post->ID, '_wp_page_template', true ) : '';
				if ( $thumb_id > 0 ) {
					$attachment_ids[] = $thumb_id;
				}
				$html_blobs[] = $post->post_content;
				$html_blobs[] = $post->post_excerpt;

				$post_taxes    = array();
				$post_tax_ids  = array();
				foreach ( $tax_slugs as $tax_slug ) {
					$term_objs = wp_get_object_terms( $post->ID, $tax_slug );
					if ( ! is_wp_error( $term_objs ) && ! empty( $term_objs ) ) {
						$slugs_arr = array();
						$ids_arr   = array();
						foreach ( (array) $term_objs as $tobj ) {
							if ( is_object( $tobj ) ) {
								$slugs_arr[] = (string) $tobj->slug;
								$ids_arr[]   = (int) $tobj->term_id;
							}
						}
						if ( ! empty( $slugs_arr ) ) {
							$post_taxes[ $tax_slug ]   = $slugs_arr;
							$post_tax_ids[ $tax_slug ] = $ids_arr;
						}
					}
				}

				$cpt_seo_meta   = SM_Meta_Filter::filter_seo_meta( $raw_meta, $include_seo );
				$clean_cpt_meta = SM_Meta_Filter::filter_cpt_meta( $raw_meta, $cpt_extra_keys, $auto_all_safe_meta );
				$this->collect_media_urls_from_meta( $cpt_seo_meta, $html_blobs );
				$this->collect_media_urls_from_meta( $clean_cpt_meta, $html_blobs );

				$exported_posts[] = array(
					'old_id'            => (int) $post->ID,
					'permalink_path'    => $this->extract_permalink_path( $post->ID ),
					'post_type'         => (string) $cpt_slug,
					'post_parent'       => (int) $post->post_parent,
					'menu_order'        => (int) $post->menu_order,
					'page_template'     => $template,
					'post_title'        => (string) $post->post_title,
					'post_name'         => (string) $post->post_name,
					'post_content'      => (string) $post->post_content,
					'post_excerpt'      => (string) $post->post_excerpt,
					'post_status'       => (string) $post->post_status,
					'post_author'       => (int) $post->post_author,
					'post_date'         => (string) $post->post_date,
					'post_date_gmt'     => (string) $post->post_date_gmt,
					'comment_status'    => (string) $post->comment_status,
					'thumbnail_id'      => $thumb_id,
					'taxonomies'        => $post_taxes,
					'taxonomy_term_ids' => $post_tax_ids,
					'seo_meta'          => $cpt_seo_meta,
					'custom_meta'       => $clean_cpt_meta,
				);
				$cpt_count++;
			}

			$schema[] = array(
				'slug'         => $cpt_slug,
				'label'        => $cpt_info['label'],
				'hierarchical' => ! empty( $cpt_info['hierarchical'] ),
				'post_count'   => $cpt_count,
				'taxonomies'   => $cpt_info['taxonomies'],
			);
		}

		return array(
			'posts'      => $exported_posts,
			'taxonomies' => $exported_terms,
			'schema'     => $schema,
		);
	}


	/**
	 * Export WordPress Pages with hierarchy (post_parent), page template (_wp_page_template), SEO, and custom meta (WP-01).
	 */
	public function export_pages( $include_seo = true, &$attachment_ids = array(), &$html_blobs = array(), $extra_post_meta = array() ) {
		if ( ! function_exists( 'get_posts' ) ) {
			return array();
		}
		$page_q = array(
			'post_type'        => 'page',
			'post_status'      => $this->published_only ? array( 'publish' ) : array( 'publish', 'draft', 'pending', 'private', 'future' ),
			'posts_per_page'   => -1,
			'orderby'          => 'ID',
			'order'            => 'ASC',
			'suppress_filters' => true,
		);
		$dq = $this->build_date_query();
		if ( ! empty( $dq ) ) {
			$page_q['date_query'] = $dq;
		}
		$pages = get_posts( $page_q );
		$exported = array();
		foreach ( (array) $pages as $page ) {
			$raw_meta = get_post_meta( $page->ID );
			$thumb_id = (int) get_post_meta( $page->ID, '_thumbnail_id', true );
			$template = (string) get_post_meta( $page->ID, '_wp_page_template', true );
			if ( $thumb_id > 0 ) {
				$attachment_ids[] = $thumb_id;
			}
			$html_blobs[] = $page->post_content;
			$html_blobs[] = $page->post_excerpt;
			$page_seo     = SM_Meta_Filter::filter_seo_meta( $raw_meta, $include_seo );
			$cmeta        = SM_Meta_Filter::filter_post_meta( $raw_meta, $extra_post_meta );
			$this->collect_media_urls_from_meta( $page_seo, $html_blobs );
			$this->collect_media_urls_from_meta( $cmeta, $html_blobs );

			$exported[] = array(
				'old_id'         => (int) $page->ID,
				'permalink_path' => $this->extract_permalink_path( $page->ID ),
				'post_parent'    => (int) $page->post_parent,
				'menu_order'     => (int) $page->menu_order,
				'page_template'  => $template,
				'post_title'     => (string) $page->post_title,
				'post_name'      => (string) $page->post_name,
				'post_content'   => (string) $page->post_content,
				'post_excerpt'   => (string) $page->post_excerpt,
				'post_status'    => (string) $page->post_status,
				'post_author'    => (int) $page->post_author,
				'post_date'      => (string) $page->post_date,
				'post_date_gmt'  => (string) $page->post_date_gmt,
				'comment_status' => (string) $page->comment_status,
				'thumbnail_id'   => $thumb_id,
				'seo_meta'       => $page_seo,
				'custom_meta'    => $cmeta,
			);
		}
		return $exported;
	}

	/**
	 * Export approved article/post comments including nested replies (comment_parent) (WP-02).
	 */
	public function export_post_comments( $exported_post_ids = null ) {
		if ( ! function_exists( 'get_comments' ) ) {
			return array();
		}
		$filter_by_ids = is_array( $exported_post_ids );
		if ( $filter_by_ids && empty( $exported_post_ids ) ) {
			return array();
		}
		$comments = get_comments( array(
			'post_type' => 'post',
			'status'    => 'approve',
			'number'    => 0,
			'orderby'   => 'comment_ID',
			'order'     => 'ASC',
		) );
		$id_set   = $filter_by_ids ? array_flip( array_map( 'intval', $exported_post_ids ) ) : array();
		$exported = array();
		foreach ( (array) $comments as $c ) {
			if ( 'order_note' === $c->comment_type || 'review' === $c->comment_type ) {
				continue;
			}
			if ( $filter_by_ids && ! isset( $id_set[ (int) $c->comment_post_ID ] ) ) {
				continue;
			}
			$rec = array(
				'old_id'               => (int) $c->comment_ID,
				'post_old_id'          => (int) $c->comment_post_ID,
				'parent_old_id'        => (int) $c->comment_parent,
				'user_old_id'          => (int) $c->user_id,
				'comment_author'       => (string) $c->comment_author,
				'comment_author_email' => (string) $c->comment_author_email,
				'comment_author_url'   => (string) $c->comment_author_url,
				'comment_content'      => (string) $c->comment_content,
				'comment_date'         => (string) $c->comment_date,
				'comment_date_gmt'     => (string) $c->comment_date_gmt,
			);
			if ( $this->anonymize_pii ) {
				$rec = SM_Crypto::anonymize_comment_record( $rec );
			}
			$exported[] = $rec;
		}
		return $exported;
	}

	public function export_reviews( $exported_product_ids = null ) {
		if ( ! function_exists( 'get_comments' ) ) {
			return array();
		}
		$filter_by_ids = is_array( $exported_product_ids );
		if ( $filter_by_ids && empty( $exported_product_ids ) ) {
			return array();
		}
		$comments = get_comments( array(
			'post_type' => 'product',
			'status'    => 'approve',
			'orderby'   => 'comment_ID',
			'order'     => 'ASC',
			'number'    => 0,
		) );
		$id_set   = $filter_by_ids ? array_flip( array_map( 'intval', $exported_product_ids ) ) : array();
		$exported = array();
		foreach ( $comments as $c ) {
			if ( $filter_by_ids && ! isset( $id_set[ (int) $c->comment_post_ID ] ) ) {
				continue;
			}
			$sku = function_exists( 'get_post_meta' ) ? (string) get_post_meta( $c->comment_post_ID, '_sku', true ) : '';
			$rec = array(
				'old_id'               => (int) $c->comment_ID,
				'product_old_id'       => (int) $c->comment_post_ID,
				'product_sku'          => $sku,
				'user_old_id'          => (int) $c->user_id,
				'comment_type'         => isset( $c->comment_type ) ? (string) $c->comment_type : 'review',
				'comment_author'       => (string) $c->comment_author,
				'comment_author_email' => (string) $c->comment_author_email,
				'comment_content'      => (string) $c->comment_content,
				'comment_date'         => (string) $c->comment_date,
				'comment_date_gmt'     => (string) $c->comment_date_gmt,
				'parent_old_id'        => (int) $c->comment_parent,
				'rating'               => (int) get_comment_meta( $c->comment_ID, 'rating', true ),
				'verified'             => (int) get_comment_meta( $c->comment_ID, 'verified', true ),
			);
			if ( $this->anonymize_pii ) {
				$rec = SM_Crypto::anonymize_comment_record( $rec );
			}
			$exported[] = $rec;
		}
		return $exported;
	}

	/**
	 * Export WordPress Navigation Menus, theme locations, and menu items with hierarchy & target object info (v7.0.0).
	 */
	public function export_nav_menus() {
		if ( ! function_exists( 'wp_get_nav_menus' ) || ! function_exists( 'wp_get_nav_menu_items' ) ) {
			return array( 'locations' => array(), 'menus' => array() );
		}
		$locations    = function_exists( 'get_nav_menu_locations' ) ? (array) get_nav_menu_locations() : array();
		$raw_menus    = (array) wp_get_nav_menus();
		$menus_export = array();

		foreach ( $raw_menus as $menu ) {
			if ( ! is_object( $menu ) || empty( $menu->term_id ) ) {
				continue;
			}
			$raw_items  = wp_get_nav_menu_items( $menu->term_id );
			$items_list = array();
			foreach ( (array) $raw_items as $it ) {
				if ( ! is_object( $it ) || empty( $it->ID ) ) {
					continue;
				}
				$items_list[] = array(
					'old_id'        => (int) $it->ID,
					'parent_old_id' => isset( $it->menu_item_parent ) ? (int) $it->menu_item_parent : 0,
					'menu_order'    => isset( $it->menu_order ) ? (int) $it->menu_order : 0,
					'title'         => isset( $it->title ) ? (string) $it->title : '',
					'type'          => isset( $it->type ) ? (string) $it->type : 'custom', // post_type | taxonomy | custom
					'object'        => isset( $it->object ) ? (string) $it->object : 'custom',
					'object_id'     => isset( $it->object_id ) ? (int) $it->object_id : 0,
					'url'           => isset( $it->url ) ? (string) $it->url : '',
					'target'        => isset( $it->target ) ? (string) $it->target : '',
					'attr_title'    => isset( $it->attr_title ) ? (string) $it->attr_title : '',
					'description'   => isset( $it->description ) ? (string) $it->description : '',
					'classes'       => isset( $it->classes ) && is_array( $it->classes ) ? array_values( array_filter( $it->classes ) ) : array(),
					'xfn'           => isset( $it->xfn ) ? (string) $it->xfn : '',
				);
			}
			$menus_export[] = array(
				'old_id' => (int) $menu->term_id,
				'name'   => (string) $menu->name,
				'slug'   => (string) $menu->slug,
				'items'  => $items_list,
			);
		}

		return array(
			'locations' => $locations,
			'menus'     => $menus_export,
		);
	}

	/**
	 * Export safe, non-destructive WordPress & WooCommerce settings (never exports siteurl, home, admin_email, or credentials).
	 */
	public function export_site_settings() {
		if ( ! function_exists( 'get_option' ) ) {
			return array();
		}
		$safe_scalar_keys = array(
			'blogdescription', 'show_on_front', 'posts_per_page', 'permalink_structure',
			'timezone_string', 'date_format', 'time_format', 'start_of_week', 'default_comment_status',
			'woocommerce_currency', 'woocommerce_currency_pos', 'woocommerce_price_thousand_sep',
			'woocommerce_price_decimal_sep', 'woocommerce_price_num_decimals',
			'woocommerce_weight_unit', 'woocommerce_dimension_unit',
			'woocommerce_calc_taxes', 'woocommerce_prices_include_tax', 'woocommerce_manage_stock',
			'woocommerce_notify_low_stock_amount', 'woocommerce_stock_format',
			'woocommerce_enable_guest_checkout', 'woocommerce_enable_coupons',
		);
		$page_id_keys = array(
			'page_on_front', 'page_for_posts',
			'woocommerce_shop_page_id', 'woocommerce_cart_page_id',
			'woocommerce_checkout_page_id', 'woocommerce_myaccount_page_id',
			'woocommerce_terms_page_id',
		);

		$options = array();
		foreach ( $safe_scalar_keys as $k ) {
			$val = get_option( $k, null );
			if ( null !== $val && false !== $val && '' !== $val ) {
				$options[ $k ] = $val;
			}
		}

		$page_refs = array();
		foreach ( $page_id_keys as $pk ) {
			$pid = (int) get_option( $pk, 0 );
			if ( $pid > 0 ) {
				$pobj = function_exists( 'get_post' ) ? get_post( $pid ) : null;
				$page_refs[ $pk ] = array(
					'old_id' => $pid,
					'slug'   => ( is_object( $pobj ) && ! empty( $pobj->post_name ) ) ? (string) $pobj->post_name : '',
				);
			}
		}

		return array(
			'options'   => $options,
			'page_refs' => $page_refs,
		);
	}

	public function export_coupons() {
		if ( ! function_exists( 'get_posts' ) ) {
			return array();
		}
		$cp_q = array(
			'post_type'        => 'shop_coupon',
			'post_status'      => $this->published_only ? array( 'publish' ) : array( 'publish', 'draft', 'pending', 'private', 'future' ),
			'posts_per_page'   => -1,
			'suppress_filters' => true,
		);
		$dq = $this->build_date_query();
		if ( ! empty( $dq ) ) {
			$cp_q['date_query'] = $dq;
		}
		$coupons = get_posts( $cp_q );
		$allowed_coupon_meta = array(
			'discount_type', 'coupon_amount', 'individual_use', 'usage_limit',
			'usage_limit_per_user', 'usage_count', 'date_expires', 'free_shipping',
			'minimum_amount', 'maximum_amount', 'exclude_sale_items',
			'product_ids', 'exclude_product_ids', 'product_categories',
			'exclude_product_categories', 'customer_email',
		);
		$exported = array();
		foreach ( $coupons as $c ) {
			$meta = array();
			foreach ( $allowed_coupon_meta as $mk ) {
				$val = get_post_meta( $c->ID, $mk, true );
				if ( '' !== $val && array() !== $val ) {
					$meta[ $mk ] = $val;
				}
			}
			$used_by = get_post_meta( $c->ID, '_used_by', false );
			$cp_rec  = array(
				'old_id'        => (int) $c->ID,
				'code'          => (string) $c->post_title,
				'description'   => (string) $c->post_excerpt,
				'post_status'   => (string) $c->post_status,
				'post_date'     => (string) $c->post_date,
				'post_date_gmt' => isset( $c->post_date_gmt ) ? (string) $c->post_date_gmt : '',
				'meta'          => $meta,
				'used_by'       => is_array( $used_by ) ? array_values( $used_by ) : array(),
			);
			if ( $this->anonymize_pii ) {
				$cp_rec = SM_Crypto::anonymize_coupon_record( $cp_rec );
			}
			$exported[] = $cp_rec;
		}
		return $exported;
	}

	public function run_export_phase( $job_id, $phase, $options = array() ) {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 );
		}
		$allowed_roles = SM_Security::sanitize_allowed_roles( isset( $options['allowed_roles'] ) ? $options['allowed_roles'] : array( 'customer' ), false );

		if ( 'init' === $phase || '' === $job_id ) {
			$rand_hex  = SM_Crypto::secure_random_hex( 12 );
			$job_id    = 'export_' . gmdate( 'Ymd_His' ) . '_' . $rand_hex;
			SM_Security::cleanup_stale_workspaces( 86400 );
			$workspace = SM_Security::prepare_protected_workspace( $job_id );
			$this->logger->set_log_file( $workspace . '/audit-runtime.log' );
			$features  = SM_Feature_Registry::normalize_selection(
				isset( $options['features'] ) ? $options['features'] : null,
				'export'
			);
			$raw_cpt_meta = isset( $options['custom_cpt_meta'] ) && is_array( $options['custom_cpt_meta'] ) ? $options['custom_cpt_meta'] : array();
			$clean_cpt_meta = array();
			foreach ( $raw_cpt_meta as $ck_slug => $ck_vals ) {
				$clean_cpt_meta[ sanitize_key( (string) $ck_slug ) ] = SM_Meta_Filter::parse_custom_keys( $ck_vals );
			}
			$selected_cpts = array_key_exists( 'selected_cpts', $options ) ? $options['selected_cpts'] : null;
			if ( is_array( $selected_cpts ) ) {
				$selected_cpts = array_values( array_filter( array_map( 'sanitize_key', $selected_cpts ) ) );
			}
			$enc_pass = isset( $options['encryption_passphrase'] ) ? (string) $options['encryption_passphrase'] : '';
			if ( '' !== $enc_pass && strlen( $enc_pass ) < 8 ) {
				SM_Security::cleanup_directory( $workspace );
				return array( 'success' => false, 'error' => 'رمز عبور رمزنگاری بکاپ (AES-256-GCM) باید حداقل ۸ کاراکتر باشد.' );
			}
			if ( '' !== $enc_pass && ! SM_Crypto::is_available() ) {
				SM_Security::cleanup_directory( $workspace );
				return array( 'success' => false, 'error' => 'افزونه OpenSSL با پشتیبانی AES-256-GCM روی سرور فعال نیست.' );
			}
			$is_scheduled = ! empty( $options['is_scheduled'] );
			if ( $is_scheduled ) {
				@file_put_contents( $workspace . '/.sm-scheduled', gmdate( 'c' ), LOCK_EX );
			}
			$anon_enabled = ! empty( $options['anonymize_pii'] );
			$anon_key     = '';
			if ( $anon_enabled ) {
				$anon_key = SM_Crypto::generate_anonymization_key();
				SM_Crypto::set_anonymization_key( $anon_key );
			}
			$ord_statuses = isset( $options['export_order_statuses'] ) ? array_values( array_unique( array_filter( array_map( 'sanitize_key', (array) $options['export_order_statuses'] ) ) ) ) : array();
			$state_ok     = file_put_contents( $workspace . '/state.json', SM_Security::safe_json_encode( array(
				'started_at'            => microtime( true ),
				'is_scheduled'          => $is_scheduled,
				'allowed_roles'         => $allowed_roles,
				'features'              => $features,
				'selected_cpts'         => $selected_cpts,
				'enable_custom_meta'    => ! empty( $options['enable_custom_meta'] ),
				'export_label'          => isset( $options['export_label'] ) ? sanitize_title( (string) $options['export_label'] ) : '',
				'export_published_only' => ! empty( $options['export_published_only'] ),
				'export_empty_terms'    => ! isset( $options['export_empty_terms'] ) || ! empty( $options['export_empty_terms'] ),
				'export_date_from'      => isset( $options['export_date_from'] ) ? sanitize_text_field( (string) $options['export_date_from'] ) : '',
				'export_date_to'        => isset( $options['export_date_to'] ) ? sanitize_text_field( (string) $options['export_date_to'] ) : '',
				'export_order_statuses' => $ord_statuses,
				'anonymize_pii'         => $anon_enabled,
				'anonymization_key'     => $anon_key,
				'has_encryption'        => ( '' !== $enc_pass ),
				'custom_user_meta'      => SM_Meta_Filter::parse_custom_keys( isset( $options['custom_user_meta'] ) ? $options['custom_user_meta'] : array() ),
				'custom_product_meta'   => SM_Meta_Filter::parse_custom_keys( isset( $options['custom_product_meta'] ) ? $options['custom_product_meta'] : array() ),
				'custom_post_meta'      => SM_Meta_Filter::parse_custom_keys( isset( $options['custom_post_meta'] ) ? $options['custom_post_meta'] : array() ),
				'custom_cpt_meta'       => $clean_cpt_meta,
				'custom_order_meta'     => SM_Meta_Filter::parse_custom_keys( isset( $options['custom_order_meta'] ) ? $options['custom_order_meta'] : array() ),
				'custom_term_meta'      => SM_Meta_Filter::parse_custom_keys( isset( $options['custom_term_meta'] ) ? $options['custom_term_meta'] : array() ),
				'expected_users'        => ! empty( $features['users'] ) ? $this->count_expected_eligible_users( $allowed_roles ) : 0,
				'attachment_ids'        => array(),
				'html_blobs'            => array(),
			) ), LOCK_EX );
			if ( false === $state_ok ) {
				SM_Security::cleanup_directory( $workspace );
				return array( 'success' => false, 'error' => 'خطا در ذخیره فایل وضعیت استخراج روی دیسک.' );
			}
			if ( '' !== $enc_pass ) {
				$pass_key = 'sm_export_pass_' . sanitize_key( $job_id );
				if ( function_exists( 'set_transient' ) ) {
					set_transient( $pass_key, $enc_pass, 3600 );
				} else {
					self::$ephemeral_passphrases[ $job_id ] = $enc_pass;
				}
			}
			return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'init', 'next_phase' => 'users', 'progress' => 15 );
		}

		$upload_probe = wp_upload_dir();
		$safe_jid     = sanitize_key( $job_id );
		$probe_dir    = '' !== $safe_jid ? rtrim( SM_Security::normalize_path( $upload_probe['basedir'] ), '/' ) . '/site-mover-tmp/' . $safe_jid : '';
		if ( '' === $probe_dir || ! file_exists( $probe_dir . '/state.json' ) ) {
			return array( 'success' => false, 'error' => 'وضعیت عملیات استخراج یافت نشد یا منقضی شده است.' );
		}
		$workspace                 = SM_Security::prepare_protected_workspace( $job_id );
		$this->logger->set_log_file( $workspace . '/audit-runtime.log' );
		$state                     = (array) json_decode( (string) file_get_contents( $workspace . '/state.json' ), true );
		$allowed_roles             = isset( $state['allowed_roles'] ) ? $state['allowed_roles'] : $allowed_roles;
		$features                  = isset( $state['features'] ) ? (array) $state['features'] : SM_Feature_Registry::normalize_selection( null, 'export' );
		$this->published_only      = ! empty( $state['export_published_only'] );
		$this->include_empty_terms = ! isset( $state['export_empty_terms'] ) || ! empty( $state['export_empty_terms'] );
		$this->date_from           = isset( $state['export_date_from'] ) ? (string) $state['export_date_from'] : '';
		$this->date_to             = isset( $state['export_date_to'] ) ? (string) $state['export_date_to'] : '';
		$this->order_statuses      = isset( $state['export_order_statuses'] ) && is_array( $state['export_order_statuses'] ) ? $state['export_order_statuses'] : array();
		$this->anonymize_pii       = ! empty( $state['anonymize_pii'] );
		if ( ! empty( $state['anonymization_key'] ) ) {
			SM_Crypto::set_anonymization_key( (string) $state['anonymization_key'] );
		}

		if ( 'users' === $phase ) {
			$users  = ! empty( $features['users'] )
				? $this->export_users(
					$allowed_roles,
					isset( $state['custom_user_meta'] ) ? $state['custom_user_meta'] : array(),
					! empty( $features['hashed_passwords'] ) && ! $this->anonymize_pii,
					! empty( $features['wallet'] )
				)
				: array();
			$uids   = array_column( $users, 'old_id' );
			$wallet = ! empty( $features['wallet'] ) ? $this->export_wallet_transactions( $uids, ! empty( $features['users'] ) ) : array();
			if ( false === file_put_contents( $workspace . '/users.json', SM_Security::safe_json_encode( $users, JSON_PRETTY_PRINT ), LOCK_EX )
				|| false === file_put_contents( $workspace . '/wallet.json', SM_Security::safe_json_encode( $wallet, JSON_PRETTY_PRINT ), LOCK_EX ) ) {
				return array( 'success' => false, 'error' => 'خطا در نوشتن فایل‌های موقت کاربران/کیف‌پول روی دیسک.' );
			}
			return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'users', 'next_phase' => 'catalog', 'progress' => 35 );
		}

		if ( 'catalog' === $phase ) {
			$att_ids    = array();
			$html_blobs = array();
			$attributes = ! empty( $features['taxonomies'] ) ? $this->export_attribute_taxonomies() : array();
			$taxonomies = ! empty( $features['taxonomies'] ) ? $this->export_taxonomies( $att_ids, $html_blobs, isset( $state['custom_term_meta'] ) ? $state['custom_term_meta'] : array() ) : array();
			$products   = ! empty( $features['products'] ) ? $this->export_products( ! empty( $features['seo_meta'] ), $att_ids, $html_blobs, isset( $state['custom_product_meta'] ) ? $state['custom_product_meta'] : array() ) : array();
			$posts      = ! empty( $features['posts'] ) ? $this->export_posts( ! empty( $features['seo_meta'] ), $att_ids, $html_blobs, isset( $state['custom_post_meta'] ) ? $state['custom_post_meta'] : array() ) : array();
			$pages      = ! empty( $features['pages'] ) ? $this->export_pages( ! empty( $features['seo_meta'] ), $att_ids, $html_blobs, isset( $state['custom_post_meta'] ) ? $state['custom_post_meta'] : array() ) : array();
			$post_ids   = array_column( $posts, 'old_id' );
			$prod_ids   = array_column( $products, 'old_id' );
			$post_comments = ! empty( $features['post_comments'] ) ? $this->export_post_comments( ! empty( $features['posts'] ) ? $post_ids : null ) : array();
			$cpt_bundle = ! empty( $features['custom_post_types'] )
				? $this->export_custom_post_types(
					array_key_exists( 'selected_cpts', $state ) ? $state['selected_cpts'] : null,
					! empty( $features['seo_meta'] ),
					$att_ids,
					$html_blobs,
					isset( $state['custom_cpt_meta'] ) ? $state['custom_cpt_meta'] : array(),
					isset( $state['custom_term_meta'] ) ? $state['custom_term_meta'] : array(),
					empty( $state['enable_custom_meta'] )
				)
				: array( 'posts' => array(), 'taxonomies' => array(), 'schema' => array() );
			$reviews       = ! empty( $features['reviews'] ) ? $this->export_reviews( ! empty( $features['products'] ) ? $prod_ids : null ) : array();
			$coupons       = ! empty( $features['coupons'] ) ? $this->export_coupons() : array();
			$nav_menus     = ! empty( $features['nav_menus'] ) ? $this->export_nav_menus() : array( 'locations' => array(), 'menus' => array() );
			$site_settings = ! empty( $features['site_settings'] ) ? $this->export_site_settings() : array();

			$state['attachment_ids'] = $att_ids;
			$state['html_blobs']     = $html_blobs;
			$catalog_writes = array(
				'state.json'          => SM_Security::safe_json_encode( $state ),
				'attributes.json'     => SM_Security::safe_json_encode( $attributes, JSON_PRETTY_PRINT ),
				'taxonomies.json'     => SM_Security::safe_json_encode( $taxonomies, JSON_PRETTY_PRINT ),
				'products.json'       => SM_Security::safe_json_encode( $products, JSON_PRETTY_PRINT ),
				'posts.json'          => SM_Security::safe_json_encode( $posts, JSON_PRETTY_PRINT ),
				'pages.json'          => SM_Security::safe_json_encode( $pages, JSON_PRETTY_PRINT ),
				'post_comments.json'  => SM_Security::safe_json_encode( $post_comments, JSON_PRETTY_PRINT ),
				'custom_posts.json'   => SM_Security::safe_json_encode( $cpt_bundle['posts'], JSON_PRETTY_PRINT ),
				'cpt_taxonomies.json' => SM_Security::safe_json_encode( $cpt_bundle['taxonomies'], JSON_PRETTY_PRINT ),
				'cpt_schema.json'     => SM_Security::safe_json_encode( $cpt_bundle['schema'], JSON_PRETTY_PRINT ),
				'reviews.json'        => SM_Security::safe_json_encode( $reviews, JSON_PRETTY_PRINT ),
				'coupons.json'        => SM_Security::safe_json_encode( $coupons, JSON_PRETTY_PRINT ),
				'nav_menus.json'      => SM_Security::safe_json_encode( $nav_menus, JSON_PRETTY_PRINT ),
				'site_settings.json'  => SM_Security::safe_json_encode( $site_settings, JSON_PRETTY_PRINT ),
			);
			foreach ( $catalog_writes as $fname => $fcontent ) {
				if ( false === file_put_contents( $workspace . '/' . $fname, $fcontent, LOCK_EX ) ) {
					return array( 'success' => false, 'error' => 'خطا در نوشتن فایل موقت ' . $fname . ' روی دیسک.' );
				}
			}
			return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'catalog', 'next_phase' => 'orders', 'progress' => 65 );
		}

		if ( 'orders' === $phase ) {
			$users  = file_exists( $workspace . '/users.json' ) ? (array) json_decode( (string) file_get_contents( $workspace . '/users.json' ), true ) : array();
			$uids   = array_column( $users, 'old_id' );
			$orders = ! empty( $features['orders'] ) ? $this->export_orders( $uids, $features, isset( $state['custom_order_meta'] ) ? $state['custom_order_meta'] : array(), ! empty( $features['users'] ) ) : array();
			$stats  = $this->compute_customer_purchase_summary( $orders );
			foreach ( $users as &$u ) {
				$u['purchase_summary'] = isset( $stats[ $u['old_id'] ] ) ? $stats[ $u['old_id'] ] : array( 'total_order_count' => 0, 'paid_order_count' => 0, 'total_spent' => 0.0 );
			}
			unset( $u );
			if ( false === file_put_contents( $workspace . '/users.json', SM_Security::safe_json_encode( $users, JSON_PRETTY_PRINT ), LOCK_EX )
				|| false === file_put_contents( $workspace . '/orders.json', SM_Security::safe_json_encode( $orders, JSON_PRETTY_PRINT ), LOCK_EX ) ) {
				return array( 'success' => false, 'error' => 'خطا در نوشتن فایل‌های موقت سفارش‌ها روی دیسک.' );
			}
			return array( 'success' => true, 'job_id' => $job_id, 'phase' => 'orders', 'next_phase' => 'finalize', 'progress' => 85 );
		}

		$pass_key    = 'sm_export_pass_' . sanitize_key( $job_id );
		$tmp_cleanup = function () use ( $workspace, $pass_key, $job_id ) {
			if ( function_exists( 'delete_transient' ) ) {
				delete_transient( $pass_key );
			}
			unset( self::$ephemeral_passphrases[ $job_id ] );
			@unlink( $workspace . '/audit-runtime.log' );
			foreach ( array( 'state.json', 'users.json', 'orders.json', 'wallet.json', 'attributes.json', 'taxonomies.json', 'products.json', 'posts.json', 'pages.json', 'post_comments.json', 'custom_posts.json', 'cpt_taxonomies.json', 'cpt_schema.json', 'reviews.json', 'coupons.json', 'nav_menus.json', 'site_settings.json' ) as $tmp_json ) {
				if ( file_exists( $workspace . '/' . $tmp_json ) ) {
					@unlink( $workspace . '/' . $tmp_json );
				}
			}
		};

		try {
			if ( ! class_exists( 'ZipArchive' ) ) {
				return array( 'success' => false, 'error' => 'افزونه ZipArchive روی سرور فعال نیست.' );
			}
			$read_w = function ( $f ) use ( $workspace ) {
				return file_exists( $workspace . '/' . $f ) ? (array) json_decode( (string) file_get_contents( $workspace . '/' . $f ), true ) : array();
			};
			$users          = $read_w( 'users.json' );
			$orders         = $read_w( 'orders.json' );
			$wallet         = $read_w( 'wallet.json' );
			$attributes     = $read_w( 'attributes.json' );
			$taxonomies     = $read_w( 'taxonomies.json' );
			$products       = $read_w( 'products.json' );
			$posts          = $read_w( 'posts.json' );
			$pages          = $read_w( 'pages.json' );
			$post_comments  = $read_w( 'post_comments.json' );
			$custom_posts   = $read_w( 'custom_posts.json' );
			$cpt_taxonomies = $read_w( 'cpt_taxonomies.json' );
			$cpt_schema     = $read_w( 'cpt_schema.json' );
			$reviews        = $read_w( 'reviews.json' );
			$coupons        = $read_w( 'coupons.json' );
			$nav_menus      = $read_w( 'nav_menus.json' );
			$site_settings  = $read_w( 'site_settings.json' );
			$raw_media = ! empty( $features['original_media'] )
				? $this->media_filter->collect_referenced_media(
					isset( $state['attachment_ids'] ) ? $state['attachment_ids'] : array(),
					isset( $state['html_blobs'] ) ? $state['html_blobs'] : array()
				)
				: array();
			$media = array();
			foreach ( $raw_media as $m ) {
				$abs_path = isset( $m['abs_path'] ) ? (string) $m['abs_path'] : '';
				$zip_path = isset( $m['zip_path'] ) ? (string) $m['zip_path'] : '';
				if ( '' !== $abs_path && file_exists( $abs_path ) && is_readable( $abs_path ) && SM_Security::is_safe_zip_entry_path( $zip_path ) ) {
					$m['sha256'] = SM_Security::file_sha256( $abs_path );
					$media[]     = $m;
				} else {
					$this->logger->warning( 'Media excluded from export archive (unreadable or unsafe path)', array( 'zip_path' => $zip_path ) );
				}
			}

			$audit = array( 'status' => 'SKIPPED', 'verified_users' => count( $users ), 'errors' => array() );
			if ( ! empty( $features['audit_verification'] ) ) {
				$verifier = new SM_Verifier();
				$audit    = $verifier->verify_export_bundle(
					array(
						'expected_users'        => isset( $state['expected_users'] ) ? (int) $state['expected_users'] : count( $users ),
						'expected_products'     => count( $products ),
						'expected_posts'        => count( $posts ),
						'expected_pages'        => count( $pages ),
						'expected_custom_posts' => count( $custom_posts ),
						'expected_orders'       => count( $orders ),
					),
					array(
						'users'        => $users,
						'products'     => $products,
						'posts'        => $posts,
						'pages'        => $pages,
						'custom_posts' => $custom_posts,
						'orders'       => $orders,
					),
					$allowed_roles
				);
			}

			$datasets = array(
				'data/users.json'          => $users,
				'data/orders.json'         => $orders,
				'data/wallet.json'         => $wallet,
				'data/attributes.json'     => $attributes,
				'data/taxonomies.json'     => $taxonomies,
				'data/products.json'       => $products,
				'data/posts.json'          => $posts,
				'data/pages.json'          => $pages,
				'data/post_comments.json'  => $post_comments,
				'data/custom_posts.json'   => $custom_posts,
				'data/cpt_taxonomies.json' => $cpt_taxonomies,
				'data/cpt_schema.json'     => $cpt_schema,
				'data/reviews.json'        => $reviews,
				'data/coupons.json'        => $coupons,
				'data/nav_menus.json'      => $nav_menus,
				'data/site_settings.json'  => $site_settings,
				'data/media.json'          => array_map( function ( $m ) { unset( $m['abs_path'] ); return $m; }, $media ),
			);

			$enc_pass = '';
			if ( ! empty( $state['has_encryption'] ) ) {
				if ( function_exists( 'get_transient' ) ) {
					$tr_pass = get_transient( $pass_key );
					if ( is_string( $tr_pass ) ) {
						$enc_pass = $tr_pass;
					}
				}
				if ( '' === $enc_pass && isset( self::$ephemeral_passphrases[ $job_id ] ) ) {
					$enc_pass = (string) self::$ephemeral_passphrases[ $job_id ];
				}
				if ( '' === $enc_pass && ! empty( $options['encryption_passphrase'] ) ) {
					$enc_pass = (string) $options['encryption_passphrase'];
				}
				if ( strlen( $enc_pass ) < 8 ) {
					return array( 'success' => false, 'error' => 'رمز عبور موقت رمزنگاری منقضی شده است. لطفاً استخراج را مجدداً شروع کنید.' );
				}
			} elseif ( ! empty( $state['encryption_passphrase'] ) ) {
				$enc_pass = (string) $state['encryption_passphrase'];
			}

			$is_enc     = ( '' !== $enc_pass && strlen( $enc_pass ) >= 8 && SM_Crypto::is_available() );
			$safe_lbl   = ! empty( $state['export_label'] ) ? preg_replace( '/[^a-z0-9\-]/', '', strtolower( (string) $state['export_label'] ) ) : '';
			$safe_lbl   = substr( (string) $safe_lbl, 0, 32 );
			$zip_filename = 'site-mover-export-' . ( '' !== $safe_lbl ? $safe_lbl . '-' : '' ) . gmdate( 'Ymd-His' ) . '.zip';
			$zip_path     = $workspace . '/' . $zip_filename;
			$zip          = new ZipArchive();
			if ( true !== $zip->open( $zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE ) ) {
				@unlink( $zip_path );
				return array( 'success' => false, 'error' => 'ایجاد فایل ZIP با خطا مواجه شد.' );
			}
			$checksums = array();
			foreach ( $datasets as $entry_name => $payload ) {
				$json = SM_Security::safe_json_encode( $payload, JSON_PRETTY_PRINT );
				if ( $is_enc ) {
					$enc_blob = SM_Crypto::encrypt_string( $json, $enc_pass );
					if ( false === $enc_blob ) {
						$zip->close();
						@unlink( $zip_path );
						return array( 'success' => false, 'error' => 'خطا در رمزنگاری AES-256-GCM فایل: ' . $entry_name );
					}
					if ( true !== $zip->addFromString( $entry_name, $enc_blob ) ) {
						$zip->close();
						@unlink( $zip_path );
						return array( 'success' => false, 'error' => 'خطا در افزودن فایل به ZIP: ' . $entry_name );
					}
					$checksums[ $entry_name ] = hash( 'sha256', $enc_blob );
				} else {
					if ( true !== $zip->addFromString( $entry_name, $json ) ) {
						$zip->close();
						@unlink( $zip_path );
						return array( 'success' => false, 'error' => 'خطا در افزودن فایل به ZIP: ' . $entry_name );
					}
					$checksums[ $entry_name ] = hash( 'sha256', $json );
				}
			}
			$added_files = 0;
			foreach ( $media as $m ) {
				if ( true === $zip->addFile( $m['abs_path'], $m['zip_path'] ) ) {
					$checksums[ $m['zip_path'] ] = $m['sha256'];
					$added_files++;
					if ( 0 === $added_files % 200 ) {
						if ( false === $zip->close() ) {
							@unlink( $zip_path );
							return array( 'success' => false, 'error' => 'خطا در بستن موقت فایل ZIP (احتمال پر بودن فضای دیسک یا قفل فایل).' );
						}
						if ( true !== $zip->open( $zip_path, ZipArchive::CREATE ) ) {
							@unlink( $zip_path );
							return array( 'success' => false, 'error' => 'خطا در بازگشایی فایل ZIP برای ادامه افزودن رسانه‌ها.' );
						}
						if ( function_exists( 'gc_collect_cycles' ) ) {
							gc_collect_cycles();
						}
					}
				} else {
					$this->logger->warning( 'ZipArchive::addFile failed for media entry', array( 'zip_path' => $m['zip_path'] ) );
				}
			}

			$menus_cnt    = isset( $nav_menus['menus'] ) && is_array( $nav_menus['menus'] ) ? count( $nav_menus['menus'] ) : 0;
			$settings_cnt = ( isset( $site_settings['options'] ) ? count( (array) $site_settings['options'] ) : 0 )
				+ ( isset( $site_settings['page_refs'] ) ? count( (array) $site_settings['page_refs'] ) : 0 );

			$manifest = array(
				'schema_version'    => '7.0.0',
				'plugin_version'    => defined( 'SM_VERSION' ) ? SM_VERSION : '7.0.1',
				'generated_at'      => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
				'source_site'       => site_url(),
				'encrypted'         => $is_enc,
				'encryption'        => $is_enc ? SM_Crypto::create_passphrase_verifier( $enc_pass ) : null,
				'anonymized'        => $this->anonymize_pii,
				'date_range'        => array( 'from' => $this->date_from, 'to' => $this->date_to ),
				'allowed_roles'     => $allowed_roles,
				'included_features' => $features,
				'cpt_summary'       => $cpt_schema,
				'custom_meta'       => array(
					'user'    => isset( $state['custom_user_meta'] ) ? $state['custom_user_meta'] : array(),
					'product' => isset( $state['custom_product_meta'] ) ? $state['custom_product_meta'] : array(),
					'post'    => isset( $state['custom_post_meta'] ) ? $state['custom_post_meta'] : array(),
					'cpt'     => isset( $state['custom_cpt_meta'] ) ? $state['custom_cpt_meta'] : array(),
					'order'   => isset( $state['custom_order_meta'] ) ? $state['custom_order_meta'] : array(),
					'term'    => isset( $state['custom_term_meta'] ) ? $state['custom_term_meta'] : array(),
				),
				'counts'            => array(
					'users'          => count( $users ),
					'orders'         => count( $orders ),
					'wallet'         => count( $wallet ),
					'attributes'     => count( $attributes ),
					'taxonomies'     => count( $taxonomies ),
					'products'       => count( $products ),
					'posts'          => count( $posts ),
					'pages'          => count( $pages ),
					'post_comments'  => count( $post_comments ),
					'custom_posts'   => count( $custom_posts ),
					'cpt_taxonomies' => count( $cpt_taxonomies ),
					'reviews'        => count( $reviews ),
					'coupons'        => count( $coupons ),
					'nav_menus'      => $menus_cnt,
					'site_settings'  => $settings_cnt,
					'media'          => count( $media ),
				),
				'export_audit'      => $audit,
				'checksums'         => $checksums,
			);

			$zip->addFromString( 'manifest.json', SM_Security::safe_json_encode( $manifest, JSON_PRETTY_PRINT ) );
			$this->logger->load_log_file( $workspace . '/audit-runtime.log' );
			$zip->addFromString( 'audit-log.json', $this->logger->to_json() );
			if ( false === $zip->close() ) {
				@unlink( $zip_path );
				return array( 'success' => false, 'error' => 'خطا در ذخیره نهایی فایل ZIP (فضای دیسک یا دسترسی نوشتن را بررسی کنید).' );
			}
		} finally {
			$tmp_cleanup();
		}

		$dur = ! empty( $state['started_at'] ) ? round( microtime( true ) - (float) $state['started_at'], 2 ) : 0;
		if ( empty( $state['is_scheduled'] ) ) {
			SM_Rollback::record_history( array(
				'id'           => $job_id,
				'type'         => 'export',
				'status'       => ( 'FAILED' === $audit['status'] ) ? 'warning' : 'success',
				'duration_sec' => $dur,
				'source_site'  => site_url(),
				'summary'      => sprintf( 'بسته خروجی %s%s%s ایجاد شد.', $zip_filename, $is_enc ? ' [رمزنگاری AES-256]' : '', $this->anonymize_pii ? ' [ناشناس‌سازی PII]' : '' ),
				'counts'       => $manifest['counts'],
			) );
			SM_Scheduler::send_notification(
				'export',
				'استخراج تمیز Site Mover تکمیل شد',
				sprintf( 'فایل %s با موفقیت در %s ثانیه ایجاد شد.', $zip_filename, $dur ),
				$manifest['counts']
			);
		}

		return array(
			'success'      => true,
			'done'         => true,
			'phase'        => 'finalize',
			'progress'     => 100,
			'job_id'       => $job_id,
			'zip_filename' => $zip_filename,
			'zip_path'     => $zip_path,
			'encrypted'    => $is_enc,
			'anonymized'   => $this->anonymize_pii,
			'manifest'     => $manifest,
			'audit_report' => $audit,
		);
	}

	public function build_export_zip( $options = array() ) {
		$this->published_only      = ! empty( $options['export_published_only'] );
		$this->include_empty_terms = ! isset( $options['export_empty_terms'] ) || ! empty( $options['export_empty_terms'] );
		$r1 = $this->run_export_phase( '', 'init', $options );
		if ( empty( $r1['success'] ) ) {
			return $r1;
		}
		foreach ( array( 'users', 'catalog', 'orders' ) as $ph ) {
			$rp = $this->run_export_phase( $r1['job_id'], $ph, $options );
			if ( empty( $rp['success'] ) ) {
				return $rp;
			}
		}
		return $this->run_export_phase( $r1['job_id'], 'finalize', $options );
	}
}
