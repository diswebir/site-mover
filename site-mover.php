<?php
/**
 * Plugin Name:       Site Mover
 * Plugin URI:        https://github.com/diswebir/site-mover
 * Description:       Enterprise-grade clean migration, rebuild, and real-time HMAC sync toolkit for WordPress & WooCommerce with AES-256-GCM encryption, PII anonymizer, conflict resolution, nav menus, site settings, 301 redirect exporter, 1-click safe rollback, scheduled backups, multi-target sync, orphan detection, and WP-CLI.
 * Version:           7.1.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Disweb
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       site-mover
 * Domain Path:       /languages
 * WC requires at least: 7.0
 * WC tested up to:   9.5
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SM_VERSION', '7.1.0' );
define( 'SM_PLUGIN_FILE', __FILE__ );
define( 'SM_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'SM_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once SM_PLUGIN_DIR . 'includes/class-sm-autoloader.php';
SM_Autoloader::register();

add_action( 'init', function () {
	load_plugin_textdomain(
		'site-mover',
		false,
		dirname( plugin_basename( __FILE__ ) ) . '/languages'
	);
} );

/**
 * Fallback registration (priority 99, after all themes/plugins) for Custom Post Types
 * and custom taxonomies imported onto a clean WordPress site where the original CPT plugin
 * has not yet been installed, so imported CPT records and taxonomies appear immediately in WP Admin.
 */
add_action( 'init', function () {
	if ( function_exists( 'apply_filters' ) && ! apply_filters( 'sm_enable_fallback_cpt_registration', true ) ) {
		return;
	}
	$schema = get_option( 'sm_imported_cpt_schema', array() );
	if ( empty( $schema ) || ! is_array( $schema ) ) {
		return;
	}
	foreach ( $schema as $cpt ) {
		$slug = isset( $cpt['slug'] ) ? sanitize_key( (string) $cpt['slug'] ) : '';
		if ( '' === $slug ) {
			continue;
		}
		if ( SM_Meta_Scanner::is_allowed_cpt( $slug ) && ! post_type_exists( $slug ) ) {
			register_post_type( $slug, array(
				'label'        => ! empty( $cpt['label'] ) ? sanitize_text_field( wp_strip_all_tags( (string) $cpt['label'] ) ) : $slug,
				'public'       => true,
				'show_ui'      => true,
				'show_in_menu' => true,
				'show_in_rest' => true,
				'has_archive'  => true,
				'hierarchical' => ! empty( $cpt['hierarchical'] ),
				'supports'     => array( 'title', 'editor', 'thumbnail', 'excerpt', 'custom-fields', 'page-attributes' ),
			) );
		} elseif ( ! SM_Meta_Scanner::is_allowed_cpt( $slug ) && ! post_type_exists( $slug ) ) {
			continue;
		}
		foreach ( (array) ( isset( $cpt['taxonomies'] ) ? $cpt['taxonomies'] : array() ) as $tx ) {
			$tx_slug = isset( $tx['slug'] ) ? sanitize_key( (string) $tx['slug'] ) : '';
			if ( '' === $tx_slug || in_array( $tx_slug, SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ) ) {
				continue;
			}
			if ( ! taxonomy_exists( $tx_slug ) ) {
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
}, 99 );

add_action( 'before_woocommerce_init', function () {
	if ( class_exists( '\Automattic\WooCommerce\Utilities\FeaturesUtil' ) ) {
		\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'custom_order_tables', __FILE__, true );
	}
} );

add_filter( 'woocommerce_order_number', function ( $order_number, $order ) {
	if ( is_object( $order ) && method_exists( $order, 'get_meta' ) ) {
		$preserved = $order->get_meta( '_sm_source_order_number', true );
		if ( '' !== (string) $preserved ) {
			return (string) $preserved;
		}
	}
	return $order_number;
}, 20, 2 );

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	WP_CLI::add_command( 'site-mover', 'SM_CLI' );
}

add_action( 'plugins_loaded', function () {
	SM_Scheduler::init();
	$sync = new SM_Sync_Engine();
	$sync->init();
	if ( is_admin() ) {
		$admin = new SM_Admin();
		$admin->init();
	}
} );

if ( function_exists( 'register_deactivation_hook' ) ) {
	register_deactivation_hook( __FILE__, function () {
		SM_Scheduler::clear_all_crons();
		if ( function_exists( 'flush_rewrite_rules' ) ) {
			flush_rewrite_rules( false );
		}
	} );
}
