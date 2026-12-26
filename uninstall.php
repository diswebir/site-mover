<?php
/**
 * Clean Uninstaller for Site Mover.
 * Removes temporary workspaces and plugin options so the rebuilt WordPress DB stays 100% spotless.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/includes/class-sm-security.php';

$sm_uninstall_single_site = function () {
	delete_option( 'sm_saved_settings' );

	$upload = wp_upload_dir();
	if ( ! empty( $upload['basedir'] ) ) {
		$base = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );
		SM_Security::cleanup_directory( $base . '/site-mover-tmp' );
		SM_Security::cleanup_directory( $base . '/site-mover-inbox' );
	}
	delete_option( 'sm_imported_cpt_schema' );
	delete_option( 'sm_sync_settings' );
	delete_option( 'sm_sync_log' );
	delete_option( 'sm_sync_failed_queue' );
	delete_option( 'sm_migration_history' );
	delete_option( 'sm_import_journals' );
	delete_option( 'sm_saved_profiles' );
	delete_option( 'sm_sync_targets' );
	delete_option( 'sm_schedule_settings' );
	delete_option( 'sm_notification_settings' );
	delete_option( 'sm_sync_retry_lock' );
	delete_option( 'sm_sched_export_lock' );
	delete_transient( 'sm_sync_nonce_gc_lock' );
	delete_transient( 'sm_sync_auth_err_throttle' );

	if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
		wp_clear_scheduled_hook( 'sm_cron_scheduled_export' );
		wp_clear_scheduled_hook( 'sm_cron_retry_failed_sync' );
	}

	global $wpdb;
	if ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->options ) ) {
		$nonce_like   = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( 'sm_sync_nonce_' ) . '%' : 'sm_sync_nonce_%';
		$pass_like    = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( '_transient_sm_export_pass_' ) . '%' : '_transient_sm_export_pass_%';
		$pto_like     = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( '_transient_timeout_sm_export_pass_' ) . '%' : '_transient_timeout_sm_export_pass_%';
		$journal_like = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( 'sm_import_journal_' ) . '%' : 'sm_import_journal_%';
		$xfer_like    = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( '_transient_sm_xfer_session_' ) . '%' : '_transient_sm_xfer_session_%';
		$xto_like     = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( '_transient_timeout_sm_xfer_session_' ) . '%' : '_transient_timeout_sm_xfer_session_%';
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s", $nonce_like, $pass_like, $pto_like, $journal_like, $xfer_like, $xto_like ) );
	}

	if ( function_exists( 'flush_rewrite_rules' ) ) {
		flush_rewrite_rules( false );
	}
};

if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'get_sites' ) && function_exists( 'switch_to_blog' ) && function_exists( 'restore_current_blog' ) ) {
	$sites = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
	foreach ( (array) $sites as $blog_id ) {
		switch_to_blog( (int) $blog_id );
		try {
			$sm_uninstall_single_site();
		} finally {
			restore_current_blog();
		}
	}
} else {
	$sm_uninstall_single_site();
}
