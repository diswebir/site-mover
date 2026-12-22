<?php
/**
 * Clean Uninstaller for Site Mover.
 * Removes temporary workspaces and plugin options so the rebuilt WordPress DB stays 100% spotless.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/includes/class-sm-security.php';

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
delete_transient( 'sm_sync_nonce_gc_lock' );

if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
	wp_clear_scheduled_hook( 'sm_cron_scheduled_export' );
	wp_clear_scheduled_hook( 'sm_cron_retry_failed_sync' );
}

global $wpdb;
if ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->options ) ) {
	$like = method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( 'sm_sync_nonce_' ) . '%' : 'sm_sync_nonce_%';
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $like ) );
}
