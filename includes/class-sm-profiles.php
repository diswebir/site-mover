<?php
/**
 * Reusable Export/Import Configuration Profiles & Multi-Target Live Sync Profiles (v7.0.0).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Profiles {

	const OPTION_PROFILES     = 'sm_saved_profiles';
	const OPTION_SYNC_TARGETS = 'sm_sync_targets';

	public static function get_all() {
		$all = function_exists( 'get_option' ) ? get_option( self::OPTION_PROFILES, array() ) : array();
		return is_array( $all ) ? $all : array();
	}

	public static function get( $slug ) {
		$all  = self::get_all();
		$slug = sanitize_key( (string) $slug );
		return isset( $all[ $slug ] ) && is_array( $all[ $slug ] ) ? $all[ $slug ] : null;
	}

	public static function save( $name, $config ) {
		$name = sanitize_text_field( trim( (string) $name ) );
		if ( '' === $name ) {
			return array( 'success' => false, 'message' => 'نام پروفایل نمی‌تواند خالی باشد.' );
		}
		$slug = sanitize_key( sanitize_title( $name ) );
		if ( '' === $slug ) {
			$slug = 'profile_' . substr( md5( $name ), 0, 8 );
		}
		$all  = self::get_all();
		$clean_cfg = array(
			'features'              => isset( $config['features'] ) ? array_values( array_unique( array_filter( array_map( 'sanitize_key', (array) $config['features'] ) ) ) ) : array(),
			'allowed_roles'         => SM_Security::sanitize_allowed_roles( isset( $config['allowed_roles'] ) ? $config['allowed_roles'] : array( 'customer' ), false ),
			'selected_cpts'         => isset( $config['selected_cpts'] ) ? array_values( array_unique( array_filter( array_map( 'sanitize_key', (array) $config['selected_cpts'] ) ) ) ) : array(),
			'enable_custom_meta'    => ! empty( $config['enable_custom_meta'] ),
			'export_label'          => isset( $config['export_label'] ) ? sanitize_title( (string) $config['export_label'] ) : '',
			'export_published_only' => ! empty( $config['export_published_only'] ),
			'export_empty_terms'    => ! isset( $config['export_empty_terms'] ) || ! empty( $config['export_empty_terms'] ),
			'export_date_from'      => isset( $config['export_date_from'] ) ? sanitize_text_field( (string) $config['export_date_from'] ) : '',
			'export_date_to'        => isset( $config['export_date_to'] ) ? sanitize_text_field( (string) $config['export_date_to'] ) : '',
			'export_order_statuses' => isset( $config['export_order_statuses'] ) ? array_values( array_unique( array_filter( array_map( 'sanitize_key', (array) $config['export_order_statuses'] ) ) ) ) : array(),
			'anonymize_pii'         => ! empty( $config['anonymize_pii'] ),
		);
		$all[ $slug ] = array(
			'slug'       => $slug,
			'name'       => $name,
			'updated_at' => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'config'     => $clean_cfg,
		);
		if ( count( $all ) > 30 ) {
			$all = array_slice( $all, -30, 30, true );
		}
		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_PROFILES, $all, false );
		}
		return array( 'success' => true, 'profile' => $all[ $slug ], 'profiles' => array_values( $all ) );
	}

	public static function delete( $slug ) {
		$slug = sanitize_key( (string) $slug );
		$all  = self::get_all();
		if ( isset( $all[ $slug ] ) ) {
			unset( $all[ $slug ] );
			if ( function_exists( 'update_option' ) ) {
				update_option( self::OPTION_PROFILES, $all, false );
			}
		}
		return array( 'success' => true, 'profiles' => array_values( $all ) );
	}

	/**
	 * Multi-Target Live Sync Destination Profiles (e.g., Staging, New Production, Mirror).
	 */
	public static function get_sync_targets() {
		$all = function_exists( 'get_option' ) ? get_option( self::OPTION_SYNC_TARGETS, array() ) : array();
		return is_array( $all ) ? $all : array();
	}

	public static function save_sync_target( $label, $target_cfg ) {
		$label = sanitize_text_field( trim( (string) $label ) );
		if ( '' === $label ) {
			return array( 'success' => false, 'message' => 'نام مقصد همگام‌سازی الزامی است.' );
		}
		$id = sanitize_key( sanitize_title( $label ) );
		if ( '' === $id ) {
			$id = 'target_' . substr( md5( $label ), 0, 8 );
		}
		$raw_url = isset( $target_cfg['remote_url'] ) ? trim( (string) $target_cfg['remote_url'] ) : '';
		if ( '' !== $raw_url && ! preg_match( '#^https?://#i', $raw_url ) ) {
			$raw_url = 'https://' . ltrim( $raw_url, '/' );
		}
		$remote_url = '' !== $raw_url ? rtrim( esc_url_raw( $raw_url ), '/' ) : '';
		$secret     = isset( $target_cfg['shared_secret'] ) ? preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $target_cfg['shared_secret'] ) : '';
		if ( '' === $remote_url || strlen( $secret ) < 24 ) {
			return array( 'success' => false, 'message' => 'آدرس مقصد معتبر و کلید مشترک حداقل ۲۴ کاراکتری الزامی است.' );
		}
		$all        = self::get_sync_targets();
		$all[ $id ] = array(
			'id'               => $id,
			'label'            => $label,
			'remote_url'       => $remote_url,
			'shared_secret'    => $secret,
			'ssl_verify'       => ! isset( $target_cfg['ssl_verify'] ) || ! empty( $target_cfg['ssl_verify'] ),
			'allow_local_sync' => ! empty( $target_cfg['allow_local_sync'] ),
			'published_only'   => ! empty( $target_cfg['published_only'] ),
			'updated_at'       => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
		);
		if ( count( $all ) > 15 ) {
			$all = array_slice( $all, -15, 15, true );
		}
		if ( function_exists( 'update_option' ) ) {
			update_option( self::OPTION_SYNC_TARGETS, $all, false );
		}
		return array( 'success' => true, 'target' => $all[ $id ], 'targets' => array_values( $all ) );
	}

	public static function delete_sync_target( $id ) {
		$id  = sanitize_key( (string) $id );
		$all = self::get_sync_targets();
		if ( isset( $all[ $id ] ) ) {
			unset( $all[ $id ] );
			if ( function_exists( 'update_option' ) ) {
				update_option( self::OPTION_SYNC_TARGETS, $all, false );
			}
		}
		return array( 'success' => true, 'targets' => array_values( $all ) );
	}

	public static function activate_sync_target( $id ) {
		$id  = sanitize_key( (string) $id );
		$all = self::get_sync_targets();
		if ( empty( $all[ $id ] ) ) {
			return array( 'success' => false, 'message' => 'پروفایل مقصد موردنظر یافت نشد.' );
		}
		$t       = $all[ $id ];
		$current = SM_Sync_Engine::get_settings();
		$merged  = array_merge( $current, array(
			'mode'             => 'source',
			'remote_url'       => $t['remote_url'],
			'shared_secret'    => $t['shared_secret'],
			'ssl_verify'       => ! empty( $t['ssl_verify'] ),
			'allow_local_sync' => ! empty( $t['allow_local_sync'] ),
			'published_only'   => ! empty( $t['published_only'] ),
			'active_target_id' => $id,
		) );
		$saved = SM_Sync_Engine::save_settings( $merged );
		return array( 'success' => true, 'settings' => $saved, 'target' => $t );
	}
}
