<?php
/**
 * Autoloader for Site Mover classes.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Autoloader {

	public static function register() {
		spl_autoload_register( array( __CLASS__, 'autoload' ) );
	}

	public static function autoload( $class_name ) {
		if ( strpos( $class_name, 'SM_' ) !== 0 ) {
			return;
		}
		$file_slug = strtolower( str_replace( '_', '-', $class_name ) );
		$path      = dirname( __FILE__ ) . '/class-' . $file_slug . '.php';
		if ( file_exists( $path ) ) {
			require_once $path;
		}
	}
}
