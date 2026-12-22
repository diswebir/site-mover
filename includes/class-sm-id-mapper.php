<?php
/**
 * Persistent ID Mapping Registry (v7.0.0) with Atomic Disk Persistence (LOCK_EX) for Chunked AJAX.
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_ID_Mapper {

	private $map = array(
		'user'      => array(),
		'term'      => array(),
		'cpt_term'  => array(),
		'media'     => array(),
		'product'   => array(),
		'variation' => array(),
		'post'      => array(),
		'page'      => array(),
		'comment'   => array(),
		'order'     => array(),
		'coupon'    => array(),
		'nav_menu'  => array(),
		'menu_item' => array(),
	);

	public function set( $type, $old_id, $new_id ) {
		$old = (int) $old_id;
		$new = (int) $new_id;
		if ( $old > 0 && $new > 0 ) {
			if ( ! isset( $this->map[ $type ] ) ) {
				$this->map[ $type ] = array();
			}
			$this->map[ $type ][ $old ] = $new;
		}
	}

	public function get( $type, $old_id ) {
		$old = (int) $old_id;
		return isset( $this->map[ $type ][ $old ] ) ? (int) $this->map[ $type ][ $old ] : 0;
	}

	public function export_state() {
		return $this->map;
	}

	public function load_state( $state ) {
		if ( is_array( $state ) ) {
			$this->map = array_merge( $this->map, $state );
		}
	}

	public function save_to_file( $filepath ) {
		return false !== file_put_contents( $filepath, SM_Security::safe_json_encode( $this->map ), LOCK_EX );
	}

	public function load_from_file( $filepath ) {
		if ( file_exists( $filepath ) ) {
			$decoded = json_decode( file_get_contents( $filepath ), true );
			if ( is_array( $decoded ) ) {
				$this->load_state( $decoded );
			}
		}
	}
}
