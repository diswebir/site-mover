<?php
/**
 * Complete Lightweight WordPress & WooCommerce Mock Harness (v2.0.0)
 * Enables running `php tests/run-tests.php` standalone on any PHP 7.4-8.3 environment.
 */

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', dirname( __DIR__ ) . '/' );
}
if ( ! defined( 'WP_CONTENT_DIR' ) ) {
	define( 'WP_CONTENT_DIR', sys_get_temp_dir() . '/sm_mock_wp_content' );
}
if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}
if ( ! defined( 'OBJECT' ) ) {
	define( 'OBJECT', 'OBJECT' );
}

class SM_Mock_State {
	public static $users            = array();
	public static $user_meta        = array();
	public static $posts            = array();
	public static $post_meta        = array();
	public static $terms            = array();
	public static $term_meta        = array();
	public static $orders           = array();
	public static $comments         = array();
	public static $comment_meta     = array();
	public static $options          = array();
	public static $transients       = array();
	public static $http_calls       = array();
	public static $attachments      = array();
	public static $attachment_meta  = array();
	public static $object_terms     = array();
	public static $nav_menus        = array();
	public static $nav_menu_items   = array();
	public static $theme_mods       = array();
	public static $emails           = array();
	public static $cache_deletes    = array();
	public static $http_force_fail  = false;
	public static $http_handler     = null;
	public static $current_user_cap = true;
	public static $nonce_valid      = true;
	public static $next_id          = 1000;
	public static $site_url         = 'https://oldshop.example.com';
	public static $upload_basedir   = '';
	public static $upload_baseurl   = 'https://oldshop.example.com/wp-content/uploads';

	public static function reset( $site_url = 'https://oldshop.example.com' ) {
		self::$users            = array();
		self::$user_meta        = array();
		self::$posts            = array();
		self::$post_meta        = array();
		self::$terms            = array();
		self::$term_meta        = array();
		self::$orders           = array();
		self::$comments         = array();
		self::$comment_meta     = array();
		self::$options          = array( 'siteurl' => $site_url, 'home' => $site_url );
		self::$transients       = array();
		self::$http_calls       = array();
		self::$attachments      = array();
		self::$attachment_meta  = array();
		self::$object_terms     = array();
		self::$nav_menus        = array();
		self::$nav_menu_items   = array();
		self::$theme_mods       = array();
		self::$emails           = array();
		self::$cache_deletes    = array();
		self::$http_force_fail  = false;
		self::$http_handler     = null;
		self::$current_user_cap = true;
		self::$nonce_valid      = true;
		self::$next_id          = 1000;
		self::$site_url         = $site_url;
		self::$upload_basedir   = sys_get_temp_dir() . '/sm_mock_uploads_' . getmypid();
		self::$upload_baseurl   = rtrim( $site_url, '/' ) . '/wp-content/uploads';
		if ( ! is_dir( self::$upload_basedir ) ) {
			mkdir( self::$upload_basedir, 0777, true );
		}
	}

	public static function next_id() {
		return ++self::$next_id;
	}
}

class SM_Mock_WPDB {
	public $prefix  = 'wp_';
	public $users   = 'wp_users';
	public $posts   = 'wp_posts';
	public $options = 'wp_options';
	public $queries = array();

	public function prepare( $query, ...$args ) {
		return vsprintf( str_replace( array( '%s', '%d', '%f' ), array( "'%s'", '%d', '%f' ), $query ), $args );
	}

	public function query( $sql ) {
		$this->queries[] = $sql;
		if ( preg_match( "/UPDATE\s+wp_users\s+SET\s+user_pass\s*=\s*'([^']+)'\s+WHERE\s+ID\s*=\s*(\d+)/i", $sql, $m ) ) {
			$uid = (int) $m[2];
			if ( isset( SM_Mock_State::$users[ $uid ] ) ) {
				SM_Mock_State::$users[ $uid ]->user_pass = $m[1];
				return 1;
			}
		}
		if ( preg_match( "/INSERT\s+IGNORE\s+INTO\s+wp_options\s*\([^)]+\)\s*VALUES\s*\(\s*'([^']+)'\s*,\s*'([^']*)'/i", $sql, $m ) ) {
			$opt_key = $m[1];
			$opt_val = $m[2];
			if ( array_key_exists( $opt_key, SM_Mock_State::$options ) ) {
				return 0;
			}
			SM_Mock_State::$options[ $opt_key ] = $opt_val;
			return 1;
		}
		if ( preg_match( "/DELETE\s+FROM\s+wp_options\s+WHERE\s+option_name\s+LIKE\s+'([^']+)'/i", $sql, $m ) ) {
			$prefix  = rtrim( str_replace( '\\_', '_', $m[1] ), '%' );
			$cutoff  = null;
			if ( preg_match( '/<\s*(\d+)/', $sql, $cm ) ) {
				$cutoff = (int) $cm[1];
			}
			$deleted = 0;
			foreach ( SM_Mock_State::$options as $k => $v ) {
				if ( strpos( $k, $prefix ) === 0 ) {
					if ( null === $cutoff || (int) $v < $cutoff ) {
						unset( SM_Mock_State::$options[ $k ] );
						$deleted++;
					}
				}
			}
			return $deleted;
		}
		if ( preg_match( "/DELETE\s+FROM\s+wp_options\s+WHERE\s+option_name\s*=\s*'([^']+)'\s+AND\s+option_value\s*=\s*'([^']*)'/i", $sql, $m ) ) {
			$k = $m[1];
			$v = $m[2];
			if ( array_key_exists( $k, SM_Mock_State::$options ) && (string) SM_Mock_State::$options[ $k ] === $v ) {
				unset( SM_Mock_State::$options[ $k ] );
				return 1;
			}
			return 0;
		}
		if ( preg_match( "/DELETE\s+FROM\s+wp_options\s+WHERE\s+option_name\s*=\s*'([^']+)'/i", $sql, $m ) ) {
			if ( array_key_exists( $m[1], SM_Mock_State::$options ) ) {
				unset( SM_Mock_State::$options[ $m[1] ] );
				return 1;
			}
			return 0;
		}
		return 1;
	}

	public function get_var( $sql ) {
		if ( preg_match( "/SELECT\s+option_value\s+FROM\s+wp_options\s+WHERE\s+option_name\s*=\s*'([^']+)'/i", $sql, $m ) ) {
			return isset( SM_Mock_State::$options[ $m[1] ] ) ? SM_Mock_State::$options[ $m[1] ] : null;
		}
		return null;
	}

	public function get_results( $sql, $output = OBJECT ) {
		return array();
	}

	public function insert( $table, $data, $format = null ) {
		return 1;
	}
}

global $wpdb;
$wpdb = new SM_Mock_WPDB();

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public $code;
		public $message;
		public function __construct( $code = '', $message = '' ) {
			$this->code    = $code;
			$this->message = $message;
		}
		public function get_error_message() { return $this->message; }
		public function get_error_code() { return $this->code; }
	}
}

if ( ! class_exists( 'WP_User' ) ) {
	class WP_User {
		public $ID;
		public $user_login;
		public $user_email;
		public $user_pass;
		public $display_name;
		public $first_name = '';
		public $last_name  = '';
		public $user_registered = '2025-01-15 10:00:00';
		public $roles = array();
		public $caps    = array();
		public $allcaps = array();
		public function __construct( $data = array() ) {
			foreach ( $data as $k => $v ) {
				$this->$k = $v;
			}
		}
	}
}

if ( ! function_exists( 'is_wp_error' ) ) { function is_wp_error( $t ) { return $t instanceof WP_Error; } }
if ( ! function_exists( 'add_filter' ) ) { function add_filter( $h, $cb, $p = 10, $a = 1 ) { return true; } }
if ( ! function_exists( 'remove_filter' ) ) { function remove_filter( $h, $cb, $p = 10 ) { return true; } }
if ( ! function_exists( 'add_action' ) ) { function add_action( $h, $cb, $p = 10, $a = 1 ) { return true; } }
if ( ! function_exists( 'current_user_can' ) ) { function current_user_can( $cap ) { return SM_Mock_State::$current_user_cap; } }
if ( ! function_exists( 'check_ajax_referer' ) ) { function check_ajax_referer( $a, $q = false, $d = true ) { return SM_Mock_State::$nonce_valid; } }
if ( ! function_exists( 'sanitize_text_field' ) ) { function sanitize_text_field( $s ) { return trim( strip_tags( (string) $s ) ); } }
if ( ! function_exists( 'sanitize_key' ) ) { function sanitize_key( $k ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $k ) ); } }
if ( ! function_exists( 'sanitize_user' ) ) { function sanitize_user( $u, $strict = false ) { return preg_replace( '/[^a-zA-Z0-9_\.\-@]/', '', (string) $u ); } }
if ( ! function_exists( 'sanitize_title' ) ) { function sanitize_title( $t ) { return strtolower( preg_replace( '/\s+/', '-', trim( (string) $t ) ) ); } }
if ( ! function_exists( 'sanitize_email' ) ) { function sanitize_email( $e ) { return filter_var( trim( (string) $e ), FILTER_SANITIZE_EMAIL ); } }
if ( ! function_exists( 'is_email' ) ) { function is_email( $e ) { return (bool) filter_var( $e, FILTER_VALIDATE_EMAIL ); } }
if ( ! function_exists( 'wp_kses_post' ) ) { function wp_kses_post( $s ) { return (string) $s; } }
if ( ! function_exists( 'maybe_unserialize' ) ) { function maybe_unserialize( $v ) { return is_string( $v ) && preg_match( '/^(a|O|s|i|b|d):/', $v ) ? @unserialize( $v ) : $v; } }
if ( ! function_exists( 'wp_unslash' ) ) {
	function wp_unslash( $v ) {
		if ( is_array( $v ) ) {
			return array_map( 'wp_unslash', $v );
		}
		return is_string( $v ) ? stripslashes( $v ) : $v;
	}
}
if ( ! function_exists( 'esc_html' ) ) { function esc_html( $t ) { return htmlspecialchars( (string) $t, ENT_QUOTES, 'UTF-8' ); } }
if ( ! function_exists( 'esc_attr' ) ) { function esc_attr( $t ) { return htmlspecialchars( (string) $t, ENT_QUOTES, 'UTF-8' ); } }
if ( ! function_exists( 'esc_url' ) ) { function esc_url( $u ) { return filter_var( (string) $u, FILTER_SANITIZE_URL ); } }
if ( ! function_exists( 'wp_upload_dir' ) ) { function wp_upload_dir() { return array( 'basedir' => SM_Mock_State::$upload_basedir, 'baseurl' => SM_Mock_State::$upload_baseurl ); } }
if ( ! function_exists( 'site_url' ) ) { function site_url( $p = '' ) { return rtrim( SM_Mock_State::$site_url, '/' ) . '/' . ltrim( $p, '/' ); } }
if ( ! function_exists( 'wp_mkdir_p' ) ) { function wp_mkdir_p( $t ) { return is_dir( $t ) || mkdir( $t, 0777, true ); } }
if ( ! function_exists( 'get_users' ) ) {
	function get_users( $args = array() ) {
		$out = array_values( SM_Mock_State::$users );
		if ( ! empty( $args['role__in'] ) ) {
			$allowed = (array) $args['role__in'];
			$out     = array_values( array_filter( $out, function ( $u ) use ( $allowed ) {
				return ! empty( array_intersect( (array) $u->roles, $allowed ) );
			} ) );
		}
		return $out;
	}
}
if ( ! function_exists( 'get_user_by' ) ) {
	function get_user_by( $field, $value ) {
		foreach ( SM_Mock_State::$users as $u ) {
			if ( 'email' === $field && strtolower( $u->user_email ) === strtolower( $value ) ) { return $u; }
			if ( 'login' === $field && $u->user_login === $value ) { return $u; }
			if ( 'id' === $field && (int) $u->ID === (int) $value ) { return $u; }
		}
		return false;
	}
}
if ( ! function_exists( 'get_user_meta' ) ) {
	function get_user_meta( $uid, $key = '', $single = false ) {
		$meta = isset( SM_Mock_State::$user_meta[ $uid ] ) ? SM_Mock_State::$user_meta[ $uid ] : array();
		if ( '' === $key ) {
			$wrapped = array();
			foreach ( $meta as $k => $v ) { $wrapped[ $k ] = array( $v ); }
			return $wrapped;
		}
		if ( ! isset( $meta[ $key ] ) ) { return $single ? '' : array(); }
		return $single ? $meta[ $key ] : array( $meta[ $key ] );
	}
}
if ( ! function_exists( 'update_user_meta' ) ) { function update_user_meta( $uid, $k, $v ) { SM_Mock_State::$user_meta[ $uid ][ $k ] = $v; return true; } }
if ( ! function_exists( 'get_post_meta' ) ) {
	function get_post_meta( $pid, $key = '', $single = false ) {
		$meta = isset( SM_Mock_State::$post_meta[ $pid ] ) ? SM_Mock_State::$post_meta[ $pid ] : array();
		if ( '' === $key ) { return $meta; }
		if ( ! isset( $meta[ $key ] ) ) { return $single ? '' : array(); }
		return $single ? $meta[ $key ][0] : $meta[ $key ];
	}
}
if ( ! function_exists( 'update_post_meta' ) ) { function update_post_meta( $pid, $k, $v ) { SM_Mock_State::$post_meta[ $pid ][ $k ] = array( $v ); return true; } }
if ( ! function_exists( 'add_post_meta' ) ) { function add_post_meta( $pid, $k, $v, $unique = false ) { SM_Mock_State::$post_meta[ $pid ][ $k ][] = $v; return true; } }
if ( ! function_exists( 'update_comment_meta' ) ) { function update_comment_meta( $cid, $k, $v ) { SM_Mock_State::$comment_meta[ $cid ][ $k ] = $v; return true; } }
if ( ! function_exists( 'get_comment_meta' ) ) { function get_comment_meta( $cid, $k, $s = false ) { return isset( SM_Mock_State::$comment_meta[ $cid ][ $k ] ) ? SM_Mock_State::$comment_meta[ $cid ][ $k ] : ''; } }
if ( ! function_exists( 'wp_insert_user' ) ) {
	function wp_insert_user( $data ) {
		$id = SM_Mock_State::next_id();
		$u  = new WP_User( array(
			'ID'              => $id,
			'user_login'      => $data['user_login'],
			'user_email'      => $data['user_email'],
			'user_pass'       => isset( $data['user_pass'] ) ? $data['user_pass'] : '',
			'display_name'    => isset( $data['display_name'] ) ? $data['display_name'] : $data['user_login'],
			'first_name'      => isset( $data['first_name'] ) ? $data['first_name'] : '',
			'last_name'       => isset( $data['last_name'] ) ? $data['last_name'] : '',
			'user_registered' => isset( $data['user_registered'] ) ? $data['user_registered'] : '2026-01-01 00:00:00',
			'roles'           => array( isset( $data['role'] ) ? $data['role'] : 'customer' ),
		) );
		SM_Mock_State::$users[ $id ] = $u;
		return $id;
	}
}
if ( ! function_exists( 'wp_insert_post' ) ) {
	function wp_insert_post( $data, $wp_error = false ) {
		$id = ! empty( $data['ID'] ) ? (int) $data['ID'] : SM_Mock_State::next_id();
		$post = (object) array(
			'ID'                => $id,
			'post_type'         => isset( $data['post_type'] ) ? $data['post_type'] : 'post',
			'post_title'        => isset( $data['post_title'] ) ? $data['post_title'] : '',
			'post_name'         => isset( $data['post_name'] ) ? $data['post_name'] : sanitize_title( isset( $data['post_title'] ) ? $data['post_title'] : '' ),
			'post_content'      => isset( $data['post_content'] ) ? $data['post_content'] : '',
			'post_excerpt'      => isset( $data['post_excerpt'] ) ? $data['post_excerpt'] : '',
			'post_status'       => isset( $data['post_status'] ) ? $data['post_status'] : 'publish',
			'post_author'       => isset( $data['post_author'] ) ? (int) $data['post_author'] : 1,
			'post_parent'       => isset( $data['post_parent'] ) ? (int) $data['post_parent'] : 0,
			'menu_order'        => isset( $data['menu_order'] ) ? (int) $data['menu_order'] : 0,
			'comment_status'    => isset( $data['comment_status'] ) ? $data['comment_status'] : 'open',
			'ping_status'       => isset( $data['ping_status'] ) ? $data['ping_status'] : 'closed',
			'post_date'         => isset( $data['post_date'] ) ? $data['post_date'] : '2026-01-01 10:00:00',
			'post_date_gmt'     => isset( $data['post_date_gmt'] ) ? $data['post_date_gmt'] : '2026-01-01 10:00:00',
			'post_modified'     => isset( $data['post_modified'] ) ? $data['post_modified'] : '2026-01-01 10:00:00',
			'post_modified_gmt' => isset( $data['post_modified_gmt'] ) ? $data['post_modified_gmt'] : '2026-01-01 10:00:00',
		);
		SM_Mock_State::$posts[ $id ] = $post;
		return $id;
	}
}
if ( ! function_exists( 'wp_update_post' ) ) {
	function wp_update_post( $data, $wp_error = false ) {
		$id = isset( $data['ID'] ) ? (int) $data['ID'] : 0;
		if ( $id <= 0 || ! isset( SM_Mock_State::$posts[ $id ] ) ) {
			return wp_insert_post( $data, $wp_error );
		}
		foreach ( $data as $k => $v ) {
			SM_Mock_State::$posts[ $id ]->$k = $v;
		}
		return $id;
	}
}
if ( ! function_exists( 'get_post' ) ) {
	function get_post( $post = null ) {
		if ( is_object( $post ) ) {
			return $post;
		}
		$id = (int) $post;
		return isset( SM_Mock_State::$posts[ $id ] ) ? SM_Mock_State::$posts[ $id ] : null;
	}
}
if ( ! function_exists( 'get_post_type' ) ) {
	function get_post_type( $post = null ) {
		$p = get_post( $post );
		return $p && isset( $p->post_type ) ? $p->post_type : false;
	}
}
if ( ! function_exists( 'get_post_status' ) ) {
	function get_post_status( $post = null ) {
		$p = get_post( $post );
		return $p && isset( $p->post_status ) ? $p->post_status : false;
	}
}
if ( ! function_exists( 'get_posts' ) ) {
	function get_posts( $args = array() ) {
		$out       = array_values( SM_Mock_State::$posts );
		$post_type = isset( $args['post_type'] ) ? $args['post_type'] : 'post';
		if ( 'any' !== $post_type ) {
			$allowed_types = (array) $post_type;
			$out = array_values( array_filter( $out, function ( $p ) use ( $allowed_types ) {
				return in_array( $p->post_type, $allowed_types, true );
			} ) );
		}
		if ( isset( $args['post_status'] ) ) {
			$ps = $args['post_status'];
			if ( 'any' === $ps ) {
				$out = array_values( array_filter( $out, function ( $p ) {
					return ! in_array( $p->post_status, array( 'trash', 'auto-draft', 'inherit' ), true );
				} ) );
			} else {
				$allowed_st = (array) $ps;
				$out = array_values( array_filter( $out, function ( $p ) use ( $allowed_st ) {
					return in_array( $p->post_status, $allowed_st, true );
				} ) );
			}
		} elseif ( 'attachment' !== $post_type ) {
			$out = array_values( array_filter( $out, function ( $p ) {
				return ! in_array( $p->post_status, array( 'trash', 'auto-draft' ), true );
			} ) );
		}
		if ( ! empty( $args['name'] ) ) {
			$slug = (string) $args['name'];
			$out  = array_values( array_filter( $out, function ( $p ) use ( $slug ) {
				return $p->post_name === $slug;
			} ) );
		}
		if ( ! empty( $args['meta_key'] ) && isset( $args['meta_value'] ) ) {
			$mk  = (string) $args['meta_key'];
			$mv  = (string) $args['meta_value'];
			$out = array_values( array_filter( $out, function ( $p ) use ( $mk, $mv ) {
				return (string) get_post_meta( $p->ID, $mk, true ) === $mv;
			} ) );
		}
		if ( ! empty( $args['post_parent'] ) ) {
			$pp  = (int) $args['post_parent'];
			$out = array_values( array_filter( $out, function ( $p ) use ( $pp ) {
				return (int) $p->post_parent === $pp;
			} ) );
		}
		if ( ! empty( $args['posts_per_page'] ) && (int) $args['posts_per_page'] > 0 ) {
			$out = array_slice( $out, 0, (int) $args['posts_per_page'] );
		}
		if ( isset( $args['fields'] ) && 'ids' === $args['fields'] ) {
			return array_map( function ( $p ) { return (int) $p->ID; }, $out );
		}
		return $out;
	}
}
if ( ! function_exists( 'wp_attachment_is_image' ) ) { function wp_attachment_is_image( $id ) { return isset( SM_Mock_State::$attachments[ $id ] ) && preg_match( '/\.(jpe?g|png|webp|gif)$/i', SM_Mock_State::$attachments[ $id ] ); } }
if ( ! function_exists( 'get_attached_file' ) ) { function get_attached_file( $id ) { return isset( SM_Mock_State::$attachments[ $id ] ) ? SM_Mock_State::$attachments[ $id ] : false; } }
if ( ! function_exists( 'wp_get_attachment_metadata' ) ) { function wp_get_attachment_metadata( $id ) { return isset( SM_Mock_State::$attachment_meta[ $id ] ) ? SM_Mock_State::$attachment_meta[ $id ] : array(); } }
if ( ! function_exists( 'wp_get_original_image_path' ) ) {
	function wp_get_original_image_path( $id ) {
		if ( ! wp_attachment_is_image( $id ) ) { return false; }
		$file = get_attached_file( $id );
		$meta = wp_get_attachment_metadata( $id );
		return ! empty( $meta['original_image'] ) ? dirname( $file ) . '/' . $meta['original_image'] : $file;
	}
}
if ( ! function_exists( 'wp_insert_attachment' ) ) {
	function wp_insert_attachment( $a, $f ) {
		$id = SM_Mock_State::next_id();
		SM_Mock_State::$attachments[ $id ] = $f;
		SM_Mock_State::$posts[ $id ] = (object) array(
			'ID'                => $id,
			'post_type'         => 'attachment',
			'post_title'        => isset( $a['post_title'] ) ? $a['post_title'] : basename( (string) $f ),
			'post_name'         => sanitize_title( basename( (string) $f ) ),
			'post_content'      => '',
			'post_excerpt'      => '',
			'post_status'       => isset( $a['post_status'] ) ? $a['post_status'] : 'inherit',
			'post_author'       => 1,
			'post_parent'       => isset( $a['post_parent'] ) ? (int) $a['post_parent'] : 0,
			'menu_order'        => 0,
			'comment_status'    => 'closed',
			'ping_status'       => 'closed',
			'post_date'         => '2026-01-01 10:00:00',
			'post_date_gmt'     => '2026-01-01 10:00:00',
			'post_modified'     => '2026-01-01 10:00:00',
			'post_modified_gmt' => '2026-01-01 10:00:00',
		);
		return $id;
	}
}
if ( ! function_exists( 'wp_generate_attachment_metadata' ) ) { function wp_generate_attachment_metadata( $id, $f ) { $m = array( 'file' => basename( $f ), 'sizes' => array(), 'regenerated' => true ); SM_Mock_State::$attachment_meta[ $id ] = $m; return $m; } }
if ( ! function_exists( 'wp_update_attachment_metadata' ) ) { function wp_update_attachment_metadata( $id, $m ) { SM_Mock_State::$attachment_meta[ $id ] = $m; return true; } }
if ( ! function_exists( 'wp_json_encode' ) ) { function wp_json_encode( $d, $o = 0 ) { return json_encode( $d, $o | JSON_UNESCAPED_UNICODE ); } }
if ( ! function_exists( 'apply_filters' ) ) { function apply_filters( $tag, $value ) { return $value; } }
if ( ! function_exists( 'esc_url_raw' ) ) { function esc_url_raw( $u ) { return filter_var( trim( (string) $u ), FILTER_SANITIZE_URL ); } }
if ( ! function_exists( 'wp_slash' ) ) {
	function wp_slash( $value ) {
		if ( is_array( $value ) ) {
			return array_map( 'wp_slash', $value );
		}
		return is_string( $value ) ? addslashes( $value ) : $value;
	}
}
if ( ! function_exists( 'get_option' ) ) {
	function get_option( $key, $default = false ) {
		return array_key_exists( $key, SM_Mock_State::$options ) ? SM_Mock_State::$options[ $key ] : $default;
	}
}
if ( ! function_exists( 'update_option' ) ) {
	function update_option( $key, $val, $autoload = null ) {
		SM_Mock_State::$options[ $key ] = $val;
		return true;
	}
}
if ( ! function_exists( 'add_option' ) ) {
	function add_option( $key, $val = '', $deprecated = '', $autoload = 'yes' ) {
		if ( array_key_exists( $key, SM_Mock_State::$options ) ) {
			return false;
		}
		SM_Mock_State::$options[ $key ] = $val;
		return true;
	}
}
if ( ! function_exists( 'delete_option' ) ) {
	function delete_option( $key ) {
		unset( SM_Mock_State::$options[ $key ] );
		return true;
	}
}
if ( ! function_exists( 'get_transient' ) ) {
	function get_transient( $key ) {
		return array_key_exists( $key, SM_Mock_State::$transients ) ? SM_Mock_State::$transients[ $key ] : false;
	}
}
if ( ! function_exists( 'set_transient' ) ) {
	function set_transient( $key, $val, $exp = 0 ) {
		SM_Mock_State::$transients[ $key ] = $val;
		return true;
	}
}
if ( ! function_exists( 'delete_transient' ) ) {
	function delete_transient( $key ) {
		unset( SM_Mock_State::$transients[ $key ] );
		return true;
	}
}
if ( ! function_exists( 'wp_using_ext_object_cache' ) ) {
	function wp_using_ext_object_cache() {
		return false;
	}
}
if ( ! function_exists( 'wp_safe_remote_post' ) ) {
	function wp_safe_remote_post( $url, $args = array() ) {
		SM_Mock_State::$http_calls[] = array( 'fn' => 'wp_safe_remote_post', 'url' => $url, 'args' => $args );
		if ( SM_Mock_State::$http_force_fail ) {
			return new WP_Error( 'http_failed', 'Simulated network failure' );
		}
		if ( is_callable( SM_Mock_State::$http_handler ) ) {
			return call_user_func( SM_Mock_State::$http_handler, $url, $args );
		}
		return array( 'response' => array( 'code' => 200 ), 'body' => '{"success":true,"message":"pong"}' );
	}
}
if ( ! function_exists( 'wp_remote_post' ) ) {
	function wp_remote_post( $url, $args = array() ) {
		SM_Mock_State::$http_calls[] = array( 'fn' => 'wp_remote_post', 'url' => $url, 'args' => $args );
		if ( SM_Mock_State::$http_force_fail ) {
			return new WP_Error( 'http_failed', 'Simulated network failure' );
		}
		if ( is_callable( SM_Mock_State::$http_handler ) ) {
			return call_user_func( SM_Mock_State::$http_handler, $url, $args );
		}
		return array( 'response' => array( 'code' => 200 ), 'body' => '{"success":true,"message":"pong"}' );
	}
}
if ( ! function_exists( 'wp_remote_retrieve_response_code' ) ) {
	function wp_remote_retrieve_response_code( $res ) {
		return isset( $res['response']['code'] ) ? (int) $res['response']['code'] : 0;
	}
}
if ( ! function_exists( 'wp_remote_retrieve_body' ) ) {
	function wp_remote_retrieve_body( $res ) {
		return isset( $res['body'] ) ? (string) $res['body'] : '';
	}
}
if ( ! class_exists( 'WP_REST_Request' ) ) {
	class WP_REST_Request {
		private $headers = array();
		private $body    = '';
		public function __construct( $headers = array(), $body = '' ) {
			foreach ( $headers as $k => $v ) {
				$this->headers[ strtolower( $k ) ] = $v;
			}
			$this->body = (string) $body;
		}
		public function get_header( $key ) {
			$lk = strtolower( (string) $key );
			return isset( $this->headers[ $lk ] ) ? $this->headers[ $lk ] : '';
		}
		public function get_body() {
			return $this->body;
		}
	}
}
if ( ! class_exists( 'WP_REST_Response' ) ) {
	class WP_REST_Response {
		public $data;
		public $status;
		public function __construct( $data = null, $status = 200 ) {
			$this->data   = $data;
			$this->status = (int) $status;
		}
		public function get_data() { return $this->data; }
		public function get_status() { return $this->status; }
	}
}
if ( ! function_exists( 'get_userdata' ) ) {
	function get_userdata( $uid ) {
		$id = (int) $uid;
		return isset( SM_Mock_State::$users[ $id ] ) ? SM_Mock_State::$users[ $id ] : false;
	}
}
if ( ! function_exists( 'wp_update_user' ) ) {
	function wp_update_user( $data ) {
		$id = isset( $data['ID'] ) ? (int) $data['ID'] : 0;
		if ( $id <= 0 || ! isset( SM_Mock_State::$users[ $id ] ) ) {
			return new WP_Error( 'not_found', 'User not found' );
		}
		foreach ( $data as $k => $v ) {
			if ( 'ID' !== $k ) {
				SM_Mock_State::$users[ $id ]->$k = $v;
			}
		}
		return $id;
	}
}
if ( ! function_exists( 'wp_delete_user' ) ) {
	function wp_delete_user( $uid ) {
		$id = (int) $uid;
		if ( ! isset( SM_Mock_State::$users[ $id ] ) ) {
			return false;
		}
		unset( SM_Mock_State::$users[ $id ], SM_Mock_State::$user_meta[ $id ] );
		return true;
	}
}
if ( ! function_exists( 'wp_delete_post' ) ) {
	function wp_delete_post( $pid, $force = false ) {
		$id = (int) $pid;
		if ( ! isset( SM_Mock_State::$posts[ $id ] ) ) {
			return false;
		}
		$p = SM_Mock_State::$posts[ $id ];
		unset( SM_Mock_State::$posts[ $id ], SM_Mock_State::$post_meta[ $id ], SM_Mock_State::$attachments[ $id ] );
		return $p;
	}
}
if ( ! function_exists( 'wp_trash_post' ) ) {
	function wp_trash_post( $pid ) {
		$id = (int) $pid;
		if ( ! isset( SM_Mock_State::$posts[ $id ] ) ) {
			return false;
		}
		SM_Mock_State::$posts[ $id ]->post_status = 'trash';
		return SM_Mock_State::$posts[ $id ];
	}
}
if ( ! function_exists( 'wp_insert_comment' ) ) {
	function wp_insert_comment( $data ) {
		$id = SM_Mock_State::next_id();
		$cm = (object) array_merge( array(
			'comment_ID'           => $id,
			'comment_post_ID'      => 0,
			'comment_parent'       => 0,
			'user_id'              => 0,
			'comment_author'       => '',
			'comment_author_email' => '',
			'comment_content'      => '',
			'comment_date'         => '2026-01-01 10:00:00',
			'comment_date_gmt'     => '2026-01-01 10:00:00',
			'comment_approved'     => '1',
			'comment_type'         => 'comment',
		), $data );
		SM_Mock_State::$comments[ $id ] = $cm;
		return $id;
	}
}
if ( ! function_exists( 'wp_delete_comment' ) ) {
	function wp_delete_comment( $cid, $force = false ) {
		$id = (int) $cid;
		if ( ! isset( SM_Mock_State::$comments[ $id ] ) ) {
			return false;
		}
		unset( SM_Mock_State::$comments[ $id ], SM_Mock_State::$comment_meta[ $id ] );
		return true;
	}
}
if ( ! function_exists( 'get_comments' ) ) {
	function get_comments( $args = array() ) {
		$out = array_values( SM_Mock_State::$comments );
		if ( ! empty( $args['post_id'] ) ) {
			$pid = (int) $args['post_id'];
			$out = array_values( array_filter( $out, function ( $c ) use ( $pid ) { return (int) $c->comment_post_ID === $pid; } ) );
		}
		if ( ! empty( $args['type'] ) ) {
			$t   = (string) $args['type'];
			$out = array_values( array_filter( $out, function ( $c ) use ( $t ) { return (string) $c->comment_type === $t; } ) );
		}
		if ( ! empty( $args['meta_key'] ) && isset( $args['meta_value'] ) ) {
			$mk  = (string) $args['meta_key'];
			$mv  = (string) $args['meta_value'];
			$out = array_values( array_filter( $out, function ( $c ) use ( $mk, $mv ) { return (string) get_comment_meta( $c->comment_ID, $mk, true ) === $mv; } ) );
		}
		if ( isset( $args['fields'] ) && 'ids' === $args['fields'] ) {
			return array_map( function ( $c ) { return (int) $c->comment_ID; }, $out );
		}
		return $out;
	}
}
if ( ! function_exists( 'wp_set_object_terms' ) ) {
	function wp_set_object_terms( $object_id, $terms, $taxonomy, $append = false ) {
		$oid  = (int) $object_id;
		$list = array_values( array_map( 'strval', (array) $terms ) );
		if ( $append && isset( SM_Mock_State::$object_terms[ $oid ][ $taxonomy ] ) ) {
			$list = array_values( array_unique( array_merge( SM_Mock_State::$object_terms[ $oid ][ $taxonomy ], $list ) ) );
		}
		SM_Mock_State::$object_terms[ $oid ][ $taxonomy ] = $list;
		return $list;
	}
}
if ( ! function_exists( 'wp_get_object_terms' ) ) {
	function wp_get_object_terms( $object_id, $taxonomy, $args = array() ) {
		$oid   = (int) $object_id;
		$slugs = isset( SM_Mock_State::$object_terms[ $oid ][ $taxonomy ] ) ? SM_Mock_State::$object_terms[ $oid ][ $taxonomy ] : array();
		if ( isset( $args['fields'] ) && 'slugs' === $args['fields'] ) {
			return $slugs;
		}
		return array_map( function ( $s ) use ( $taxonomy ) {
			return (object) array( 'term_id' => abs( crc32( $taxonomy . ':' . $s ) ), 'name' => $s, 'slug' => $s, 'taxonomy' => $taxonomy );
		}, $slugs );
	}
}
if ( ! function_exists( 'get_the_terms' ) ) {
	function get_the_terms( $object_id, $taxonomy ) {
		$terms = wp_get_object_terms( $object_id, $taxonomy );
		return empty( $terms ) ? false : $terms;
	}
}
if ( ! function_exists( 'wp_get_attachment_url' ) ) {
	function wp_get_attachment_url( $id ) {
		if ( ! isset( SM_Mock_State::$attachments[ $id ] ) ) {
			return '';
		}
		return rtrim( SM_Mock_State::$upload_baseurl, '/' ) . '/' . basename( (string) SM_Mock_State::$attachments[ $id ] );
	}
}
if ( ! function_exists( 'get_permalink' ) ) {
	function get_permalink( $pid ) {
		$p = get_post( $pid );
		if ( ! $p ) {
			return '';
		}
		$prefix = ( 'product' === $p->post_type ) ? 'product/' : '';
		return site_url( '/' . $prefix . $p->post_name . '/' );
	}
}
if ( ! function_exists( 'get_page_by_path' ) ) {
	function get_page_by_path( $slug, $output = OBJECT, $post_type = 'page' ) {
		$slug = trim( (string) $slug, '/' );
		foreach ( SM_Mock_State::$posts as $p ) {
			if ( $p->post_type === $post_type && $p->post_name === $slug ) {
				return $p;
			}
		}
		return null;
	}
}
if ( ! function_exists( 'wp_mail' ) ) {
	function wp_mail( $to, $subject, $message ) {
		SM_Mock_State::$emails[] = array( 'to' => $to, 'subject' => $subject, 'message' => $message );
		return true;
	}
}
if ( ! function_exists( 'get_theme_mod' ) ) {
	function get_theme_mod( $key, $default = false ) {
		return array_key_exists( $key, SM_Mock_State::$theme_mods ) ? SM_Mock_State::$theme_mods[ $key ] : $default;
	}
}
if ( ! function_exists( 'set_theme_mod' ) ) {
	function set_theme_mod( $key, $val ) {
		SM_Mock_State::$theme_mods[ $key ] = $val;
		return true;
	}
}
if ( ! function_exists( 'get_nav_menu_locations' ) ) {
	function get_nav_menu_locations() {
		$locs = get_theme_mod( 'nav_menu_locations', array() );
		return is_array( $locs ) ? $locs : array();
	}
}
if ( ! function_exists( 'wp_create_nav_menu' ) ) {
	function wp_create_nav_menu( $name ) {
		$id = SM_Mock_State::next_id();
		SM_Mock_State::$nav_menus[ $id ] = (object) array( 'term_id' => $id, 'name' => (string) $name, 'slug' => sanitize_title( $name ) );
		return $id;
	}
}
if ( ! function_exists( 'wp_get_nav_menus' ) ) {
	function wp_get_nav_menus() {
		return array_values( SM_Mock_State::$nav_menus );
	}
}
if ( ! function_exists( 'wp_get_nav_menu_object' ) ) {
	function wp_get_nav_menu_object( $menu ) {
		foreach ( SM_Mock_State::$nav_menus as $m ) {
			if ( (int) $m->term_id === (int) $menu || $m->slug === (string) $menu || $m->name === (string) $menu ) {
				return $m;
			}
		}
		return false;
	}
}
if ( ! function_exists( 'wp_update_nav_menu_item' ) ) {
	function wp_update_nav_menu_item( $menu_id, $item_id = 0, $args = array() ) {
		$id = $item_id > 0 ? (int) $item_id : SM_Mock_State::next_id();
		$obj = (object) array(
			'ID'               => $id,
			'title'            => isset( $args['menu-item-title'] ) ? $args['menu-item-title'] : '',
			'type'             => isset( $args['menu-item-type'] ) ? $args['menu-item-type'] : 'custom',
			'object'           => isset( $args['menu-item-object'] ) ? $args['menu-item-object'] : 'custom',
			'object_id'        => isset( $args['menu-item-object-id'] ) ? (int) $args['menu-item-object-id'] : 0,
			'url'              => isset( $args['menu-item-url'] ) ? $args['menu-item-url'] : '',
			'menu_item_parent' => isset( $args['menu-item-parent-id'] ) ? (int) $args['menu-item-parent-id'] : 0,
			'menu_order'       => isset( $args['menu-item-position'] ) ? (int) $args['menu-item-position'] : 0,
			'target'           => isset( $args['menu-item-target'] ) ? $args['menu-item-target'] : '',
			'attr_title'       => isset( $args['menu-item-attr-title'] ) ? $args['menu-item-attr-title'] : '',
			'description'      => isset( $args['menu-item-description'] ) ? $args['menu-item-description'] : '',
			'classes'          => isset( $args['menu-item-classes'] ) ? explode( ' ', (string) $args['menu-item-classes'] ) : array(),
			'xfn'              => isset( $args['menu-item-xfn'] ) ? $args['menu-item-xfn'] : '',
		);
		SM_Mock_State::$nav_menu_items[ (int) $menu_id ][ $id ] = $obj;
		return $id;
	}
}
if ( ! function_exists( 'wp_get_nav_menu_items' ) ) {
	function wp_get_nav_menu_items( $menu_id ) {
		return isset( SM_Mock_State::$nav_menu_items[ (int) $menu_id ] ) ? array_values( SM_Mock_State::$nav_menu_items[ (int) $menu_id ] ) : array();
	}
}
if ( ! function_exists( 'wp_delete_nav_menu' ) ) {
	function wp_delete_nav_menu( $menu_id ) {
		unset( SM_Mock_State::$nav_menus[ (int) $menu_id ], SM_Mock_State::$nav_menu_items[ (int) $menu_id ] );
		return true;
	}
}
if ( ! function_exists( 'sanitize_textarea_field' ) ) {
	function sanitize_textarea_field( $s ) {
		return trim( strip_tags( (string) $s ) );
	}
}
if ( ! function_exists( 'sanitize_html_class' ) ) {
	function sanitize_html_class( $class, $fallback = '' ) {
		$san = preg_replace( '/[^A-Za-z0-9_-]/', '', (string) $class );
		return '' !== $san ? $san : (string) $fallback;
	}
}
if ( ! function_exists( 'post_type_exists' ) ) {
	function post_type_exists( $pt ) {
		return in_array( $pt, array( 'post', 'page', 'product', 'product_variation', 'shop_coupon', 'attachment' ), true );
	}
}
if ( ! function_exists( 'taxonomy_exists' ) ) {
	function taxonomy_exists( $tx ) {
		return in_array( $tx, array( 'category', 'post_tag', 'product_cat', 'product_tag', 'product_type', 'product_visibility', 'product_shipping_class' ), true );
	}
}
if ( ! function_exists( 'wp_cache_delete' ) ) {
	function wp_cache_delete( $key, $group = '' ) {
		SM_Mock_State::$cache_deletes[] = array( 'key' => (string) $key, 'group' => (string) $group );
		return true;
	}
}
if ( ! function_exists( 'user_can' ) ) {
	function user_can( $user, $cap ) {
		$u = is_numeric( $user ) ? get_userdata( (int) $user ) : $user;
		if ( ! is_object( $u ) ) {
			return false;
		}
		if ( isset( $u->allcaps ) && is_array( $u->allcaps ) && ! empty( $u->allcaps[ $cap ] ) ) {
			return true;
		}
		if ( isset( $u->caps ) && is_array( $u->caps ) && ! empty( $u->caps[ $cap ] ) ) {
			return true;
		}
		$roles = isset( $u->roles ) ? (array) $u->roles : array();
		if ( in_array( 'administrator', $roles, true ) || in_array( 'super_admin', $roles, true ) ) {
			return true;
		}
		return false;
	}
}

