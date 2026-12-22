<?php
/**
 * Content URL & Attachment ID Remapper (v7.0.0 — Boundary-Safe Single-Pass strtr() + Nested Gutenberg JSON).
 * - Uses single-pass strtr() for full URLs (http/https, www/non-www, protocol-relative //, JSON-escaped, rawurldecode)
 * - Uses a separate boundary-aware pass for relative /wp-content/uploads/... paths so full URLs
 *   (www., CDN, or already-remapped new-domain URLs) can NEVER be corrupted into double domains
 * - Remaps nested Gutenberg block JSON "id":OLD, gallery "ids":[...], classic [gallery ids="..."],
 *   and wp-image-OLD classes to new destination attachment IDs
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_URL_Remapper {

	/** @var string */
	private $old_site_url;

	/** @var string */
	private $new_site_url;

	/** @var array<string,string> */
	private $media_map = array();

	/** @var array<string,string> Relative /uploads/... mappings applied only at safe URL boundaries */
	private $relative_media_map = array();

	/** @var array<int,int> */
	private $attachment_id_map = array();

	/** @var string */
	private $upload_rel_path = '/wp-content/uploads/';

	public function __construct( $old_site_url = '', $new_site_url = '' ) {
		$this->old_site_url = rtrim( (string) $old_site_url, '/' );
		$this->new_site_url = rtrim( (string) $new_site_url, '/' );
		if ( function_exists( 'wp_upload_dir' ) ) {
			$u = wp_upload_dir();
			if ( ! empty( $u['baseurl'] ) ) {
				$path = (string) parse_url( $u['baseurl'], PHP_URL_PATH );
				if ( '' !== $path ) {
					$this->upload_rel_path = '/' . trim( $path, '/' ) . '/';
				}
			}
		}
	}

	public function register_attachment_id( $old_id, $new_id ) {
		$old = (int) $old_id;
		$new = (int) $new_id;
		if ( $old > 0 && $new > 0 ) {
			$this->attachment_id_map[ $old ] = $new;
		}
	}

	public function register_media_url( $old_url, $new_url ) {
		if ( '' === $old_url || '' === $new_url ) {
			return;
		}
		$new_escaped = str_replace( '/', '\\/', $new_url );
		$add_full    = function ( $u ) use ( $new_url, $new_escaped ) {
			if ( '' === $u ) {
				return;
			}
			$this->media_map[ $u ]                          = $new_url;
			$this->media_map[ str_replace( '/', '\\/', $u ) ] = $new_escaped;
		};

		$variants = array( $old_url );
		$decoded  = rawurldecode( $old_url );
		if ( $decoded !== $old_url ) {
			$variants[] = $decoded;
		}

		foreach ( $variants as $v ) {
			if ( preg_match( '#^(https?:)//([^/]+)(/.*)$#i', $v, $pm ) ) {
				$host = $pm[2];
				$path = $pm[3];
				$alt_host = ( stripos( $host, 'www.' ) === 0 ) ? substr( $host, 4 ) : ( 'www.' . $host );
				foreach ( array( $host, $alt_host ) as $h ) {
					$add_full( 'https://' . $h . $path );
					$add_full( 'http://' . $h . $path );
					$add_full( '//' . $h . $path );
				}
			} else {
				$add_full( $v );
			}

			// Store relative /wp-content/uploads/... mapping separately for boundary-safe replacement
			if ( preg_match( '#(' . preg_quote( $this->upload_rel_path, '#' ) . '.+|/wp-content/uploads/.+)$#i', $v, $m ) ) {
				$this->relative_media_map[ $m[1] ] = $new_url;
			}
		}
	}

	public function remap_content( $content ) {
		if ( ! is_string( $content ) || '' === $content ) {
			return $content;
		}

		// 1. Single-pass longest-match replacement for full URLs (http/https, www/non-www, //, JSON-escaped)
		if ( ! empty( $this->media_map ) ) {
			$content = strtr( $content, $this->media_map );
		}

		// 1b. Boundary-safe relative upload path replacement (NEVER replaces mid-URL after another host!)
		if ( ! empty( $this->relative_media_map ) ) {
			$rel_map = $this->relative_media_map;
			uksort( $rel_map, function ( $a, $b ) {
				return strlen( $b ) <=> strlen( $a );
			} );
			$rel_pattern = '#(^|["\'\s(=,])(' . preg_quote( $this->upload_rel_path, '#' ) . '[^\s"\'<>()]+|/wp-content/uploads/[^\s"\'<>()]+)#i';
			$content     = preg_replace_callback( $rel_pattern, function ( $m ) use ( $rel_map ) {
				$rel = $m[2];
				if ( isset( $rel_map[ $rel ] ) ) {
					return $m[1] . $rel_map[ $rel ];
				}
				$dec = rawurldecode( $rel );
				if ( isset( $rel_map[ $dec ] ) ) {
					return $m[1] . $rel_map[ $dec ];
				}
				return $m[0];
			}, $content );
		}

		// 2. Remap Gutenberg single "id" (supporting nested JSON objects), gallery "ids":[...], classic [gallery ids="..."], and wp-image-ID classes
		if ( ! empty( $this->attachment_id_map ) ) {
			$id_map  = $this->attachment_id_map;
			$content = preg_replace_callback( '/\bwp-image-(\d+)\b/', function ( $m ) use ( $id_map ) {
				$oid = (int) $m[1];
				return isset( $id_map[ $oid ] ) ? 'wp-image-' . $id_map[ $oid ] : $m[0];
			}, $content );

			$content = preg_replace_callback( '/("mediaId"\s*:\s*)(\d+)/i', function ( $m ) use ( $id_map ) {
				$oid = (int) $m[2];
				return isset( $id_map[ $oid ] ) ? $m[1] . $id_map[ $oid ] : $m[0];
			}, $content );

			$content = preg_replace_callback( '/(\battachment_)(\d+)\b/i', function ( $m ) use ( $id_map ) {
				$oid = (int) $m[2];
				return isset( $id_map[ $oid ] ) ? $m[1] . $id_map[ $oid ] : $m[0];
			}, $content );

			$content = preg_replace_callback( '/(<!--\s*wp:(?:image|media-text|cover|file|audio|video)\s+\{)(.*?)(\}\s*(?:\/)?-->)/is', function ( $bm ) use ( $id_map ) {
				$inner = preg_replace_callback( '/("id"\s*:\s*)(\d+)/i', function ( $m ) use ( $id_map ) {
					$oid = (int) $m[2];
					return isset( $id_map[ $oid ] ) ? $m[1] . $id_map[ $oid ] : $m[0];
				}, $bm[2] );
				return $bm[1] . $inner . $bm[3];
			}, $content );

			$content = preg_replace_callback( '/("ids"\s*:\s*\[)([0-9,\s]+)(\])/i', function ( $m ) use ( $id_map ) {
				$parts = array_map( 'trim', explode( ',', $m[2] ) );
				$out   = array();
				foreach ( $parts as $p ) {
					if ( '' === $p ) {
						continue;
					}
					$oid   = (int) $p;
					$out[] = isset( $id_map[ $oid ] ) ? (string) $id_map[ $oid ] : $p;
				}
				return $m[1] . implode( ',', $out ) . $m[3];
			}, $content );

			$content = preg_replace_callback( '/(\[gallery[^\]]*ids=["\'])([0-9,\s]+)(["\'])/i', function ( $m ) use ( $id_map ) {
				$parts = array_map( 'trim', explode( ',', $m[2] ) );
				$out   = array();
				foreach ( $parts as $p ) {
					if ( '' === $p ) {
						continue;
					}
					$oid   = (int) $p;
					$out[] = isset( $id_map[ $oid ] ) ? (string) $id_map[ $oid ] : $p;
				}
				return $m[1] . implode( ',', $out ) . $m[3];
			}, $content );
		}

		// 3. Domain link replacement (http, https, protocol-relative //, www/non-www, and JSON-escaped variants)
		if ( '' !== $this->old_site_url && '' !== $this->new_site_url && $this->old_site_url !== $this->new_site_url ) {
			$dom_map = array(
				$this->old_site_url                            => $this->new_site_url,
				str_replace( '/', '\\/', $this->old_site_url ) => str_replace( '/', '\\/', $this->new_site_url ),
				rawurlencode( $this->old_site_url )            => rawurlencode( $this->new_site_url ),
			);
			if ( stripos( $this->old_site_url, 'https://' ) === 0 ) {
				$alt                                        = 'http://' . substr( $this->old_site_url, 8 );
				$dom_map[ $alt ]                            = $this->new_site_url;
				$dom_map[ str_replace( '/', '\\/', $alt ) ] = str_replace( '/', '\\/', $this->new_site_url );
			} elseif ( stripos( $this->old_site_url, 'http://' ) === 0 ) {
				$alt                                        = 'https://' . substr( $this->old_site_url, 7 );
				$dom_map[ $alt ]                            = $this->new_site_url;
				$dom_map[ str_replace( '/', '\\/', $alt ) ] = str_replace( '/', '\\/', $this->new_site_url );
			}
			// Also cover www. vs non-www. and protocol-relative // variants across both http and https
			$old_host = (string) parse_url( $this->old_site_url, PHP_URL_HOST );
			$old_path = (string) parse_url( $this->old_site_url, PHP_URL_PATH );
			$new_no_p = preg_replace( '#^https?:#i', '', $this->new_site_url );
			if ( '' !== $old_host ) {
				$alt_host = ( stripos( $old_host, 'www.' ) === 0 ) ? substr( $old_host, 4 ) : ( 'www.' . $old_host );
				$alt_url  = str_ireplace( '://' . $old_host, '://' . $alt_host, $this->old_site_url );
				$dom_map[ $alt_url ]                              = $this->new_site_url;
				$dom_map[ str_replace( '/', '\\/', $alt_url ) ]   = str_replace( '/', '\\/', $this->new_site_url );
				$alt_proto = ( stripos( $alt_url, 'https://' ) === 0 )
					? ( 'http://' . substr( $alt_url, 8 ) )
					: ( 'https://' . substr( $alt_url, 7 ) );
				$dom_map[ $alt_proto ]                            = $this->new_site_url;
				$dom_map[ str_replace( '/', '\\/', $alt_proto ) ] = str_replace( '/', '\\/', $this->new_site_url );
				$dom_map[ '//' . $old_host . $old_path ]          = $new_no_p;
				$dom_map[ '//' . $alt_host . $old_path ]          = $new_no_p;
			}
			$content = strtr( $content, $dom_map );
		}

		return $content;
	}
}
