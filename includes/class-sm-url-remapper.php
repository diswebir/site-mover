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

	/** @var array<int,string> */
	private $source_upload_prefixes = array( '/wp-content/uploads/' );

	public function __construct( $old_site_url = '', $new_site_url = '' ) {
		$this->old_site_url = rtrim( (string) $old_site_url, '/' );
		$this->new_site_url = rtrim( (string) $new_site_url, '/' );
		if ( function_exists( 'wp_upload_dir' ) ) {
			$u = wp_upload_dir();
			if ( ! empty( $u['baseurl'] ) ) {
				$path = (string) parse_url( $u['baseurl'], PHP_URL_PATH );
				if ( '' !== $path ) {
					$this->upload_rel_path = '/' . trim( $path, '/' ) . '/';
					$this->register_source_upload_prefix( $this->upload_rel_path );
				}
			}
		}
	}

	public function register_source_upload_prefix( $prefix ) {
		$norm = '/' . trim( (string) $prefix, '/' ) . '/';
		if ( '//' !== $norm && ! in_array( $norm, $this->source_upload_prefixes, true ) ) {
			$this->source_upload_prefixes[] = $norm;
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
		$seed_list = $variants;
		foreach ( $seed_list as $sv ) {
			if ( preg_match( '/[^\x20-\x7E]/', $sv ) || false !== strpos( $sv, ' ' ) ) {
				$prefix = '';
				$rest   = $sv;
				if ( preg_match( '#^((?:https?:)?//[^/]+)(/.*)$#i', $sv, $sp ) ) {
					$prefix = $sp[1];
					$rest   = $sp[2];
				}
				$suffix = '';
				$qpos   = strcspn( $rest, '?#' );
				if ( $qpos < strlen( $rest ) ) {
					$suffix = substr( $rest, $qpos );
					$rest   = substr( $rest, 0, $qpos );
				}
				$segs = array();
				foreach ( explode( '/', $rest ) as $seg ) {
					$segs[] = rawurlencode( rawurldecode( $seg ) );
				}
				$enc_path   = implode( '/', $segs );
				$enc_upper  = $prefix . $enc_path . $suffix;
				$enc_lower  = $prefix . preg_replace_callback( '/%[0-9A-Fa-f]{2}/', function ( $m ) {
					return strtolower( $m[0] );
				}, $enc_path ) . $suffix;
				$variants[] = $enc_upper;
				$variants[] = $enc_lower;
			}
		}
		$variants = array_values( array_unique( $variants ) );

		foreach ( $variants as $v ) {
			$v_path = $v;
			if ( preg_match( '#^(https?:)//([^/]+)(/.*)$#i', $v, $pm ) ) {
				$host     = $pm[2];
				$path     = $pm[3];
				$v_path   = $path;
				$alt_host = ( stripos( $host, 'www.' ) === 0 ) ? substr( $host, 4 ) : ( 'www.' . $host );
				foreach ( array( $host, $alt_host ) as $h ) {
					$add_full( 'https://' . $h . $path );
					$add_full( 'http://' . $h . $path );
					$add_full( '//' . $h . $path );
				}
			} elseif ( preg_match( '#^//([^/]+)(/.*)$#', $v, $pm_pr ) ) {
				$host     = $pm_pr[1];
				$path     = $pm_pr[2];
				$v_path   = $path;
				$alt_host = ( stripos( $host, 'www.' ) === 0 ) ? substr( $host, 4 ) : ( 'www.' . $host );
				foreach ( array( $host, $alt_host ) as $h ) {
					$add_full( 'https://' . $h . $path );
					$add_full( 'http://' . $h . $path );
					$add_full( '//' . $h . $path );
				}
			} else {
				$add_full( $v );
			}

			if ( preg_match( '#^(/[^?\#]*?/uploads/)#i', $v_path, $pm_up ) ) {
				$this->register_source_upload_prefix( $pm_up[1] );
			}

			// Store relative upload path mapping separately for boundary-safe replacement
			$prefixes = $this->source_upload_prefixes;
			usort( $prefixes, function ( $a, $b ) {
				return strlen( $b ) <=> strlen( $a );
			} );
			$pfx_alt = implode( '|', array_map( function ( $p ) {
				return preg_quote( $p, '#' );
			}, $prefixes ) );
			if ( '' !== $pfx_alt && preg_match( '#((?:' . $pfx_alt . ').+)$#i', $v_path, $m ) ) {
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
			$prefixes = $this->source_upload_prefixes;
			usort( $prefixes, function ( $a, $b ) {
				return strlen( $b ) <=> strlen( $a );
			} );
			$pfx_alt = implode( '|', array_map( function ( $p ) {
				return preg_quote( $p, '#' ) . '[^\s"\'<>()]+';
			}, $prefixes ) );
			$rel_pattern = '#(^|["\'\s(=,])(' . $pfx_alt . ')#i';
			$replaced    = preg_replace_callback( $rel_pattern, function ( $m ) use ( $rel_map ) {
				$full_rel = $m[2];
				$suffix   = '';
				$qpos     = strcspn( $full_rel, '?#' );
				if ( $qpos < strlen( $full_rel ) ) {
					$rel    = substr( $full_rel, 0, $qpos );
					$suffix = substr( $full_rel, $qpos );
				} else {
					$rel = $full_rel;
				}
				if ( isset( $rel_map[ $rel ] ) ) {
					return $m[1] . $rel_map[ $rel ] . $suffix;
				}
				$dec = rawurldecode( $rel );
				if ( isset( $rel_map[ $dec ] ) ) {
					return $m[1] . $rel_map[ $dec ] . $suffix;
				}
				return $m[0];
			}, $content );
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}
		}

		// 2. Remap Gutenberg single "id" (supporting nested JSON objects), gallery "ids":[...], classic [gallery ids="..."], and wp-image-ID classes
		if ( ! empty( $this->attachment_id_map ) ) {
			$id_map   = $this->attachment_id_map;
			$replaced = preg_replace_callback( '/\bwp-image-(\d+)\b/', function ( $m ) use ( $id_map ) {
				$oid = (int) $m[1];
				return isset( $id_map[ $oid ] ) ? 'wp-image-' . $id_map[ $oid ] : $m[0];
			}, $content );
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}

			$replaced = preg_replace_callback( '/("mediaId"\s*:\s*)(\d+)/i', function ( $m ) use ( $id_map ) {
				$oid = (int) $m[2];
				return isset( $id_map[ $oid ] ) ? $m[1] . $id_map[ $oid ] : $m[0];
			}, $content );
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}

			$replaced = preg_replace_callback( '/(\battachment_)(\d+)\b/i', function ( $m ) use ( $id_map ) {
				$oid = (int) $m[2];
				return isset( $id_map[ $oid ] ) ? $m[1] . $id_map[ $oid ] : $m[0];
			}, $content );
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}

			$replaced = preg_replace_callback( '/(<!--\s*wp:(?:image|media-text|cover|file|audio|video)\s+\{)(.*?)(\}\s*(?:\/)?-->)/is', function ( $bm ) use ( $id_map ) {
				$inner = preg_replace_callback( '/("id"\s*:\s*)(\d+)/i', function ( $m ) use ( $id_map ) {
					$oid = (int) $m[2];
					return isset( $id_map[ $oid ] ) ? $m[1] . $id_map[ $oid ] : $m[0];
				}, $bm[2] );
				return $bm[1] . ( is_string( $inner ) ? $inner : $bm[2] ) . $bm[3];
			}, $content );
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}

			// Scope "ids":[...] strictly to wp:gallery blocks so unrelated JSON IDs are never corrupted
			$replaced = preg_replace_callback( '/(<!--\s*wp:gallery\s+\{)(.*?)(\}\s*(?:\/)?-->)/is', function ( $gm ) use ( $id_map ) {
				$inner = preg_replace_callback( '/("ids"\s*:\s*\[)([0-9,\s]+)(\])/i', function ( $m ) use ( $id_map ) {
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
				}, $gm[2] );
				return $gm[1] . ( is_string( $inner ) ? $inner : $gm[2] ) . $gm[3];
			}, $content );
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}

			$replaced = preg_replace_callback( '/(\[gallery[^\]]*ids=["\'])([0-9,\s]+)(["\'])/i', function ( $m ) use ( $id_map ) {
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
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}
		}

		// 3. Domain link replacement (boundary-aware single-pass preventing subdir double-rewrite & prefix-domain corruption)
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
			// Also cover www. vs non-www., ports, and protocol-relative // variants across both http and https
			$old_host  = (string) parse_url( $this->old_site_url, PHP_URL_HOST );
			$old_port  = parse_url( $this->old_site_url, PHP_URL_PORT );
			$port_part = $old_port ? ( ':' . (int) $old_port ) : '';
			$old_path  = (string) parse_url( $this->old_site_url, PHP_URL_PATH );
			$new_no_p  = preg_replace( '#^https?:#i', '', $this->new_site_url );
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
				$dom_map[ '//' . $old_host . $port_part . $old_path ] = $new_no_p;
				$dom_map[ '//' . $alt_host . $port_part . $old_path ] = $new_no_p;
			}
			// Protect already-remapped destination URLs (e.g. migrating example.com -> example.com/staging or abc.co -> abc.com)
			$new_escaped = str_replace( '/', '\\/', $this->new_site_url );
			$dom_map[ $this->new_site_url ]                = $this->new_site_url;
			$dom_map[ $new_escaped ]                       = $new_escaped;
			$dom_map[ rawurlencode( $this->new_site_url ) ] = rawurlencode( $this->new_site_url );
			$dom_map[ $new_no_p ]                          = $new_no_p;

			$keys = array_keys( $dom_map );
			usort( $keys, function ( $a, $b ) {
				return strlen( $b ) <=> strlen( $a );
			} );
			$quoted   = array_map( function ( $k ) {
				return preg_quote( $k, '#' );
			}, $keys );
			$pattern  = '#(?:' . implode( '|', $quoted ) . ')(?=[/?\#"\'\s<)\\,&]|\\\\/|%2[fF]|%3[fF]|$)#';
			$replaced = preg_replace_callback( $pattern, function ( $m ) use ( $dom_map ) {
				return isset( $dom_map[ $m[0] ] ) ? $dom_map[ $m[0] ] : $m[0];
			}, $content );
			if ( is_string( $replaced ) ) {
				$content = $replaced;
			}
		}

		return $content;
	}
}
