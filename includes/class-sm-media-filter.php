<?php
/**
 * Bulletproof Original-Only Media Discovery & Filter Engine (v7.0.0).
 * Fixes MEDIA-BUG-01..04 & MEDIA-BUG-09:
 * - Safe path resolution via realpath + _wp_attached_file fallback (never slices invalid substr)
 * - Never drops a master attachment if only -scaled exists on disk; strictly excludes _wp_attachment_metadata['sizes']
 * - Discovers Gutenberg block IDs ("id":123, "ids":[...]), [gallery ids="..."] shortcodes,
 *   relative /wp-content/uploads/... URLs, CDN upload URLs, HTML src/href, and CSS url(...)
 * - Tracks ALL old_attachment_ids[] pointing to each unique file + raw-encoded & decoded URL aliases
 * - Uses safe ASCII zip_path (media/m_0001_hash8.ext) so Persian/UTF-8 filenames never break in ZipArchive
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Media_Filter {

	public function is_cropped_or_intermediate_filename( $filename, $abs_path = '' ) {
		$base = basename( (string) $filename );
		if ( preg_match( '/-(scaled|rotated)\.[a-zA-Z0-9]{2,5}$/i', $base ) ) {
			return true;
		}
		if ( preg_match( '/-\d{2,5}x\d{2,5}\.[a-zA-Z0-9]{2,5}$/', $base ) ) {
			if ( '' !== $abs_path ) {
				$candidate = preg_replace( '/-\d{2,5}x\d{2,5}(\.[a-zA-Z0-9]{2,5})$/', '$1', $abs_path );
				return file_exists( $candidate );
			}
			return true;
		}
		return false;
	}

	public function resolve_original_attachment_file( $attachment_id ) {
		$attachment_id = (int) $attachment_id;
		if ( $attachment_id <= 0 ) {
			return false;
		}

		$original = false;
		if ( function_exists( 'wp_attachment_is_image' ) && wp_attachment_is_image( $attachment_id ) ) {
			if ( function_exists( 'wp_get_original_image_path' ) ) {
				$original = wp_get_original_image_path( $attachment_id );
			}
		}

		if ( ( empty( $original ) || ! file_exists( (string) $original ) ) && function_exists( 'get_attached_file' ) ) {
			$original = get_attached_file( $attachment_id );
		}

		if ( empty( $original ) || ! is_string( $original ) ) {
			return false;
		}

		$original = SM_Security::normalize_path( $original );

		// If pointing to -scaled/-rotated, prefer unscaled original ONLY if it exists on disk.
		// Otherwise keep the existing master file so images aren't silently dropped!
		if ( preg_match( '/-(scaled|rotated)(\.[a-zA-Z0-9]{2,5})$/i', $original ) ) {
			$unscaled = preg_replace( '/-(scaled|rotated)(\.[a-zA-Z0-9]{2,5})$/i', '$2', $original );
			if ( file_exists( $unscaled ) ) {
				$original = $unscaled;
			}
		}

		return file_exists( $original ) ? $original : false;
	}

	/**
	 * Safely compute relative path under uploads/ using realpath normalization + _wp_attached_file fallback.
	 */
	private function compute_relative_upload_path( $abs_path, $basedir, $attachment_id = 0 ) {
		$norm_abs  = SM_Security::normalize_path( $abs_path );
		$norm_base = rtrim( SM_Security::normalize_path( $basedir ), '/' );

		if ( stripos( $norm_abs, $norm_base . '/' ) === 0 ) {
			return ltrim( substr( $norm_abs, strlen( $norm_base ) ), '/' );
		}

		$real_abs  = realpath( $abs_path );
		$real_base = realpath( $basedir );
		if ( $real_abs && $real_base ) {
			$real_abs  = SM_Security::normalize_path( $real_abs );
			$real_base = rtrim( SM_Security::normalize_path( $real_base ), '/' );
			if ( stripos( $real_abs, $real_base . '/' ) === 0 ) {
				return ltrim( substr( $real_abs, strlen( $real_base ) ), '/' );
			}
		}

		// Fallback to _wp_attached_file metadata if available
		if ( $attachment_id > 0 && function_exists( 'get_post_meta' ) ) {
			$attached_meta = (string) get_post_meta( $attachment_id, '_wp_attached_file', true );
			if ( '' !== $attached_meta ) {
				$dir = dirname( SM_Security::normalize_path( $attached_meta ) );
				return ( '.' !== $dir ? $dir . '/' : '' ) . basename( $norm_abs );
			}
		}

		return 'migrated/' . basename( $norm_abs );
	}

	/**
	 * Resolve any upload URL (absolute, http/https, CDN, or relative /wp-content/uploads/...) to its true original file on disk.
	 */
	public function resolve_url_to_original_file( $url ) {
		$upload  = wp_upload_dir();
		$basedir = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );

		$clean_url = strtok( trim( (string) $url ), '?#' );
		if ( '' === $clean_url ) {
			return false;
		}

		// MED-07: Support custom uploads base path (renamed wp-content) as well as standard /wp-content/uploads/
		$baseurl_path = ! empty( $upload['baseurl'] ) ? (string) parse_url( $upload['baseurl'], PHP_URL_PATH ) : '';
		$baseurl_path = rtrim( $baseurl_path, '/' );
		$rel_match    = '';
		if ( '' !== $baseurl_path && preg_match( '#' . preg_quote( $baseurl_path, '#' ) . '/(.+)$#i', $clean_url, $m0 ) ) {
			$rel_match = $m0[1];
		} elseif ( preg_match( '#/wp-content/uploads/(.+)$#i', $clean_url, $m1 ) ) {
			$rel_match = $m1[1];
		}
		if ( '' === $rel_match ) {
			return false;
		}
		$m = array( 1 => $rel_match );

		$rel_path = ltrim( rawurldecode( $m[1] ), '/' );
		if ( ! SM_Security::is_safe_zip_entry_path( 'media/' . $rel_path ) ) {
			return false;
		}

		$abs_path = $basedir . '/' . $rel_path;

		// Strip intermediate suffixes progressively: WxH thumbnail first (recovers -scaled master),
		// then -e<ts>/-scaled/-rotated to upgrade to unscaled original if present on disk.
		if ( preg_match( '/-\d{2,5}x\d{2,5}(\.[a-zA-Z0-9]{2,5})$/i', $rel_path ) ) {
			$no_size_rel = preg_replace( '/-\d{2,5}x\d{2,5}(\.[a-zA-Z0-9]{2,5})$/i', '$1', $rel_path );
			$no_size_abs = $basedir . '/' . $no_size_rel;
			if ( file_exists( $no_size_abs ) && is_file( $no_size_abs ) ) {
				$rel_path = $no_size_rel;
				$abs_path = $no_size_abs;
			}
		}
		if ( preg_match( '/(?:-e\d+)?(?:-(?:scaled|rotated))?(?:-\d{2,5}x\d{2,5})?(\.[a-zA-Z0-9]{2,5})$/i', $rel_path ) ) {
			$orig_rel = preg_replace( '/(?:-e\d+)?(?:-(?:scaled|rotated))?(?:-\d{2,5}x\d{2,5})?(\.[a-zA-Z0-9]{2,5})$/i', '$1', $rel_path );
			$orig_abs = $basedir . '/' . $orig_rel;
			if ( $orig_rel !== $rel_path && file_exists( $orig_abs ) && is_file( $orig_abs ) ) {
				$rel_path = $orig_rel;
				$abs_path = $orig_abs;
			}
		}

		if ( ! file_exists( $abs_path ) || ! is_file( $abs_path ) ) {
			return false;
		}

		return array(
			'abs_path'   => $abs_path,
			'rel_path'   => $rel_path,
			'source_url' => $clean_url,
		);
	}

	/**
	 * Extract attachment IDs embedded inside Gutenberg blocks ("id":123, gallery "ids":[1,2]) and [gallery ids="..."] shortcodes.
	 */
	public function extract_attachment_ids_from_html( $html ) {
		if ( ! is_string( $html ) || '' === $html ) {
			return array();
		}
		$ids = array();
		// Gutenberg wp:image / wp:media-text / wp:cover / wp:file JSON "id":123 (supports nested JSON attributes!)
		if ( preg_match_all( '/<!--\s*wp:(?:image|media-text|cover|file|audio|video)\s+\{(.*?)\}\s*(?:\/)?-->/is', $html, $blocks ) ) {
			foreach ( $blocks[1] as $block_json ) {
				if ( preg_match_all( '/"id"\s*:\s*(\d+)/i', $block_json, $m1 ) ) {
					$ids = array_merge( $ids, array_map( 'intval', $m1[1] ) );
				}
			}
		}
		// Gutenberg gallery "ids":[12,34] strictly inside wp:gallery blocks
		if ( preg_match_all( '/<!--\s*wp:gallery\s+\{(.*?)\}\s*(?:\/)?-->/is', $html, $gblocks ) ) {
			foreach ( $gblocks[1] as $gjson ) {
				if ( preg_match_all( '/"ids"\s*:\s*\[([0-9,\s]+)\]/i', $gjson, $m2 ) ) {
					foreach ( $m2[1] as $list ) {
						$ids = array_merge( $ids, array_map( 'intval', explode( ',', $list ) ) );
					}
				}
			}
		}
		// Classic [gallery ids="12,34,56"] shortcode
		if ( preg_match_all( '/\[gallery[^\]]*ids=["\']([0-9,\s]+)["\']/i', $html, $m3 ) ) {
			foreach ( $m3[1] as $list ) {
				$ids = array_merge( $ids, array_map( 'intval', explode( ',', $list ) ) );
			}
		}
		// wp-image-123 CSS classes
		if ( preg_match_all( '/\bwp-image-(\d+)\b/i', $html, $m4 ) ) {
			$ids = array_merge( $ids, array_map( 'intval', $m4[1] ) );
		}
		// MED-03: Gutenberg wp:media-text "mediaId":123 & classic [caption id="attachment_123"]
		if ( preg_match_all( '/"mediaId"\s*:\s*(\d+)/i', $html, $m5 ) ) {
			$ids = array_merge( $ids, array_map( 'intval', $m5[1] ) );
		}
		if ( preg_match_all( '/\battachment_(\d+)\b/i', $html, $m6 ) ) {
			$ids = array_merge( $ids, array_map( 'intval', $m6[1] ) );
		}
		return array_values( array_unique( array_filter( $ids ) ) );
	}

	/**
	 * Extract upload URLs from HTML src/href, srcset, inline CSS url(...), and Gutenberg JSON "url":"...".
	 */
	public function extract_urls_from_html( $html ) {
		if ( ! is_string( $html ) || '' === $html ) {
			return array();
		}
		$urls        = array();
		$custom_path = '';
		if ( function_exists( 'wp_upload_dir' ) ) {
			$uinfo = wp_upload_dir();
			if ( ! empty( $uinfo['baseurl'] ) ) {
				$bp = rtrim( (string) parse_url( $uinfo['baseurl'], PHP_URL_PATH ), '/' );
				if ( '' !== $bp && '/wp-content/uploads' !== strtolower( $bp ) ) {
					$custom_path = $bp . '/';
				}
			}
		}
		$path_alt = '\/uploads\/' . ( '' !== $custom_path ? '|' . preg_quote( $custom_path, '/' ) : '' );
		$json_alt = '(?:wp-content\\\\?\/)?uploads\\\\?\/' . ( '' !== $custom_path ? '|' . str_replace( '/', '\\\\?\/', preg_quote( ltrim( $custom_path, '/' ), '/' ) ) : '' );

		// MED-01 & MED-02: src, href, data-src, data-lazy-src, data-bg, data-original + srcset
		if ( preg_match_all( '/(?:src|href|data-src|data-lazy-src|data-bg|data-original)\s*=\s*["\']([^"\']*(?:' . $path_alt . ')[^"\']+)["\']/i', $html, $m1 ) ) {
			$urls = array_merge( $urls, $m1[1] );
		}
		if ( preg_match_all( '/srcset\s*=\s*["\']([^"\']+)["\']/i', $html, $m_ss ) ) {
			foreach ( $m_ss[1] as $ss_val ) {
				foreach ( explode( ',', $ss_val ) as $entry ) {
					$parts = preg_split( '/\s+/', trim( $entry ) );
					if ( ! empty( $parts[0] ) && ( stripos( $parts[0], '/uploads/' ) !== false || ( '' !== $custom_path && stripos( $parts[0], $custom_path ) !== false ) ) ) {
						$urls[] = $parts[0];
					}
				}
			}
		}
		if ( preg_match_all( '/url\(\s*["\']?([^"\')]*(?:\/(?:wp-content\/)?uploads\/' . ( '' !== $custom_path ? '|' . preg_quote( $custom_path, '/' ) : '' ) . ')[^"\')]+)["\']?\s*\)/i', $html, $m2 ) ) {
			$urls = array_merge( $urls, $m2[1] );
		}
		if ( preg_match_all( '/"(?:url|mediaUrl|src)"\s*:\s*"([^"]*\\\\?\/(?:' . $json_alt . ')[^"]+)"/i', $html, $m3 ) ) {
			foreach ( $m3[1] as $raw ) {
				$urls[] = str_replace( '\\/', '/', $raw );
			}
		}
		$bare_path_alt = '/uploads/' . ( '' !== $custom_path ? '|' . preg_quote( $custom_path, '#' ) : '' );
		$trimmed_html  = trim( $html );
		if ( '' !== $trimmed_html && ! preg_match( '/[\s"\'<>]/', $trimmed_html ) && preg_match( '#' . $bare_path_alt . '#i', $trimmed_html ) ) {
			$urls[] = $trimmed_html;
		}
		if ( preg_match_all( '#https?://[^\s"\'<>()\\\\]+(?:' . $bare_path_alt . ')[^\s"\'<>()\\\\]+#i', $html, $m_bare ) ) {
			foreach ( $m_bare[0] as $bu ) {
				$bu = rtrim( $bu, '.,;:]})' );
				if ( '' !== $bu ) {
					$urls[] = $bu;
				}
			}
		}
		return array_values( array_unique( $urls ) );
	}

	/**
	 * Collect deduplicated original-only media records across all exported entities.
	 * Uses safe ASCII zip_path so Persian/UTF-8 filenames never corrupt inside ZIP archives.
	 */
	public function collect_referenced_media( $attachment_ids, $html_blobs ) {
		$upload  = wp_upload_dir();
		$basedir = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );
		$baseurl = rtrim( (string) $upload['baseurl'], '/' );
		$records = array();

		// Discover extra attachment IDs embedded in Gutenberg blocks / [gallery] / wp-image-* classes
		$all_att_ids = array_map( 'intval', (array) $attachment_ids );
		foreach ( (array) $html_blobs as $html ) {
			$all_att_ids = array_merge( $all_att_ids, $this->extract_attachment_ids_from_html( $html ) );
		}
		$all_att_ids = array_values( array_unique( array_filter( $all_att_ids ) ) );

		// 1. Collect from explicit & discovered attachment IDs (NEVER drop a master file!)
		foreach ( $all_att_ids as $att_id ) {
			$abs = $this->resolve_original_attachment_file( $att_id );
			if ( ! $abs ) {
				continue;
			}
			$rel = $this->compute_relative_upload_path( $abs, $basedir, $att_id );
			$key = ( '\\' === DIRECTORY_SEPARATOR ) ? strtolower( $rel ) : $rel;
			if ( ! isset( $records[ $key ] ) ) {
				$records[ $key ] = array(
					'old_attachment_id'  => $att_id,
					'old_attachment_ids' => array( $att_id ),
					'abs_path'           => $abs,
					'rel_path'           => $rel,
					'zip_path'           => '',
					'original_url'       => $baseurl . '/' . $rel,
					'aliases'            => array(),
					'title'              => function_exists( 'get_the_title' ) ? (string) get_the_title( $att_id ) : basename( $rel ),
					'alt'                => function_exists( 'get_post_meta' ) ? (string) get_post_meta( $att_id, '_wp_attachment_image_alt', true ) : '',
					'caption'            => ( function_exists( 'get_post' ) && ( $ap = get_post( $att_id ) ) ) ? (string) $ap->post_excerpt : '',
					'description'        => ( function_exists( 'get_post' ) && ( $ap2 = get_post( $att_id ) ) ) ? (string) $ap2->post_content : '',
				);
			} else {
				if ( 0 === $records[ $key ]['old_attachment_id'] ) {
					$records[ $key ]['old_attachment_id'] = $att_id;
				}
				if ( ! in_array( $att_id, $records[ $key ]['old_attachment_ids'], true ) ) {
					$records[ $key ]['old_attachment_ids'][] = $att_id;
				}
			}

			if ( function_exists( 'wp_get_attachment_url' ) ) {
				$wp_att_url = (string) wp_get_attachment_url( $att_id );
				if ( '' !== $wp_att_url ) {
					$records[ $key ]['aliases'][] = $wp_att_url;
				}
			}

			// Register all WP generated thumbnail URLs as aliases so content URLs pointing to cropped sizes remap to the new original!
			if ( function_exists( 'wp_get_attachment_metadata' ) ) {
				$meta = wp_get_attachment_metadata( $att_id );
				$dir  = dirname( $rel );
				$pref = ( '.' !== $dir && '' !== $dir ) ? $dir . '/' : '';
				if ( ! empty( $meta['file'] ) ) {
					$records[ $key ]['aliases'][] = $baseurl . '/' . ltrim( SM_Security::normalize_path( $meta['file'] ), '/' );
				}
				if ( ! empty( $meta['sizes'] ) && is_array( $meta['sizes'] ) ) {
					foreach ( $meta['sizes'] as $sz ) {
						if ( ! empty( $sz['file'] ) ) {
							$records[ $key ]['aliases'][] = $baseurl . '/' . $pref . $sz['file'];
						}
					}
				}
			}
		}

		// 2. Collect from embedded HTML/downloadable URLs (resolving cropped URLs back to originals)
		foreach ( (array) $html_blobs as $html ) {
			foreach ( $this->extract_urls_from_html( $html ) as $url ) {
				$resolved = $this->resolve_url_to_original_file( $url );
				if ( ! $resolved ) {
					continue;
				}
				$key = ( '\\' === DIRECTORY_SEPARATOR ) ? strtolower( $resolved['rel_path'] ) : $resolved['rel_path'];
				if ( ! isset( $records[ $key ] ) ) {
					$records[ $key ] = array(
						'old_attachment_id'  => 0,
						'old_attachment_ids' => array(),
						'abs_path'           => $resolved['abs_path'],
						'rel_path'           => $resolved['rel_path'],
						'zip_path'           => '',
						'original_url'       => $baseurl . '/' . $resolved['rel_path'],
						'aliases'            => array(),
						'title'              => basename( $resolved['rel_path'] ),
						'alt'                => '',
						'caption'            => '',
						'description'        => '',
					);
				}
				$records[ $key ]['aliases'][] = $resolved['source_url'];
				$records[ $key ]['aliases'][] = rawurldecode( $resolved['source_url'] );
			}
		}

		// 3. Assign safe ASCII zip_path (prevents Persian/UTF-8 ZipArchive filename corruption) & deduplicate aliases
		$idx = 0;
		foreach ( $records as &$rec ) {
			$idx++;
			$ext             = strtolower( pathinfo( $rec['rel_path'], PATHINFO_EXTENSION ) );
			$safe_ext        = preg_replace( '/[^a-z0-9]/', '', $ext );
			$hash8           = substr( md5( $rec['rel_path'] ), 0, 8 );
			$rec['zip_path'] = sprintf( 'media/m_%05d_%s%s', $idx, $hash8, '' !== $safe_ext ? '.' . $safe_ext : '' );
			$rec['aliases']  = array_values( array_unique( array_filter( $rec['aliases'] ) ) );
		}
		unset( $rec );

		return array_values( $records );
	}
}
