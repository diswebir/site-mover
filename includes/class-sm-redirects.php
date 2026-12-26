<?php
/**
 * SEO-Safe 301 Redirect Map Collector & Multi-Format Exporter (v7.0.0).
 * Captures source -> destination URL changes during migration and exports rules for:
 *   - Redirection WordPress Plugin (JSON)
 *   - Rank Math / Yoast (CSV)
 *   - Apache (.htaccess)
 *   - Nginx (rewrite map)
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Redirects {

	/** @var array<string,array{source:string,target:string,type:string,code:int}> */
	private $rules = array();

	/**
	 * Record a source -> target redirect rule if the path actually changed (or domain differed with explicit slug/path change).
	 */
	public function record( $old_path, $new_path, $entity_type = 'post', $code = 301 ) {
		$src = $this->normalize_rel_path( $old_path );
		$dst = $this->normalize_rel_path( $new_path );
		if ( '' === $src || '/' === $src || '' === $dst || $src === $dst ) {
			return false;
		}
		$this->rules[ $src ] = array(
			'source' => $src,
			'target' => $dst,
			'type'   => sanitize_key( (string) $entity_type ),
			'code'   => in_array( (int) $code, array( 301, 302, 307, 308 ), true ) ? (int) $code : 301,
		);
		return true;
	}

	private function normalize_rel_path( $url_or_path ) {
		$raw = trim( (string) $url_or_path );
		if ( '' === $raw ) {
			return '';
		}
		if ( preg_match( '#^https?://#i', $raw ) ) {
			$raw = (string) parse_url( $raw, PHP_URL_PATH );
		}
		$raw = rawurldecode( $raw );
		$raw = preg_replace( '/[\x00-\x1F\x7F]/', '', $raw );
		$raw = str_replace( '\\', '/', $raw );
		$raw = '/' . ltrim( $raw, '/' );
		return preg_replace( '#/+#', '/', $raw );
	}

	public function get_rules() {
		return array_values( $this->rules );
	}

	public function count() {
		return count( $this->rules );
	}

	public function load_rules( $rules ) {
		foreach ( (array) $rules as $r ) {
			if ( is_array( $r ) && ! empty( $r['source'] ) && ! empty( $r['target'] ) ) {
				$this->record( $r['source'], $r['target'], isset( $r['type'] ) ? $r['type'] : 'post', isset( $r['code'] ) ? $r['code'] : 301 );
			}
		}
	}

	public function save_to_file( $filepath ) {
		return false !== @file_put_contents( $filepath, SM_Security::safe_json_encode( $this->get_rules(), JSON_PRETTY_PRINT ), LOCK_EX );
	}

	public function load_from_file( $filepath ) {
		if ( file_exists( $filepath ) && is_readable( $filepath ) ) {
			$decoded = json_decode( (string) @file_get_contents( $filepath ), true );
			if ( is_array( $decoded ) ) {
				$this->load_rules( $decoded );
			}
		}
	}

	/**
	 * Export in Redirection Plugin JSON format.
	 */
	public function export_redirection_json() {
		$out = array(
			'plugin'    => array( 'version' => defined( 'SM_VERSION' ) ? SM_VERSION : '7.0.1', 'generator' => 'Site Mover' ),
			'redirects' => array(),
		);
		foreach ( $this->get_rules() as $r ) {
			$out['redirects'][] = array(
				'url'         => $r['source'],
				'action_data' => array( 'url' => $r['target'] ),
				'action_type' => 'url',
				'action_code' => $r['code'],
				'match_type'  => 'url',
				'title'       => 'Site Mover (' . $r['type'] . ')',
				'enabled'     => true,
			);
		}
		return SM_Security::safe_json_encode( $out, JSON_PRETTY_PRINT );
	}

	/**
	 * Export in Rank Math / Yoast CSV format (source,destination,type,category,status).
	 */
	public function export_csv() {
		$lines = array( 'source,destination,type,category,status' );
		$safe_cell = function ( $v ) {
			$v = str_replace( array( "\r", "\n" ), '', (string) $v );
			if ( '' !== $v && preg_match( '/^[=+\-@\t]/', $v ) ) {
				$v = "'" . $v;
			}
			return str_replace( '"', '""', $v );
		};
		foreach ( $this->get_rules() as $r ) {
			$src = $safe_cell( ltrim( $r['source'], '/' ) );
			$dst = $safe_cell( $r['target'] );
			$lines[] = sprintf( '"%s","%s",%d,"%s",active', $src, $dst, (int) $r['code'], $r['type'] );
		}
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Percent-encode only non-ASCII bytes and whitespace in redirect targets per RFC 9110.
	 */
	private static function encode_location_path( $val ) {
		$encoded = preg_replace_callback( '/[^\x21-\x7E]/', function ( $m ) {
			return rawurlencode( $m[0] );
		}, (string) $val );
		return is_string( $encoded ) ? $encoded : (string) $val;
	}

	/**
	 * Export Apache .htaccess Redirect rules.
	 */
	public function export_htaccess() {
		$lines = array(
			'# Site Mover 301 Redirect Rules',
			'<IfModule mod_alias.c>',
		);
		foreach ( $this->get_rules() as $r ) {
			$src = (string) preg_replace( '/[\x00-\x1F\x7F"\\\\]/', '', (string) $r['source'] );
			$dst = self::encode_location_path( (string) preg_replace( '/[\x00-\x1F\x7F"\\\\]/', '', (string) $r['target'] ) );
			$lines[] = sprintf( 'Redirect %d "%s" "%s"', (int) $r['code'], $src, $dst );
		}
		$lines[] = '</IfModule>';
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Export Nginx exact-location redirect block.
	 */
	public function export_nginx() {
		$lines = array( '# Site Mover Nginx 301 Redirect Rules' );
		$encode_ng = function ( $s, $encode_utf8 = false ) {
			$s = (string) preg_replace( '/[\x00-\x1F\x7F;{}\\\\]/', '', (string) $s );
			$s = str_replace(
				array( ' ', '#', '$', '"', "'" ),
				array( '%20', '%23', '%24', '%22', '%27' ),
				$s
			);
			return $encode_utf8 ? self::encode_location_path( $s ) : $s;
		};
		foreach ( $this->get_rules() as $r ) {
			$src = $encode_ng( $r['source'], false );
			$dst = $encode_ng( $r['target'], true );
			$lines[] = sprintf( 'location = %s { return %d %s; }', $src, (int) $r['code'], $dst );
		}
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Export by format key: 'redirection_json' | 'csv' | 'htaccess' | 'nginx'.
	 */
	public function export_format( $format ) {
		$fmt = sanitize_key( (string) $format );
		if ( 'csv' === $fmt || 'rankmath_csv' === $fmt ) {
			return array( 'mime' => 'text/csv; charset=utf-8', 'ext' => 'csv', 'content' => $this->export_csv() );
		}
		if ( 'htaccess' === $fmt ) {
			return array( 'mime' => 'text/plain; charset=utf-8', 'ext' => 'htaccess.txt', 'content' => $this->export_htaccess() );
		}
		if ( 'nginx' === $fmt ) {
			return array( 'mime' => 'text/plain; charset=utf-8', 'ext' => 'nginx.conf', 'content' => $this->export_nginx() );
		}
		return array( 'mime' => 'application/json; charset=utf-8', 'ext' => 'json', 'content' => $this->export_redirection_json() );
	}
}
