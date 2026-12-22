<?php
/**
 * Structured Audit Logger for Site Mover (v7.0.0 — Deduplicated Persistent Multi-Phase Logging).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Logger {

	/** @var array */
	private $entries = array();

	/** @var string */
	private $log_file = '';

	public function __construct( $log_file = '' ) {
		$this->log_file = (string) $log_file;
	}

	public function set_log_file( $log_file ) {
		$this->log_file = (string) $log_file;
	}

	public function log( $level, $message, $context = array() ) {
		$entry = array(
			'timestamp' => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'level'     => strtoupper( (string) $level ),
			'message'   => (string) $message,
			'context'   => (array) $context,
		);
		$this->entries[] = $entry;

		if ( '' !== $this->log_file ) {
			$line = sprintf(
				"[%s] [%s] %s %s\n",
				$entry['timestamp'],
				$entry['level'],
				$entry['message'],
				! empty( $entry['context'] ) ? wp_json_encode( $entry['context'] ) : ''
			);
			@file_put_contents( $this->log_file, $line, FILE_APPEND | LOCK_EX );
		}
	}

	public function info( $message, $context = array() ) {
		$this->log( 'INFO', $message, $context );
	}

	public function warning( $message, $context = array() ) {
		$this->log( 'WARNING', $message, $context );
	}

	public function error( $message, $context = array() ) {
		$this->log( 'ERROR', $message, $context );
	}

	public function get_entries() {
		return $this->entries;
	}

	public function to_json() {
		return SM_Security::safe_json_encode( $this->entries, JSON_PRETTY_PRINT );
	}

	/**
	 * Reload persisted entries from runtime log file across multi-step AJAX phases
	 * without duplicating entries already written to the same file during this request,
	 * while preserving structured JSON context objects.
	 */
	public function load_log_file( $log_file = '' ) {
		$path = '' !== (string) $log_file ? (string) $log_file : $this->log_file;
		if ( '' === $path || ! file_exists( $path ) || ! is_readable( $path ) ) {
			return;
		}
		$lines = @file( $path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
		if ( ! is_array( $lines ) ) {
			return;
		}
		$loaded = array();
		foreach ( $lines as $line ) {
			if ( preg_match( '/^\[([^\]]+)\]\s+\[([^\]]+)\]\s+(.*)$/', $line, $m ) ) {
				$msg = rtrim( $m[3] );
				$ctx = array();
				if ( preg_match( '/^(.*?)\s+(\{.*\}|\[.*\])$/', $msg, $cm ) ) {
					$decoded = json_decode( $cm[2], true );
					if ( is_array( $decoded ) ) {
						$msg = $cm[1];
						$ctx = $decoded;
					}
				}
				$loaded[] = array(
					'timestamp' => $m[1],
					'level'     => $m[2],
					'message'   => $msg,
					'context'   => $ctx,
				);
			}
		}
		if ( ! empty( $loaded ) ) {
			if ( '' !== $this->log_file && SM_Security::normalize_path( $path ) === SM_Security::normalize_path( $this->log_file ) ) {
				// Current-request entries were already persisted to this exact log file; replace to prevent duplication.
				$this->entries = $loaded;
			} else {
				$this->entries = array_merge( $loaded, $this->entries );
			}
		}
	}
}
