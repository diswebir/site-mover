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

	const MAX_MEMORY_ENTRIES = 2000;

	/** @var array */
	private $entries = array();

	/** @var array Entries not yet successfully persisted to $this->log_file */
	private $unpersisted = array();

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
		if ( count( $this->entries ) > self::MAX_MEMORY_ENTRIES ) {
			$this->entries = array_slice( $this->entries, -self::MAX_MEMORY_ENTRIES );
		}

		$persisted = false;
		if ( '' !== $this->log_file ) {
			$line      = SM_Security::safe_json_encode( $entry ) . "\n";
			$persisted = ( false !== @file_put_contents( $this->log_file, $line, FILE_APPEND | LOCK_EX ) );
		}
		if ( ! $persisted ) {
			$this->unpersisted[] = $entry;
			if ( count( $this->unpersisted ) > self::MAX_MEMORY_ENTRIES ) {
				$this->unpersisted = array_slice( $this->unpersisted, -self::MAX_MEMORY_ENTRIES );
			}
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
	 * while preserving structured JSON context objects and multi-line messages.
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
			$trim = ltrim( $line );
			if ( '' !== $trim && '{' === $trim[0] ) {
				$j = json_decode( $trim, true );
				if ( is_array( $j ) && isset( $j['timestamp'], $j['level'], $j['message'] ) ) {
					$loaded[] = array(
						'timestamp' => (string) $j['timestamp'],
						'level'     => (string) $j['level'],
						'message'   => (string) $j['message'],
						'context'   => isset( $j['context'] ) && is_array( $j['context'] ) ? $j['context'] : array(),
					);
					continue;
				}
			}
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
		if ( '' !== $this->log_file && SM_Security::normalize_path( $path ) === SM_Security::normalize_path( $this->log_file ) ) {
			// Preserve any in-memory entries not successfully persisted to this file yet.
			$this->entries = array_merge( $loaded, $this->unpersisted );
		} elseif ( ! empty( $loaded ) ) {
			$this->entries = array_merge( $loaded, $this->entries );
		}
		if ( count( $this->entries ) > self::MAX_MEMORY_ENTRIES ) {
			$this->entries = array_slice( $this->entries, -self::MAX_MEMORY_ENTRIES );
		}
	}
}
