<?php
/**
 * WP-CLI Commands for Site Mover (v7.0.0).
 * Usage:
 *   wp site-mover health [--format=json] [--diagnostics]
 *   wp site-mover export [--profile=slug] [--roles=customer] [--features=...] [--date-from=YYYY-MM-DD] [--date-to=YYYY-MM-DD] [--order-statuses=completed,processing] [--passphrase=SECRET] [--anonymize=1] [--label=pre-redesign] [--published-only=1] [--format=json]
 *   wp site-mover inspect --file=/path/to/export.zip [--passphrase=SECRET] [--format=json]
 *   wp site-mover import --file=/path/to/export.zip [--roles=customer] [--conflict=skip|update|merge_meta] [--passphrase=SECRET] [--anonymize=1] [--dry-run=1] [--export-redirects=redirection_json|csv|htaccess|nginx] [--format=json]
 *   wp site-mover rollback [--list] [--journal=import_xxx] [--dry-run=1]
 *   wp site-mover history [--limit=20] [--clear=1] [--format=json]
 *   wp site-mover schedule [--run-now=1] [--enable=1|0] [--recurrence=daily|twicedaily|weekly] [--retention=5] [--profile=slug]
 *   wp site-mover cleanup
 *   wp site-mover sync_ping [--allow-local=1]
 *   wp site-mover sync_diff [--allow-local=1] [--format=json]
 *   wp site-mover sync_push --entity=product --id=123 [--taxonomy=product_cat] [--allow-local=1]
 *   wp site-mover sync_retry [--allow-local=1] [--respect-backoff=1]
 *   wp site-mover send_backup --file=/path/to/export.zip [--target=<id>] [--remote-url=<url> --secret=<secret>] [--chunk-kb=512] [--allow-local=1] [--ssl-verify=1] [--format=json]
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_CLI {

	private static function parse_bool_flag( $assoc_args, $key, $default = false ) {
		if ( ! isset( $assoc_args[ $key ] ) ) {
			return $default;
		}
		return ( '' === $assoc_args[ $key ] || filter_var( $assoc_args[ $key ], FILTER_VALIDATE_BOOLEAN ) );
	}

	public function health( $args = array(), $assoc_args = array() ) {
		$checks = SM_Health_Check::run();
		if ( self::parse_bool_flag( $assoc_args, 'diagnostics', false ) ) {
			WP_CLI::line( SM_Report_Builder::build_diagnostics_text( $checks ) );
			return;
		}
		if ( isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'] ) {
			WP_CLI::line( SM_Security::safe_json_encode( $checks, JSON_PRETTY_PRINT ) );
			return;
		}
		foreach ( $checks as $key => $info ) {
			$status = ! empty( $info['passed'] ) ? 'OK' : 'WARN';
			WP_CLI::line( sprintf( '[%s] %s: %s', $status, $key, $info['value'] ) );
		}
	}

	public function export( $args = array(), $assoc_args = array() ) {
		$options = array();
		if ( ! empty( $assoc_args['profile'] ) ) {
			$prof = SM_Profiles::get( $assoc_args['profile'] );
			if ( ! $prof || empty( $prof['config'] ) ) {
				WP_CLI::error( 'Saved profile not found: ' . $assoc_args['profile'] );
			}
			$options = $prof['config'];
		}

		if ( isset( $assoc_args['roles'] ) ) {
			$options['allowed_roles'] = explode( ',', (string) $assoc_args['roles'] );
		} elseif ( empty( $options['allowed_roles'] ) ) {
			$options['allowed_roles'] = array( 'customer' );
		}

		if ( isset( $assoc_args['features'] ) ) {
			$options['features'] = array_map( 'sanitize_key', explode( ',', (string) $assoc_args['features'] ) );
		} elseif ( ! array_key_exists( 'features', $options ) ) {
			$options['features'] = null;
		}

		if ( isset( $assoc_args['cpts'] ) ) {
			$options['selected_cpts'] = array_map( 'sanitize_key', explode( ',', (string) $assoc_args['cpts'] ) );
		}
		if ( isset( $assoc_args['label'] ) ) {
			$options['export_label'] = sanitize_text_field( (string) $assoc_args['label'] );
		}
		if ( isset( $assoc_args['published-only'] ) ) {
			$options['export_published_only'] = self::parse_bool_flag( $assoc_args, 'published-only', false );
		}
		if ( isset( $assoc_args['include-empty-terms'] ) ) {
			$options['export_empty_terms'] = self::parse_bool_flag( $assoc_args, 'include-empty-terms', true );
		}
		if ( isset( $assoc_args['date-from'] ) ) {
			$options['export_date_from'] = sanitize_text_field( (string) $assoc_args['date-from'] );
		}
		if ( isset( $assoc_args['date-to'] ) ) {
			$options['export_date_to'] = sanitize_text_field( (string) $assoc_args['date-to'] );
		}
		if ( isset( $assoc_args['order-statuses'] ) ) {
			$options['export_order_statuses'] = array_map( 'sanitize_key', explode( ',', (string) $assoc_args['order-statuses'] ) );
		}
		if ( isset( $assoc_args['passphrase'] ) ) {
			$options['encryption_passphrase'] = (string) $assoc_args['passphrase'];
		}
		if ( isset( $assoc_args['anonymize'] ) ) {
			$options['anonymize_pii'] = self::parse_bool_flag( $assoc_args, 'anonymize', false );
		}

		$is_json = isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'];
		if ( ! $is_json ) {
			WP_CLI::line( 'Starting Site Mover v' . ( defined( 'SM_VERSION' ) ? SM_VERSION : '7.1.0' ) . ' export...' );
		}
		$exporter = new SM_Exporter();
		$result   = $exporter->build_export_zip( $options );

		if ( empty( $result['success'] ) ) {
			WP_CLI::error( isset( $result['error'] ) ? $result['error'] : 'Export failed.' );
		}
		if ( $is_json ) {
			WP_CLI::line( SM_Security::safe_json_encode( $result, JSON_PRETTY_PRINT ) );
			return;
		}
		WP_CLI::success( 'Export ZIP created: ' . $result['zip_path'] );
		$audit_st = isset( $result['audit_report']['status'] ) ? $result['audit_report']['status'] : 'OK';
		WP_CLI::line( sprintf(
			'Audit: %s | Encrypted: %s | Anonymized: %s',
			$audit_st,
			! empty( $result['encrypted'] ) ? 'AES-256-GCM' : 'No',
			! empty( $result['anonymized'] ) ? 'Yes' : 'No'
		) );
	}

	public function inspect( $args = array(), $assoc_args = array() ) {
		$file = isset( $assoc_args['file'] ) ? (string) $assoc_args['file'] : '';
		if ( '' === $file || ! file_exists( $file ) ) {
			WP_CLI::error( 'Please provide a valid --file=/path/to/export.zip' );
		}
		$pass     = isset( $assoc_args['passphrase'] ) ? (string) $assoc_args['passphrase'] : '';
		$importer = new SM_Importer();
		$res      = $importer->inspect_zip_bundle( $file, $pass );
		if ( empty( $res['success'] ) ) {
			WP_CLI::error( isset( $res['error'] ) ? $res['error'] : 'Inspection failed.' );
		}
		// Clean up extracted inspection workspace right away in CLI inspect mode
		if ( ! empty( $res['job_id'] ) ) {
			SM_Security::cleanup_directory( SM_Security::prepare_protected_workspace( $res['job_id'] ) );
		}
		if ( isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'] ) {
			WP_CLI::line( SM_Security::safe_json_encode( $res, JSON_PRETTY_PRINT ) );
			return;
		}
		WP_CLI::success( sprintf(
			'Valid Site Mover bundle (schema %s) from %s generated at %s [Encrypted: %s | Anonymized: %s]',
			isset( $res['schema_version'] ) ? $res['schema_version'] : '?',
			isset( $res['source_site'] ) ? $res['source_site'] : '?',
			isset( $res['generated'] ) ? $res['generated'] : '?',
			! empty( $res['encrypted'] ) ? 'Yes' : 'No',
			! empty( $res['anonymized'] ) ? 'Yes' : 'No'
		) );
		foreach ( (array) ( isset( $res['counts'] ) ? $res['counts'] : array() ) as $k => $v ) {
			WP_CLI::line( sprintf( '  - %s: %d', $k, (int) $v ) );
		}
	}

	public function import( $args = array(), $assoc_args = array() ) {
		$file = isset( $assoc_args['file'] ) ? (string) $assoc_args['file'] : '';
		if ( '' === $file || ! file_exists( $file ) ) {
			WP_CLI::error( 'Please provide a valid --file=/path/to/export.zip' );
		}
		$roles    = isset( $assoc_args['roles'] ) ? explode( ',', (string) $assoc_args['roles'] ) : array( 'customer' );
		$features = isset( $assoc_args['features'] )
			? array_map( 'sanitize_key', explode( ',', (string) $assoc_args['features'] ) )
			: null;
		$dry_run  = self::parse_bool_flag( $assoc_args, 'dry-run', false );
		$conflict = isset( $assoc_args['conflict'] ) ? sanitize_key( (string) $assoc_args['conflict'] ) : 'skip';
		$is_json  = isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'];

		if ( ! $is_json ) {
			WP_CLI::line( $dry_run ? 'Running Site Mover DRY-RUN import...' : 'Running Site Mover LIVE import...' );
		}
		$importer = new SM_Importer();
		$imp_opts = array(
			'allowed_roles'   => $roles,
			'features'        => $features,
			'dry_run'         => $dry_run,
			'conflict_policy' => $conflict,
			'passphrase'      => isset( $assoc_args['passphrase'] ) ? (string) $assoc_args['passphrase'] : '',
			'anonymize_pii'   => self::parse_bool_flag( $assoc_args, 'anonymize', false ),
		);
		if ( isset( $assoc_args['cpts'] ) ) {
			$imp_opts['selected_cpts'] = array_map( 'sanitize_key', explode( ',', (string) $assoc_args['cpts'] ) );
		}
		$result = $importer->run_zip_import( $file, $imp_opts );

		if ( empty( $result['success'] ) ) {
			WP_CLI::error( isset( $result['error'] ) ? $result['error'] : 'Import failed.' );
		}

		if ( $dry_run && ! empty( $result['job_id'] ) ) {
			$upload_dir = wp_upload_dir();
			$safe_jid   = sanitize_key( (string) $result['job_id'] );
			if ( '' !== $safe_jid && ! empty( $upload_dir['basedir'] ) ) {
				$dry_ws = rtrim( SM_Security::normalize_path( $upload_dir['basedir'] ), '/' ) . '/site-mover-tmp/' . $safe_jid;
				if ( is_dir( $dry_ws ) ) {
					SM_Security::cleanup_directory( $dry_ws );
				}
			}
		}

		if ( ! empty( $assoc_args['export-redirects'] ) && ! empty( $result['redirects'] ) ) {
			$rmap     = new SM_Redirects();
			$rmap->load_rules( $result['redirects'] );
			$exp      = $rmap->export_format( (string) $assoc_args['export-redirects'] );
			$out_path = dirname( $file ) . '/site-mover-redirects-' . gmdate( 'Ymd-His' ) . '.' . $exp['ext'];
			if ( false === @file_put_contents( $out_path, $exp['content'], LOCK_EX ) ) {
				WP_CLI::warning( 'Failed to write 301 redirects file: ' . $out_path );
			} else {
				$result['redirects_file'] = $out_path;
			}
		}

		if ( $is_json ) {
			WP_CLI::line( SM_Security::safe_json_encode( $result, JSON_PRETTY_PRINT ) );
			return;
		}

		$u_st  = isset( $result['user_audit']['status'] ) ? $result['user_audit']['status'] : 'N/A';
		$r_st  = isset( $result['relational_audit']['status'] ) ? $result['relational_audit']['status'] : 'N/A';
		$score = isset( $result['integrity_score'] ) ? (int) $result['integrity_score'] : 100;
		$jid   = isset( $result['journal_id'] ) ? (string) $result['journal_id'] : '';
		WP_CLI::success( sprintf(
			'Import finished. Integrity Score: %d%% | User Audit: %s | Relational Audit: %s%s',
			$score,
			$u_st,
			$r_st,
			'' !== $jid ? ( ' | Rollback Journal: ' . $jid ) : ''
		) );
		if ( ! empty( $result['redirects_file'] ) ) {
			WP_CLI::line( '301 Redirects saved to: ' . $result['redirects_file'] );
		}
	}

	public function rollback( $args = array(), $assoc_args = array() ) {
		if ( self::parse_bool_flag( $assoc_args, 'list', false ) || empty( $assoc_args['journal'] ) ) {
			$journals = SM_Rollback::list_journals();
			if ( isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'] ) {
				WP_CLI::line( SM_Security::safe_json_encode( $journals, JSON_PRETTY_PRINT ) );
				return;
			}
			if ( empty( $journals ) ) {
				WP_CLI::line( 'No import rollback journals recorded.' );
				return;
			}
			foreach ( $journals as $j ) {
				WP_CLI::line( sprintf(
					'%s | %s | Items: %d | Status: %s | Source: %s',
					$j['journal_id'],
					$j['created_at'],
					(int) $j['total_items'],
					! empty( $j['rolled_back'] ) ? 'ROLLED_BACK' : 'ACTIVE',
					$j['source_site']
				) );
			}
			return;
		}
		$dry = self::parse_bool_flag( $assoc_args, 'dry-run', false );
		$res = SM_Rollback::execute_rollback( (string) $assoc_args['journal'], $dry );
		if ( empty( $res['success'] ) ) {
			WP_CLI::error( isset( $res['message'] ) ? $res['message'] : 'Rollback failed.' );
		}
		WP_CLI::success( $res['message'] );
	}

	public function history( $args = array(), $assoc_args = array() ) {
		if ( self::parse_bool_flag( $assoc_args, 'clear', false ) ) {
			SM_Rollback::clear_history();
			WP_CLI::success( 'Migration history cleared.' );
			return;
		}
		$limit = isset( $assoc_args['limit'] ) ? max( 1, (int) $assoc_args['limit'] ) : 20;
		$rows  = SM_Rollback::get_history( $limit );
		if ( isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'] ) {
			WP_CLI::line( SM_Security::safe_json_encode( $rows, JSON_PRETTY_PRINT ) );
			return;
		}
		if ( empty( $rows ) ) {
			WP_CLI::line( 'No migration history entries recorded.' );
			return;
		}
		foreach ( $rows as $r ) {
			WP_CLI::line( sprintf(
				'[%s] %s | %s | %s | Score: %s | %s',
				strtoupper( (string) $r['status'] ),
				$r['time'],
				$r['type'],
				$r['actor'],
				null !== $r['integrity_score'] ? ( $r['integrity_score'] . '%' ) : '-',
				$r['summary']
			) );
		}
	}

	public function schedule( $args = array(), $assoc_args = array() ) {
		if ( self::parse_bool_flag( $assoc_args, 'run-now', false ) ) {
			$res = SM_Scheduler::run_scheduled_export();
			if ( empty( $res['success'] ) ) {
				WP_CLI::error( isset( $res['error'] ) ? $res['error'] : 'Scheduled export failed.' );
			}
			WP_CLI::success( 'Scheduled export created: ' . ( isset( $res['zip_path'] ) ? $res['zip_path'] : '' ) );
			return;
		}
		if ( isset( $assoc_args['enable'] ) || isset( $assoc_args['recurrence'] ) || isset( $assoc_args['retention'] ) || isset( $assoc_args['profile'] ) ) {
			$cur = SM_Scheduler::get_schedule_settings();
			if ( isset( $assoc_args['enable'] ) ) {
				$cur['enabled'] = self::parse_bool_flag( $assoc_args, 'enable', false );
			}
			if ( isset( $assoc_args['recurrence'] ) ) {
				$cur['recurrence'] = sanitize_key( (string) $assoc_args['recurrence'] );
			}
			if ( isset( $assoc_args['retention'] ) ) {
				$cur['retention_count'] = (int) $assoc_args['retention'];
			}
			if ( isset( $assoc_args['profile'] ) ) {
				$cur['profile_slug'] = sanitize_key( (string) $assoc_args['profile'] );
			}
			$saved = SM_Scheduler::save_schedule_settings( $cur );
			WP_CLI::success( sprintf( 'Schedule updated: enabled=%s, recurrence=%s, retention=%d', $saved['enabled'] ? 'yes' : 'no', $saved['recurrence'], (int) $saved['retention_count'] ) );
			return;
		}
		WP_CLI::line( SM_Security::safe_json_encode( SM_Scheduler::get_schedule_settings(), JSON_PRETTY_PRINT ) );
	}

	public function cleanup() {
		$upload = wp_upload_dir();
		$root   = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) . '/site-mover-tmp';
		$freed  = round( SM_Security::directory_size_bytes( $root ) / 1048576, 2 );
		SM_Security::cleanup_directory( $root );
		WP_CLI::success( sprintf( 'Cleaned temporary workspace (%s MB freed).', $freed ) );
	}

	/**
	 * Test HMAC-SHA256 Live Sync connection to Destination.
	 */
	public function sync_ping( $args = array(), $assoc_args = array() ) {
		$engine = new SM_Sync_Engine();
		$cfg    = SM_Sync_Engine::get_settings();
		if ( isset( $assoc_args['allow-local'] ) ) {
			$cfg['allow_local_sync'] = self::parse_bool_flag( $assoc_args, 'allow-local', false );
		}
		$res = $engine->send_signed_request( '/ping', array( 'ping' => true, 'from' => site_url() ), $cfg, 'ping', $cfg['remote_url'] );
		if ( empty( $res['success'] ) ) {
			WP_CLI::error( isset( $res['message'] ) ? $res['message'] : 'Ping failed.' );
		}
		WP_CLI::success( sprintf( '%s (latency: %dms, clock skew: %ds)', $res['message'], (int) $res['latency_ms'], (int) $res['clock_skew_sec'] ) );
	}

	/**
	 * Run Live Two-Site Content Diff summary.
	 */
	public function sync_diff( $args = array(), $assoc_args = array() ) {
		$engine = new SM_Sync_Engine();
		$cfg    = SM_Sync_Engine::get_settings();
		if ( isset( $assoc_args['allow-local'] ) ) {
			$cfg['allow_local_sync'] = self::parse_bool_flag( $assoc_args, 'allow-local', false );
		}
		$res = $engine->fetch_remote_diff( $cfg );
		if ( empty( $res['success'] ) ) {
			WP_CLI::error( isset( $res['message'] ) ? $res['message'] : 'Diff failed.' );
		}
		if ( isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'] ) {
			WP_CLI::line( SM_Security::safe_json_encode( $res, JSON_PRETTY_PRINT ) );
			return;
		}
		$s = $res['summary'];
		WP_CLI::success( sprintf(
			'Diff complete (%dms): Total=%d | Synced=%d | Outdated=%d | Missing=%d | Orphans=%d',
			(int) $res['latency_ms'],
			(int) $s['total'],
			(int) $s['synced'],
			(int) $s['outdated'],
			(int) $s['missing'],
			isset( $s['orphans'] ) ? (int) $s['orphans'] : 0
		) );
	}

	/**
	 * Push a single entity immediately via Live Sync.
	 */
	public function sync_push( $args = array(), $assoc_args = array() ) {
		$entity = isset( $assoc_args['entity'] ) ? sanitize_key( (string) $assoc_args['entity'] ) : '';
		$id     = isset( $assoc_args['id'] ) ? (int) $assoc_args['id'] : 0;
		if ( '' === $entity || $id <= 0 ) {
			WP_CLI::error( 'Provide --entity=<product|post|page|cpt|user|order|term|coupon|review> and --id=<ID>.' );
		}
		$cfg = SM_Sync_Engine::get_settings();
		if ( isset( $assoc_args['allow-local'] ) ) {
			$cfg['allow_local_sync'] = self::parse_bool_flag( $assoc_args, 'allow-local', false );
		}
		$extra = array();
		if ( ! empty( $assoc_args['taxonomy'] ) ) {
			$extra['taxonomy'] = sanitize_key( (string) $assoc_args['taxonomy'] );
		}
		$engine = new SM_Sync_Engine();
		$res    = $engine->sync_single_item( $entity, $id, $cfg, $extra );
		if ( empty( $res['success'] ) ) {
			WP_CLI::error( isset( $res['message'] ) ? $res['message'] : 'Sync push failed.' );
		}
		WP_CLI::success( isset( $res['message'] ) ? $res['message'] : 'Entity synced.' );
	}

	/**
	 * Retry items in the Live Sync Dead-Letter Failed Queue.
	 */
	public function sync_retry( $args = array(), $assoc_args = array() ) {
		$respect = self::parse_bool_flag( $assoc_args, 'respect-backoff', false );
		$filter  = null;
		if ( isset( $assoc_args['allow-local'] ) && function_exists( 'add_filter' ) ) {
			$allow  = self::parse_bool_flag( $assoc_args, 'allow-local', false );
			$filter = function () use ( $allow ) { return $allow; };
			add_filter( 'sm_sync_allow_local_targets', $filter, 999 );
		}
		try {
			$engine = new SM_Sync_Engine();
			$res    = $engine->retry_failed_queue( $respect );
		} finally {
			if ( null !== $filter && function_exists( 'remove_filter' ) ) {
				remove_filter( 'sm_sync_allow_local_targets', $filter, 999 );
			}
		}
		WP_CLI::success( isset( $res['message'] ) ? $res['message'] : 'Retry complete.' );
	}

	/**
	 * Send a local Site Mover backup ZIP directly to a destination site's protected Inbox.
	 */
	public function send_backup( $args = array(), $assoc_args = array() ) {
		$file = isset( $assoc_args['file'] ) ? (string) $assoc_args['file'] : '';
		if ( '' === $file || ! is_file( $file ) || ! is_readable( $file ) ) {
			WP_CLI::error( 'Please provide a valid --file=/path/to/export.zip' );
		}

		$target_ref = 'active';
		$override   = array();
		if ( ! empty( $assoc_args['target'] ) ) {
			$target_ref = 'target:' . sanitize_key( (string) $assoc_args['target'] );
		} elseif ( ! empty( $assoc_args['remote-url'] ) || ! empty( $assoc_args['secret'] ) ) {
			$target_ref = 'custom';
			$override   = array(
				'remote_url'       => isset( $assoc_args['remote-url'] ) ? (string) $assoc_args['remote-url'] : '',
				'shared_secret'    => isset( $assoc_args['secret'] ) ? (string) $assoc_args['secret'] : '',
				'allow_local_sync' => self::parse_bool_flag( $assoc_args, 'allow-local', false ),
				'ssl_verify'       => self::parse_bool_flag( $assoc_args, 'ssl-verify', true ),
			);
		}

		$resolved = SM_Backup_Transfer::resolve_destination_settings( $target_ref, $override );
		if ( empty( $resolved['success'] ) ) {
			WP_CLI::error( isset( $resolved['message'] ) ? $resolved['message'] : 'Invalid destination settings.' );
		}
		$dest_settings = $resolved['settings'];
		if ( isset( $assoc_args['allow-local'] ) ) {
			$dest_settings['allow_local_sync'] = self::parse_bool_flag( $assoc_args, 'allow-local', false );
		}
		if ( isset( $assoc_args['ssl-verify'] ) ) {
			$dest_settings['ssl_verify'] = self::parse_bool_flag( $assoc_args, 'ssl-verify', true );
		}

		$chunk_kb    = isset( $assoc_args['chunk-kb'] ) ? max( 64, min( 2048, (int) $assoc_args['chunk-kb'] ) ) : 512;
		$chunk_bytes = $chunk_kb * 1024;
		$is_json     = isset( $assoc_args['format'] ) && 'json' === $assoc_args['format'];

		$on_progress = null;
		if ( ! $is_json ) {
			WP_CLI::line( sprintf( 'Sending %s to %s (%d KB chunks)...', basename( $file ), $dest_settings['remote_url'], $chunk_kb ) );
			$on_progress = function ( $sent_chunks, $total_chunks, $bytes_sent, $total_bytes ) {
				WP_CLI::line( sprintf(
					'  Chunk %d/%d (%.2f / %.2f MB)',
					(int) $sent_chunks,
					(int) $total_chunks,
					$bytes_sent / 1048576,
					$total_bytes / 1048576
				) );
			};
		}

		$res = SM_Backup_Transfer::push_backup_file( $file, $dest_settings, $chunk_bytes, $on_progress );
		if ( empty( $res['success'] ) ) {
			WP_CLI::error( isset( $res['message'] ) ? $res['message'] : 'Backup transfer failed.' );
		}
		if ( $is_json ) {
			WP_CLI::line( SM_Security::safe_json_encode( $res, JSON_PRETTY_PRINT ) );
			return;
		}
		WP_CLI::success( sprintf(
			'Backup delivered to destination Inbox: %s (%.2f MB in %ss)',
			isset( $res['saved_filename'] ) ? $res['saved_filename'] : basename( $file ),
			isset( $res['size_mb'] ) ? (float) $res['size_mb'] : 0,
			isset( $res['duration_sec'] ) ? $res['duration_sec'] : 0
		) );
	}
}
