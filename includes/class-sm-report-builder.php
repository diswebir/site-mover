<?php
/**
 * Client-Ready Printable RTL Persian HTML Audit Certificate & Diagnostics Report Builder (v7.0.0).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Report_Builder {

	/**
	 * Render a self-contained, printable RTL HTML audit certificate from any export/import JSON payload.
	 */
	public static function build_printable_html( $report_data ) {
		$d       = is_array( $report_data ) ? $report_data : array();
		$site    = function_exists( 'site_url' ) ? (string) site_url() : '';
		$ver     = defined( 'SM_VERSION' ) ? SM_VERSION : '7.0.1';
		$date    = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
		$is_dry  = ! empty( $d['dry_run'] );
		$is_exp  = isset( $d['manifest'] ) && is_array( $d['manifest'] );
		$title   = $is_exp
			? 'گواهی ممیزی و گزارش استخراج تمیز (Export Audit)'
			: ( $is_dry ? 'گزارش شبیه‌سازی آزمایشی درون‌ریزی (Dry-Run)' : 'گواهی ممیزی و گزارش درون‌ریزی (Import Audit)' );
		$score   = isset( $d['integrity_score'] ) ? (int) $d['integrity_score'] : ( isset( $d['audit_report']['status'] ) && 'PASSED' === $d['audit_report']['status'] ? 100 : null );

		$e = function ( $v ) {
			return htmlspecialchars( (string) $v, ENT_QUOTES, 'UTF-8' );
		};

		$rows_html = '';
		$counts    = array();
		if ( $is_exp && isset( $d['manifest']['counts'] ) && is_array( $d['manifest']['counts'] ) ) {
			$counts = $d['manifest']['counts'];
		} elseif ( isset( $d['stats'] ) && is_array( $d['stats'] ) ) {
			foreach ( $d['stats'] as $k => $v ) {
				if ( is_array( $v ) ) {
					if ( 'nav_menus' === $k || ( isset( $v['menus'] ) || isset( $v['items'] ) ) ) {
						$counts[ $k ] = sprintf(
							'فهرست: %d | آیتم: %d',
							isset( $v['menus'] ) ? (int) $v['menus'] : 0,
							isset( $v['items'] ) ? (int) $v['items'] : 0
						);
					} else {
						$c     = isset( $v['created'] ) ? (int) $v['created'] : 0;
						$u     = isset( $v['updated'] ) ? (int) $v['updated'] : 0;
						$s     = isset( $v['skipped'] ) ? (int) $v['skipped'] : 0;
						$parts = array(
							sprintf( 'ایجاد: %d', $c ),
							sprintf( 'آپدیت: %d', $u ),
							sprintf( 'تکراری: %d', $s ),
						);
						if ( isset( $v['variations'] ) ) {
							$parts[] = sprintf( 'تنوع: %d', (int) $v['variations'] );
						}
						if ( isset( $v['terms'] ) ) {
							$parts[] = sprintf( 'ترم: %d', (int) $v['terms'] );
						}
						if ( isset( $v['notes'] ) ) {
							$parts[] = sprintf( 'یادداشت: %d', (int) $v['notes'] );
						}
						if ( isset( $v['refunds'] ) ) {
							$parts[] = sprintf( 'استرداد: %d', (int) $v['refunds'] );
						}
						$counts[ $k ] = implode( ' | ', $parts );
					}
				} else {
					$counts[ $k ] = (string) $v;
				}
			}
		}

		foreach ( $counts as $k => $v ) {
			$rows_html .= '<tr><td><code>' . $e( $k ) . '</code></td><td>' . $e( $v ) . '</td></tr>';
		}

		$audit_blocks = '';
		foreach ( array( 'user_audit' => 'ممیزی کاربران', 'relational_audit' => 'یکپارچگی ارتباطی سفارش‌ها', 'summary_audit' => 'تطابق آماری', 'integrity_audit' => 'سلامت رسانه و لینک‌ها', 'audit_report' => 'ممیزی بسته خروجی' ) as $ak => $albl ) {
			if ( isset( $d[ $ak ] ) && is_array( $d[ $ak ] ) ) {
				$st = isset( $d[ $ak ]['status'] ) ? (string) $d[ $ak ]['status'] : 'OK';
				$audit_blocks .= '<div class="kpi"><span class="k">' . $e( $albl ) . '</span><strong class="v">' . $e( $st ) . '</strong></div>';
			}
		}

		$json_pretty = $e( SM_Security::safe_json_encode( self::redact_sensitive( $d ), JSON_PRETTY_PRINT ) );

		return '<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
			. '<title>' . $e( $title ) . '</title>'
			. '<style>'
			. 'body{font-family:Tahoma,system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:32px;line-height:1.7;}'
			. '.sheet{max-width:920px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:32px;box-shadow:0 2px 8px rgba(15,23,42,.05);}'
			. '.head{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #0f172a;padding-bottom:16px;margin-bottom:24px;gap:16px;flex-wrap:wrap;}'
			. 'h1{margin:0;font-size:20px;} .meta{font-size:12px;color:#475569;}'
			. '.score{background:#0f172a;color:#fff;padding:10px 18px;border-radius:10px;text-align:center;}'
			. '.score strong{display:block;font-size:24px;line-height:1.2;}'
			. '.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:24px;}'
			. '.kpi{background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;}'
			. '.kpi .k{display:block;font-size:12px;color:#64748b;} .kpi .v{font-size:16px;color:#0f172a;}'
			. 'table{width:100%;border-collapse:collapse;margin-bottom:24px;font-size:13px;}'
			. 'th,td{border:1px solid #e2e8f0;padding:10px 12px;text-align:right;} th{background:#f1f5f9;}'
			. 'pre{background:#0b1120;color:#e2e8f0;padding:16px;border-radius:10px;overflow:auto;direction:ltr;text-align:left;font-size:11.5px;max-height:420px;}'
			. '@media print{body{background:#fff;padding:0;}.sheet{border:0;box-shadow:none;}pre{max-height:none;}}'
			. '</style></head><body><div class="sheet">'
			. '<div class="head"><div><h1>' . $e( $title ) . '</h1>'
			. '<div class="meta">Site Mover v' . $e( $ver ) . ' | سایت: ' . $e( $site ) . ' | زمان: ' . $e( $date ) . '</div></div>'
			. ( null !== $score ? '<div class="score"><span>امتیاز یکپارچگی</span><strong>' . (int) $score . '%</strong></div>' : '' )
			. '</div>'
			. ( '' !== $audit_blocks ? '<div class="kpis">' . $audit_blocks . '</div>' : '' )
			. '<h2>خلاصه آماری موجودیت‌ها</h2><table><thead><tr><th>موجودیت</th><th>آمار</th></tr></thead><tbody>' . $rows_html . '</tbody></table>'
			. '<h2>جزئیات کامل ممیزی (JSON)</h2><pre>' . $json_pretty . '</pre>'
			. '</div></body></html>';
	}

	/**
	 * Recursively redact sensitive credentials/secrets from audit report payloads.
	 */
	private static function redact_sensitive( $data, $depth = 0 ) {
		if ( $depth > 16 || ! is_array( $data ) ) {
			return $data;
		}
		$secret_keys = array( 'shared_secret', 'encryption_passphrase', 'passphrase', 'user_pass', 'anonymization_key' );
		$out         = array();
		foreach ( $data as $k => $v ) {
			if ( is_string( $k ) && in_array( strtolower( $k ), $secret_keys, true ) && '' !== $v && null !== $v ) {
				$out[ $k ] = '[REDACTED]';
			} elseif ( is_array( $v ) ) {
				$out[ $k ] = self::redact_sensitive( $v, $depth + 1 );
			} else {
				$out[ $k ] = $v;
			}
		}
		return $out;
	}

	/**
	 * Build a crisp copy-ready plain-text system diagnostics summary for support / DevOps.
	 */
	public static function build_diagnostics_text( $health_checks ) {
		$lines = array(
			'=== Site Mover System Diagnostics ===',
			'Plugin Version: ' . ( defined( 'SM_VERSION' ) ? SM_VERSION : '7.0.1' ),
			'Site URL: ' . ( function_exists( 'site_url' ) ? site_url() : 'N/A' ),
			'Generated At: ' . gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'------------------------------------------------',
		);
		foreach ( (array) $health_checks as $key => $info ) {
			$status  = ! empty( $info['passed'] ) ? 'OK' : 'WARN';
			$lines[] = sprintf( '[%s] %s: %s', $status, $key, isset( $info['value'] ) ? $info['value'] : '' );
		}
		return implode( "\n", $lines );
	}
}
