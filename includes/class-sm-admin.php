<?php
/**
 * RTL Persian Tabbed Admin Panel (v7.0.0):
 * - 6 Executive Tabs: Health & Diagnostics, 5-Step Guided Export Wizard (Profiles, Date/Status Filter, AES-256-GCM, PII Anonymizer),
 *   Smart 2-Step Import (Conflict Policy, Decryption, Redirect Exporter), Managed Archives Bridge,
 *   One-Way Live Two-Site Sync (Multi-Target, Coupons/Reviews, Orphans), and History / Scheduler / Safe Rollback.
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Admin {

	/** @var string */
	private $hook_suffix = '';

	public function init() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'wp_ajax_sm_scan_meta_keys', array( $this, 'ajax_scan_meta_keys' ) );
		add_action( 'wp_ajax_sm_export_step', array( $this, 'ajax_export_step' ) );
		add_action( 'wp_ajax_sm_inspect_zip', array( $this, 'ajax_inspect_zip' ) );
		add_action( 'wp_ajax_sm_import_step', array( $this, 'ajax_import_step' ) );
		add_action( 'wp_ajax_sm_download_zip', array( $this, 'ajax_download_zip' ) );
		add_action( 'wp_ajax_sm_cleanup_tmp', array( $this, 'ajax_cleanup_tmp' ) );
		add_action( 'wp_ajax_sm_list_archives', array( $this, 'ajax_list_archives' ) );
		add_action( 'wp_ajax_sm_delete_archive', array( $this, 'ajax_delete_archive' ) );
		add_action( 'wp_ajax_sm_save_sync_settings', array( $this, 'ajax_save_sync_settings' ) );
		add_action( 'wp_ajax_sm_test_sync_connection', array( $this, 'ajax_test_sync_connection' ) );
		add_action( 'wp_ajax_sm_generate_sync_secret', array( $this, 'ajax_generate_sync_secret' ) );
		add_action( 'wp_ajax_sm_get_sync_logs', array( $this, 'ajax_get_sync_logs' ) );
		add_action( 'wp_ajax_sm_clear_sync_logs', array( $this, 'ajax_clear_sync_logs' ) );
		add_action( 'wp_ajax_sm_sync_diff', array( $this, 'ajax_sync_diff' ) );
		add_action( 'wp_ajax_sm_sync_single_item', array( $this, 'ajax_sync_single_item' ) );
		add_action( 'wp_ajax_sm_retry_failed_sync', array( $this, 'ajax_retry_failed_sync' ) );
		add_action( 'wp_ajax_sm_clear_failed_sync', array( $this, 'ajax_clear_failed_sync' ) );
		add_action( 'wp_ajax_sm_trash_sync_orphan', array( $this, 'ajax_trash_sync_orphan' ) );
		add_action( 'wp_ajax_sm_copy_export_to_inbox', array( $this, 'ajax_copy_export_to_inbox' ) );
		add_action( 'wp_ajax_sm_list_profiles', array( $this, 'ajax_list_profiles' ) );
		add_action( 'wp_ajax_sm_save_profile', array( $this, 'ajax_save_profile' ) );
		add_action( 'wp_ajax_sm_delete_profile', array( $this, 'ajax_delete_profile' ) );
		add_action( 'wp_ajax_sm_save_sync_target', array( $this, 'ajax_save_sync_target' ) );
		add_action( 'wp_ajax_sm_delete_sync_target', array( $this, 'ajax_delete_sync_target' ) );
		add_action( 'wp_ajax_sm_activate_sync_target', array( $this, 'ajax_activate_sync_target' ) );
		add_action( 'wp_ajax_sm_get_history', array( $this, 'ajax_get_history' ) );
		add_action( 'wp_ajax_sm_clear_history', array( $this, 'ajax_clear_history' ) );
		add_action( 'wp_ajax_sm_execute_rollback', array( $this, 'ajax_execute_rollback' ) );
		add_action( 'wp_ajax_sm_download_redirects', array( $this, 'ajax_download_redirects' ) );
		add_action( 'wp_ajax_sm_build_html_report', array( $this, 'ajax_build_html_report' ) );
		add_action( 'wp_ajax_sm_save_schedule_settings', array( $this, 'ajax_save_schedule_settings' ) );
		add_action( 'wp_ajax_sm_run_scheduled_export_now', array( $this, 'ajax_run_scheduled_export_now' ) );
		add_action( 'wp_ajax_sm_save_notification_settings', array( $this, 'ajax_save_notification_settings' ) );
		add_action( 'wp_ajax_sm_test_notification', array( $this, 'ajax_test_notification' ) );
		add_action( 'wp_ajax_sm_send_backup_step', array( $this, 'ajax_send_backup_step' ) );
		add_action( 'wp_ajax_sm_ping_send_target', array( $this, 'ajax_ping_send_target' ) );
		add_action( 'wp_ajax_sm_get_send_targets', array( $this, 'ajax_get_send_targets' ) );
	}

	public function register_menu() {
		$this->hook_suffix = add_menu_page(
			esc_html__( 'انتقال سایت (Site Mover)', 'site-mover' ),
			esc_html__( 'انتقال سایت', 'site-mover' ),
			'manage_options',
			'site-mover',
			array( $this, 'render_admin_page' ),
			'dashicons-database-export',
			58
		);
	}

	public function enqueue_assets( $hook ) {
		if ( empty( $this->hook_suffix ) || $this->hook_suffix !== $hook ) {
			return;
		}
		wp_enqueue_style( 'sm-admin-css', SM_PLUGIN_URL . 'assets/css/admin.css', array(), SM_VERSION );
		wp_enqueue_script( 'sm-admin-js', SM_PLUGIN_URL . 'assets/js/admin.js', array(), SM_VERSION, true );
		wp_localize_script( 'sm-admin-js', 'SM_Ajax', array(
			'ajax_url'     => admin_url( 'admin-ajax.php' ),
			'nonce'        => wp_create_nonce( 'sm_admin_nonce' ),
			'profiles'     => array_values( SM_Profiles::get_all() ),
			'send_targets' => SM_Backup_Transfer::get_ui_target_options(),
		) );
	}

	private function get_server_inbox_zips() {
		$upload    = wp_upload_dir();
		$inbox_dir = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) . '/site-mover-inbox';
		SM_Security::protect_directory( $inbox_dir );
		if ( ! is_dir( $inbox_dir ) ) {
			return array();
		}
		$files = array();
		$globs = glob( $inbox_dir . '/*.zip' );
		foreach ( is_array( $globs ) ? $globs : array() as $path ) {
			if ( is_file( $path ) && is_readable( $path ) ) {
				$sz_mb   = round( (float) filesize( $path ) / 1048576, 2 );
				$files[] = array( 'name' => basename( $path ), 'label' => basename( $path ) . ' (' . $sz_mb . ' MB)' );
			}
		}
		return $files;
	}


	/**
	 * Collect all exported ZIP archives, Server Inbox ZIPs, and extracted temporary import workspaces (v5.0.1).
	 */
	private function collect_managed_archives() {
		$upload    = wp_upload_dir();
		$basedir   = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );
		$tmp_root  = $basedir . '/site-mover-tmp';
		$inbox_dir = $basedir . '/site-mover-inbox';
		$nonce     = function_exists( 'wp_create_nonce' ) ? wp_create_nonce( 'sm_download_zip_nonce' ) : '';
		$items     = array();
		$total_b   = 0;

		// 1. Exported ZIP bundles (tmp/export_*/*.zip)
		if ( is_dir( $tmp_root ) ) {
			$exp_dirs = glob( $tmp_root . '/export_*', GLOB_ONLYDIR );
			foreach ( is_array( $exp_dirs ) ? $exp_dirs : array() as $job_dir ) {
				$job_id = basename( $job_dir );
				$zips   = glob( $job_dir . '/*.zip' );
				$zips   = is_array( $zips ) ? $zips : array();
				if ( ! empty( $zips ) ) {
					foreach ( $zips as $zp ) {
						if ( ! is_file( $zp ) ) {
							continue;
						}
						$sz       = (int) filesize( $zp );
						$total_b += $sz;
						$fname    = basename( $zp );
						$items[]  = array(
							'scope'        => 'export',
							'scope_label'  => 'خروجی (Export)',
							'id'           => $job_id,
							'filename'     => $fname,
							'size_bytes'   => $sz,
							'size_mb'      => round( $sz / 1048576, 2 ),
							'modified_ts'  => (int) filemtime( $zp ),
							'modified_at'  => gmdate( 'Y-m-d H:i', (int) filemtime( $zp ) ) . ' UTC',
							'download_url' => add_query_arg( array(
								'action' => 'sm_download_zip',
								'nonce'  => $nonce,
								'scope'  => 'export',
								'job'    => $job_id,
								'file'   => $fname,
							), admin_url( 'admin-ajax.php' ) ),
						);
					}
				}
			}

			// 2. Extracted temporary Import workspaces (e.g. preserved Dry-Run jobs)
			$imp_dirs = glob( $tmp_root . '/import_*', GLOB_ONLYDIR );
			foreach ( is_array( $imp_dirs ) ? $imp_dirs : array() as $imp_dir ) {
				$job_id   = basename( $imp_dir );
				$sz       = SM_Security::directory_size_bytes( $imp_dir );
				$total_b += $sz;
				$items[]  = array(
					'scope'        => 'import_tmp',
					'scope_label'  => 'فضای موقت درون‌ریزی',
					'id'           => $job_id,
					'filename'     => $job_id . ' (بسته استخراج‌شده)',
					'size_bytes'   => $sz,
					'size_mb'      => round( $sz / 1048576, 2 ),
					'modified_ts'  => (int) filemtime( $imp_dir ),
					'modified_at'  => gmdate( 'Y-m-d H:i', (int) filemtime( $imp_dir ) ) . ' UTC',
					'download_url' => '',
				);
			}
		}

		// 3. Server Inbox ZIPs (uploads/site-mover-inbox/*.zip)
		if ( is_dir( $inbox_dir ) ) {
			$inb_zips = glob( $inbox_dir . '/*.zip' );
			foreach ( is_array( $inb_zips ) ? $inb_zips : array() as $zp ) {
				if ( ! is_file( $zp ) ) {
					continue;
				}
				$sz       = (int) filesize( $zp );
				$total_b += $sz;
				$fname    = basename( $zp );
				$items[]  = array(
					'scope'        => 'inbox',
					'scope_label'  => 'ورودی سروری (Inbox)',
					'id'           => $fname,
					'filename'     => $fname,
					'size_bytes'   => $sz,
					'size_mb'      => round( $sz / 1048576, 2 ),
					'modified_ts'  => (int) filemtime( $zp ),
					'modified_at'  => gmdate( 'Y-m-d H:i', (int) filemtime( $zp ) ) . ' UTC',
					'download_url' => add_query_arg( array(
						'action' => 'sm_download_zip',
						'nonce'  => $nonce,
						'scope'  => 'inbox',
						'file'   => $fname,
					), admin_url( 'admin-ajax.php' ) ),
				);
			}
		}

		usort( $items, function ( $a, $b ) {
			return $b['modified_ts'] <=> $a['modified_ts'];
		} );

		return array(
			'items'          => $items,
			'count'          => count( $items ),
			'total_size_mb'  => round( $total_b / 1048576, 2 ),
			'inbox_files'    => $this->get_server_inbox_zips(),
		);
	}

	public function render_admin_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'شما دسترسی لازم برای مشاهده این صفحه را ندارید.', 'site-mover' ) );
		}
		$health      = SM_Health_Check::run();
		$roles       = function_exists( 'wp_roles' ) ? wp_roles()->get_names() : array( 'customer' => 'مشتری (Customer)' );
		$inbox_files     = $this->get_server_inbox_zips();
		$features        = SM_Feature_Registry::get_features();
		$discovered_cpts = SM_Meta_Scanner::discover_custom_post_types();
		$sync_cfg        = SM_Sync_Engine::get_settings();
		$saved_profiles  = array_values( SM_Profiles::get_all() );
		$sync_targets    = array_values( SM_Profiles::get_sync_targets() );
		$sched_cfg       = SM_Scheduler::get_schedule_settings();
		$notify_cfg      = SM_Scheduler::get_notification_settings();
		$diagnostics_txt = SM_Report_Builder::build_diagnostics_text( $health );
		?>
		<div class="sm-wrap" dir="rtl">
			<header class="sm-header">
				<div class="sm-brand">
					<div class="sm-brand-icon" aria-hidden="true">
						<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>
					</div>
					<div>
						<h1><?php echo esc_html__( 'Site Mover', 'site-mover' ); ?> <span class="sm-version-pill">v<?php echo esc_html( SM_VERSION ); ?></span></h1>
						<p><?php echo esc_html__( 'مهاجرت و بازسازی تمیز وردپرس و ووکامرس بدون تخریب دیتابیس و رسانه‌های برش‌خورده', 'site-mover' ); ?></p>
					</div>
				</div>
				<div class="sm-header-meta">
					<span class="sm-status-dot" aria-hidden="true"></span>
					<span><?php echo esc_html( preg_replace( '#^https?://#i', '', (string) site_url() ) ); ?></span>
				</div>
			</header>

			<nav class="sm-tabs" role="tablist" aria-label="<?php echo esc_attr__( 'بخش‌های مهاجرت', 'site-mover' ); ?>">
				<button type="button" class="sm-tab-btn is-active" data-tab="tab-health" role="tab" aria-selected="true">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
					<?php echo esc_html__( 'بررسی سلامت سرور', 'site-mover' ); ?>
				</button>
				<button type="button" class="sm-tab-btn" data-tab="tab-export" role="tab" aria-selected="false">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
					<?php echo esc_html__( 'استخراج تمیز (Export)', 'site-mover' ); ?>
				</button>
				<button type="button" class="sm-tab-btn" data-tab="tab-import" role="tab" aria-selected="false">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
					<?php echo esc_html__( 'درون‌ریزی هوشمند (Import)', 'site-mover' ); ?>
				</button>
				<button type="button" class="sm-tab-btn" data-tab="tab-archives" role="tab" aria-selected="false">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/></svg>
					<?php echo esc_html__( 'مدیریت بکاپ‌ها', 'site-mover' ); ?>
					<span class="sm-badge" id="sm-archives-count-badge">0</span>
				</button>
				<button type="button" class="sm-tab-btn" data-tab="tab-live-sync" role="tab" aria-selected="false">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>
					<?php echo esc_html__( 'همگام‌سازی زنده دو سایت', 'site-mover' ); ?>
					<?php $sync_is_paused = ( 'source' === $sync_cfg['mode'] && ! empty( $sync_cfg['paused'] ) ); ?>
					<span class="sm-badge <?php echo ( 'disabled' !== $sync_cfg['mode'] && ! $sync_is_paused ) ? 'sm-badge-core' : ''; ?>" id="sm-sync-mode-badge"><?php echo $sync_is_paused ? esc_html__( 'مبدا (متوقف موقت)', 'site-mover' ) : ( 'source' === $sync_cfg['mode'] ? esc_html__( 'مبدا', 'site-mover' ) : ( 'destination' === $sync_cfg['mode'] ? esc_html__( 'مقصد', 'site-mover' ) : esc_html__( 'غیرفعال', 'site-mover' ) ) ); ?></span>
				</button>
				<button type="button" class="sm-tab-btn" data-tab="tab-history" role="tab" aria-selected="false">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
					<?php echo esc_html__( 'تاریخچه، زمان‌بندی و بازگردانی', 'site-mover' ); ?>
				</button>
			</nav>

			<!-- TAB 1: SERVER HEALTH -->
			<section class="sm-tab-panel is-active" id="tab-health" role="tabpanel">
				<div class="sm-card">
					<div class="sm-card-head">
						<h2><?php echo esc_html__( 'وضعیت پیش‌نیازها و سلامت محیط سرور', 'site-mover' ); ?></h2>
						<div class="sm-btn-group">
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-copy-diagnostics"><?php echo esc_html__( 'کپی گزارش تشخیص سیستم', 'site-mover' ); ?></button>
							<span class="sm-badge"><?php echo count( $health ); ?> <?php echo esc_html__( 'شاخص بررسی‌شده', 'site-mover' ); ?></span>
						</div>
					</div>
					<textarea id="sm-diagnostics-text" style="display:none;" readonly><?php echo esc_textarea( $diagnostics_txt ); ?></textarea>
					<div class="sm-health-grid">
						<?php foreach ( $health as $item ) : ?>
							<div class="sm-health-item <?php echo $item['passed'] ? 'is-ok' : 'is-warn'; ?>">
								<div class="sm-health-top">
									<strong><?php echo esc_html( $item['label'] ); ?></strong>
									<span class="sm-health-pill"><?php echo $item['passed'] ? esc_html__( 'مناسب', 'site-mover' ) : esc_html__( 'هشدار', 'site-mover' ); ?></span>
								</div>
								<span class="sm-health-val"><?php echo esc_html( $item['value'] ); ?></span>
							</div>
						<?php endforeach; ?>
					</div>
				</div>
			</section>

			<!-- TAB 2: 5-STEP GUIDED CLEAN EXPORT WIZARD (v6.3.0) -->
			<?php
			$sm_count_pt = function ( $pt ) {
				if ( ! function_exists( 'wp_count_posts' ) || ! post_type_exists( $pt ) ) {
					return 0;
				}
				$c = wp_count_posts( $pt );
				if ( ! is_object( $c ) ) {
					return 0;
				}
				return (int) ( isset( $c->publish ) ? $c->publish : 0 ) + (int) ( isset( $c->draft ) ? $c->draft : 0 ) + (int) ( isset( $c->private ) ? $c->private : 0 ) + (int) ( isset( $c->pending ) ? $c->pending : 0 ) + (int) ( isset( $c->future ) ? $c->future : 0 );
			};
			$sm_cpt_total = 0;
			foreach ( $discovered_cpts as $dc_item ) {
				$sm_cpt_total += (int) $dc_item['post_count'];
			}
			$sm_user_total = 0;
			if ( function_exists( 'count_users' ) ) {
				$cu_info = count_users();
				if ( ! empty( $cu_info['avail_roles'] ) && is_array( $cu_info['avail_roles'] ) ) {
					foreach ( $cu_info['avail_roles'] as $rslug => $rcnt ) {
						if ( ! in_array( $rslug, SM_Security::FORBIDDEN_DEFAULT_ROLES, true ) && 'none' !== $rslug ) {
							$sm_user_total += (int) $rcnt;
						}
					}
				}
			}
			$sm_order_total = 0;
			if ( function_exists( 'wc_get_orders' ) ) {
				$oq_cnt = wc_get_orders( array( 'limit' => 1, 'paginate' => true, 'type' => 'shop_order', 'return' => 'ids' ) );
				if ( is_object( $oq_cnt ) && isset( $oq_cnt->total ) ) {
					$sm_order_total = (int) $oq_cnt->total;
				}
			}
			$sm_tax_total = 0;
			if ( class_exists( 'SM_Sync_Diff' ) ) {
				$sm_tax_total = count( SM_Sync_Diff::discover_syncable_taxonomies() );
			}
			$sm_menus_total = function_exists( 'wp_get_nav_menus' ) ? count( (array) wp_get_nav_menus() ) : 0;
			$sm_live_counts = array(
				'products'          => $sm_count_pt( 'product' ),
				'orders'            => $sm_order_total,
				'posts'             => $sm_count_pt( 'post' ),
				'pages'             => $sm_count_pt( 'page' ),
				'custom_post_types' => $sm_cpt_total,
				'taxonomies'        => $sm_tax_total,
				'nav_menus'         => $sm_menus_total,
				'users'             => $sm_user_total,
				'coupons'           => $sm_count_pt( 'shop_coupon' ),
			);
			$sm_feature_groups = array(
				'commerce' => array(
					'title' => 'فروشگاه، محصولات و مشتریان',
					'keys'  => array( 'products', 'orders', 'users', 'hashed_passwords', 'coupons', 'reviews', 'wallet' ),
				),
				'content'  => array(
					'title' => 'محتوا، ساختار، فهرست‌ها و تاکسونومی‌ها',
					'keys'  => array( 'posts', 'pages', 'post_comments', 'custom_post_types', 'taxonomies', 'nav_menus' ),
				),
				'assets'   => array(
					'title' => 'رسانه اصلی، سئو و تنظیمات پایه',
					'keys'  => array( 'original_media', 'seo_meta', 'site_settings' ),
				),
			);
			$sm_rendered_fkeys = array();
			?>
			<section class="sm-tab-panel" id="tab-export" role="tabpanel">
				<div class="sm-card">
					<div class="sm-card-head">
						<div>
							<h2><?php echo esc_html__( 'استخراج تمیز از سایت مبدا (ویزارد ۵مرحله‌ای)', 'site-mover' ); ?></h2>
							<p style="margin:4px 0 0 0;font-size:12.5px;color:#64748b;"><?php echo esc_html__( 'تنظیمات استخراج را گام‌به‌گام و بدون شلوغی انتخاب کنید تا یک بسته ZIP فوق‌العاده تمیز، ایمن و بدون فایل‌های اضافه تولید شود.', 'site-mover' ); ?></p>
						</div>
						<span class="sm-badge sm-badge-core" id="sm-wiz-step-indicator">مرحله ۱ از ۵</span>
					</div>

					<!-- 5-Step Interactive Stepper -->
					<nav class="sm-wizard-stepper" id="sm-export-stepper" aria-label="مراحل استخراج">
						<button type="button" class="sm-wiz-step is-active" data-step="1"><span class="sm-wiz-num">۱</span><span class="sm-wiz-title">انتخاب قابلیت‌ها</span></button>
						<button type="button" class="sm-wiz-step" data-step="2"><span class="sm-wiz-num">۲</span><span class="sm-wiz-title">نقش‌ها و CPTها</span></button>
						<button type="button" class="sm-wiz-step" data-step="3"><span class="sm-wiz-num">۳</span><span class="sm-wiz-title">متادیتای سفارشی</span></button>
						<button type="button" class="sm-wiz-step" data-step="4"><span class="sm-wiz-num">۴</span><span class="sm-wiz-title">تنظیمات بسته</span></button>
						<button type="button" class="sm-wiz-step" data-step="5"><span class="sm-wiz-num">۵</span><span class="sm-wiz-title">بازبینی و اجرا</span></button>
					</nav>

					<form id="sm-export-form" autocomplete="off" novalidate>
						<?php if ( function_exists( 'wp_nonce_field' ) ) { wp_nonce_field( 'sm_admin_nonce', 'sm_export_nonce_field' ); } ?>

						<!-- WIZARD STEP 1: CAPABILITIES & QUICK PRESETS -->
						<div class="sm-wiz-panel is-active" data-step-panel="1">
							<div class="sm-preset-bar">
								<span class="sm-preset-label"><?php echo esc_html__( 'الگوهای آماده سریع:', 'site-mover' ); ?></span>
								<button type="button" class="sm-pill sm-preset-btn" data-preset="full_store">مهاجرت کامل فروشگاه</button>
								<button type="button" class="sm-pill sm-preset-btn" data-preset="catalog_only">فقط محصولات و رسانه</button>
								<button type="button" class="sm-pill sm-preset-btn" data-preset="customers_orders">فقط مشتریان و سفارش‌ها</button>
								<button type="button" class="sm-pill sm-preset-btn" data-preset="content_only">فقط محتوا و CPT</button>
								<div style="margin-right:auto;display:flex;gap:6px;">
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-export-features" data-state="1"><?php echo esc_html__( 'انتخاب همه', 'site-mover' ); ?></button>
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-export-features" data-state="0"><?php echo esc_html__( 'هیچ‌کدام', 'site-mover' ); ?></button>
								</div>
							</div>

							<!-- Saved Export Profiles Bar (v7.0.0) -->
							<div class="sm-profile-bar">
								<span class="sm-preset-label"><?php echo esc_html__( 'پروفایل‌های ذخیره‌شده:', 'site-mover' ); ?></span>
								<select id="sm-profile-select" style="width:auto;min-width:200px;padding:6px 10px;font-size:12.5px;">
									<option value=""><?php echo esc_html__( '— انتخاب پروفایل ذخیره شده —', 'site-mover' ); ?></option>
									<?php foreach ( $saved_profiles as $sp ) : ?>
										<option value="<?php echo esc_attr( $sp['slug'] ); ?>"><?php echo esc_html( $sp['name'] ); ?></option>
									<?php endforeach; ?>
								</select>
								<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-apply-profile"><?php echo esc_html__( 'اعمال پروفایل', 'site-mover' ); ?></button>
								<button type="button" class="sm-btn sm-btn-danger sm-btn-sm" id="sm-btn-delete-profile"><?php echo esc_html__( 'حذف', 'site-mover' ); ?></button>
								<div style="margin-right:auto;display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
									<input type="text" id="sm-profile-name" class="sm-input-sm" placeholder="<?php echo esc_attr__( 'نام پروفایل جدید...', 'site-mover' ); ?>" maxlength="40" />
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-save-profile"><?php echo esc_html__( 'ذخیره تنظیمات فعلی', 'site-mover' ); ?></button>
								</div>
							</div>

							<div id="sm-export-features">
								<?php foreach ( $sm_feature_groups as $g_id => $group ) : ?>
									<div class="sm-wiz-group">
										<h3 class="sm-wiz-group-title"><?php echo esc_html( $group['title'] ); ?></h3>
										<div class="sm-checklist-grid">
											<?php foreach ( $group['keys'] as $fkey ) :
												if ( ! isset( $features[ $fkey ] ) || empty( $features[ $fkey ]['export'] ) ) {
													continue;
												}
												$fmeta = $features[ $fkey ];
												$sm_rendered_fkeys[ $fkey ] = true;
												$cnt_badge = isset( $sm_live_counts[ $fkey ] ) ? (int) $sm_live_counts[ $fkey ] : null;
												?>
												<label class="sm-checkbox">
													<input type="checkbox" name="export_features[]" value="<?php echo esc_attr( $fkey ); ?>" <?php echo ! empty( $fmeta['default'] ) ? 'checked' : ''; ?> />
													<span style="flex:1;"><?php echo esc_html( $fmeta['label'] ); ?></span>
													<?php if ( null !== $cnt_badge ) : ?>
														<span class="sm-badge" style="font-variant-numeric:tabular-nums;"><?php echo (int) $cnt_badge; ?></span>
													<?php endif; ?>
												</label>
											<?php endforeach; ?>
										</div>
									</div>
								<?php endforeach; ?>

								<?php
								$extra_fkeys = array();
								foreach ( $features as $fkey => $fmeta ) {
									if ( ! empty( $fmeta['export'] ) && ! isset( $sm_rendered_fkeys[ $fkey ] ) ) {
										$extra_fkeys[ $fkey ] = $fmeta;
									}
								}
								if ( ! empty( $extra_fkeys ) ) : ?>
									<div class="sm-wiz-group">
										<h3 class="sm-wiz-group-title"><?php echo esc_html__( 'سایر قابلیت‌ها', 'site-mover' ); ?></h3>
										<div class="sm-checklist-grid">
											<?php foreach ( $extra_fkeys as $fkey => $fmeta ) : ?>
												<label class="sm-checkbox">
													<input type="checkbox" name="export_features[]" value="<?php echo esc_attr( $fkey ); ?>" <?php echo ! empty( $fmeta['default'] ) ? 'checked' : ''; ?> />
													<span><?php echo esc_html( $fmeta['label'] ); ?></span>
												</label>
											<?php endforeach; ?>
										</div>
									</div>
								<?php endif; ?>
							</div>
						</div>

						<!-- WIZARD STEP 2: USER ROLES & CUSTOM POST TYPES -->
						<div class="sm-wiz-panel" data-step-panel="2">
							<div id="sm-export-roles-section" class="sm-wiz-group">
								<h3 class="sm-wiz-group-title"><?php echo esc_html__( 'نقش‌های کاربری مجاز برای استخراج (مدیران به صورت پیش‌فرض مسدود هستند)', 'site-mover' ); ?></h3>
								<div class="sm-roles-box" style="margin-bottom:0;">
									<div class="sm-checklist-grid">
										<?php foreach ( $roles as $slug => $label ) :
											$is_forbidden = in_array( $slug, SM_Security::FORBIDDEN_DEFAULT_ROLES, true );
											$checked      = ( 'customer' === $slug ) ? 'checked' : '';
											?>
											<label class="sm-checkbox <?php echo $is_forbidden ? 'is-locked' : ''; ?>">
												<input type="checkbox" name="export_roles[]" value="<?php echo esc_attr( $slug ); ?>" <?php echo $checked; ?> <?php echo $is_forbidden ? 'disabled' : ''; ?> />
												<span><?php echo esc_html( $label ); ?> (<code><?php echo esc_html( $slug ); ?></code>)</span>
											</label>
										<?php endforeach; ?>
									</div>
								</div>
							</div>
							<p id="sm-wiz-roles-skip-note" class="sm-wiz-skip-note" style="display:none;"><?php echo esc_html__( 'بخش «کاربران» در گام اول انتخاب نشده است؛ در نتیجه هیچ کاربری استخراج نخواهد شد.', 'site-mover' ); ?></p>

							<div id="sm-export-cpts-section" class="sm-wiz-group">
								<div class="sm-card-head" style="margin-bottom:10px;">
									<h3 class="sm-wiz-group-title" style="margin:0;"><?php echo esc_html__( 'پست‌تایپ‌های سفارشی (CPT) شناسایی‌شده در سایت', 'site-mover' ); ?></h3>
									<?php if ( ! empty( $discovered_cpts ) ) : ?>
									<div class="sm-btn-group">
										<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-export-cpts-list" data-state="1"><?php echo esc_html__( 'همه CPTها', 'site-mover' ); ?></button>
										<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-export-cpts-list" data-state="0"><?php echo esc_html__( 'هیچ‌کدام', 'site-mover' ); ?></button>
									</div>
									<?php endif; ?>
								</div>
								<div id="sm-export-cpts-list">
									<?php if ( empty( $discovered_cpts ) ) : ?>
										<p style="margin:0;font-size:12.5px;color:#64748b;"><?php echo esc_html__( 'پست‌تایپ سفارشی جداگانه‌ای روی این سایت شناسایی نشد.', 'site-mover' ); ?></p>
									<?php else : ?>
										<div class="sm-checklist-grid">
											<?php foreach ( $discovered_cpts as $cpt ) :
												$tax_names = array();
												foreach ( (array) $cpt['taxonomies'] as $tx ) {
													$tax_names[] = $tx['slug'] . ' (' . (int) $tx['term_count'] . ')';
												}
												?>
												<label class="sm-checkbox" style="align-items:flex-start;">
													<input type="checkbox" name="export_cpts[]" value="<?php echo esc_attr( $cpt['slug'] ); ?>" <?php echo (int) $cpt['post_count'] > 0 ? 'checked' : ''; ?> />
													<span>
														<strong><?php echo esc_html( $cpt['label'] ); ?></strong> (<code><?php echo esc_html( $cpt['slug'] ); ?></code>)
														<span class="sm-badge"><?php echo (int) $cpt['post_count']; ?> <?php echo esc_html__( 'رکورد', 'site-mover' ); ?></span>
														<?php if ( ! empty( $tax_names ) ) : ?>
															<small style="display:block;color:#64748b;margin-top:2px;"><?php echo esc_html__( 'تاکسونومی‌ها:', 'site-mover' ); ?> <code><?php echo esc_html( implode( ', ', $tax_names ) ); ?></code></small>
														<?php endif; ?>
													</span>
												</label>
											<?php endforeach; ?>
										</div>
									<?php endif; ?>
								</div>
							</div>
							<p id="sm-wiz-cpts-skip-note" class="sm-wiz-skip-note" style="display:none;"><?php echo esc_html__( 'بخش «پست‌تایپ‌های سفارشی (CPT)» در گام اول انتخاب نشده است.', 'site-mover' ); ?></p>
						</div>

						<!-- WIZARD STEP 3: ADVANCED CUSTOM META SCANNER -->
						<div class="sm-wiz-panel" data-step-panel="3">
							<div class="sm-switch-box">
								<label class="sm-switch-label" for="sm-toggle-custom-meta">
									<span class="sm-switch">
										<input type="checkbox" id="sm-toggle-custom-meta" name="enable_custom_meta" value="1" />
										<span class="sm-switch-slider"></span>
									</span>
									<span>
										<strong><?php echo esc_html__( 'انتخاب پیشرفته کلیدهای متای سفارشی (اسکن خودکار آکاردئونی)', 'site-mover' ); ?></strong>
										<small style="display:block;color:#64748b;margin-top:2px;"><?php echo esc_html__( 'در حالت غیرفعال (پیشنهادی)، خروجی به صورت فوق‌العاده سبک صرفاً بر اساس حداقل متادیتای استاندارد مورد نیاز تهیه می‌شود.', 'site-mover' ); ?></small>
									</span>
								</label>
							</div>

							<div class="sm-meta-scanner-wrap" id="sm-meta-scanner-panel" style="display:none;">
								<div class="sm-meta-toolbar">
									<strong><?php echo esc_html__( 'کلیدهای متای سفارشی مجاز (هماهنگ زنده با انتخاب‌های گام ۱ و ۲):', 'site-mover' ); ?></strong>
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-rescan-meta"><?php echo esc_html__( 'اسکن مجدد دیتابیس', 'site-mover' ); ?></button>
								</div>
								<input type="search" id="sm-meta-search" class="sm-meta-search" placeholder="<?php echo esc_attr__( 'جستجو در بین تمام کلیدهای متا (مثلاً: _national_code، zarinpal، warranty)...', 'site-mover' ); ?>" />
								<div id="sm-meta-accordions">
									<p style="margin:0;font-size:12.5px;color:#64748b;"><?php echo esc_html__( 'برای شروع اسکن خودکار، سوئیچ بالا را فعال کنید.', 'site-mover' ); ?></p>
								</div>
							</div>
						</div>

						<!-- WIZARD STEP 4: PACKAGE OPTIONS & FILTERS -->
						<div class="sm-wiz-panel" data-step-panel="4">
							<div class="sm-wiz-group">
								<h3 class="sm-wiz-group-title"><?php echo esc_html__( 'نام‌گذاری و فیلترهای حرفه‌ای بسته خروجی', 'site-mover' ); ?></h3>
								<div style="display:flex;flex-direction:column;gap:14px;">
									<div>
										<label class="sm-label" for="sm-export-label"><?php echo esc_html__( 'برچسب اختیاری نام فایل بکاپ (انگلیسی — مثلاً full-store یا before-redesign):', 'site-mover' ); ?></label>
										<input type="text" id="sm-export-label" name="export_label" dir="ltr" style="width:100%;max-width:420px;padding:10px 14px;border:1px solid #cbd5e1;border-radius:8px;" placeholder="full-store" maxlength="32" />
									</div>
									<div class="sm-checklist-grid">
										<label class="sm-checkbox">
											<input type="checkbox" id="sm-export-published-only" name="export_published_only" value="1" />
											<span><strong><?php echo esc_html__( 'فقط محتوای منتشرشده (Publish Only)', 'site-mover' ); ?></strong><small style="display:block;color:#64748b;margin-top:2px;"><?php echo esc_html__( 'پیش‌نویس‌ها، در انتظار بررسی‌ها و موارد خصوصی استخراج نمی‌شوند.', 'site-mover' ); ?></small></span>
										</label>
										<label class="sm-checkbox">
											<input type="checkbox" id="sm-export-empty-terms" name="export_empty_terms" value="1" checked />
											<span><strong><?php echo esc_html__( 'شامل دسته‌بندی‌ها و تاکسونومی‌های خالی', 'site-mover' ); ?></strong><small style="display:block;color:#64748b;margin-top:2px;"><?php echo esc_html__( 'درخت کامل دسته‌بندی‌ها و برندها حتی اگر هنوز محصولی نداشته باشند حفظ می‌شود.', 'site-mover' ); ?></small></span>
										</label>
									</div>

									<!-- Date Range Filter (v7.0.0) -->
									<div class="sm-subpanel">
										<label class="sm-label"><?php echo esc_html__( 'فیلتر بازه زمانی استخراج (اختیاری — برای مهاجرت تدریجی یا سالانه):', 'site-mover' ); ?></label>
										<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;">
											<div>
												<label class="sm-label-sub" for="sm-export-date-from"><?php echo esc_html__( 'از تاریخ (میلادی):', 'site-mover' ); ?></label>
												<input type="date" id="sm-export-date-from" name="export_date_from" dir="ltr" class="sm-input" />
											</div>
											<div>
												<label class="sm-label-sub" for="sm-export-date-to"><?php echo esc_html__( 'تا تاریخ (میلادی):', 'site-mover' ); ?></label>
												<input type="date" id="sm-export-date-to" name="export_date_to" dir="ltr" class="sm-input" />
											</div>
										</div>
									</div>

									<!-- Order Status Filter (v7.0.0) -->
									<div class="sm-subpanel">
										<label class="sm-label"><?php echo esc_html__( 'فیلتر وضعیت سفارش‌ها (خالی = همه وضعیت‌های استاندارد ووکامرس):', 'site-mover' ); ?></label>
										<div class="sm-checklist-grid">
											<?php
											$sm_ord_statuses = array(
												'completed'  => 'تکمیل‌شده (completed)',
												'processing' => 'در حال انجام (processing)',
												'on-hold'    => 'در انتظار بررسی (on-hold)',
												'pending'    => 'در انتظار پرداخت (pending)',
												'cancelled'  => 'لغوشده (cancelled)',
												'refunded'   => 'مستردشده (refunded)',
												'failed'     => 'ناموفق (failed)',
											);
											foreach ( $sm_ord_statuses as $os_slug => $os_lbl ) : ?>
												<label class="sm-checkbox">
													<input type="checkbox" name="export_order_statuses[]" value="<?php echo esc_attr( $os_slug ); ?>" />
													<span><?php echo esc_html( $os_lbl ); ?></span>
												</label>
											<?php endforeach; ?>
										</div>
									</div>

									<!-- Security: AES-256-GCM Encryption & GDPR/Staging PII Anonymizer (v7.0.0) -->
									<div class="sm-subpanel">
										<label class="sm-label" for="sm-export-passphrase"><?php echo esc_html__( 'رمزنگاری بسته بکاپ با AES-256-GCM (اختیاری — حداقل ۸ کاراکتر):', 'site-mover' ); ?></label>
										<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
											<input type="password" id="sm-export-passphrase" name="encryption_passphrase" dir="ltr" class="sm-input" style="max-width:380px;" placeholder="خالی = بدون رمزنگاری (حداقل ۸ کاراکتر)" autocomplete="new-password" />
											<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-toggle-exp-pass"><?php echo esc_html__( 'نمایش', 'site-mover' ); ?></button>
										</div>
										<small style="display:block;color:#64748b;margin-top:4px;"><?php echo esc_html__( 'تمام فایل‌های JSON داخل ZIP با الگوریتم AES-256-GCM و PBKDF2-SHA256 رمزنگاری می‌شوند و بدون رمز عبور قابل استخراج نیستند.', 'site-mover' ); ?></small>
										<label class="sm-checkbox" style="margin-top:10px;">
											<input type="checkbox" id="sm-export-anonymize" name="anonymize_pii" value="1" />
											<span><strong><?php echo esc_html__( 'ناشناس‌سازی اطلاعات حساس مشتریان (PII Anonymizer برای محیط Staging)', 'site-mover' ); ?></strong><small style="display:block;color:#64748b;margin-top:2px;"><?php echo esc_html__( 'ایمیل، شماره موبایل، نام و آدرس مشتریان به‌صورت قطعی (بدون شکستن ارتباط سفارش‌ها) جایگزین مقادیر آزمایشی می‌شود.', 'site-mover' ); ?></small></span>
										</label>
									</div>
								</div>
							</div>
						</div>

						<!-- WIZARD STEP 5: LIVE REVIEW SUMMARY & LAUNCH -->
						<div class="sm-wiz-panel" data-step-panel="5">
							<div class="sm-wiz-group">
								<h3 class="sm-wiz-group-title"><?php echo esc_html__( 'بازبینی نهایی تنظیمات پیش از ساخت بسته ZIP', 'site-mover' ); ?></h3>
								<div id="sm-export-review-summary" class="sm-review-grid"></div>
							</div>
							<div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-top:16px;">
								<button type="submit" class="sm-btn sm-btn-primary" id="sm-btn-export"><?php echo esc_html__( 'شروع استخراج و ساخت فایل ZIP', 'site-mover' ); ?></button>
								<span style="font-size:12.5px;color:#64748b;"><?php echo esc_html__( 'پس از اتمام، لینک دانلود همین‌جا و در تب «مدیریت بکاپ‌ها» نمایش داده می‌شود.', 'site-mover' ); ?></span>
							</div>
							<div id="sm-download-slot" style="margin-top:14px;"></div>
						</div>

						<!-- WIZARD FOOTER NAVIGATION -->
						<div class="sm-wizard-nav">
							<button type="button" class="sm-btn sm-btn-secondary" id="sm-wiz-prev" style="visibility:hidden;"><?php echo esc_html__( 'مرحله قبلی', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-primary" id="sm-wiz-next"><?php echo esc_html__( 'مرحله بعدی', 'site-mover' ); ?></button>
						</div>
					</form>
				</div>
			</section>

			<!-- TAB 3: SMART 2-STEP IMPORT -->
			<section class="sm-tab-panel" id="tab-import" role="tabpanel">
				<div class="sm-card">
					<h2><?php echo esc_html__( 'درون‌ریزی هوشمند ۲مرحله‌ای در سایت جدید (بازرسی و انتخاب چک‌لیستی)', 'site-mover' ); ?></h2>
					<form id="sm-import-form" enctype="multipart/form-data" autocomplete="off">
						<?php if ( function_exists( 'wp_nonce_field' ) ) { wp_nonce_field( 'sm_admin_nonce', 'sm_import_nonce_field' ); } ?>
						<div class="sm-options-box">
							<label class="sm-label" for="sm-zip-file"><?php echo esc_html__( 'گام اول — انتخاب فایل ZIP خروجی (آپلود یا Inbox سروری):', 'site-mover' ); ?></label>
							<input type="file" id="sm-zip-file" name="sm_zip" accept=".zip" />
							<select id="sm-inbox-file" name="inbox_zip" style="width:100%;">
								<option value=""><?php echo esc_html__( '— یا انتخاب فایل حجیم از uploads/site-mover-inbox/ —', 'site-mover' ); ?></option>
								<?php foreach ( $inbox_files as $f ) :
									$fn = is_array( $f ) ? $f['name'] : $f;
									$fl = is_array( $f ) ? $f['label'] : $f;
									?>
									<option value="<?php echo esc_attr( $fn ); ?>"><?php echo esc_html( $fl ); ?></option>
								<?php endforeach; ?>
							</select>
							<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
								<input type="password" id="sm-import-passphrase" name="import_passphrase" dir="ltr" class="sm-input" style="max-width:360px;" placeholder="<?php echo esc_attr__( 'رمز عبور بکاپ رمزنگاری‌شده (در صورت نیاز)...', 'site-mover' ); ?>" autocomplete="new-password" />
								<button type="button" class="sm-btn sm-btn-primary" id="sm-btn-inspect"><?php echo esc_html__( 'بررسی بکاپ و نمایش چک‌لیست درون‌ریزی', 'site-mover' ); ?></button>
							</div>
						</div>

						<div id="sm-import-step2" style="display:none;">
							<div class="sm-card-head">
								<p class="sm-label" id="sm-bundle-summary" style="margin:0;"></p>
								<div>
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-import-features" data-state="1"><?php echo esc_html__( 'همه', 'site-mover' ); ?></button>
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-import-features" data-state="0"><?php echo esc_html__( 'هیچ‌کدام', 'site-mover' ); ?></button>
								</div>
							</div>
							<div class="sm-options-box">
								<div class="sm-checklist-grid" id="sm-import-features"></div>
							</div>

							<div id="sm-import-cpts-section" style="display:none;">
								<div class="sm-card-head" style="margin-bottom:6px;">
									<p class="sm-label" style="margin:0;"><?php echo esc_html__( 'پست‌تایپ‌های سفارشی (CPT) موجود در فایل بکاپ (انتخاب موردی برای درون‌ریزی):', 'site-mover' ); ?></p>
									<div>
										<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-import-cpts-list" data-state="1"><?php echo esc_html__( 'همه', 'site-mover' ); ?></button>
										<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm sm-toggle-all" data-target="#sm-import-cpts-list" data-state="0"><?php echo esc_html__( 'هیچ‌کدام', 'site-mover' ); ?></button>
									</div>
								</div>
								<div class="sm-options-box">
									<div class="sm-checklist-grid" id="sm-import-cpts-list"></div>
								</div>
							</div>

							<p class="sm-label"><?php echo esc_html__( 'نقش‌های کاربری مجاز برای پذیرش در سایت جدید:', 'site-mover' ); ?></p>
							<div class="sm-roles-box">
								<div class="sm-checklist-grid">
									<?php foreach ( $roles as $slug => $label ) :
										$is_forbidden = in_array( $slug, SM_Security::FORBIDDEN_DEFAULT_ROLES, true );
										$checked      = ( 'customer' === $slug ) ? 'checked' : '';
										?>
										<label class="sm-checkbox <?php echo $is_forbidden ? 'is-locked' : ''; ?>">
											<input type="checkbox" name="import_roles[]" value="<?php echo esc_attr( $slug ); ?>" <?php echo $checked; ?> <?php echo $is_forbidden ? 'disabled' : ''; ?> />
											<span><?php echo esc_html( $label ); ?> (<code><?php echo esc_html( $slug ); ?></code>)</span>
										</label>
									<?php endforeach; ?>
								</div>
							</div>

							<div class="sm-options-box">
								<label class="sm-label" for="sm-batch-size"><?php echo esc_html__( 'اندازه هر دسته پردازش (Batch Size — رسانه‌ها خودکار حداکثر ۱۰ عدد در هر دسته پردازش می‌شوند):', 'site-mover' ); ?></label>
								<select id="sm-batch-size" name="batch_size" style="width:100%;">
									<option value="25"><?php echo esc_html__( '۲۵ رکورد (هاست اشتراکی سبک)', 'site-mover' ); ?></option>
									<option value="50" selected><?php echo esc_html__( '۵۰ رکورد (پیشنهادی استاندارد)', 'site-mover' ); ?></option>
									<option value="100"><?php echo esc_html__( '۱۰۰ رکورد (سرور VPS)', 'site-mover' ); ?></option>
									<option value="250"><?php echo esc_html__( '۲۵۰ رکورد (سرور اختصاصی)', 'site-mover' ); ?></option>
								</select>
								<label class="sm-label" for="sm-conflict-policy" style="margin-top:4px;"><?php echo esc_html__( 'سیاست برخورد با رکوردهای تکراری در سایت مقصد:', 'site-mover' ); ?></label>
								<select id="sm-conflict-policy" name="conflict_policy" style="width:100%;">
									<option value="skip" selected><?php echo esc_html__( 'رد کردن رکوردهای موجود (Skip — پیش‌فرض و ایمن‌ترین حالت)', 'site-mover' ); ?></option>
									<option value="update"><?php echo esc_html__( 'به‌روزرسانی کامل رکوردهای موجود (Update — بازنویسی محتوا، قیمت و متا)', 'site-mover' ); ?></option>
									<option value="merge_meta"><?php echo esc_html__( 'ادغام هوشمند متادیتا (Merge Meta — حفظ عنوان/محتوای فعلی + تکمیل متا و سئو)', 'site-mover' ); ?></option>
								</select>
								<label class="sm-checkbox">
									<input type="checkbox" id="sm-import-anonymize" name="import_anonymize_pii" value="1" />
									<span><strong><?php echo esc_html__( 'ناشناس‌سازی اطلاعات حساس هنگام درون‌ریزی (Staging PII Masking)', 'site-mover' ); ?></strong><small style="display:block;color:#64748b;margin-top:2px;"><?php echo esc_html__( 'مناسب زمانی که بکاپ واقعی را روی سایت تست/Staging درون‌ریزی می‌کنید.', 'site-mover' ); ?></small></span>
								</label>
								<label class="sm-checkbox sm-dry-run-box"><input type="checkbox" id="sm-dry-run-toggle" name="dry_run" value="1" checked /> <span><strong><?php echo esc_html__( 'حالت شبیه‌سازی (Dry-Run) — فقط تست بدون تغییر در دیتابیس', 'site-mover' ); ?></strong><small style="display:block;color:#92400e;margin-top:2px;"><?php echo esc_html__( 'برای ثبت واقعی داده‌ها در سایت جدید، تیک این گزینه را بردارید.', 'site-mover' ); ?></small></span></label>
							</div>

							<button type="submit" class="sm-btn sm-btn-success" id="sm-btn-import"><?php echo esc_html__( 'گام دوم — اجرای درون‌ریزی قابلیت‌های انتخاب‌شده', 'site-mover' ); ?></button>
						</div>
						<div id="sm-import-redirects-box" class="sm-subpanel" style="display:none;margin-top:14px;">
							<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
								<strong id="sm-import-redirects-label">نقشه ریدایرکت ۳۰۱ آماده دانلود است</strong>
								<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
									<select id="sm-redirect-format" style="width:auto;padding:6px 10px;font-size:12.5px;">
										<option value="redirection_json">Redirection Plugin (JSON)</option>
										<option value="csv">Rank Math / Yoast (CSV)</option>
										<option value="htaccess">Apache (.htaccess)</option>
										<option value="nginx">Nginx (rewrite config)</option>
									</select>
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-download-redirects"><?php echo esc_html__( 'دانلود نقشه ریدایرکت ۳۰۱', 'site-mover' ); ?></button>
								</div>
							</div>
						</div>
					</form>
				</div>
			</section>

			<!-- TAB 4: BACKUP & ARCHIVE MANAGER -->
			<section class="sm-tab-panel" id="tab-archives" role="tabpanel">
				<div class="sm-card">
					<div class="sm-card-head">
						<div>
							<h2><?php echo esc_html__( 'مدیریت نسخه‌های خروجی و فایل‌های ورودی', 'site-mover' ); ?></h2>
							<p style="margin:4px 0 0 0;font-size:12.5px;color:#64748b;" id="sm-archives-summary"><?php echo esc_html__( 'در حال بارگذاری فهرست فایل‌ها...', 'site-mover' ); ?></p>
						</div>
						<div class="sm-btn-group">
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-refresh-archives"><?php echo esc_html__( 'بروزرسانی لیست', 'site-mover' ); ?></button>
						</div>
					</div>
					<div id="sm-archives-container">
						<p style="margin:0;font-size:13px;color:#64748b;"><?php echo esc_html__( 'برای مشاهده فهرست نسخه‌ها روی بروزرسانی کلیک کنید.', 'site-mover' ); ?></p>
					</div>
				</div>
			</section>

			<!-- TAB 5: ONE-WAY LIVE SITE-TO-SITE SYNC -->
			<section class="sm-tab-panel" id="tab-live-sync" role="tabpanel">
				<div class="sm-card">
					<div class="sm-card-head">
						<div>
							<h2><?php echo esc_html__( 'اتصال امن و همگام‌سازی یک‌طرفه زنده (HMAC-SHA256)', 'site-mover' ); ?></h2>
							<p style="margin:4px 0 0 0;font-size:12.5px;color:#64748b;"><?php echo esc_html__( 'با کلید مشترک بین دو سایت، هر تغییر در سایت مبدا بلافاصله روی فیلدهای انتخابی سایت مقصد اعمال می‌شود (کاملاً یک‌طرفه و بدون حلقه).', 'site-mover' ); ?></p>
						</div>
					</div>
					<form id="sm-sync-form" autocomplete="off" novalidate>
						<div class="sm-options-box">
							<label class="sm-label" for="sm-sync-mode"><?php echo esc_html__( 'نقش این سایت در اتصال یک‌طرفه:', 'site-mover' ); ?></label>
							<select id="sm-sync-mode" name="sync_mode">
								<option value="disabled" <?php selected( $sync_cfg['mode'], 'disabled' ); ?>><?php echo esc_html__( 'غیرفعال (بدون اتصال زنده)', 'site-mover' ); ?></option>
								<option value="source" <?php selected( $sync_cfg['mode'], 'source' ); ?>><?php echo esc_html__( 'سایت مبدا — ارسال‌کننده یک‌طرفه (Push Only)', 'site-mover' ); ?></option>
								<option value="destination" <?php selected( $sync_cfg['mode'], 'destination' ); ?>><?php echo esc_html__( 'سایت مقصد — دریافت‌کننده یک‌طرفه (Receive Only)', 'site-mover' ); ?></option>
							</select>

							<label class="sm-label" for="sm-sync-secret"><?php echo esc_html__( 'کلید مشترک امنیتی (Shared Secret Key — در هر دو سایت دقیقاً یکسان وارد کنید):', 'site-mover' ); ?></label>
							<div style="display:flex;gap:8px;flex-wrap:wrap;">
								<input type="password" id="sm-sync-secret" name="shared_secret" value="<?php echo esc_attr( $sync_cfg['shared_secret'] ); ?>" dir="ltr" autocomplete="new-password" style="flex:1;min-width:240px;padding:10px 14px;border:1px solid #cbd5e1;border-radius:8px;font-family:monospace;font-size:12.5px;" placeholder="حداقل ۲۴ کاراکتر — روی دکمه تولید کلید کلیک کنید" />
								<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-toggle-secret"><?php echo esc_html__( 'نمایش کلید', 'site-mover' ); ?></button>
								<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-gen-secret"><?php echo esc_html__( 'تولید کلید امن (256-bit)', 'site-mover' ); ?></button>
								<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-copy-secret"><?php echo esc_html__( 'کپی کلید', 'site-mover' ); ?></button>
							</div>
						</div>

						<!-- SOURCE-ONLY PANEL -->
						<div id="sm-sync-source-panel" style="display:<?php echo 'source' === $sync_cfg['mode'] ? 'block' : 'none'; ?>;">
							<!-- Multi-Target Destination Profiles (v7.0.0) -->
							<div class="sm-profile-bar" style="margin-bottom:14px;">
								<span class="sm-preset-label"><?php echo esc_html__( 'مقصدهای ذخیره‌شده (Multi-Target):', 'site-mover' ); ?></span>
								<select id="sm-sync-target-select" style="width:auto;min-width:200px;padding:6px 10px;font-size:12.5px;">
									<option value=""><?php echo esc_html__( '— انتخاب مقصد ذخیره‌شده —', 'site-mover' ); ?></option>
									<?php foreach ( $sync_targets as $st ) : ?>
										<option value="<?php echo esc_attr( $st['id'] ); ?>" <?php selected( isset( $sync_cfg['active_target_id'] ) ? $sync_cfg['active_target_id'] : '', $st['id'] ); ?>><?php echo esc_html( $st['label'] . ' (' . preg_replace( '#^https?://#i', '', $st['remote_url'] ) . ')' ); ?></option>
									<?php endforeach; ?>
								</select>
								<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-activate-target"><?php echo esc_html__( 'سوییچ به مقصد', 'site-mover' ); ?></button>
								<button type="button" class="sm-btn sm-btn-danger sm-btn-sm" id="sm-btn-delete-target"><?php echo esc_html__( 'حذف', 'site-mover' ); ?></button>
								<div style="margin-right:auto;display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
									<input type="text" id="sm-sync-target-label" class="sm-input-sm" placeholder="<?php echo esc_attr__( 'نام مقصد (مثلاً Staging)...', 'site-mover' ); ?>" maxlength="40" />
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-save-target"><?php echo esc_html__( 'ذخیره مقصد', 'site-mover' ); ?></button>
								</div>
							</div>

							<div class="sm-options-box">
								<label class="sm-label" for="sm-sync-remote-url"><?php echo esc_html__( 'آدرس سایت مقصد (Destination Site URL):', 'site-mover' ); ?></label>
								<input type="text" inputmode="url" id="sm-sync-remote-url" name="remote_url" value="<?php echo esc_attr( $sync_cfg['remote_url'] ); ?>" dir="ltr" style="width:100%;padding:10px 14px;border:1px solid #cbd5e1;border-radius:8px;" placeholder="https://new-site.com" />
								<div class="sm-checklist-grid" style="margin-top:10px;">
									<label class="sm-checkbox">
										<input type="checkbox" name="ssl_verify" value="1" <?php checked( ! empty( $sync_cfg['ssl_verify'] ) ); ?> />
										<?php echo esc_html__( 'اعتبارسنجی گواهی SSL سایت مقصد', 'site-mover' ); ?>
									</label>
									<label class="sm-checkbox">
										<input type="checkbox" name="allow_local_sync" value="1" <?php checked( ! empty( $sync_cfg['allow_local_sync'] ) ); ?> />
										<?php echo esc_html__( 'اجازه به سرورهای محلی / Staging / هم‌سرور (دور زدن محدودیت آی‌پی داخلی SSRF)', 'site-mover' ); ?>
									</label>
									<label class="sm-checkbox">
										<input type="checkbox" name="published_only" value="1" <?php checked( ! empty( $sync_cfg['published_only'] ) ); ?> />
										<?php echo esc_html__( 'فقط موارد منتشرشده (Publish Only — بدون ارسال پیش‌نویس‌ها)', 'site-mover' ); ?>
									</label>
									<label class="sm-checkbox">
										<input type="checkbox" name="sync_paused" value="1" <?php checked( ! empty( $sync_cfg['paused'] ) ); ?> />
										<?php echo esc_html__( 'توقف موقت ارسال خودکار (Pause Live Hooks — بدون حذف تنظیمات)', 'site-mover' ); ?>
									</label>
								</div>
								<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:12px;">
									<div>
										<label class="sm-label" for="sm-sync-timeout"><?php echo esc_html__( 'تایم‌اوت درخواست شبکه (ثانیه):', 'site-mover' ); ?></label>
										<select id="sm-sync-timeout" name="sync_timeout">
											<option value="10" <?php selected( (int) $sync_cfg['timeout'], 10 ); ?>>۱۰ ثانیه (سریع)</option>
											<option value="15" <?php selected( (int) $sync_cfg['timeout'], 15 ); ?>>۱۵ ثانیه (استاندارد)</option>
											<option value="30" <?php selected( (int) $sync_cfg['timeout'], 30 ); ?>>۳۰ ثانیه (برای تصاویر حجیم)</option>
											<option value="45" <?php selected( (int) $sync_cfg['timeout'], 45 ); ?>>۴۵ ثانیه (سرور کند)</option>
											<option value="60" <?php selected( (int) $sync_cfg['timeout'], 60 ); ?>>۶۰ ثانیه (حداکثر)</option>
										</select>
									</div>
									<div>
										<label class="sm-label" for="sm-sync-delay"><?php echo esc_html__( 'فاصله بین ارسال دسته‌ای (Rate Limit):', 'site-mover' ); ?></label>
										<select id="sm-sync-delay" name="batch_delay_ms">
											<option value="0" <?php selected( (int) $sync_cfg['batch_delay_ms'], 0 ); ?>>۰ میلی‌ثانیه (حداکثر سرعت)</option>
											<option value="150" <?php selected( (int) $sync_cfg['batch_delay_ms'], 150 ); ?>>۱۵۰ میلی‌ثانیه (پیشنهادی)</option>
											<option value="400" <?php selected( (int) $sync_cfg['batch_delay_ms'], 400 ); ?>>۴۰۰ میلی‌ثانیه (هاست اشتراکی)</option>
											<option value="1000" <?php selected( (int) $sync_cfg['batch_delay_ms'], 1000 ); ?>>۱۰۰۰ میلی‌ثانیه (ضد محدودیت WAF)</option>
										</select>
									</div>
								</div>
							</div>

							<p class="sm-label"><?php echo esc_html__( 'بخش‌هایی که با هر تغییر به سایت مقصد ارسال شوند:', 'site-mover' ); ?></p>
							<div class="sm-options-box">
								<div class="sm-checklist-grid">
									<?php
									$sync_entity_labels = array(
										'products'          => 'محصولات ووکامرس (ویرایش، نوع محصول، قیمت و موجودی)',
										'posts'             => 'مقالات (نوشته‌ها)',
										'pages'             => 'برگه‌ها (Pages)',
										'custom_post_types' => 'پست‌تایپ‌های سفارشی (CPT)',
										'taxonomies'        => 'تاکسونومی‌ها، دسته‌بندی‌ها، برچسب‌ها، کلاس ارسال و ویژگی‌ها',
										'orders'            => 'سفارش‌ها، یادداشت‌ها، متای درگاه و استردادها',
										'users'             => 'کاربران و مشتریان (با نقش‌های مجاز پایین — بدون ادمین)',
										'coupons'           => 'کدهای تخفیف (WooCommerce Coupons)',
										'reviews'           => 'نظرات و امتیاز محصولات (Product Reviews)',
										'deletions'         => 'انتقال به زباله‌دان (حذف یک‌طرفه)',
									);
									foreach ( $sync_entity_labels as $ek => $elbl ) : ?>
										<label class="sm-checkbox">
											<input type="checkbox" name="sync_entities[<?php echo esc_attr( $ek ); ?>]" value="1" <?php checked( ! empty( $sync_cfg['entities'][ $ek ] ) ); ?> />
											<?php echo esc_html( $elbl ); ?>
										</label>
									<?php endforeach; ?>
								</div>
							</div>

							<p class="sm-label"><?php echo esc_html__( 'نقش‌های کاربری مجاز برای همگام‌سازی زنده (مدیران همیشه مسدود هستند):', 'site-mover' ); ?></p>
							<div class="sm-options-box">
								<div class="sm-checklist-grid">
									<?php
									$active_sync_roles = isset( $sync_cfg['sync_roles'] ) && is_array( $sync_cfg['sync_roles'] ) ? $sync_cfg['sync_roles'] : array( 'customer', 'subscriber' );
									foreach ( $roles as $rslug => $rlbl ) :
										$is_forb = in_array( $rslug, SM_Security::FORBIDDEN_DEFAULT_ROLES, true );
										?>
										<label class="sm-checkbox <?php echo $is_forb ? 'is-locked' : ''; ?>">
											<input type="checkbox" name="sync_roles[]" value="<?php echo esc_attr( $rslug ); ?>" <?php checked( ! $is_forb && in_array( $rslug, $active_sync_roles, true ) ); ?> <?php echo $is_forb ? 'disabled' : ''; ?> />
											<span><?php echo esc_html( $rlbl ); ?> (<code><?php echo esc_html( $rslug ); ?></code>)</span>
										</label>
									<?php endforeach; ?>
								</div>
							</div>

							<?php if ( ! empty( $discovered_cpts ) ) : ?>
							<p class="sm-label"><?php echo esc_html__( 'انتخاب پست‌تایپ‌های سفارشی مجاز برای همگام‌سازی زنده (خالی = همه):', 'site-mover' ); ?></p>
							<div class="sm-options-box">
								<div class="sm-checklist-grid">
									<?php foreach ( $discovered_cpts as $cpt ) : ?>
										<label class="sm-checkbox">
											<input type="checkbox" name="sync_cpts[]" value="<?php echo esc_attr( $cpt['slug'] ); ?>" <?php checked( in_array( $cpt['slug'], (array) $sync_cfg['sync_cpts'], true ) ); ?> />
											<span><?php echo esc_html( $cpt['label'] ); ?> (<code><?php echo esc_html( $cpt['slug'] ); ?></code>)</span>
										</label>
									<?php endforeach; ?>
								</div>
							</div>
							<?php endif; ?>

							<p class="sm-label"><?php echo esc_html__( 'فیلدهای مجاز برای اعمال فوری در سایت مقصد:', 'site-mover' ); ?></p>
							<div class="sm-options-box">
								<div class="sm-checklist-grid">
									<?php
									$sync_field_labels = array(
										'title_content'  => 'عنوان، اسلاگ، محتوا و خلاصه',
										'status_dates'   => 'وضعیت انتشار و ترتیب نمایش',
										'price_stock'    => 'قیمت عادی، فروش ویژه، SKU و موجودی انبار',
										'taxonomies'     => 'دسته‌بندی‌ها، برچسب‌ها و تاکسونومی‌های اختصاصی',
										'featured_image' => 'تصویر شاخص (دانلود امن و بدون تکرار)',
										'seo_meta'       => 'متادیتای سئو (Yoast / Rank Math)',
										'custom_meta'    => 'متادیتای سفارشی سالم (CPT و فیلدها)',
									);
									foreach ( $sync_field_labels as $fk => $flbl ) : ?>
										<label class="sm-checkbox">
											<input type="checkbox" name="sync_fields[<?php echo esc_attr( $fk ); ?>]" value="1" <?php checked( ! empty( $sync_cfg['fields'][ $fk ] ) ); ?> />
											<?php echo esc_html( $flbl ); ?>
										</label>
									<?php endforeach; ?>
								</div>
							</div>
						</div>

						<!-- DESTINATION-ONLY PANEL -->
						<div id="sm-sync-dest-panel" style="display:<?php echo 'destination' === $sync_cfg['mode'] ? 'block' : 'none'; ?>;">
							<div class="sm-options-box">
								<label class="sm-label"><?php echo esc_html__( 'آدرس اندپوینت دریافت ایمن این سایت (جهت اطلاع):', 'site-mover' ); ?></label>
								<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
									<code id="sm-dest-endpoint-code" dir="ltr" style="flex:1;min-width:240px;display:block;padding:10px 14px;"><?php echo esc_html( rtrim( (string) site_url(), '/' ) . '/wp-json/' . SM_Sync_Engine::REST_NAMESPACE . '/sync' ); ?></code>
									<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-copy-endpoint"><?php echo esc_html__( 'کپی آدرس', 'site-mover' ); ?></button>
								</div>
								<label class="sm-label" for="sm-sync-allowed-src" style="margin-top:8px;"><?php echo esc_html__( 'قفل دامنه مبدا مجاز (اختیاری — فقط این دامنه اجازه ارسال داشته باشد):', 'site-mover' ); ?></label>
								<input type="text" inputmode="url" id="sm-sync-allowed-src" name="allowed_source_url" value="<?php echo esc_attr( $sync_cfg['allowed_source_url'] ); ?>" dir="ltr" style="width:100%;padding:10px 14px;border:1px solid #cbd5e1;border-radius:8px;" placeholder="https://source-site.com" />
							</div>
						</div>

						<div class="sm-btn-group" style="align-items:center;">
							<button type="submit" class="sm-btn sm-btn-primary" id="sm-btn-save-sync"><?php echo esc_html__( 'ذخیره تنظیمات اتصال زنده', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-secondary" id="sm-btn-test-sync" style="display:<?php echo 'source' === $sync_cfg['mode'] ? 'inline-flex' : 'none'; ?>;"><?php echo esc_html__( 'تست اتصال و احراز هویت (Ping)', 'site-mover' ); ?></button>
							<span id="sm-sync-dirty-note" class="sm-inline-feedback is-warn" style="display:none;"><?php echo esc_html__( 'تغییرات ذخیره نشده است', 'site-mover' ); ?></span>
							<span id="sm-sync-save-feedback" class="sm-inline-feedback" role="status" aria-live="polite" style="display:none;"></span>
						</div>
					</form>
				</div>

				<?php $failed_q_count = count( SM_Sync_Engine::get_failed_queue() ); ?>
				<div class="sm-card" id="sm-sync-diff-card" style="display:<?php echo 'source' === $sync_cfg['mode'] ? 'block' : 'none'; ?>;">
					<div class="sm-card-head">
						<div>
							<h2><?php echo esc_html__( 'مقایسه هوشمند و یکسان‌سازی زنده محتوای دو سایت', 'site-mover' ); ?></h2>
							<p style="margin:4px 0 0 0;font-size:12.5px;color:#64748b;" id="sm-diff-meta-info"><?php echo esc_html__( 'محتوای سایت مبدا و مقصد را به صورت خودکار مقایسه کنید و هر بخش یا رکورد را دقیقاً با یک کلیک همگام‌سازی یا یکسان‌سازی نمایید.', 'site-mover' ); ?></p>
						</div>
						<div class="sm-btn-group">
							<button type="button" class="sm-btn sm-btn-primary sm-btn-sm" id="sm-btn-scan-diff"><?php echo esc_html__( 'اسکن و مقایسه زنده دو سایت', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-sync-all-diff" style="display:none;"><?php echo esc_html__( 'همگام‌سازی همه تفاوت‌ها', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-retry-failed"><?php echo esc_html__( 'تلاش مجدد صف خطا', 'site-mover' ); ?> (<span id="sm-failed-count-badge"><?php echo (int) $failed_q_count; ?></span>)</button>
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-export-diff" style="display:none;"><?php echo esc_html__( 'دانلود گزارش (JSON)', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-danger sm-btn-sm" id="sm-btn-clear-failed" style="display:<?php echo $failed_q_count > 0 ? 'inline-flex' : 'none'; ?>;"><?php echo esc_html__( 'پاک کردن صف خطا', 'site-mover' ); ?></button>
						</div>
					</div>

					<div id="sm-diff-kpi-strip" class="sm-kpi-strip" style="display:none;">
						<div class="sm-kpi-card"><span class="sm-kpi-label">کل موارد اسکن‌شده</span><strong class="sm-kpi-val" id="sm-kpi-total">0</strong></div>
						<div class="sm-kpi-card is-ok"><span class="sm-kpi-label">هماهنگ و یکسان</span><strong class="sm-kpi-val" id="sm-kpi-synced">0</strong></div>
						<div class="sm-kpi-card is-warn"><span class="sm-kpi-label">نیازمند یکسان‌سازی</span><strong class="sm-kpi-val" id="sm-kpi-outdated">0</strong></div>
						<div class="sm-kpi-card is-miss"><span class="sm-kpi-label">ناموجود در مقصد</span><strong class="sm-kpi-val" id="sm-kpi-missing">0</strong></div>
						<div class="sm-kpi-card is-orphan"><span class="sm-kpi-label">اضافی در مقصد</span><strong class="sm-kpi-val" id="sm-kpi-orphans">0</strong></div>
					</div>

					<div id="sm-diff-toolbar" class="sm-diff-toolbar" style="display:none;">
						<div class="sm-pill-group" id="sm-diff-filter-pills">
							<button type="button" class="sm-pill is-active" data-filter="all">همه موارد</button>
							<button type="button" class="sm-pill" data-filter="missing">ناموجود در مقصد</button>
							<button type="button" class="sm-pill" data-filter="outdated">نیازمند آپدیت</button>
							<button type="button" class="sm-pill" data-filter="orphan">اضافی در مقصد</button>
							<button type="button" class="sm-pill" data-filter="synced">هماهنگ</button>
						</div>
						<div style="display:flex;gap:8px;align-items:center;flex:1;justify-content:flex-end;flex-wrap:wrap;">
							<input type="search" id="sm-diff-search" class="sm-diff-search" placeholder="جستجو در عنوان، SKU، ایمیل یا شماره سفارش..." />
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-toggle-all-diff"><?php echo esc_html__( 'باز/بستن همه', 'site-mover' ); ?></button>
						</div>
					</div>

					<div id="sm-diff-accordions">
						<p style="margin:0;font-size:13px;color:#64748b;"><?php echo esc_html__( 'برای بررسی دقیق تفاوت محصولات، مقالات، برگه‌ها، پست‌تایپ‌های سفارشی، تاکسونومی‌ها و دسته‌بندی‌ها، کاربران و سفارش‌ها روی «اسکن و مقایسه زنده دو سایت» کلیک کنید.', 'site-mover' ); ?></p>
					</div>
				</div>

				<div class="sm-card">
					<div class="sm-card-head">
						<h2><?php echo esc_html__( 'گزارش زنده تراکنش‌های همگام‌سازی (۵۰ رویداد اخیر)', 'site-mover' ); ?></h2>
						<div class="sm-btn-group">
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-refresh-sync-log"><?php echo esc_html__( 'بروزرسانی لاگ', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-danger sm-btn-sm" id="sm-btn-clear-sync-log"><?php echo esc_html__( 'پاک کردن لاگ', 'site-mover' ); ?></button>
						</div>
					</div>
					<div id="sm-sync-logs-container">
						<p style="margin:0;font-size:13px;color:#64748b;"><?php echo esc_html__( 'هنوز رویداد همگام‌سازی ثبت نشده است.', 'site-mover' ); ?></p>
					</div>
				</div>
			</section>

			<!-- TAB 6: HISTORY, SCHEDULER, SAFE ROLLBACK & ALERTS (v7.0.0) -->
			<section class="sm-tab-panel" id="tab-history" role="tabpanel">
				<div class="sm-card">
					<div class="sm-card-head">
						<div>
							<h2><?php echo esc_html__( 'تاریخچه مهاجرت‌ها و بازگردانی امن (Safe Rollback)', 'site-mover' ); ?></h2>
							<p style="margin:4px 0 0 0;font-size:12.5px;color:#64748b;"><?php echo esc_html__( 'سوابق تمام استخراج‌ها، درون‌ریزی‌ها، امتیاز یکپارچگی، دانلود ریدایرکت ۳۰۱ و قابلیت بازگردانی تک‌کلیکی فقط برای رکوردهای ایجادشده در هر درون‌ریزی.', 'site-mover' ); ?></p>
						</div>
						<div class="sm-btn-group">
							<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-refresh-history"><?php echo esc_html__( 'بروزرسانی تاریخچه', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-danger sm-btn-sm" id="sm-btn-clear-history"><?php echo esc_html__( 'پاک کردن تاریخچه', 'site-mover' ); ?></button>
						</div>
					</div>
					<div id="sm-history-container">
						<p style="margin:0;font-size:13px;color:#64748b;"><?php echo esc_html__( 'در حال بارگذاری تاریخچه عملیات...', 'site-mover' ); ?></p>
					</div>
				</div>

				<div class="sm-card">
					<div class="sm-card-head">
						<div>
							<h2><?php echo esc_html__( 'زمان‌بندی بکاپ خودکار و تلاش مجدد همگام‌سازی (WP-Cron)', 'site-mover' ); ?></h2>
							<p style="margin:4px 0 0 0;font-size:12.5px;color:#64748b;" id="sm-sched-last-info">
								<?php
								echo ! empty( $sched_cfg['last_run_at'] )
									? esc_html( sprintf( 'آخرین اجرا: %s — وضعیت: %s (%s)', $sched_cfg['last_run_at'], $sched_cfg['last_run_status'], $sched_cfg['last_run_file'] ) )
									: esc_html__( 'هنوز بکاپ زمان‌بندی‌شده اجرا نشده است.', 'site-mover' );
								?>
							</p>
						</div>
					</div>
					<form id="sm-schedule-form" autocomplete="off">
						<div class="sm-options-box">
							<div class="sm-checklist-grid">
								<label class="sm-checkbox">
									<input type="checkbox" name="sched_enabled" value="1" <?php checked( ! empty( $sched_cfg['enabled'] ) ); ?> />
									<span><strong><?php echo esc_html__( 'فعال‌سازی بکاپ‌گیری تمیز زمان‌بندی‌شده', 'site-mover' ); ?></strong></span>
								</label>
								<label class="sm-checkbox">
									<input type="checkbox" name="sched_published_only" value="1" <?php checked( ! empty( $sched_cfg['published_only'] ) ); ?> />
									<span><?php echo esc_html__( 'فقط محتوای منتشرشده (Publish Only)', 'site-mover' ); ?></span>
								</label>
								<label class="sm-checkbox">
									<input type="checkbox" name="sched_auto_retry_sync" value="1" <?php checked( ! empty( $sched_cfg['auto_retry_sync'] ) ); ?> />
									<span><?php echo esc_html__( 'تلاش مجدد خودکار صف خطای همگام‌سازی زنده (هر ۱۵ دقیقه با Backoff نمایی)', 'site-mover' ); ?></span>
								</label>
							</div>
							<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;">
								<div>
									<label class="sm-label" for="sm-sched-recurrence"><?php echo esc_html__( 'دوره اجرا:', 'site-mover' ); ?></label>
									<select id="sm-sched-recurrence" name="sched_recurrence">
										<option value="daily" <?php selected( $sched_cfg['recurrence'], 'daily' ); ?>>روزانه (Daily)</option>
										<option value="twicedaily" <?php selected( $sched_cfg['recurrence'], 'twicedaily' ); ?>>دوبار در روز (Twice Daily)</option>
										<option value="weekly" <?php selected( $sched_cfg['recurrence'], 'weekly' ); ?>>هفتگی (Weekly)</option>
									</select>
								</div>
								<div>
									<label class="sm-label" for="sm-sched-retention"><?php echo esc_html__( 'تعداد نگهداری بکاپ (Retention):', 'site-mover' ); ?></label>
									<input type="number" id="sm-sched-retention" name="sched_retention" min="1" max="30" value="<?php echo (int) $sched_cfg['retention_count']; ?>" class="sm-input" dir="ltr" />
								</div>
								<div>
									<label class="sm-label" for="sm-sched-profile"><?php echo esc_html__( 'پروفایل استخراج (اختیاری):', 'site-mover' ); ?></label>
									<select id="sm-sched-profile" name="sched_profile">
										<option value=""><?php echo esc_html__( '— پیش‌فرض استاندارد —', 'site-mover' ); ?></option>
										<?php foreach ( $saved_profiles as $sp ) : ?>
											<option value="<?php echo esc_attr( $sp['slug'] ); ?>" <?php selected( $sched_cfg['profile_slug'], $sp['slug'] ); ?>><?php echo esc_html( $sp['name'] ); ?></option>
										<?php endforeach; ?>
									</select>
								</div>
								<div>
									<label class="sm-label" for="sm-sched-max-retries"><?php echo esc_html__( 'حداکثر تلاش مجدد صف خطا:', 'site-mover' ); ?></label>
									<input type="number" id="sm-sched-max-retries" name="sched_max_retries" min="1" max="20" value="<?php echo (int) $sched_cfg['max_sync_retries']; ?>" class="sm-input" dir="ltr" />
								</div>
							</div>
						</div>
						<div class="sm-btn-group">
							<button type="submit" class="sm-btn sm-btn-primary" id="sm-btn-save-schedule"><?php echo esc_html__( 'ذخیره تنظیمات زمان‌بندی', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-secondary" id="sm-btn-run-schedule-now"><?php echo esc_html__( 'اجرای فوری بکاپ زمان‌بندی‌شده', 'site-mover' ); ?></button>
						</div>
					</form>
				</div>

				<div class="sm-card">
					<div class="sm-card-head">
						<div>
							<h2><?php echo esc_html__( 'اعلان‌های ایمیل و وب‌هوک (Slack / Webhook)', 'site-mover' ); ?></h2>
							<p style="margin:4px 0 0 0;font-size:12.5px;color:#64748b;"><?php echo esc_html__( 'دریافت گزارش فوری هنگام اتمام استخراج، درون‌ریزی یا بروز خطای تکراری در همگام‌سازی زنده.', 'site-mover' ); ?></p>
						</div>
					</div>
					<form id="sm-notify-form" autocomplete="off" novalidate>
						<div class="sm-options-box">
							<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;">
								<div>
									<label class="sm-checkbox">
										<input type="checkbox" name="email_enabled" value="1" <?php checked( ! empty( $notify_cfg['email_enabled'] ) ); ?> />
										<span><strong><?php echo esc_html__( 'ارسال اعلان ایمیلی', 'site-mover' ); ?></strong></span>
									</label>
									<input type="email" name="email_to" value="<?php echo esc_attr( $notify_cfg['email_to'] ); ?>" dir="ltr" class="sm-input" placeholder="<?php echo esc_attr( get_option( 'admin_email', 'admin@example.com' ) ); ?>" style="margin-top:6px;" />
								</div>
								<div>
									<label class="sm-checkbox">
										<input type="checkbox" name="webhook_enabled" value="1" <?php checked( ! empty( $notify_cfg['webhook_enabled'] ) ); ?> />
										<span><strong><?php echo esc_html__( 'ارسال وب‌هوک JSON (Slack / Mattermost / Telegram Bot)', 'site-mover' ); ?></strong></span>
									</label>
									<input type="text" inputmode="url" name="webhook_url" value="<?php echo esc_attr( $notify_cfg['webhook_url'] ); ?>" dir="ltr" class="sm-input" placeholder="https://hooks.slack.com/services/..." style="margin-top:6px;" />
									<label class="sm-checkbox" style="margin-top:6px;">
										<input type="checkbox" name="allow_local_webhook" value="1" <?php checked( ! empty( $notify_cfg['allow_local_webhook'] ) ); ?> />
										<span><?php echo esc_html__( 'اجازه به وب‌هوک محلی/داخلی (دور زدن SSRF)', 'site-mover' ); ?></span>
									</label>
								</div>
							</div>
							<div class="sm-checklist-grid" style="margin-top:4px;">
								<label class="sm-checkbox"><input type="checkbox" name="on_export" value="1" <?php checked( ! empty( $notify_cfg['on_export'] ) ); ?> /><span><?php echo esc_html__( 'اعلان هنگام اتمام استخراج / بکاپ زمان‌بندی‌شده', 'site-mover' ); ?></span></label>
								<label class="sm-checkbox"><input type="checkbox" name="on_import" value="1" <?php checked( ! empty( $notify_cfg['on_import'] ) ); ?> /><span><?php echo esc_html__( 'اعلان هنگام اتمام درون‌ریزی واقعی', 'site-mover' ); ?></span></label>
								<label class="sm-checkbox"><input type="checkbox" name="on_sync_error" value="1" <?php checked( ! empty( $notify_cfg['on_sync_error'] ) ); ?> /><span><?php echo esc_html__( 'اعلان هنگام خطای مکرر همگام‌سازی زنده', 'site-mover' ); ?></span></label>
							</div>
						</div>
						<div class="sm-btn-group">
							<button type="submit" class="sm-btn sm-btn-primary" id="sm-btn-save-notify"><?php echo esc_html__( 'ذخیره تنظیمات اعلان‌ها', 'site-mover' ); ?></button>
							<button type="button" class="sm-btn sm-btn-secondary" id="sm-btn-test-notify"><?php echo esc_html__( 'ارسال اعلان آزمایشی', 'site-mover' ); ?></button>
						</div>
					</form>
				</div>
			</section>

			<!-- PERSISTENT STATUS & AUDIT LOG BAR -->
			<section class="sm-card">
				<div class="sm-card-head">
					<h2><?php echo esc_html__( 'گزارش وضعیت، ممیزی کاربران و لاگ عملیات', 'site-mover' ); ?></h2>
					<div class="sm-btn-group">
						<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-cancel" style="display:none;background:#fee2e2;color:#991b1b;border-color:#fca5a5;"><?php echo esc_html__( 'توقف عملیات', 'site-mover' ); ?></button>
						<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-copy-log"><?php echo esc_html__( 'کپی لاگ', 'site-mover' ); ?></button>
						<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-download-audit"><?php echo esc_html__( 'دانلود گزارش ممیزی (JSON)', 'site-mover' ); ?></button>
						<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-download-html"><?php echo esc_html__( 'دانلود گواهی چاپی (HTML)', 'site-mover' ); ?></button>
						<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-cleanup"><?php echo esc_html__( 'پاک‌سازی فایل‌های موقت', 'site-mover' ); ?></button>
					</div>
				</div>
				<div id="sm-status-banner" class="sm-banner" role="status" aria-live="polite" style="display:none;"></div>
				<div class="sm-progress"><div class="sm-progress-bar" id="sm-progress-bar"></div></div>
				<pre class="sm-log-output" id="sm-log-output"><?php echo esc_html__( 'آماده اجرای عملیات...', 'site-mover' ); ?></pre>
			</section>
			<div id="sm-toast-stack" class="sm-toast-stack" aria-live="polite" aria-atomic="true"></div>

			<!-- SEND BACKUP TO DESTINATION MODAL -->
			<div id="sm-send-backup-modal" class="sm-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="sm-send-modal-title" style="display:none;">
				<div class="sm-modal">
					<div class="sm-modal-head">
						<div>
							<h3 id="sm-send-modal-title"><?php echo esc_html__( 'ارسال مستقیم بکاپ به سایت مقصد', 'site-mover' ); ?></h3>
							<p class="sm-modal-sub"><?php echo esc_html__( 'فایل بکاپ در قطعات رمزنگاری‌شده با امضای HMAC-SHA256 و کنترل SHA-256 به پوشه Inbox سایت مقصد ارسال می‌شود.', 'site-mover' ); ?></p>
						</div>
						<button type="button" class="sm-modal-close" id="sm-btn-x-send-modal" aria-label="<?php echo esc_attr__( 'بستن', 'site-mover' ); ?>">×</button>
					</div>

					<div class="sm-modal-body">
						<div class="sm-send-file-bar">
							<span class="sm-badge sm-badge-core" id="sm-send-file-scope">ZIP</span>
							<code id="sm-send-file-name" dir="ltr"></code>
							<span class="sm-badge" id="sm-send-file-size" style="margin-right:auto;font-variant-numeric:tabular-nums;"></span>
						</div>

						<div class="sm-subpanel" style="margin-top:12px;">
							<label class="sm-label" for="sm-send-target-select"><?php echo esc_html__( 'انتخاب سایت مقصد:', 'site-mover' ); ?></label>
							<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
								<select id="sm-send-target-select" style="flex:1;min-width:220px;">
									<option value="custom"><?php echo esc_html__( '— وارد کردن دستی آدرس و کلید مشترک —', 'site-mover' ); ?></option>
								</select>
								<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-ping-send-target"><?php echo esc_html__( 'تست اتصال', 'site-mover' ); ?></button>
							</div>

							<div id="sm-send-custom-fields" style="margin-top:12px;display:flex;flex-direction:column;gap:10px;">
								<div>
									<label class="sm-label-sub" for="sm-send-remote-url"><?php echo esc_html__( 'آدرس سایت مقصد (Destination URL):', 'site-mover' ); ?></label>
									<input type="text" inputmode="url" id="sm-send-remote-url" class="sm-input" dir="ltr" placeholder="https://new-site.com" />
								</div>
								<div>
									<label class="sm-label-sub" for="sm-send-secret"><?php echo esc_html__( 'کلید مشترک امنیتی (Shared Secret — حداقل ۲۴ کاراکتر):', 'site-mover' ); ?></label>
									<div style="display:flex;gap:8px;flex-wrap:wrap;">
										<input type="password" id="sm-send-secret" class="sm-input" dir="ltr" autocomplete="new-password" style="flex:1;min-width:200px;font-family:monospace;font-size:12.5px;" placeholder="کلید مشترک تنظیم‌شده روی سایت مقصد" />
										<button type="button" class="sm-btn sm-btn-secondary sm-btn-sm" id="sm-btn-toggle-send-secret"><?php echo esc_html__( 'نمایش', 'site-mover' ); ?></button>
									</div>
								</div>
								<div class="sm-checklist-grid">
									<label class="sm-checkbox">
										<input type="checkbox" id="sm-send-ssl-verify" checked />
										<span><?php echo esc_html__( 'اعتبارسنجی گواهی SSL مقصد', 'site-mover' ); ?></span>
									</label>
									<label class="sm-checkbox">
										<input type="checkbox" id="sm-send-allow-local" />
										<span><?php echo esc_html__( 'اجازه به سرورهای محلی / Staging (دور زدن SSRF)', 'site-mover' ); ?></span>
									</label>
								</div>
							</div>
						</div>

						<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:12px;">
							<div>
								<label class="sm-label-sub" for="sm-send-chunk-size"><?php echo esc_html__( 'اندازه هر قطعه ارسال (مناسب با محدودیت هاست مقصد):', 'site-mover' ); ?></label>
								<select id="sm-send-chunk-size">
									<option value="262144"><?php echo esc_html__( '۲۵۶ کیلوبایت (هاست اشتراکی / WAF محدود)', 'site-mover' ); ?></option>
									<option value="524288" selected><?php echo esc_html__( '۵۱۲ کیلوبایت (پیشنهادی استاندارد)', 'site-mover' ); ?></option>
									<option value="1048576"><?php echo esc_html__( '۱ مگابایت (سرور VPS)', 'site-mover' ); ?></option>
									<option value="2097152"><?php echo esc_html__( '۲ مگابایت (سرور اختصاصی / شبکه داخلی)', 'site-mover' ); ?></option>
								</select>
							</div>
						</div>

						<p class="sm-send-hint"><?php echo esc_html__( 'توجه: سایت مقصد باید در تب «همگام‌سازی زنده دو سایت» روی حالت «سایت مقصد (Destination)» تنظیم شده باشد. پس از اتمام ارسال، فایل در بخش «مدیریت بکاپ‌ها / Inbox» سایت مقصد آماده بازرسی و درون‌ریزی است.', 'site-mover' ); ?></p>

						<div id="sm-send-status-wrap" style="display:none;margin-top:12px;">
							<div id="sm-send-status-banner" class="sm-banner" role="status" aria-live="polite" style="margin-bottom:8px;"></div>
							<div class="sm-progress" style="margin:0;"><div class="sm-progress-bar" id="sm-send-progress-bar"></div></div>
							<div id="sm-send-status-text" style="margin-top:6px;font-size:12.5px;color:#475569;font-variant-numeric:tabular-nums;"></div>
						</div>
					</div>

					<div class="sm-modal-foot">
						<button type="button" class="sm-btn sm-btn-primary" id="sm-btn-start-send-backup"><?php echo esc_html__( 'شروع ارسال بکاپ', 'site-mover' ); ?></button>
						<button type="button" class="sm-btn sm-btn-danger" id="sm-btn-cancel-send-backup" style="display:none;"><?php echo esc_html__( 'توقف ارسال', 'site-mover' ); ?></button>
						<button type="button" class="sm-btn sm-btn-secondary" id="sm-btn-close-send-modal" style="margin-right:auto;"><?php echo esc_html__( 'بستن', 'site-mover' ); ?></button>
					</div>
				</div>
			</div>
		</div>
		<?php
	}

	public function ajax_scan_meta_keys() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز یا نشست نامعتبر است.', 'site-mover' ) ), 403 );
		}
		$sections = SM_Meta_Scanner::scan_all( 200 );
		wp_send_json_success( array( 'sections' => $sections ) );
	}

	public function ajax_export_step() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز یا نشست نامعتبر است.', 'site-mover' ) ), 403 );
		}
		$job_id             = isset( $_POST['job_id'] ) ? sanitize_key( wp_unslash( $_POST['job_id'] ) ) : '';
		$phase              = isset( $_POST['phase'] ) ? sanitize_key( wp_unslash( $_POST['phase'] ) ) : 'init';
		$roles              = isset( $_POST['export_roles'] ) ? (array) wp_unslash( $_POST['export_roles'] ) : array( 'customer' );
		$features           = isset( $_POST['export_features'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['export_features'] ) ) : array();
		$enable_custom_meta = ! empty( $_POST['enable_custom_meta'] );

		if ( 'init' !== $phase && ( '' === $job_id || strpos( $job_id, 'export_' ) !== 0 ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'شناسه عملیات استخراج نامعتبر است.', 'site-mover' ) ), 400 );
		}
		if ( 'init' === $phase && empty( $features ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'حداقل یک قابلیت را برای استخراج انتخاب کنید.', 'site-mover' ) ) );
		}

		$read_meta_post = function ( $field ) use ( $enable_custom_meta ) {
			if ( ! $enable_custom_meta || ! isset( $_POST[ $field ] ) ) {
				return array();
			}
			$raw = wp_unslash( $_POST[ $field ] );
			return is_array( $raw ) ? array_map( 'sanitize_text_field', $raw ) : sanitize_text_field( (string) $raw );
		};

		$selected_cpts = isset( $_POST['export_cpts'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['export_cpts'] ) ) : array();
		$custom_cpt_meta = array();
		if ( $enable_custom_meta && isset( $_POST['custom_cpt_meta'] ) && is_array( $_POST['custom_cpt_meta'] ) ) {
			foreach ( wp_unslash( $_POST['custom_cpt_meta'] ) as $c_slug => $c_keys ) {
				$custom_cpt_meta[ sanitize_key( (string) $c_slug ) ] = array_map( 'sanitize_text_field', (array) $c_keys );
			}
		}

		$exporter = new SM_Exporter();
		$result   = $exporter->run_export_phase( $job_id, $phase, array(
			'allowed_roles'         => $roles,
			'features'              => $features,
			'selected_cpts'         => $selected_cpts,
			'enable_custom_meta'    => $enable_custom_meta,
			'export_label'          => isset( $_POST['export_label'] ) ? sanitize_title( wp_unslash( $_POST['export_label'] ) ) : '',
			'export_published_only' => ! empty( $_POST['export_published_only'] ),
			'export_empty_terms'    => ! empty( $_POST['export_empty_terms'] ),
			'export_date_from'      => isset( $_POST['export_date_from'] ) ? sanitize_text_field( wp_unslash( $_POST['export_date_from'] ) ) : '',
			'export_date_to'        => isset( $_POST['export_date_to'] ) ? sanitize_text_field( wp_unslash( $_POST['export_date_to'] ) ) : '',
			'export_order_statuses' => isset( $_POST['export_order_statuses'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['export_order_statuses'] ) ) : array(),
			'encryption_passphrase' => isset( $_POST['encryption_passphrase'] ) ? (string) wp_unslash( $_POST['encryption_passphrase'] ) : '',
			'anonymize_pii'         => ! empty( $_POST['anonymize_pii'] ),
			'custom_user_meta'      => $read_meta_post( 'custom_user_meta' ),
			'custom_product_meta'   => $read_meta_post( 'custom_product_meta' ),
			'custom_post_meta'      => $read_meta_post( 'custom_post_meta' ),
			'custom_cpt_meta'       => $custom_cpt_meta,
			'custom_order_meta'     => $read_meta_post( 'custom_order_meta' ),
			'custom_term_meta'      => $read_meta_post( 'custom_term_meta' ),
		) );

		if ( empty( $result['success'] ) ) {
			wp_send_json_error( $result );
		}

		if ( ! empty( $result['done'] ) && ! empty( $result['zip_filename'] ) ) {
			$result['download_url'] = add_query_arg(
				array(
					'action' => 'sm_download_zip',
					'nonce'  => wp_create_nonce( 'sm_download_zip_nonce' ),
					'job'    => $result['job_id'],
					'file'   => $result['zip_filename'],
				),
				admin_url( 'admin-ajax.php' )
			);
			unset( $result['zip_path'] );
		}

		wp_send_json_success( $result );
	}

	public function ajax_inspect_zip() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز یا نشست نامعتبر است.', 'site-mover' ) ), 403 );
		}

		$upload     = wp_upload_dir();
		$basedir    = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );
		$inbox_raw  = isset( $_POST['inbox_zip'] ) ? (string) wp_unslash( $_POST['inbox_zip'] ) : '';
		$inbox_file = '' !== $inbox_raw ? SM_Security::validate_existing_inbox_filename( $inbox_raw ) : '';
		$export_job = isset( $_POST['export_job'] ) ? sanitize_key( wp_unslash( $_POST['export_job'] ) ) : '';
		$export_fn  = isset( $_POST['export_file'] ) ? SM_Security::validate_existing_inbox_filename( wp_unslash( $_POST['export_file'] ) ) : '';

		if ( '' !== $export_job && strpos( $export_job, 'export_' ) === 0 && '' !== $export_fn ) {
			$tmp_root = realpath( $basedir . '/site-mover-tmp' );
			$real_exp = realpath( $basedir . '/site-mover-tmp/' . $export_job . '/' . $export_fn );
			if ( ! $tmp_root || ! $real_exp || strpos( SM_Security::normalize_path( $real_exp ), SM_Security::normalize_path( $tmp_root ) . '/' ) !== 0 || ! is_readable( $real_exp ) ) {
				wp_send_json_error( array( 'message' => esc_html__( 'فایل خروجی انتخاب‌شده یافت نشد.', 'site-mover' ) ), 404 );
			}
			$zip_tmp = $real_exp;
		} elseif ( '' !== $inbox_file ) {
			$inbox_root = realpath( $basedir . '/site-mover-inbox' );
			$real_inb   = realpath( $basedir . '/site-mover-inbox/' . $inbox_file );
			if ( ! $inbox_root || ! $real_inb || strpos( SM_Security::normalize_path( $real_inb ), SM_Security::normalize_path( $inbox_root ) . '/' ) !== 0 || ! is_readable( $real_inb ) ) {
				wp_send_json_error( array( 'message' => esc_html__( 'فایل انتخاب‌شده در پوشه Inbox یافت نشد.', 'site-mover' ) ) );
			}
			$zip_tmp = $real_inb;
		} else {
			$validation = SM_Security::validate_uploaded_zip( isset( $_FILES['sm_zip'] ) ? $_FILES['sm_zip'] : array() );
			if ( ! $validation['valid'] ) {
				wp_send_json_error( array( 'message' => $validation['error'] ) );
			}
			$zip_tmp = $_FILES['sm_zip']['tmp_name'];
		}

		$passphrase = isset( $_POST['import_passphrase'] ) ? (string) wp_unslash( $_POST['import_passphrase'] ) : '';
		$importer   = new SM_Importer();
		$result     = $importer->inspect_zip_bundle( $zip_tmp, $passphrase );
		if ( empty( $result['success'] ) ) {
			wp_send_json_error( $result );
		}
		wp_send_json_success( $result );
	}

	public function ajax_download_zip() {
		if ( ! SM_Security::verify_admin_request( 'sm_download_zip_nonce', 'nonce' ) ) {
			wp_die( esc_html__( 'دسترسی غیرمجاز برای دانلود فایل.', 'site-mover' ), 403 );
		}
		$scope = isset( $_GET['scope'] ) ? sanitize_key( wp_unslash( $_GET['scope'] ) ) : 'export';
		$job   = isset( $_GET['job'] ) ? sanitize_key( wp_unslash( $_GET['job'] ) ) : '';
		$raw_f = isset( $_GET['file'] ) ? (string) wp_unslash( $_GET['file'] ) : '';
		$file  = ( 'inbox' === $scope ) ? SM_Security::validate_existing_inbox_filename( $raw_f ) : basename( sanitize_file_name( $raw_f ) );

		if ( '' === $file || substr( strtolower( $file ), -4 ) !== '.zip' ) {
			wp_die( esc_html__( 'نام فایل نامعتبر است.', 'site-mover' ), 400 );
		}

		$upload  = wp_upload_dir();
		$basedir = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );
		if ( 'inbox' === $scope ) {
			$tmp_root = realpath( $basedir . '/site-mover-inbox' );
			$target   = $basedir . '/site-mover-inbox/' . $file;
		} else {
			if ( '' === $job || strpos( $job, 'export_' ) !== 0 ) {
				wp_die( esc_html__( 'شناسه فایل نامعتبر است.', 'site-mover' ), 400 );
			}
			$tmp_root = realpath( $basedir . '/site-mover-tmp' );
			$target   = $basedir . '/site-mover-tmp/' . $job . '/' . $file;
		}
		$real_file = realpath( $target );
		if ( ! $tmp_root || ! $real_file || strpos( SM_Security::normalize_path( $real_file ), SM_Security::normalize_path( $tmp_root ) . '/' ) !== 0 || ! is_readable( $real_file ) ) {
			wp_die( esc_html__( 'فایل خروجی یافت نشد یا مسیر آن نامعتبر است.', 'site-mover' ), 404 );
		}

		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 );
		}
		while ( ob_get_level() > 0 ) {
			if ( ! @ob_end_clean() ) {
				break;
			}
		}
		$safe_header_file = str_replace( array( '"', "\r", "\n", '\\', ';' ), '', $file );
		header( 'Content-Type: application/zip' );
		header( 'Content-Disposition: attachment; filename="' . $safe_header_file . '"; filename*=UTF-8\'\'' . rawurlencode( $file ) );
		header( 'Content-Length: ' . filesize( $real_file ) );
		header( 'Cache-Control: private, no-store, no-cache, must-revalidate' );
		header( 'Pragma: no-cache' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Content-Type-Options: nosniff' );
		$fh = fopen( $real_file, 'rb' );
		if ( $fh ) {
			while ( ! feof( $fh ) ) {
				echo fread( $fh, 1048576 ); // 1MB chunks
				flush();
			}
			fclose( $fh );
		}
		exit;
	}

	public function ajax_import_step() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز یا نشست نامعتبر است.', 'site-mover' ) ), 403 );
		}
		$job_id          = isset( $_POST['job_id'] ) ? sanitize_key( wp_unslash( $_POST['job_id'] ) ) : '';
		$phase           = isset( $_POST['phase'] ) ? sanitize_key( wp_unslash( $_POST['phase'] ) ) : 'extract';
		$offset          = isset( $_POST['offset'] ) ? max( 0, (int) $_POST['offset'] ) : 0;
		$batch_size      = isset( $_POST['batch_size'] ) ? max( 10, min( 500, (int) $_POST['batch_size'] ) ) : 50;
		$roles           = isset( $_POST['import_roles'] ) ? (array) wp_unslash( $_POST['import_roles'] ) : array( 'customer' );
		$features        = isset( $_POST['import_features'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['import_features'] ) ) : array();
		$selected_cpts   = ! empty( $_POST['has_import_cpts'] ) ? ( isset( $_POST['import_cpts'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['import_cpts'] ) ) : array() ) : null;
		$dry_run         = ! empty( $_POST['dry_run'] );
		$conflict_policy = isset( $_POST['conflict_policy'] ) ? sanitize_key( wp_unslash( $_POST['conflict_policy'] ) ) : 'skip';
		$anonymize_pii   = ! empty( $_POST['import_anonymize_pii'] );

		if ( '' === $job_id || strpos( $job_id, 'import_' ) !== 0 ) {
			wp_send_json_error( array( 'message' => esc_html__( 'ابتدا فایل بکاپ را با دکمه «بررسی بکاپ» آنالیز کنید.', 'site-mover' ) ) );
		}
		if ( 'extract' === $phase && empty( $features ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'حداقل یک قابلیت را برای درون‌ریزی انتخاب کنید.', 'site-mover' ) ) );
		}

		$importer = new SM_Importer();
		$result   = $importer->run_import_phase(
			$job_id,
			$phase,
			array(
				'allowed_roles'   => $roles,
				'features'        => $features,
				'selected_cpts'   => $selected_cpts,
				'dry_run'         => $dry_run,
				'conflict_policy' => $conflict_policy,
				'anonymize_pii'   => $anonymize_pii,
				'offset'          => $offset,
				'batch_size'      => $batch_size,
			)
		);

		if ( empty( $result['success'] ) ) {
			wp_send_json_error( $result );
		}
		wp_send_json_success( $result );
	}

	public function ajax_cleanup_tmp() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$upload = wp_upload_dir();
		$root   = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' ) . '/site-mover-tmp';
		$freed  = round( SM_Security::directory_size_bytes( $root ) / 1048576, 2 );
		SM_Security::cleanup_directory( $root );
		wp_send_json_success( array( 'message' => sprintf( esc_html__( 'پوشه فایل‌های موقت با موفقیت پاک‌سازی شد (فضای آزادشده: %s مگابایت).', 'site-mover' ), $freed ) ) );
	}

	public function ajax_list_archives() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		wp_send_json_success( $this->collect_managed_archives() );
	}

	public function ajax_delete_archive() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$scope      = isset( $_POST['scope'] ) ? sanitize_key( wp_unslash( $_POST['scope'] ) ) : '';
		$raw_item   = isset( $_POST['item_id'] ) ? (string) wp_unslash( $_POST['item_id'] ) : '';
		$item_id    = ( 'inbox' === $scope ) ? SM_Security::validate_existing_inbox_filename( $raw_item ) : sanitize_file_name( $raw_item );
		$upload     = wp_upload_dir();
		$basedir    = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );

		if ( 'export' === $scope || 'import_tmp' === $scope ) {
			$prefix   = ( 'export' === $scope ) ? 'export_' : 'import_';
			$safe_job = sanitize_key( $item_id );
			if ( '' === $safe_job || strpos( $safe_job, $prefix ) !== 0 ) {
				wp_send_json_error( array( 'message' => esc_html__( 'شناسه نسخه نامعتبر است.', 'site-mover' ) ), 400 );
			}
			$tmp_root = realpath( $basedir . '/site-mover-tmp' );
			$target   = realpath( $basedir . '/site-mover-tmp/' . $safe_job );
			if ( ! $tmp_root || ! $target || strpos( SM_Security::normalize_path( $target ), SM_Security::normalize_path( $tmp_root ) . '/' ) !== 0 ) {
				wp_send_json_error( array( 'message' => esc_html__( 'نسخه موردنظر یافت نشد یا قبلاً حذف شده است.', 'site-mover' ) ), 404 );
			}
			SM_Security::cleanup_directory( $target );
			wp_send_json_success( array(
				'message'  => esc_html__( 'نسخه انتخاب‌شده با موفقیت حذف شد.', 'site-mover' ),
				'archives' => $this->collect_managed_archives(),
			) );
		}

		if ( 'inbox' === $scope ) {
			$fname = $item_id;
			if ( '' === $fname ) {
				wp_send_json_error( array( 'message' => esc_html__( 'نام فایل ورودی نامعتبر است.', 'site-mover' ) ), 400 );
			}
			$inbox_root = realpath( $basedir . '/site-mover-inbox' );
			$target     = realpath( $basedir . '/site-mover-inbox/' . $fname );
			if ( ! $inbox_root || ! $target || strpos( SM_Security::normalize_path( $target ), SM_Security::normalize_path( $inbox_root ) . '/' ) !== 0 || ! is_file( $target ) ) {
				wp_send_json_error( array( 'message' => esc_html__( 'فایل ورودی یافت نشد یا قبلاً حذف شده است.', 'site-mover' ) ), 404 );
			}
			@unlink( $target );
			wp_send_json_success( array(
				'message'  => esc_html__( 'فایل ورودی با موفقیت حذف شد.', 'site-mover' ),
				'archives' => $this->collect_managed_archives(),
			) );
		}

		wp_send_json_error( array( 'message' => esc_html__( 'نوع فایل نامعتبر است.', 'site-mover' ) ), 400 );
	}

	public function ajax_save_sync_settings() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$req_mode   = isset( $_POST['sync_mode'] ) ? sanitize_key( wp_unslash( $_POST['sync_mode'] ) ) : 'disabled';
		$req_secret = isset( $_POST['shared_secret'] ) ? preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) wp_unslash( $_POST['shared_secret'] ) ) : '';
		$raw_remote = isset( $_POST['remote_url'] ) ? trim( (string) wp_unslash( $_POST['remote_url'] ) ) : '';
		if ( '' !== $raw_remote && ! preg_match( '#^https?://#i', $raw_remote ) ) {
			$raw_remote = 'https://' . ltrim( $raw_remote, '/' );
		}
		$req_remote = '' !== $raw_remote ? rtrim( esc_url_raw( $raw_remote ), '/' ) : '';
		$raw_allow  = isset( $_POST['allowed_source_url'] ) ? trim( (string) wp_unslash( $_POST['allowed_source_url'] ) ) : '';
		if ( '' !== $raw_allow && ! preg_match( '#^https?://#i', $raw_allow ) ) {
			$raw_allow = 'https://' . ltrim( $raw_allow, '/' );
		}
		if ( 'disabled' !== $req_mode && strlen( $req_secret ) < 24 ) {
			wp_send_json_error( array( 'message' => esc_html__( 'کلید مشترک امنیتی باید حداقل ۲۴ کاراکتر باشد (از دکمه تولید کلید استفاده کنید).', 'site-mover' ) ) );
		}
		if ( 'source' === $req_mode ) {
			$rscheme = strtolower( (string) parse_url( $req_remote, PHP_URL_SCHEME ) );
			if ( '' === $req_remote || ! in_array( $rscheme, array( 'http', 'https' ), true ) ) {
				wp_send_json_error( array( 'message' => esc_html__( 'لطفاً آدرس معتبر سایت مقصد (با http:// یا https://) را وارد کنید.', 'site-mover' ) ) );
			}
			$local_url = (string) site_url();
			$lscheme   = strtolower( (string) parse_url( $local_url, PHP_URL_SCHEME ) );
			$lhost     = preg_replace( '/^www\./i', '', strtolower( (string) parse_url( $local_url, PHP_URL_HOST ) ) );
			$rhost     = preg_replace( '/^www\./i', '', strtolower( (string) parse_url( $req_remote, PHP_URL_HOST ) ) );
			$lport     = (int) ( parse_url( $local_url, PHP_URL_PORT ) ?: ( 'https' === $lscheme ? 443 : 80 ) );
			$rport     = (int) ( parse_url( $req_remote, PHP_URL_PORT ) ?: ( 'https' === $rscheme ? 443 : 80 ) );
			if ( '' !== $lhost && $lhost === $rhost && $lport === $rport && rtrim( (string) parse_url( $local_url, PHP_URL_PATH ), '/' ) === rtrim( (string) parse_url( $req_remote, PHP_URL_PATH ), '/' ) ) {
				wp_send_json_error( array( 'message' => esc_html__( 'آدرس سایت مقصد نمی‌تواند با آدرس سایت فعلی یکسان باشد.', 'site-mover' ) ) );
			}
		}
		$allow_local = ! empty( $_POST['allow_local_sync'] );
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && ! is_super_admin() ) {
			$allow_local = false;
		}
		$saved = SM_Sync_Engine::save_settings( array(
			'mode'               => $req_mode,
			'remote_url'         => $req_remote,
			'allowed_source_url' => '' !== $raw_allow ? rtrim( esc_url_raw( $raw_allow ), '/' ) : '',
			'shared_secret'      => isset( $_POST['shared_secret'] ) ? wp_unslash( $_POST['shared_secret'] ) : '',
			'ssl_verify'         => ! empty( $_POST['ssl_verify'] ),
			'allow_local_sync'   => $allow_local,
			'paused'             => ! empty( $_POST['sync_paused'] ),
			'published_only'     => ! empty( $_POST['published_only'] ),
			'timeout'            => isset( $_POST['sync_timeout'] ) ? (int) $_POST['sync_timeout'] : 15,
			'batch_delay_ms'     => isset( $_POST['batch_delay_ms'] ) ? (int) $_POST['batch_delay_ms'] : 150,
			'sync_roles'         => isset( $_POST['sync_roles'] ) ? (array) wp_unslash( $_POST['sync_roles'] ) : array( 'customer', 'subscriber' ),
			'entities'           => isset( $_POST['sync_entities'] ) ? (array) wp_unslash( $_POST['sync_entities'] ) : array(),
			'sync_cpts'          => isset( $_POST['sync_cpts'] ) ? (array) wp_unslash( $_POST['sync_cpts'] ) : array(),
			'fields'             => isset( $_POST['sync_fields'] ) ? (array) wp_unslash( $_POST['sync_fields'] ) : array(),
		) );
		$saved_public = $saved;
		$saved_public['has_secret'] = isset( $saved['shared_secret'] ) && strlen( (string) $saved['shared_secret'] ) >= 24;
		unset( $saved_public['shared_secret'] );
		wp_send_json_success( array(
			'message'  => esc_html__( 'تنظیمات همگام‌سازی زنده با موفقیت ذخیره شد.', 'site-mover' ),
			'settings' => $saved_public,
		) );
	}

	public function ajax_generate_sync_secret() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		wp_send_json_success( array( 'secret' => SM_Sync_Engine::generate_shared_secret() ) );
	}

	public function ajax_test_sync_connection() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$settings = SM_Sync_Engine::get_settings();
		if ( array_key_exists( 'remote_url', $_POST ) ) {
			$tu = trim( (string) wp_unslash( $_POST['remote_url'] ) );
			if ( '' !== $tu && ! preg_match( '#^https?://#i', $tu ) ) {
				$tu = 'https://' . ltrim( $tu, '/' );
			}
			$settings['remote_url'] = '' !== $tu ? rtrim( esc_url_raw( $tu ), '/' ) : '';
		}
		if ( array_key_exists( 'shared_secret', $_POST ) ) {
			$settings['shared_secret'] = preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) wp_unslash( $_POST['shared_secret'] ) );
		}
		$settings['ssl_verify']       = ! empty( $_POST['ssl_verify'] );
		$settings['allow_local_sync'] = ! empty( $_POST['allow_local_sync'] );
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && ! is_super_admin() ) {
			$settings['allow_local_sync'] = false;
		}
		if ( isset( $_POST['sync_timeout'] ) ) {
			$settings['timeout'] = max( 5, min( 60, (int) $_POST['sync_timeout'] ) );
		}

		$engine = new SM_Sync_Engine();
		$res    = $engine->send_signed_request( '/ping', array( 'ping' => true, 'from' => site_url() ), $settings, 'ping', $settings['remote_url'] );
		if ( empty( $res['success'] ) ) {
			wp_send_json_error( $res );
		}
		wp_send_json_success( $res );
	}

	public function ajax_get_sync_logs() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		wp_send_json_success( array( 'logs' => SM_Sync_Engine::get_logs() ) );
	}

	public function ajax_clear_sync_logs() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		SM_Sync_Engine::clear_logs();
		wp_send_json_success( array( 'message' => esc_html__( 'لاگ همگام‌سازی پاک شد.', 'site-mover' ), 'logs' => array() ) );
	}

	public function resolve_sync_settings_from_request() {
		$settings = SM_Sync_Engine::get_settings();
		if ( isset( $_POST['sync_mode'] ) && 'source' === sanitize_key( wp_unslash( $_POST['sync_mode'] ) ) ) {
			$settings['mode'] = 'source';
		}
		if ( array_key_exists( 'remote_url', $_POST ) || isset( $_POST['from_sync_form'] ) ) {
			$ru = isset( $_POST['remote_url'] ) ? trim( (string) wp_unslash( $_POST['remote_url'] ) ) : '';
			if ( '' !== $ru && ! preg_match( '#^https?://#i', $ru ) ) {
				$ru = 'https://' . ltrim( $ru, '/' );
			}
			$settings['remote_url'] = '' !== $ru ? rtrim( esc_url_raw( $ru ), '/' ) : '';
		}
		if ( array_key_exists( 'shared_secret', $_POST ) || isset( $_POST['from_sync_form'] ) ) {
			$raw_sec = isset( $_POST['shared_secret'] ) ? (string) wp_unslash( $_POST['shared_secret'] ) : '';
			$settings['shared_secret'] = preg_replace( '/[^a-zA-Z0-9_\-]/', '', $raw_sec );
		}
		if ( isset( $_POST['sync_timeout'] ) ) {
			$settings['timeout'] = max( 5, min( 60, (int) $_POST['sync_timeout'] ) );
		}
		if ( isset( $_POST['from_sync_form'] ) ) {
			$settings['ssl_verify']       = ! empty( $_POST['ssl_verify'] );
			$settings['allow_local_sync'] = ! empty( $_POST['allow_local_sync'] );
			$settings['published_only']   = ! empty( $_POST['published_only'] );
			$defaults                     = SM_Sync_Engine::get_defaults();
			$req_ents                     = isset( $_POST['sync_entities'] ) && is_array( $_POST['sync_entities'] ) ? wp_unslash( $_POST['sync_entities'] ) : array();
			foreach ( array_keys( $defaults['entities'] ) as $ek ) {
				$settings['entities'][ $ek ] = ! empty( $req_ents[ $ek ] );
			}
			$req_flds = isset( $_POST['sync_fields'] ) && is_array( $_POST['sync_fields'] ) ? wp_unslash( $_POST['sync_fields'] ) : array();
			foreach ( array_keys( $defaults['fields'] ) as $fk ) {
				$settings['fields'][ $fk ] = ! empty( $req_flds[ $fk ] );
			}
			$settings['sync_cpts'] = isset( $_POST['sync_cpts'] ) && is_array( $_POST['sync_cpts'] )
				? array_values( array_unique( array_filter( array_map( 'sanitize_key', wp_unslash( $_POST['sync_cpts'] ) ) ) ) )
				: array();
			if ( isset( $_POST['sync_roles'] ) && is_array( $_POST['sync_roles'] ) ) {
				$settings['sync_roles'] = SM_Security::sanitize_allowed_roles( wp_unslash( $_POST['sync_roles'] ), false );
			}
		}
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && ! is_super_admin() ) {
			$settings['allow_local_sync'] = false;
		}
		return $settings;
	}

	public function ajax_sync_diff() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		try {
			$settings = $this->resolve_sync_settings_from_request();
			$engine   = new SM_Sync_Engine();
			$res      = $engine->fetch_remote_diff( $settings );
			if ( empty( $res['success'] ) ) {
				wp_send_json_error( $res );
			}
			wp_send_json_success( $res );
		} catch ( Throwable $e ) {
			wp_send_json_error( array(
				'success' => false,
				'message' => 'خطای داخلی در اسکن مقایسه زنده: ' . $e->getMessage(),
			) );
		}
	}

	public function ajax_sync_single_item() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$entity    = isset( $_POST['entity'] ) ? sanitize_key( wp_unslash( $_POST['entity'] ) ) : '';
		$object_id = isset( $_POST['object_id'] ) ? (int) $_POST['object_id'] : 0;
		$taxonomy  = isset( $_POST['taxonomy'] ) ? sanitize_key( wp_unslash( $_POST['taxonomy'] ) ) : '';
		if ( ! in_array( $entity, array( 'product', 'post', 'page', 'cpt', 'user', 'order', 'term', 'coupon', 'review' ), true ) || $object_id <= 0 ) {
			wp_send_json_error( array( 'message' => esc_html__( 'شناسه یا نوع رکورد نامعتبر است.', 'site-mover' ) ), 400 );
		}
		try {
			$settings = isset( $_POST['from_sync_form'] ) ? $this->resolve_sync_settings_from_request() : null;
			$extra    = '' !== $taxonomy ? array( 'taxonomy' => $taxonomy ) : array();
			$engine   = new SM_Sync_Engine();
			$res      = $engine->sync_single_item( $entity, $object_id, $settings, $extra );
			if ( empty( $res['success'] ) ) {
				wp_send_json_error( $res );
			}
			wp_send_json_success( $res );
		} catch ( Throwable $e ) {
			wp_send_json_error( array(
				'success' => false,
				'message' => 'خطای داخلی در همگام‌سازی رکورد: ' . $e->getMessage(),
			) );
		}
	}

	public function ajax_retry_failed_sync() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		try {
			$engine = new SM_Sync_Engine();
			$res    = $engine->retry_failed_queue();
			wp_send_json_success( $res );
		} catch ( Throwable $e ) {
			wp_send_json_error( array(
				'success' => false,
				'message' => 'خطا در تلاش مجدد صف خطا: ' . $e->getMessage(),
			) );
		}
	}

	public function ajax_clear_failed_sync() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		SM_Sync_Engine::clear_failed_queue();
		wp_send_json_success( array( 'message' => esc_html__( 'صف خطای همگام‌سازی پاک شد.', 'site-mover' ), 'remaining' => 0 ) );
	}

	public function ajax_trash_sync_orphan() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$entity    = isset( $_POST['entity'] ) ? sanitize_key( wp_unslash( $_POST['entity'] ) ) : '';
		$dest_id   = isset( $_POST['dest_id'] ) ? (int) $_POST['dest_id'] : 0;
		$extra_key = isset( $_POST['taxonomy'] ) && '' !== $_POST['taxonomy']
			? sanitize_key( wp_unslash( $_POST['taxonomy'] ) )
			: ( isset( $_POST['post_type'] ) ? sanitize_key( wp_unslash( $_POST['post_type'] ) ) : '' );
		try {
			$settings = isset( $_POST['from_sync_form'] ) ? $this->resolve_sync_settings_from_request() : null;
			$engine   = new SM_Sync_Engine();
			$res      = $engine->trash_remote_orphan( $entity, $dest_id, $extra_key, $settings );
			if ( empty( $res['success'] ) ) {
				wp_send_json_error( $res );
			}
			wp_send_json_success( $res );
		} catch ( Throwable $e ) {
			wp_send_json_error( array(
				'success' => false,
				'message' => 'خطای داخلی در انتقال رکورد اضافی به زباله‌دان: ' . $e->getMessage(),
			) );
		}
	}

	public function ajax_copy_export_to_inbox() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$job  = isset( $_POST['job'] ) ? sanitize_key( wp_unslash( $_POST['job'] ) ) : '';
		$file = isset( $_POST['file'] ) ? SM_Security::validate_existing_inbox_filename( wp_unslash( $_POST['file'] ) ) : '';
		if ( '' === $job || strpos( $job, 'export_' ) !== 0 || '' === $file ) {
			wp_send_json_error( array( 'message' => esc_html__( 'شناسه یا نام فایل خروجی نامعتبر است.', 'site-mover' ) ), 400 );
		}
		$upload     = wp_upload_dir();
		$basedir    = rtrim( SM_Security::normalize_path( $upload['basedir'] ), '/' );
		$tmp_root   = realpath( $basedir . '/site-mover-tmp' );
		$src_real   = realpath( $basedir . '/site-mover-tmp/' . $job . '/' . $file );
		if ( ! $tmp_root || ! $src_real || strpos( SM_Security::normalize_path( $src_real ), SM_Security::normalize_path( $tmp_root ) . '/' ) !== 0 || ! is_readable( $src_real ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'فایل خروجی یافت نشد.', 'site-mover' ) ), 404 );
		}
		$inbox_dir = $basedir . '/site-mover-inbox';
		SM_Security::protect_directory( $inbox_dir );
		$dst = $inbox_dir . '/' . basename( $file );
		if ( ! @copy( $src_real, $dst ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'کپی فایل به پوشه Inbox ناموفق بود.', 'site-mover' ) ) );
		}
		wp_send_json_success( array(
			'message'  => esc_html__( 'نسخه خروجی با موفقیت به پوشه Inbox کپی شد.', 'site-mover' ),
			'archives' => $this->collect_managed_archives(),
		) );
	}

	public function ajax_list_profiles() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		wp_send_json_success( array( 'profiles' => array_values( SM_Profiles::get_all() ) ) );
	}

	public function ajax_save_profile() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$name               = isset( $_POST['profile_name'] ) ? sanitize_text_field( wp_unslash( $_POST['profile_name'] ) ) : '';
		$enable_custom_meta = ! empty( $_POST['enable_custom_meta'] );
		$read_meta_post     = function ( $field ) use ( $enable_custom_meta ) {
			if ( ! $enable_custom_meta || ! isset( $_POST[ $field ] ) ) {
				return array();
			}
			$raw = wp_unslash( $_POST[ $field ] );
			return is_array( $raw ) ? array_map( 'sanitize_text_field', $raw ) : array( sanitize_text_field( (string) $raw ) );
		};
		$custom_cpt_meta = array();
		if ( $enable_custom_meta && isset( $_POST['custom_cpt_meta'] ) && is_array( $_POST['custom_cpt_meta'] ) ) {
			foreach ( wp_unslash( $_POST['custom_cpt_meta'] ) as $c_slug => $c_keys ) {
				$custom_cpt_meta[ sanitize_key( (string) $c_slug ) ] = array_map( 'sanitize_text_field', (array) $c_keys );
			}
		}
		$cfg  = array(
			'features'              => isset( $_POST['export_features'] ) ? (array) wp_unslash( $_POST['export_features'] ) : array(),
			'allowed_roles'         => isset( $_POST['export_roles'] ) ? (array) wp_unslash( $_POST['export_roles'] ) : array( 'customer' ),
			'selected_cpts'         => isset( $_POST['export_cpts'] ) ? (array) wp_unslash( $_POST['export_cpts'] ) : array(),
			'enable_custom_meta'    => $enable_custom_meta,
			'custom_user_meta'      => $read_meta_post( 'custom_user_meta' ),
			'custom_product_meta'   => $read_meta_post( 'custom_product_meta' ),
			'custom_post_meta'      => $read_meta_post( 'custom_post_meta' ),
			'custom_cpt_meta'       => $custom_cpt_meta,
			'custom_order_meta'     => $read_meta_post( 'custom_order_meta' ),
			'custom_term_meta'      => $read_meta_post( 'custom_term_meta' ),
			'export_label'          => isset( $_POST['export_label'] ) ? sanitize_title( wp_unslash( $_POST['export_label'] ) ) : '',
			'export_published_only' => ! empty( $_POST['export_published_only'] ),
			'export_empty_terms'    => ! empty( $_POST['export_empty_terms'] ),
			'export_date_from'      => isset( $_POST['export_date_from'] ) ? sanitize_text_field( wp_unslash( $_POST['export_date_from'] ) ) : '',
			'export_date_to'        => isset( $_POST['export_date_to'] ) ? sanitize_text_field( wp_unslash( $_POST['export_date_to'] ) ) : '',
			'export_order_statuses' => isset( $_POST['export_order_statuses'] ) ? (array) wp_unslash( $_POST['export_order_statuses'] ) : array(),
			'anonymize_pii'         => ! empty( $_POST['anonymize_pii'] ),
		);
		$res = SM_Profiles::save( $name, $cfg );
		if ( empty( $res['success'] ) ) {
			wp_send_json_error( $res );
		}
		wp_send_json_success( $res );
	}

	public function ajax_delete_profile() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$slug = isset( $_POST['slug'] ) ? sanitize_key( wp_unslash( $_POST['slug'] ) ) : '';
		wp_send_json_success( SM_Profiles::delete( $slug ) );
	}

	public function ajax_save_sync_target() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$allow_local = ! empty( $_POST['allow_local_sync'] );
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && ! is_super_admin() ) {
			$allow_local = false;
		}
		$label = isset( $_POST['target_label'] ) ? sanitize_text_field( wp_unslash( $_POST['target_label'] ) ) : '';
		$res   = SM_Profiles::save_sync_target( $label, array(
			'remote_url'       => isset( $_POST['remote_url'] ) ? wp_unslash( $_POST['remote_url'] ) : '',
			'shared_secret'    => isset( $_POST['shared_secret'] ) ? wp_unslash( $_POST['shared_secret'] ) : '',
			'ssl_verify'       => ! empty( $_POST['ssl_verify'] ),
			'allow_local_sync' => $allow_local,
			'published_only'   => ! empty( $_POST['published_only'] ),
		) );
		if ( empty( $res['success'] ) ) {
			wp_send_json_error( $res );
		}
		if ( isset( $res['target'] ) && is_array( $res['target'] ) ) {
			$res['target']['has_secret'] = ! empty( $res['target']['shared_secret'] );
			unset( $res['target']['shared_secret'] );
		}
		if ( isset( $res['targets'] ) && is_array( $res['targets'] ) ) {
			foreach ( $res['targets'] as $ti => $tv ) {
				if ( is_array( $tv ) ) {
					$res['targets'][ $ti ]['has_secret'] = ! empty( $tv['shared_secret'] );
					unset( $res['targets'][ $ti ]['shared_secret'] );
				}
			}
		}
		wp_send_json_success( $res );
	}

	public function ajax_delete_sync_target() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$id  = isset( $_POST['target_id'] ) ? sanitize_key( wp_unslash( $_POST['target_id'] ) ) : '';
		$res = SM_Profiles::delete_sync_target( $id );
		if ( isset( $res['targets'] ) && is_array( $res['targets'] ) ) {
			foreach ( $res['targets'] as $ti => $tv ) {
				if ( is_array( $tv ) ) {
					$res['targets'][ $ti ]['has_secret'] = ! empty( $tv['shared_secret'] );
					unset( $res['targets'][ $ti ]['shared_secret'] );
				}
			}
		}
		wp_send_json_success( $res );
	}

	public function ajax_activate_sync_target() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$id  = isset( $_POST['target_id'] ) ? sanitize_key( wp_unslash( $_POST['target_id'] ) ) : '';
		$res = SM_Profiles::activate_sync_target( $id );
		if ( empty( $res['success'] ) ) {
			wp_send_json_error( $res );
		}
		wp_send_json_success( $res );
	}

	public function ajax_get_history() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$journals_map = array();
		foreach ( SM_Rollback::list_journals() as $j ) {
			$journals_map[ $j['journal_id'] ] = $j;
		}
		$history = SM_Rollback::get_history( 50 );
		foreach ( $history as $hi => $hrow ) {
			if ( is_array( $hrow ) && isset( $hrow['redirects'] ) ) {
				if ( ! isset( $history[ $hi ]['redirect_count'] ) ) {
					$history[ $hi ]['redirect_count'] = is_array( $hrow['redirects'] ) ? count( $hrow['redirects'] ) : 0;
				}
				unset( $history[ $hi ]['redirects'] );
			}
		}
		wp_send_json_success( array(
			'history'  => $history,
			'journals' => $journals_map,
			'schedule' => SM_Scheduler::get_schedule_settings(),
		) );
	}

	public function ajax_clear_history() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		SM_Rollback::clear_history();
		wp_send_json_success( array( 'message' => esc_html__( 'تاریخچه مهاجرت‌ها پاک شد.', 'site-mover' ) ) );
	}

	public function ajax_execute_rollback() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$jid     = isset( $_POST['journal_id'] ) ? sanitize_key( wp_unslash( $_POST['journal_id'] ) ) : '';
		$dry_run = ! empty( $_POST['dry_run'] );
		$res     = SM_Rollback::execute_rollback( $jid, $dry_run );
		if ( empty( $res['success'] ) ) {
			wp_send_json_error( $res );
		}
		wp_send_json_success( $res );
	}

	public function ajax_download_redirects() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$format = isset( $_POST['format'] ) ? sanitize_key( wp_unslash( $_POST['format'] ) ) : 'redirection_json';
		$rules  = array();
		if ( ! empty( $_POST['run_id'] ) ) {
			$run_id = sanitize_key( wp_unslash( $_POST['run_id'] ) );
			foreach ( SM_Rollback::get_history( 50 ) as $h ) {
				if ( isset( $h['id'] ) && $h['id'] === $run_id && ! empty( $h['redirects'] ) ) {
					$rules = (array) $h['redirects'];
					break;
				}
			}
		} elseif ( ! empty( $_POST['redirects_json'] ) ) {
			$dec = json_decode( (string) wp_unslash( $_POST['redirects_json'] ), true );
			if ( is_array( $dec ) ) {
				$rules = $dec;
			}
		}
		if ( empty( $rules ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'هیچ قانون ریدایرکت ۳۰۱ ثبت نشده است.', 'site-mover' ) ) );
		}
		$rmap = new SM_Redirects();
		$rmap->load_rules( $rules );
		$exp = $rmap->export_format( $format );
		wp_send_json_success( array(
			'filename' => 'site-mover-redirects-' . gmdate( 'Ymd-His' ) . '.' . $exp['ext'],
			'mime'     => $exp['mime'],
			'content'  => $exp['content'],
			'count'    => $rmap->count(),
		) );
	}

	public function ajax_build_html_report() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$raw = isset( $_POST['report_json'] ) ? (string) wp_unslash( $_POST['report_json'] ) : '';
		$dec = json_decode( $raw, true );
		if ( ! is_array( $dec ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'داده گزارش ممیزی معتبر نیست.', 'site-mover' ) ) );
		}
		wp_send_json_success( array(
			'filename' => 'site-mover-audit-certificate-' . gmdate( 'Ymd-His' ) . '.html',
			'html'     => SM_Report_Builder::build_printable_html( $dec ),
		) );
	}

	public function ajax_save_schedule_settings() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$saved = SM_Scheduler::save_schedule_settings( array(
			'enabled'          => ! empty( $_POST['sched_enabled'] ),
			'recurrence'       => isset( $_POST['sched_recurrence'] ) ? sanitize_key( wp_unslash( $_POST['sched_recurrence'] ) ) : 'daily',
			'retention_count'  => isset( $_POST['sched_retention'] ) ? (int) $_POST['sched_retention'] : 5,
			'profile_slug'     => isset( $_POST['sched_profile'] ) ? sanitize_key( wp_unslash( $_POST['sched_profile'] ) ) : '',
			'published_only'   => ! empty( $_POST['sched_published_only'] ),
			'auto_retry_sync'  => ! empty( $_POST['sched_auto_retry_sync'] ),
			'max_sync_retries' => isset( $_POST['sched_max_retries'] ) ? (int) $_POST['sched_max_retries'] : 5,
		) );
		wp_send_json_success( array(
			'message'  => esc_html__( 'تنظیمات زمان‌بندی WP-Cron با موفقیت ذخیره شد.', 'site-mover' ),
			'schedule' => $saved,
		) );
	}

	public function ajax_run_scheduled_export_now() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$res = SM_Scheduler::run_scheduled_export();
		if ( empty( $res['success'] ) ) {
			wp_send_json_error( array( 'message' => isset( $res['error'] ) ? $res['error'] : 'اجرای بکاپ زمان‌بندی‌شده ناموفق بود.' ) );
		}
		wp_send_json_success( array(
			'message'  => sprintf( 'بکاپ زمان‌بندی‌شده با موفقیت ایجاد شد: %s', isset( $res['zip_filename'] ) ? $res['zip_filename'] : '' ),
			'schedule' => SM_Scheduler::get_schedule_settings(),
		) );
	}

	public function ajax_save_notification_settings() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$allow_local_wh = ! empty( $_POST['allow_local_webhook'] );
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && ! is_super_admin() ) {
			$allow_local_wh = false;
		}
		$saved = SM_Scheduler::save_notification_settings( array(
			'email_enabled'       => ! empty( $_POST['email_enabled'] ),
			'email_to'            => isset( $_POST['email_to'] ) ? wp_unslash( $_POST['email_to'] ) : '',
			'webhook_enabled'     => ! empty( $_POST['webhook_enabled'] ),
			'webhook_url'         => isset( $_POST['webhook_url'] ) ? wp_unslash( $_POST['webhook_url'] ) : '',
			'allow_local_webhook' => $allow_local_wh,
			'on_export'           => ! empty( $_POST['on_export'] ),
			'on_import'           => ! empty( $_POST['on_import'] ),
			'on_sync_error'       => ! empty( $_POST['on_sync_error'] ),
		) );
		wp_send_json_success( array(
			'message'       => esc_html__( 'تنظیمات اعلان‌ها با موفقیت ذخیره شد.', 'site-mover' ),
			'notifications' => $saved,
		) );
	}

	public function ajax_test_notification() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$override_cfg = null;
		if ( isset( $_POST['email_to'] ) || isset( $_POST['webhook_url'] ) ) {
			$allow_local_wh = ! empty( $_POST['allow_local_webhook'] );
			if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && ! is_super_admin() ) {
				$allow_local_wh = false;
			}
			$override_cfg = array(
				'email_enabled'       => ! empty( $_POST['email_enabled'] ),
				'email_to'            => isset( $_POST['email_to'] ) ? sanitize_email( (string) wp_unslash( $_POST['email_to'] ) ) : '',
				'webhook_enabled'     => ! empty( $_POST['webhook_enabled'] ),
				'webhook_url'         => isset( $_POST['webhook_url'] ) ? esc_url_raw( trim( (string) wp_unslash( $_POST['webhook_url'] ) ) ) : '',
				'allow_local_webhook' => $allow_local_wh,
				'on_export'           => ! empty( $_POST['on_export'] ),
				'on_import'           => ! empty( $_POST['on_import'] ),
				'on_sync_error'       => ! empty( $_POST['on_sync_error'] ),
			);
		}
		$res = SM_Scheduler::send_notification(
			'test',
			'اعلان آزمایشی Site Mover v' . SM_VERSION,
			'اتصال ایمیل و/یا وب‌هوک با موفقیت برقرار و آزمایش شد.',
			array( 'test' => true ),
			true,
			$override_cfg
		);
		if ( empty( $res['email'] ) && empty( $res['webhook'] ) ) {
			$err = ! empty( $res['errors'] ) ? implode( ' | ', $res['errors'] ) : 'هیچ کانال اعلانی (ایمیل یا وب‌هوک) فعال یا معتبر نیست.';
			wp_send_json_error( array( 'message' => $err ) );
		}
		$parts = array();
		if ( ! empty( $res['email'] ) ) {
			$parts[] = 'ایمیل';
		}
		if ( ! empty( $res['webhook'] ) ) {
			$parts[] = 'وب‌هوک';
		}
		wp_send_json_success( array( 'message' => 'اعلان آزمایشی با موفقیت ارسال شد (' . implode( ' و ', $parts ) . ').' ) );
	}

	public function ajax_get_send_targets() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		wp_send_json_success( array( 'targets' => SM_Backup_Transfer::get_ui_target_options() ) );
	}

	public function ajax_ping_send_target() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز.', 'site-mover' ) ), 403 );
		}
		$target_ref = isset( $_POST['target_ref'] ) ? sanitize_text_field( wp_unslash( $_POST['target_ref'] ) ) : 'custom';
		$resolved   = SM_Backup_Transfer::resolve_destination_settings( $target_ref, array(
			'remote_url'       => isset( $_POST['remote_url'] ) ? wp_unslash( $_POST['remote_url'] ) : '',
			'shared_secret'    => isset( $_POST['shared_secret'] ) ? wp_unslash( $_POST['shared_secret'] ) : '',
			'ssl_verify'       => ! empty( $_POST['ssl_verify'] ),
			'allow_local_sync' => ! empty( $_POST['allow_local_sync'] ),
		) );
		if ( empty( $resolved['success'] ) ) {
			wp_send_json_error( $resolved );
		}
		try {
			$engine = new SM_Sync_Engine();
			$res    = $engine->send_signed_request(
				'/ping',
				array( 'ping' => true, 'from' => site_url() ),
				$resolved['settings'],
				'ping',
				$resolved['settings']['remote_url']
			);
			if ( empty( $res['success'] ) ) {
				wp_send_json_error( $res );
			}
			wp_send_json_success( $res );
		} catch ( Throwable $e ) {
			wp_send_json_error( array( 'message' => 'خطا در تست اتصال: ' . $e->getMessage() ) );
		}
	}

	public function ajax_send_backup_step() {
		if ( ! SM_Security::verify_admin_request( 'sm_admin_nonce', 'nonce', true ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی غیرمجاز یا نشست نامعتبر است.', 'site-mover' ) ), 403 );
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 );
		}

		$phase      = isset( $_POST['phase'] ) ? sanitize_key( wp_unslash( $_POST['phase'] ) ) : 'init';
		$session_id = isset( $_POST['session_id'] ) ? sanitize_key( wp_unslash( $_POST['session_id'] ) ) : '';
		$cur_uid    = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;

		if ( 'init' === $phase ) {
			$scope    = isset( $_POST['scope'] ) ? sanitize_key( wp_unslash( $_POST['scope'] ) ) : 'export';
			$job      = isset( $_POST['job'] ) ? sanitize_key( wp_unslash( $_POST['job'] ) ) : '';
			$raw_file = isset( $_POST['file'] ) ? (string) wp_unslash( $_POST['file'] ) : '';
			$src      = SM_Backup_Transfer::resolve_source_archive_path( $scope, $job, $raw_file );
			if ( empty( $src['success'] ) ) {
				wp_send_json_error( $src, 404 );
			}

			$target_ref = isset( $_POST['target_ref'] ) ? sanitize_text_field( wp_unslash( $_POST['target_ref'] ) ) : 'custom';
			$resolved   = SM_Backup_Transfer::resolve_destination_settings( $target_ref, array(
				'remote_url'       => isset( $_POST['remote_url'] ) ? wp_unslash( $_POST['remote_url'] ) : '',
				'shared_secret'    => isset( $_POST['shared_secret'] ) ? wp_unslash( $_POST['shared_secret'] ) : '',
				'ssl_verify'       => ! empty( $_POST['ssl_verify'] ),
				'allow_local_sync' => ! empty( $_POST['allow_local_sync'] ),
			) );
			if ( empty( $resolved['success'] ) ) {
				wp_send_json_error( $resolved, 400 );
			}

			$chunk_bytes = isset( $_POST['chunk_size'] ) ? (int) $_POST['chunk_size'] : SM_Backup_Transfer::DEFAULT_CHUNK_BYTES;
			try {
				$init = SM_Backup_Transfer::start_remote_transfer( $src['path'], $resolved['settings'], $chunk_bytes, $src['filename'] );
			} catch ( Throwable $e ) {
				wp_send_json_error( array( 'message' => 'خطا در شروع ارسال بکاپ: ' . $e->getMessage() ) );
			}
			if ( empty( $init['success'] ) ) {
				wp_send_json_error( $init );
			}

			$new_sid = 's_' . SM_Crypto::secure_random_hex( 12 );
			SM_Backup_Transfer::save_session( $new_sid, array(
				'user_id'            => $cur_uid,
				'zip_path'           => $src['path'],
				'filename'           => $init['filename'],
				'file_size'          => (int) $init['file_size'],
				'file_sha256'        => (string) $init['file_sha256'],
				'chunk_size'         => (int) $init['chunk_size'],
				'total_chunks'       => (int) $init['total_chunks'],
				'remote_transfer_id' => (string) $init['transfer_id'],
				'dest_settings'      => $resolved['settings'],
				'started_at'         => microtime( true ),
			) );

			wp_send_json_success( array(
				'session_id'   => $new_sid,
				'filename'     => $init['filename'],
				'file_size'    => (int) $init['file_size'],
				'chunk_size'   => (int) $init['chunk_size'],
				'total_chunks' => (int) $init['total_chunks'],
				'destination'  => $init['destination'],
				'progress'     => 3,
				'message'      => $init['message'],
			) );
		}

		if ( '' === $session_id ) {
			wp_send_json_error( array( 'message' => esc_html__( 'شناسه نشست ارسال نامعتبر است.', 'site-mover' ) ), 400 );
		}
		$session = SM_Backup_Transfer::load_session( $session_id );
		if ( ! is_array( $session ) ) {
			wp_send_json_error( array( 'message' => esc_html__( 'نشست ارسال یافت نشد یا منقضی شده است.', 'site-mover' ) ), 404 );
		}
		if ( $cur_uid > 0 && isset( $session['user_id'] ) && (int) $session['user_id'] !== $cur_uid ) {
			wp_send_json_error( array( 'message' => esc_html__( 'دسترسی به این نشست ارسال مجاز نیست.', 'site-mover' ) ), 403 );
		}

		if ( 'chunk' === $phase ) {
			$chunk_index = isset( $_POST['chunk_index'] ) ? (int) $_POST['chunk_index'] : -1;
			try {
				$res = SM_Backup_Transfer::send_remote_chunk(
					$session['zip_path'],
					$session['remote_transfer_id'],
					$chunk_index,
					(int) $session['chunk_size'],
					(int) $session['total_chunks'],
					(int) $session['file_size'],
					$session['dest_settings']
				);
			} catch ( Throwable $e ) {
				wp_send_json_error( array( 'message' => 'خطا در ارسال قطعه: ' . $e->getMessage() ) );
			}
			if ( empty( $res['success'] ) ) {
				wp_send_json_error( $res );
			}
			wp_send_json_success( $res );
		}

		if ( 'finalize' === $phase ) {
			$dur = ! empty( $session['started_at'] ) ? ( microtime( true ) - (float) $session['started_at'] ) : 0;
			try {
				$res = SM_Backup_Transfer::finalize_remote_transfer(
					$session['remote_transfer_id'],
					$session['filename'],
					(int) $session['file_size'],
					$session['dest_settings'],
					$dur
				);
			} catch ( Throwable $e ) {
				$res = array( 'success' => false, 'message' => 'خطا در نهایی‌سازی ارسال بکاپ: ' . $e->getMessage() );
			}
			if ( empty( $res['success'] ) ) {
				SM_Backup_Transfer::abort_remote_transfer( $session['remote_transfer_id'], $session['dest_settings'] );
				SM_Backup_Transfer::delete_session( $session_id );
				wp_send_json_error( $res );
			}
			SM_Backup_Transfer::delete_session( $session_id );
			wp_send_json_success( $res );
		}

		if ( 'abort' === $phase ) {
			SM_Backup_Transfer::abort_remote_transfer( $session['remote_transfer_id'], $session['dest_settings'] );
			SM_Backup_Transfer::delete_session( $session_id );
			SM_Sync_Engine::record_log( 'push', 'backup', (string) $session['filename'], 'skipped', 'ارسال بکاپ توسط مدیر لغو شد.' );
			wp_send_json_success( array( 'message' => esc_html__( 'ارسال بکاپ لغو و فایل موقت در سایت مقصد پاک‌سازی شد.', 'site-mover' ) ) );
		}

		wp_send_json_error( array( 'message' => esc_html__( 'مرحله ارسال نامعتبر است.', 'site-mover' ) ), 400 );
	}
}
