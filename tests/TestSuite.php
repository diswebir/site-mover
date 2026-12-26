<?php
/**
 * Complete 29-Test TDD Suite covering Core Features (F-01..F-09) and Pro Features (P-01..P-20).
 * Written BEFORE plugin implementation to enforce every Goal and Acceptance Criterion.
 */

class SM_TDD_TestSuite {

	private $results = array();

	private function assertTrue( $cond, $msg ) {
		if ( ! $cond ) {
			throw new RuntimeException( 'Assertion failed: ' . $msg );
		}
	}

	private function assertFalse( $cond, $msg ) {
		if ( $cond ) {
			throw new RuntimeException( 'Assertion failed (expected false): ' . $msg );
		}
	}

	private function assertEquals( $expected, $actual, $msg ) {
		if ( $expected !== $actual ) {
			throw new RuntimeException( sprintf( '%s (expected %s, got %s)', $msg, var_export( $expected, true ), var_export( $actual, true ) ) );
		}
	}

	public function run_all() {
		$methods = array_filter( get_class_methods( $this ), function ( $m ) {
			return strpos( $m, 'test_' ) === 0;
		} );
		foreach ( $methods as $method ) {
			SM_Mock_State::reset();
			try {
				$this->$method();
				$this->results[ $method ] = array( 'status' => 'PASS', 'error' => '' );
			} catch ( Throwable $e ) {
				$this->results[ $method ] = array( 'status' => 'FAIL', 'error' => $e->getMessage() );
			}
		}
		return $this->results;
	}

	// --- CORE FEATURES (F-01 to F-09) ---

	public function test_f01_role_guard_export_and_import() {
		$admin    = new WP_User( array( 'ID' => 1, 'user_login' => 'boss', 'user_email' => 'admin@shop.test', 'roles' => array( 'administrator' ) ) );
		$dual     = new WP_User( array( 'ID' => 2, 'user_login' => 'dual', 'user_email' => 'dual@shop.test', 'roles' => array( 'customer', 'administrator' ) ) );
		$customer = new WP_User( array( 'ID' => 3, 'user_login' => 'ali', 'user_email' => 'ali@shop.test', 'roles' => array( 'customer' ) ) );

		$allowed = SM_Security::sanitize_allowed_roles( array( 'customer', 'administrator' ), false );
		$this->assertEquals( array( 'customer' ), $allowed, 'Administrator must be blocked unless explicitly unlocked' );
		$this->assertFalse( SM_Security::is_user_eligible_for_migration( $admin, $allowed ), 'Admin must never pass customer filter' );
		$this->assertFalse( SM_Security::is_user_eligible_for_migration( $dual, $allowed ), 'Multi-role user containing administrator must be rejected' );
		$this->assertTrue( SM_Security::is_user_eligible_for_migration( $customer, $allowed ), 'Pure customer must pass role guard' );
	}

	public function test_f02_orders_and_purchase_stats() {
		$exporter = new SM_Exporter();
		$summary  = $exporter->compute_customer_purchase_summary( array(
			array( 'customer_id' => 10, 'status' => 'completed', 'total' => '250000' ),
			array( 'customer_id' => 10, 'status' => 'processing', 'total' => '150000' ),
			array( 'customer_id' => 10, 'status' => 'cancelled', 'total' => '90000' ),
		) );
		$this->assertEquals( 2, $summary[10]['paid_order_count'], 'Paid order count must include completed & processing only' );
		$this->assertEquals( 3, $summary[10]['total_order_count'], 'Total order count must track all orders' );
		$this->assertEquals( 400000.0, (float) $summary[10]['total_spent'], 'Total spent must sum valid paid orders accurately' );
	}

	public function test_f03_products_variations_and_taxonomies() {
		$meta = SM_Meta_Filter::filter_product_meta( array(
			'_sku'            => array( 'SKU-900' ),
			'_regular_price'  => array( '500000' ),
			'_sale_price'     => array( '450000' ),
			'_stock'          => array( '12' ),
			'_elementor_data' => array( '[{"id":"junk"}]' ),
			'_wpb_vc_js_status' => array( 'true' ),
		) );
		$this->assertEquals( 'SKU-900', $meta['_sku'], 'SKU must be preserved' );
		$this->assertFalse( isset( $meta['_elementor_data'] ), 'Elementor bloat must be stripped' );
		$this->assertFalse( isset( $meta['_wpb_vc_js_status'] ), 'WPBakery bloat must be stripped' );
	}

	public function test_f04_articles_and_categories() {
		$importer = new SM_Importer();
		$author   = $importer->resolve_safe_author_id( 999, new SM_ID_Mapper(), 1 );
		$this->assertEquals( 1, $author, 'Unmapped article author must safely fallback to destination default author' );
	}

	public function test_f05_original_only_media_filter() {
		$base = SM_Mock_State::$upload_basedir . '/2026/05';
		wp_mkdir_p( $base );
		$orig   = $base . '/shoe.jpg';
		$orig = SM_Security::normalize_path( $orig );
		$scaled = $base . '/shoe-scaled.jpg';
		$thumb  = $base . '/shoe-300x300.jpg';
		file_put_contents( $orig, 'ORIGINAL_IMAGE_BYTES' );
		file_put_contents( $scaled, 'SCALED_BYTES' );
		file_put_contents( $thumb, 'THUMB_BYTES' );

		SM_Mock_State::$attachments[55]     = $scaled;
		SM_Mock_State::$attachment_meta[55] = array(
			'file'           => '2026/05/shoe-scaled.jpg',
			'original_image' => 'shoe.jpg',
			'sizes'          => array(
				'medium' => array( 'file' => 'shoe-300x300.jpg' ),
			),
		);

		$filter = new SM_Media_Filter();
		$this->assertTrue( $filter->is_cropped_or_intermediate_filename( 'shoe-300x300.jpg' ), 'Dimension suffix must be detected as cropped' );
		$this->assertTrue( $filter->is_cropped_or_intermediate_filename( 'shoe-150x150.png' ), 'Thumbnail suffix must be detected as cropped' );
		$this->assertTrue( $filter->is_cropped_or_intermediate_filename( 'shoe-scaled.jpg' ), 'WP -scaled file must be detected as intermediate' );
		$this->assertFalse( $filter->is_cropped_or_intermediate_filename( 'shoe.jpg' ), 'Original filename must pass' );
		$this->assertEquals( $orig, $filter->resolve_original_attachment_file( 55 ), 'Must resolve true original file, never -scaled or thumbnail' );
	}

	public function test_f06_zip_packaging_and_clean_db_import() {
		$this->assertTrue( class_exists( 'SM_Exporter' ) && class_exists( 'SM_Importer' ), 'Exporter and Importer classes must exist' );
		$plugin_dir = dirname( __DIR__ ) . '/includes';
		$php_files = glob( $plugin_dir . '/*.php' );
		foreach ( is_array( $php_files ) ? $php_files : array() as $file ) {
			$code = file_get_contents( $file );
			$this->assertFalse( (bool) preg_match( '/\b(DROP\s+TABLE|TRUNCATE\s+TABLE|ALTER\s+TABLE)\b/i', $code ), 'No destructive DDL allowed in ' . basename( $file ) );
		}
	}

	public function test_f07_post_export_audit_and_user_check() {
		$verifier = new SM_Verifier();
		$report   = $verifier->verify_export_bundle(
			array( 'expected_users' => 2, 'expected_products' => 1, 'expected_posts' => 1, 'expected_orders' => 1 ),
			array(
				'users'    => array(
					array( 'old_id' => 1, 'user_email' => 'a@test.com', 'roles' => array( 'customer' ) ),
					array( 'old_id' => 2, 'user_email' => 'b@test.com', 'roles' => array( 'customer' ) ),
				),
				'products' => array( array( 'old_id' => 10 ) ),
				'posts'    => array( array( 'old_id' => 20 ) ),
				'orders'   => array( array( 'old_id' => 30 ) ),
			),
			array( 'customer' )
		);
		$this->assertEquals( 'PASSED', $report['status'], 'Clean matching export must pass verification' );
		$this->assertEquals( 0, count( $report['errors'] ), 'Zero errors expected on valid export' );
	}

	public function test_f08_post_import_audit_and_user_check() {
		$u1 = wp_insert_user( array( 'user_login' => 'u1', 'user_email' => 'u1@test.com', 'role' => 'customer' ) );
		$verifier = new SM_Verifier();
		$report   = $verifier->verify_imported_users(
			array( array( 'old_id' => 5, 'user_email' => 'u1@test.com', 'roles' => array( 'customer' ) ) ),
			array( 'customer' )
		);
		$this->assertEquals( 'PASSED', $report['status'], 'Imported customer must pass post-import verification' );
		$this->assertEquals( 1, $report['verified_count'], 'Verified user count must equal 1' );
	}

	public function test_f09_admin_panel_rtl_and_local_vazirmatn() {
		$css = file_get_contents( dirname( __DIR__ ) . '/assets/css/admin.css' );
		$this->assertTrue( strpos( $css, '@font-face' ) !== false, 'admin.css must declare local @font-face' );
		$this->assertTrue( strpos( $css, 'Vazirmatn' ) !== false, 'admin.css must use Vazirmatn font family' );
		$this->assertTrue( strpos( $css, '../fonts/vazirmatn/' ) !== false, 'Vazirmatn must point to local plugin assets folder' );
		$this->assertFalse( strpos( $css, 'fonts.googleapis.com' ) !== false, 'Must NOT load Vazirmatn from external CDN' );
	}

	// --- PRO FEATURES (P-01 to P-20) ---

	public function test_p01_meta_whitelist_bloat_filter() {
		$clean = SM_Meta_Filter::filter_user_meta( array(
			'billing_phone'     => array( '09120000000' ),
			'billing_city'      => array( 'Tehran' ),
			'session_tokens'    => array( 'serialized_junk' ),
			'wp_dashboard_quick_press_last_post_id' => array( '12' ),
		) );
		$this->assertTrue( isset( $clean['billing_phone'] ), 'Billing phone must be kept' );
		$this->assertFalse( isset( $clean['session_tokens'] ), 'Session tokens must be stripped' );
	}

	public function test_p02_hashed_password_preservation() {
		global $wpdb;
		$uid = wp_insert_user( array( 'user_login' => 'p02', 'user_email' => 'p02@test.com', 'role' => 'customer' ) );
		$hash = '$P$B9xExampleWordPressPasswordHash123456';
		$importer = new SM_Importer();
		$importer->restore_hashed_password( $uid, $hash );
		$this->assertEquals( $hash, SM_Mock_State::$users[ $uid ]->user_pass, 'Exact hashed password must be preserved' );
	}

	public function test_p03_id_mapping_registry() {
		$mapper = new SM_ID_Mapper();
		$mapper->set( 'user', 42, 1042 );
		$mapper->set( 'product', 7, 1007 );
		$this->assertEquals( 1042, $mapper->get( 'user', 42 ), 'User ID mapping must resolve' );
		$this->assertEquals( 1007, $mapper->get( 'product', 7 ), 'Product ID mapping must resolve' );
		$this->assertEquals( 0, $mapper->get( 'product', 9999 ), 'Missing ID must return 0 safely' );
	}

	public function test_p04_content_url_remapper() {
		$remapper = new SM_URL_Remapper( 'https://oldshop.example.com', 'https://newshop.example.com' );
		$remapper->register_media_url(
			'https://oldshop.example.com/wp-content/uploads/2025/01/hero-300x300.jpg',
			'https://newshop.example.com/wp-content/uploads/2026/12/hero.jpg'
		);
		$html = '<p><img src="https://oldshop.example.com/wp-content/uploads/2025/01/hero-300x300.jpg" /><a href="https://oldshop.example.com/product/abc">Link</a></p>';
		$out  = $remapper->remap_content( $html );
		$this->assertTrue( strpos( $out, 'https://newshop.example.com/wp-content/uploads/2026/12/hero.jpg' ) !== false, 'Media URL must remap to new original URL' );
		$this->assertTrue( strpos( $out, 'https://newshop.example.com/product/abc' ) !== false, 'Internal domain links must remap' );
	}

	public function test_p05_slug_and_hierarchy_preservation() {
		$sorted = SM_Importer::sort_terms_hierarchically( array(
			array( 'old_id' => 20, 'parent' => 10, 'slug' => 'running-shoes' ),
			array( 'old_id' => 10, 'parent' => 0, 'slug' => 'shoes' ),
			array( 'old_id' => 30, 'parent' => 20, 'slug' => 'trail-running' ),
		) );
		$this->assertEquals( array( 10, 20, 30 ), array_column( $sorted, 'old_id' ), 'Parent terms must be imported before child terms' );
	}

	public function test_p06_idempotency_duplicate_prevention() {
		$existing_id = wp_insert_user( array( 'user_login' => 'sara', 'user_email' => 'sara@test.com', 'role' => 'customer' ) );
		$importer    = new SM_Importer();
		$result      = $importer->import_single_user(
			array( 'old_id' => 88, 'user_login' => 'sara', 'user_email' => 'sara@test.com', 'roles' => array( 'customer' ) ),
			array( 'customer' ),
			false
		);
		$this->assertEquals( $existing_id, $result['new_id'], 'Existing email must reuse user ID instead of duplicating' );
		$this->assertEquals( 'skipped_duplicate', $result['action'], 'Action must report skipped_duplicate' );
	}

	public function test_p07_chunked_batch_processing() {
		$chunks = SM_Exporter::slice_batch( range( 1, 125 ), 0, 50 );
		$this->assertEquals( 50, count( $chunks['items'] ), 'Batch 0 must return 50 items' );
		$this->assertEquals( 50, $chunks['next_offset'], 'Next offset must be 50' );
		$this->assertFalse( $chunks['done'], 'Batch 0 must not be done' );
		$last = SM_Exporter::slice_batch( range( 1, 125 ), 100, 50 );
		$this->assertEquals( 25, count( $last['items'] ), 'Final batch must return remaining 25 items' );
		$this->assertTrue( $last['done'], 'Final batch must mark done=true' );
	}

	public function test_p08_dry_run_simulation_mode() {
		$before   = count( SM_Mock_State::$users );
		$importer = new SM_Importer();
		$result   = $importer->import_single_user(
			array( 'old_id' => 77, 'user_login' => 'dryuser', 'user_email' => 'dry@test.com', 'roles' => array( 'customer' ) ),
			array( 'customer' ),
			true
		);
		$this->assertEquals( 'dry_run_create', $result['action'], 'Dry-run must simulate creation' );
		$this->assertEquals( $before, count( SM_Mock_State::$users ), 'Dry-run must NOT mutate database' );
	}

	public function test_p09_sha256_checksum_verification() {
		$tmp = tempnam( sys_get_temp_dir(), 'sm_hash_' );
		file_put_contents( $tmp, '{"ok":true}' );
		$hash = SM_Security::file_sha256( $tmp );
		$this->assertTrue( SM_Security::verify_file_sha256( $tmp, $hash ), 'Matching SHA-256 must verify true' );
		$this->assertFalse( SM_Security::verify_file_sha256( $tmp, str_repeat( '0', 64 ) ), 'Tampered SHA-256 must fail' );
		unlink( $tmp );
	}

	public function test_p10_zip_slip_and_extension_guard() {
		$this->assertFalse( SM_Security::is_safe_zip_entry_path( '../../wp-config.php' ), 'Path traversal must be blocked' );
		$this->assertFalse( SM_Security::is_safe_zip_entry_path( '/etc/passwd' ), 'Absolute path must be blocked' );
		$this->assertFalse( SM_Security::is_safe_zip_entry_path( 'media/shell.php' ), 'Executable PHP inside ZIP must be blocked' );
		$this->assertTrue( SM_Security::is_safe_zip_entry_path( 'media/2026/05/photo.jpg' ), 'Valid media path must be allowed' );
		$this->assertTrue( SM_Security::is_safe_zip_entry_path( 'data/users.json' ), 'Valid JSON data path must be allowed' );
	}

	public function test_p11_woocommerce_stats_and_term_counts() {
		$this->assertTrue( method_exists( 'SM_Importer', 'recalculate_woocommerce_stats' ), 'WooCommerce stats recalculation method must exist' );
	}

	public function test_p12_timestamps_preservation() {
		$importer = new SM_Importer();
		$res      = $importer->import_single_user(
			array(
				'old_id'          => 15,
				'user_login'      => 'dated_user',
				'user_email'      => 'dated@test.com',
				'user_registered' => '2022-08-14 13:45:00',
				'roles'           => array( 'customer' ),
			),
			array( 'customer' ),
			false
		);
		$this->assertEquals( '2022-08-14 13:45:00', SM_Mock_State::$users[ $res['new_id'] ]->user_registered, 'Original registration timestamp must be preserved' );
	}

	public function test_p13_product_reviews_and_ratings() {
		$this->assertTrue( method_exists( 'SM_Exporter', 'export_reviews' ), 'Review exporter must exist' );
		$this->assertTrue( method_exists( 'SM_Importer', 'import_reviews' ), 'Review importer must exist' );
	}

	public function test_p14_seo_meta_bridge() {
		$seo = SM_Meta_Filter::filter_seo_meta( array(
			'_yoast_wpseo_title'    => array( 'بهترین کفش ورزشی' ),
			'rank_math_description' => array( 'خرید آنلاین کفش با ضمانت' ),
			'_random_plugin_junk'   => array( 'ignore_me' ),
		), true );
		$this->assertEquals( 'بهترین کفش ورزشی', $seo['_yoast_wpseo_title'], 'Yoast title must be preserved when SEO bridge enabled' );
		$this->assertEquals( 'خرید آنلاین کفش با ضمانت', $seo['rank_math_description'], 'Rank Math description must be preserved' );
		$this->assertFalse( isset( $seo['_random_plugin_junk'] ), 'Non-SEO junk must be excluded' );
	}

	public function test_p15_active_coupons_migration() {
		$this->assertTrue( method_exists( 'SM_Exporter', 'export_coupons' ), 'Coupon exporter must exist' );
		$this->assertTrue( method_exists( 'SM_Importer', 'import_coupons' ), 'Coupon importer must exist' );
	}

	public function test_p16_wordpress_security_hardening() {
		SM_Mock_State::$current_user_cap = false;
		$this->assertFalse( SM_Security::verify_admin_request( 'sm_nonce' ), 'Unauthorized user must be rejected' );
		SM_Mock_State::$current_user_cap = true;
		SM_Mock_State::$nonce_valid      = false;
		$this->assertFalse( SM_Security::verify_admin_request( 'sm_nonce' ), 'Invalid nonce must be rejected' );
		SM_Mock_State::$nonce_valid      = true;
		$this->assertTrue( SM_Security::verify_admin_request( 'sm_nonce' ), 'Valid admin + nonce must succeed' );
	}

	public function test_p17_structured_audit_logger() {
		$logger = new SM_Logger();
		$logger->info( 'Export started', array( 'count' => 10 ) );
		$logger->warning( 'Skipped admin user', array( 'user_id' => 1 ) );
		$entries = $logger->get_entries();
		$this->assertEquals( 2, count( $entries ), 'Logger must store structured entries' );
		$this->assertEquals( 'WARNING', $entries[1]['level'], 'Log level must match' );
	}

	public function test_p18_environment_health_check() {
		$checks = SM_Health_Check::run();
		$this->assertTrue( isset( $checks['php_version'] ), 'Health check must include PHP version' );
		$this->assertTrue( isset( $checks['zip_archive'] ), 'Health check must include ZipArchive extension' );
		$this->assertTrue( isset( $checks['upload_writable'] ), 'Health check must include upload writability' );
	}

	public function test_p19_temp_workspace_security_cleanup() {
		$dir = SM_Security::prepare_protected_workspace( 'test_run' );
		$this->assertTrue( file_exists( $dir . '/.htaccess' ), 'Protected workspace must contain .htaccess' );
		$this->assertTrue( file_exists( $dir . '/index.php' ), 'Protected workspace must contain index.php' );
		SM_Security::cleanup_directory( $dir );
		$this->assertFalse( is_dir( $dir ), 'Cleanup must remove temporary workspace completely' );
	}

	public function test_p20_media_attachment_registration() {
		$file = SM_Mock_State::$upload_basedir . '/clean-original.jpg';
		file_put_contents( $file, 'IMG' );
		$importer = new SM_Importer();
		$att_id   = $importer->register_media_attachment( $file, 'Clean Original' );
		$this->assertTrue( $att_id > 0, 'Attachment must be registered in WP media library' );
		$meta = wp_get_attachment_metadata( $att_id );
		$this->assertTrue( ! empty( $meta['regenerated'] ), 'Thumbnail metadata generation must be triggered for new theme sizes' );
	}

	// --- v6.5.0 HARDENING & REGRESSION TESTS (R-01 to R-09) ---

	public function test_r01_safe_unserialize_primitives_and_object_rejection() {
		$this->assertEquals( false, SM_Security::safe_unserialize( 'b:0;' ), 'Serialized boolean false must unserialize to false' );
		$this->assertEquals( true, SM_Security::safe_unserialize( 'b:1;' ), 'Serialized boolean true must unserialize to true' );
		$this->assertEquals( 42, SM_Security::safe_unserialize( 'i:42;' ), 'Serialized integer must unserialize cleanly' );
		$this->assertEquals( 3.14, SM_Security::safe_unserialize( 'd:3.14;' ), 'Serialized float must unserialize cleanly' );
		$this->assertEquals( array( 'k' => 'v' ), SM_Security::safe_unserialize( 'a:1:{s:1:"k";s:1:"v";}' ), 'Serialized array must unserialize cleanly' );
		$obj_payload = 'O:8:"stdClass":0:{}';
		$this->assertEquals( $obj_payload, SM_Security::safe_unserialize( $obj_payload ), 'Serialized PHP objects must NEVER be instantiated' );
	}

	public function test_r02_meta_filter_preserves_nested_arrays_and_blocks_dynamic_caps() {
		$order_meta = SM_Meta_Filter::filter_order_meta( array(
			'_wc_shipment_tracking_items' => array( array( 'tracking_number' => 'TRK-123' ) ),
			'_tracking_number'            => array( 'TRK-999' ),
			'ese_capabilities'            => array( array( 'administrator' => true ) ),
			'wp_2_user_level'             => array( '10' ),
		) );
		$this->assertEquals(
			array( array( 'tracking_number' => 'TRK-123' ) ),
			$order_meta['_wc_shipment_tracking_items'],
			'Single-element nested tracking array must NOT be unwrapped'
		);
		$this->assertEquals( 'TRK-999', $order_meta['_tracking_number'], 'Scalar wrapped meta must still unwrap cleanly' );
		$this->assertTrue( SM_Meta_Filter::is_blocked_key( 'ese_capabilities' ), 'Custom table prefix capabilities key must be blocked' );
		$this->assertTrue( SM_Meta_Filter::is_blocked_key( 'wp_2_capabilities' ), 'Multisite capabilities key must be blocked' );
		$this->assertTrue( SM_Meta_Filter::is_blocked_key( 'custom_user_level' ), 'Custom table prefix user_level key must be blocked' );
		$this->assertFalse( isset( $order_meta['ese_capabilities'] ), 'Blocked dynamic capability key must never pass filter' );
	}

	public function test_r03_ssrf_blocks_ipv6_loopback_and_private_targets() {
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://[::1]/' ), 'IPv6 loopback must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://127.0.0.1/wp-json' ), 'IPv4 loopback must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://10.0.0.5/wp-json' ), 'RFC1918 10/8 IP must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://169.254.169.254/latest/meta-data/' ), 'Cloud metadata IP must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://localhost:8080/' ), 'Localhost hostname must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'ftp://example.com/file' ), 'Non-HTTP scheme must be blocked' );
	}

	public function test_r04_import_posts_dry_run_zero_warnings() {
		$warnings = array();
		set_error_handler( function ( $errno, $errstr ) use ( &$warnings ) {
			$warnings[] = $errstr;
			return true;
		} );
		try {
			$importer = new SM_Importer();
			$remapper = new SM_URL_Remapper( 'https://oldshop.example.com', 'https://newshop.example.com' );
			$stats    = $importer->import_posts(
				array(
					array(
						'old_id'         => 101,
						'post_title'     => 'مقاله آزمایشی',
						'post_name'      => 'sample-article',
						'post_content'   => '<p>محتوا</p>',
						'post_excerpt'   => '',
						'post_status'    => 'publish',
						'post_author'    => 5,
						'comment_status' => 'open',
					),
				),
				$remapper,
				1,
				true,
				array( 'posts' => true, 'remap_urls' => true, 'seo_meta' => true )
			);
		} finally {
			restore_error_handler();
		}
		$this->assertEquals( 1, $stats['created'], 'Dry-run post import must simulate 1 created post' );
		$this->assertEquals( 0, count( $warnings ), 'import_posts() Dry-Run must emit zero PHP warnings: ' . implode( '; ', $warnings ) );
	}

	public function test_r05_sync_diff_compare_inventories_multi_entity() {
		$source = array(
			'products' => array(
				'entity' => 'product',
				'title'  => 'محصولات',
				'items'  => array(
					array( 'id' => 10, 'sku' => 'SKU-A', 'title' => 'Product A', 'hash' => 'h1', 'price_hash' => 'p1', 'status' => 'publish' ),
					array( 'id' => 11, 'sku' => 'SKU-B', 'title' => 'Product B', 'hash' => 'h2_new', 'price_hash' => 'p2_new', 'status' => 'publish' ),
					array( 'id' => 12, 'sku' => 'SKU-C', 'title' => 'Product C', 'hash' => 'h3', 'price_hash' => 'p3', 'status' => 'publish' ),
				),
			),
			'posts' => array(
				'entity' => 'post',
				'title'  => 'نوشته‌ها',
				'items'  => array(
					array( 'id' => 20, 'slug' => 'hello-world', 'title' => 'Hello', 'hash' => 'ph1', 'title_hash' => 't1', 'status' => 'publish' ),
				),
			),
			'cpt_portfolio' => array(
				'entity'   => 'cpt',
				'cpt_slug' => 'portfolio',
				'title'    => 'نمونه‌کار',
				'items'    => array(
					array( 'id' => 30, 'slug' => 'proj-1', 'title' => 'Project 1', 'hash' => 'ch1', 'status' => 'publish' ),
				),
			),
			'tax_product_cat' => array(
				'entity'   => 'term',
				'taxonomy' => 'product_cat',
				'title'    => 'دسته‌بندی محصولات',
				'items'    => array(
					array( 'id' => 40, 'slug' => 'shoes', 'title' => 'کفش', 'hash' => 'th1', 'parent_slug' => '' ),
				),
			),
		);
		$dest = array(
			'products' => array(
				'items' => array(
					array( 'id' => 110, 'source_id' => 10, 'sku' => 'SKU-A', 'hash' => 'h1', 'price_hash' => 'p1', 'status' => 'publish' ),
					array( 'id' => 111, 'source_id' => 11, 'sku' => 'SKU-B', 'hash' => 'h2_old', 'price_hash' => 'p2_old', 'status' => 'publish' ),
				),
			),
			'posts' => array(
				'items' => array(
					array( 'id' => 120, 'slug' => 'hello-world', 'hash' => 'ph1', 'title_hash' => 't1', 'status' => 'publish' ),
				),
			),
			'cpt_portfolio' => array( 'items' => array() ),
			'tax_product_cat' => array(
				'items' => array(
					array( 'id' => 140, 'slug' => 'shoes', 'hash' => 'th1' ),
				),
			),
		);

		$diff = SM_Sync_Diff::compare_inventories( $source, $dest );
		$this->assertEquals( 6, $diff['summary']['total'], 'Total compared items across products, posts, CPT, taxonomies must be 6' );
		$this->assertEquals( 3, $diff['summary']['synced'], 'Synced count must be 3' );
		$this->assertEquals( 1, $diff['summary']['outdated'], 'Outdated count must be 1' );
		$this->assertEquals( 2, $diff['summary']['missing'], 'Missing count must be 2' );
	}

	public function test_r06_sync_hmac_verifies_before_writing_replay_nonce() {
		$secret   = str_repeat( 'a', 32 );
		$settings = SM_Sync_Engine::save_settings( array(
			'mode'               => 'destination',
			'shared_secret'      => $secret,
			'allowed_source_url' => 'https://source.example.com',
		) );

		$ts         = (string) time();
		$nonce      = 'nonceTestReplay1234567890';
		$body       = '{"entity":"post","action":"upsert"}';
		$replay_key = 'sm_sync_nonce_' . substr( hash( 'sha256', $nonce ), 0, 24 );

		// 1. Unauthenticated request with invalid HMAC must fail with 401 AND must NOT consume the nonce!
		$bad_res = SM_Sync_Engine::verify_incoming_signature( $ts, $nonce, str_repeat( '0', 64 ), 'https://source.example.com', $body, $settings );
		$this->assertFalse( $bad_res['valid'], 'Invalid HMAC must be rejected' );
		$this->assertEquals( 401, $bad_res['code'], 'Invalid HMAC must return HTTP 401' );
		$this->assertFalse( array_key_exists( $replay_key, SM_Mock_State::$options ), 'Failed HMAC must NOT write nonce row into wp_options' );

		// 2. Valid HMAC from disallowed source domain must fail with 403 AND must NOT consume the nonce!
		$valid_sig     = SM_Sync_Engine::compute_signature( $ts, $nonce, $body, $secret );
		$bad_host_res  = SM_Sync_Engine::verify_incoming_signature( $ts, $nonce, $valid_sig, 'https://evil.example.com', $body, $settings );
		$this->assertFalse( $bad_host_res['valid'], 'Disallowed source host must be rejected' );
		$this->assertEquals( 403, $bad_host_res['code'], 'Disallowed source host must return HTTP 403' );
		$this->assertFalse( array_key_exists( $replay_key, SM_Mock_State::$options ), 'Rejected source host must NOT write nonce row' );

		// 3. Valid HMAC from allowed source domain must succeed and acquire the replay lock!
		$good_res = SM_Sync_Engine::verify_incoming_signature( $ts, $nonce, $valid_sig, 'https://source.example.com', $body, $settings );
		$this->assertTrue( $good_res['valid'], 'Valid HMAC request must succeed' );
		$this->assertEquals( 200, $good_res['code'], 'Valid HMAC request must return HTTP 200' );
		$this->assertTrue( array_key_exists( $replay_key, SM_Mock_State::$options ), 'Authenticated request must store replay nonce' );

		// 4. Replaying the exact same valid request must be rejected with HTTP 409!
		$replay_res = SM_Sync_Engine::verify_incoming_signature( $ts, $nonce, $valid_sig, 'https://source.example.com', $body, $settings );
		$this->assertFalse( $replay_res['valid'], 'Replayed valid request must be blocked' );
		$this->assertEquals( 409, $replay_res['code'], 'Replayed request must return HTTP 409' );
	}

	public function test_r07_allow_local_sync_opt_in_controls_ssrf_guard() {
		$secret = str_repeat( 'b', 32 );
		$engine = new SM_Sync_Engine();

		// Default (allow_local_sync = false) blocks localhost target
		$blocked = $engine->send_signed_request( '/ping', array( 'ping' => true ), array(
			'mode'             => 'source',
			'remote_url'       => 'http://127.0.0.1:8080',
			'shared_secret'    => $secret,
			'allow_local_sync' => false,
		), 'ping' );
		$this->assertFalse( $blocked['success'], 'Localhost target must be blocked when allow_local_sync is false' );
		$this->assertEquals( 0, count( SM_Mock_State::$http_calls ), 'Blocked SSRF request must make zero HTTP calls' );

		// Opt-in (allow_local_sync = true) permits local staging sync via wp_remote_post
		$allowed = $engine->send_signed_request( '/ping', array( 'ping' => true ), array(
			'mode'             => 'source',
			'remote_url'       => 'http://127.0.0.1:8080',
			'shared_secret'    => $secret,
			'allow_local_sync' => true,
		), 'ping' );
		$this->assertTrue( $allowed['success'], 'Local staging target must succeed when allow_local_sync is true' );
		$this->assertEquals( 'wp_remote_post', SM_Mock_State::$http_calls[0]['fn'], 'Local opt-in sync must dispatch via wp_remote_post' );
	}

	public function test_r08_protect_directory_writes_valid_xml_web_config() {
		$dir = SM_Security::prepare_protected_workspace( 'xml_check' );
		$this->assertTrue( file_exists( $dir . '/web.config' ), 'Protected workspace must contain web.config' );
		$xml_str = file_get_contents( $dir . '/web.config' );
		$this->assertTrue( strpos( $xml_str, '<?xml version="1.0" encoding="UTF-8"?>' ) !== false, 'web.config must contain valid XML header' );
		if ( function_exists( 'simplexml_load_string' ) ) {
			$parsed = simplexml_load_string( $xml_str );
			$this->assertTrue( false !== $parsed, 'web.config must parse cleanly as valid XML' );
		}
		SM_Security::cleanup_directory( $dir );
	}

	public function test_r09_digits_phone_no_lookup_and_verifier_options() {
		$uid = wp_insert_user( array( 'user_login' => 'mobileuser', 'user_email' => 'm@example.com', 'role' => 'customer' ) );
		update_user_meta( $uid, 'digits_phone_no', '09123456789' );
		$importer = new SM_Importer();
		$found    = $importer->find_existing_user_by_business_key( '', '+989123456789' );
		$this->assertTrue( $found && (int) $found->ID === $uid, 'find_existing_user_by_business_key must match digits_phone_no' );

		$verifier = new SM_Verifier();
		$skipped  = $verifier->verify_imported_users( array( array( 'user_email' => 'missing@test.com', 'roles' => array( 'customer' ) ) ), array( 'customer' ), array( 'users_enabled' => false ) );
		$this->assertEquals( 'SKIPPED', $skipped['status'], 'verify_imported_users must return SKIPPED when users_enabled=false' );

		$mapper = new SM_ID_Mapper();
		$mapper->set( 'order', 500, 1500 );
		$rel = $verifier->verify_relational_integrity(
			array( array( 'old_id' => 500, 'customer_id' => 99, 'order_number' => 'ORD-500' ) ),
			$mapper,
			array( 'users_enabled' => false, 'guest_orders_enabled' => true )
		);
		$this->assertEquals( 'PASSED', $rel['status'], 'verify_relational_integrity must not fail on unmapped customer when users_enabled=false' );
	}

	public function test_r10_nested_serialized_object_blocked() {
		$nested = 'a:1:{s:3:"obj";O:8:"stdClass":0:{}}';
		$res    = SM_Security::safe_unserialize( $nested );
		$this->assertEquals( $nested, $res, 'Nested serialized PHP object inside array must be rejected without instantiation' );
	}

	public function test_r11_url_remapper_www_and_protocol_variants() {
		$remapper = new SM_URL_Remapper( 'https://oldshop.example.com', 'https://newshop.example.com' );
		$html     = '<a href="http://www.oldshop.example.com/shop">A</a><a href="https://www.oldshop.example.com/cart">B</a>';
		$out      = $remapper->remap_content( $html );
		$this->assertTrue( strpos( $out, 'https://newshop.example.com/shop' ) !== false, 'http://www. variant must remap cleanly' );
		$this->assertTrue( strpos( $out, 'https://newshop.example.com/cart' ) !== false, 'https://www. variant must remap cleanly' );
	}

	public function test_r12_admin_js_zero_untrusted_innerhtml() {
		$js = file_get_contents( dirname( __DIR__ ) . '/assets/js/admin.js' );
		$this->assertFalse( strpos( $js, '+ err.message +' ) !== false, 'admin.js must never concatenate err.message into innerHTML' );
	}

	// --- v6.7.0 DEEP LOGIC & WORDPRESS RUNTIME REGRESSION TESTS (R-13 to R-18) ---

	public function test_r13_live_diff_ignores_sm_meta_and_product_gallery_ids() {
		$this->assertTrue( SM_Meta_Scanner::is_ignored_key( '_sm_source_product_id' ), '_sm_source_product_id must be ignored by Meta Scanner' );
		$this->assertTrue( SM_Meta_Scanner::is_ignored_key( '_sm_source_post_id' ), '_sm_source_post_id must be ignored by Meta Scanner' );
		$this->assertTrue( SM_Meta_Scanner::is_ignored_key( '_product_version' ), '_product_version must be ignored by Meta Scanner' );

		$src_pid = wp_insert_post( array(
			'post_type'    => 'product',
			'post_title'   => 'کفش کوهنوردی حرفه‌ای',
			'post_name'    => 'pro-boot',
			'post_content' => '<p>توضیحات</p>',
			'post_status'  => 'publish',
		) );
		update_post_meta( $src_pid, '_sku', 'BOOT-77' );
		update_post_meta( $src_pid, '_regular_price', '1200000' );
		update_post_meta( $src_pid, '_price', '1200000' );
		update_post_meta( $src_pid, '_product_image_gallery', '10,11' );
		update_post_meta( $src_pid, 'spec_sheet_note', 'گارانتی ۲۴ ماهه' );

		$dst_pid = wp_insert_post( array(
			'post_type'    => 'product',
			'post_title'   => 'کفش کوهنوردی حرفه‌ای',
			'post_name'    => 'pro-boot',
			'post_content' => '<p>توضیحات</p>',
			'post_status'  => 'publish',
		) );
		update_post_meta( $dst_pid, '_sku', 'BOOT-77' );
		update_post_meta( $dst_pid, '_regular_price', '1200000.00' );
		update_post_meta( $dst_pid, '_price', '1200000.00' );
		update_post_meta( $dst_pid, '_product_image_gallery', '510,511' );
		update_post_meta( $dst_pid, '_sm_source_product_id', $src_pid );
		update_post_meta( $dst_pid, '_product_version', '9.5.0' );
		update_post_meta( $dst_pid, 'spec_sheet_note', 'گارانتی ۲۴ ماهه' );

		$fields = array(
			'title_content'  => true,
			'status_dates'   => true,
			'price_stock'    => true,
			'taxonomies'     => false,
			'featured_image' => false,
			'seo_meta'       => true,
			'custom_meta'    => true,
		);
		$fp_src = SM_Sync_Diff::compute_post_fingerprint( get_post( $src_pid ), $fields );
		$fp_dst = SM_Sync_Diff::compute_post_fingerprint( get_post( $dst_pid ), $fields );
		$this->assertEquals( $fp_src['hash'], $fp_dst['hash'], 'Synced product fingerprint must match despite _sm_source_product_id and different gallery attachment IDs' );
	}

	public function test_r14_extract_mobile_from_meta_digits_and_phone_keys() {
		$m1 = SM_Security::extract_mobile_from_meta( array( 'digits_phone_no' => array( '9121112233' ) ) );
		$this->assertEquals( '09121112233', $m1, 'digits_phone_no must normalize to 09xxxxxxxxx' );

		$m2 = SM_Security::extract_mobile_from_meta( array( 'digits_phone' => '+989123334455' ) );
		$this->assertEquals( '09123334455', $m2, 'digits_phone with +98 must normalize to 09xxxxxxxxx' );

		$m3 = SM_Security::extract_mobile_from_meta( array( 'mobile' => '۰۹۱۲۵۵۵۶۶۷۷' ) );
		$this->assertEquals( '09125556677', $m3, 'Persian digits in mobile meta must normalize to ASCII 09xxxxxxxxx' );
	}

	public function test_r15_order_and_review_admin_collision_guard() {
		$admin_id = wp_insert_user( array( 'user_login' => 'siteadmin', 'user_email' => 'admin@dest.test', 'role' => 'administrator' ) );
		$cust_id  = wp_insert_user( array( 'user_login' => 'realcust', 'user_email' => 'cust@dest.test', 'role' => 'customer' ) );

		$importer = new SM_Importer();
		$resolved_admin = $importer->resolve_order_customer_id( array(
			'customer_id'    => 999,
			'customer_email' => 'admin@dest.test',
		) );
		$this->assertEquals( 0, $resolved_admin, 'Order matching destination administrator email must NEVER link to admin user ID' );

		$resolved_cust = $importer->resolve_order_customer_id( array(
			'customer_id'    => 998,
			'customer_email' => 'cust@dest.test',
		) );
		$this->assertEquals( $cust_id, $resolved_cust, 'Order matching destination customer email must link to customer user ID' );
	}

	public function test_r16_topological_comment_and_review_sorting() {
		$unsorted = array(
			array( 'old_id' => 50, 'parent_old_id' => 60, 'comment_content' => 'Child reply' ),
			array( 'old_id' => 40, 'parent_old_id' => 50, 'comment_content' => 'Grandchild reply' ),
			array( 'old_id' => 60, 'parent_old_id' => 0, 'comment_content' => 'Root comment' ),
		);
		$sorted = SM_Importer::sort_comments_hierarchically( $unsorted );
		$this->assertEquals( array( 60, 50, 40 ), array_column( $sorted, 'old_id' ), 'Comments must sort root -> child -> grandchild regardless of ID order' );
	}

	public function test_r17_verifier_eligible_customer_ids_avoids_false_relational_failure() {
		$verifier = new SM_Verifier();
		$mapper   = new SM_ID_Mapper();
		$mapper->set( 'order', 701, 1701 );
		$mapper->set( 'order', 702, 1702 );
		$mapper->set( 'user', 10, 1010 );

		// User 10 was eligible & mapped; User 99 was an excluded role (not in eligible_customer_ids)
		$rel = $verifier->verify_relational_integrity(
			array(
				array( 'old_id' => 701, 'customer_id' => 10, 'order_number' => 'ORD-701' ),
				array( 'old_id' => 702, 'customer_id' => 99, 'order_number' => 'ORD-702' ),
			),
			$mapper,
			array(
				'users_enabled'         => true,
				'guest_orders_enabled'  => true,
				'eligible_customer_ids' => array( 10 ),
			)
		);
		$this->assertEquals( 'PASSED', $rel['status'], 'Order belonging to role-filtered user must emit a warning, not a FAILED relational error' );
		$this->assertEquals( 1, count( $rel['warnings'] ), 'Excluded customer order must be recorded in warnings' );
	}

	public function test_r18_post_custom_taxonomies_and_parent_mapping() {
		$mapper   = new SM_ID_Mapper();
		$importer = new SM_Importer( null, $mapper );
		$remapper = new SM_URL_Remapper( 'https://old.example.com', 'https://new.example.com' );
		$stats    = $importer->import_posts(
			array(
				array(
					'old_id'         => 201,
					'post_parent'    => 0,
					'post_title'     => 'پست والد',
					'post_name'      => 'parent-post',
					'post_content'   => 'Parent',
					'post_excerpt'   => '',
					'post_status'    => 'publish',
					'post_author'    => 1,
					'comment_status' => 'open',
				),
				array(
					'old_id'         => 202,
					'post_parent'    => 201,
					'post_title'     => 'پست فرزند',
					'post_name'      => 'child-post',
					'post_content'   => 'Child',
					'post_excerpt'   => '',
					'post_status'    => 'publish',
					'post_author'    => 1,
					'comment_status' => 'open',
				),
			),
			$remapper,
			1,
			false,
			array( 'posts' => true, 'remap_urls' => true )
		);
		$this->assertEquals( 2, $stats['created'], 'Both parent and child posts must be created' );
		$new_parent_id = $mapper->get( 'post', 201 );
		$new_child_id  = $mapper->get( 'post', 202 );
		$this->assertEquals( $new_parent_id, (int) SM_Mock_State::$posts[ $new_child_id ]->post_parent, 'Child post post_parent must map to new parent post ID' );
	}

	public function test_r19_ajax_sync_diff_form_settings_and_non_scalar_meta_resilience() {
		$_POST = array(
			'from_sync_form'   => '1',
			'sync_mode'        => 'source',
			'remote_url'       => 'https://dest.example.com',
			'shared_secret'    => str_repeat( 'c', 32 ),
			'allow_local_sync' => '1',
			'published_only'   => '1',
			'sync_entities'    => array( 'products' => '1', 'posts' => '1' ),
			'sync_fields'      => array( 'title_content' => '1', 'price_stock' => '1' ),
			'sync_cpts'        => array( 'portfolio' ),
		);
		$admin    = new SM_Admin();
		$resolved = $admin->resolve_sync_settings_from_request();
		$_POST    = array();

		$this->assertEquals( 'source', $resolved['mode'], 'resolve_sync_settings_from_request must set mode=source' );
		$this->assertTrue( $resolved['entities']['products'], 'products entity must be enabled from form' );
		$this->assertFalse( $resolved['entities']['orders'], 'unchecked orders entity must be disabled from form' );
		$this->assertTrue( $resolved['fields']['price_stock'], 'price_stock field must be enabled from form' );
		$this->assertFalse( $resolved['fields']['seo_meta'], 'unchecked seo_meta field must be disabled from form' );

		// Verify compute_post_fingerprint handles non-scalar (array/object) meta values without PHP 8 TypeError
		$pid = wp_insert_post( array(
			'post_type'    => 'product',
			'post_title'   => 'محصول با متای آرایه‌ای',
			'post_name'    => 'array-meta-prod',
			'post_content' => 'تست',
			'post_status'  => 'publish',
		) );
		update_post_meta( $pid, '_sku', array( 'ARR-SKU-1' ) );
		update_post_meta( $pid, '_regular_price', array( '250000' ) );
		update_post_meta( $pid, 'rank_math_title', (object) array( 'broken' => true ) );

		$fp = SM_Sync_Diff::compute_post_fingerprint( get_post( $pid ), array( 'title_content' => true, 'price_stock' => true, 'seo_meta' => true ) );
		$this->assertTrue( ! empty( $fp['hash'] ) && strlen( $fp['hash'] ) === 16, 'compute_post_fingerprint must safely hash product even when meta values are arrays or objects' );
	}

	// =========================================================================
	// v7.0.0 BUG-FIX & 22 NEW ENTERPRISE FEATURE TESTS (27 Tests)
	// =========================================================================

	public function test_v70_01_ssrf_hardening_cgnat_shorthand_ipv4_mapped_and_ports() {
		$this->assertFalse( SM_Security::is_public_ip( '100.64.0.1' ), 'CGNAT 100.64.0.0/10 must be blocked' );
		$this->assertFalse( SM_Security::is_public_ip( '::ffff:127.0.0.1' ), 'IPv4-mapped IPv6 loopback must be blocked' );
		$this->assertFalse( SM_Security::is_public_ip( '0.0.0.0' ), '0.0.0.0 must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://127.1/admin' ), 'Shorthand IPv4 127.1 must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'https://93.184.216.34:6379/ping' ), 'Non-HTTP port 6379 must be blocked' );
		$this->assertTrue( SM_Security::is_safe_remote_url( 'https://93.184.216.34:443/wp-json' ), 'Public IPv4 on port 443 must pass' );
	}

	public function test_v70_02_inbox_filename_validator_and_safe_json_encode() {
		$this->assertEquals( 'backup فروشگاه 2026.zip', SM_Security::validate_existing_inbox_filename( 'backup فروشگاه 2026.zip' ), 'Inbox filename with spaces and Persian chars must be preserved' );
		$this->assertEquals( '', SM_Security::validate_existing_inbox_filename( '../secret.zip' ), 'Path traversal must be rejected' );
		$this->assertEquals( '', SM_Security::validate_existing_inbox_filename( 'sub/file.zip' ), 'Slashes must be rejected' );
		$this->assertEquals( '', SM_Security::validate_existing_inbox_filename( 'shell.php' ), 'Non-ZIP extensions must be rejected' );

		$invalid_utf8 = array( 'text' => "valid-\xC3\x28-bad" );
		$encoded      = SM_Security::safe_json_encode( $invalid_utf8 );
		$this->assertTrue( is_string( $encoded ) && '' !== $encoded && false !== json_decode( $encoded, true ), 'safe_json_encode must never return false on malformed UTF-8' );
	}

	public function test_v70_03_logger_reload_dedup_and_json_context() {
		$log_path = SM_Mock_State::$upload_basedir . '/test_logger_v70.log';
		$logger   = new SM_Logger( $log_path );
		$logger->info( 'Phase started', array( 'phase' => 'users', 'count' => 12 ) );
		$logger->load_log_file( $log_path );
		$entries = $logger->get_entries();
		$this->assertEquals( 1, count( $entries ), 'Reloading the active log file must not duplicate entries' );
		$this->assertEquals( 'users', $entries[0]['context']['phase'], 'Structured JSON context must be preserved on reload' );
		@unlink( $log_path );
	}

	public function test_v70_04_url_remapper_no_double_domain_and_nested_gutenberg() {
		$remapper = new SM_URL_Remapper( 'https://oldshop.example.com', 'https://newshop.example.com' );
		$remapper->register_media_url( 'https://oldshop.example.com/wp-content/uploads/2026/01/photo+1.jpg', 'https://newshop.example.com/wp-content/uploads/2026/04/photo+1.jpg' );
		$remapper->register_attachment_id( 50, 950 );

		$html = '<!-- wp:cover {"media":{"id":50,"url":"https://www.oldshop.example.com/wp-content/uploads/2026/01/photo+1.jpg"}} -->'
			. '<img src="https://cdn.example.com/wp-content/uploads/2026/01/photo+1.jpg" />'
			. '<img src="/wp-content/uploads/2026/01/photo+1.jpg" />';
		$out  = $remapper->remap_content( $html );

		$this->assertFalse( strpos( $out, 'https://cdn.example.comhttps://' ) !== false, 'External CDN URL must NEVER be double-prefixed by relative media replacement' );
		$this->assertFalse( strpos( $out, 'https://www.oldshop.example.comhttps://' ) !== false, 'www variant URL must NEVER be double-prefixed' );
		$this->assertTrue( strpos( $out, '"id":950' ) !== false, 'Nested Gutenberg block JSON attachment ID must be remapped' );
		$this->assertTrue( strpos( $out, '"url":"https://newshop.example.com/wp-content/uploads/2026/04/photo+1.jpg"' ) !== false, 'www variant media URL with + sign must remap cleanly' );
	}

	public function test_v70_05_media_filter_rawurldecode_nested_gutenberg_and_chained_suffixes() {
		$base = SM_Mock_State::$upload_basedir . '/2026/02';
		wp_mkdir_p( $base );
		$orig = $base . '/shoe+red.jpg';
		file_put_contents( $orig, 'FAKEJPEG' );
		$aid = wp_insert_attachment( array(), $orig );

		$filter   = new SM_Media_Filter();
		$resolved = $filter->collect_referenced_media(
			array(),
			array(
				'<!-- wp:media-text {"media":{"id":' . $aid . '}} --><img src="https://oldshop.example.com/wp-content/uploads/2026/02/shoe%2Bred-e170000-scaled-300x300.jpg" />',
			)
		);
		$this->assertEquals( 1, count( $resolved ), 'Original image with + and chained -e/-scaled/-WxH suffixes must resolve to 1 original file' );
		$this->assertEquals( $aid, $resolved[0]['old_attachment_id'], 'Resolved attachment ID must match original' );
	}

	public function test_v70_06_crypto_aes256_gcm_roundtrip_and_tamper_rejection() {
		$this->assertTrue( SM_Crypto::is_available(), 'OpenSSL AES-256-GCM must be available in PHP runtime' );
		$plain = '{"users":[{"email":"ali@example.com","name":"علی رضایی"}]}';
		$pass  = 'SuperSecretPass2026!';
		$enc   = SM_Crypto::encrypt_string( $plain, $pass );
		$this->assertTrue( SM_Crypto::is_encrypted_payload( $enc ), 'Encrypted string must carry SME1: envelope' );
		$this->assertEquals( $plain, SM_Crypto::decrypt_string( $enc, $pass ), 'Decryption with matching passphrase must return exact plaintext' );
		$this->assertFalse( SM_Crypto::decrypt_string( $enc, 'WrongPassphrase99' ), 'Wrong passphrase must fail GCM authentication' );

		$tampered = substr( $enc, 0, -4 ) . 'AAAA';
		$this->assertFalse( SM_Crypto::decrypt_string( $tampered, $pass ), 'Tampered ciphertext must be rejected by GCM tag verification' );

		$ver = SM_Crypto::create_passphrase_verifier( $pass );
		$this->assertTrue( SM_Crypto::verify_passphrase( $pass, $ver ), 'Passphrase verifier must accept correct passphrase' );
		$this->assertFalse( SM_Crypto::verify_passphrase( 'WrongPassphrase99', $ver ), 'Passphrase verifier must reject wrong passphrase' );
	}

	public function test_v70_07_crypto_pii_anonymizer_relational_determinism() {
		$user_rec = array(
			'user_login'   => 'sara_real',
			'user_email'   => 'sara@realshop.ir',
			'display_name' => 'سارا محمدی',
			'first_name'   => 'سارا',
			'last_name'    => 'محمدی',
			'user_pass'    => '$P$BRealHashValueHere1234567890123456',
			'meta'         => array( 'billing_phone' => '09121234567', 'billing_address_1' => 'تهران خیابان ولیعصر' ),
		);
		$order_rec = array(
			'customer_email'  => 'sara@realshop.ir',
			'customer_mobile' => '09121234567',
			'billing'         => array( 'email' => 'sara@realshop.ir', 'phone' => '09121234567', 'first_name' => 'سارا', 'address_1' => 'تهران' ),
			'shipping'        => array( 'first_name' => 'سارا', 'address_1' => 'تهران' ),
		);
		$au = SM_Crypto::anonymize_user_record( $user_rec );
		$ao = SM_Crypto::anonymize_order_record( $order_rec );

		$this->assertTrue( $au['user_email'] !== 'sara@realshop.ir' && strpos( $au['user_email'], '@anonymized.local' ) !== false, 'User email must be anonymized to @anonymized.local' );
		$this->assertEquals( $au['user_email'], $ao['customer_email'], 'Anonymized email must match deterministically between user and order' );
		$this->assertEquals( $au['meta']['billing_phone'], $ao['customer_mobile'], 'Anonymized mobile must match deterministically between user and order' );
		$this->assertEquals( '', $au['user_pass'], 'Real password hash must be cleared during anonymization' );
	}

	public function test_v70_08_redirects_multi_format_exporter() {
		$rmap = new SM_Redirects();
		$this->assertFalse( $rmap->record( '/same-slug/', '/same-slug/', 'post' ), 'Identical source and target paths must not create a redirect' );
		$this->assertTrue( $rmap->record( '/old-product-url/', '/product/new-product-url/', 'product', 301 ), 'Changed path must record a 301 redirect' );
		$this->assertEquals( 1, $rmap->count(), 'Redirect count must be 1' );

		$json_out = json_decode( $rmap->export_redirection_json(), true );
		$this->assertEquals( '/old-product-url/', $json_out['redirects'][0]['url'], 'Redirection JSON must include source URL' );
		$this->assertTrue( strpos( $rmap->export_csv(), '"old-product-url/","/product/new-product-url/",301' ) !== false, 'CSV export must format source/target/code' );
		$this->assertTrue( strpos( $rmap->export_htaccess(), 'Redirect 301 "/old-product-url/" "/product/new-product-url/"' ) !== false, 'Apache .htaccess rule must be valid' );
		$this->assertTrue( strpos( $rmap->export_nginx(), 'location = /old-product-url/ { return 301 /product/new-product-url/; }' ) !== false, 'Nginx location rule must be valid' );
	}

	public function test_v70_09_rollback_journal_safe_undo_never_deletes_admins() {
		$preexisting_post = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'Pre-existing' ) );
		$imported_post    = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'Imported' ) );
		$imported_comment = wp_insert_comment( array( 'comment_post_ID' => $imported_post, 'comment_content' => 'Hello' ) );
		$imported_cust    = wp_insert_user( array( 'user_login' => 'imp_cust', 'user_email' => 'imp@example.com', 'role' => 'customer' ) );
		$admin_user       = wp_insert_user( array( 'user_login' => 'boss_admin', 'user_email' => 'boss@example.com', 'role' => 'administrator' ) );

		$journal = SM_Rollback::empty_journal( 'import_test_rb', 'https://src.test' );
		$journal['entities']['posts'][]    = $imported_post;
		$journal['entities']['comments'][] = $imported_comment;
		$journal['entities']['users'][]    = $imported_cust;
		$journal['entities']['users'][]    = $admin_user; // Safety check: even if injected, rollback MUST refuse deleting admin!
		SM_Rollback::save_journal( $journal );

		$res = SM_Rollback::execute_rollback( 'import_test_rb', false );
		$this->assertTrue( ! empty( $res['success'] ), 'Rollback must succeed' );
		$this->assertTrue( isset( SM_Mock_State::$posts[ $preexisting_post ] ), 'Pre-existing post must NEVER be deleted by rollback' );
		$this->assertFalse( isset( SM_Mock_State::$posts[ $imported_post ] ), 'Imported post must be deleted by rollback' );
		$this->assertFalse( isset( SM_Mock_State::$comments[ $imported_comment ] ), 'Imported comment must be deleted by rollback' );
		$this->assertFalse( isset( SM_Mock_State::$users[ $imported_cust ] ), 'Imported customer user must be deleted by rollback' );
		$this->assertTrue( isset( SM_Mock_State::$users[ $admin_user ] ), 'Administrator user must NEVER be deleted by rollback' );

		$again = SM_Rollback::execute_rollback( 'import_test_rb', false );
		$this->assertFalse( ! empty( $again['success'] ), 'Double rollback on already rolled-back journal must be rejected' );
	}

	public function test_v70_10_profiles_and_multi_target_sync_crud() {
		$saved = SM_Profiles::save( 'فروشگاه سالانه', array(
			'features'         => array( 'products', 'orders', 'nav_menus' ),
			'allowed_roles'    => array( 'customer', 'administrator' ),
			'export_date_from' => '2026-01-01',
			'anonymize_pii'    => true,
		) );
		$this->assertTrue( ! empty( $saved['success'] ), 'Profile save must succeed' );
		$slug = $saved['profile']['slug'];
		$got  = SM_Profiles::get( $slug );
		$this->assertFalse( in_array( 'administrator', $got['config']['allowed_roles'], true ), 'Saved profile must strip forbidden administrator role' );
		$this->assertTrue( ! empty( $got['config']['anonymize_pii'] ), 'Saved profile must persist anonymize_pii flag' );
		SM_Profiles::delete( $slug );
		$this->assertEquals( null, SM_Profiles::get( $slug ), 'Deleted profile must be removed' );

		$t = SM_Profiles::save_sync_target( 'Staging Server', array(
			'remote_url'       => 'https://staging.example.com',
			'shared_secret'    => str_repeat( 'k', 32 ),
			'allow_local_sync' => true,
		) );
		$this->assertTrue( ! empty( $t['success'] ), 'Sync target save must succeed' );
		$act = SM_Profiles::activate_sync_target( $t['target']['id'] );
		$this->assertTrue( ! empty( $act['success'] ), 'Activating sync target must succeed' );
		$cur = SM_Sync_Engine::get_settings();
		$this->assertEquals( 'https://staging.example.com', $cur['remote_url'], 'Activating target must switch active sync remote_url' );
		$this->assertEquals( $t['target']['id'], $cur['active_target_id'], 'Activating target must set active_target_id' );
	}

	public function test_v70_11_scheduler_settings_retention_and_notifications() {
		$cfg = SM_Scheduler::save_schedule_settings( array(
			'enabled'          => true,
			'recurrence'       => 'weekly',
			'retention_count'  => 2,
			'auto_retry_sync'  => true,
			'max_sync_retries' => 4,
		) );
		$this->assertEquals( 'weekly', $cfg['recurrence'], 'Schedule recurrence must save weekly' );
		$this->assertEquals( 2, $cfg['retention_count'], 'Retention count must save 2' );

		// Create 3 scheduled dirs + 1 manual export dir; retention=2 must prune only oldest scheduled dir!
		$tmp_root = rtrim( SM_Security::normalize_path( SM_Mock_State::$upload_basedir ), '/' ) . '/site-mover-tmp';
		foreach ( array( 'export_s1' => 100, 'export_s2' => 200, 'export_s3' => 300 ) as $dn => $ts ) {
			wp_mkdir_p( $tmp_root . '/' . $dn );
			file_put_contents( $tmp_root . '/' . $dn . '/site-mover-export-scheduled-' . $dn . '.zip', 'ZIP' );
			touch( $tmp_root . '/' . $dn, time() - ( 400 - $ts ) );
		}
		wp_mkdir_p( $tmp_root . '/export_manual' );
		file_put_contents( $tmp_root . '/export_manual/site-mover-export-manual.zip', 'ZIP' );

		$pruned = SM_Scheduler::prune_scheduled_archives( 2 );
		$this->assertEquals( 1, $pruned, 'Exactly 1 oldest scheduled archive must be pruned' );
		$this->assertFalse( is_dir( $tmp_root . '/export_s1' ), 'Oldest scheduled dir export_s1 must be removed' );
		$this->assertTrue( is_dir( $tmp_root . '/export_manual' ), 'Manual export archive must NEVER be pruned by retention' );

		// Notification: email + SSRF-blocked local webhook -> then allow_local_webhook -> succeeds
		SM_Scheduler::save_notification_settings( array(
			'email_enabled'       => true,
			'email_to'            => 'ops@example.com',
			'webhook_enabled'     => true,
			'webhook_url'         => 'http://127.0.0.1:8080/hook',
			'allow_local_webhook' => false,
			'on_export'           => true,
		) );
		$n1 = SM_Scheduler::send_notification( 'export', 'Done', 'Export complete' );
		$this->assertTrue( $n1['email'], 'Admin email notification must be dispatched' );
		$this->assertFalse( $n1['webhook'], 'Localhost webhook must be blocked by SSRF when allow_local_webhook=false' );

		SM_Scheduler::save_notification_settings( array(
			'email_enabled'       => false,
			'webhook_enabled'     => true,
			'webhook_url'         => 'http://127.0.0.1:8080/hook',
			'allow_local_webhook' => true,
			'on_export'           => true,
		) );
		$n2 = SM_Scheduler::send_notification( 'export', 'Done', 'Export complete' );
		$this->assertTrue( $n2['webhook'], 'Localhost webhook must succeed when allow_local_webhook=true' );
	}

	public function test_v70_12_report_builder_html_certificate_and_diagnostics() {
		$html = SM_Report_Builder::build_printable_html( array(
			'integrity_score' => 98,
			'stats'           => array( 'products' => array( 'created' => 15, 'updated' => 2, 'skipped' => 0 ) ),
			'user_audit'      => array( 'status' => 'PASSED' ),
			'note'            => '<script>alert(1)</script>',
		) );
		$this->assertTrue( strpos( $html, 'dir="rtl"' ) !== false, 'Printable report must be RTL' );
		$this->assertTrue( strpos( $html, '98%' ) !== false, 'Printable report must display Integrity Score' );
		$this->assertFalse( strpos( $html, '<script>alert(1)</script>' ) !== false, 'Printable report must escape raw HTML/XSS' );

		$diag = SM_Report_Builder::build_diagnostics_text( SM_Health_Check::run() );
		$this->assertTrue( strpos( $diag, 'Site Mover System Diagnostics' ) !== false, 'Diagnostics text must contain standard header' );
	}

	public function test_v70_13_health_check_v70_expanded_diagnostics() {
		$checks = SM_Health_Check::run();
		foreach ( array( 'image_engine', 'openssl_aes_gcm', 'max_input_vars', 'rest_permalinks', 'wp_cron', 'object_cache' ) as $k ) {
			$this->assertTrue( isset( $checks[ $k ] ), 'Health check must include v7.0 check: ' . $k );
		}
	}

	public function test_v70_14_encrypted_zip_export_inspect_and_import_roundtrip() {
		wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'مقاله رمزنگاری‌شده', 'post_name' => 'enc-article', 'post_content' => 'محتوای امن', 'post_status' => 'publish' ) );
		$pass     = 'StrongVaultKey#2026';
		$exporter = new SM_Exporter();
		$exp      = $exporter->build_export_zip( array(
			'features'              => array( 'posts', 'audit_verification' ),
			'encryption_passphrase' => $pass,
		) );
		$this->assertTrue( ! empty( $exp['success'] ) && ! empty( $exp['encrypted'] ), 'Encrypted ZIP export must succeed and flag encrypted=true' );

		$zip_path = $exp['zip_path'];
		$importer = new SM_Importer();

		// Inspect without passphrase -> must fail with encrypted=true
		$no_pass = $importer->inspect_zip_bundle( $zip_path, '' );
		$this->assertFalse( ! empty( $no_pass['success'] ), 'Encrypted ZIP must reject empty passphrase' );
		$this->assertTrue( ! empty( $no_pass['encrypted'] ), 'Rejection must signal encrypted=true' );

		// Inspect with wrong passphrase -> must fail
		$bad_pass = $importer->inspect_zip_bundle( $zip_path, 'WrongPassword123' );
		$this->assertFalse( ! empty( $bad_pass['success'] ), 'Encrypted ZIP must reject wrong passphrase' );

		// Reset clean destination & import with correct passphrase
		SM_Mock_State::reset( 'https://newshop.example.com' );
		$imp = $importer->run_zip_import( $zip_path, array(
			'features'   => array( 'posts' ),
			'passphrase' => $pass,
			'dry_run'    => false,
		) );
		$this->assertTrue( ! empty( $imp['success'] ), 'Encrypted ZIP import with valid passphrase must succeed' );
		$this->assertEquals( 1, (int) $imp['stats']['posts']['created'], 'Decrypted post must be imported' );
		$this->assertTrue( ! empty( $imp['journal_id'] ), 'Real import must persist a rollback journal_id' );
		$this->assertTrue( isset( $imp['integrity_score'] ) && (int) $imp['integrity_score'] >= 90, 'Clean import must compute a high integrity_score' );
		SM_Security::cleanup_directory( dirname( $zip_path ) );
	}

	public function test_v70_15_import_conflict_policy_skip_update_merge_meta() {
		$existing_id = wp_insert_post( array(
			'post_type'    => 'post',
			'post_title'   => 'عنوان اصلی مقصد',
			'post_name'    => 'shared-article',
			'post_content' => 'محتوای اصلی مقصد',
			'post_status'  => 'publish',
		) );
		update_post_meta( $existing_id, 'existing_key', 'keep_me' );

		$remapper = new SM_URL_Remapper( 'https://old.test', 'https://new.test' );
		$incoming = array(
			array(
				'old_id'       => 501,
				'post_title'   => 'عنوان جدید مبدا',
				'post_name'    => 'shared-article',
				'post_content' => 'محتوای جدید مبدا',
				'post_excerpt' => '',
				'post_status'  => 'publish',
				'post_author'  => 1,
				'custom_meta'  => array( 'added_meta_key' => 'merged_value' ),
			),
		);

		// 1. Policy: skip
		$imp_skip = new SM_Importer();
		$imp_skip->set_conflict_policy( 'skip' );
		$s1 = $imp_skip->import_posts( $incoming, $remapper, 1, false, array( 'posts' => true ) );
		$this->assertEquals( 1, $s1['skipped'], 'skip policy must skip duplicate post' );
		$this->assertEquals( 'عنوان اصلی مقصد', SM_Mock_State::$posts[ $existing_id ]->post_title, 'skip policy must not alter title' );

		// 2. Policy: merge_meta
		$imp_merge = new SM_Importer();
		$imp_merge->set_conflict_policy( 'merge_meta' );
		$s2 = $imp_merge->import_posts( $incoming, $remapper, 1, false, array( 'posts' => true ) );
		$this->assertEquals( 1, $s2['updated'], 'merge_meta policy must count updated' );
		$this->assertEquals( 'عنوان اصلی مقصد', SM_Mock_State::$posts[ $existing_id ]->post_title, 'merge_meta must preserve existing post title' );
		$this->assertEquals( 'merged_value', get_post_meta( $existing_id, 'added_meta_key', true ), 'merge_meta must add missing custom meta' );

		// 3. Policy: update
		$imp_upd = new SM_Importer();
		$imp_upd->set_conflict_policy( 'update' );
		$s3 = $imp_upd->import_posts( $incoming, $remapper, 1, false, array( 'posts' => true ) );
		$this->assertEquals( 1, $s3['updated'], 'update policy must count updated' );
		$this->assertEquals( 'عنوان جدید مبدا', SM_Mock_State::$posts[ $existing_id ]->post_title, 'update policy must overwrite post title' );
	}

	public function test_v70_16_nav_menus_and_site_settings_migration() {
		$src_page_id = wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'درباره ما', 'post_name' => 'about-us', 'post_status' => 'publish' ) );
		update_option( 'blogdescription', 'فروشگاه تمیز حرفه‌ای' );
		update_option( 'woocommerce_currency', 'IRT' );
		update_option( 'page_on_front', $src_page_id );

		$menu_id = wp_create_nav_menu( 'منوی اصلی' );
		set_theme_mod( 'nav_menu_locations', array( 'primary' => $menu_id ) );
		wp_update_nav_menu_item( $menu_id, 0, array(
			'menu-item-title'     => 'درباره ما',
			'menu-item-type'      => 'post_type',
			'menu-item-object'    => 'page',
			'menu-item-object-id' => $src_page_id,
		) );
		wp_update_nav_menu_item( $menu_id, 0, array(
			'menu-item-title' => 'لینک سفارشی',
			'menu-item-type'  => 'custom',
			'menu-item-url'   => 'https://oldshop.example.com/promo',
		) );

		$exporter  = new SM_Exporter();
		$exp_menus = $exporter->export_nav_menus();
		$exp_set   = $exporter->export_site_settings();
		$this->assertEquals( 1, count( $exp_menus['menus'] ), 'Exported nav_menus must include primary menu' );
		$this->assertEquals( 'IRT', $exp_set['options']['woocommerce_currency'], 'Site settings must export woocommerce_currency' );

		// Import into fresh destination
		SM_Mock_State::reset( 'https://newshop.example.com' );
		$dest_page_id = wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'درباره ما', 'post_name' => 'about-us', 'post_status' => 'publish' ) );
		$mapper       = new SM_ID_Mapper();
		$mapper->set( 'page', $src_page_id, $dest_page_id );
		$remapper = new SM_URL_Remapper( 'https://oldshop.example.com', 'https://newshop.example.com' );
		$importer = new SM_Importer( null, $mapper );

		$m_stats = $importer->import_nav_menus( $exp_menus, $remapper, false, true );
		$s_cnt   = $importer->import_site_settings( $exp_set, false );

		$this->assertEquals( 1, $m_stats['menus'], 'Nav menu must be created on destination' );
		$this->assertEquals( 2, $m_stats['items'], 'Both nav menu items must be created' );
		$this->assertTrue( $s_cnt >= 3, 'Site settings & page_on_front ref must be restored' );
		$this->assertEquals( $dest_page_id, (int) get_option( 'page_on_front' ), 'page_on_front must remap to new destination page ID' );

		$dest_menus = wp_get_nav_menus();
		$dest_items = wp_get_nav_menu_items( $dest_menus[0]->term_id );
		$this->assertEquals( $dest_page_id, (int) $dest_items[0]->object_id, 'Menu page item must remap to destination page ID' );
		$this->assertEquals( 'https://newshop.example.com/promo', $dest_items[1]->url, 'Custom menu item URL must remap domain' );
	}

	public function test_v70_17_importer_mobile_key_and_product_seo_primary_cat() {
		$uid = wp_insert_user( array( 'user_login' => 'mobuser', 'user_email' => 'mob@test.com', 'role' => 'customer' ) );
		update_user_meta( $uid, 'mobile', '09129998877' );

		$mapper   = new SM_ID_Mapper();
		$mapper->set( 'term', 77, 770 );
		$importer = new SM_Importer( null, $mapper );
		$found    = $importer->find_existing_user_by_business_key( '', '09129998877' );
		$this->assertTrue( $found && (int) $found->ID === $uid, 'find_existing_user_by_business_key must match mobile user_meta key' );

		$remapper    = new SM_URL_Remapper( 'https://old.test', 'https://new.test' );
		$pending_rel = array();
		$pstats      = $importer->import_products(
			array(
				array(
					'old_id'       => 801,
					'post_title'   => 'محصول تست سئو',
					'post_name'    => 'seo-prod',
					'post_content' => 'توضیح',
					'post_excerpt' => '',
					'post_status'  => 'evil_status',
					'post_author'  => 1,
					'product_type' => 'simple',
					'meta'         => array( '_sku' => 'SEO-801', '_regular_price' => '50000' ),
					'seo_meta'     => array(
						'_yoast_wpseo_primary_product_cat' => '77',
						'rank_math_primary_product_cat'    => '77',
					),
				),
			),
			$remapper,
			false,
			$pending_rel,
			array( 'products' => true, 'seo_meta' => true )
		);
		$this->assertEquals( 1, $pstats['created'], 'Product must be created' );
		$new_pid = $mapper->get( 'product', 801 );
		$this->assertEquals( 'publish', SM_Mock_State::$posts[ $new_pid ]->post_status, 'Invalid product post_status must be sanitized to publish' );
		$this->assertEquals( 770, (int) get_post_meta( $new_pid, '_yoast_wpseo_primary_product_cat', true ), 'Yoast primary product_cat must remap to new term ID' );
		$this->assertEquals( 770, (int) get_post_meta( $new_pid, 'rank_math_primary_product_cat', true ), 'Rank Math primary product_cat must remap to new term ID' );
	}

	public function test_v70_18_importer_second_pass_post_parents_out_of_order() {
		$mapper   = new SM_ID_Mapper();
		$importer = new SM_Importer( null, $mapper );
		$remapper = new SM_URL_Remapper( 'https://old.test', 'https://new.test' );
		$pending  = array();

		// Child appears BEFORE parent in input array
		$importer->import_posts(
			array(
				array( 'old_id' => 302, 'post_parent' => 301, 'post_title' => 'فرزند', 'post_name' => 'child-oo', 'post_content' => 'C', 'post_excerpt' => '', 'post_status' => 'publish', 'post_author' => 1 ),
				array( 'old_id' => 301, 'post_parent' => 0, 'post_title' => 'والد', 'post_name' => 'parent-oo', 'post_content' => 'P', 'post_excerpt' => '', 'post_status' => 'publish', 'post_author' => 1 ),
			),
			$remapper,
			1,
			false,
			array( 'posts' => true ),
			$pending
		);
		$importer->apply_pending_post_parents( $pending );
		$new_parent = $mapper->get( 'post', 301 );
		$new_child  = $mapper->get( 'post', 302 );
		$this->assertEquals( $new_parent, (int) SM_Mock_State::$posts[ $new_child ]->post_parent, '2nd-pass apply_pending_post_parents must resolve out-of-order parent post IDs' );
	}

	public function test_v70_19_verifier_integrity_score_and_media_link_audit() {
		SM_Mock_State::$site_url = 'https://newshop.example.com';
		$pid = wp_insert_post( array(
			'post_type'    => 'post',
			'post_title'   => 'پست با لینک قدیمی',
			'post_content' => '<a href="https://oldshop.example.com/old-page">لینک</a>',
			'post_status'  => 'publish',
		) );
		update_post_meta( $pid, '_thumbnail_id', 999999 ); // Broken missing attachment

		$verifier = new SM_Verifier();
		$audit    = $verifier->verify_media_and_link_integrity( 'https://oldshop.example.com', array( $pid ), true );
		$this->assertEquals( 'WARNING', $audit['status'], 'Audit must warn on leftover old-domain URL and broken thumbnail' );
		$this->assertEquals( 1, $audit['leftover_url_count'], 'Must detect 1 post with leftover old domain' );
		$this->assertEquals( 1, $audit['broken_thumb_count'], 'Must detect 1 broken thumbnail' );

		$score = SM_Verifier::compute_integrity_score(
			array( 'status' => 'PASSED' ),
			array( 'status' => 'PASSED', 'warnings' => array() ),
			array( 'status' => 'PASSED', 'mismatches' => array() ),
			$audit
		);
		$this->assertTrue( $score < 100 && $score >= 70, 'Integrity score must deduct points for leftover URLs / broken thumbnails' );
	}

	public function test_v70_20_sync_diff_page_template_parent_image_numbers_and_seo() {
		$parent_a = wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'Parent A', 'post_name' => 'parent-a', 'post_status' => 'publish' ) );
		$p1       = wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'Landing', 'post_name' => 'landing', 'post_status' => 'publish', 'post_parent' => 0 ) );
		$p2       = wp_insert_post( array( 'post_type' => 'page', 'post_title' => 'Landing', 'post_name' => 'landing', 'post_status' => 'publish', 'post_parent' => $parent_a ) );
		update_post_meta( $p1, '_wp_page_template', 'default' );
		update_post_meta( $p2, '_wp_page_template', 'template-fullwidth.php' );

		$fp1 = SM_Sync_Diff::compute_post_fingerprint( get_post( $p1 ), array( 'status_dates' => true, 'title_content' => true ) );
		$fp2 = SM_Sync_Diff::compute_post_fingerprint( get_post( $p2 ), array( 'status_dates' => true, 'title_content' => true ) );
		$this->assertTrue( $fp1['hash'] !== $fp2['hash'], 'Page template & post_parent changes must alter fingerprint hash' );

		// Numbered images shoe-1.jpg vs shoe-2.jpg must NOT collide
		$img1 = wp_insert_attachment( array(), SM_Mock_State::$upload_basedir . '/shoe-1.jpg' );
		$img2 = wp_insert_attachment( array(), SM_Mock_State::$upload_basedir . '/shoe-2.jpg' );
		$pr1  = wp_insert_post( array( 'post_type' => 'product', 'post_title' => 'Shoe', 'post_name' => 'shoe', 'post_status' => 'publish' ) );
		$pr2  = wp_insert_post( array( 'post_type' => 'product', 'post_title' => 'Shoe', 'post_name' => 'shoe', 'post_status' => 'publish' ) );
		update_post_meta( $pr1, '_thumbnail_id', $img1 );
		update_post_meta( $pr2, '_thumbnail_id', $img2 );
		$fpr1 = SM_Sync_Diff::compute_post_fingerprint( get_post( $pr1 ), array( 'featured_image' => true ) );
		$fpr2 = SM_Sync_Diff::compute_post_fingerprint( get_post( $pr2 ), array( 'featured_image' => true ) );
		$this->assertTrue( $fpr1['hash'] !== $fpr2['hash'], 'shoe-1.jpg vs shoe-2.jpg must produce different fingerprints' );

		// AIOSEO title change must alter SEO hash
		update_post_meta( $pr1, '_aioseo_title', 'Title One' );
		update_post_meta( $pr2, '_aioseo_title', 'Title Two' );
		$fps1 = SM_Sync_Diff::compute_post_fingerprint( get_post( $pr1 ), array( 'seo_meta' => true, 'featured_image' => false ) );
		$fps2 = SM_Sync_Diff::compute_post_fingerprint( get_post( $pr2 ), array( 'seo_meta' => true, 'featured_image' => false ) );
		$this->assertTrue( $fps1['seo_hash'] !== $fps2['seo_hash'], 'AIOSEO meta changes must change seo_hash' );
	}

	public function test_v70_21_sync_diff_hierarchical_path_and_orphan_detection() {
		$source = array(
			'page' => array(
				'id'     => 'page',
				'entity' => 'page',
				'title'  => 'Pages',
				'items'  => array(
					array( 'id' => 1, 'slug' => 'about', 'parent_slug' => '', 'path_key' => 'about', 'title' => 'About Root', 'hash' => 'h_root' ),
					array( 'id' => 2, 'slug' => 'about', 'parent_slug' => 'company', 'path_key' => 'company/about', 'title' => 'Company About', 'hash' => 'h_child' ),
				),
			),
		);
		$dest = array(
			'page' => array(
				'items' => array(
					array( 'id' => 101, 'slug' => 'about', 'parent_slug' => '', 'path_key' => 'about', 'title' => 'About Root', 'hash' => 'h_root' ),
					array( 'id' => 102, 'slug' => 'about', 'parent_slug' => 'company', 'path_key' => 'company/about', 'title' => 'Company About', 'hash' => 'h_child_old' ),
					array( 'id' => 199, 'slug' => 'extra-dest', 'parent_slug' => '', 'path_key' => 'extra-dest', 'title' => 'Extra Orphan', 'hash' => 'h_orph' ),
				),
			),
		);
		$diff = SM_Sync_Diff::compare_inventories( $source, $dest );
		$this->assertEquals( 2, $diff['summary']['total'], 'Total source items must be 2' );
		$this->assertEquals( 1, $diff['summary']['synced'], 'Root /about must match as synced' );
		$this->assertEquals( 1, $diff['summary']['outdated'], 'Nested /company/about must match independently as outdated' );
		$this->assertEquals( 1, $diff['summary']['orphans'], 'Extra destination-only page must be flagged as 1 orphan' );
	}

	public function test_v70_22_sync_engine_preserves_variable_product_type_and_visibility() {
		$secret = str_repeat( 'v', 32 );
		SM_Sync_Engine::save_settings( array( 'mode' => 'destination', 'shared_secret' => $secret ) );

		$payload = array(
			'entity'      => 'product',
			'action'      => 'upsert',
			'source_site' => 'https://oldshop.example.com',
			'data'        => array(
				'old_id'             => 505,
				'post_type'          => 'product',
				'post_name'          => 'tshirt-var',
				'post_title'         => 'تی‌شرت متغیر',
				'post_content'       => 'توضیحات',
				'post_status'        => 'publish',
				'sku'                => 'TSHIRT-VAR',
				'product_type'       => 'variable',
				'product_visibility' => array( 'featured' ),
				'product_meta'       => array( '_sku' => 'TSHIRT-VAR' ),
				'variations'         => array(
					array(
						'old_id'      => 506,
						'sku'         => 'TSHIRT-VAR-L',
						'post_title'  => 'تی‌شرت سایز L',
						'post_status' => 'publish',
						'menu_order'  => 0,
						'meta'        => array( '_sku' => 'TSHIRT-VAR-L', '_regular_price' => '450000' ),
					),
				),
			),
		);
		$raw = SM_Security::safe_json_encode( $payload );
		$ts  = (string) time();
		$nc  = 'nonceVarProd1234567890';
		$sig = SM_Sync_Engine::compute_signature( $ts, $nc, $raw, $secret );

		$engine = new SM_Sync_Engine();
		$resp   = $engine->rest_handle_sync( new WP_REST_Request( array(
			'x-sm-timestamp' => $ts,
			'x-sm-nonce'     => $nc,
			'x-sm-signature' => $sig,
			'x-sm-source'    => 'https://oldshop.example.com',
		), $raw ) );

		$data = $resp->get_data();
		$this->assertTrue( ! empty( $data['success'] ) && ! empty( $data['dest_id'] ), 'Variable product live sync must succeed' );
		$dest_pid = (int) $data['dest_id'];
		$ptypes   = wp_get_object_terms( $dest_pid, 'product_type', array( 'fields' => 'slugs' ) );
		$vis      = wp_get_object_terms( $dest_pid, 'product_visibility', array( 'fields' => 'slugs' ) );
		$this->assertEquals( array( 'variable' ), $ptypes, 'Synced variable product must keep product_type=variable' );
		$this->assertEquals( array( 'featured' ), $vis, 'Synced product must keep product_visibility=featured' );
	}

	public function test_v70_23_sync_engine_failed_queue_preserves_trash_action_and_backoff() {
		$secret = str_repeat( 'f', 32 );
		$settings = SM_Sync_Engine::save_settings( array(
			'mode'             => 'source',
			'remote_url'       => 'http://127.0.0.1:8080',
			'shared_secret'    => $secret,
			'allow_local_sync' => true,
		) );
		SM_Mock_State::$http_force_fail = true;

		$engine = new SM_Sync_Engine();
		$res    = $engine->sync_single_item( 'trash', 4242, $settings, array( 'post_type' => 'product', 'slug' => 'gone-item', 'action' => 'trash' ) );
		$this->assertFalse( ! empty( $res['success'] ), 'Simulated failed trash push must return failure' );

		$q     = SM_Sync_Engine::get_failed_queue();
		$q_key = substr( md5( 'http://127.0.0.1:8080' ), 0, 8 ) . ':trash:4242';
		$this->assertTrue( isset( $q[ $q_key ] ), 'Failed trash item must be stored in dead-letter queue' );
		$this->assertEquals( 'trash', $q[ $q_key ]['action'], 'Failed queue MUST preserve action=trash instead of overwriting with upsert' );
		$this->assertTrue( ! empty( $q[ $q_key ]['next_retry_at'] ) && $q[ $q_key ]['next_retry_at'] > time(), 'Failed queue must schedule future exponential backoff timestamp' );

		// Respect-backoff automated retry must skip item whose timer has not elapsed
		SM_Mock_State::$http_force_fail = false;
		$auto_res = $engine->retry_failed_queue( true, 5 );
		$this->assertEquals( 0, $auto_res['retried'], 'Automated backoff retry must skip items still inside backoff window' );
		$this->assertEquals( 1, $auto_res['skipped_backoff'], 'Skipped backoff counter must be 1' );

		// Manual retry (respect_backoff = false) must retry immediately and succeed
		$man_res = $engine->retry_failed_queue( false, 5 );
		$this->assertEquals( 1, $man_res['succeeded'], 'Manual retry must immediately retry and clear succeeded item' );
	}

	public function test_v70_24_sync_engine_coupons_reviews_and_trash_orphan() {
		$secret = str_repeat( 'c', 32 );
		SM_Sync_Engine::save_settings( array( 'mode' => 'destination', 'shared_secret' => $secret ) );
		$engine = new SM_Sync_Engine();

		$dispatch = function ( $payload, $nonce ) use ( $engine, $secret ) {
			$raw = SM_Security::safe_json_encode( $payload );
			$ts  = (string) time();
			$sig = SM_Sync_Engine::compute_signature( $ts, $nonce, $raw, $secret );
			return $engine->rest_handle_sync( new WP_REST_Request( array(
				'x-sm-timestamp' => $ts,
				'x-sm-nonce'     => $nonce,
				'x-sm-signature' => $sig,
				'x-sm-source'    => 'https://oldshop.example.com',
			), $raw ) )->get_data();
		};

		// 1. Coupon sync
		$c_res = $dispatch( array(
			'entity' => 'coupon',
			'action' => 'upsert',
			'data'   => array(
				'old_id'      => 901,
				'code'        => 'VIP2026',
				'post_status' => 'publish',
				'meta'        => array( 'discount_type' => 'percent', 'coupon_amount' => '20' ),
			),
		), 'nonceCouponSync12345678' );
		$this->assertTrue( ! empty( $c_res['success'] ), 'Coupon live sync must succeed' );
		$this->assertEquals( '20', get_post_meta( (int) $c_res['dest_id'], 'coupon_amount', true ), 'Coupon meta must be stored' );

		// 2. Review sync linked to destination product
		$prod_id = wp_insert_post( array( 'post_type' => 'product', 'post_title' => 'P1', 'post_name' => 'p1', 'post_status' => 'publish' ) );
		update_post_meta( $prod_id, '_sm_source_product_id', 701 );
		$r_res = $dispatch( array(
			'entity' => 'review',
			'action' => 'upsert',
			'data'   => array(
				'old_id'               => 902,
				'product_old_id'       => 701,
				'comment_author'       => 'رضا',
				'comment_author_email' => 'reza@example.com',
				'comment_content'      => 'عالی بود!',
				'rating'               => 5,
				'verified'             => 1,
			),
		), 'nonceReviewSync12345678' );
		$this->assertTrue( ! empty( $r_res['success'] ), 'Product review live sync must succeed' );
		$this->assertEquals( 5, (int) get_comment_meta( (int) $r_res['dest_id'], 'rating', true ), 'Review rating must be saved' );

		// 3. Trash orphan post
		$orph_id = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'Orphan Post', 'post_status' => 'publish' ) );
		$o_res   = $dispatch( array(
			'entity' => 'trash_orphan',
			'action' => 'trash_orphan',
			'data'   => array( 'target_entity' => 'post', 'dest_id' => $orph_id, 'post_type' => 'post' ),
		), 'nonceOrphanTrash1234567' );
		$this->assertTrue( ! empty( $o_res['success'] ), 'Trash orphan on post must succeed' );
		$this->assertEquals( 'trash', SM_Mock_State::$posts[ $orph_id ]->post_status, 'Orphan post must be moved to trash' );

		// 4. Trash orphan MUST refuse user entity
		$bad_o = $dispatch( array(
			'entity' => 'trash_orphan',
			'action' => 'trash_orphan',
			'data'   => array( 'target_entity' => 'user', 'dest_id' => 1 ),
		), 'nonceOrphanBlock1234567' );
		$this->assertFalse( ! empty( $bad_o['success'] ), 'Trash orphan MUST reject user entity for safety' );
	}

	public function test_v70_25_feature_registry_and_shipping_class_enabled() {
		$feats = SM_Feature_Registry::get_features();
		$this->assertTrue( isset( $feats['nav_menus'] ), 'Feature registry must include nav_menus' );
		$this->assertTrue( isset( $feats['site_settings'] ) && false === $feats['site_settings']['default'], 'site_settings must be opt-in (default=false)' );
		$this->assertTrue( isset( $feats['redirect_map'] ), 'Feature registry must include redirect_map' );
		$this->assertFalse( in_array( 'product_shipping_class', SM_Meta_Scanner::EXCLUDED_CPT_TAXONOMIES, true ), 'product_shipping_class must not be excluded in SM_Meta_Scanner' );
		$this->assertFalse( in_array( 'product_shipping_class', SM_Sync_Diff::EXCLUDED_SYNC_TAXONOMIES, true ), 'product_shipping_class must not be excluded in SM_Sync_Diff' );
	}

	public function test_v70_26_zip_symlink_and_manifest_path_traversal_blocked() {
		$sym_zip = SM_Mock_State::$upload_basedir . '/symlink_check.zip';
		$zs      = new ZipArchive();
		$zs->open( $sym_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
		$zs->addFromString( 'regular.txt', 'hello' );
		$zs->setExternalAttributesName( 'regular.txt', ZipArchive::OPSYS_UNIX, 0100644 << 16 );
		$zs->addFromString( 'evil_link.txt', '/etc/passwd' );
		$zs->setExternalAttributesName( 'evil_link.txt', ZipArchive::OPSYS_UNIX, 0120777 << 16 );
		$zs->close();

		$zs_read = new ZipArchive();
		$zs_read->open( $sym_zip );
		$this->assertFalse( SM_Security::is_zip_entry_symlink( $zs_read, 0 ), 'Regular Unix file entry must not be flagged as symlink' );
		$this->assertTrue( SM_Security::is_zip_entry_symlink( $zs_read, 1 ), 'Unix symlink entry (0120000) must be detected' );
		$zs_read->close();

		$importer = new SM_Importer();
		$sym_res  = $importer->inspect_zip_bundle( $sym_zip );
		$this->assertFalse( ! empty( $sym_res['success'] ), 'ZIP containing a Unix symlink entry must be rejected by inspect_zip_bundle' );
		@unlink( $sym_zip );

		$bad_zip = SM_Mock_State::$upload_basedir . '/traversal_manifest.zip';
		$z       = new ZipArchive();
		$z->open( $bad_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
		$z->addFromString( 'manifest.json', json_encode( array(
			'schema_version' => '7.0.0',
			'checksums'      => array( '../wp-config.php' => str_repeat( 'a', 64 ) ),
		) ) );
		$z->close();

		$res = $importer->inspect_zip_bundle( $bad_zip );
		$this->assertFalse( ! empty( $res['success'] ), 'Manifest checksum with ../ path traversal must be rejected' );
		@unlink( $bad_zip );
	}

	public function test_v70_27_version_consistency_700() {
		$root      = dirname( __DIR__ );
		$main_php  = file_get_contents( $root . '/site-mover.php' );
		$readme    = file_get_contents( $root . '/readme.txt' );
		$pot       = file_get_contents( $root . '/languages/site-mover.pot' );
		$uninstall = file_get_contents( $root . '/uninstall.php' );

		$this->assertTrue( strpos( $main_php, "define( 'SM_VERSION', '7.1.0' );" ) !== false, 'SM_VERSION must be 7.1.0' );
		$this->assertTrue( strpos( $main_php, 'Version:           7.1.0' ) !== false, 'Plugin header Version must be 7.1.0' );
		$this->assertTrue( strpos( $readme, 'Stable tag: 7.1.0' ) !== false, 'readme.txt Stable tag must be 7.1.0' );
		$this->assertTrue( strpos( $readme, '= 7.1.0 =' ) !== false, 'readme.txt changelog must include 7.1.0 section' );
		$this->assertTrue( strpos( $pot, 'Site Mover 7.1.0' ) !== false, '.pot version must be 7.1.0' );
		foreach ( array( 'sm_migration_history', 'sm_import_journals', 'sm_import_journal_', 'sm_saved_profiles', 'sm_sync_targets', 'sm_schedule_settings', 'sm_notification_settings' ) as $opt ) {
			$this->assertTrue( strpos( $uninstall, $opt ) !== false, 'uninstall.php must clean up option: ' . $opt );
		}
	}

	// =========================================================================
	// 5-PERSONA STRICT AUDIT REGRESSION SUITE (v7.0.0)
	// =========================================================================

	public function test_audit_01_ssrf_cloud_metadata_and_obfuscated_urls() {
		$this->assertTrue( SM_Security::is_cloud_metadata_url( 'http://169.254.169.254/latest/meta-data/' ), 'AWS/GCP IMDS IPv4 must be flagged as cloud metadata' );
		$this->assertTrue( SM_Security::is_cloud_metadata_url( 'http://metadata.google.internal/computeMetadata/v1/' ), 'GCP metadata hostname must be flagged' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://169.254.169.254/' ), 'is_safe_remote_url must block cloud metadata' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://0251.0376.0251.0376/' ), 'Octal IP notation must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://0xa9fea9fe/' ), 'Hex IP notation must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'https://example.com\\@127.0.0.1/' ), 'Backslash URL confusion must be blocked' );
		$this->assertFalse( SM_Security::is_safe_remote_url( 'http://[::ffff:169.254.169.254]/' ), 'IPv4-mapped IPv6 metadata must be blocked' );

		SM_Sync_Engine::save_settings( array(
			'mode'             => 'source',
			'remote_url'       => 'http://169.254.169.254',
			'shared_secret'    => str_repeat( 's', 32 ),
			'allow_local_sync' => true,
		) );
		$engine = new SM_Sync_Engine();
		$res    = $engine->send_signed_request( '/ping', array( 'ping' => true ), null, 'ping', 'http://169.254.169.254' );
		$this->assertFalse( ! empty( $res['success'] ), 'send_signed_request must block cloud metadata even when allow_local_sync is true' );
	}

	public function test_audit_02_privileged_role_guard_and_double_extension_zip() {
		$this->assertFalse( SM_Security::is_safe_zip_entry_path( 'media/shell.php.jpg' ), 'Double extension .php.jpg must be blocked in ZIP' );
		$this->assertFalse( SM_Security::is_safe_zip_entry_path( 'media/avatar.phtml.png' ), 'Double extension .phtml.png must be blocked in ZIP' );
		$this->assertFalse( SM_Security::is_safe_zip_entry_path( 'media/web.config' ), 'web.config must be blocked in ZIP' );
		$this->assertFalse( SM_Security::is_safe_zip_entry_path( 'media/evil.phar.gif' ), 'Double extension .phar.gif must be blocked in ZIP' );
		$this->assertTrue( SM_Security::is_safe_zip_entry_path( 'media/product-photo.v2.jpg' ), 'Normal multi-dot image filename must stay allowed' );

		$roles = SM_Security::sanitize_allowed_roles( array( 'administrator', 'super_admin', 'customer' ), false );
		$this->assertEquals( array( 'customer' ), $roles, 'Forbidden admin roles must be stripped' );
		$user = new WP_User( array( 'ID' => 99, 'roles' => array( 'administrator' ) ) );
		$this->assertFalse( SM_Security::is_user_eligible_for_migration( $user, array( 'customer' ) ), 'Administrator must never be eligible for migration' );
	}

	public function test_audit_03_crypto_verifier_iterations_and_public_random() {
		$hex = SM_Crypto::secure_random_hex( 16 );
		$this->assertTrue( is_string( $hex ) && 32 === strlen( $hex ), 'secure_random_hex must be public and return 32 hex chars' );

		$verifier = SM_Crypto::create_passphrase_verifier( 'StrongPass!123' );
		$this->assertTrue( SM_Crypto::verify_passphrase( 'StrongPass!123', $verifier ), 'Valid passphrase must verify' );

		$tampered_iters = $verifier;
		$tampered_iters['iterations'] = 10;
		$this->assertFalse( SM_Crypto::verify_passphrase( 'StrongPass!123', $tampered_iters ), 'Verifier with downgraded iterations must be rejected' );

		$env = SM_Crypto::encrypt_string( '{"ok":true}', 'StrongPass!123' );
		$this->assertTrue( is_string( $env ) && SM_Crypto::is_encrypted_payload( $env ), 'AES-256-GCM envelope must be created' );
		$raw = base64_decode( substr( $env, strlen( SM_Crypto::MAGIC_HEADER ) ), true );
		$raw[30] = chr( ord( $raw[30] ) ^ 0xFF );
		$bad_env = SM_Crypto::MAGIC_HEADER . base64_encode( $raw );
		$this->assertFalse( SM_Crypto::decrypt_string( $bad_env, 'StrongPass!123' ), 'Tampered GCM auth tag must be rejected' );

		$k1 = str_repeat( 'a', 32 );
		$k2 = str_repeat( 'b', 32 );
		SM_Crypto::set_anonymization_key( $k1 );
		$a1 = SM_Crypto::anonymize_email( 'ali@example.com', 'seed-alpha' );
		$a2 = SM_Crypto::anonymize_email( 'ali@example.com', 'seed-beta' );
		SM_Crypto::set_anonymization_key( $k2 );
		$a3 = SM_Crypto::anonymize_email( 'ali@example.com', 'seed-alpha' );
		$this->assertEquals( $a1, $a2, 'Same email under same HMAC key must anonymize deterministically' );
		$this->assertTrue( $a1 !== $a3, 'HMAC anonymize_email must differ across distinct anonymization keys' );
	}

	public function test_audit_04_redirects_injection_neutralization() {
		$rmap = new SM_Redirects();
		$rmap->record( '/old-item/', 'https://newshop.example.com/new-item/', 'product', 301 );
		$rmap->record( '=CMD|calc!A0', 'https://newshop.example.com/+1+2', 'post', 301 );
		$rmap->record( "/bad\nHeader set X-Evil 1", "https://newshop.example.com/ok\";evil{}", 'page', 301 );

		$csv = $rmap->export_format( 'csv' );
		$this->assertTrue( strpos( $csv['content'], "'=CMD" ) !== false || strpos( $csv['content'], "'/=CMD" ) !== false || strpos( $csv['content'], "/=CMD" ) !== false, 'CSV export must neutralize formula injection payloads safely' );

		$ng = $rmap->export_format( 'nginx' );
		$this->assertFalse( strpos( $ng['content'], "\nHeader set" ) !== false, 'Nginx export must strip newline directive injection' );
		$this->assertFalse( strpos( $ng['content'], 'evil{}' ) !== false, 'Nginx export must strip braces/semicolons' );
		$this->assertTrue( strpos( $ng['content'], '/old-item/' ) !== false, 'Normal redirect path must remain intact in Nginx export' );

		$ht = $rmap->export_format( 'htaccess' );
		$this->assertFalse( strpos( $ht['content'], "\nHeader set" ) !== false, 'htaccess export must strip newline directive injection' );
	}

	public function test_audit_05_report_builder_redacts_secrets() {
		$html = SM_Report_Builder::build_printable_html( array(
			'source_site'           => 'https://oldshop.example.com',
			'shared_secret'         => 'SUPER_SECRET_SYNC_TOKEN_9876543210',
			'encryption_passphrase' => 'MyTopSecretPass!',
			'settings'              => array( 'shared_secret' => 'NESTED_SECRET_XYZ_123456789' ),
			'stats'                 => array( 'posts' => array( 'created' => 5 ) ),
		) );
		$this->assertFalse( strpos( $html, 'SUPER_SECRET_SYNC_TOKEN_9876543210' ) !== false, 'HTML report must redact top-level shared_secret' );
		$this->assertFalse( strpos( $html, 'MyTopSecretPass!' ) !== false, 'HTML report must redact encryption_passphrase' );
		$this->assertFalse( strpos( $html, 'NESTED_SECRET_XYZ_123456789' ) !== false, 'HTML report must redact nested shared_secret' );
	}

	public function test_audit_06_url_remapper_boundaries_ports_and_gallery() {
		$remapper = new SM_URL_Remapper( 'https://oldshop.example.com:8443', 'https://newshop.example.com' );
		$remapper->register_attachment_id( 11, 211 );
		$remapper->register_attachment_id( 12, 212 );
		$in  = '<a href="https://oldshop.example.com:8443/shop">A</a> '
			. '<a href="https://oldshop.example.com.evil.com/phish">B</a> '
			. '[gallery ids="11,12"] '
			. '<!-- wp:gallery {"ids":[11,12]} -->';
		$out = $remapper->remap_content( $in );
		$this->assertTrue( strpos( $out, 'https://newshop.example.com/shop' ) !== false, 'URL with port must remap cleanly' );
		$this->assertTrue( strpos( $out, 'https://oldshop.example.com.evil.com/phish' ) !== false, 'Superdomain must NOT be corrupted by prefix replacement' );
		$this->assertTrue( strpos( $out, '[gallery ids="211,212"]' ) !== false, 'Classic gallery shortcode IDs must remap' );
		$this->assertTrue( strpos( $out, '"ids":[211,212]' ) !== false, 'Gutenberg gallery IDs must remap' );
	}

	public function test_audit_07_media_filter_extract_urls_and_suffix_stripping() {
		$filter = new SM_Media_Filter();
		$html   = '<img data-src="https://oldshop.example.com/wp-content/uploads/2026/05/hero-scaled.jpg" '
			. 'srcset="https://oldshop.example.com/wp-content/uploads/2026/05/thumb-300x300.jpg 300w" />'
			. '<div style="background:url(https://oldshop.example.com/wp-content/uploads/2026/05/bg.png)"></div>';
		$urls = $filter->extract_urls_from_html( $html );
		$this->assertEquals( 3, count( $urls ), 'extract_urls_from_html must extract data-src, srcset, and CSS url() without regex errors' );
		$this->assertTrue( in_array( 'https://oldshop.example.com/wp-content/uploads/2026/05/hero-scaled.jpg', $urls, true ), 'Must capture data-src URL' );
		$this->assertTrue( in_array( 'https://oldshop.example.com/wp-content/uploads/2026/05/thumb-300x300.jpg', $urls, true ), 'Must capture srcset URL' );
	}

	public function test_audit_08_meta_filter_flat_sync_vs_raw_wp_meta() {
		$flat_user  = array( 'billing_phone' => '09121112233', 'billing_custom_arr' => array( 'a' => '1', 'b' => '2' ), 'wp_capabilities' => array( 'administrator' => true ) );
		$clean_user = SM_Meta_Filter::filter_user_meta( $flat_user, array( 'billing_custom_arr' ), true, false );
		$this->assertEquals( array( 'a' => '1', 'b' => '2' ), $clean_user['billing_custom_arr'], 'filter_user_meta with is_raw_wp_meta=false must preserve nested flat array' );
		$this->assertFalse( isset( $clean_user['wp_capabilities'] ), 'wp_capabilities must always be blocked' );

		$flat_order  = array( '_zarinpal_authority' => 'A000123', '_custom_order_arr' => array( 'x' => 10 ), '_edit_lock' => '123:1' );
		$clean_order = SM_Meta_Filter::filter_order_meta( $flat_order, array( '_custom_order_arr' ), false );
		$this->assertEquals( array( 'x' => 10 ), $clean_order['_custom_order_arr'], 'filter_order_meta with is_raw_wp_meta=false must preserve nested flat array' );
		$this->assertFalse( isset( $clean_order['_edit_lock'] ), 'Internal WP lock meta must be excluded' );
	}

	public function test_audit_09_importer_merge_meta_arrays_and_permalink_sanitize() {
		$pid = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'Keep', 'post_name' => 'merge-arr-test', 'post_status' => 'publish' ) );
		update_post_meta( $pid, 'keep_arr', array( 'orig' => 1 ) );

		$imp = new SM_Importer();
		$imp->set_conflict_policy( 'merge_meta' );
		$imp->import_posts( array(
			array(
				'old_id'      => 777,
				'post_title'  => 'New',
				'post_name'   => 'merge-arr-test',
				'post_status' => 'publish',
				'custom_meta' => array(
					'keep_arr' => array( 'overwrite' => 2 ),
					'add_arr'  => array( 'added' => 3 ),
				),
			),
		), new SM_URL_Remapper( 'https://old.test', 'https://new.test' ), 1, false, array( 'posts' => true ) );

		$this->assertEquals( array( 'orig' => 1 ), get_post_meta( $pid, 'keep_arr', true ), 'merge_meta must keep existing non-empty array' );
		$this->assertEquals( array( 'added' => 3 ), get_post_meta( $pid, 'add_arr', true ), 'merge_meta must add missing array meta' );

		$imp->import_site_settings( array( 'options' => array( 'permalink_structure' => "/%postname%/<script>alert(1)</script>\r\n" ) ), false );
		$saved_ps = (string) get_option( 'permalink_structure', '' );
		$this->assertFalse( strpos( $saved_ps, '<script>' ) !== false, 'permalink_structure must sanitize scripts/control chars' );
	}

	public function test_audit_10_rollback_skips_admins_and_existing_records() {
		$admin_id = wp_insert_user( array( 'user_login' => 'rootadmin', 'user_email' => 'root@test.com', 'role' => 'administrator' ) );
		$keep_pid = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'Existing', 'post_status' => 'publish' ) );
		$del_pid  = wp_insert_post( array( 'post_type' => 'post', 'post_title' => 'Created', 'post_status' => 'publish' ) );
		$aid      = wp_insert_attachment( array(), SM_Mock_State::$upload_basedir . '/rb-temp.jpg' );

		$jid = 'rb_audit_test';
		update_option( SM_Rollback::OPTION_JOURNALS, array(
			$jid => array(
				'journal_id'  => $jid,
				'rolled_back' => false,
				'total_items' => 3,
				'entities'    => array(
					'users'     => array( $admin_id ),
					'posts'     => array( $del_pid ),
					'media'     => array( $aid ),
					'products'  => array(),
					'pages'     => array(),
					'orders'    => array(),
					'coupons'   => array(),
					'reviews'   => array(),
					'terms'     => array(),
					'nav_menus' => array(),
				),
			),
		) );

		$res = SM_Rollback::execute_rollback( $jid, false );
		$this->assertTrue( ! empty( $res['success'] ), 'Rollback must succeed' );
		$this->assertTrue( isset( SM_Mock_State::$users[ $admin_id ] ), 'Rollback must never delete administrators' );
		$this->assertTrue( isset( SM_Mock_State::$posts[ $keep_pid ] ), 'Rollback must keep untouched posts' );
		$this->assertFalse( isset( SM_Mock_State::$posts[ $del_pid ] ), 'Rollback must delete journaled created post' );
		$this->assertFalse( isset( SM_Mock_State::$attachments[ $aid ] ), 'Rollback must delete journaled attachment' );
	}

	public function test_audit_11_sync_v2_signature_endpoint_binding_and_v1_compat() {
		$secret   = str_repeat( 'k', 32 );
		$settings = array( 'mode' => 'destination', 'shared_secret' => $secret, 'allowed_source_url' => 'https://oldshop.example.com' );
		$ts       = (string) time();
		$nonce    = 'nonceV2BindTest123456';
		$body     = SM_Security::safe_json_encode( array( 'ping' => true, 'from' => 'https://oldshop.example.com' ) );
		$sig_v1   = SM_Sync_Engine::compute_signature( $ts, $nonce, $body, $secret );
		$sig_v2   = SM_Sync_Engine::compute_signature_v2( $ts, $nonce, '/ping', 'oldshop.example.com', $body, $secret );

		$ok_v2 = SM_Sync_Engine::verify_incoming_signature( $ts, $nonce, $sig_v1, 'https://oldshop.example.com', $body, $settings, '/ping', $sig_v2 );
		$this->assertTrue( ! empty( $ok_v2['valid'] ), 'Valid v2 signature bound to /ping must pass' );

		$bad_ep = SM_Sync_Engine::verify_incoming_signature( $ts, 'nonceV2CrossEp1234567', $sig_v1, 'https://oldshop.example.com', $body, $settings, '/sync', $sig_v2 );
		$this->assertFalse( ! empty( $bad_ep['valid'] ), 'v2 signature created for /ping must be rejected on /sync' );

		$nonce_v1 = 'nonceV1CompatTest1234';
		$sig_v1_c = SM_Sync_Engine::compute_signature( $ts, $nonce_v1, $body, $secret );
		$ok_v1    = SM_Sync_Engine::verify_incoming_signature( $ts, $nonce_v1, $sig_v1_c, 'https://oldshop.example.com', $body, $settings );
		$this->assertTrue( ! empty( $ok_v1['valid'] ), 'Legacy v1 signature without v2 header must stay backwards-compatible' );
	}

	public function test_audit_12_sync_replay_lock_blocks_duplicates() {
		$rkey = 'sm_sync_rl_' . md5( 'unique-audit-nonce-12' );
		$this->assertTrue( SM_Sync_Engine::acquire_replay_lock( $rkey ), 'First acquire_replay_lock must succeed' );
		$this->assertFalse( SM_Sync_Engine::acquire_replay_lock( $rkey ), 'Second acquire_replay_lock with same nonce must fail' );
		$this->assertTrue( isset( SM_Mock_State::$options[ $rkey ] ), 'Live replay lock option must remain intact' );
	}

	public function test_audit_13_sync_enqueue_opposite_action_invalidation() {
		SM_Sync_Engine::save_settings( array(
			'mode'          => 'source',
			'remote_url'    => 'https://newshop.example.com',
			'shared_secret' => str_repeat( 'q', 32 ),
		) );
		$engine = new SM_Sync_Engine();
		$prop   = new ReflectionProperty( 'SM_Sync_Engine', 'queue' );
		$prop->setAccessible( true );
		$prop->setValue( null, array() );
		$ref = new ReflectionMethod( $engine, 'enqueue_change' );
		$ref->setAccessible( true );

		$ref->invoke( $engine, 'post', 555, 'upsert' );
		$ref->invoke( $engine, 'trash', 555, 'trash', array( 'post_type' => 'post' ) );
		$q1 = $prop->getValue( null );
		$this->assertFalse( isset( $q1['post:555'] ), 'Queueing trash must remove pending upsert for same post' );
		$this->assertTrue( isset( $q1['trash:555'] ), 'Pending trash entry must exist' );

		$ref->invoke( $engine, 'post', 555, 'upsert' );
		$q2 = $prop->getValue( null );
		$this->assertFalse( isset( $q2['trash:555'] ), 'Queueing upsert must remove pending trash for same post' );
		$this->assertTrue( isset( $q2['post:555'] ), 'Pending upsert entry must exist' );
		$prop->setValue( null, array() );
	}

	public function test_audit_14_sync_inventory_rejects_ping_and_log_truncates() {
		$secret = str_repeat( 'z', 32 );
		SM_Sync_Engine::save_settings( array( 'mode' => 'destination', 'shared_secret' => $secret ) );
		$engine = new SM_Sync_Engine();
		$body   = SM_Security::safe_json_encode( array( 'ping' => true, 'from' => 'https://oldshop.example.com' ) );
		$ts     = (string) time();
		$nonce  = 'nonceInvPingBlock1234';
		$sig    = SM_Sync_Engine::compute_signature( $ts, $nonce, $body, $secret );
		$sig_v2 = SM_Sync_Engine::compute_signature_v2( $ts, $nonce, '/inventory', 'oldshop.example.com', $body, $secret );

		$resp = $engine->rest_handle_inventory( new WP_REST_Request( array(
			'x-sm-timestamp'    => $ts,
			'x-sm-nonce'        => $nonce,
			'x-sm-signature'    => $sig,
			'x-sm-signature-v2' => $sig_v2,
			'x-sm-source'       => 'https://oldshop.example.com',
		), $body ) );
		$this->assertEquals( 400, $resp->get_status(), '/inventory must reject ping payloads with HTTP 400' );

		SM_Sync_Engine::clear_logs();
		SM_Sync_Engine::record_log( str_repeat( 'd', 60 ), str_repeat( 'e', 80 ), str_repeat( 'l', 250 ), 'ok', str_repeat( 'm', 900 ), 12 );
		$logs = SM_Sync_Engine::get_logs();
		$this->assertEquals( 24, strlen( $logs[0]['direction'] ), 'record_log must truncate direction to 24 chars' );
		$this->assertEquals( 40, strlen( $logs[0]['entity'] ), 'record_log must truncate entity to 40 chars' );
		$this->assertEquals( 160, strlen( $logs[0]['label'] ), 'record_log must truncate label to 160 chars' );
		$this->assertEquals( 500, strlen( $logs[0]['message'] ), 'record_log must truncate message to 500 chars' );
	}

	public function test_audit_15_sync_diff_truncated_suppresses_false_orphans() {
		$src = array(
			'posts' => array(
				'id'          => 'posts',
				'entity'      => 'post',
				'title'       => 'Posts',
				'truncated'   => true,
				'total_count' => 2000,
				'items'       => array(
					array( 'id' => 1, 'slug' => 'a', 'title' => 'A', 'business_key' => 'a', 'hash' => 'f1' ),
				),
			),
		);
		$dst = array(
			'posts' => array(
				'id'          => 'posts',
				'entity'      => 'post',
				'title'       => 'Posts',
				'truncated'   => false,
				'total_count' => 2,
				'items'       => array(
					array( 'id' => 10, 'source_id' => 1, 'slug' => 'a', 'title' => 'A', 'business_key' => 'a', 'hash' => 'f1' ),
					array( 'id' => 11, 'source_id' => 2, 'slug' => 'b', 'title' => 'B', 'business_key' => 'b', 'hash' => 'f2' ),
				),
			),
		);
		$diff = SM_Sync_Diff::compare_inventories( $src, $dst );
		$this->assertEquals( 1, (int) $diff['summary']['truncated_sections'], 'truncated_sections count must be exposed in summary' );
		$this->assertEquals( 0, (int) $diff['summary']['orphans'], 'Orphan classification must be suppressed when either side is truncated' );
	}

	public function test_audit_16_sync_diff_one_to_one_match_and_parent_order() {
		$src = array(
			'pages' => array(
				'id'    => 'pages',
				'entity'=> 'page',
				'title' => 'Pages',
				'items' => array(
					array( 'id' => 2, 'slug' => 'child', 'parent_slug' => 'parent', 'path_key' => 'parent/child', 'title' => 'Child', 'business_key' => 'parent/child', 'hash' => 'c1' ),
					array( 'id' => 1, 'slug' => 'parent', 'parent_slug' => '', 'path_key' => 'parent', 'title' => 'Parent', 'business_key' => 'parent', 'hash' => 'p1' ),
					array( 'id' => 3, 'slug' => 'dup', 'parent_slug' => '', 'path_key' => 'dup', 'title' => 'Dup1', 'business_key' => 'dup', 'hash' => 'd1' ),
					array( 'id' => 4, 'slug' => 'dup', 'parent_slug' => '', 'path_key' => 'dup', 'title' => 'Dup2', 'business_key' => 'dup', 'hash' => 'd1' ),
				),
			),
		);
		$dst = array(
			'pages' => array(
				'id'    => 'pages',
				'entity'=> 'page',
				'title' => 'Pages',
				'items' => array(
					array( 'id' => 99, 'slug' => 'dup', 'parent_slug' => '', 'path_key' => 'dup', 'title' => 'Dup1', 'business_key' => 'dup', 'hash' => 'd1' ),
				),
			),
		);
		$diff  = SM_Sync_Diff::compare_inventories( $src, $dst );
		$items = $diff['sections'][0]['items'];
		$this->assertEquals( 1, (int) $diff['summary']['synced'], 'Only one source item may match a single destination item' );
		$this->assertEquals( 3, (int) $diff['summary']['missing'], 'Second duplicate source item must remain missing (1-to-1 matching)' );
		$parent_pos = -1;
		$child_pos  = -1;
		foreach ( $items as $idx => $row ) {
			if ( 'parent' === $row['slug'] ) { $parent_pos = $idx; }
			if ( 'child' === $row['slug'] ) { $child_pos = $idx; }
		}
		$this->assertTrue( $parent_pos >= 0 && $child_pos > $parent_pos, 'Parent page must sort before child page' );
	}

	public function test_audit_17_profiles_persian_slug_uniqueness_and_custom_meta() {
		$r1 = SM_Profiles::save( 'پروفایل فروشگاهی اول', array(
			'features'            => array( 'products' ),
			'enable_custom_meta'  => true,
			'custom_product_meta' => array( '_warranty_code' ),
		) );
		$r2 = SM_Profiles::save( 'پروفایل فروشگاهی دوم', array(
			'features' => array( 'orders' ),
		) );
		$this->assertTrue( ! empty( $r1['success'] ) && ! empty( $r2['success'] ), 'Persian profile saves must succeed' );
		$this->assertTrue( $r1['profile']['slug'] !== $r2['profile']['slug'], 'Distinct Persian profile names must generate distinct slugs' );
		$this->assertEquals( array( '_warranty_code' ), $r1['profile']['config']['custom_product_meta'], 'Saved profile must persist custom meta keys' );
	}

	public function test_audit_18_scheduler_override_cfg_and_marker_retention() {
		SM_Scheduler::save_notification_settings( array(
			'email_enabled'   => false,
			'email_to'        => 'saved@example.com',
			'webhook_enabled' => false,
		) );
		$res = SM_Scheduler::send_notification( 'test', 'Title', 'Body', array(), true, array(
			'email_enabled'   => true,
			'email_to'        => 'override@example.com',
			'webhook_enabled' => false,
		) );
		$this->assertTrue( ! empty( $res['email'] ), 'send_notification must honor override_cfg email' );
		$this->assertEquals( 'override@example.com', SM_Mock_State::$emails[0]['to'], 'Email must go to override address' );
		$saved = SM_Scheduler::get_notification_settings();
		$this->assertEquals( 'saved@example.com', $saved['email_to'], 'override_cfg must not mutate saved notification settings' );

		$tmp = SM_Mock_State::$upload_basedir . '/site-mover-tmp';
		SM_Security::cleanup_directory( $tmp );
		wp_mkdir_p( $tmp . '/export_manual_1' );
		wp_mkdir_p( $tmp . '/export_sched_old' );
		wp_mkdir_p( $tmp . '/export_sched_new' );
		file_put_contents( $tmp . '/export_sched_old/.sm-scheduled', '1' );
		file_put_contents( $tmp . '/export_sched_new/.sm-scheduled', '1' );
		file_put_contents( $tmp . '/export_sched_old/backup.zip', 'zip1' );
		file_put_contents( $tmp . '/export_sched_new/backup.zip', 'zip2' );
		touch( $tmp . '/export_sched_old', time() - 3600 );
		touch( $tmp . '/export_sched_new', time() );

		$pruned = SM_Scheduler::prune_scheduled_archives( 1 );
		$this->assertEquals( 1, $pruned, 'Retention must prune only older scheduled export' );
		$this->assertTrue( is_dir( $tmp . '/export_manual_1' ), 'Manual export without .sm-scheduled marker must be preserved' );
		$this->assertFalse( is_dir( $tmp . '/export_sched_old' ), 'Old scheduled export must be pruned' );
		$this->assertTrue( is_dir( $tmp . '/export_sched_new' ), 'Newest scheduled export must be kept' );
	}

	public function test_audit_19_admin_php_contract_hardening() {
		$admin_php = file_get_contents( dirname( __DIR__ ) . '/includes/class-sm-admin.php' );
		$this->assertTrue( strpos( $admin_php, "sm_download_zip_nonce" ) !== false, 'Admin must use dedicated sm_download_zip_nonce' );
		$this->assertTrue( strpos( $admin_php, "sm_export_nonce_field" ) !== false && strpos( $admin_php, "sm_import_nonce_field" ) !== false, 'Export and import forms must use unique nonce field IDs' );
		$this->assertTrue( strpos( $admin_php, 'type="password" id="sm-sync-secret"' ) !== false, 'Shared secret input must be masked as password by default' );
		$this->assertTrue( strpos( $admin_php, 'Referrer-Policy: no-referrer' ) !== false, 'ZIP download must send Referrer-Policy: no-referrer' );
		$this->assertTrue( strpos( $admin_php, 'filename*=UTF-8\\\'\\\'' ) !== false, 'ZIP download must send RFC 5987 UTF-8 filename' );
		$step2_pos = strpos( $admin_php, 'id="sm-import-step2"' );
		$red_pos   = strpos( $admin_php, 'id="sm-import-redirects-box"' );
		$this->assertTrue( false !== $step2_pos && false !== $red_pos && strpos( $admin_php, "</div>\n\t\t\t\t\t\t<div id=\"sm-import-redirects-box\"" ) !== false, '#sm-import-redirects-box must sit outside #sm-import-step2' );
	}

	public function test_audit_20_admin_js_and_release_yml_contracts() {
		$root        = dirname( __DIR__ );
		$admin_js    = file_get_contents( $root . '/assets/js/admin.js' );
		$release_yml = file_get_contents( $root . '/.github/workflows/release.yml' );

		$this->assertFalse( strpos( $admin_js, '+ err.message +' ) !== false, 'admin.js must never contain literal + err.message +' );
		$this->assertTrue( strpos( $admin_js, 'redactSensitiveData' ) !== false, 'admin.js must redact sensitive keys in setLog' );
		$this->assertTrue( strpos( $admin_js, 'Array.from(btn.childNodes)' ) !== false, 'withButtonBusy must preserve DOM nodes instead of innerHTML' );
		$this->assertTrue( strpos( $admin_js, 'noRetry = true' ) !== false, 'postAjax must avoid retrying JSON parse errors' );
		$this->assertTrue( strpos( $release_yml, 'contents: read' ) !== false, 'release.yml must restrict workflow permissions to contents: read' );
		$in_run = false;
		$bad_interp = false;
		foreach ( preg_split( '/\r?\n/', $release_yml ) as $line ) {
			if ( preg_match( '/^\s*run:\s*\|/', $line ) ) {
				$in_run = true;
				continue;
			}
			if ( $in_run ) {
				if ( preg_match( '/^\s*-\s+name:|^\s*(env|uses|with|if|id):/', $line ) ) {
					$in_run = false;
					continue;
				}
				if ( strpos( $line, '${{ steps.' ) !== false || strpos( $line, '${{ github.sha' ) !== false ) {
					$bad_interp = true;
				}
			} elseif ( preg_match( '/^\s*run:.*\$\{\{\s*(steps\.|github\.sha)/', $line ) ) {
				$bad_interp = true;
			}
		}
		$this->assertFalse( $bad_interp, 'release.yml must not interpolate steps outputs or github.sha directly into run scripts' );
	}

	public function test_audit_21_cloud_metadata_obfuscated_and_ipv6_ssrf() {
		SM_Mock_State::reset( 'https://shop.example.com' );
		$blocked = array(
			'http://0251.0376.0251.0254/latest/meta-data/',
			'http://0xa9fea9fe/latest/meta-data/',
			'http://2852039166/latest/meta-data/',
			'http://169.254.43518/',
			'http://ok@169.254.169.254/',
			'http://[fe80::1%25eth0]/',
			'http://[fd00:ec2:0:0::254]/latest/meta-data/',
			'http://[::ffff:100.100.100.200]/',
			'http://[64:ff9b::169.254.169.254]/',
			'http://100.100.100.200/latest/meta-data/',
			'http://169.254.169.254\\@example.com/',
		);
		foreach ( $blocked as $url ) {
			$this->assertTrue( SM_Security::is_cloud_metadata_url( $url ), 'Must block metadata bypass URL: ' . $url );
		}
		$this->assertFalse( SM_Security::is_cloud_metadata_url( 'http://127.0.0.1:8080/wp-json/' ), 'Local loopback IPv4 must still be allowed when local opt-in is enabled' );
		$this->assertFalse( SM_Security::is_cloud_metadata_url( 'http://localhost:8080/wp-json/' ), 'localhost must still be allowed when local opt-in is enabled' );
		$this->assertFalse( SM_Security::is_cloud_metadata_url( 'http://192.168.1.5/' ), 'LAN IPv4 must still be allowed for is_cloud_metadata_url' );

		$res_scheme = SM_Scheduler::send_notification(
			'export',
			'Test',
			'Msg',
			array( 'shared_secret' => 'topsecret123', 'nested' => array( 'api_token' => 'tok999' ) ),
			true,
			array( 'webhook_enabled' => true, 'webhook_url' => 'file:///etc/passwd', 'allow_local_webhook' => true )
		);
		$this->assertFalse( $res_scheme['webhook'], 'file:// webhook must be blocked even with allow_local_webhook=true' );

		$res_redact = SM_Scheduler::send_notification(
			'export',
			'Test',
			'Msg',
			array( 'shared_secret' => 'topsecret123', 'nested' => array( 'api_token' => 'tok999' ), 'ok_field' => 'hello' ),
			true,
			array( 'webhook_enabled' => true, 'webhook_url' => 'http://127.0.0.1:8080/hook', 'allow_local_webhook' => true )
		);
		$this->assertTrue( $res_redact['webhook'], 'Local http webhook should succeed with allow_local_webhook=true' );
		$last_body = isset( SM_Mock_State::$http_calls[0]['args']['body'] ) ? (string) SM_Mock_State::$http_calls[0]['args']['body'] : '';
		$this->assertFalse( strpos( $last_body, 'topsecret123' ) !== false, 'Webhook context must redact shared_secret' );
		$this->assertFalse( strpos( $last_body, 'tok999' ) !== false, 'Webhook context must redact nested api_token' );
		$this->assertTrue( strpos( $last_body, '[REDACTED]' ) !== false, 'Webhook context must contain [REDACTED]' );
		$this->assertTrue( strpos( $last_body, 'hello' ) !== false, 'Webhook context must preserve non-secret fields' );
	}

	public function test_audit_22_privileged_user_and_password_hash_guards() {
		SM_Mock_State::reset( 'https://shop.example.com' );
		$custom_priv = new WP_User( array(
			'ID'         => 701,
			'user_login' => 'ops_mgr',
			'user_email' => 'ops@example.com',
			'roles'      => array( 'store_ops' ),
			'allcaps'    => array( 'manage_options' => true ),
		) );
		$normal_cust = new WP_User( array(
			'ID'         => 702,
			'user_login' => 'buyer',
			'user_email' => 'buyer@example.com',
			'roles'      => array( 'customer' ),
			'allcaps'    => array( 'read' => true ),
		) );
		SM_Mock_State::$users[701] = $custom_priv;
		SM_Mock_State::$users[702] = $normal_cust;
		$this->assertTrue( SM_Security::is_privileged_user( $custom_priv ), 'Custom role with manage_options must be flagged privileged' );
		$this->assertTrue( SM_Security::is_privileged_user( 701 ), 'Numeric ID lookup must flag privileged user' );
		$this->assertFalse( SM_Security::is_privileged_user( $normal_cust ), 'Regular customer must not be flagged privileged' );

		$imp = new SM_Importer();
		$col = $imp->import_single_user( array( 'old_id' => 99, 'user_email' => 'ops@example.com', 'user_login' => 'ops_imp', 'roles' => array( 'customer' ) ), array( 'customer' ), false );
		$this->assertEquals( 'admin_collision_blocked', $col['action'], 'Importer must block collision with custom privileged role' );
		$ord_cid = $imp->resolve_order_customer_id( array( 'customer_id' => 0, 'customer_email' => 'ops@example.com' ) );
		$this->assertEquals( 0, $ord_cid, 'resolve_order_customer_id must refuse custom privileged user' );

		$sync_code = file_get_contents( dirname( __DIR__ ) . '/includes/class-sm-sync-engine.php' );
		$this->assertTrue( strpos( $sync_code, 'SM_Security::is_valid_password_hash( $u[\'user_pass\'] )' ) !== false, 'SM_Sync_Engine must validate user_pass hash before direct DB update' );
		$this->assertTrue( strpos( $sync_code, 'send_email_change_email' ) !== false, 'SM_Sync_Engine must suppress email-change notification during user sync update' );
	}

	public function test_audit_23_bare_url_media_extraction_and_utf8_remapper() {
		SM_Mock_State::reset( 'https://oldshop.example.com' );
		$mf = new SM_Media_Filter();
		$bare_single = 'https://oldshop.example.com/wp-content/uploads/2026/05/guide.pdf';
		$u1 = $mf->extract_urls_from_html( $bare_single );
		$this->assertTrue( in_array( $bare_single, $u1, true ), 'extract_urls_from_html must extract single bare upload URL' );

		$inline_blob = 'Download from https://oldshop.example.com/wp-content/uploads/2026/05/manual.zip, thanks.';
		$u2 = $mf->extract_urls_from_html( $inline_blob );
		$this->assertTrue( in_array( 'https://oldshop.example.com/wp-content/uploads/2026/05/manual.zip', $u2, true ), 'extract_urls_from_html must extract inline bare https:// upload URL without trailing punctuation' );

		$remapper = new SM_URL_Remapper( 'https://oldshop.example.com', 'https://newshop.example.com' );
		$raw_fa   = 'https://oldshop.example.com/wp-content/uploads/2026/05/کفش-ورزشی.jpg';
		$new_fa   = 'https://newshop.example.com/wp-content/uploads/2026/05/shoe-123.jpg';
		$remapper->register_media_url( $raw_fa, $new_fa );
		$enc_upper = 'https://oldshop.example.com/wp-content/uploads/2026/05/' . rawurlencode( 'کفش-ورزشی.jpg' );
		$enc_lower = preg_replace_callback( '/%[0-9A-F]{2}/', function ( $m ) { return strtolower( $m[0] ); }, $enc_upper );
		$this->assertEquals( $new_fa, $remapper->remap_content( $enc_upper ), 'Remapper must remap uppercase percent-encoded UTF-8 media URL' );
		$this->assertEquals( $new_fa, $remapper->remap_content( $enc_lower ), 'Remapper must remap lowercase percent-encoded UTF-8 media URL' );

		$custom_old = 'https://oldshop.example.com/media-assets/uploads/2026/01/logo.png';
		$custom_new = 'https://newshop.example.com/wp-content/uploads/2026/01/logo.png';
		$remapper->register_media_url( $custom_old, $custom_new );
		$this->assertEquals( '<img src="' . $custom_new . '">', $remapper->remap_content( '<img src="/media-assets/uploads/2026/01/logo.png">' ), 'Remapper must remap relative path from custom source upload prefix' );
	}

	public function test_audit_24_exporter_custom_order_meta_no_fatal_and_shipping_tax_key() {
		$root      = dirname( __DIR__ );
		$exp_code  = file_get_contents( $root . '/includes/class-sm-exporter.php' );
		$imp_code  = file_get_contents( $root . '/includes/class-sm-importer.php' );
		$sync_code = file_get_contents( $root . '/includes/class-sm-sync-engine.php' );

		$this->assertFalse( strpos( $exp_code, 'SM_Meta_Filter::unwrap(' ) !== false, 'Exporter must never call private SM_Meta_Filter::unwrap()' );
		$this->assertTrue( strpos( $exp_code, "'taxes'" ) !== false, 'Exporter must export line/fee taxes' );
		$this->assertTrue( strpos( $exp_code, "'meta'         => \$ship_meta" ) !== false, 'Exporter must export shipping item meta' );
		$this->assertTrue( strpos( $exp_code, "'post_date_gmt'" ) !== false, 'Exporter must export coupon post_date_gmt' );
		$this->assertTrue( strpos( $imp_code, "array( 'total' => array( 1 => (float) \$sh['total_tax'] ) )" ) !== false, 'Importer shipping fallback tax must use rate ID 1' );
		$this->assertTrue( strpos( $imp_code, 'new WC_Order()' ) !== false, 'Importer must use single-save new WC_Order() when available' );
		$this->assertTrue( strpos( $imp_code, 'wc_update_coupon_usage_counts' ) !== false, 'Importer must detach wc_update_coupon_usage_counts during order import' );
		$this->assertTrue( strpos( $imp_code, 'woocommerce_can_restore_order_stock' ) !== false, 'Importer must suppress woocommerce_can_restore_order_stock' );
		$this->assertTrue( strpos( $sync_code, "array( 'total' => array( 1 => (float) \$si['total_tax'] ) )" ) !== false, 'SM_Sync_Engine shipping fallback tax must use rate ID 1' );
		$this->assertTrue( strpos( $sync_code, 'new WC_Order()' ) !== false, 'SM_Sync_Engine must use single-save new WC_Order() when available' );
	}

	public function test_audit_25_importer_orphan_comments_merge_parent_and_front_page_guard() {
		SM_Mock_State::reset( 'https://newshop.example.com' );
		$imp = new SM_Importer();
		$skipped_c = 0;
		$created_c = $imp->import_post_comments( array(
			array( 'old_id' => 50, 'post_old_id' => 99999, 'comment_author' => 'Ghost', 'comment_author_email' => 'g@example.com', 'comment_content' => 'Orphan' ),
		), false, $skipped_c );
		$this->assertEquals( 0, $created_c, 'Orphaned comment must not be created' );
		$this->assertEquals( 0, $skipped_c, 'Orphaned comment must NOT increment skipped count (would falsely pass audit)' );

		$skipped_r = 0;
		$created_r = $imp->import_reviews( array(
			array( 'old_id' => 51, 'product_old_id' => 99998, 'product_sku' => 'MISSING', 'user_old_id' => 0, 'comment_author' => 'Ghost', 'comment_author_email' => 'g@example.com', 'comment_content' => 'Orphan rev' ),
		), false, $skipped_r );
		$this->assertEquals( 0, $created_r, 'Orphaned review must not be created' );
		$this->assertEquals( 0, $skipped_r, 'Orphaned review must NOT increment skipped count' );

		$sorted = SM_Importer::sort_pages_hierarchically( array(
			array( 'old_id' => 30, 'post_parent' => 20 ),
			array( 'old_id' => 20, 'post_parent' => 10 ),
			array( 'old_id' => 10, 'post_parent' => 0 ),
		) );
		$this->assertEquals( array( 10, 20, 30 ), array_column( $sorted, 'old_id' ), 'sort_pages_hierarchically must sort root -> child -> grandchild' );

		SM_Mock_State::$options['show_on_front'] = 'posts';
		SM_Mock_State::$options['page_on_front'] = 0;
		SM_Mock_State::$options['page_for_posts'] = 0;
		$imp->import_site_settings( array( 'options' => array( 'show_on_front' => 'page' ) ), false );
		$this->assertEquals( 'posts', get_option( 'show_on_front' ), 'import_site_settings must not set show_on_front=page when front/posts page IDs are 0' );

		$imp_code = file_get_contents( dirname( __DIR__ ) . '/includes/class-sm-importer.php' );
		$this->assertTrue( strpos( $imp_code, "if ( ! empty( \$page['post_parent'] ) && ( ! \$is_update || 'update' === \$this->conflict_policy ) )" ) !== false, 'merge_meta must preserve existing page post_parent' );
	}

	public function test_audit_26_nav_menu_merge_dedup_and_rollback_split_storage() {
		SM_Mock_State::reset( 'https://newshop.example.com' );
		$menu_id = wp_create_nav_menu( 'Main Menu' );
		wp_update_nav_menu_item( $menu_id, 0, array(
			'menu-item-title'     => 'About',
			'menu-item-type'      => 'post_type',
			'menu-item-object'    => 'page',
			'menu-item-object-id' => 501,
			'menu-item-url'       => 'https://newshop.example.com/about/',
		) );
		set_theme_mod( 'nav_menu_locations', array( 'primary' => $menu_id ) );
		$other_menu_id = wp_create_nav_menu( 'Alt Menu' );

		$mapper = new SM_ID_Mapper();
		$mapper->set( 'page', 50, 501 );
		$imp = new SM_Importer( null, $mapper );
		$imp->set_conflict_policy( 'merge_meta' );
		$imp->import_nav_menus( array(
			'menus'     => array(
				array(
					'old_id' => 10,
					'name'   => 'Main Menu',
					'items'  => array(
						array( 'old_id' => 101, 'type' => 'post_type', 'object' => 'page', 'object_id' => 50, 'title' => 'About', 'url' => 'https://oldshop.example.com/about' ),
					),
				),
				array( 'old_id' => 20, 'name' => 'Alt Menu', 'items' => array() ),
			),
			'locations' => array( 'primary' => 20 ),
		), null, false, false );
		$this->assertEquals( 1, count( wp_get_nav_menu_items( $menu_id ) ), 'merge_meta must not duplicate matching post_type nav menu item' );
		$locs = get_nav_menu_locations();
		$this->assertEquals( $menu_id, $locs['primary'], 'merge_meta must not overwrite already-assigned theme nav_menu_locations' );

		// Rollback split storage + backward compat + eviction cleanup
		for ( $i = 1; $i <= 16; $i++ ) {
			$j = SM_Rollback::empty_journal( 'jtest_' . $i, 'https://old.example.com' );
			$j['entities']['posts'][] = 2000 + $i;
			$this->assertTrue( SM_Rollback::save_journal( $j ), 'save_journal must succeed for ' . $i );
		}
		$idx = get_option( SM_Rollback::OPTION_JOURNALS, array() );
		$this->assertEquals( 15, count( $idx ), 'OPTION_JOURNALS index must stay capped at MAX_JOURNALS=15' );
		$this->assertFalse( array_key_exists( SM_Rollback::OPTION_JOURNAL_PREFIX . 'jtest_1', SM_Mock_State::$options ), 'Evicted journal split option must be deleted' );
		$this->assertTrue( array_key_exists( SM_Rollback::OPTION_JOURNAL_PREFIX . 'jtest_16', SM_Mock_State::$options ), 'Latest journal entities must live in split option' );
		$this->assertFalse( isset( $idx['jtest_16']['entities'] ), 'OPTION_JOURNALS index must not embed heavy entities array' );
		$loaded_16 = SM_Rollback::get_journal( 'jtest_16' );
		$this->assertEquals( array( 2016 ), $loaded_16['entities']['posts'], 'get_journal must hydrate entities from split option' );

		// Backward compat: inline OPTION_JOURNALS entry
		$idx['legacy_inline'] = array(
			'journal_id'  => 'legacy_inline',
			'created_at'  => '2026-01-01',
			'source_site' => 'https://old.example.com',
			'rolled_back' => false,
			'entities'    => array( 'posts' => array( 9001 ) ),
		);
		update_option( SM_Rollback::OPTION_JOURNALS, $idx );
		$leg = SM_Rollback::get_journal( 'legacy_inline' );
		$this->assertEquals( array( 9001 ), $leg['entities']['posts'], 'get_journal must remain backward compatible with inline entities' );
		$this->assertTrue( $other_menu_id > 0, 'Alt menu sanity check' );
	}

	public function test_audit_27_logger_unpersisted_buffer_no_drop_or_duplicate() {
		$tmp_log = sys_get_temp_dir() . '/sm_test_logger_' . getmypid() . '.log';
		@unlink( $tmp_log );
		file_put_contents( $tmp_log, json_encode( array( 'timestamp' => '2026-01-01 00:00:00 UTC', 'level' => 'INFO', 'message' => 'persisted-1', 'context' => array() ) ) . "\n" );
		$logger = new SM_Logger();
		$logger->info( 'pre-file-mem-1' );
		$logger->set_log_file( $tmp_log );
		$logger->info( 'persisted-2' );
		$logger->load_log_file( $tmp_log );
		$logger->load_log_file( $tmp_log );
		@unlink( $tmp_log );
		$msgs = array_column( $logger->get_entries(), 'message' );
		$this->assertEquals( array( 'persisted-1', 'persisted-2', 'pre-file-mem-1' ), $msgs, 'load_log_file must preserve unpersisted pre-file entry and never duplicate persisted entries' );
	}

	public function test_audit_28_scheduler_token_lock_cache_invalidation_and_failed_dir_retention() {
		SM_Mock_State::reset( 'https://shop.example.com' );
		$stale_ts = time() - 7200;
		update_option( 'sm_sched_export_lock', $stale_ts . ':oldtoken' );
		$ref = new ReflectionMethod( 'SM_Scheduler', 'acquire_sched_lock' );
		$ref->setAccessible( true );
		$tok = $ref->invoke( null );
		$this->assertTrue( is_string( $tok ) && '' !== $tok, 'Stale scheduler lock must be recoverable and return string token' );
		$del_keys = array_column( SM_Mock_State::$cache_deletes, 'key' );
		$this->assertTrue( in_array( 'sm_sched_export_lock', $del_keys, true ), 'Stale lock SQL delete must invalidate option object cache' );
		$this->assertTrue( in_array( 'notoptions', $del_keys, true ), 'Stale lock SQL delete must invalidate notoptions cache' );

		$rel = new ReflectionMethod( 'SM_Scheduler', 'release_sched_lock' );
		$rel->setAccessible( true );
		$rel->invoke( null, 'wrong:token' );
		$this->assertEquals( $tok, get_option( 'sm_sched_export_lock' ), 'Mismatched lock token must NOT release active lock' );
		$rel->invoke( null, $tok );
		$this->assertFalse( get_option( 'sm_sched_export_lock', false ), 'Matching lock token must release lock' );

		// Failed empty scheduled dirs must not evict valid ZIP backups
		$root = rtrim( SM_Security::normalize_path( SM_Mock_State::$upload_basedir ), '/' ) . '/site-mover-tmp';
		SM_Security::cleanup_directory( $root );
		$good_dir = $root . '/export_20260101_000001_good';
		$fail_dir = $root . '/export_20260102_000001_fail';
		wp_mkdir_p( $good_dir );
		wp_mkdir_p( $fail_dir );
		file_put_contents( $good_dir . '/.sm-scheduled', '1' );
		file_put_contents( $good_dir . '/site-mover-export-scheduled-20260101.zip', 'zipdata' );
		file_put_contents( $fail_dir . '/.sm-scheduled', '1' );
		touch( $good_dir, time() - 500 );
		touch( $fail_dir, time() - 10 );
		$pruned = SM_Scheduler::prune_scheduled_archives( 1 );
		$this->assertEquals( 0, $pruned, 'Empty failed scheduled directory must not cause eviction of valid backup' );
		$this->assertTrue( file_exists( $good_dir . '/site-mover-export-scheduled-20260101.zip' ), 'Valid backup ZIP must remain intact' );
	}

	public function test_audit_29_sync_nested_page_no_top_level_overwrite_and_coupon_trash_guard() {
		SM_Mock_State::reset( 'https://newshop.example.com' );
		SM_Mock_State::$posts[400] = (object) array(
			'ID'          => 400,
			'post_type'   => 'page',
			'post_name'   => 'contact',
			'post_status' => 'publish',
			'post_parent' => 0,
			'post_title'  => 'Root Contact',
		);
		$sync  = new SM_Sync_Engine();
		$rf    = new ReflectionMethod( 'SM_Sync_Engine', 'find_local_post_by_sync_key' );
		$rf->setAccessible( true );
		$found = $rf->invoke( $sync, 'page', 9999, '', 'contact', 'en/contact' );
		$this->assertEquals( 0, $found, 'Nested page path en/contact must NOT fall back to top-level /contact' );

		SM_Mock_State::$posts[505] = (object) array(
			'ID'            => 505,
			'post_type'     => 'shop_coupon',
			'post_title'    => 'TRASHED50',
			'post_excerpt'  => 'Old',
			'post_status'   => 'trash',
			'post_date'     => '2026-01-01 00:00:00',
			'post_date_gmt' => '2026-01-01 00:00:00',
		);
		$bm = new ReflectionMethod( 'SM_Sync_Engine', 'build_entity_payload' );
		$bm->setAccessible( true );
		$cp_payload = $bm->invoke( $sync, 'coupon', 505, 'upsert', SM_Sync_Engine::get_settings(), array() );
		$this->assertEquals( array(), $cp_payload, 'build_entity_payload must reject trashed coupon so it is never resurrected as publish' );
	}

	public function test_audit_30_sync_retry_alert_once_and_target_scoped_failed_queue() {
		SM_Mock_State::reset( 'https://source.example.com' );
		SM_Sync_Engine::clear_failed_queue();
		update_option( SM_Sync_Engine::OPTION_SETTINGS, array(
			'mode'          => 'source',
			'remote_url'    => 'https://target-a.example.com',
			'shared_secret' => str_repeat( 'a', 32 ),
		) );
		SM_Sync_Engine::add_to_failed_queue( 'product', 42, 'upsert', 'Err A', array( 'target_url' => 'https://target-a.example.com', 'suppress_alert' => true ) );
		SM_Sync_Engine::add_to_failed_queue( 'product', 42, 'upsert', 'Err B', array( 'target_url' => 'https://target-b.example.com', 'suppress_alert' => true ) );
		$q = SM_Sync_Engine::get_failed_queue();
		$this->assertEquals( 2, count( $q ), 'Failed queue must isolate entries by target URL without key collision' );

		// Mark target-a item at max retries and ensure cron alerts ONLY ONCE
		$key_a = substr( md5( 'https://target-a.example.com' ), 0, 8 ) . ':product:42';
		$q[ $key_a ]['retries'] = 3;
		$q[ $key_a ]['max_retries_alerted'] = false;
		update_option( SM_Sync_Engine::OPTION_FAILED, $q );

		$sync = new SM_Sync_Engine();
		$r1   = $sync->retry_failed_queue( true, 3 );
		$r2   = $sync->retry_failed_queue( true, 3 );
		$this->assertEquals( 1, $r1['permanent_failures'], 'First cron pass hitting max_retries must report permanent_failures=1' );
		$this->assertEquals( 0, $r2['permanent_failures'], 'Subsequent cron pass must NOT re-alert for already alerted item' );

		// Active retry lock must block manual retry too
		update_option( 'sm_sync_retry_lock', time() . ':busy_tok' );
		$r_locked = $sync->retry_failed_queue( false, 3 );
		$this->assertEquals( 0, $r_locked['retried'], 'Manual retry must respect active sm_sync_retry_lock' );
		$this->assertEquals( time() . ':busy_tok', get_option( 'sm_sync_retry_lock' ), 'Blocked retry call must not delete lock owned by another worker' );
	}

	public function test_audit_31_cpt_schema_builtin_taxonomies_merge_and_redirects_utf8() {
		SM_Mock_State::reset( 'https://shop.example.com' );
		$imp = new SM_Importer();
		$imp->persist_imported_cpt_schema( array(
			array( 'slug' => 'post', 'label' => 'Posts', 'taxonomies' => array( array( 'slug' => 'topic', 'label' => 'Topic', 'hierarchical' => true ) ) ),
		) );
		$imp->persist_imported_cpt_schema( array(
			array( 'slug' => 'post', 'label' => 'Posts', 'taxonomies' => array( array( 'slug' => 'region', 'label' => 'Region', 'hierarchical' => false ) ) ),
		) );
		$schema = get_option( 'sm_imported_cpt_schema', array() );
		$tx_slugs = isset( $schema['post']['taxonomies'] ) ? array_column( $schema['post']['taxonomies'], 'slug' ) : array();
		$this->assertTrue( in_array( 'topic', $tx_slugs, true ) && in_array( 'region', $tx_slugs, true ), 'persist_imported_cpt_schema must allow built-in post types and merge taxonomies without wiping siblings' );

		$red = new SM_Redirects();
		$red->record( '/old-fa', '/محصول-جدید/', 'post', 301 );
		$red->record( '/old-en', '/new-en/', 'post', 301 );
		$ht = $red->export_htaccess();
		$ng = $red->export_nginx();
		$enc = rawurlencode( 'محصول-جدید' );
		$this->assertTrue( strpos( $ht, '/' . $enc . '/' ) !== false, 'htaccess target must percent-encode non-ASCII bytes per RFC 9110' );
		$this->assertTrue( strpos( $ng, '/' . $enc . '/' ) !== false, 'nginx target must percent-encode non-ASCII bytes per RFC 9110' );
		$this->assertTrue( strpos( $ht, '"/new-en/"' ) !== false && strpos( $ng, '/new-en/' ) !== false, 'ASCII redirect targets must remain unchanged' );
	}

	public function test_audit_32_admin_js_profile_custom_meta_and_diff_truncation_ui() {
		$js = file_get_contents( dirname( __DIR__ ) . '/assets/js/admin.js' );
		$this->assertTrue( strpos( $js, 'pendingProfileMetaConfig' ) !== false, 'admin.js must queue pendingProfileMetaConfig when custom meta scan runs asynchronously' );
		$this->assertTrue( strpos( $js, 'function applyCustomMetaSelections(' ) !== false, 'admin.js must define applyCustomMetaSelections()' );
		$this->assertTrue( strpos( $js, 'custom_cpt_meta' ) !== false, 'applyCustomMetaSelections must restore custom_cpt_meta checkboxes' );
		$this->assertTrue( strpos( $js, 'truncated_sections' ) !== false, 'Live Diff UI must inspect summary.truncated_sections' );
		$this->assertTrue( strpos( $js, 'sec.truncated' ) !== false, 'Live Diff accordion must warn on truncated sections' );
		$this->assertTrue( strpos( $js, 'validateWizardStep(4)' ) !== false, 'exportForm submit must re-run validateWizardStep(4)' );
		$this->assertFalse( strpos( $js, '+ err.message +' ) !== false, 'admin.js must never contain literal + err.message +' );
	}

	// =========================================================================
	// CHUNKED BACKUP TRANSFER TO DESTINATION TESTS (XFER-01 .. XFER-06)
	// =========================================================================

	private function make_temp_backup_zip( $filename, $extra_bytes = 0 ) {
		$dir = SM_Security::prepare_protected_workspace( 'export_xfertest_' . substr( md5( $filename . microtime( true ) ), 0, 8 ) );
		$zip_path = $dir . '/' . $filename;
		$zip = new ZipArchive();
		$zip->open( $zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE );
		$payload = '{"test":"ok"}';
		$zip->addFromString( 'data/users.json', $payload );
		$checksums = array( 'data/users.json' => hash( 'sha256', $payload ) );
		if ( $extra_bytes > 0 ) {
			$bin = random_bytes( $extra_bytes );
			$zip->addFromString( 'uploads/2026/01/blob.bin', $bin );
			$checksums['uploads/2026/01/blob.bin'] = hash( 'sha256', $bin );
		}
		$manifest = array(
			'schema_version' => '7.0.0',
			'plugin_version' => defined( 'SM_VERSION' ) ? SM_VERSION : '7.1.0',
			'generated_at'   => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'source_site'    => 'https://source.example.com',
			'counts'         => array( 'users' => 1 ),
			'checksums'      => $checksums,
		);
		$zip->addFromString( 'manifest.json', SM_Security::safe_json_encode( $manifest ) );
		$zip->close();
		return array( 'dir' => $dir, 'path' => $zip_path, 'job' => basename( $dir ), 'filename' => $filename );
	}

	public function test_xfer_01_end_to_end_chunked_backup_transfer_and_inspect() {
		SM_Mock_State::reset( 'https://dest.example.com' );
		$secret = SM_Sync_Engine::generate_shared_secret();
		SM_Sync_Engine::save_settings( array(
			'mode'               => 'destination',
			'shared_secret'      => $secret,
			'allowed_source_url' => 'https://source.example.com',
		) );

		// Build a valid ~160 KB Site Mover ZIP so MIN_CHUNK_BYTES (64 KB) produces 3 real chunks.
		$src_zip = $this->make_temp_backup_zip( 'site-mover-export-xfer-2026.zip', 160000 );
		$src_sha = SM_Security::file_sha256( $src_zip['path'] );

		$engine = new SM_Sync_Engine();
		SM_Mock_State::$http_handler = function ( $url, $args ) use ( $engine ) {
			if ( false === strpos( $url, '/wp-json/site-mover/v1/upload-backup' ) ) {
				return array( 'response' => array( 'code' => 404 ), 'body' => '{}' );
			}
			$req  = new WP_REST_Request( $args['headers'], $args['body'] );
			$resp = $engine->rest_handle_upload_backup( $req );
			return array(
				'response' => array( 'code' => (int) $resp->status ),
				'body'     => SM_Security::safe_json_encode( $resp->data ),
			);
		};

		SM_Mock_State::$site_url = 'https://source.example.com';
		$progress_ticks = array();
		$res = SM_Backup_Transfer::push_backup_file(
			$src_zip['path'],
			array(
				'remote_url'       => 'https://dest.example.com',
				'shared_secret'    => $secret,
				'ssl_verify'       => true,
				'allow_local_sync' => true,
				'timeout'          => 30,
			),
			SM_Backup_Transfer::MIN_CHUNK_BYTES,
			function ( $done, $total ) use ( &$progress_ticks ) {
				$progress_ticks[] = $done . '/' . $total;
			}
		);

		$this->assertTrue( ! empty( $res['success'] ), 'End-to-end chunked transfer must succeed: ' . ( isset( $res['message'] ) ? $res['message'] : '' ) );
		$this->assertEquals( 3, count( $progress_ticks ), '160 KB archive at 64 KB chunks must transfer in 3 chunks' );
		$this->assertEquals( 'site-mover-export-xfer-2026.zip', $res['saved_filename'], 'Unused filename should be preserved inside destination inbox' );

		$inbox_file = SM_Mock_State::$upload_basedir . '/site-mover-inbox/' . $res['saved_filename'];
		$this->assertTrue( is_file( $inbox_file ), 'Received backup must be stored in uploads/site-mover-inbox/' );
		$this->assertEquals( $src_sha, SM_Security::file_sha256( $inbox_file ), 'Received ZIP SHA-256 must match source ZIP exactly' );

		$importer = new SM_Importer();
		$insp = $importer->inspect_zip_bundle( $inbox_file );
		$this->assertTrue( ! empty( $insp['success'] ), 'Received ZIP must pass SM_Importer::inspect_zip_bundle()' );
		if ( ! empty( $insp['job_id'] ) ) {
			SM_Security::cleanup_directory( SM_Security::prepare_protected_workspace( $insp['job_id'] ) );
		}

		// Intermediate chunks must NOT flood the 50-entry sync activity log.
		$logs = SM_Sync_Engine::get_logs();
		$this->assertTrue( count( $logs ) <= 4, 'Chunk uploads must not flood sm_sync_log (got ' . count( $logs ) . ' entries)' );

		$history_types = array_column( SM_Rollback::get_history( 20 ), 'type' );
		$this->assertTrue( in_array( 'backup_sent', $history_types, true ) && in_array( 'backup_received', $history_types, true ), 'History must record both backup_sent and backup_received' );

		SM_Security::cleanup_directory( $src_zip['dir'] );
	}

	public function test_xfer_02_idempotent_chunk_retry_and_collision_rename() {
		SM_Mock_State::reset( 'https://dest.example.com' );
		$src_zip = $this->make_temp_backup_zip( 'dup-backup.zip', 100000 );
		$raw_all = file_get_contents( $src_zip['path'] );
		$size    = strlen( $raw_all );
		$chunk_sz = SM_Backup_Transfer::MIN_CHUNK_BYTES;
		$chunks  = (int) ceil( $size / $chunk_sz );
		$sha_all = hash( 'sha256', $raw_all );

		$inbox = SM_Mock_State::$upload_basedir . '/site-mover-inbox';
		wp_mkdir_p( $inbox );
		file_put_contents( $inbox . '/dup-backup.zip', 'existing-backup' );

		$init = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'init',
			'source_site'  => 'https://source.example.com',
			'filename'     => 'dup-backup.zip',
			'file_size'    => $size,
			'chunk_size'   => $chunk_sz,
			'total_chunks' => $chunks,
			'file_sha256'  => $sha_all,
		), 'https://source.example.com' );
		$this->assertTrue( ! empty( $init['success'] ), 'Init must succeed' );
		$tid = $init['transfer_id'];

		$c0 = substr( $raw_all, 0, $chunk_sz );
		$r0 = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'chunk',
			'transfer_id'  => $tid,
			'chunk_index'  => 0,
			'chunk_sha256' => hash( 'sha256', $c0 ),
			'chunk_data'   => base64_encode( $c0 ),
		), 'https://source.example.com' );
		$this->assertTrue( ! empty( $r0['success'] ), 'Chunk 0 must succeed' );

		// Retry chunk 0 with identical SHA-256 -> must succeed idempotently without double-appending!
		$r0_dup = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'chunk',
			'transfer_id'  => $tid,
			'chunk_index'  => 0,
			'chunk_sha256' => hash( 'sha256', $c0 ),
			'chunk_data'   => base64_encode( $c0 ),
		), 'https://source.example.com' );
		$this->assertTrue( ! empty( $r0_dup['success'] ) && ! empty( $r0_dup['duplicate'] ), 'Retrying previous chunk must be accepted idempotently' );
		$this->assertEquals( strlen( $c0 ), (int) $r0_dup['bytes_received'], 'Idempotent retry must not double-count bytes_received' );

		for ( $i = 1; $i < $chunks; $i++ ) {
			$ci = substr( $raw_all, $i * $chunk_sz, $chunk_sz );
			$ri = SM_Backup_Transfer::handle_incoming_action( array(
				'action'       => 'chunk',
				'transfer_id'  => $tid,
				'chunk_index'  => $i,
				'chunk_sha256' => hash( 'sha256', $ci ),
				'chunk_data'   => base64_encode( $ci ),
			), 'https://source.example.com' );
			$this->assertTrue( ! empty( $ri['success'] ), 'Subsequent chunk ' . $i . ' must succeed' );
		}

		$fin = SM_Backup_Transfer::handle_incoming_action( array(
			'action'      => 'finalize',
			'transfer_id' => $tid,
		), 'https://source.example.com' );
		$this->assertTrue( ! empty( $fin['success'] ), 'Finalize must succeed' );
		$this->assertTrue( $fin['saved_filename'] !== 'dup-backup.zip', 'Collision must produce a unique non-overwriting filename' );
		$this->assertEquals( 'existing-backup', file_get_contents( $inbox . '/dup-backup.zip' ), 'Existing inbox backup must remain untouched' );
		$this->assertEquals( $sha_all, SM_Security::file_sha256( $inbox . '/' . $fin['saved_filename'] ), 'Renamed backup SHA-256 must match source' );

		SM_Security::cleanup_directory( $src_zip['dir'] );
	}

	public function test_xfer_03_auth_mode_and_source_host_guards() {
		SM_Mock_State::reset( 'https://dest.example.com' );
		$secret = SM_Sync_Engine::generate_shared_secret();
		$engine = new SM_Sync_Engine();

		// 1. Disabled mode rejects /upload-backup with 403.
		SM_Sync_Engine::save_settings( array( 'mode' => 'disabled', 'shared_secret' => $secret ) );
		$body = SM_Security::safe_json_encode( array( 'action' => 'init', 'source_site' => 'https://src.example.com' ) );
		$ts   = time();
		$non  = substr( SM_Sync_Engine::generate_shared_secret(), 0, 32 );
		$sig2 = SM_Sync_Engine::compute_signature_v2( $ts, $non, '/upload-backup', 'src.example.com', $body, $secret );
		$req  = new WP_REST_Request( array(
			'X-SM-Timestamp'    => (string) $ts,
			'X-SM-Nonce'        => $non,
			'X-SM-Signature-V2' => $sig2,
			'X-SM-Source'       => 'https://src.example.com',
		), $body );
		$resp = $engine->rest_handle_upload_backup( $req );
		$this->assertEquals( 403, (int) $resp->status, 'Disabled mode must reject /upload-backup with 403' );

		// 2. Invalid HMAC signature rejects with 401.
		SM_Sync_Engine::save_settings( array( 'mode' => 'destination', 'shared_secret' => $secret ) );
		$bad_req = new WP_REST_Request( array(
			'X-SM-Timestamp'    => (string) $ts,
			'X-SM-Nonce'        => substr( SM_Sync_Engine::generate_shared_secret(), 0, 32 ),
			'X-SM-Signature-V2' => str_repeat( '0', 64 ),
			'X-SM-Source'       => 'https://src.example.com',
		), $body );
		$bad_resp = $engine->rest_handle_upload_backup( $bad_req );
		$this->assertEquals( 401, (int) $bad_resp->status, 'Invalid signature must reject /upload-backup with 401' );

		// 3. Different source host cannot hijack an active transfer session.
		$src_zip = $this->make_temp_backup_zip( 'owner-check.zip', 100 );
		$raw     = file_get_contents( $src_zip['path'] );
		$init    = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'init',
			'source_site'  => 'https://owner.example.com',
			'filename'     => 'owner-check.zip',
			'file_size'    => strlen( $raw ),
			'chunk_size'   => SM_Backup_Transfer::MIN_CHUNK_BYTES,
			'total_chunks' => 1,
			'file_sha256'  => hash( 'sha256', $raw ),
		), 'https://owner.example.com' );
		$tid = $init['transfer_id'];
		$hijack = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'chunk',
			'transfer_id'  => $tid,
			'chunk_index'  => 0,
			'chunk_sha256' => hash( 'sha256', $raw ),
			'chunk_data'   => base64_encode( $raw ),
		), 'https://evil.example.com' );
		$this->assertEquals( 403, (int) $hijack['code'], 'Different source host must be rejected with 403' );
		$hijack_abort = SM_Backup_Transfer::handle_incoming_action( array(
			'action'      => 'abort',
			'transfer_id' => $tid,
		), 'https://evil.example.com' );
		$this->assertEquals( 403, (int) $hijack_abort['code'], 'Different source host must not abort another transfer' );

		SM_Backup_Transfer::handle_incoming_action( array( 'action' => 'abort', 'transfer_id' => $tid ), 'https://owner.example.com' );
		SM_Security::cleanup_directory( $src_zip['dir'] );
	}

	public function test_xfer_04_integrity_and_malicious_zip_rejection() {
		SM_Mock_State::reset( 'https://dest.example.com' );

		// 1. ZIP missing manifest.json must be rejected by validate_backup_zip.
		$no_manifest = SM_Mock_State::$upload_basedir . '/no-manifest.zip';
		$z1 = new ZipArchive();
		$z1->open( $no_manifest, ZipArchive::CREATE | ZipArchive::OVERWRITE );
		$z1->addFromString( 'random.txt', 'hello' );
		$z1->close();
		$check1 = SM_Backup_Transfer::validate_backup_zip( $no_manifest );
		$this->assertFalse( $check1['valid'], 'ZIP missing manifest.json must be rejected' );

		// 2. ZIP with Zip Slip entry must be rejected.
		$slip = SM_Mock_State::$upload_basedir . '/slip.zip';
		$z2 = new ZipArchive();
		$z2->open( $slip, ZipArchive::CREATE | ZipArchive::OVERWRITE );
		$z2->addFromString( 'manifest.json', '{"checksums":{"a":"b"}}' );
		$z2->addFromString( '../evil.php', '<?php echo 1;' );
		$z2->close();
		$check2 = SM_Backup_Transfer::validate_backup_zip( $slip );
		$this->assertFalse( $check2['valid'], 'ZIP with traversal/PHP entry must be rejected' );

		// 3. Corrupted chunk SHA-256 must fail with 422, and corrupted final SHA-256 must fail & clean workspace.
		$src_zip = $this->make_temp_backup_zip( 'bad-sha.zip', 50 );
		$raw     = file_get_contents( $src_zip['path'] );
		$init    = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'init',
			'source_site'  => 'https://source.example.com',
			'filename'     => 'bad-sha.zip',
			'file_size'    => strlen( $raw ),
			'chunk_size'   => SM_Backup_Transfer::MIN_CHUNK_BYTES,
			'total_chunks' => 1,
			'file_sha256'  => str_repeat( 'a', 64 ),
		), 'https://source.example.com' );
		$tid = $init['transfer_id'];

		$bad_chunk = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'chunk',
			'transfer_id'  => $tid,
			'chunk_index'  => 0,
			'chunk_sha256' => str_repeat( 'b', 64 ),
			'chunk_data'   => base64_encode( $raw ),
		), 'https://source.example.com' );
		$this->assertEquals( 422, (int) $bad_chunk['code'], 'Chunk with mismatched SHA-256 must return 422' );

		$ok_chunk = SM_Backup_Transfer::handle_incoming_action( array(
			'action'       => 'chunk',
			'transfer_id'  => $tid,
			'chunk_index'  => 0,
			'chunk_sha256' => hash( 'sha256', $raw ),
			'chunk_data'   => base64_encode( $raw ),
		), 'https://source.example.com' );
		$this->assertTrue( ! empty( $ok_chunk['success'] ), 'Valid chunk must succeed' );

		$bad_fin = SM_Backup_Transfer::handle_incoming_action( array(
			'action'      => 'finalize',
			'transfer_id' => $tid,
		), 'https://source.example.com' );
		$this->assertEquals( 422, (int) $bad_fin['code'], 'Finalize with mismatched full-file SHA-256 must return 422' );
		$this->assertFalse( is_dir( SM_Mock_State::$upload_basedir . '/site-mover-tmp/' . $tid ), 'Failed finalize must clean up temp transfer directory' );
		$this->assertFalse( is_file( SM_Mock_State::$upload_basedir . '/site-mover-inbox/bad-sha.zip' ), 'Failed finalize must never write file into inbox' );

		@unlink( $no_manifest );
		@unlink( $slip );
		SM_Security::cleanup_directory( $src_zip['dir'] );
	}

	public function test_xfer_05_resolve_destination_settings_and_source_path_safety() {
		SM_Mock_State::reset( 'https://source.example.com' );
		$secret1 = SM_Sync_Engine::generate_shared_secret();
		$secret2 = SM_Sync_Engine::generate_shared_secret();
		SM_Sync_Engine::save_settings( array(
			'mode'          => 'disabled',
			'remote_url'    => 'https://active-dest.example.com',
			'shared_secret' => $secret1,
		) );
		$saved_t = SM_Profiles::save_sync_target( 'Staging', array(
			'remote_url'    => 'https://staging.example.com',
			'shared_secret' => $secret2,
		) );
		$tid = $saved_t['target']['id'];

		// UI options must NEVER expose raw shared_secret.
		$ui_opts = SM_Backup_Transfer::get_ui_target_options();
		$this->assertEquals( 2, count( $ui_opts ), 'UI target options must include active and saved sync target' );
		$ui_json = SM_Security::safe_json_encode( $ui_opts );
		$this->assertFalse( strpos( $ui_json, $secret1 ) !== false || strpos( $ui_json, $secret2 ) !== false, 'UI target options must never leak shared secrets' );

		$r_active = SM_Backup_Transfer::resolve_destination_settings( 'active' );
		$this->assertTrue( ! empty( $r_active['success'] ) && $r_active['settings']['shared_secret'] === $secret1, 'active ref must resolve active secret server-side' );

		$r_target = SM_Backup_Transfer::resolve_destination_settings( 'target:' . $tid );
		$this->assertTrue( ! empty( $r_target['success'] ) && $r_target['settings']['remote_url'] === 'https://staging.example.com', 'target:<id> ref must resolve saved target' );

		$r_custom = SM_Backup_Transfer::resolve_destination_settings( 'custom', array(
			'remote_url'    => 'custom-dest.example.com/',
			'shared_secret' => $secret1,
		) );
		$this->assertTrue( ! empty( $r_custom['success'] ) && $r_custom['settings']['remote_url'] === 'https://custom-dest.example.com', 'custom ref must normalize scheme and trailing slash' );

		// Source path traversal must be strictly blocked.
		$bad_src = SM_Backup_Transfer::resolve_source_archive_path( 'inbox', '', '../wp-config.zip' );
		$this->assertFalse( $bad_src['success'], 'Traversal filename must be rejected' );
		$bad_scope = SM_Backup_Transfer::resolve_source_archive_path( 'export', 'import_123', 'test.zip' );
		$this->assertFalse( $bad_scope['success'], 'Non-export job prefix must be rejected for export scope' );
	}

	public function test_xfer_06_admin_modal_cli_and_js_contracts() {
		$root      = dirname( __DIR__ );
		$admin_php = file_get_contents( $root . '/includes/class-sm-admin.php' );
		$admin_js  = file_get_contents( $root . '/assets/js/admin.js' );
		$sync_php  = file_get_contents( $root . '/includes/class-sm-sync-engine.php' );
		$cli_php   = file_get_contents( $root . '/includes/class-sm-cli.php' );
		$uninstall = file_get_contents( $root . '/uninstall.php' );

		$this->assertTrue( strpos( $sync_php, "'/upload-backup'" ) !== false && strpos( $sync_php, 'rest_handle_upload_backup' ) !== false, 'Sync engine must register /upload-backup REST route' );
		$this->assertTrue( strpos( $admin_php, 'id="sm-send-backup-modal"' ) !== false, 'Admin UI must render #sm-send-backup-modal' );
		$this->assertTrue( strpos( $admin_php, 'type="password" id="sm-send-secret"' ) !== false, 'Send modal secret input must be masked as password' );
		$this->assertTrue( strpos( $admin_php, 'wp_ajax_sm_send_backup_step' ) !== false && strpos( $admin_php, 'wp_ajax_sm_ping_send_target' ) !== false, 'Admin must register send backup AJAX actions' );
		$this->assertTrue( strpos( $admin_js, 'openSendBackupModal' ) !== false && strpos( $admin_js, 'sm_send_backup_step' ) !== false, 'admin.js must implement openSendBackupModal and chunked transfer' );
		$this->assertFalse( strpos( $admin_js, '+ err.message +' ) !== false, 'admin.js must never contain literal + err.message +' );
		$this->assertTrue( strpos( $cli_php, 'function send_backup(' ) !== false, 'SM_CLI must expose send_backup command' );
		$this->assertTrue( strpos( $uninstall, 'sm_xfer_session_' ) !== false, 'uninstall.php must clean up sm_xfer_session_ transients' );
	}
}




