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
		foreach ( glob( $plugin_dir . '/*.php' ) as $file ) {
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

		$q = SM_Sync_Engine::get_failed_queue();
		$this->assertTrue( isset( $q['trash:4242'] ), 'Failed trash item must be stored in dead-letter queue' );
		$this->assertEquals( 'trash', $q['trash:4242']['action'], 'Failed queue MUST preserve action=trash instead of overwriting with upsert' );
		$this->assertTrue( ! empty( $q['trash:4242']['next_retry_at'] ) && $q['trash:4242']['next_retry_at'] > time(), 'Failed queue must schedule future exponential backoff timestamp' );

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

		$this->assertTrue( strpos( $main_php, "define( 'SM_VERSION', '7.0.0' );" ) !== false, 'SM_VERSION must be 7.0.0' );
		$this->assertTrue( strpos( $main_php, 'Version:           7.0.0' ) !== false, 'Plugin header Version must be 7.0.0' );
		$this->assertTrue( strpos( $readme, 'Stable tag: 7.0.0' ) !== false, 'readme.txt Stable tag must be 7.0.0' );
		$this->assertTrue( strpos( $pot, 'Site Mover 7.0.0' ) !== false, '.pot version must be 7.0.0' );
		foreach ( array( 'sm_migration_history', 'sm_import_journals', 'sm_saved_profiles', 'sm_sync_targets', 'sm_schedule_settings', 'sm_notification_settings' ) as $opt ) {
			$this->assertTrue( strpos( $uninstall, $opt ) !== false, 'uninstall.php must clean up v7.0 option: ' . $opt );
		}
	}
}



