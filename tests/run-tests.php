<?php
/**
 * Standalone CLI Test Runner: `php tests/run-tests.php`
 */
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/TestSuite.php';

$suite   = new SM_TDD_TestSuite();
$results = $suite->run_all();
$passed  = 0;
$failed  = 0;

echo '=== Site Mover v' . ( defined( 'SM_VERSION' ) ? SM_VERSION : '7.1.0' ) . ' TDD Test Suite (' . count( $results ) . " Tests) ===\n";
foreach ( $results as $name => $info ) {
	if ( 'PASS' === $info['status'] ) {
		$passed++;
		echo "[PASS] {$name}\n";
	} else {
		$failed++;
		echo "[FAIL] {$name} -> {$info['error']}\n";
	}
}
echo "-------------------------------------------------------\n";
echo "Total: " . count( $results ) . " | Passed: {$passed} | Failed: {$failed}\n";
if ( class_exists( 'SM_Mock_State' ) && '' !== SM_Mock_State::$upload_basedir && is_dir( SM_Mock_State::$upload_basedir ) && class_exists( 'SM_Security' ) ) {
	SM_Security::cleanup_directory( SM_Mock_State::$upload_basedir );
}
exit( $failed > 0 ? 1 : 0 );
