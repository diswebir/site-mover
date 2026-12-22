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

echo '=== Site Mover v7.0.0 TDD Test Suite (' . count( $results ) . " Tests) ===\n";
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
exit( $failed > 0 ? 1 : 0 );
