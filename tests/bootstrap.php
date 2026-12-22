<?php
/**
 * Test Bootstrap for Site Mover TDD Suite.
 */
require_once __DIR__ . '/MockWP.php';

$autoloader = dirname( __DIR__ ) . '/includes/class-sm-autoloader.php';
if ( file_exists( $autoloader ) ) {
	require_once $autoloader;
	SM_Autoloader::register();
}
