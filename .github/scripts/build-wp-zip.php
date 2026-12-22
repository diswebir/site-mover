<?php
/**
 * Build a clean WordPress-installable ZIP package for Site Mover.
 *
 * Usage:
 *   php .github/scripts/build-wp-zip.php [--output-dir=dist] [--notes-file=dist/release-notes.md] [--expected-version=7.0.0]
 */

declare(strict_types=1);

if ( PHP_SAPI !== 'cli' ) {
	fwrite( STDERR, "This script must be run from the command line.\n" );
	exit( 1 );
}

if ( ! class_exists( 'ZipArchive' ) ) {
	fwrite( STDERR, "ERROR: PHP ZipArchive extension is required.\n" );
	exit( 1 );
}

$options = getopt( '', array( 'output-dir:', 'notes-file:', 'expected-version:' ) );

$root_dir         = realpath( dirname( __DIR__, 2 ) );
$plugin_slug      = 'site-mover';
$output_dir_arg   = isset( $options['output-dir'] ) && '' !== trim( (string) $options['output-dir'] )
	? trim( (string) $options['output-dir'] )
	: 'dist';
$notes_file_arg   = isset( $options['notes-file'] ) && '' !== trim( (string) $options['notes-file'] )
	? trim( (string) $options['notes-file'] )
	: '';
$expected_version = isset( $options['expected-version'] ) && '' !== trim( (string) $options['expected-version'] )
	? trim( (string) $options['expected-version'] )
	: '';

if ( false === $root_dir || ! is_dir( $root_dir ) ) {
	fwrite( STDERR, "ERROR: Could not resolve repository root directory.\n" );
	exit( 1 );
}

function fail_build( string $message ): void {
	fwrite( STDERR, "ERROR: {$message}\n" );
	exit( 1 );
}

function resolve_output_path( string $base_dir, string $path ): string {
	$is_abs = (bool) preg_match( '/^(?:[A-Za-z]:[\\\\\/]|\/)/', $path );
	return $is_abs ? $path : $base_dir . DIRECTORY_SEPARATOR . $path;
}

function extract_required_match( string $content, string $pattern, string $label ): string {
	if ( ! preg_match( $pattern, $content, $matches ) || ! isset( $matches[1] ) ) {
		fail_build( "Could not parse version from {$label}." );
	}
	return trim( $matches[1] );
}

function normalize_zip_path( string $path ): string {
	return str_replace( '\\', '/', $path );
}

function is_excluded_rel_path( string $rel_path ): bool {
	$rel_path = ltrim( normalize_zip_path( $rel_path ), '/' );
	$basename = basename( $rel_path );

	$excluded_exact = array(
		'.gitignore',
		'README.md',
		'.DS_Store',
		'Thumbs.db',
	);
	if ( in_array( $basename, $excluded_exact, true ) || in_array( $rel_path, $excluded_exact, true ) ) {
		return true;
	}

	if ( preg_match( '/\.zip$/i', $basename ) ) {
		return true;
	}

	$excluded_prefixes = array(
		'.git/',
		'.github/',
		'tests/',
		'dist/',
	);
	foreach ( $excluded_prefixes as $prefix ) {
		if ( 0 === strpos( $rel_path, $prefix ) || $rel_path === rtrim( $prefix, '/' ) ) {
			return true;
		}
	}

	return false;
}

function extract_changelog_section( string $readme_content, string $version ): string {
	$normalized = str_replace( array( "\r\n", "\r" ), "\n", $readme_content );
	$pos        = stripos( $normalized, '== Changelog ==' );
	if ( false === $pos ) {
		return '';
	}

	$after_header = substr( $normalized, $pos + strlen( '== Changelog ==' ) );
	$pattern      = '/^=\s*' . preg_quote( $version, '/' ) . '\s*=\s*\n(.*?)(?=^=\s*[^=\n]+=\s*$|\z)/ms';
	if ( ! preg_match( $pattern, $after_header, $matches ) ) {
		return '';
	}

	return trim( $matches[1] );
}

// 1. Validate version parity across plugin metadata files.
$main_file   = $root_dir . DIRECTORY_SEPARATOR . 'site-mover.php';
$readme_file = $root_dir . DIRECTORY_SEPARATOR . 'readme.txt';
$pot_file    = $root_dir . DIRECTORY_SEPARATOR . 'languages' . DIRECTORY_SEPARATOR . 'site-mover.pot';

foreach ( array( $main_file, $readme_file, $pot_file ) as $required_meta ) {
	if ( ! is_file( $required_meta ) ) {
		fail_build( "Missing required metadata file: {$required_meta}" );
	}
}

$main_content   = (string) file_get_contents( $main_file );
$readme_content = (string) file_get_contents( $readme_file );
$pot_content    = (string) file_get_contents( $pot_file );

$versions = array(
	'site-mover.php (Header Version)' => extract_required_match(
		$main_content,
		'/^\s*\*\s*Version:\s*([^\s]+)/mi',
		'site-mover.php header Version'
	),
	'site-mover.php (SM_VERSION)'     => extract_required_match(
		$main_content,
		"/define\(\s*'SM_VERSION'\s*,\s*'([^']+)'\s*\);/",
		'site-mover.php SM_VERSION constant'
	),
	'readme.txt (Stable tag)'         => extract_required_match(
		$readme_content,
		'/^Stable tag:\s*([^\s]+)/mi',
		'readme.txt Stable tag'
	),
	'languages/site-mover.pot'        => extract_required_match(
		$pot_content,
		'/"Project-Id-Version:\s*Site Mover\s+([^\s\\\\]+)\\\\n"/',
		'languages/site-mover.pot Project-Id-Version'
	),
);

$version = reset( $versions );
if ( ! preg_match( '/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/', $version ) ) {
	fail_build( "Invalid semver version format: {$version}" );
}

foreach ( $versions as $source => $value ) {
	if ( $value !== $version ) {
		$summary = array();
		foreach ( $versions as $k => $v ) {
			$summary[] = "{$k}={$v}";
		}
		fail_build( 'Version mismatch detected: ' . implode( ', ', $summary ) );
	}
}

if ( '' !== $expected_version && $expected_version !== $version ) {
	fail_build( "Expected version '{$expected_version}' does not match plugin version '{$version}'." );
}

// 2. Collect strictly allowed production files.
$include_files = array(
	'site-mover.php',
	'uninstall.php',
	'readme.txt',
);
$include_dirs = array(
	'assets',
	'includes',
	'languages',
);

$files_to_pack = array();

foreach ( $include_files as $rel_file ) {
	$abs_file = $root_dir . DIRECTORY_SEPARATOR . $rel_file;
	if ( ! is_file( $abs_file ) ) {
		fail_build( "Missing required production file: {$rel_file}" );
	}
	$files_to_pack[ normalize_zip_path( $rel_file ) ] = $abs_file;
}

foreach ( $include_dirs as $rel_dir ) {
	$abs_dir = $root_dir . DIRECTORY_SEPARATOR . $rel_dir;
	if ( ! is_dir( $abs_dir ) ) {
		fail_build( "Missing required production directory: {$rel_dir}" );
	}

	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator( $abs_dir, FilesystemIterator::SKIP_DOTS ),
		RecursiveIteratorIterator::LEAVES_ONLY
	);

	foreach ( $iterator as $file_info ) {
		if ( ! $file_info->isFile() || $file_info->isLink() ) {
			continue;
		}
		$abs_path = $file_info->getPathname();
		$rel_path = normalize_zip_path( ltrim( substr( $abs_path, strlen( $root_dir ) ), '\\/' ) );
		if ( is_excluded_rel_path( $rel_path ) ) {
			continue;
		}
		$files_to_pack[ $rel_path ] = $abs_path;
	}
}

ksort( $files_to_pack, SORT_STRING );

// 3. Prepare output directory and build ZIP.
$output_dir = resolve_output_path( $root_dir, $output_dir_arg );
if ( ! is_dir( $output_dir ) && ! mkdir( $output_dir, 0755, true ) && ! is_dir( $output_dir ) ) {
	fail_build( "Failed to create output directory: {$output_dir}" );
}

$zip_filename = "{$plugin_slug}-{$version}.zip";
$zip_path     = $output_dir . DIRECTORY_SEPARATOR . $zip_filename;
if ( is_file( $zip_path ) ) {
	unlink( $zip_path );
}

$zip  = new ZipArchive();
$open = $zip->open( $zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE );
if ( true !== $open ) {
	fail_build( "Could not open ZIP archive for writing (code {$open}): {$zip_path}" );
}

foreach ( $files_to_pack as $rel_path => $abs_path ) {
	$entry_name = "{$plugin_slug}/{$rel_path}";
	if ( ! $zip->addFile( $abs_path, $entry_name ) ) {
		$zip->close();
		fail_build( "Failed to add file to ZIP: {$entry_name}" );
	}
	if ( defined( 'ZipArchive::OPSYS_UNIX' ) ) {
		$zip->setExternalAttributesName( $entry_name, ZipArchive::OPSYS_UNIX, 0100644 << 16 );
	}
}

if ( ! $zip->close() ) {
	fail_build( "Failed to finalize ZIP archive: {$zip_path}" );
}

// 4. Re-open ZIP and verify integrity and WordPress package structure.
$verify = new ZipArchive();
if ( true !== $verify->open( $zip_path ) ) {
	fail_build( "Failed to re-open built ZIP for verification: {$zip_path}" );
}

$seen_entries = array();
$file_count   = 0;

for ( $i = 0; $i < $verify->numFiles; $i++ ) {
	$name = $verify->getNameIndex( $i );
	if ( false === $name ) {
		$verify->close();
		fail_build( "Failed to read ZIP entry at index {$i}." );
	}
	if ( false !== strpos( $name, '\\' ) ) {
		$verify->close();
		fail_build( "ZIP entry contains backslash separator: {$name}" );
	}
	if ( 0 !== strpos( $name, "{$plugin_slug}/" ) ) {
		$verify->close();
		fail_build( "ZIP entry does not live under '{$plugin_slug}/' root: {$name}" );
	}
	if ( false !== strpos( $name, '../' ) ) {
		$verify->close();
		fail_build( "ZIP entry contains path traversal: {$name}" );
	}

	$inner_rel = substr( $name, strlen( "{$plugin_slug}/" ) );
	if ( '' !== $inner_rel && is_excluded_rel_path( $inner_rel ) ) {
		$verify->close();
		fail_build( "ZIP contains excluded development file: {$name}" );
	}

	$seen_entries[ $name ] = true;
	if ( substr( $name, -1 ) !== '/' ) {
		$file_count++;
	}
}
$verify->close();

$required_entries = array(
	"{$plugin_slug}/site-mover.php",
	"{$plugin_slug}/uninstall.php",
	"{$plugin_slug}/readme.txt",
	"{$plugin_slug}/includes/class-sm-autoloader.php",
	"{$plugin_slug}/assets/js/admin.js",
	"{$plugin_slug}/assets/css/admin.css",
	"{$plugin_slug}/assets/fonts/vazirmatn/vazirmatn-arabic.woff2",
	"{$plugin_slug}/languages/site-mover.pot",
);

foreach ( $required_entries as $req ) {
	if ( ! isset( $seen_entries[ $req ] ) ) {
		fail_build( "Built ZIP is missing required entry: {$req}" );
	}
}

if ( $file_count < 30 ) {
	fail_build( "Built ZIP contains too few files ({$file_count}; expected at least 30)." );
}

// 5. Write SHA-256 checksum file.
$sha256        = hash_file( 'sha256', $zip_path );
if ( false === $sha256 ) {
	fail_build( "Failed to calculate SHA-256 checksum for {$zip_path}" );
}
$checksum_path = $zip_path . '.sha256';
$checksum_body = "{$sha256}  {$zip_filename}\n";
if ( false === file_put_contents( $checksum_path, $checksum_body ) ) {
	fail_build( "Failed to write checksum file: {$checksum_path}" );
}

// 6. Optionally generate release notes from readme.txt changelog.
if ( '' !== $notes_file_arg ) {
	$notes_path = resolve_output_path( $root_dir, $notes_file_arg );
	$notes_dir  = dirname( $notes_path );
	if ( ! is_dir( $notes_dir ) && ! mkdir( $notes_dir, 0755, true ) && ! is_dir( $notes_dir ) ) {
		fail_build( "Failed to create release notes directory: {$notes_dir}" );
	}

	$changelog = extract_changelog_section( $readme_content, $version );
	if ( '' === $changelog ) {
		$changelog = "See `readme.txt` for details about Site Mover v{$version}.";
	}

	$notes = "## Site Mover v{$version}\n\n"
		. "### WordPress Installation\n"
		. "1. Download **`{$zip_filename}`** from the Assets section below.\n"
		. "2. In WordPress Admin, go to **Plugins > Add New > Upload Plugin**.\n"
		. "3. Select `{$zip_filename}`, click **Install Now**, and then **Activate Plugin**.\n\n"
		. "> The archive extracts cleanly into `wp-content/plugins/{$plugin_slug}/`.\n\n"
		. "### SHA-256 Checksum\n"
		. "```text\n"
		. "{$sha256}  {$zip_filename}\n"
		. "```\n\n"
		. "### Changelog\n"
		. "{$changelog}\n";

	if ( false === file_put_contents( $notes_path, $notes ) ) {
		fail_build( "Failed to write release notes file: {$notes_path}" );
	}
}

$zip_path_out = normalize_zip_path( $zip_path );
echo "VERSION={$version}\n";
echo "ZIP_PATH={$zip_path_out}\n";
echo "SHA256={$sha256}\n";
echo "FILE_COUNT={$file_count}\n";
