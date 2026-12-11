<?php
/**
 * Curve25519 with Monero's scalar handling — the ECDH under s_sr = k_v·D_e.
 *
 * The two convergence values come from monero-project's carrot_convergence.cpp at b13ab0c.
 * s_sr is the operation the receiver actually performs on every transaction it scans, so
 * this is the first test in the port that exercises real scanning work end to end.
 *
 * Beta 3.1 uses the unclamped functions in tevador/mx25519 at 420ccc2f.
 * The scalar boundary cases exercise the low three bits and bits 254 and 255
 * independently of the upstream payment vector.
 *
 *   php tests/carrot-x25519.test.php
 */

define( 'ABSPATH', __DIR__ . '/' );   // satisfy the includes' direct-access guard
require_once __DIR__ . '/../src/Carrot/X25519.php';

use XmrPay\Carrot\X25519;

$pass = 0; $fail = 0;
function ok( $n, $c, $x = '' ) { global $pass, $fail; if ( $c ) { $pass++; echo "PASS  $n\n"; } else { $fail++; echo "FAIL  $n" . ( $x !== '' ? "  — $x" : '' ) . "\n"; } }
function threw( $fn ) { try { $fn(); return false; } catch ( \Throwable $e ) { return true; } }

// ───────── convergence vectors ─────────
$d_e    = hex2bin( 'ae5802c6757d77bd7032e071f72fc99c31a01b9f1bc3af2671c482c8e458140e' );
$k_v    = hex2bin( '12624c702b4c1a22fd710a836894ed0705955502e6498e5c6e3ad6f5920bb00f' );
$De_sub = hex2bin( '09b26146c8e458ea0822958af12d5f99de17600849388d9f85eabda24934c346' );

ok( 'D_e = d_e·B  (mx25519_scmul_base_unclamped)',
	bin2hex( X25519::scalarmult_base( $d_e ) ) === 'f2296f8bd12d705b63d4d827011dd2b2834f2c3396e3546969110173fd14c11a',
	bin2hex( X25519::scalarmult_base( $d_e ) ) );
ok( 's_sr = k_v·D_e  (mx25519_scmul_key_unclamped — the receiver ECDH)',
	bin2hex( X25519::scalarmult( $k_v, $De_sub ) ) === '1ab57d1f23d12d3f67bb52587dd0c74123cbba6e1c4fd10d0a93067caff19647',
	bin2hex( X25519::scalarmult( $k_v, $De_sub ) ) );

// ───────── the exact clamp rule ─────────
// bit 255 IS cleared: two scalars differing only there must agree.
$s_lo = hex2bin( '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00' );
$s_hi = $s_lo; $s_hi[31] = chr( 0x80 );
ok( 'bit 255 is cleared (scalars differing only there agree)',
	X25519::scalarmult_base( $s_lo ) === X25519::scalarmult_base( $s_hi ) );

// The unclamped API preserves the low three bits of these two test scalars.
$s_a = hex2bin( '0802030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00' );
$s_b = $s_a; $s_b[0] = chr( 0x0f );   // same value with the low 3 bits set
ok( 'low 3 bits are NOT cleared (they change the result)',
	X25519::scalarmult_base( $s_a ) !== X25519::scalarmult_base( $s_b ) );

// bit 254 is NOT forced: clearing it must change the result.
$s_c = hex2bin( '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f40' );
$s_d = $s_c; $s_d[31] = chr( 0x00 );
ok( 'bit 254 is NOT forced (clearing it changes the result)',
	X25519::scalarmult_base( $s_c ) !== X25519::scalarmult_base( $s_d ) );

// and therefore ext-sodium, which always applies the full clamp, cannot substitute.
if ( function_exists( 'sodium_crypto_scalarmult' ) ) {
	$u = hex2bin( 'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c' );
	ok( 'differs from ext-sodium — sodium cannot be swapped in',
		X25519::scalarmult( $s_a, $u ) !== sodium_crypto_scalarmult( $s_a, $u ) );
} else {
	echo "SKIP  ext-sodium comparison (ext not loaded)\n";
}

// ───────── the u coordinate ─────────
$p_bytes  = str_pad( gmp_export( gmp_init( X25519::P, 10 ), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 32, "\0" );
$u9       = str_pad( "\x09", 32, "\0" );
$u9_hibit = $u9; $u9_hibit[31] = chr( 0x80 );
ok( 'the high bit of u is masked on load', X25519::scalarmult( $k_v, $u9 ) === X25519::scalarmult( $k_v, $u9_hibit ) );
ok( 'scalarmult against u = 9 equals scalarmult_base', X25519::scalarmult( $k_v, $u9 ) === X25519::scalarmult_base( $k_v ) );
// u >= p is reduced rather than rejected, matching the field representation in C
ok( 'u = p behaves as u = 0', X25519::scalarmult( $k_v, $p_bytes ) === X25519::scalarmult( $k_v, str_repeat( "\0", 32 ) ) );

// small-order u values collapse to the all-zero output — a shared secret of zero, which a
// caller must treat as a failure rather than as a usable secret.
$zero  = str_repeat( "\0", 32 );
$small = array( $zero, str_pad( "\x01", 32, "\0" ) );
$all_zero = true;
foreach ( $small as $u ) { if ( X25519::scalarmult( $k_v, $u ) !== $zero ) { $all_zero = false; } }
ok( 'small-order u yields the all-zero shared secret', $all_zero );

// ───────── differential against the C monero actually runs ─────────
// The retained TSV was generated with the portable implementation at e808a64.
// Its expected bytes also match the deployed beta's 420ccc2f revision. It covers scalars 0, 1, l, 2^255-1, 2^256-1 and
// the bit patterns that separate the clamp variants, against u values 0, 1, p-1, p, p+1
// and both small-order points.
$file = __DIR__ . '/vectors/x25519-mx.tsv';
$rows = file_exists( $file ) ? file( $file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) : array();
$n = 0; $bad = 0; $first = '';
foreach ( $rows as $line ) {
	if ( '' === $line || '#' === $line[0] ) { continue; }
	list( $mode, $s_hex, $u_hex, $want ) = array_pad( explode( "\t", $line ), 4, '' );
	$got = ( 'base' === $mode )
		? bin2hex( X25519::scalarmult_base( hex2bin( $s_hex ) ) )
		: bin2hex( X25519::scalarmult( hex2bin( $s_hex ), hex2bin( $u_hex ) ) );
	$n++;
	if ( $got !== $want ) { $bad++; if ( '' === $first ) { $first = "$mode s=$s_hex u=$u_hex got=$got want=$want"; } }
}
ok( 'differential vector file is populated', $n >= 376, "loaded $n" );
ok( "differential vs mx25519: $n cases", 0 === $bad, $first );

// ───────── shapes ─────────
ok( 'output is always 32 bytes', 32 === strlen( X25519::scalarmult_base( $d_e ) ) );
ok( 'short scalar rejected', threw( function () { X25519::scalarmult_base( str_repeat( "\0", 31 ) ); } ) );
ok( 'short point rejected', threw( function () use ( $k_v ) { X25519::scalarmult( $k_v, str_repeat( "\0", 31 ) ); } ) );

// ───────── ConvertPointE ─────────
// Monero applies u = (1+y)/(1-y), but its field inversion maps a zero denominator to zero.
// That makes y=1 a successful all-zero result rather than an error.
ok( 'y = 0 maps to u = 1', bin2hex( X25519::from_ed25519_y( gmp_init( 0 ) ) ) === str_pad( '01', 64, '0' ) );
ok( 'y = 1 maps to zero like fe_invert(0)', X25519::from_ed25519_y( gmp_init( 1 ) ) === str_repeat( "\0", 32 ) );
$p = gmp_init( X25519::P, 10 );
ok( 'y = -1 maps to u = 0', X25519::from_ed25519_y( gmp_sub( $p, 1 ) ) === str_repeat( "\0", 32 ) );
ok( 'non-canonical y = p is rejected', threw( function () use ( $p ) { X25519::from_ed25519_y( $p ); } ) );

// Frozen from monero-project 36739da's edwards_bytes_to_x25519_vartime(). The converter
// consumes only canonical y and ignores the x sign bit; it does not check the curve equation
// or subgroup, so off-curve y values and small-order points are deliberately present.
$convert_file = __DIR__ . '/vectors/x25519-convert.tsv';
$convert_rows = file_exists( $convert_file ) ? file( $convert_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) : array();
$convert_n = 0; $convert_bad = 0; $convert_first = '';
$mask_255 = gmp_sub( gmp_pow( 2, 255 ), 1 );
foreach ( $convert_rows as $line ) {
	if ( '' === $line || '#' === $line[0] ) { continue; }
	list( $edwards_hex, $want, $status, $case ) = array_pad( explode( "\t", $line ), 4, '' );
	$encoded = gmp_import( hex2bin( $edwards_hex ), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN );
	$y = gmp_and( $encoded, $mask_255 );
	$convert_n++;
	if ( 'ok' === $status ) {
		try {
			$got = bin2hex( X25519::from_ed25519_y( $y ) );
			$matches = $got === $want;
		} catch ( \Throwable $error ) {
			$got = 'THREW ' . $error->getMessage();
			$matches = false;
		}
	} else {
		$got = 'accepted';
		$matches = threw( function () use ( $y ) { X25519::from_ed25519_y( $y ); } );
	}
	if ( ! $matches ) {
		$convert_bad++;
		if ( '' === $convert_first ) { $convert_first = "$case got=$got want=$status:$want"; }
	}
}
ok( 'ConvertPointE vector file covers canonical, degenerate and small-order cases', $convert_n >= 31, "loaded $convert_n" );
ok( "differential vs edwards_bytes_to_x25519_vartime: $convert_n cases", 0 === $convert_bad, $convert_first );

echo "\n$pass passed, $fail failed\n";
exit( $fail > 0 ? 1 : 0 );
