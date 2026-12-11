<?php
/**
 * Integration boundary between Ed25519's affine public API and its extended backend.
 *
 *   php tests/carrot-ed25519-fast.test.php
 */

define( 'ABSPATH', __DIR__ . '/' );
if ( ! function_exists( 'wp_parse_url' ) ) { function wp_parse_url( $url, $component = -1 ) { return parse_url( (string) $url, $component ); } }
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../src/Carrot/Ed25519.php';

use MoneroIntegrations\MoneroPhp\ed25519 as VendoredEd25519;
use XmrPay\Carrot\Ed25519;

$pass = 0; $fail = 0;
function ok_fast( $name, $condition, $detail = '' ) { global $pass, $fail; if ( $condition ) { $pass++; echo "PASS  $name\n"; } else { $fail++; echo "FAIL  $name" . ( '' !== $detail ? "  — $detail" : '' ) . "\n"; } }

$curve = new Ed25519();
$reference = new VendoredEd25519();

$k_ps = hex2bin( 'c9651fc906015afeefdb8d3bf7be621c36e035de2a85cb22dd4b869a22086f0e' );
$k_gi = hex2bin( 'b5d11670cbbbf7a70aa3a6eb88723d49f645162eb3603f70854a80a8dbceb404' );
$k_a = hex2bin( 'dd8f4252476020ddab59df4ec0ca506e6d25618bfe465e13302276398b23550f' );
$amount = gmp_init( '67000000000000', 10 );

$commitment = $curve->double_mul_base_h( $k_a, $amount );
ok_fast( 'C_a = k_a·G + a·H uses the G/H double-scalar API',
	$curve->encode_hex( $commitment ) === 'a44cacd33bdacb1c86262987518885a6c22b569ffc89be13e730d5d175f2dede',
	$curve->encode_hex( $commitment ) );

$public_points = array(
	$curve->identity(),
	$curve->generator_t(),
	$curve->generator_h(),
	$curve->mul_base( $k_ps ),
	$curve->mul( $curve->generator_t(), $k_ps ),
	$curve->double_mul_base_t( $k_gi, $k_ps ),
	$commitment,
);
$all_affine = true;
foreach ( $public_points as $point ) {
	$all_affine = $all_affine && 2 === count( $point ) && $point[0] instanceof \GMP && $point[1] instanceof \GMP;
}
ok_fast( 'the public point representation remains an affine GMP pair', $all_affine );

// The vendored recursion treats a negative scalar as its magnitude. It is odd but public,
// observable behavior, so swapping the backend must not turn it into a new exception.
ok_fast( 'negative scalar compatibility is preserved',
	$curve->encode_hex( $curve->mul_base( -2 ) ) === $curve->encode_hex( $curve->mul_base( 2 ) ) );

$base_hexes = array(
	'5866666666666666666666666666666666666666666666666666666666666666',
	Ed25519::H_HEX,
	Ed25519::T_HEX,
);
$differential_ok = true;
$differential_detail = '';
for ( $i = 0; $i < 24; ++$i ) {
	$base_hex = $base_hexes[ $i % count( $base_hexes ) ];
	$scalar_bytes = hash( 'sha256', "Ed25519 integration differential\0" . pack( 'N', $i ), true );
	$scalar = Ed25519::scalar( $scalar_bytes );
	$fast_point = $curve->decode( hex2bin( $base_hex ) );
	$slow_point = $reference->decodepoint( hex2bin( $base_hex ) );
	$actual = $curve->encode( $curve->mul( $fast_point, $scalar ) );
	$expected = $reference->encodepoint( $reference->scalarmult( $slow_point, $scalar ) );
	if ( ! hash_equals( $expected, $actual ) ) {
		$differential_ok = false;
		$differential_detail = "case $i: " . bin2hex( $actual ) . ' != ' . bin2hex( $expected );
		break;
	}
}
ok_fast( 'fast arbitrary multiplication matches the affine reference (24 cases)', $differential_ok, $differential_detail );

$slow_double_t = $reference->edwards(
	$reference->scalarmult_base( Ed25519::scalar( $k_gi ) ),
	$reference->scalarmult( $reference->decodepoint( hex2bin( Ed25519::T_HEX ) ), Ed25519::scalar( $k_ps ) )
);
ok_fast( 'G/T Straus result matches two affine reference multiplications',
	hash_equals( $reference->encodepoint( $slow_double_t ), $curve->encode( $curve->double_mul_base_t( $k_gi, $k_ps ) ) ) );

$slow_double_h = $reference->edwards(
	$reference->scalarmult_base( Ed25519::scalar( $k_a ) ),
	$reference->scalarmult( $reference->decodepoint( hex2bin( Ed25519::H_HEX ) ), $amount )
);
ok_fast( 'G/H Straus result matches two affine reference multiplications',
	hash_equals( $reference->encodepoint( $slow_double_h ), $curve->encode( $commitment ) ) );

// Both Monero d80596ad and b3b634b9 give these compressed encodings. The
// public PHP API accepts full-width multipliers, including for torsion points.
$wide = gmp_sub( gmp_pow( 2, 256 ), 1 );
$order_four = $curve->decode( str_repeat( "\0", 32 ) );
ok_fast( 'full-width arbitrary multiplication preserves the torsion component',
    $curve->encode_hex( $curve->mul( $order_four, $wide ) ) ===
    '0000000000000000000000000000000000000000000000000000000000000080' );
ok_fast( 'full-width key extension agrees with Monero',
    $curve->encode_hex( $curve->double_mul_base_t( $wide, 9 ) ) ===
    '5e8bfdfcfef46b1fee0d02ecae977b1f985029e91e5dffc2606f75ed7258b6b1' );
ok_fast( 'full-width amount commitment agrees with Monero',
    $curve->encode_hex( $curve->double_mul_base_h( $wide, 9 ) ) ===
    'b8725464b411a40d11b89f1ad037a67abd332c2ef41c3a493e011ac69ce1a5ee' );

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
