<?php
/**
 * CARROT's Ed25519 layer: the key hierarchy's curve half, plus the validation the vendored
 * curve code does not do.
 *
 * The convergence values are copied from monero-project's own
 * tests/unit_tests/carrot_convergence.cpp at b13ab0c. Reproducing K_s = k_gi·G + k_ps·T from
 * a master secret exercises the whole stack at once — BLAKE2b, the transcript encoding, the
 * wide scalar reduction, the T generator and the double-scalar multiplication.
 *
 *   php tests/carrot-ed25519.test.php
 */

define( 'ABSPATH', __DIR__ . '/' );   // satisfy the includes' direct-access guard
if ( ! function_exists( 'wp_parse_url' ) ) { function wp_parse_url( $url, $component = -1 ) { return parse_url( (string) $url, $component ); } }
require_once __DIR__ . '/bootstrap.php';   // pulls in the vendored curve + Scanner
require_once __DIR__ . '/../src/Carrot/Blake2b.php';
require_once __DIR__ . '/../src/Carrot/Hash.php';
require_once __DIR__ . '/../src/Carrot/AccountSecrets.php';
require_once __DIR__ . '/../src/Carrot/Ed25519.php';

use XmrPay\Carrot\Ed25519;
use XmrPay\Carrot\Hash;
use XmrPay\Carrot\AccountSecrets;

$pass = 0; $fail = 0;
function ok( $n, $c, $x = '' ) { global $pass, $fail; if ( $c ) { $pass++; echo "PASS  $n\n"; } else { $fail++; echo "FAIL  $n" . ( $x !== '' ? "  — $x" : '' ) . "\n"; } }
function threw( $fn ) { try { $fn(); return false; } catch ( \Throwable $e ) { return true; } }

$e = new Ed25519();

// ───────── generators ─────────
// T is embedded rather than reproduced by hash-to-point at runtime, so pin it: a wrong T
// silently breaks every onetime address without ever raising an error.
ok( 'T decodes and is in the prime-order subgroup',
	$e->encode_hex( $e->generator_t() ) === Ed25519::T_HEX && ! $e->is_small_order( $e->generator_t() ) && $e->is_torsion_free( $e->generator_t() ) );
// H is read out of the same generators.cpp as T; that it equals the constant the legacy
// commitment check has been using all along is independent evidence both readings are right.
ok( 'H matches the constant Scanner already uses for commitments', Ed25519::H_HEX === \XmrPay\Scanner::H_POINT );

// ───────── convergence vectors, curve half ─────────
$s_master = hex2bin( '6e02e67b303dc713276bb1a4d70b0083b78e4f50e34e209da9f0377cdc3d376e' );
$k_ps     = AccountSecrets::prove_spend_key( $s_master );
$s_vb     = AccountSecrets::view_balance_secret( $s_master );
$k_gi     = AccountSecrets::generate_image_key( AccountSecrets::generate_image_preimage( $s_vb ), hex2bin( '0ea83cfaa5a4b8e3fcfd1073e84459b8ecbcfa4affe6a6bf5688c113b9e9ecc3' ) );
$k_v      = AccountSecrets::view_incoming_key( $s_vb );

$K_ps = $e->mul( $e->generator_t(), Ed25519::scalar( $k_ps ) );
ok( 'K_ps = k_ps·T', $e->encode_hex( $K_ps ) === '0ea83cfaa5a4b8e3fcfd1073e84459b8ecbcfa4affe6a6bf5688c113b9e9ecc3', $e->encode_hex( $K_ps ) );

$K_s = $e->double_mul_base_t( Ed25519::scalar( $k_gi ), Ed25519::scalar( $k_ps ) );
ok( 'K_s = k_gi·G + k_ps·T  (double-scalar)', $e->encode_hex( $K_s ) === '905f67e69c39948e03dacbcfaeb2e766bfb407cdae53f1b11a813df99d9444e5', $e->encode_hex( $K_s ) );

$K_v = $e->mul( $K_s, Ed25519::scalar( $k_v ) );
ok( 'K_v = k_v·K_s', $e->encode_hex( $K_v ) === '34e4a36c249e3e0d22a4ee4d6a4da5ee89b12dc42223a12195af8dd727eb35fc', $e->encode_hex( $K_v ) );

// ───────── subaddress chain, j = (5, 16) ─────────
// the u32 arguments here are the first real exercise of the transcript's little-endian ints.
$s_ga = AccountSecrets::generate_address_secret( $s_vb );
$ap1  = Hash::bytes32( Hash::transcript( 'Carrot address index preimage 1', array( array( 'u32', 5 ), array( 'u32', 16 ) ) ), $s_ga );
ok( 's^j_ap1 = H_32[s_ga](j_major, j_minor)', bin2hex( $ap1 ) === '9c21bf89635102f5379f97b5d08074e6ed36084544262f92a93d7644945475f1', bin2hex( $ap1 ) );

$ap2 = Hash::bytes32( Hash::transcript( 'Carrot address index preimage 2',
	array( array( 'u32', 5 ), array( 'u32', 16 ), $e->encode( $K_s ), $e->encode( $K_v ) ) ), $ap1 );
ok( 's^j_ap2 = H_32[s^j_ap1](j, K_s, K_v)', bin2hex( $ap2 ) === '97d954f490a552e9faa5db4866441c0973d0f42aec56c8c2d553f6b43b4e9580', bin2hex( $ap2 ) );

$subscal = Hash::scalar( Hash::transcript( 'Carrot subaddress scalar', array( $e->encode( $K_s ) ) ), $ap2 );
ok( 'k^j_subscal = H_n[s^j_ap2](K_s)', bin2hex( $subscal ) === 'fe701755513860e77ae77bdb4f3161714635e0d48cea3f4f330895e910670103', bin2hex( $subscal ) );

$K_sub_s = $e->mul( $K_s, Ed25519::scalar( $subscal ) );
ok( 'K^j_s = k^j_subscal·K_s', $e->encode_hex( $K_sub_s ) === '97d227d0ff67e521b805d05d3a51390fd889181e334bf68156cb1e2d5aee6dd4', $e->encode_hex( $K_sub_s ) );
$K_sub_v = $e->mul( $K_v, Ed25519::scalar( $subscal ) );
ok( 'K^j_v = k^j_subscal·K_v', $e->encode_hex( $K_sub_v ) === '99a684cd429d88815cb1f90b794522b32812388a9f35120cfc08c7435f7bd51f', $e->encode_hex( $K_sub_v ) );

// ───────── arithmetic ─────────
ok( 'P - P is the identity', $e->is_identity( $e->sub( $K_s, $K_s ) ) );
ok( 'P + (-P) is the identity', $e->is_identity( $e->add( $K_s, $e->negate( $K_s ) ) ) );
ok( 'sub is the inverse of add', $e->encode_hex( $e->sub( $e->add( $K_s, $K_v ), $K_v ) ) === $e->encode_hex( $K_s ) );
// this is the shape the scan path uses: recover K_s^j by stripping the key extension
$ext = $e->double_mul_base_t( Ed25519::scalar( $k_gi ), Ed25519::scalar( $k_ps ) );
ok( 'K_o - extension recovers the spend key', $e->encode_hex( $e->sub( $e->add( $K_sub_s, $ext ), $ext ) ) === $e->encode_hex( $K_sub_s ) );
ok( 'k=0 gives the identity', $e->is_identity( $e->mul_base( 0 ) ) );
ok( 'scalar round-trips through 32 little-endian bytes',
	bin2hex( Ed25519::scalar_bytes( Ed25519::scalar( $k_ps ) ) ) === bin2hex( $k_ps ) );

// ───────── rejections the vendored code does not make ─────────
// non-canonical: y >= q. decodepoint() builds y from bits 0..254 and never compares it to q,
// so without this check two distinct byte strings decode to the same point.
ok( 'non-canonical y = q rejected',
	threw( function () use ( $e ) { $e->decode( hex2bin( 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f' ) ); } ) );
ok( 'non-canonical y = q+1 rejected',
	threw( function () use ( $e ) { $e->decode( hex2bin( 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f' ) ); } ) );
ok( 'wrong length rejected', threw( function () use ( $e ) { $e->decode( str_repeat( "\0", 31 ) ); } ) );

// NEGATIVE ZERO — the identity (x=0, y=1) encoded with the sign bit set, claiming x is odd.
// The vendored decodepoint() flips the sign with q - x, which for x = 0 gives q instead of 0:
// an unreduced coordinate that compares unequal to zero everywhere downstream, so this
// disguised identity used to sail straight past is_identity(). Found by an adversarial pass.
$neg_zero = '0100000000000000000000000000000000000000000000000000000000000080';
ok( 'negative-zero identity rejected', threw( function () use ( $e, $neg_zero ) { $e->decode( hex2bin( $neg_zero ) ); } ) );
// the general property that kills that whole class of encoding: canonical bytes are the only
// ones that survive a decode/encode round trip.
$round_trips = true;
foreach ( array( Ed25519::T_HEX, Ed25519::H_HEX, '0100000000000000000000000000000000000000000000000000000000000000' ) as $hex ) {
	if ( $e->encode_hex( $e->decode( hex2bin( $hex ) ) ) !== $hex ) { $round_trips = false; }
}
ok( 'canonical encodings round-trip exactly', $round_trips );
ok( 'decoded coordinates are reduced mod q',
	gmp_cmp( $e->decode( hex2bin( Ed25519::T_HEX ) )[0], gmp_init( Ed25519::Q, 10 ) ) < 0 );

// the full small-order set: order 1, 2, 4 and 8. all are on the curve, so isoncurve() alone
// would wave every one of them through.
$small = array(
	'identity'   => '0100000000000000000000000000000000000000000000000000000000000000',
	'order 2'    => 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
	'order 4'    => '0000000000000000000000000000000000000000000000000000000000000000',
	'order 4 -'  => '0000000000000000000000000000000000000000000000000000000000000080',
	'order 8 a'  => '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
	'order 8 b'  => 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
);
$all_small = true; $all_rejected = true;
foreach ( $small as $name => $hex ) {
	$P = $e->decode( hex2bin( $hex ) );                                   // on the curve: decodes fine
	if ( ! $e->is_small_order( $P ) ) { $all_small = false; }
	if ( ! threw( function () use ( $e, $hex ) { $e->decode_subgroup( hex2bin( $hex ) ); } ) ) { $all_rejected = false; }
}
ok( 'all 6 small-order points are detected', $all_small );
ok( 'decode_subgroup rejects every small-order point', $all_rejected );

// torsioned but NOT small-order: a valid point plus an order-2 point. This is the case that
// slips past a small-order check alone, which is why the full l·P test has to stay.
$order2    = $e->decode( hex2bin( 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f' ) );
$torsioned = $e->add( $K_s, $order2 );
ok( 'torsioned point is not small-order', ! $e->is_small_order( $torsioned ) );
ok( 'torsioned point fails the l·P test', ! $e->is_torsion_free( $torsioned ) );
ok( 'decode_subgroup rejects it',
	threw( function () use ( $e, $torsioned ) { $e->decode_subgroup( $e->encode( $torsioned ) ); } ) );
ok( 'a legitimate key passes decode_subgroup',
	$e->encode_hex( $e->decode_subgroup( $e->encode( $K_s ) ) ) === $e->encode_hex( $K_s ) );

echo "\n$pass passed, $fail failed\n";
exit( $fail > 0 ? 1 : 0 );
