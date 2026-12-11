<?php
/**
 * CARROT derivation layer against monero-project's OWN convergence vectors.
 *
 * Every expected value below is copied from tests/unit_tests/carrot_convergence.cpp at
 * commit 36739da — the same file upstream uses to keep its implementations in agreement.
 * Matching them proves BLAKE2b, the keyed mode, the fixed-transcript encoding and the
 * wide scalar reduction are all simultaneously right, which no unit test of the parts
 * could show on its own.
 *
 * Only the hash-side vectors are here. The ones needing curve arithmetic (K_ps = k_ps·T,
 * subaddress keys, onetime addresses) come with the Ed25519 work.
 *
 *   php tests/carrot-hash.test.php
 */

define( 'ABSPATH', __DIR__ . '/' );   // satisfy the includes' direct-access guard
require_once __DIR__ . '/../src/Carrot/Blake2b.php';
require_once __DIR__ . '/../src/Carrot/Hash.php';
require_once __DIR__ . '/../src/Carrot/AccountSecrets.php';

use XmrPay\Carrot\Hash;
use XmrPay\Carrot\AccountSecrets;

$pass = 0; $fail = 0;
function ok( $n, $c, $x = '' ) { global $pass, $fail; if ( $c ) { $pass++; echo "PASS  $n\n"; } else { $fail++; echo "FAIL  $n" . ( $x !== '' ? "  — $x" : '' ) . "\n"; } }
function eq( $n, $got_bin, $want_hex ) { ok( $n, bin2hex( $got_bin ) === $want_hex, 'got ' . bin2hex( $got_bin ) . ' want ' . $want_hex ); }

// ───────── fixtures, verbatim from carrot_convergence.cpp ─────────
$s_master              = hex2bin( '6e02e67b303dc713276bb1a4d70b0083b78e4f50e34e209da9f0377cdc3d376e' );
$k_prove_spend         = 'c9651fc906015afeefdb8d3bf7be621c36e035de2a85cb22dd4b869a22086f0e';
$partial_spend_pubkey  = hex2bin( '0ea83cfaa5a4b8e3fcfd1073e84459b8ecbcfa4affe6a6bf5688c113b9e9ecc3' );
$s_view_balance        = '59b2ee8646923309384704613418f5982b0167eb3cd87c6c067ee10700c3af91';
$s_generate_image_pre  = '0f3bf96a0642ab4cd10e8c64fba1cc535379ec18dbc7d304d50eb753197e266f';
$k_generate_image      = 'b5d11670cbbbf7a70aa3a6eb88723d49f645162eb3603f70854a80a8dbceb404';
$k_view_incoming       = '12624c702b4c1a22fd710a836894ed0705955502e6498e5c6e3ad6f5920bb00f';
$s_generate_address    = '039f0744fb138954072ee6bcbda4b5c085fd05e09b476a7b34ad20bf9ad440bc';

// ───────── the hierarchy, in dependency order ─────────
eq( 'k_ps = H_n[s_m]()  (prove-spend key)', AccountSecrets::prove_spend_key( $s_master ), $k_prove_spend );

$s_vb = AccountSecrets::view_balance_secret( $s_master );
eq( 's_vb = H_32[s_m]()  (view-balance secret)', $s_vb, $s_view_balance );

$s_gp = AccountSecrets::generate_image_preimage( $s_vb );
eq( 's_gp = H_32[s_vb]()  (generate-image preimage)', $s_gp, $s_generate_image_pre );

// the only one taking an argument — proves the transcript appends args after the domain sep
eq( 'k_gi = H_n[s_gp](K_ps)  (generate-image key)',
	AccountSecrets::generate_image_key( $s_gp, $partial_spend_pubkey ), $k_generate_image );

eq( 'k_v  = H_n[s_vb]()  (incoming view key)', AccountSecrets::view_incoming_key( $s_vb ), $k_view_incoming );
eq( 's_ga = H_32[s_vb]()  (generate-address secret)', AccountSecrets::generate_address_secret( $s_vb ), $s_generate_address );

// chaining from the master alone must reproduce the same leaves
$chain_ok = AccountSecrets::view_incoming_key( AccountSecrets::view_balance_secret( $s_master ) );
eq( 'k_v derived straight from s_master', $chain_ok, $k_view_incoming );

// ───────── transcript encoding ─────────
ok( 'transcript is length-prefixed', Hash::transcript( 'abc' ) === chr( 3 ) . 'abc' );
ok( 'transcript appends raw args', Hash::transcript( 'ab', array( "\x01\x02" ) ) === chr( 2 ) . 'ab' . "\x01\x02" );
ok( 'u32 args go in little-endian', Hash::transcript( 'a', array( array( 'u32', 5 ) ) ) === chr( 1 ) . 'a' . "\x05\x00\x00\x00" );
ok( 'u64 args go in little-endian', Hash::transcript( 'a', array( array( 'u64', 1 ) ) ) === chr( 1 ) . 'a' . "\x01\x00\x00\x00\x00\x00\x00\x00" );
// the length prefix is the anti-collision property: without it these two would be equal
ok( 'length prefix separates ambiguous domain seps',
	Hash::transcript( 'ab', array( 'c' ) ) !== Hash::transcript( 'abc' ) );
$threw = false; try { Hash::transcript( str_repeat( 'x', 256 ) ); } catch ( \Throwable $e ) { $threw = true; }
ok( 'domain separator over 255 bytes rejected', $threw );

// ───────── wide scalar reduction ─────────
// a scalar is reduced mod l, so the 64-byte input must not be usable unreduced
$wide_l = str_pad( gmp_export( gmp_init( Hash::L, 10 ), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 64, "\0" );
ok( 'sc_reduce(l) === 0', Hash::sc_reduce_wide( $wide_l ) === str_repeat( "\0", 32 ) );
ok( 'sc_reduce(0) === 0 and is 32 bytes', Hash::sc_reduce_wide( str_repeat( "\0", 64 ) ) === str_repeat( "\0", 32 ) );
$wide_l1 = str_pad( gmp_export( gmp_add( gmp_init( Hash::L, 10 ), 1 ), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 64, "\0" );
ok( 'sc_reduce(l+1) === 1', Hash::sc_reduce_wide( $wide_l1 ) === "\x01" . str_repeat( "\0", 31 ) );
ok( 'sc_reduce output is always 32 bytes', 32 === strlen( Hash::sc_reduce_wide( str_repeat( "\xff", 64 ) ) ) );
$threw = false; try { Hash::sc_reduce_wide( str_repeat( "\0", 32 ) ); } catch ( \Throwable $e ) { $threw = true; }
ok( 'sc_reduce rejects a 32-byte input', $threw );

// H_n must reduce: a raw 32-byte truncation of H_64 would sometimes exceed l
ok( 'H_n output is a reduced scalar',
	gmp_cmp( gmp_import( Hash::scalar( 'x', $s_master ), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), gmp_init( Hash::L, 10 ) ) < 0 );

echo "\n$pass passed, $fail failed\n";
exit( $fail > 0 ? 1 : 0 );
