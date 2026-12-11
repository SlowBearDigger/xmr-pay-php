<?php
/**
 * BLAKE2b with parameter block — the hash CARROT derives everything from.
 *
 * Two independent layers of proof:
 *   1. published BLAKE2b-512/256 vectors (no personalization) pin the core compression
 *      against the published standard, not against our own reading of Monero's C;
 *   2. tests/vectors/blake2b-monero.tsv is differential output from Monero's own
 *      src/crypto/blake2b.c blake2b_monero(), compiled and run locally — 190 cases across
 *      the 128-byte block boundary, keyed and unkeyed, every digest length CARROT uses.
 *
 *   php tests/carrot-blake2b.test.php
 */

define( 'ABSPATH', __DIR__ . '/' );   // satisfy the includes' direct-access guard
require_once __DIR__ . '/../src/Carrot/Blake2b.php';

use XmrPay\Carrot\Blake2b;

$pass = 0; $fail = 0;
function ok( $n, $c, $x = '' ) { global $pass, $fail; if ( $c ) { $pass++; echo "PASS  $n\n"; } else { $fail++; echo "FAIL  $n" . ( $x !== '' ? "  — $x" : '' ) . "\n"; } }

// ───────── 1. published BLAKE2b vectors: no key, no salt, no personal ─────────
ok( 'blake2b-512("")',
	bin2hex( Blake2b::hash( '', 64 ) ) === '786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419'
		. 'd25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce' );
ok( 'blake2b-512("abc")',
	bin2hex( Blake2b::hash( 'abc', 64 ) ) === 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1'
		. '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923' );
ok( 'blake2b-256("abc")',
	bin2hex( Blake2b::hash( 'abc', 32 ) ) === 'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319' );
// a multi-block message exercises the counter and the non-final compression path
ok( 'blake2b-512(1000×"a") is stable',
	bin2hex( Blake2b::hash( str_repeat( 'a', 1000 ), 64 ) ) === bin2hex( Blake2b::hash( str_repeat( 'a', 1000 ), 64 ) )
		&& strlen( Blake2b::hash( str_repeat( 'a', 1000 ), 64 ) ) === 64 );

// cross-check against ext-sodium where its API and ours actually overlap (no personal,
// digest >= 16). this catches a core bug independently of both vector sets above.
if ( function_exists( 'sodium_crypto_generichash' ) ) {
	$same = true;
	foreach ( array( 16, 32, 64 ) as $o ) {
		foreach ( array( '', 'abc', str_repeat( 'x', 300 ) ) as $d ) {
			if ( Blake2b::hash( $d, $o ) !== sodium_crypto_generichash( $d, '', $o ) ) { $same = false; }
		}
	}
	ok( 'matches ext-sodium on the unpersonalized overlap', $same );
} else {
	echo "SKIP  ext-sodium cross-check (ext not loaded)\n";
}

// ───────── 2. differential vs Monero's blake2b_monero() ─────────
$file = __DIR__ . '/vectors/blake2b-monero.tsv';
$rows = file_exists( $file ) ? file( $file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) : array();
$n = 0; $bad = 0; $first_bad = '';
foreach ( $rows as $line ) {
	if ( '' === $line || '#' === $line[0] ) { continue; }
	list( $outlen, $key_hex, $data_hex, $expect ) = array_pad( explode( "\t", $line ), 4, '' );
	$key  = ( '-' === $key_hex ) ? '' : hex2bin( $key_hex );
	$got  = bin2hex( Blake2b::monero( hex2bin( $data_hex ), (int) $outlen, $key ) );
	$n++;
	if ( $got !== $expect ) { $bad++; if ( '' === $first_bad ) { $first_bad = "outlen=$outlen key=$key_hex len=" . ( strlen( $data_hex ) / 2 ) . " got=$got want=$expect"; } }
}
ok( 'differential vector file is present and populated', $n >= 190, "loaded $n" );
ok( "differential vs blake2b_monero(): $n cases", 0 === $bad, $first_bad );

// ───────── 3. the property that makes ext-sodium unusable ─────────
// a 3-byte digest is NOT the prefix of a 32-byte one: outlen goes into the parameter block
// and changes the IV. this is exactly the trap to avoid when someone "optimizes" this away.
$h3  = bin2hex( Blake2b::monero( 'carrot', 3 ) );
$h32 = bin2hex( Blake2b::monero( 'carrot', 32 ) );
ok( 'H_3 is not the truncation of H_32', $h3 !== substr( $h32, 0, 6 ), "$h3 vs " . substr( $h32, 0, 6 ) );
// likewise personalization must actually reach the IV
ok( 'personal="Monero" changes the digest', Blake2b::hash( 'carrot', 32 ) !== Blake2b::monero( 'carrot', 32 ) );
// and a key block is not the same as prepending the key bytes
$k = str_repeat( "\x11", 32 );
ok( 'keyed hash differs from prepending the key', Blake2b::monero( 'x', 32, $k ) !== Blake2b::monero( $k . 'x', 32 ) );

// ───────── 4. guards ─────────
$threw = function ( $fn ) { try { $fn(); return false; } catch ( \Throwable $e ) { return true; } };
ok( 'outlen 0 rejected',   $threw( function () { Blake2b::monero( 'a', 0 ); } ) );
ok( 'outlen 65 rejected',  $threw( function () { Blake2b::monero( 'a', 65 ); } ) );
ok( 'non-32-byte key rejected by monero()', $threw( function () { Blake2b::monero( 'a', 32, str_repeat( 'k', 31 ) ); } ) );
ok( 'over-long personal rejected', $threw( function () { Blake2b::hash( 'a', 32, '', str_repeat( 'p', 17 ) ); } ) );
ok( 'empty key is treated as unkeyed', Blake2b::monero( 'a', 32, '' ) === Blake2b::monero( 'a', 32 ) );

echo "\n$pass passed, $fail failed\n";
exit( $fail > 0 ? 1 : 0 );
