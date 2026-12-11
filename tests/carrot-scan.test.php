<?php
/**
 * CARROT external receiver scan: convergence vectors, chain parsing and fail-closed gates.
 *
 * Expected values are copied from monero-project's carrot_convergence.cpp at b13ab0c.
 * The transaction fixture is the real beta-2 regtest transaction documented in
 * research/runtime/regtest/carrot-tx.json.
 *
 *   php tests/carrot-scan.test.php
 */

define( 'ABSPATH', __DIR__ . '/' );
if ( ! function_exists( 'wp_parse_url' ) ) { function wp_parse_url( $url, $component = -1 ) { return parse_url( (string) $url, $component ); } }
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../src/Carrot/Blake2b.php';
require_once __DIR__ . '/../src/Carrot/Hash.php';
require_once __DIR__ . '/../src/Carrot/Ed25519.php';
require_once __DIR__ . '/../src/Carrot/X25519.php';
if ( file_exists( __DIR__ . '/../src/Carrot/Enote.php' ) ) { require_once __DIR__ . '/../src/Carrot/Enote.php'; }
if ( file_exists( __DIR__ . '/../src/Carrot/Transaction.php' ) ) { require_once __DIR__ . '/../src/Carrot/Transaction.php'; }
if ( file_exists( __DIR__ . '/../src/Carrot/Scanner.php' ) ) { require_once __DIR__ . '/../src/Carrot/Scanner.php'; }

use XmrPay\Carrot\Ed25519;
use XmrPay\Carrot\Enote;
use XmrPay\Carrot\Scanner as CarrotScanner;
use XmrPay\Carrot\Transaction;
use XmrPay\Carrot\X25519;

$pass = 0; $fail = 0;
function ok( $n, $c, $x = '' ) { global $pass, $fail; if ( $c ) { $pass++; echo "PASS  $n\n"; } else { $fail++; echo "FAIL  $n" . ( $x !== '' ? "  — $x" : '' ) . "\n"; } }
function eq( $n, $got, $want ) { ok( $n, bin2hex( $got ) === $want, 'got ' . bin2hex( $got ) . ' want ' . $want ); }
function threw( $fn ) { try { $fn(); return false; } catch ( \Throwable $e ) { return true; } }
function bytes( $raw ) { return array_values( unpack( 'C*', $raw ) ); }

if ( ! class_exists( Enote::class ) || ! class_exists( Transaction::class ) || ! class_exists( CarrotScanner::class ) ) {
	ok( 'CARROT scan layer exists', false, 'Enote, Transaction and Scanner are not implemented' );
	echo "\n$pass passed, $fail failed\n";
	exit( 1 );
}

// These inputs are verbatim from carrot_convergence.cpp; changing them would hide drift.
$anchor          = hex2bin( 'caee1381775487a0982557f0d2680b55' );
$input_context   = hex2bin( '9423f74f3e869dc8427d8b35bb24c917480409c3f4750bff3c742f8e4d5af7bef7' );
$payment_id      = hex2bin( '4321734f56621440' );
$k_v             = hex2bin( '12624c702b4c1a22fd710a836894ed0705955502e6498e5c6e3ad6f5920bb00f' );
$D_e_main        = hex2bin( 'f2296f8bd12d705b63d4d827011dd2b2834f2c3396e3546969110173fd14c11a' );
$D_e_sub         = hex2bin( '09b26146c8e458ea0822958af12d5f99de17600849388d9f85eabda24934c346' );
$s_sr            = hex2bin( '1ab57d1f23d12d3f67bb52587dd0c74123cbba6e1c4fd10d0a93067caff19647' );
$s_ctx           = hex2bin( '911a15979c3d448aca2b81cd91d16ba2bf2ca4fa4f6dd16ad596c6304eb52227' );
$spend           = hex2bin( '97d227d0ff67e521b805d05d3a51390fd889181e334bf68156cb1e2d5aee6dd4' );
$amount          = '67000000000000';
$commitment      = hex2bin( 'a44cacd33bdacb1c86262987518885a6c22b569ffc89be13e730d5d175f2dede' );
$onetime         = hex2bin( 'cd9610e64abdae97e2f8d8580550dbdd0ed543c99740c9c90f9f2cc854841bfa' );
$amount_mask     = hex2bin( 'f5ff32293fa31ed6' );
$anchor_mask     = hex2bin( 'ed6dac7330268e639619551f662b19b5' );
$pid_mask        = hex2bin( '59220b6582addd7d' );

// The context tests pin the transaction inputs before testing keyed derivations.
$ki = hex2bin( 'fe6b00c10fd83455fc9b9828866ae41d0a124a5473aaf3529a5ea5086db937e2' );
eq( 'RingCT input_context = R || first key image', Enote::input_context_ringct( $ki ), '52' . bin2hex( $ki ) );
eq( 'coinbase input_context = C || IntToBytes256(height)', Enote::input_context_coinbase( 0x0102030405060708 ),
	'430807060504030201' . str_repeat( '00', 24 ) );
ok( 'convergence input_context is exactly 33 bytes', 33 === strlen( $input_context ) );

eq( 's_sender_receiver = k_v·D_e', X25519::scalarmult( $k_v, $D_e_sub ), bin2hex( $s_sr ) );
eq( 's_sender_receiver_ctx', Enote::contextualized_secret( $s_sr, $D_e_sub, $input_context ), bin2hex( $s_ctx ) );
eq( 'view_tag', Enote::view_tag( $s_sr, $input_context, $onetime ), '13191c' );
eq( 'onetime_address', Enote::onetime_address( $spend, $s_ctx, $commitment ), bin2hex( $onetime ) );
eq( 'onetime_address_coinbase', Enote::onetime_address_coinbase( $spend, $s_ctx, $amount ),
	'4f01c472b41a0d85f3c9bc88ad38b7fd47a24029508f84aea84f55d221a48d29' );

$amount_blinding = Enote::amount_blinding_factor( $s_ctx, $amount, $spend, Enote::TYPE_PAYMENT );
eq( 'amount blinding factor (payment)', $amount_blinding, 'dd8f4252476020ddab59df4ec0ca506e6d25618bfe465e13302276398b23550f' );
eq( 'amount_commitment', Enote::amount_commitment( $amount, $amount_blinding ), bin2hex( $commitment ) );
eq( 'amount_encryption_mask', Enote::amount_encryption_mask( $s_ctx, $onetime ), bin2hex( $amount_mask ) );
eq( 'anchor_encryption_mask', Enote::anchor_encryption_mask( $s_ctx, $onetime ), bin2hex( $anchor_mask ) );
eq( 'payment_id_encryption_mask', Enote::payment_id_encryption_mask( $s_ctx, $onetime ), bin2hex( $pid_mask ) );
eq( 'special janus anchor', Enote::janus_anchor_special( $D_e_main, $input_context, $onetime, $k_v ),
	'ed214f5093ad9c5da37765459ac45837' );

// A match is creditable only when ownership, commitment and normal Janus agree.
$amount_enc = Enote::amount_bytes( $amount ) ^ $amount_mask;
$anchor_enc = $anchor ^ $anchor_mask;
$pid_enc    = $payment_id ^ $pid_mask;
$enote = array(
	'onetime_address'        => $onetime,
	'amount_commitment'      => $commitment,
	'amount_enc'             => $amount_enc,
	'anchor_enc'             => $anchor_enc,
	'view_tag'               => hex2bin( '13191c' ),
	'enote_ephemeral_pubkey' => $D_e_sub,
	'input_context'          => $input_context,
	'payment_id_enc'         => $pid_enc,
	'coinbase'               => false,
);
$scanner = new CarrotScanner();
$match   = $scanner->scan_external( $enote, $s_sr, $k_v, $spend, true );
ok( 'full external scan accepts the golden enote', is_array( $match ) );
ok( 'full scan recovers exact amount', is_array( $match ) && $match['amount_atomic'] === $amount );
eq( 'full scan recovers payment id', is_array( $match ) ? $match['payment_id'] : '', bin2hex( $payment_id ) );
ok( 'full scan reports commitment + Janus gates', is_array( $match ) && $match['commitment_ok'] && $match['janus_ok'] );

$bad = $enote; $bad['amount_commitment'] = hex2bin( Ed25519::H_HEX );
ok( 'valid-point but wrong commitment is rejected', null === $scanner->scan_external( $bad, $s_sr, $k_v, $spend, true ) );
$bad = $enote; $bad['anchor_enc'][0] = chr( ord( $bad['anchor_enc'][0] ) ^ 1 );
ok( 'wrong Janus anchor is rejected', null === $scanner->scan_external( $bad, $s_sr, $k_v, $spend, true ) );
$bad = $enote; $bad['onetime_address'] = hex2bin( 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f' );
ok( 'non-canonical onetime point is rejected', null === $scanner->scan_external( $bad, $s_sr, $k_v, $spend, true ) );
$bad = $enote; $bad['enote_ephemeral_pubkey'] = str_repeat( "\0", 32 );
ok( 'small-order Curve25519 D_e is rejected', null === $scanner->scan_external( $bad, str_repeat( "\0", 32 ), $k_v, $spend, true ) );

// Public convergence answers from monero-project/monero#9559 at b3b634b9.
$reference = new CarrotScanner( 'carrot-b3b634b9' );
$reference_enote = array_merge( $enote, array(
	'onetime_address'   => hex2bin( 'f34bb382ed97bdc4dec12aa4db8a8395db43480a55fd948df4ee8085955aa330' ),
	'amount_commitment' => hex2bin( '0af4d7a5e1cde8fa389e219774b3d85a2da6d97d7ab73af9cf1855d33201609d' ),
	'view_tag'          => hex2bin( 'ad6162' ),
	'amount_enc'        => Enote::amount_bytes( $amount ) ^ hex2bin( '7e2de72cc19a38bb' ),
	'anchor_enc'        => $anchor ^ hex2bin( '37cc1c9b92b3c58c216aa753ac35c586' ),
	'payment_id_enc'    => $payment_id ^ hex2bin( 'c2a3af1afff587a8' ),
) );
$receipt = $reference->scan_external( $reference_enote, $s_sr, $k_v, $spend, true );
ok( 'reference external payment verifies the amount, payment ID, commitment and normal Janus',
	is_array( $receipt ) && $amount === $receipt['amount_atomic'] && $payment_id === $receipt['payment_id']
	&& $receipt['commitment_ok'] && $receipt['janus_ok'] && ! $receipt['janus_special']
	&& Enote::TYPE_PAYMENT === $receipt['enote_type'] );
ok( 'reference and beta explicitly reject the other revision',
	null === $scanner->scan_external( $reference_enote, $s_sr, $k_v, $spend, true )
	&& null === $reference->scan_external( $enote, $s_sr, $k_v, $spend, true ) );
ok( 'unknown receiver revision is rejected', threw( function () { new CarrotScanner( 'unknown' ); } ) );
$invalid_anchor = $reference_enote;
$invalid_anchor['anchor_enc'] = hex2bin( '37cc1c9b92b3c58c216aa753ac35c586' ) ^
	Enote::janus_anchor_special( $D_e_sub, $input_context, $reference_enote['onetime_address'], $k_v );
ok( 'reference external payment rejects a beta special Janus anchor',
	null === $reference->scan_external( $invalid_anchor, $s_sr, $k_v, $spend, true ) );

// Coinbase has no RingCT commitment: its plaintext amount and block height must still be
// bound by ownership, the view tag and normal Janus before it is returned.
$coinbase_height  = 71;
$coinbase_context = Enote::input_context_coinbase( $coinbase_height );
$coinbase_pid     = str_repeat( "\0", 8 );
$coinbase_d       = XmrPay\Carrot\Hash::scalar( XmrPay\Carrot\Hash::transcript(
	Enote::DS_EPHEMERAL_PRIVKEY, array( $anchor, $coinbase_context, $spend, ( new Ed25519() )->encode( ( new Ed25519() )->mul_base( Ed25519::scalar( $k_v ) ) ), $coinbase_pid ) ) );
$coinbase_D       = X25519::scalarmult_base( $coinbase_d );
$coinbase_shared  = X25519::scalarmult( $k_v, $coinbase_D );
$coinbase_s_ctx   = Enote::contextualized_secret( $coinbase_shared, $coinbase_D, $coinbase_context );
$coinbase_amount  = '500000000000';
$coinbase_Ko      = Enote::onetime_address_coinbase( $spend, $coinbase_s_ctx, $coinbase_amount );
$coinbase_tx = array(
	'vin'   => array( array( 'gen' => array( 'height' => $coinbase_height ) ) ),
	'vout'  => array( array( 'amount' => $coinbase_amount, 'target' => array( 'carrot_v1' => array(
		'key' => bin2hex( $coinbase_Ko ),
		'view_tag' => bin2hex( Enote::view_tag( $coinbase_shared, $coinbase_context, $coinbase_Ko ) ),
		'encrypted_janus_anchor' => bin2hex( $anchor ^ Enote::anchor_encryption_mask( $coinbase_s_ctx, $coinbase_Ko ) ),
	) ) ) ),
	'extra' => array_merge( array( 4, 1 ), bytes( $coinbase_D ) ),
);
$coinbase_match = ( new CarrotScanner() )->detect_in_tx(
	$coinbase_tx, bin2hex( $spend ), bin2hex( $k_v ), false );
ok( 'coinbase scan accepts a fully bound enote', is_array( $coinbase_match ) );
ok( 'coinbase scan recovers its plaintext amount',
	is_array( $coinbase_match ) && $coinbase_amount === $coinbase_match['amount_atomic'] );

// This shape is copied from the real regtest JSON to pin daemon-field association.
$real_tx = array(
	'vin' => array( array( 'key' => array( 'amount' => 0, 'key_offsets' => array(), 'k_image' => bin2hex( $ki ) ) ) ),
	'vout' => array(
		array( 'amount' => 0, 'target' => array( 'carrot_v1' => array(
			'key' => '295f8d1085237e16e6c86b13429607e1fda0f1cbdb74f1ce14156ff35025c2b5', 'view_tag' => '41b6ed',
			'encrypted_janus_anchor' => '518721120c94fbd8cc98a43e190cbc5d' ) ) ),
		array( 'amount' => 0, 'target' => array( 'carrot_v1' => array(
			'key' => '6630924f65b3055ac56d033bf820aeae5012bdbdb2557017999e1d05037e8df4', 'view_tag' => '0c157a',
			'encrypted_janus_anchor' => '4795f7573c195766130e1e4d8aa42d2a' ) ) ),
	),
	'extra' => array( 1, 118, 105, 66, 104, 71, 159, 176, 209, 122, 78, 157, 189, 166, 38, 213, 251, 101, 32, 93, 231,
		178, 142, 206, 251, 27, 22, 184, 24, 98, 102, 1, 80, 2, 9, 1, 125, 244, 125, 148, 42, 229, 218, 50 ),
	'rct_signatures' => array(
		'type' => 7,
		'ecdhInfo' => array( array( 'amount' => 'b8ed3f1ea53e93dc' ), array( 'amount' => '67dbcb69e6f11dc5' ) ),
		'outPk' => array( '7a16f3973c04b1eda1aee4f3bbf67162ff0289622d0e76077fbf6878da153c96',
			'08ce22d4b1a683620921ff46bd5e5cbb21d3ccc436a56eb895d99b02c375d5a6' ),
	),
);
$parsed = Transaction::parse( $real_tx );
ok( 'real tx parses two CARROT enotes', 2 === count( $parsed['enotes'] ) );
eq( 'real tx input context comes from first key image', $parsed['input_context'], '52' . bin2hex( $ki ) );
eq( 'tag 02 subtype 01 yields pid_enc', $parsed['payment_id_enc'], '7df47d942ae5da32' );
eq( 'tag 01 D_e is shared by output 0', $parsed['enotes'][0]['enote_ephemeral_pubkey'], '76694268479fb0d17a4e9dbda626d5fb65205de7b28ecefb1b16b81862660150' );
ok( 'tag 01 D_e is shared by output 1', $parsed['enotes'][0]['enote_ephemeral_pubkey'] === $parsed['enotes'][1]['enote_ephemeral_pubkey'] );

$foreign = new CarrotScanner();
ok( 'real foreign tx is scanned without a false match', null === $foreign->detect_in_tx( $real_tx,
	$spend ? bin2hex( $spend ) : '', bin2hex( $k_v ), true ) );
ok( 'two outputs sharing tag 01 perform one ECDH', $foreign->readable() && 1 === $foreign->ecdh_count(),
	'ecdh=' . $foreign->ecdh_count() );

$per_output = $real_tx;
$per_output['extra'] = array_merge( array( 4, 2 ), bytes( $D_e_main ), bytes( $D_e_sub ), array( 2, 9, 1 ), bytes( hex2bin( '7df47d942ae5da32' ) ) );
$parsed = Transaction::parse( $per_output );
ok( 'tag 04 associates D_e by output index',
	$parsed['enotes'][0]['enote_ephemeral_pubkey'] === $D_e_main && $parsed['enotes'][1]['enote_ephemeral_pubkey'] === $D_e_sub );

$both = $per_output;
$both['extra'] = array_merge( array( 1 ), bytes( $D_e_sub ), $per_output['extra'] );
$parsed = Transaction::parse( $both );
ok( 'tag 01 takes precedence when tag 04 is also present',
	$parsed['enotes'][0]['enote_ephemeral_pubkey'] === $D_e_sub && $parsed['enotes'][1]['enote_ephemeral_pubkey'] === $D_e_sub );

$wrong_count = $real_tx;
$wrong_count['extra'] = array_merge( array( 4, 1 ), bytes( $D_e_main ) );
ok( 'tag 04 count must equal output count', threw( function () use ( $wrong_count ) { Transaction::parse( $wrong_count ); } ) );
$truncated = $real_tx; $truncated['extra'] = array( 1, 2, 3 );
ok( 'truncated tx_extra is rejected', threw( function () use ( $truncated ) { Transaction::parse( $truncated ); } ) );

echo "\n$pass passed, $fail failed\n";
exit( $fail > 0 ? 1 : 0 );
