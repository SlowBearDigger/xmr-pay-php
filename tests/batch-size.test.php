<?php
// Decoded FCMP++ replies can exceed the response cap when fifty transactions are combined.
function wp_safe_remote_post( $url, $args ) {
	$request = json_decode( $args['body'], true );
	if ( substr( $url, -17 ) === '/get_transactions' ) {
		$rows = array();
		foreach ( $request['txs_hashes'] as $hash ) {
			$rows[] = array( 'tx_hash' => $hash, 'block_height' => 100, 'in_pool' => false,
				'as_json' => json_encode( array( 'extra' => array(), 'vout' => array(), 'proof_padding' => str_repeat( 'x', 90000 ) ) ) );
		}
		$body = json_encode( array( 'txs' => $rows ) );
	} else {
		$body = json_encode( array( 'result' => array( 'block_header' => array( 'height' => 100, 'hash' => str_repeat( 'a', 64 ), 'prev_hash' => str_repeat( 'b', 64 ) ), 'tx_hashes' => $GLOBALS['hashes'] ) ) );
	}
	return array( 'response' => array( 'code' => 200 ), 'body' => $body );
}
function is_wp_error( $response ) { return false; }
function wp_remote_retrieve_response_code( $response ) { return $response['response']['code']; }
function wp_remote_retrieve_body( $response ) { return $response['body']; }
require_once dirname( __DIR__ ) . '/autoload.php';
$GLOBALS['hashes'] = array();
for ( $index = 0; $index < 106; $index++ ) { $GLOBALS['hashes'][] = hash( 'sha256', 'transaction-' . $index ); }
$scanner = new XmrPay\Scanner( 'http://node', 'testnet' );
$transactions = $scanner->fetch_txs( $GLOBALS['hashes'] );
if ( ! is_array( $transactions ) || count( $transactions ) !== 106 ) { throw new RuntimeException( 'large decoded transaction groups must retain every requested transaction' ); }
$scan = $scanner->scan_all(
	'BbDBYK2gevu6rq2qNHZ4Gi9LFx88hH2xQMVK3qNN3kvPfdLfecYiwZnDtTidHVZqmL7nFgouLgcKe3qoqPQXmK4qM9GQcNo',
	'4180cc067a4839fb31ec1c8db8bc171a4a357c7491d3f8e739098249e60f9b0b', 100, 100, array( 'tip' => 101 )
);
if ( $scan['scanned_to'] !== 100 || $scan['checkpoint']['height'] !== 100 ) { throw new RuntimeException( 'a busy block must not stall on the per-reply size cap' ); }
if ( $scanner->fetch_txs( array( $GLOBALS['hashes'][0], $GLOBALS['hashes'][0] ) ) !== null ) { throw new RuntimeException( 'batching must preserve duplicate-request rejection' ); }
echo "ALL GREEN bounded transaction batches\n";
