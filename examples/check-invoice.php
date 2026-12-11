<?php
// Read a private invoice configuration from stdin. Never send it from a browser.
// Usage: php examples/check-invoice.php < /private/invoice.json
require dirname( __DIR__ ) . '/autoload.php';

try {
	$invoice = json_decode( stream_get_contents( STDIN ), true, 512, JSON_THROW_ON_ERROR );
	$expected = XmrPay\Util::xmr_to_pico_exact( $invoice['expected_xmr'] );
	if ( gmp_cmp( $expected, 0 ) <= 0 || ! is_int( $invoice['birthday'] ) || $invoice['birthday'] < 0 ) {
		throw new InvalidArgumentException( 'A positive invoice amount and a block birthday are required' );
	}
	$scanner = new XmrPay\Scanner( $invoice['nodes'], $invoice['network'] );
	if ( ! $scanner->address_valid( $invoice['address'] ) ) {
		throw new InvalidArgumentException( 'Invoice address does not match the selected network' );
	}
	$tip = $scanner->tip_height();
	if ( $tip === null ) { throw new RuntimeException( 'Nodes did not agree on the height' ); }
	$scan = $scanner->scan_all( $invoice['address'], $invoice['view_key'], $invoice['birthday'], $tip - 1, [
		'tip' => $tip,
		'max_blocks' => 30,
		'restore_height' => $invoice['birthday'],
	] );
	$payment = XmrPay\Util::summarize_payments( $scan['matches'], $expected, '0', $invoice['min_confirmations'] );
	// This small example rescans a complete window. Durable checkpoints belong in the adapter.
	if ( $scan['scanned_to'] !== $tip - 1 || $scan['reorg_detected'] || isset( $scan['checkpoint_error'] ) || $scan['unsupported_outputs'] ) {
		$payment['paid'] = false;
		$payment['status'] = 'scan_incomplete';
	}
	echo json_encode( [
		'payment' => $payment,
		'overpaid_xmr' => XmrPay\Util::pico_to_string( $payment['overpaid_pico'] ),
		'shortfall_xmr' => XmrPay\Util::pico_to_string( $payment['shortfall_pico'] ),
		'scanned_to' => $scan['scanned_to'],
	], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR ), "\n";
} catch ( Throwable $error ) {
	fwrite( STDERR, 'Invoice verification failed: ' . get_class( $error ) . "\n" );
	exit( 1 );
}
