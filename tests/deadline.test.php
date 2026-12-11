<?php
// Delayed acquisition must consume one shared budget, including canonical rechecks.
function wp_safe_remote_post( $url, $args ) {
	$GLOBALS['requests']++;
	$delay = $GLOBALS['delay'];
	if ( ! empty( $GLOBALS['late_validation'] ) && $GLOBALS['requests'] >= 3 ) { $delay = 0.2; }
	$timeout = (float) $args['timeout'];
	usleep( (int) ( min( $delay, $timeout ) * 1000000 ) );
	if ( $delay > $timeout ) { return new DeadlineError(); }
	$request = json_decode( $args['body'], true );
	$height = $request['params']['height'];
	return array( 'response' => array( 'code' => 200 ), 'body' => json_encode( array( 'result' => array(
		'block_header' => array( 'height' => $height, 'hash' => hash( 'sha256', "block-$height" ), 'prev_hash' => hash( 'sha256', 'block-' . ( $height - 1 ) ) ),
		'tx_hashes' => array(),
	) ) ) );
}
class DeadlineError { public function get_error_code() { return 'http_request_failed'; } }
function is_wp_error( $response ) { return $response instanceof DeadlineError; }
function wp_remote_retrieve_response_code( $response ) { return $response['response']['code']; }
function wp_remote_retrieve_body( $response ) { return $response['body']; }
require_once dirname( __DIR__ ) . '/autoload.php';
function deadline_check( $condition, $name ) {
	if ( ! $condition ) { throw new RuntimeException( $name ); }
	echo "PASS $name\n";
}
$scanner = new XmrPay\Scanner( 'http://localhost:28081', 'testnet', 12 );
$address = 'BbDBYK2gevu6rq2qNHZ4Gi9LFx88hH2xQMVK3qNN3kvPfdLfecYiwZnDtTidHVZqmL7nFgouLgcKe3qoqPQXmK4qM9GQcNo';
$view = '4180cc067a4839fb31ec1c8db8bc171a4a357c7491d3f8e739098249e60f9b0b';
$GLOBALS['requests'] = 0;
$GLOBALS['delay'] = 0.12;
$started = microtime( true );
$result = $scanner->scan_all( $address, $view, 1, 10, array( 'tip' => 11, 'time_budget' => 0.05 ) );
$elapsed = microtime( true ) - $started;
deadline_check( $elapsed < 0.15 && $GLOBALS['requests'] === 1, 'one HTTP call is capped by the global deadline' );
deadline_check( ! empty( $result['budget_exhausted'] ) && $result['scanned_to'] === 0 && $result['checkpoint'] === null && $result['matches'] === array(), 'expired acquisition cannot advance or return credit' );
$GLOBALS['delay'] = 0.02;
$GLOBALS['requests'] = 0;
$result = $scanner->scan_all( $address, $view, 1, 10, array( 'tip' => 11, 'time_budget' => 0.2 ) );
deadline_check( $result['scanned_to'] > 0 && $result['scanned_to'] < 10 && $result['checkpoint']['height'] === $result['scanned_to'], 'reserved validation time permits durable partial progress under latency' );
$options = array( 'tip' => 11, 'time_budget' => 0.2, 'checkpoint' => $result['checkpoint'] );
$next = $scanner->scan_all( $address, $view, $result['scanned_to'] + 1, 10, $options );
deadline_check( $next['scanned_to'] > $result['scanned_to'], 'next scan receives a fresh budget and resumes' );
$GLOBALS['requests'] = 0;
$GLOBALS['late_validation'] = true;
$result = $scanner->scan_all( $address, $view, 1, 10, array( 'tip' => 11, 'time_budget' => 0.12 ) );
deadline_check( ! empty( $result['budget_exhausted'] ) && $result['checkpoint_error'] === 'budget-exhausted' && $result['scanned_to'] === 0 && $result['matches'] === array(), 'expiration during final canonical validation discards every new receipt and cursor' );
$GLOBALS['requests'] = 0;
$result = $scanner->scan_all( $address, $view, 1, 10, array( 'tip' => 11, 'time_budget' => 0.0 ) );
deadline_check( $GLOBALS['requests'] === 0 && $result['budget_exhausted'], 'zero budget performs no HTTP request' );
$GLOBALS['late_validation'] = false;
$GLOBALS['delay'] = 0.12;
$scanner->set_time_budget( 0.05 );
$result = $scanner->scan_all( $address, $view, 1, 10, array( 'tip' => 11, 'time_budget' => 1.0 ) );
deadline_check( $result['budget_exhausted'] && $scanner->budget_exhausted(), 'nested scan cannot extend the caller deadline' );
foreach ( array( -1.0, sqrt( -1 ), 1.0e309 ) as $invalid_budget ) {
    $rejected = false;
    try { $scanner->set_time_budget( $invalid_budget ); }
    catch ( InvalidArgumentException $error ) { $rejected = true; }
    deadline_check( $rejected, 'invalid non-finite or negative budget is rejected' );
}
echo "ALL GREEN shared deadline\n";
