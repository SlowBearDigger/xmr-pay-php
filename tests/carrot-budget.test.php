<?php
// Exercise cooperative cancellation on the existing independently verified enote fixture.
require __DIR__ . '/carrot-gateway.test.php';
$detector = new XmrPay\Carrot\Scanner();
$checks = 0;
$matches = $detector->detect_all_in_tx( $tx, $spend, $view, false, function () use ( &$checks ) {
    $checks++;
    return $checks < 2;
} );
check( $checks === 2 && $matches === array(), 'cancellation between enotes cannot expose partial transaction credit' );
$expired = new XmrPay\Scanner( 'http://node', 'testnet' );
$expired->set_time_budget( 0.0 );
$result = $expired->classify_payments( $tx, $address, $view, array( 'tip' => 120 ) );
check( $result['budget_exhausted'] && $result['matches'] === array() && $result['reason'] === 'time budget exhausted', 'deadline cancellation differs from no owned output' );
class LateReceiptScanner extends XmrPay\Scanner {
    private $transaction;
    public function __construct( $transaction ) {
        parent::__construct( 'http://node', 'testnet' );
        $this->transaction = $transaction;
    }
    public function fetch_tx( $txid ) { return $this->transaction; }
    public function detect_in_tx( $transaction, $address, $view_key ) {
        $match = parent::detect_in_tx( $transaction, $address, $view_key );
        $this->set_time_budget( 0.0 );
        return $match;
    }
}
$late = new LateReceiptScanner( $tx );
$result = $late->verify_payment( $txid, $address, $view, array( 'tip' => 120 ) );
check( empty( $result['found'] ) && ! empty( $result['budget_exhausted'] ), 'first-match compatibility API also rejects deadline expiry after detection' );
echo "ALL GREEN cooperative enote budget\n";
