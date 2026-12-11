<?php
function wp_safe_remote_post($url, $args) {
    $hashes = array();
    for ($index = 0; $index < 20; $index++) { $hashes[] = hash('sha256', (string)$index); }
    return array('response' => array('code' => 200), 'body' => json_encode(array('result' => array(
        'block_header' => array('height' => 100, 'hash' => $GLOBALS['scanner']->hash, 'prev_hash' => str_repeat('b',64)), 'tx_hashes' => $hashes))));
}
function is_wp_error($response) { return false; }
function wp_remote_retrieve_response_code($response) { return 200; }
function wp_remote_retrieve_body($response) { return $response['body']; }
require_once dirname(__DIR__) . '/autoload.php';
class BusyBlockScanner extends XmrPay\Scanner {
    public $hash = '';
    public $visited = array();
    public function fetch_txs($hashes) {
        $rows = array();
        foreach ($hashes as $hash) { $rows[] = array('_txid' => $hash, '_block_height' => 100); }
        return array_reverse($rows);
    }
    public function detect_all_in_tx($tx, $address, $view) {
        usleep(40000);
        $this->visited[] = $tx['_txid'];
        return array(array('amount_atomic' => '1', 'output_index' => 0, 'out_key' => $tx['_txid'], 'commitment_ok' => true));
    }
}
$scanner = new BusyBlockScanner('http://node', 'testnet');
$scanner->hash = str_repeat('a', 64);
$options = array('tip' => 101, 'time_budget' => .4);
$first = $scanner->scan_all('address', 'view', 100, 100, $options);
if (empty($first['partial_block']) || $first['scanned_to'] !== 99 || $first['matches'] || $first['budget_exhausted']) {
    throw new RuntimeException('busy blocks must return revalidated partial progress before expiry without credit');
}
$options['partial_block'] = $first['partial_block'];
$invalid = $options;
$invalid['partial_block']['next_transaction'] = -1;
if (($scanner->scan_all('address', 'view', 100, 100, $invalid)['checkpoint_error'] ?? '') !== 'invalid') { throw new RuntimeException('negative cursor must fail closed'); }
if (($scanner->scan_all('other-address', 'view', 100, 100, $options)['checkpoint_error'] ?? '') !== 'invalid') { throw new RuntimeException('partial progress must bind the watched identity'); }
$options['tip'] = 110;
$scanner->hash = str_repeat('c', 64);
$reorg = $scanner->scan_all('address', 'view', 100, 100, $options);
if (empty($reorg['reorg_detected']) || !empty($reorg['partial_block'])) { throw new RuntimeException('partial block reorg must discard pending progress'); }
$scanner->hash = str_repeat('a', 64);
for ($poll = 0; $poll < 10; $poll++) {
    $result = $scanner->scan_all('address', 'view', 100, 100, $options);
    if ($result['scanned_to'] === 100) { break; }
    if (empty($result['partial_block'])) { throw new RuntimeException('partial progress must remain resumable'); }
    $options['partial_block'] = $result['partial_block'];
}
if ($result['scanned_to'] !== 100 || count($result['matches']) !== 20 || $result['matches'][0]['confirmations'] !== 10 || count($scanner->visited) !== 20 || count(array_unique($scanner->visited)) !== 20) {
    throw new RuntimeException('resume must visit every transaction exactly once and finish the canonical block');
}
echo "ALL GREEN partial block resume\n";
