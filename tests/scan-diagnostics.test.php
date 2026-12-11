<?php
// Native PHP contracts: no WordPress functions or wallet services.
require dirname(__DIR__) . '/autoload.php';
class DiagnosticScanner extends XmrPay\Scanner {
    public $mode = 'complete';
    protected function node_rpc_one($node, $index, $path, $body) {
        if ($this->mode === 'unavailable') { return null; }
        if ($path === '/get_transactions') {
            $tx = array('extra' => array(), 'vout' => array(array('target' => array('unknown' => true))));
            return array('txs' => array(array('tx_hash' => str_repeat('a', 64), 'block_height' => 100, 'as_json' => json_encode($tx))));
        }
        $height = $body['params']['height'];
        $hash = hash('sha256', 'block-' . $height);
        if ($this->mode === 'disagreement' && $index === 1) { $hash = str_repeat('f', 64); }
        return array('result' => array('block_header' => array('height' => $height, 'hash' => $hash,
            'prev_hash' => hash('sha256', 'block-' . ($height - 1))),
            'tx_hashes' => $this->mode === 'unsupported' ? array(str_repeat('a', 64)) : array()));
    }
}
function diagnostic_check($condition, $message) {
    if (!$condition) { throw new RuntimeException($message); }
}
$address = 'BbDBYK2gevu6rq2qNHZ4Gi9LFx88hH2xQMVK3qNN3kvPfdLfecYiwZnDtTidHVZqmL7nFgouLgcKe3qoqPQXmK4qM9GQcNo';
$view = '4180cc067a4839fb31ec1c8db8bc171a4a357c7491d3f8e739098249e60f9b0b';
$scanner = new DiagnosticScanner('http://first', 'testnet');
$result = $scanner->scan_all($address, $view, 100, 101, array('tip' => 102));
diagnostic_check(($result['scan_status'] ?? '') === 'complete' && !empty($result['scan_complete']), 'completed canonical range must report complete scanning separately from payment');
diagnostic_check($result['matches'] === array(), 'complete scanning does not imply payment');
$result = $scanner->scan_all($address, $view, 100, 101, array('tip' => 102, 'max_blocks' => 1));
diagnostic_check($result['scan_status'] === 'incomplete' && !$result['scan_complete'], 'block limits must distinguish pending scan work');
$scanner->mode = 'unavailable';
$result = $scanner->scan_all($address, $view, 100, 101);
diagnostic_check($result['scan_status'] === 'unavailable' && !$result['scan_complete'], 'failed acquisition must not look like a complete no-funds scan');
$scanner->mode = 'complete';
$result = $scanner->scan_all($address, $view, 100, 99, array('tip' => 100));
diagnostic_check($result['scan_status'] === 'waiting-blocks' && !$result['scan_complete'], 'a fresh invoice with no mined blocks must report waiting');
$scanner->mode = 'unsupported';
$result = $scanner->scan_all($address, $view, 100, 100, array('tip' => 101));
diagnostic_check($result['scan_status'] === 'unverifiable-outputs' && !$result['scan_complete'], 'unverifiable outputs need a distinct diagnostic');
$scanner = new DiagnosticScanner(array('http://first', 'http://second'), 'testnet');
$scanner->mode = 'disagreement';
$result = $scanner->scan_all($address, $view, 100, 100);
diagnostic_check($result['scan_status'] === 'node-disagreement' && $result['node_error']['code'] === 'node-disagreement', 'node evidence disagreement must be explicit');
$result = $scanner->scan_all($address, $view, 100, 100, array('time_budget' => 0));
diagnostic_check($result['scan_status'] === 'budget-exhausted' && !$result['scan_complete'], 'an expired budget must retain its own diagnostic');
$scanner->mode = 'complete';
$result = $scanner->scan_all($address, $view, 100, 100);
diagnostic_check($result['scan_status'] === 'complete' && $result['node_error']['code'] === 'none', 'prior node diagnostics cannot leak into a successful later call');
echo "ALL GREEN native scan diagnostics\n";
