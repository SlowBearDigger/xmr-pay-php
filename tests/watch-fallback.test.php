<?php
// Exercise the engine through HTTP. Responses are synthetic and all listeners are loopback.
function blockHash($height) { return hash('sha256', 'block-' . $height); }

if (PHP_SAPI === 'cli-server') {
    list($mode, $path) = explode('/', trim($_SERVER['REQUEST_URI'], '/'));
    header('Content-Type: application/json');
    $length = $mode === 'lagging' ? 9 : 10;
    $txid = str_repeat('a', 64);
    if ($path === 'get_info') {
        if (ctype_digit($mode)) { http_response_code((int) $mode); return; }
        if ($mode === 'invalid-json') { echo '{'; return; }
        if ($mode === 'rpc-error') { echo '{"error":{"code":-1}}'; return; }
        echo json_encode(['status' => 'OK', 'height' => $length, 'target_height' => 0,
            'nettype' => $mode === 'wrong-network' ? 'mainnet' : 'stagenet',
            'top_block_hash' => $mode === 'fork' ? str_repeat('b', 64) : blockHash($length - 1),
            'synchronized' => true, 'busy_syncing' => false, 'offline' => false]);
    } elseif ($path === 'get_height') {
        echo json_encode(['height' => $length]);
    } elseif ($path === 'json_rpc') {
        $body = json_decode(file_get_contents('php://input'), true);
        $height = $body['params']['height'];
        $hashes = $height === 4 ? [$txid] : [];
        $header = ['height' => $height, 'hash' => blockHash($height), 'prev_hash' => blockHash($height - 1),
            'orphan_status' => false, 'num_txes' => count($hashes)];
        if ($mode === 'block-conflict' && $height === 3) { $header['hash'] = str_repeat('f', 64); }
        if ($mode === 'missing-header' && $height === 3) { unset($header['prev_hash']); }
        echo json_encode(['result' => ['status' => 'OK', 'block_header' => $header, 'tx_hashes' => $hashes]]);
    } elseif ($path === 'get_transactions') {
        $tx = ['as_json' => '{"version":2,"unlock_time":0,"vin":[],"extra":[],"vout":[]}',
            'tx_hash' => $txid, 'block_height' => 4, 'in_pool' => false, 'double_spend_seen' => false];
        if ($mode === 'tx-conflict') { $tx['double_spend_seen'] = true; }
        if ($mode === 'tx-malformed') { $tx['as_json'] = []; }
        echo json_encode(['status' => 'OK', 'txs' => $mode === 'missing-proof' ? [] : [$tx]]);
    }
    return;
}

require __DIR__ . '/bootstrap.php';
if (in_array('--streams', $argv, true)) { define('XMRPAY_TESTING_NO_CURL', true); }

function check($description, $ok) {
    if (!$ok) { throw new RuntimeException($description); }
    echo 'PASS ', $description, "\n";
}

function startNode($address) {
    $files = [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']];
    $process = proc_open([PHP_BINARY, '-S', $address, __FILE__], $files, $pipes);
    for ($attempt = 0; $attempt < 100; $attempt++) {
        $socket = @stream_socket_client('tcp://' . $address, $number, $message, 0.05);
        if ($socket) { fclose($socket); return $process; }
        usleep(10000);
    }
    stopNode($process);
    throw new RuntimeException('Unable to start the HTTP fixture');
}

function stopNode(&$process) {
    if ($process) { proc_terminate($process); proc_close($process); $process = null; }
}

class ChangingWatchScanner extends XmrPay\Scanner {
    private $thirdProbes = 0;
    protected function node_rpc_get_one($node, $index, $path) {
        // Route the end-of-pass probe to a contradictory HTTP response from the same endpoint.
        if ($index === 2 && ++$this->thirdProbes === 2) { $node['url'] = str_replace('/ready', '/fork', $node['url']); }
        return parent::node_rpc_get_one($node, $index, $path);
    }
}

function scanner($addresses, $mode = 'ready', $fallback = true, $class = XmrPay\Scanner::class) {
    $nodes = [];
    foreach ($addresses as $index => $address) { $nodes[] = 'http://' . $address . '/' . ($index === 2 ? $mode : 'ready'); }
    return new $class($nodes, 'stagenet', 2, 3, XmrPay\Carrot\Scanner::BETA_3_1, $fallback);
}

function scan($scanner, $from = 3, $to = 3, $opts = []) {
    $address = '5BEiTonHrFFgGSRAQTknCsEU9jRtGXEVBbv9bZSHCybmUT6aoA2V9M98rLFW2rfzyw5ayituBVETeG9Zkw3AAsyqE4T7N2n';
    return $scanner->scan_all($address, str_repeat('0', 64), $from, $to, $opts + ['restore_height' => 3]);
}

function held($result) {
    return !$result['scan_complete'] && $result['matches'] === [] && $result['checkpoint'] === null && !isset($result['partial_block']);
}

$addresses = [];
$servers = [];
try {
    for ($index = 0; $index < 3; $index++) {
        // The listener will stop and restart. Keep its port outside the ephemeral client range.
        for ($attempt = 0; $attempt < 50; $attempt++) {
            $socket = @stream_socket_server('tcp://127.0.0.1:' . random_int(12000, 24000));
            if ($socket) { break; }
        }
        if (!$socket) { throw new RuntimeException('Unable to reserve a loopback test port'); }
        $addresses[] = stream_socket_get_name($socket, false);
        fclose($socket);
        $servers[] = startNode($addresses[$index]);
    }
    foreach ([array_slice($addresses, 0, 2), array_merge($addresses, [$addresses[0]]), [$addresses[0], $addresses[0], $addresses[1]]] as $invalid) {
        try { scanner($invalid); throw new RuntimeException('Invalid authority count accepted'); }
        catch (InvalidArgumentException $expected) {}
    }
    $watch = scanner($addresses);
    check('An endpoint changing its evidence at the end holds the pass', held(scan(scanner($addresses, 'ready', true, ChangingWatchScanner::class))));
    $all = scan($watch);
    check('Three independent endpoints can witness a checkpoint', $all['scan_complete'] && count($all['checkpoint']['watch_cohort']) === 3);
    check('Lagging endpoints bound the shared height', scanner($addresses, 'lagging')->tip_height() === 9);
    check('An unsupported confirmation tip holds the scan', held(scan($watch, 3, 3, ['tip' => 11])));
    foreach (['401', '403', '429', '500', 'invalid-json', 'rpc-error', 'wrong-network', 'fork', 'missing-header', 'block-conflict'] as $mode) {
        check($mode . ' from any endpoint holds the complete pass', held(scan(scanner($addresses, $mode))));
    }
    foreach (['tx-conflict', 'tx-malformed', 'missing-proof'] as $mode) {
        check($mode . ' discards earlier progress in the same pass', held(scan(scanner($addresses, $mode), 3, 4)));
    }
    stopNode($servers[2]);
    check('Default policy needs all three endpoints', scanner($addresses, 'ready', false)->tip_height() === null);
    $pair = scan($watch, 3, 3);
    check('Two witnesses can advance after a refused connection', $pair['scan_complete'] && count($pair['checkpoint']['watch_cohort']) === 2);
    $txid = str_repeat('a', 64);
    check('Direct proof lookup still requires every node', $watch->fetch_tx($txid) === null);
    $proof = $watch->verify_payment($txid, 'unused', 'unused', ['tip' => 10]);
    $proofs = $watch->verify_payments($txid, 'unused', 'unused', ['tip' => 10]);
    check('Reusing the Watch scanner for Proof requires all configured nodes',
        !$proof['found'] && $proof['reason'] === 'node did not return the tx'
        && $proofs['matches'] === [] && $proofs['reason'] === 'node did not return the tx');
    $strict = scan(scanner($addresses, 'ready', false), 4, 4, ['checkpoint' => $pair['checkpoint']]);
    check('Returning to strict policy requests a clean rescan', held($strict) && $strict['rescan_required'] && $strict['rescan_from'] === 3);
    $old = $pair['checkpoint'];
    unset($old['watch_cohort']);
    $enabled = scan($watch, 4, 4, ['checkpoint' => $old]);
    check('An old checkpoint cannot bypass the policy change', held($enabled) && $enabled['rescan_required']);
    stopNode($servers[1]);
    check('One responding endpoint holds the scan', held(scan($watch)));
    $servers[2] = startNode($addresses[2]);
    $rotated = scan($watch, 4, 4, ['checkpoint' => $pair['checkpoint']]);
    check('A different pair cannot inherit payment observations', held($rotated) && $rotated['rescan_required']);
    $servers[1] = startNode($addresses[1]);
    $recovered = scan($watch, 4, 4, ['checkpoint' => $pair['checkpoint']]);
    check('A recovered third node cannot retroactively witness earlier blocks',
        $recovered['scan_complete'] && $recovered['checkpoint']['watch_cohort'] === $pair['checkpoint']['watch_cohort']);
} finally {
    foreach ($servers as &$server) { stopNode($server); }
}
