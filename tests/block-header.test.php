<?php
// A block without complete continuity evidence must never advance the scanner.
if (PHP_SAPI === 'cli-server') {
    header('Content-Type: application/json');
    $mode = explode('/', trim($_SERVER['REQUEST_URI'], '/'))[0];
    $request = json_decode(file_get_contents('php://input'), true);
    $height = (int) ($request['params']['height'] ?? 1000);
    $header = [
        'height' => $height,
        'hash' => hash('sha256', 'block-' . $height),
        'prev_hash' => hash('sha256', 'block-' . ($height - 1)),
        'num_txes' => 0,
        'orphan_status' => false,
    ];
    if ($mode === 'missing-hash') { unset($header['hash']); }
    if ($mode === 'missing-prev-hash') { unset($header['prev_hash']); }
    if ($mode === 'missing-height') { unset($header['height']); }
    if ($mode === 'wrong-height') { $header['height']++; }
    if ($mode === 'string-height') { $header['height'] = (string) $height; }
    if ($mode === 'invalid-hash') { $header['hash'] = 'invalid'; }
    if ($mode === 'invalid-prev-hash') { $header['prev_hash'] = 'invalid'; }
    if ($mode === 'non-object-header') { $header = 'invalid'; }
    echo json_encode(['result' => ['block_header' => $header, 'tx_hashes' => []]]);
    return;
}

require __DIR__ . '/bootstrap.php';
$socket = stream_socket_server('tcp://127.0.0.1:0');
$address = stream_socket_get_name($socket, false);
fclose($socket);
$server = proc_open([PHP_BINARY, '-S', $address, __FILE__], [
    0 => ['file', '/dev/null', 'r'],
    1 => ['file', '/dev/null', 'w'],
    2 => ['file', '/dev/null', 'w'],
], $pipes);
$failures = 0;
try {
    $ready = false;
    for ($attempt = 0; $attempt < 50; $attempt++) {
        $connection = @stream_socket_client('tcp://' . $address, $number, $error, 0.05);
        if ($connection) {
            fclose($connection);
            $ready = true;
            break;
        }
        usleep(20000);
    }
    if (!$ready) { throw new RuntimeException('RPC fixture did not start'); }
    $modes = ['missing-hash', 'missing-prev-hash', 'missing-height', 'wrong-height',
        'string-height', 'invalid-hash', 'invalid-prev-hash', 'non-object-header'];
    foreach ($modes as $mode) {
        $scanner = new XmrPay\Scanner('http://' . $address . '/' . $mode, 'testnet', 1);
        $scan = $scanner->scan_all('unused', 'unused', 1000, 1001, ['tip' => 1002]);
        if ($scan['scanned_to'] !== 999 || $scan['checkpoint'] !== null) {
            echo 'FAIL invalid header advances the checkpoint: ', $mode, "\n";
            $failures++;
        } else {
            echo 'PASS invalid header stops the checkpoint: ', $mode, "\n";
        }
    }
    $scanner = new XmrPay\Scanner('http://' . $address . '/healthy', 'testnet', 1);
    $scan = $scanner->scan_all('unused', 'unused', 1000, 1001, ['tip' => 1002]);
    if ($scan['scanned_to'] !== 1001 || $scan['checkpoint']['hash'] !== hash('sha256', 'block-1001')) {
        echo "FAIL valid headers do not advance\n";
        $failures++;
    } else {
        echo "PASS valid headers advance with a chain anchor\n";
    }
} finally {
    proc_terminate($server);
    proc_close($server);
}
exit($failures ? 1 : 0);
