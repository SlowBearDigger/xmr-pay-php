<?php
// Exercise operational health through the real HTTP transport.
if (PHP_SAPI === 'cli-server') {
    $mode = trim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/');
    $mode = explode('/', $mode)[0];
    if ($mode === 'unavailable') {
        http_response_code(503);
        exit;
    }
    $info = ['status' => 'OK', 'height' => 100, 'target_height' => 0,
        'synchronized' => true, 'busy_syncing' => false, 'offline' => false,
        'nettype' => 'testnet', 'top_block_hash' => str_repeat('a', 64),
        'private_metadata' => 'must-not-be-returned'];
    if ($mode === 'offline') { $info['offline'] = true; }
    if ($mode === 'syncing') { $info['synchronized'] = false; $info['target_height'] = 120; }
    if ($mode === 'busy') { $info['busy_syncing'] = true; }
    if ($mode === 'wrong-network') { $info['nettype'] = 'mainnet'; }
    if ($mode === 'invalid') { $info['height'] = '100'; }
    if ($mode === 'unknown') { unset($info['synchronized']); }
    if ($mode === 'fork') { $info['top_block_hash'] = str_repeat('b', 64); }
    if ($mode === 'higher') { $info['height'] = 101; }
    header('Content-Type: application/json');
    echo json_encode($info);
    exit;
}
require dirname(__DIR__) . '/autoload.php';
function healthCheck(bool $condition, string $message): void {
    if (!$condition) { throw new RuntimeException($message); }
}
healthCheck(method_exists(XmrPay\Scanner::class, 'node_health'), 'Operational node health is not implemented');
$socket = stream_socket_server('tcp://127.0.0.1:0');
$address = stream_socket_get_name($socket, false);
fclose($socket);
$server = proc_open([PHP_BINARY, '-S', $address, __FILE__],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
try {
    for ($attempt = 0; $attempt < 100; $attempt++) {
        $ready = @stream_socket_client('tcp://' . $address, $errno, $error, .05);
        if ($ready) { fclose($ready); break; }
        usleep(10000);
    }
    healthCheck((bool) $ready, 'Health fixture did not start');
    $node = static function (string $mode) use ($address): array {
        return ['url' => 'http://' . $address . '/' . $mode, 'auth' => 'basic',
            'username' => 'merchant', 'password' => 'private-health-password', 'allow_insecure_http' => true];
    };
    $scanner = new XmrPay\Scanner([$node('ready'), $node('ready')], 'testnet', 2);
    $result = $scanner->node_health();
    healthCheck($result['ready'] && $result['status'] === 'ready' && count($result['nodes']) === 2,
        'All configured nodes must report compatible readiness');
    healthCheck(strpos(json_encode($result), 'private-health-password') === false
        && strpos(json_encode($result), 'must-not-be-returned') === false, 'Health report exposed private data');
    foreach (['offline', 'syncing', 'busy', 'wrong-network', 'invalid', 'unknown', 'unavailable'] as $mode) {
        $scanner = new XmrPay\Scanner([$node('ready'), $node($mode)], 'testnet', 2);
        $result = $scanner->node_health();
        $expected = ['busy' => 'syncing', 'invalid' => 'invalid-response'][$mode] ?? $mode;
        healthCheck(!$result['ready'] && count($result['nodes']) === 2 && $result['nodes'][1]['status'] === $expected,
            'An unhealthy configured node must remain visible: ' . $mode);
    }
    foreach (['fork', 'higher'] as $mode) {
        $scanner = new XmrPay\Scanner([$node('ready'), $node($mode)], 'testnet', 2);
        $result = $scanner->node_health();
        healthCheck(!$result['ready'] && $result['status'] === 'node-disagreement', 'Heads must agree: ' . $mode);
    }
    $scanner->set_time_budget(0);
    $result = $scanner->node_health();
    healthCheck(!$result['ready'], 'An exhausted acquisition budget must not report readiness');
    echo "Operational node health HTTP checks passed\n";
} finally {
    proc_terminate($server);
    proc_close($server);
}
