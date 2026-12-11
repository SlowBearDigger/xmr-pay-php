<?php
require __DIR__ . '/carrot-gateway.test.php';
// A single synthetic transaction with independently verified, unique owned outputs.
$large = $tx;
$large['vout'] = array();
$large['rct_signatures']['ecdhInfo'] = array();
$large['rct_signatures']['outPk'] = array();
for ($index = 0; $index < 64; $index++) {
    $amount = (string)(1000 + $index);
    $mask = XmrPay\Carrot\Enote::amount_blinding_factor($contextual, $amount, hex2bin($spend), XmrPay\Carrot\Enote::TYPE_PAYMENT);
    $commitment = XmrPay\Carrot\Enote::amount_commitment($amount, $mask);
    $key = XmrPay\Carrot\Enote::onetime_address(hex2bin($spend), $contextual, $commitment);
    $anchor = XmrPay\Carrot\Enote::janus_anchor_special($ephemeral, $context, $key, hex2bin($view));
    $large['vout'][] = array('amount' => 0, 'target' => array('carrot_v1' => array('key' => bin2hex($key),
        'view_tag' => bin2hex(XmrPay\Carrot\Enote::view_tag($shared, $context, $key)),
        'encrypted_janus_anchor' => bin2hex($anchor ^ XmrPay\Carrot\Enote::anchor_encryption_mask($contextual, $key)))));
    $large['rct_signatures']['ecdhInfo'][] = array('amount' => bin2hex(XmrPay\Carrot\Enote::amount_bytes($amount) ^ XmrPay\Carrot\Enote::amount_encryption_mask($contextual, $key)));
    $large['rct_signatures']['outPk'][] = bin2hex($commitment);
}
$GLOBALS['fixture'] = array('blocks' => array('default' => $blockResponse), 'transactions' => array('default' => $txResponse($large)));
$scanner = new XmrPay\Scanner('http://node', 'testnet');
$options = array('tip' => 120, 'time_budget' => .4);
$first = $scanner->scan_all($address, $view, 100, 100, $options);
check(!empty($first['partial_block']['transaction']) && !$first['matches'] && $first['scanned_to'] === 99 && !$first['budget_exhausted'], 'one large transaction makes durable output progress without credit');
$options['partial_block'] = $first['partial_block'];
$invalid_options = $options;
$invalid_options['partial_block']['transaction']['next_output'] = -1;
$invalid = $scanner->scan_all($address, $view, 100, 100, $invalid_options);
check(($invalid['checkpoint_error'] ?? '') === 'invalid' && !$invalid['matches'], 'a corrupt output cursor is rejected without credit');
// A temporary missing transaction must not discard durable output progress.
$GLOBALS['fixture']['transactions']['default'] = array('txs' => array());
$unavailable = $scanner->scan_all($address, $view, 100, 100, $options);
check(($unavailable['checkpoint_error'] ?? '') === 'unavailable' && !$unavailable['matches'], 'unavailable resumed acquisition is explicit and cannot publish new progress');
$changed = $large;
$changed['unlock_time'] = 500000001;
$GLOBALS['fixture']['transactions']['default'] = $txResponse($changed);
$inconsistent = $scanner->scan_all($address, $view, 100, 100, $options);
check($inconsistent['reorg_detected'] && !$inconsistent['matches'] && empty($inconsistent['partial_block']), 'changed evidence under the same advertised txid discards pending credit');
// Object key order is not evidence of a changed transaction.
$reordered = $large;
$reordered['vout'][0]['target']['carrot_v1'] = array_reverse($reordered['vout'][0]['target']['carrot_v1'], true);
$GLOBALS['fixture']['transactions']['default'] = $txResponse($reordered);
$second = $scanner->scan_all($address, $view, 100, 100, $options);
check(!$second['reorg_detected'] && !isset($second['checkpoint_error']), 'canonical evidence tolerates object key reordering');
if (isset($second['partial_block'])) { $options['partial_block'] = $second['partial_block']; }
$result = $second;
for ($poll = 0; $poll < 64 && $result['scanned_to'] !== 100; $poll++) {
    $scanner = new XmrPay\Scanner('http://node', 'testnet');
    $result = $scanner->scan_all($address, $view, 100, 100, $options);
    if ($result['scanned_to'] !== 100) {
        check(!$result['matches'] && isset($result['partial_block']), 'incomplete output chunks never publish block credit');
        $options['partial_block'] = $result['partial_block'];
    }
}
check($result['scanned_to'] === 100 && count($result['matches']) === 64 && !isset($result['partial_block']), 'fresh scanner instances complete the transaction exactly once');
$expected = $scanner->detect_all_in_tx($large, $address, $view);
check(array_column($result['matches'], 'out_key') === array_column($expected, 'out_key') && array_column($result['matches'], 'amount_atomic') === array_column($expected, 'amount_atomic'), 'resumed detection agrees with the full atomic scanner');
// All destinations pause at the same output. Each retains only its own pending matches.
$unfunded = $cn->encode_address($cn->pk_from_sk($scalar(9)), $cn->pk_from_sk($view));
$destinations = ['empty' => $unfunded, 'paid' => $address];
$options = ['tip' => 120, 'time_budget' => 0.4];
$first = $scanner->scan_many($destinations, $view, 100, 100, $options);
check(!empty($first['paid']['partial_block']['transaction']) && !$first['paid']['matches'] && !$first['empty']['matches'],
    'wallet batch saves a common output cursor without publishing a partial transaction');
check($first['paid']['partial_block']['transaction'] === $first['empty']['partial_block']['transaction']
    && $first['empty']['partial_block']['matches'] === [], 'empty destination retains no pending matches');
$options['partial_blocks'] = ['paid' => $first['paid']['partial_block'], 'empty' => $first['empty']['partial_block']];
$options['time_budget'] = 20;
$finished = (new XmrPay\Scanner('http://node', 'testnet'))->scan_many(array_reverse($destinations, true), $view, 100, 100, $options);
check($finished['paid']['scan_complete'] && $finished['empty']['scan_complete'] && $finished['empty']['matches'] === []
    && $finished['paid']['matches'] === $result['matches'], 'reordered batch resumes every output exactly once for its owner');
$interrupted = $scanner->scan_many($destinations, $view, 100, 100, array_merge($options, ['time_budget' => 0]));
foreach ($interrupted as $order) {
    check($order['budget_exhausted'] && $order['scanned_to'] === 99 && !$order['checkpoint']
        && !$order['matches'] && !isset($order['partial_block']), 'exhausted batch readback publishes no progress');
}
// A later matched invalid point must invalidate earlier pending chunks of the same tx.
$invalid_point = $large;
$last = count($invalid_point['vout']) - 1;
$identity_point = "\x01" . str_repeat("\0", 31);
$invalid_point['vout'][$last]['target']['carrot_v1']['key'] = bin2hex($identity_point);
$invalid_point['vout'][$last]['target']['carrot_v1']['view_tag'] = bin2hex(XmrPay\Carrot\Enote::view_tag($shared, $context, $identity_point));
$GLOBALS['fixture']['transactions']['default'] = $txResponse($invalid_point);
$options = array('tip' => 120, 'time_budget' => .4);
for ($poll = 0; $poll < 64; $poll++) {
    $result = $scanner->scan_all($address, $view, 100, 100, $options);
    if (!empty($result['unsupported_outputs'])) { break; }
    check(isset($result['partial_block']) && !$result['matches'], 'valid prefix remains pending before the unreadable later enote');
    $options['partial_block'] = $result['partial_block'];
}
check(!empty($result['unsupported_outputs']) && !$result['matches'] && $result['scanned_to'] === 99, 'later unreadable enote cannot publish earlier partial transaction matches');
echo "ALL GREEN transaction output cursor\n";
