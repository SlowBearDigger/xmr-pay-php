<?php
require __DIR__ . '/carrot-gateway.test.php';
$detector = new XmrPay\Carrot\Scanner();
$cursor = 0;
$accumulated = array();
for ($poll = 0; $poll < count($tx['vout']); $poll++) {
    $checks = 0;
    $result = $detector->scan_chunk($tx, $spend, $view, false, $cursor, function () use (&$checks) {
        $checks++;
        return $checks === 1;
    });
    check($result['readable'] && $result['next_output'] === $cursor + 1, 'resume advances only over one fully verified original output');
    $cursor = $result['next_output'];
    $accumulated = array_merge($accumulated, $result['matches']);
}
check($result['complete'] && $accumulated === $detector->detect_all_in_tx($tx, $spend, $view, false), 'all resumed chunks equal independent atomic detection');
$invalid = $detector->scan_chunk($tx, $spend, $view, false, -1);
check(!$invalid['readable'] && !$invalid['complete'] && !$invalid['matches'], 'negative output cursor cannot expose payment evidence');
$changed = $tx;
$changed['vout'][1]['target']['carrot_v1']['view_tag'] = 'invalid';
$invalid = $detector->scan_chunk($changed, $spend, $view, false, 1);
check(!$invalid['readable'] && !$invalid['matches'], 'resumed detection still validates the full transaction structure');
echo "ALL GREEN output-level native Carrot resume\n";
