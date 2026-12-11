<?php
require dirname(__DIR__) . '/autoload.php';
foreach ([
    ['http://first'],
    ['http://first', 'http://first/'],
    ['http://FIRST', 'http://first:80/other-path'],
    ['https://first', 'https://first.:443'],
] as $nodes) {
    $rejected = false;
    try {
        new XmrPay\Scanner($nodes, 'mainnet', 2, 2);
    } catch (InvalidArgumentException $error) {
        $rejected = true;
    }
    if (!$rejected) { throw new RuntimeException('A minimum of two must reject repeated or insufficient endpoints'); }
}
new XmrPay\Scanner(['http://first', 'http://second'], 'mainnet', 2, 2);
new XmrPay\Scanner(['http://localhost:28081', 'http://localhost:28082'], 'testnet', 2, 2);
new XmrPay\Scanner('http://first');
foreach ([0, -1, true, '2'] as $minimum) {
    $rejected = false;
    try { new XmrPay\Scanner(['http://first', 'http://second'], 'mainnet', 2, $minimum); }
    catch (InvalidArgumentException $error) { $rejected = true; }
    if (!$rejected) { throw new RuntimeException('Invalid minimum-node configuration must be rejected'); }
}
echo "Minimum node configuration checks passed\n";
