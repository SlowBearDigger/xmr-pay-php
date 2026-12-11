<?php

require_once dirname(__DIR__) . '/autoload.php';

use MoneroIntegrations\MoneroPhp\Cryptonote;
use XmrPay\Scanner;

class CountingDerivationCryptonote extends Cryptonote
{
    public $derivationCalls = 0;

    public function gen_key_derivation($public, $private)
    {
        $this->derivationCalls++;
        return parent::gen_key_derivation($public, $private);
    }
}

function checkDerivationCache($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
    echo 'PASS ', $message, PHP_EOL;
}

$crypto = new CountingDerivationCryptonote('stagenet');
$viewKey = '3b6765f2072e11438aaa22ae9168adf304c414d8da5de504dcdb46e397a6f604';
$address = '5BEiTonHrFFgGSRAQTknCsEU9jRtGXEVBbv9bZSHCybmUT6aoA2V9M98rLFW2rfzyw5ayituBVETeG9Zkw3AAsyqE4T7N2n';
$spendKey = $crypto->decode_address($address)['spendKey'];
$transactionKey = $crypto->pk_from_sk('07' . str_repeat('00', 31));
$derivation = $crypto->gen_key_derivation($transactionKey, $viewKey);
$outputs = [];
for ($index = 0; $index < 3; $index++) {
    $outputs[] = ['target' => ['key' => $crypto->derive_public_key($derivation, $index, $spendKey)]];
}
$transaction = [
    'extra' => array_merge([1], array_values(unpack('C*', hex2bin($transactionKey)))),
    'vout' => $outputs,
];
$scanner = new Scanner('http://127.0.0.1:1', 'stagenet');
$property = new ReflectionProperty(Scanner::class, 'cn');
$property->setAccessible(true);
$property->setValue($scanner, $crypto);

$crypto->derivationCalls = 0;
$matches = $scanner->detect_all_in_tx($transaction, $address, $viewKey);
checkDerivationCache(array_column($matches, 'output_index') === [0, 1, 2], 'all owned outputs retain their indices');
checkDerivationCache($crypto->derivationCalls === 1, 'one transaction key requires one shared derivation');
checkDerivationCache(array_column($matches, 'commitment_ok') === [false, false, false], 'missing commitments cannot become verified receipts');

$crypto->derivationCalls = 0;
$replayed = $scanner->detect_all_in_tx($transaction, $address, $viewKey);
checkDerivationCache($replayed === $matches && $crypto->derivationCalls === 1, 'a new scan recomputes its own derivation and preserves outputs');

$crypto->derivationCalls = 0;
$otherViewKey = '09' . str_repeat('00', 31);
$foreign = $scanner->detect_all_in_tx($transaction, $address, $otherViewKey);
checkDerivationCache($foreign === [] && $crypto->derivationCalls === 1, 'another view key cannot reuse a prior scan secret');

$otherTransactionKey = $crypto->pk_from_sk('0b' . str_repeat('00', 31));
$extraKeys = [$otherTransactionKey, $transactionKey, $transactionKey];
$transaction['extra'][] = 4;
$transaction['extra'][] = count($extraKeys);
foreach ($extraKeys as $extraKey) {
    $transaction['extra'] = array_merge($transaction['extra'], array_values(unpack('C*', hex2bin($extraKey))));
}
$crypto->derivationCalls = 0;
$additional = $scanner->detect_all_in_tx($transaction, $address, $viewKey);
checkDerivationCache($additional === $matches, 'additional transaction keys preserve owned output detection');
checkDerivationCache($crypto->derivationCalls === 2, 'distinct candidate keys keep distinct derivations');

// Historical ecdhEncode with the fixture derivation, mask 3 and the maximum uint64 amount.
$historical = [
    'extra' => array_merge([1], array_values(unpack('C*', hex2bin($transactionKey)))),
    'vout' => [$outputs[0]],
    'rct_signatures' => [
        'ecdhInfo' => [[
            'mask' => '300875efe1dac73640ccb1e304d1288f6ae83f8e8c1529f97b72635c83a23c0d',
            'amount' => '60c8bc73466057685297480ad92fcbfa616731fbeb9b6bc674f667b24859ce0c',
        ]],
        'outPk' => ['c6693761445239c2534722fdc9be94662fd8c60d88aa5ef6763b6a8a8e083b7c'],
    ],
];
foreach ([1, 2, 3] as $type) {
    $historical['rct_signatures']['type'] = $type;
    $receipt = $scanner->detect_in_tx($historical, $address, $viewKey);
    checkDerivationCache($receipt['amount_atomic'] === '18446744073709551615' && $receipt['commitment_ok'],
        "RingCT type $type verifies its exact historical amount and mask");
}
$historical['rct_signatures']['ecdhInfo'][0]['amount'] = str_repeat('ff', 32);
$receipt = $scanner->detect_in_tx($historical, $address, $viewKey);
checkDerivationCache($receipt['errored'] && !$receipt['commitment_ok'], 'a noncanonical historical scalar cannot pass its commitment');

$scanner->set_time_budget(0.0);
$crypto->derivationCalls = 0;
$expired = $scanner->detect_all_in_tx($transaction, $address, $viewKey);
checkDerivationCache($expired === [] && $crypto->derivationCalls === 0, 'an exhausted budget performs no derivation');
