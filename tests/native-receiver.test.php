<?php
require __DIR__ . '/bootstrap.php';

use MoneroIntegrations\MoneroPhp\Cryptonote;
use XmrPay\ReceiverCryptonote;
use XmrPay\Carrot\Enote;
use XmrPay\Carrot\Ed25519;
use XmrPay\Carrot\X25519;

function same($expected, $actual, $label) {
    if ($expected !== $actual) {
        throw new RuntimeException($label);
    }
}

$native = new ReceiverCryptonote('stagenet');
$classic = new Cryptonote('stagenet');
$key = str_repeat('ab', 32);
$base = $classic->pk_from_sk('01' . str_repeat('00', 31));
foreach ([$base, 'ee' . str_repeat('ff', 30) . '7f', '01' . str_repeat('00', 30) . '80'] as $point) {
    same($classic->gen_key_derivation($point, $key), $native->gen_key_derivation($point, $key), 'classic cofactor or historical point');
}
same($classic->sc_reduce(str_repeat('ab', 64)), $native->sc_reduce(str_repeat('ab', 64)), 'classic scalar input width');
$zero = str_repeat("\0", 32);
$order = str_pad(gmp_export(gmp_init(Ed25519::L), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN), 32, "\0");
same(false, xmrpay_valid_view_scalar($zero), 'zero view key');
same(false, xmrpay_valid_view_scalar($order), 'noncanonical view key');
same(true, xmrpay_valid_view_scalar("\1" . substr($zero, 1)), 'unit view key');
same($zero, xmrpay_ed_product($zero, hex2bin($base), true), 'identity Montgomery coordinate');
same($zero, xmrpay_reduce_wide($zero . $zero), 'zero reduction');
$decimal = str_repeat('2', 32);
same(hex2bin($classic->pk_from_sk(bin2hex(str_pad(gmp_export(gmp_init($decimal), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN), 32, "\0")))),
    Enote::amount_commitment('0', $decimal), 'legacy decimal commitment mask');
same(0, gmp_cmp(X25519::clamp(str_repeat("\xff", 32)), gmp_sub(gmp_pow(2, 255), 1)), 'Montgomery bits');
foreach (['', str_repeat("\0", 31), str_repeat("\0", 33)] as $bad) {
    try {
        xmrpay_classic_derivation($bad, hex2bin($base));
        throw new RuntimeException('accepted wrong length');
    } catch (InvalidArgumentException $expected) {
    }
}
echo "PASS native receiver boundaries and classic input compatibility\n";
