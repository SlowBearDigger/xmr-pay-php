<?php
// Frozen public answers from Monero b13ab0c generators.cpp and carrot_convergence.cpp.
require __DIR__.'/bootstrap.php';
function check($condition,$name){if(!$condition){echo "FAIL $name\n";exit(1);}echo "PASS $name\n";}
$ed=new XmrPay\Carrot\Ed25519();
check($ed->encode_hex($ed->generator_t())==='dc42e1d3307b2d4b3b02729abe577e231d79478141cb5b310ca9fa6e127616a3','T matches the beta 3.1 protocol generator');
$anchor=hex2bin('caee1381775487a0982557f0d2680b55');
$context=hex2bin('9423f74f3e869dc8427d8b35bb24c917480409c3f4750bff3c742f8e4d5af7bef7');
$spend=hex2bin('97d227d0ff67e521b805d05d3a51390fd889181e334bf68156cb1e2d5aee6dd4');
$view=hex2bin('99a684cd429d88815cb1f90b794522b32812388a9f35120cfc08c7435f7bd51f');
$pid=hex2bin('4321734f56621440');
$ephemeral=hex2bin('09b26146c8e458ea0822958af12d5f99de17600849388d9f85eabda24934c346');
check(XmrPay\Carrot\Enote::verify_normal_janus($anchor,$context,$spend,$pid,$ephemeral,true,$view),'normal Janus binds the beta 3.1 destination view key');
check(!XmrPay\Carrot\Enote::verify_normal_janus($anchor,$context,$spend,$pid,$ephemeral,true,hex2bin('5866666666666666666666666666666666666666666666666666666666666666')),'a different public view key cannot reuse the Janus anchor');
echo "ALL GREEN\n";
