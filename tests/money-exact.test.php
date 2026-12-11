<?php
require __DIR__.'/bootstrap.php';
function check_exact($ok,$name){if(!$ok){echo "FAIL $name\n";exit(1);}echo "PASS $name\n";}
check_exact(method_exists(XmrPay\Util::class,'xmr_to_pico_exact'),'exact decimal conversion is available');
foreach ([['0','0'],['0.000000000001','1'],['1','1000000000000'],['1.25','1250000000000'],['9007.199254740993','9007199254740993'],['18446744.073709551615','18446744073709551615']] as $pair){
 check_exact(XmrPay\Util::xmr_to_pico_exact($pair[0])===$pair[1],$pair[0].' converts without floating point');
 check_exact(XmrPay\Util::pico_to_string($pair[1])===$pair[0],$pair[0].' round trips exactly');
}
foreach ([1.25,1,null,'','-1','1e-12','1,25',' 1','1.0000000000001','1.','+1'] as $invalid){
 try{XmrPay\Util::xmr_to_pico_exact($invalid);check_exact(false,'invalid amount rejected');}catch(InvalidArgumentException $e){check_exact(true,'invalid amount rejected');}
}
