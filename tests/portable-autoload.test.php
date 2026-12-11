<?php
$root=dirname(__DIR__);
if(!is_file($root.'/autoload.php')){echo "FAIL portable package entry point missing\n";exit(1);}
require $root.'/autoload.php';
require $root.'/autoload.php'; // Including twice must not register duplicate classes.
$scanner=new XmrPay\Scanner('http://node.example','testnet');
if(!($scanner instanceof XmrPay\Scanner) || !class_exists(XmrPay\Carrot\Scanner::class) || !class_exists(XmrPay\Carrot\Enote::class) || XmrPay\Util::xmr_to_pico_exact('1.25')!=='1250000000000'){
 echo "FAIL portable package loads complete payment engine\n";exit(1);
}
echo "PASS portable package loads complete payment engine without Composer\n";
