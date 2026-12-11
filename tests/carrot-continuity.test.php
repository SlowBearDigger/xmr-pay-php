<?php
define('ABSPATH',__DIR__.'/');
$mode='between';$reads=[];
function wp_safe_remote_post($url,$args){
    $body=json_decode($args['body'],true);$h=$body['params']['height'];
    $n=$GLOBALS['reads'][$h]=($GLOBALS['reads'][$h]??0)+1;
    $hash=str_repeat($h===100?'a':($h===101?'b':'d'),64);
    $prev=str_repeat($h===102?'c':'a',64);
    if ($GLOBALS['mode']==='early' && $h===100 && $n>1) $hash=str_repeat('e',64);
    $r=['block_header'=>['height'=>$h,'hash'=>$hash,'prev_hash'=>$prev,'num_txes'=>0,'orphan_status'=>false],'tx_hashes'=>[]];
    if ($GLOBALS['mode']==='early' && $h===101 && $n===2) $r=[];
    return ['response'=>['code'=>200],'body'=>json_encode(['result'=>$r])];
}
function wp_remote_retrieve_response_code($r){return $r['response']['code'];}
function wp_remote_retrieve_body($r){return $r['body'];}
function is_wp_error($r){return false;}
require __DIR__.'/bootstrap.php';
$s=new XmrPay\Scanner('http://node','testnet');
$options=['checkpoint'=>['height'=>100,'hash'=>str_repeat('a',64)],'restore_height'=>90];
$r=$s->scan_all('unused','unused',101,102,$options);
if (!$r['reorg_detected'] || $r['matches']!==[] || $r['scanned_to']!==89){echo "FAIL successor cannot attach to a different preceding block\n";exit(1);}
echo "PASS successor cannot attach to a different preceding block\n";
$GLOBALS['mode']='early';$GLOBALS['reads']=[];
$r=$s->scan_all('unused','unused',101,101,$options);
if (!$r['reorg_detected'] || $r['matches']!==[]){echo "FAIL failed acquisition still revalidates the saved anchor\n";exit(1);}
echo "PASS failed acquisition still revalidates the saved anchor\n";
