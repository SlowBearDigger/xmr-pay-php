<?php
// A vanished continuity anchor must not let callers persist newly advanced heights.
define('ABSPATH',__DIR__.'/');
$anchor_reads=0;
function wp_safe_remote_post($url,$args) {
    $body=json_decode($args['body'],true);
    $height=$body['params']['height'];
    if ($height===100 && ++$GLOBALS['anchor_reads']===2) $result=[];
    else {
        $result = ['block_header' => [
            'height' => $height, 'hash' => str_repeat('a', 64),
            'prev_hash' => str_repeat('a', 64), 'num_txes' => 0, 'orphan_status' => false,
        ], 'tx_hashes' => []];
    }
    return ['response'=>['code'=>200],'body'=>json_encode(['result'=>$result])];
}
function wp_remote_retrieve_response_code($res){return $res['response']['code'];}
function wp_remote_retrieve_body($res){return $res['body'];}
function is_wp_error($res){return false;}
require __DIR__.'/bootstrap.php';
$scanner=new XmrPay\Scanner('http://node','testnet');
$scan=$scanner->scan_all('unused','unused',101,102,['checkpoint'=>['height'=>100,'hash'=>str_repeat('a',64)]]);
if ($scan['scanned_to']!==100 || $scan['checkpoint']!==null || $scan['matches']!==[] || ($scan['checkpoint_error']??null)!=='unavailable') {
    echo "FAIL unavailable end-of-window anchor cannot advance the safe checkpoint\n"; exit(1);
}
echo "PASS unavailable end-of-window anchor cannot advance the safe checkpoint\n";
