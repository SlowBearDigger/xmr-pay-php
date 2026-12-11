<?php
// Reuse the scanner's verified, synthetic two-output receipt. No mocked money logic.
require __DIR__.'/carrot-gateway.test.php';
$receipt=$scanner->detect_all_in_tx($tx,$address,$view);
$rows=[];
foreach($receipt as $match){$rows[]=$match+['txid'=>$txid,'confirmations'=>20,'in_pool'=>false,'locked'=>false,'double_spend_seen'=>false];}
function verdict_check($rows,$price,$status,$received,$over,$short,$name){
 $v=XmrPay\Util::summarize_payments($rows,$price,'0',10);
 check($v['status']===$status && $v['received_pico']===$received && $v['overpaid_pico']===$over && $v['shortfall_pico']===$short,$name);
 return $v;
}
verdict_check([],'304','pending','0','0','304','no receipt stays pending');
verdict_check($rows,'304','paid','304','0','0','two Carrot outputs settle exact price');
verdict_check($rows,'300','paid','304','4','0','overpayment reports exact excess');
verdict_check($rows,'305','partial','304','0','1','underpayment reports exact remainder');
verdict_check([$rows[0]],'304','partial','101','0','203','first partial payment remains unpaid');
verdict_check($rows,'304','paid','304','0','0','top-up completes partial payment');
verdict_check(array_merge($rows,$rows),'304','paid','304','0','0','replayed receipt never doubles payment');
$pending=$rows;foreach($pending as &$row){$row['in_pool']=true;$row['confirmations']=0;}unset($row);
verdict_check($pending,'304','mempool','0','0','0','pending funds do not settle invoice');
$locked=$rows;foreach($locked as &$row){$row['locked']=true;}unset($row);
verdict_check($locked,'304','locked','0','0','0','locked funds do not settle invoice');
$unconfirmed=$rows;foreach($unconfirmed as &$row){$row['confirmations']=9;}unset($row);
verdict_check($unconfirmed,'304','mempool','0','0','0','insufficient confirmations do not settle invoice');
$bad=$rows;$bad[1]['commitment_ok']=false;
verdict_check($bad,'304','partial','101','0','203','uncommitted amount is excluded');
$bad=$rows;$bad[1]['janus_ok']=false;
verdict_check($bad,'304','partial','101','0','203','Carrot receipt without valid Janus is excluded');
$bad=$rows;unset($bad[1]['janus_ok']);
verdict_check($bad,'304','partial','101','0','203','missing Janus evidence is excluded');
verdict_check(array_merge($bad,$rows),'304','paid','304','0','0','invalid Janus replay cannot shadow a verified receipt');
verdict_check([],'304','pending','0','0','304','discarding orphaned receipts reverses settlement');
echo "ALL GREEN payment scenarios\n";
