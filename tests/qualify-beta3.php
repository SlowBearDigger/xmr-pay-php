<?php
// Local test adapter: private view material arrives only on stdin, never in CLI arguments.
require dirname(__DIR__).'/autoload.php';
try {
    $input=json_decode(stream_get_contents(STDIN),true,512,JSON_THROW_ON_ERROR);
    $scanner=new XmrPay\Scanner($input['node'],'mainnet',60);
    if (isset($input['primary_address'])) {
        $sub=$scanner->subaddress(0,1,$input['view_key'],$input['primary_address']);
        if (!$sub || $sub['address']!==$input['address']) throw new RuntimeException('subaddress mismatch');
    }
    $opts=['tip'=>$input['tip'],'max_blocks'=>300,'time_budget'=>120,'restore_height'=>$input['from']];
    if (isset($input['checkpoint'])) $opts['checkpoint']=$input['checkpoint'];
    $scan=$scanner->scan_all($input['address'],$input['view_key'],$input['from'],$input['tip']-1,$opts);
    $report=['scan'=>$scan,'settlement'=>XmrPay\Util::summarize_payments($scan['matches'],$input['expected_atomic'],'0',10)];
    $report['payment_cases']=[];
    foreach (['exact'=>'1000000000000','overpaid'=>'750000000000','underpaid'=>'1250000000000'] as $name=>$price) {
        $report['payment_cases'][$name]=XmrPay\Util::summarize_payments($scan['matches'],$price,'0',10);
    }
    if (isset($input['txid'])) {
        $report['transaction']=$scanner->verify_payments($input['txid'],$input['address'],$input['view_key'],['tip'=>$input['tip']]);
        $report['transaction_settlement']=XmrPay\Util::summarize_payments($report['transaction']['matches'],$input['expected_atomic'],'0',10);
    }
    echo json_encode($report,JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR),"\n";
} catch (Throwable $error) {
    fwrite(STDERR,'Qualification failed: '.get_class($error)."\n");
    exit(1);
}
