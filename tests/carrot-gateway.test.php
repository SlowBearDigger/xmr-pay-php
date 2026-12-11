<?php
// Exercise real detection/settlement; replace only daemon acquisition with fixed public data.
define('ABSPATH', __DIR__.'/');
function wp_safe_remote_post($url, $args) {
    $body=json_decode($args['body'],true);
    $key=substr($url,-9)==='/json_rpc'?'blocks':'transactions';
    $response=$GLOBALS['fixture'][$key][$url] ?? $GLOBALS['fixture'][$key]['default'];
    if (is_callable($response)) $response=$response($body);
    return ['response'=>['code'=>200],'body'=>json_encode($response)];
}
function wp_remote_retrieve_response_code($res) { return $res['response']['code']; }
function wp_remote_retrieve_body($res) { return $res['body']; }
function is_wp_error($res) { return false; }
require __DIR__.'/bootstrap.php';
spl_autoload_register(function($class) {
    if (strpos($class,'XmrPay\\Carrot\\')!==0) return;
    $file=dirname(__DIR__).'/src/'.str_replace('\\','/',substr($class,7)).'.php';
    if (is_file($file)) require_once $file;
});
function check($condition,$name) {
    if (!$condition) { echo "FAIL $name\n"; exit(1); }
    echo "PASS $name\n";
}
check(class_exists('XmrPay\\Carrot\\Scanner'),'Carrot detector is available');
check(method_exists('XmrPay\\Scanner','detect_all_in_tx'),'plural detection is available');

$cn=new MoneroIntegrations\MoneroPhp\Cryptonote('testnet');
$scalar=function($i){return str_pad(sprintf('%02x',$i),64,'0',STR_PAD_RIGHT);};
$view=$scalar(1); $spend=$cn->pk_from_sk($scalar(2));
$address=$cn->encode_address($spend,$cn->pk_from_sk($view));
$image=hex2bin($cn->pk_from_sk($scalar(4)));
$ephemeral=XmrPay\Carrot\X25519::scalarmult_base(hex2bin($scalar(3)));
$context=XmrPay\Carrot\Enote::input_context_ringct($image);
$shared=XmrPay\Carrot\X25519::scalarmult(hex2bin($view),$ephemeral);
$contextual=XmrPay\Carrot\Enote::contextualized_secret($shared,$ephemeral,$context);
$tx=['version'=>2,'unlock_time'=>0,'vin'=>[['key'=>['amount'=>0,'key_offsets'=>[],'k_image'=>bin2hex($image)]]],
    'extra'=>array_merge([1],array_values(unpack('C*',$ephemeral))), 'vout'=>[],
    'rct_signatures'=>['type'=>7,'ecdhInfo'=>[],'outPk'=>[]]];
foreach (['101','203'] as $amount) {
    $mask=XmrPay\Carrot\Enote::amount_blinding_factor($contextual,$amount,hex2bin($spend),XmrPay\Carrot\Enote::TYPE_PAYMENT);
    $commitment=XmrPay\Carrot\Enote::amount_commitment($amount,$mask);
    $key=XmrPay\Carrot\Enote::onetime_address(hex2bin($spend),$contextual,$commitment);
    $anchor=XmrPay\Carrot\Enote::janus_anchor_special($ephemeral,$context,$key,hex2bin($view));
    $tx['vout'][]=['amount'=>0,'target'=>['carrot_v1'=>['key'=>bin2hex($key),
        'view_tag'=>bin2hex(XmrPay\Carrot\Enote::view_tag($shared,$context,$key)),
        'encrypted_janus_anchor'=>bin2hex($anchor^XmrPay\Carrot\Enote::anchor_encryption_mask($contextual,$key))]]];
    $tx['rct_signatures']['ecdhInfo'][]=['amount'=>bin2hex(XmrPay\Carrot\Enote::amount_bytes($amount)^XmrPay\Carrot\Enote::amount_encryption_mask($contextual,$key))];
    $tx['rct_signatures']['outPk'][]=bin2hex($commitment);
}
$scanner=new XmrPay\Scanner('http://node','testnet');
$matches=$scanner->detect_all_in_tx($tx,$address,$view);
check(count($matches)===2,'two independent owned outputs are returned');
check(array_column($matches,'amount_atomic')===['101','203'],'each atomic amount is preserved');
check(array_column($matches,'output_index')===[0,1],'indices identify individual outputs');
check($scanner->detect_in_tx($tx,$address,$view)['amount_atomic']==='101','singular detection remains compatible');

$txid=str_repeat('a',64); $block=str_repeat('b',64); $replacement=str_repeat('c',64);
$blockResponse=['result'=>['block_header'=>['height'=>100,'hash'=>$block,'prev_hash'=>str_repeat('d',64),'num_txes'=>1,'orphan_status'=>false],'tx_hashes'=>[$txid]]];
$txResponse=function($value)use($txid){return ['txs'=>[['tx_hash'=>$txid,'as_json'=>json_encode($value),'block_height'=>100,'in_pool'=>false,'double_spend_seen'=>false]]];};
$GLOBALS['fixture']=['blocks'=>['default'=>$blockResponse],'transactions'=>['default'=>$txResponse($tx)]];
$scan=$scanner->scan_all($address,$view,100,100,['tip'=>120]);
check(count($scan['matches'])===2 && $scan['scanned_to']===100,'block scan preserves both outputs');
$verdict=XmrPay\Util::summarize_payments($scan['matches'],'304','0',10);
check($verdict['paid'] && $verdict['confirmed_pico']==='304','settlement sums two outputs exactly');
$replayed=XmrPay\Util::summarize_payments(array_merge($scan['matches'],$scan['matches']),'304','0',10);
check($replayed['confirmed_pico']==='304','checkpoint replay does not double credit');
check(($scan['checkpoint']??null)===['height'=>100,'hash'=>$block],'safe checkpoint is bound to its block hash');
check(method_exists($scanner,'verify_payments'),'plural transaction verification is available');
check(count($scanner->verify_payments($txid,$address,$view,['tip'=>120])['matches'])===2,'explicit verification preserves both outputs');

$bad=$tx; unset($bad['vout'][1]['target']['carrot_v1']['encrypted_janus_anchor']);
$GLOBALS['fixture']['transactions']['default']=$txResponse($bad);
$scan=$scanner->scan_all($address,$view,100,100,['tip'=>120]);
check($scan['scanned_to']===99 && $scan['unsupported_outputs']>0,'malformed Carrot stops checkpoint progress');
$unknown=$tx; $unknown['vout'][1]['target']=['future_output'=>['key'=>str_repeat('e',64)]];
$GLOBALS['fixture']['transactions']['default']=$txResponse($unknown);
$scan=$scanner->scan_all($address,$view,100,100,['tip'=>120]);
check($scan['scanned_to']===99 && $scan['unsupported_outputs']>0,'unknown output is not treated as a foreign payment');

$ambiguous=$tx; $ambiguous['vout'][1]['target']['future_output']=[];
$GLOBALS['fixture']['transactions']['default']=$txResponse($ambiguous);
$scan=$scanner->scan_all($address,$view,100,100,['tip'=>120]);
check($scan['scanned_to']===99 && $scan['unsupported_outputs']>0 && $scan['matches']===[], 'ambiguous Carrot target cannot be credited or skipped');

$GLOBALS['fixture']['transactions']['default']=$txResponse($tx);
$GLOBALS['fixture']['blocks']['default']=function($body)use($blockResponse,$replacement){
    $out=$blockResponse; $out['result']['block_header']['hash']=$replacement; return $out;
};
$scan=$scanner->scan_all($address,$view,101,101,['tip'=>120,'checkpoint'=>['height'=>100,'hash'=>$block],'restore_height'=>90]);
check($scan['matches']===[] && $scan['reorg_detected']===true && $scan['rescan_from']===90,'a detached checkpoint requires rollback to the invoice birthday');

$calls=0;
$GLOBALS['fixture']['blocks']['default']=function($body)use(&$calls,$blockResponse,$replacement){
    $out=$blockResponse; if(++$calls>1)$out['result']['block_header']['hash']=$replacement; return $out;
};
$scan=$scanner->scan_all($address,$view,100,100,['tip'=>120]);
check($scan['matches']===[] && $scan['scanned_to']===99,'block replacement during acquisition cannot credit outputs');

$GLOBALS['fixture']['blocks']['default']=$blockResponse;
$other=$tx; $other['vin'][0]['key']['k_image']=$cn->pk_from_sk($scalar(5));
$GLOBALS['fixture']['transactions']['http://other/get_transactions']=$txResponse($other);
$multi=new XmrPay\Scanner(['http://node','http://other'],'testnet');
check($multi->fetch_txs([$txid])===null,'node agreement includes the Carrot input context');
$other=$tx; $other['rct_signatures']['type']=6;
$GLOBALS['fixture']['transactions']['http://other/get_transactions']=$txResponse($other);
check($multi->fetch_txs([$txid])===null,'node agreement includes the protocol type');

// Outputs produced by the unmodified C++ payment_proposal.cpp at b3b634b9.
// Public fixture keys: incoming scalar 1, main spend H, first key image G.
$reference_scanner = new XmrPay\Scanner('http://node', 'testnet', 20, 1, XmrPay\Carrot\Scanner::CARROT_B3B634B9);
$reference_notes = json_decode(file_get_contents(__DIR__ . '/vectors/carrot-b3b634b9.json'), true, 512, JSON_THROW_ON_ERROR);
$fixture_spend = XmrPay\Carrot\Ed25519::H_HEX;
$fixture_view = $scalar(1);
$fixture_generator = $cn->pk_from_sk($fixture_view);
$fixture_amount = '9007199254740993';
$fixture_pid = '2a00000000000000';
$main_address = $cn->encode_address($fixture_spend, $fixture_generator);
$sub_payload = '3f' . $fixture_spend . $fixture_spend;
$sub_address = (new MoneroIntegrations\MoneroPhp\base58())->encode($sub_payload . substr($cn->keccak_256($sub_payload), 0, 8));
$addresses = [
    'subaddress' => $sub_address,
    'integrated' => $cn->integrated_addr_from_keys($fixture_spend, $fixture_generator, $fixture_pid),
];
foreach ($reference_notes as $kind => $note) {
    $reward = $kind === 'coinbase';
    $extra = array_merge([1], array_values(unpack('C*', hex2bin($note['ephemeral']))));
    $target = array_intersect_key($note, array_flip(['key', 'view_tag', 'encrypted_janus_anchor']));
    $wire = [
        'version' => 2, 'unlock_time' => 0, 'extra' => $extra,
        'vin' => $reward ? [['gen' => ['height' => 71]]] : [['key' => ['k_image' => $fixture_generator]]],
        'vout' => [['amount' => $reward ? $fixture_amount : 0, 'target' => ['carrot_v1' => $target]]],
    ];
    if (!$reward) {
        $wire['rct_signatures'] = ['type' => 7, 'ecdhInfo' => [['amount' => $note['encrypted_amount']]], 'outPk' => [$note['commitment']]];
        $wire['extra'] = array_merge($extra, [2, 9, 1], array_values(unpack('C*', hex2bin($note['encrypted_pid']))));
    }
    $destination = $addresses[$kind] ?? $main_address;
    $owned = $reference_scanner->detect_all_in_tx($wire, $destination, $fixture_view);
    $GLOBALS['fixture'] = ['blocks' => ['default' => $blockResponse], 'transactions' => ['default' => $txResponse($wire)]];
    $batch = $reference_scanner->scan_many(['negative' => $address, 'invoice' => $destination], $fixture_view, 100, 100, ['tip' => 120]);
    $individual = $reference_scanner->scan_all($destination, $fixture_view, 100, 100, ['tip' => 120]);
    check($batch['invoice'] === $individual && $batch['negative']['scan_complete'] && $batch['negative']['matches'] === [],
        "reference wallet batch agrees with single-address scan for upstream $kind");
    if ($kind === 'self' || $kind === 'change') {
        check($owned === [], "external receiver excludes upstream internal $kind");
        continue;
    }
    check(count($owned) === 1 && $owned[0]['amount_atomic'] === $fixture_amount
        && $owned[0]['out_key'] === $note['key'] && $owned[0]['janus_ok']
        && $owned[0]['commitment_present'] === !$reward && $owned[0]['commitment_ok'], "upstream $kind external receipt");
    check($scanner->detect_all_in_tx($wire, $destination, $fixture_view) === [], "beta excludes upstream $kind");
    if ($kind === 'integrated') {
        $wrong_id = $cn->integrated_addr_from_keys($fixture_spend, $fixture_generator, '2b00000000000000');
        check($reference_scanner->detect_all_in_tx($wire, $wrong_id, $fixture_view) === [], 'reference requires the invoiced payment ID');
        $wrong = $reference_scanner->scan_many(['wrong' => $wrong_id, 'negative' => $address], $fixture_view, 100, 100, ['tip' => 120]);
        check($wrong['wrong']['matches'] === [] && $wrong['wrong']['scan_complete'], 'reference wallet batch rejects a different integrated payment ID');
        $GLOBALS['fixture'] = ['blocks' => ['default' => $blockResponse], 'transactions' => ['default' => $txResponse($wire)]];
        $scan = $reference_scanner->scan_all($destination, $fixture_view, 100, 100, ['tip' => 120]);
        check(count($scan['matches']) === 1 && $scan['matches'][0]['amount_atomic'] === $fixture_amount
            && $scan['scanned_to'] === 100, 'reference block scan credits the upstream integrated payment');
        $checkpoint = $scan['checkpoint'];
        check(($checkpoint['carrot_revision'] ?? null) === XmrPay\Carrot\Scanner::CARROT_B3B634B9, 'reference checkpoint names its revision');
        $old_checkpoint = ['height' => 100, 'hash' => $block];
        foreach ([[$scanner, $checkpoint], [$reference_scanner, $old_checkpoint]] as [$reader, $other_checkpoint]) {
            $resumed = $reader->scan_all($destination, $fixture_view, 101, 100, ['checkpoint' => $other_checkpoint]);
            check(($resumed['checkpoint_error'] ?? null) === 'invalid', 'checkpoint from the other revision is rejected');
        }
        $resumed = $reference_scanner->scan_all($destination, $fixture_view, 101, 100, ['checkpoint' => $checkpoint]);
        check($resumed['checkpoint'] === $checkpoint && empty($resumed['checkpoint_error']), 'reference checkpoint resumes in its original revision');
        $partial = [
            'identity' => hash('sha256', $destination . ':' . $fixture_view), 'height' => 100, 'hash' => $block,
            'transaction_list_hash' => hash('sha256', $txid), 'next_transaction' => 0, 'matches' => [],
        ];
        $resumed = $reference_scanner->scan_all($destination, $fixture_view, 100, 100, ['partial_block' => $partial]);
        check(($resumed['checkpoint_error'] ?? null) === 'invalid', 'beta partial block cannot resume under the reference revision');
        $partials = ['invoice' => $partial, 'negative' => array_merge($partial, ['identity' => hash('sha256', $address . ':' . $fixture_view)])];
        $batch = $reference_scanner->scan_many(['negative' => $address, 'invoice' => $destination], $fixture_view, 100, 100,
            ['tip' => 120, 'partial_blocks' => $partials]);
        foreach ($batch as $result) {
            check(($result['checkpoint_error'] ?? null) === 'invalid' && !$result['matches'] && !$result['checkpoint'],
                'cross-revision wallet cursors cannot publish progress');
        }
    }
    if ($reward) {
        check($reference_scanner->detect_all_in_tx($wire, $sub_address, $fixture_view) === [], 'reference coinbase requires a main address');
    } else {
        $wire['rct_signatures']['ecdhInfo'][0]['amount'][0] = $note['encrypted_amount'][0] === '0' ? '1' : '0';
        check($reference_scanner->detect_all_in_tx($wire, $destination, $fixture_view) === [], "reference rejects a changed $kind amount");
    }
}
echo "ALL GREEN\n";
