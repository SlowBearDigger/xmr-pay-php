<?php
// Verify incoming Monero payments against configured daemon nodes.

namespace XmrPay;

require_once __DIR__ . '/ReceiverCryptonote.php';
use XmrPay\Carrot\Scanner as CarrotScanner;

class Scanner {

	const H_POINT = '8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94';

	private $nodes;
	private $two_of_three_fallback;
	private $authorities;
	private $watch_nodes = null;
	private $watch_read_failed = false;
	private $cn;
	private $carrot_revision = CarrotScanner::BETA_3_1;
	private $http_timeout;
	private $network;
	private $unsupported_outputs = 0;
	private $deadline = null;
	private $last_block_hash = null;
	private $last_previous_hash = null;
	private $last_node_error = array( 'code' => 'none', 'node_index' => null, 'url' => '' );

	public function __construct( $node, $network = 'mainnet', $http_timeout = 20, $minimum_nodes = 1, $carrot_revision = CarrotScanner::BETA_3_1, $two_of_three_fallback = false ) {

		CarrotScanner::validate_revision( $carrot_revision );
		if ( ! extension_loaded( 'xmrpay_receiver' ) ) {
			throw new \RuntimeException( 'This native receiver build requires ext-xmrpay_receiver' );
		}
		$this->carrot_revision = $carrot_revision;
		$this->nodes        = NodeConfig::normalizeList( $node );
		$this->authorities = NodeConfig::validateAgreement( $this->nodes, $minimum_nodes, $two_of_three_fallback );
		$this->two_of_three_fallback = $two_of_three_fallback;
		$this->http_timeout = (int) $http_timeout;
		if ( ! in_array( $network, array( 'mainnet', 'stagenet', 'testnet' ), true ) ) {
			throw new \InvalidArgumentException( 'invalid-network' );
		}
		$this->network      = $network;
		$this->cn           = new ReceiverCryptonote( $this->network );
	}

	/** Apply one budget across tip lookup, acquisition, detection and canonical validation. */
	public function set_time_budget( $seconds ) {
		$seconds = (float) $seconds;
		if ( ! is_finite( $seconds ) || $seconds < 0 ) { throw new \InvalidArgumentException( 'invalid-time-budget' ); }
		$this->deadline = hrtime( true ) / 1000000000 + $seconds;
	}

	public function budget_exhausted() {
		return $this->deadline !== null && hrtime( true ) / 1000000000 >= $this->deadline;
	}

	public function remaining_time() {
		$remaining = (float) $this->http_timeout;
		if ( $this->deadline !== null ) { $remaining = min( $remaining, $this->deadline - hrtime( true ) / 1000000000 ); }
		return max( 0.0, $remaining );
	}

	private function acquire_rpc( $node, $index, $path, $body ) {
		if ( $this->remaining_time() <= 0 ) { return null; }
		$response = $this->node_rpc_one( $node, $index, $path, $body );
		return $this->budget_exhausted() ? null : $response;
	}

	private function acquire_rpc_get( $node, $index, $path ) {
		if ( $this->remaining_time() <= 0 ) { return null; }
		$response = $this->node_rpc_get_one( $node, $index, $path );
		return $this->budget_exhausted() ? null : $response;
	}

	private function node_rpc( $path, $body, $required_array_key = null ) {

		$this->reset_node_error();
		foreach ( $this->nodes as $index => $node ) {
			$r = $this->acquire_rpc( $node, $index, $path, $body );
			if ( null === $r ) { continue; }
			if ( null === $required_array_key || ( isset( $r[ $required_array_key ] ) && is_array( $r[ $required_array_key ] ) ) ) {
				return $r;
			}
			$this->set_node_error( 'malformed-response', $index, $node );
		}
		return null;
	}

	protected function node_rpc_one( $node, $index, $path, $body ) {
		$url     = $node['url'] . $path;
		$payload = function_exists( 'wp_json_encode' ) ? wp_json_encode( $body ) : json_encode( $body );
		if ( 'none' === $node['auth'] && function_exists( 'wp_safe_remote_post' ) ) {
			$res = $this->wordpress_request( $url, array(
				'timeout'             => $this->remaining_time(),
				'redirection'         => 0,
				'headers'             => array( 'Content-Type' => 'application/json' ),
				'body'                => $payload,
				'limit_response_size' => 4 * 1024 * 1024,
			), 'wp_safe_remote_post' );
			if ( is_wp_error( $res ) ) {
				$this->set_node_error( $this->wp_error_code( $res ), $index, $node );
				return null;
			}
			$code = (int) wp_remote_retrieve_response_code( $res );
			if ( $code < 200 || $code >= 300 ) {
				$this->set_node_error( $this->http_error_code( $code ), $index, $node );
				return null;
			}
			$raw = wp_remote_retrieve_body( $res );
			if ( strlen( $raw ) > 4 * 1024 * 1024 ) {
				$this->set_node_error( 'response-too-large', $index, $node );
				return null;
			}
			return $this->decode_response( $raw, $index, $node );
		}

		$raw = $this->http_raw( $url, $payload, $node, $index );
		if ( null === $raw ) { return null; }
		if ( strlen( $raw ) > 4 * 1024 * 1024 ) {
			$this->set_node_error( 'response-too-large', $index, $node );
			return null;
		}
		return $this->decode_response( $raw, $index, $node );
	}

	private function wordpress_request( $url, $args, $function ) {
		$hook = null;
		if ( $this->deadline !== null && function_exists( 'add_action' ) && function_exists( 'curl_setopt' ) ) {
			$hook = function ( $handle, $request_args, $request_url ) use ( $url ) {
				if ( $request_url !== $url ) { return; }
				$milliseconds = max( 1, (int) ceil( $this->remaining_time() * 1000 ) );
				foreach ( array( CURLOPT_TIMEOUT_MS => $milliseconds, CURLOPT_CONNECTTIMEOUT_MS => $milliseconds, CURLOPT_NOSIGNAL => true ) as $option => $value ) {
					if ( is_object( $handle ) && method_exists( $handle, 'setopt' ) ) { $handle->setopt( $option, $value ); }
					else { curl_setopt( $handle, $option, $value ); }
				}
			};
			add_action( 'http_api_curl', $hook, 10, 3 );
		}
		try {
			return $function( $url, $args );
		} finally {
			if ( $hook ) { remove_action( 'http_api_curl', $hook, 10 ); }
		}
	}

	private function http_raw( $url, $payload, $node, $index ) {
		if ( ! in_array( strtolower( (string) parse_url( $url, PHP_URL_SCHEME ) ), array( 'http', 'https' ), true ) ) {
			$this->set_node_error( 'invalid-scheme', $index, $node );
			return null;
		}
		$timeout = $this->remaining_time();
		if ( $timeout <= 0 ) { return null; }
		$timeout_ms = max( 1, (int) ceil( $timeout * 1000 ) );
		$curl_available = function_exists( 'curl_init' ) && ! ( defined( 'XMRPAY_TESTING_NO_CURL' ) && XMRPAY_TESTING_NO_CURL );
		if ( $curl_available ) {
			$ch = curl_init( $url );
			$raw = '';
			$oversized = false;
			curl_setopt_array( $ch, array(
				CURLOPT_WRITEFUNCTION => function ( $handle, $chunk ) use ( &$raw, &$oversized ) {
					if ( strlen( $raw ) + strlen( $chunk ) > 4 * 1024 * 1024 ) { $oversized = true; return 0; }
					$raw .= $chunk;
					return strlen( $chunk );
				},
				CURLOPT_TIMEOUT_MS     => $timeout_ms,
				CURLOPT_CONNECTTIMEOUT_MS => $timeout_ms,
				CURLOPT_NOSIGNAL       => true,
				CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
				CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
				CURLOPT_FOLLOWLOCATION => false,
			) );
			if ( 'basic' === $node['auth'] ) {
				curl_setopt( $ch, CURLOPT_HTTPAUTH, CURLAUTH_BASIC );
				curl_setopt( $ch, CURLOPT_USERPWD, $node['username'] . ':' . $node['password'] );
			} elseif ( 'digest' === $node['auth'] ) {
				curl_setopt( $ch, CURLOPT_HTTPAUTH, CURLAUTH_DIGEST );
				curl_setopt( $ch, CURLOPT_USERPWD, $node['username'] . ':' . $node['password'] );
			}
			if ( null !== $payload ) {
				curl_setopt( $ch, CURLOPT_POST, true );
				curl_setopt( $ch, CURLOPT_POSTFIELDS, $payload );
				curl_setopt( $ch, CURLOPT_HTTPHEADER, array( 'Content-Type: application/json' ) );
			}
			$result = curl_exec( $ch );
			$code = (int) curl_getinfo( $ch, CURLINFO_HTTP_CODE );
			$errno = curl_errno( $ch );

			if ( false === $result ) {
				if ( $oversized ) { $this->set_node_error( 'response-too-large', $index, $node ); return null; }
				$unavailable = $this->two_of_three_fallback && $code === 0 && $raw === '' && in_array( $errno, array( 6, 7, 28 ), true );
				$reason = 28 === $errno ? 'timeout' : 'node-unreachable';
				$this->set_node_error( $unavailable ? 'connection-unavailable' : $reason, $index, $node );
				return null;
			}
			if ( $code < 200 || $code >= 300 ) {
				$this->set_node_error( $this->http_error_code( $code ), $index, $node );
				return null;
			}
			return $raw;
		}
		if ( 'digest' === $node['auth'] ) {
			$this->set_node_error( 'digest-unsupported', $index, $node );
			return null;
		}
		$headers = array();
		if ( 'basic' === $node['auth'] ) {
			$headers[] = 'Authorization: Basic ' . base64_encode( $node['username'] . ':' . $node['password'] );
		}
		$opts = array(
			'timeout'         => $timeout,
			'ignore_errors'   => true,
			'follow_location' => 0,
			'max_redirects'   => 0,
		);
		if ( null !== $payload ) {
			$opts['method']  = 'POST';
			$headers[]       = 'Content-Type: application/json';
			$opts['content'] = $payload;
		}
		if ( $headers ) {
			$opts['header'] = implode( "\r\n", $headers ) . "\r\n";
		}
		$ctx = stream_context_create( array( 'http' => $opts ) );
		$started = microtime( true );
		$stream = @fopen( $url, 'rb', false, $ctx );
		if ( false === $stream ) {
			$reason = microtime( true ) - $started >= $timeout ? 'timeout' : 'node-unreachable';
			// Streams also fail here on TLS validation and policy errors; only explicit connection failures qualify.
			$message = error_get_last()['message'] ?? '';
			if ( $this->two_of_three_fallback && preg_match( '/(?:Connection refused|Connection timed out|Network is unreachable|No route to host)\s*$/i', $message ) ) {
				$reason = 'connection-unavailable';
			}
			$this->set_node_error( $reason, $index, $node );
			return null;
		}
		stream_set_blocking( $stream, false );
		$raw = '';
		while ( ! feof( $stream ) && strlen( $raw ) <= 4 * 1024 * 1024 ) {
			$remaining = $this->remaining_time();
			if ( $remaining <= 0 ) { fclose( $stream ); return null; }
			$seconds = (int) floor( $remaining );
			$microseconds = max( 1, (int) floor( ( $remaining - $seconds ) * 1000000 ) );
			$readable = array( $stream );
			$writable = null;
			$exceptional = null;
			$ready = @stream_select( $readable, $writable, $exceptional, $seconds, $microseconds );
			if ( $ready === false ) { fclose( $stream ); return null; }
			if ( $ready === 0 ) { break; }
			$chunk = fread( $stream, 8192 );
			if ( $chunk === false ) { fclose( $stream ); return null; }
			$raw .= $chunk;
			$metadata = stream_get_meta_data( $stream );
			if ( ! empty( $metadata['timed_out'] ) ) { break; }
		}
		$meta = stream_get_meta_data( $stream );
		fclose( $stream );
		$status = $this->stream_status_code( isset( $meta['wrapper_data'] ) ? $meta['wrapper_data'] : array() );
		if ( ! empty( $meta['timed_out'] ) ) {
			$this->set_node_error( 'timeout', $index, $node );
			return null;
		}
		if ( $status < 200 || $status >= 300 ) {
			$code = 0 === $status ? 'node-unreachable' : $this->http_error_code( $status );
			$this->set_node_error( $code, $index, $node );
			return null;
		}
		return false === $raw ? null : $raw;
	}

	public function last_node_error() {
		return $this->last_node_error;
	}

	private function reset_node_error() {
		$this->last_node_error = array( 'code' => 'none', 'node_index' => null, 'url' => '' );
	}

	protected function set_node_error( $code, $index, $node ) {
		$this->last_node_error = array(
			'code'       => (string) $code,
			'node_index' => (int) $index,
			'url'        => NodeConfig::publicUrl( isset( $node['url'] ) ? $node['url'] : '' ),
		);
	}

	private function decode_response( $raw, $index, $node ) {
		$decoded = json_decode( $raw, true );
		if ( ! is_array( $decoded ) ) {
			$this->set_node_error( 'malformed-response', $index, $node );
			return null;
		}
		return $decoded;
	}

	private function http_error_code( $status ) {
		if ( 401 === (int) $status || 403 === (int) $status ) { return 'authentication-rejected'; }
		if ( (int) $status >= 300 && (int) $status < 400 ) { return 'redirect-rejected'; }
		return 'http-error';
	}

	protected function is_wp_connection_failure( $error ) {
		if ( ! is_object( $error ) || ! method_exists( $error, 'get_error_code' ) || $error->get_error_code() !== 'http_request_failed'
			|| ! method_exists( $error, 'get_error_message' ) ) { return false; }
		return (bool) preg_match( '/^cURL error (?:[67]:|28: (?:Connection timed out|Failed to connect|Resolving timed out))/i', $error->get_error_message() );
	}

	private function wp_error_code( $error ) {
		if ( $this->two_of_three_fallback && $this->is_wp_connection_failure( $error ) ) { return 'connection-unavailable'; }
		$code = method_exists( $error, 'get_error_code' ) ? strtolower( (string) $error->get_error_code() ) : '';
		return false !== strpos( $code, 'timeout' ) ? 'timeout' : 'node-unreachable';
	}

	private function stream_status_code( $headers ) {
		if ( ! isset( $headers[0] ) ) { return 0; }
		return preg_match( '#^HTTP/\S+\s+(\d{3})#i', $headers[0], $matches ) ? (int) $matches[1] : 0;
	}

	public function fetch_txs( $txids ) {
		$rows = $this->read_txs( $txids );
		if ( $this->watch_nodes !== null && $rows === null ) { $this->watch_read_failed = true; }
		return $rows;
	}

	private function read_txs( $txids ) {
		$txids = array_values( array_filter( (array) $txids ) );
		if ( ! $txids ) { return array(); }
		$wanted = array();
		foreach ( $txids as $id ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[0-9a-f]{64}$/i', $id ) ) { return null; }
			$wanted[ strtolower( $id ) ] = true;
		}
		if ( count( $wanted ) !== count( $txids ) ) { return null; }
		// FCMP++ JSON proofs make fifty decoded transactions exceed the per-reply cap.
		if ( count( $txids ) > 10 ) {
			$transactions = array();
			foreach ( array_chunk( $txids, 10 ) as $batch ) {
				$rows = $this->fetch_txs( $batch );
				if ( $rows === null ) { return null; }
				foreach ( $rows as $row ) { $transactions[] = $row; }
			}
			return $transactions;
		}
		$body = array( 'txs_hashes' => $txids, 'decode_as_json' => true );
		$responses = array();
		if ( count( $this->nodes ) > 1 ) {
			foreach ( $this->watch_nodes ?? $this->nodes as $index => $node ) {
				$responses[$index] = $this->acquire_rpc( $node, $index, '/get_transactions', $body );
			}
		} else {
			$responses[] = $this->node_rpc( '/get_transactions', $body, 'txs' );
		}
		$baseline = null;
		$result = null;
		foreach ( $responses as $index => $resp ) {
			if ( ! is_array( $resp ) || ! isset( $resp['txs'] ) || ! is_array( $resp['txs'] ) || count( $resp['txs'] ) !== count( $txids ) ) { return null; }
			if ( $this->watch_nodes !== null && ( ( $resp['status'] ?? null ) !== 'OK' || isset( $resp['error'] ) || ! empty( $resp['missed_tx'] ) ) ) { return null; }
			$remaining = $wanted;
			$rows = array();
			$evidence = array();
			foreach ( $resp['txs'] as $tx ) {
				if ( ! is_array( $tx ) || ! is_string( $tx['tx_hash'] ?? null ) || ! is_string( $tx['as_json'] ?? null ) ) { return null; }
				if ( $this->watch_nodes !== null && ( ! is_int( $tx['block_height'] ?? null )
					|| ! is_bool( $tx['in_pool'] ?? null ) || ! is_bool( $tx['double_spend_seen'] ?? null ) ) ) { return null; }
				$hash = strtolower( $tx['tx_hash'] );
				if ( ! isset( $remaining[ $hash ] ) ) { return null; }
				$asjson = json_decode( $tx['as_json'], true );
				if ( ! is_array( $asjson ) || ! isset( $asjson['extra'], $asjson['vout'] )
					|| ! is_array( $asjson['extra'] ) || ! is_array( $asjson['vout'] ) ) { return null; }
				if ( $this->watch_nodes !== null && ( ! is_int( $asjson['version'] ?? null ) || ! is_int( $asjson['unlock_time'] ?? null )
					|| ! is_array( $asjson['vin'] ?? null ) ) ) { return null; }
				unset( $remaining[ $hash ] );
				$asjson['_txid'] = $hash;
				$asjson['_block_height'] = isset( $tx['block_height'] ) ? (int) $tx['block_height'] : null;
				$asjson['_in_pool'] = ! empty( $tx['in_pool'] );
				$asjson['_double_spend_seen'] = ! empty( $tx['double_spend_seen'] );
				$rows[ $hash ] = $asjson;
				$evidence[ $hash ] = array(
					$asjson['_block_height'], $asjson['_in_pool'], $asjson['_double_spend_seen'],
					$asjson['unlock_time'] ?? 0,
					$asjson['version'] ?? null, $asjson['vin'] ?? array(),
					$asjson['rct_signatures']['type'] ?? null,
					$asjson['extra'] ?? array(),
					$asjson['vout'] ?? array(),
					$asjson['rct_signatures']['ecdhInfo'] ?? array(),
					$asjson['rct_signatures']['outPk'] ?? ( $asjson['rctsig_prunable']['outPk'] ?? array() ),
				);
			}
			ksort( $evidence );
			if ( $this->watch_nodes !== null ) { $evidence = self::canonical_evidence( $evidence ); }
			if ( null !== $baseline && ( $this->watch_nodes !== null ? $evidence !== $baseline : $evidence != $baseline ) ) {
				$this->set_node_error( 'node-disagreement', $index, $this->nodes[$index] );
				return null;
			}
			$baseline = $evidence;
			$result = $rows;
		}
		return array_values( $result );
	}

	public function fetch_tx( $txid ) {
		$txs = $this->fetch_txs( array( $txid ) );
		if ( ! is_array( $txs ) || ! isset( $txs[0] ) ) { return null; }

		if ( strcasecmp( (string) $txs[0]['_txid'], (string) $txid ) !== 0 ) { return null; }
		return $txs[0];
	}

	private function primary_keys( $address ) {
		$prefix = array( 'mainnet' => '12', 'stagenet' => '18', 'testnet' => '35' );
		try {
			$decoded = $this->cn->decode_address( $address );
			if ( $decoded['networkByte'] !== $prefix[ $this->network ] ) { return null; }
			$curve = new Carrot\Ed25519Fast();
			$curve->decode_subgroup( hex2bin( $decoded['spendKey'] ) );
			$curve->decode_subgroup( hex2bin( $decoded['viewKey'] ) );
			return $decoded;
		} catch ( \Throwable $e ) {
			return null;
		}
	}

	private function view_key_matches( $key, $public_key ) {
		if ( ! preg_match( '/\A[0-9a-f]{64}\z/', $key ) || $key === str_repeat( '0', 64 ) ) { return false; }
		// The raw scalar also enters the subaddress hash. Reject noncanonical aliases before deriving it.
		return hash_equals( $key, $this->cn->sc_reduce( $key ) )
			&& hash_equals( $public_key, $this->cn->pk_from_sk( $key ) );
	}

	public function verify_keys( $address, $view_key ) {
		$keys = $this->primary_keys( $address );
		return array(
			'address_valid' => null !== $keys,
			'key_match'     => null !== $keys && $this->view_key_matches( strtolower( trim( (string) $view_key ) ), $keys['viewKey'] ),
		);
	}

	public function address_valid( $address ) {
		try {
			$dec = $this->cn->decode_address( (string) $address );
		} catch ( \Throwable $e ) {
			return false;
		}
		if ( empty( $dec['viewKey'] ) || empty( $dec['spendKey'] ) ) {
			return false;
		}

		$valid = array(
			'mainnet'  => array( '12', '13', '2a' ),
			'stagenet' => array( '18', '19', '24' ),
			'testnet'  => array( '35', '36', '3f' ),
		);
		$allowed = isset( $valid[ $this->network ] ) ? $valid[ $this->network ] : $valid['mainnet'];
		$byte    = isset( $dec['networkByte'] ) ? strtolower( (string) $dec['networkByte'] ) : '';
		return in_array( $byte, $allowed, true );
	}

	public function node_info() {
		$this->reset_node_error();
		foreach ( $this->nodes as $index => $node ) {
			$r = $this->acquire_rpc_get( $node, $index, '/get_info' );
			if ( is_array( $r ) ) {
				$nettype = isset( $r['nettype'] ) ? (string) $r['nettype']
					: ( ! empty( $r['stagenet'] ) ? 'stagenet' : ( ! empty( $r['testnet'] ) ? 'testnet' : 'mainnet' ) );
				return array( 'ok' => true, 'height' => isset( $r['height'] ) ? (int) $r['height'] : null, 'nettype' => $nettype );
			}
		}
		$h = $this->tip_height();
		return null === $h ? array( 'ok' => false, 'height' => null, 'nettype' => 'unknown' )
			: array( 'ok' => true, 'height' => $h, 'nettype' => 'unknown' );
	}

	/** Operational declarations only; receipt and canonical-chain checks remain separate. */
	public function node_health(): array {
		$nodes = array();
		$ready = true;
		$firstHead = null;
		$disagrees = false;
		foreach ( $this->nodes as $index => $node ) {
			$this->reset_node_error();
			$info = $this->acquire_rpc_get( $node, $index, '/get_info' );
			$status = 'unavailable';
			if ( is_array( $info ) ) {
				$status = $this->node_health_status( $info );
			} elseif ( $this->budget_exhausted() ) {
				$status = 'budget-exhausted';
			}
			$snapshot = array( 'node_index' => $index, 'status' => $status, 'height' => null,
				'target_height' => null, 'nettype' => null, 'top_block_hash' => null,
				'synchronized' => null, 'busy_syncing' => null, 'offline' => null,
				'node_error' => $this->last_node_error['code'] );
			if ( is_array( $info ) ) {
				foreach ( array( 'height', 'target_height' ) as $field ) {
					if ( isset( $info[ $field ] ) && is_int( $info[ $field ] ) && $info[ $field ] >= 0 ) {
						$snapshot[ $field ] = $info[ $field ];
					}
				}
				foreach ( array( 'synchronized', 'busy_syncing', 'offline' ) as $field ) {
					if ( isset( $info[ $field ] ) && is_bool( $info[ $field ] ) ) {
						$snapshot[ $field ] = $info[ $field ];
					}
				}
				if ( isset( $info['nettype'] ) && in_array( $info['nettype'], array( 'mainnet', 'testnet', 'stagenet', 'fakechain' ), true ) ) {
					$snapshot['nettype'] = $info['nettype'];
				}
				if ( isset( $info['top_block_hash'] ) && is_string( $info['top_block_hash'] )
					&& preg_match( '/^[0-9a-f]{64}$/iD', $info['top_block_hash'] ) ) {
					$snapshot['top_block_hash'] = strtolower( $info['top_block_hash'] );
				}
			}
			$nodes[] = $snapshot;
			if ( $status !== 'ready' ) {
				$ready = false;
				continue;
			}
			$head = array( $snapshot['height'], $snapshot['top_block_hash'] );
			if ( $firstHead !== null && $firstHead !== $head ) { $disagrees = true; }
			$firstHead = $head;
		}
		$ready = $ready && ! $disagrees && count( $nodes ) > 0;
		$status = 'degraded';
		if ( $disagrees ) { $status = 'node-disagreement'; }
		elseif ( $ready ) { $status = 'ready'; }
		return array( 'ready' => $ready, 'status' => $status,
			'observed_at' => time(), 'nodes' => $nodes );
	}

	private function node_health_status( array $info ): string {
		if ( ( $info['status'] ?? null ) !== 'OK' ) { return 'unavailable'; }
		foreach ( array( 'height', 'target_height', 'nettype', 'top_block_hash', 'synchronized', 'busy_syncing', 'offline' ) as $field ) {
			if ( ! array_key_exists( $field, $info ) ) { return 'unknown'; }
		}
		if ( ! is_int( $info['height'] ) || $info['height'] <= 0
			|| ! is_int( $info['target_height'] ) || $info['target_height'] < 0
			|| ! is_string( $info['nettype'] ) || ! is_string( $info['top_block_hash'] )
			|| ! preg_match( '/^[0-9a-f]{64}$/iD', $info['top_block_hash'] ) ) { return 'invalid-response'; }
		foreach ( array( 'synchronized', 'busy_syncing', 'offline' ) as $field ) {
			if ( ! is_bool( $info[ $field ] ) ) { return 'invalid-response'; }
		}
		if ( $info['nettype'] !== $this->network ) { return 'wrong-network'; }
		if ( $info['offline'] ) { return 'offline'; }
		if ( ! $info['synchronized'] || $info['busy_syncing'] || $info['target_height'] > $info['height'] ) { return 'syncing'; }
		return 'ready';
	}

	private function block_tx_hashes( $height ) {
		$hashes = $this->read_block( $height );
		if ( $this->watch_nodes !== null && $hashes === null ) { $this->watch_read_failed = true; }
		return $hashes;
	}

	private function read_block( $height ) {
		$this->last_block_hash = null;
		$this->last_previous_hash = null;
		$body = array( 'jsonrpc' => '2.0', 'id' => '0', 'method' => 'get_block', 'params' => array( 'height' => (int) $height ) );
		$expected = null;
		foreach ( $this->watch_nodes ?? $this->nodes as $index => $node ) {
			$resp = $this->acquire_rpc( $node, $index, '/json_rpc', $body );
			if ( $this->watch_nodes !== null && ( isset( $resp['error'] ) || ( $resp['result']['status'] ?? null ) !== 'OK' ) ) { return null; }
			$result = $resp['result'] ?? null;
			if ( ! is_array( $result ) ) { return null; }

			$block = isset( $result['json'] ) && is_string( $result['json'] ) ? json_decode( $result['json'], true ) : null;
			$list = $result['tx_hashes'] ?? ( $block['tx_hashes'] ?? null );
			if ( ! is_array( $list ) ) { return null; }
			if ( $this->watch_nodes !== null && ( array_values( $list ) !== $list
				|| ( array_key_exists( 'json', $result ) && ! is_array( $block ) )
				|| ( isset( $block['tx_hashes'] ) && $block['tx_hashes'] !== $list ) ) ) { return null; }
			$header = $result['block_header'] ?? array();
			if ( ! is_array( $header ) || ! isset( $header['hash'], $header['prev_hash'], $header['height'] ) ) {
				return null;
			}
			if ( ! is_int( $header['height'] ) || $header['height'] !== (int) $height ) {
				return null;
			}
			foreach ( array( 'hash', 'prev_hash' ) as $field ) {
				if ( ! is_string( $header[ $field ] ) || ! preg_match( '/^[0-9a-f]{64}$/iD', $header[ $field ] ) ) {
					return null;
				}
			}
			if ( $this->watch_nodes !== null && ( ! is_bool( $header['orphan_status'] ?? null ) || ! is_int( $header['num_txes'] ?? null ) ) ) { return null; }
			if ( ! empty( $header['orphan_status'] )
				|| ( isset( $header['num_txes'] ) && $header['num_txes'] !== count( $list ) ) ) { return null; }
			$sorted = array();
			foreach ( $list as $hash ) {
				if ( ! is_string( $hash ) || ! preg_match( '/^[0-9a-f]{64}$/iD', $hash ) ) { return null; }
				$sorted[] = strtolower( $hash );
			}
			if ( count( array_unique( $sorted ) ) !== count( $sorted ) ) { return null; }
			$ordered = $sorted;
			sort( $sorted );
			$evidence = array( strtolower( $header['hash'] ), $this->watch_nodes === null ? $sorted : $ordered, strtolower( $header['prev_hash'] ) );
			if ( null !== $expected && $evidence !== $expected ) {
				$this->set_node_error( 'node-disagreement', $index, $node );
				return null;
			}
			$expected = $evidence;
		}
		$this->last_block_hash = isset( $expected[0] ) ? strtolower( $expected[0] ) : null;
		$this->last_previous_hash = isset( $expected[2] ) ? strtolower( $expected[2] ) : null;
		return $sorted;
	}

	/** Bound a preflight probe so an absent third endpoint cannot consume the entire scan budget. */
	private function watch_probe( $node, $index ) {
		$this->reset_node_error();
		if ( $this->remaining_time() <= 0 ) { return null; }
		$deadline = $this->deadline;
		if ( $deadline !== null ) {
			$this->deadline = hrtime( true ) / 1000000000 + $this->remaining_time() / 6;
		}
		try {
			return $this->node_rpc_get_one( $node, $index, '/get_info' );
		} finally {
			$this->deadline = $deadline;
		}
	}

	/** Pin the responders and their common chain anchor for this pass. */
	private function watch_snapshot() {
		$responders = array();
		$heads = array();
		foreach ( $this->nodes as $index => $node ) {
			$info = $this->watch_probe( $node, $index );
			if ( $info === null && $this->last_node_error['code'] === 'connection-unavailable' && ! $this->budget_exhausted() ) {
				continue;
			}
			if ( ! is_array( $info ) || isset( $info['error'] ) || $this->budget_exhausted() ) { return null; }
			$status = $this->node_health_status( $info );
			if ( ! in_array( $status, array( 'ready', 'offline', 'syncing' ), true ) || $info['top_block_hash'] === str_repeat( '0', 64 ) ) {
				$this->set_node_error( $status === 'wrong-network' ? $status : 'invalid-response', $index, $node );
				return null;
			}
			$height = $info['height'];
			$hash = strtolower( $info['top_block_hash'] );
			if ( isset( $heads[$height] ) && $heads[$height] !== $hash ) {
				$this->set_node_error( 'node-disagreement', $index, $node );
				return null;
			}
			$heads[$height] = $hash;
			$responders[$index] = $node;
		}
		if ( count( $responders ) < 2 ) { return null; }
		$this->watch_nodes = $responders;
		$this->reset_node_error();
		$height = min( array_keys( $heads ) );
		if ( $this->block_tx_hashes( $height - 1 ) === null ) { return null; }
		if ( $this->last_block_hash !== $heads[$height] ) {
			$index = key( $responders );
			$this->set_node_error( 'node-disagreement', $index, $responders[$index] );
			return null;
		}
		return array( 'height' => $height, 'hash' => $this->last_block_hash, 'nodes' => array_keys( $responders ) );
	}

	private function watch_witnesses( $indices ) {
		$authorities = $this->authorities;
		sort( $authorities, SORT_STRING );
		// Opaque identifiers bind progress to this configured network and authority set, without storing URLs.
		$policy = json_encode( array( $this->network, $authorities ) );
		$witnesses = array();
		foreach ( $indices as $i ) { $witnesses[] = hash( 'sha256', $policy . ':' . $this->authorities[$i] ); }
		sort( $witnesses, SORT_STRING );
		return $witnesses;
	}

	public function tip_height() {
		if ( $this->two_of_three_fallback ) {
			try {
				$snapshot = $this->watch_snapshot();
				return $snapshot['height'] ?? null;
			} finally {
				$this->watch_nodes = null;
			}
		}

		$heights = array();
		$this->reset_node_error();
		foreach ( $this->nodes as $index => $node ) {
			$r = $this->acquire_rpc_get( $node, $index, '/get_height' );
			if ( $r && isset( $r['height'] ) && (int) $r['height'] > 0 ) {
				$heights[] = (int) $r['height'];
			} elseif ( is_array( $r ) ) {
				$this->set_node_error( 'malformed-response', $index, $node );
			}
		}
		return $heights && count( $heights ) === count( $this->nodes ) ? min( $heights ) : null;
	}
	protected function node_rpc_get_one( $node, $index, $path ) {
		$url = $node['url'] . $path;
		if ( 'none' === $node['auth'] && function_exists( 'wp_safe_remote_get' ) ) {
			$res = $this->wordpress_request( $url, array(
				'timeout'             => $this->remaining_time(),
				'redirection'         => 0,
				'limit_response_size' => 4 * 1024 * 1024,
			), 'wp_safe_remote_get' );
			if ( is_wp_error( $res ) ) {
				$this->set_node_error( $this->wp_error_code( $res ), $index, $node );
				return null;
			}
			$code = (int) wp_remote_retrieve_response_code( $res );
			if ( $code < 200 || $code >= 300 ) {
				$this->set_node_error( $this->http_error_code( $code ), $index, $node );
				return null;
			}
			$raw = wp_remote_retrieve_body( $res );
			if ( strlen( $raw ) > 4 * 1024 * 1024 ) {
				$this->set_node_error( 'response-too-large', $index, $node );
				return null;
			}
			return $this->decode_response( $raw, $index, $node );
		}
		$raw = $this->http_raw( $url, null, $node, $index );
		if ( null === $raw ) { return null; }
		if ( strlen( $raw ) > 4 * 1024 * 1024 ) {
			$this->set_node_error( 'response-too-large', $index, $node );
			return null;
		}
		return $this->decode_response( $raw, $index, $node );
	}

	private function parse_extra( $extra_bytes ) {
		$n = count( $extra_bytes ); $pos = 0; $main = null; $additional = array();
		while ( $pos < $n ) {
			$tag = $extra_bytes[ $pos++ ];
			if ( 1 === $tag ) {
				$main = $this->take_hex( $extra_bytes, $pos, 32, $n );
				if ( null === $main ) { break; }
			} elseif ( 2 === $tag ) {
				$len = $this->read_varint( $extra_bytes, $pos, $n );
				$pos = min( $n, $pos + $len );
			} elseif ( 4 === $tag ) {
				$cnt = min( $this->read_varint( $extra_bytes, $pos, $n ), 256 );
				for ( $k = 0; $k < $cnt; $k++ ) {
					$h = $this->take_hex( $extra_bytes, $pos, 32, $n );
					if ( null === $h ) { break 2; }
					$additional[] = $h;
				}
			} elseif ( 0 === $tag ) {
				break;
			} else {
				break;
			}
		}
		return array( 'main' => $main, 'additional' => $additional );
	}
	private function read_varint( &$b, &$pos, $n ) {
		$r = 0; $shift = 0;
		while ( $pos < $n ) { $byte = $b[ $pos++ ]; $r |= ( $byte & 0x7f ) << $shift; if ( 0 === ( $byte & 0x80 ) ) { break; } $shift += 7; }
		return $r;
	}
	private function take_hex( &$b, &$pos, $len, $n = null ) {
		if ( null !== $n && $pos + $len > $n ) { $pos = $n; return null; }
		$h = '';
		for ( $k = 0; $k < $len; $k++ ) { $h .= str_pad( dechex( (int) $b[ $pos++ ] ), 2, '0', STR_PAD_LEFT ); }
		return $h;
	}

	private function le8_to_dec( $hex8 ) {
		$v = gmp_init( 0 ); $bs = str_split( $hex8, 2 );
		for ( $k = count( $bs ) - 1; $k >= 0; $k-- ) { $v = gmp_add( gmp_mul( $v, 256 ), gmp_init( hexdec( $bs[ $k ] ), 10 ) ); }
		return gmp_strval( $v );
	}

	private function decode_amount( $derivation, $i, $ecdh_hex ) {
		$sk     = $this->cn->derivation_to_scalar( $derivation, $i );
		$factor = $this->cn->keccak_256( bin2hex( 'amount' ) . $sk );
		$mask8  = substr( $factor, 0, 16 );
		$amt    = strlen( $ecdh_hex ) >= 16 ? substr( $ecdh_hex, 0, 16 ) : str_pad( $ecdh_hex, 16, '0' );
		return $this->le8_to_dec( bin2hex( hex2bin( $amt ) ^ hex2bin( $mask8 ) ) );
	}

	private function decode_legacy_amount( $derivation, $i, $ecdh ) {
		if ( ! is_array( $ecdh ) || ! is_string( $ecdh['mask'] ?? null ) || ! is_string( $ecdh['amount'] ?? null )
			|| ! preg_match( '/^[0-9a-f]{64}$/iD', $ecdh['mask'] ) || ! preg_match( '/^[0-9a-f]{64}$/iD', $ecdh['amount'] ) ) {
			throw new \UnexpectedValueException( 'Invalid legacy RingCT encoding' );
		}
		$ed = $this->cn_ed();
		$encoded_mask = $ed->decodeint( hex2bin( $ecdh['mask'] ) );
		$encoded_amount = $ed->decodeint( hex2bin( $ecdh['amount'] ) );
		if ( gmp_cmp( $encoded_mask, $ed->l ) >= 0 || gmp_cmp( $encoded_amount, $ed->l ) >= 0 ) {
			throw new \UnexpectedValueException( 'Noncanonical legacy RingCT scalar' );
		}
		// Monero rctOps.cpp ecdhDecode uses two hashed scalars for RingCT types 1-3.
		$shared_secret = $this->cn->derivation_to_scalar( $derivation, $i );
		$mask_hash = $this->cn->hash_to_scalar( $shared_secret );
		$amount_hash = $this->cn->hash_to_scalar( $mask_hash );
		$mask = \xmrpay_scalar_difference( hex2bin( $ecdh['mask'] ), hex2bin( $mask_hash ) );
		$amount = \xmrpay_scalar_difference( hex2bin( $ecdh['amount'] ), hex2bin( $amount_hash ) );
		if ( ! hash_equals( str_repeat( "\0", 24 ), substr( $amount, 8 ) ) ) {
			throw new \UnexpectedValueException( 'Legacy RingCT amount exceeds uint64' );
		}
		return array( 'amount_atomic' => Carrot\Enote::amount_from_bytes( substr( $amount, 0, 8 ) ), 'mask' => $mask );
	}

	public function check_commitment( $amount_atomic, $derivation, $i, $commitment_hex ) {
		if ( '' === (string) $commitment_hex || null === $commitment_hex ) {
			return false;
		}
		$sk   = $this->cn->derivation_to_scalar( $derivation, $i );
		$mask = $this->cn->hash_to_scalar( bin2hex( 'commitment_mask' ) . $sk );
		return $this->check_commitment_with_mask( $amount_atomic, hex2bin( $mask ), $commitment_hex );
	}

	private function check_commitment_with_mask( $amount_atomic, $mask, $commitment_hex ) {
		$commitment = Carrot\Enote::amount_commitment( $amount_atomic, $mask );
		return hash_equals( strtolower( (string) $commitment_hex ), bin2hex( $commitment ) );
	}
	private function cn_ed() {

		$ref = new \ReflectionProperty( get_class( $this->cn ), 'ed25519' );
		if ( \PHP_VERSION_ID < 80100 ) { $ref->setAccessible( true ); }
		return $ref->getValue( $this->cn );
	}

	public function verify_payment( $txid, $address, $view_key, $opts = array() ) {
		$require_commitment = isset( $opts['require_commitment'] ) ? (bool) $opts['require_commitment'] : true;
		$tip                = isset( $opts['tip'] ) ? (int) $opts['tip'] : null;
		$tx = $this->fetch_tx( $txid );
		if ( ! $tx ) {
			return array( 'found' => false, 'budget_exhausted' => $this->budget_exhausted(), 'reason' => $this->budget_exhausted() ? 'time budget exhausted' : 'node did not return the tx' );
		}
		return $this->classify_tx( $tx, $address, $view_key, $tip, $require_commitment );
	}

	/** Return independently classified outputs for callers that account for a whole transaction. */
	public function verify_payments( $txid, $address, $view_key, $opts = array() ) {
		$tx = $this->fetch_tx( $txid );
		if ( ! $tx ) { return array( 'matches' => array(), 'unsupported_outputs' => 0, 'budget_exhausted' => $this->budget_exhausted(), 'reason' => $this->budget_exhausted() ? 'time budget exhausted' : 'node did not return the tx' ); }
		return $this->classify_payments( $tx, $address, $view_key, $opts );
	}

	/** Classify an already acquired transaction without performing network requests. */
	public function classify_payments( $tx, $address, $view_key, $opts = array() ) {
		$tip = isset( $opts['tip'] ) ? (int) $opts['tip'] : null;
		$require = isset( $opts['require_commitment'] ) ? (bool) $opts['require_commitment'] : true;
		$matches = array();
		foreach ( $this->detect_all_in_tx( $tx, $address, $view_key ) as $match ) {
			$matches[] = $this->classify_match( $match, $tx, $tip, $require );
		}
		if ( $this->budget_exhausted() ) { return array( 'matches' => array(), 'unsupported_outputs' => 0, 'budget_exhausted' => true, 'reason' => 'time budget exhausted' ); }
		return array( 'matches' => $matches, 'unsupported_outputs' => $this->unsupported_outputs, 'budget_exhausted' => false );
	}

	/** First-match compatibility API; use detect_all_in_tx for payment accounting. */
	public function detect_in_tx( $tx, $address, $view_key ) {
		$matches = $this->detect_all_in_tx( $tx, $address, $view_key );
		return $matches ? $matches[0] : null;
	}

	/** Recognize every legacy or Carrot output without losing its individual identity. */
	public function detect_all_in_tx( $tx, $address, $view_key ) {
		$this->unsupported_outputs = 0;
		if ( $this->budget_exhausted() ) { return array(); }
		$dec = $this->cn->decode_address( $address );
		if ( empty( $dec['spendKey'] ) ) { return array(); }
		$targets = array( $dec['spendKey'] => $this->scan_target( $address, $dec, null ) );
		return $this->detect_outputs( $tx, $targets, $view_key, false );
	}

	private function scan_target( $address, $decoded, $key ) {
		$network_byte = strtolower( $decoded['networkByte'] ?? '' );
		return array( 'address' => $address, 'key' => $key, 'network_byte' => $network_byte,
			'subaddress' => in_array( $network_byte, array( '2a', '24', '3f' ), true ) );
	}

	private function detect_outputs( $tx, $targets, $view_key, $multiple ) {
		$this->unsupported_outputs = 0;
		$extra = $this->parse_extra( isset( $tx['extra'] ) && is_array( $tx['extra'] ) ? $tx['extra'] : array() );
		$vout = isset( $tx['vout'] ) && is_array( $tx['vout'] ) ? $tx['vout'] : array();
		if ( count( $vout ) > 256 ) { $this->unsupported_outputs = count( $vout ); return array(); }
		$ecdh = $tx['rct_signatures']['ecdhInfo'] ?? array();
		$outpk = $tx['rct_signatures']['outPk'] ?? ( $tx['rctsig_prunable']['outPk'] ?? array() );
		$matches = array();
		$derivations = array();
		$carrot_count = 0;
		foreach ( $vout as $output ) {
			if ( isset( $output['target']['carrot_v1'] ) ) { $carrot_count++; }
		}
		if ( $carrot_count ) {
			$chunk = $this->carrot_chunk( $tx, $targets, $view_key, $multiple, 0, function () { return ! $this->budget_exhausted(); } );
			if ( ! $chunk['complete'] || ! $chunk['readable'] ) { return array(); }
			$matches = $chunk['matches'];
		}
		for ( $i = 0; $i < count( $vout ); $i++ ) {
			if ( $this->budget_exhausted() ) { return array(); }
			$t       = ( isset( $vout[ $i ]['target'] ) && is_array( $vout[ $i ]['target'] ) ) ? $vout[ $i ]['target'] : array();
			if ( isset( $t['carrot_v1'] ) ) { continue; }
			$out_key = isset( $t['key'] ) ? $t['key'] : ( isset( $t['tagged_key']['key'] ) ? $t['tagged_key']['key'] : null );
			if ( ! is_string( $out_key ) || count( $t ) !== 1 ) { $this->unsupported_outputs++; continue; }
			$candidates = array();
			if ( isset( $extra['additional'][ $i ] ) ) { $candidates[] = $extra['additional'][ $i ]; }
			if ( $extra['main'] ) { $candidates[] = $extra['main']; }
			$selected_derivation = null;
			$selected_target = null;
			$ambiguous = false;
			foreach ( $candidates as $R ) {
				if ( $this->budget_exhausted() ) { return array(); }

				try {
					if ( ! isset( $derivations[ $R ] ) ) {
						$derivations[ $R ] = $this->cn->gen_key_derivation( $R, $view_key );
					}
					$derivation = $derivations[ $R ];
					$spend = $multiple ? $this->recover_spend_key( $out_key, $derivation, $i ) : key( $targets );
					if ( $spend === null || ! array_key_exists( $spend, $targets ) ) { continue; }
					// Preserve the existing literal comparison even when point decoding accepts other encodings.
					$owned = $this->cn->derive_public_key( $derivation, $i, $spend ) === $out_key;
				} catch ( \Throwable $e ) {
					continue;
				}
				if ( ! $owned ) { continue; }
				if ( $selected_derivation !== null ) {
					if ( $selected_target !== $targets[$spend]['key'] ) { $ambiguous = true; break; }
					continue;
				}
				$selected_derivation = $derivation;
				$selected_target = $targets[$spend]['key'];
				if ( ! $multiple ) { break; }
			}
			if ( $ambiguous ) { $this->unsupported_outputs++; continue; }
			if ( $selected_derivation === null ) { continue; }
			$derivation = $selected_derivation;

			try {
				$commitment = $this->outpk_mask( $outpk, $i );
				if ( in_array( $tx['rct_signatures']['type'] ?? null, array( 1, 2, 3 ), true ) ) {
					$decoded = $this->decode_legacy_amount( $derivation, $i, $ecdh[ $i ] ?? null );
					$amount_atomic = $decoded['amount_atomic'];
					$commitment_ok = $commitment ? $this->check_commitment_with_mask( $amount_atomic, $decoded['mask'], $commitment ) : false;
				} else {
					$amt_hex = isset( $ecdh[ $i ]['amount'] ) ? $ecdh[ $i ]['amount'] : '';
					$amount_atomic = '' !== $amt_hex ? $this->decode_amount( $derivation, $i, $amt_hex ) : '0';
					$commitment_ok = $commitment ? $this->check_commitment( $amount_atomic, $derivation, $i, $commitment ) : false;
				}
				$matches[] = array(
					'output_index'  => $i,
					'amount_atomic' => $amount_atomic,
					'out_key'       => $out_key,

					'commitment_present' => ( '' !== (string) $commitment && null !== $commitment ),
					'commitment_ok' => $commitment_ok,
				);
			} catch ( \Throwable $e ) {

				$matches[] = array(
					'output_index'      => $i,
					'amount_atomic'     => '0',
					'out_key'           => $out_key,
					'commitment_present' => false,
					'commitment_ok'     => false,
					'errored'           => true,
				);
			}
			if ( $multiple ) { $matches[count( $matches ) - 1]['_target_key'] = $selected_target; }
		}
		if ( $carrot_count && $this->unsupported_outputs ) { return array(); }
		usort( $matches, function ( $a, $b ) { return $a['output_index'] <=> $b['output_index']; } );
		return $this->budget_exhausted() ? array() : $matches;
	}

	private function recover_spend_key( $out_key, $derivation, $index ) {
		if ( ! preg_match( '/^[0-9a-f]{64}$/D', $out_key ) ) { return null; }
		$scalar = $this->cn->derivation_to_scalar( $derivation, $index );
		return bin2hex( \xmrpay_ed_offset( hex2bin( $scalar ), ReceiverCryptonote::classic_point( $out_key ), true ) );
	}

	private function scan_transaction_chunk( $tx, $address, $view_key, $start_output, $acquisition_end, $targets ) {
		$this->unsupported_outputs = 0;
		$vout = $tx['vout'] ?? array();
		$carrot_only = is_array( $vout ) && count( $vout ) > 0;
		foreach ( $vout as $output ) {
			if ( ! isset( $output['target']['carrot_v1'] ) ) { $carrot_only = false; break; }
		}
		if ( ! $carrot_only ) {
			$matches = $targets === null ? $this->detect_all_in_tx( $tx, $address, $view_key )
				: $this->detect_outputs( $tx, $targets, $view_key, true );
			return array( 'matches' => $matches, 'complete' => true, 'next_output' => count( $vout ), 'readable' => $this->unsupported_outputs === 0 );
		}
		try {
			$multiple = $targets !== null;
			if ( ! $multiple ) {
				$decoded = $this->cn->decode_address( $address );
				$targets = array( $decoded['spendKey'] => $this->scan_target( $address, $decoded, null ) );
			}
			return $this->carrot_chunk( $tx, $targets, $view_key, $multiple, $start_output,
				function () use ( $acquisition_end ) { return ! $this->budget_exhausted() && hrtime( true ) / 1000000000 < $acquisition_end; } );
		} catch ( \Throwable $error ) {
			$this->unsupported_outputs = count( $vout );
			return array( 'matches' => array(), 'complete' => false, 'next_output' => $start_output, 'readable' => false );
		}
	}

	private function carrot_chunk( $tx, $targets, $view_key, $multiple, $start_output, $can_continue ) {
		$spends = array();
		foreach ( $targets as $spend => $target ) { $spends[$spend] = $target['subaddress']; }
		$detector = new CarrotScanner( $this->carrot_revision );
		$result = $detector->scan_targets_chunk( $tx, $spends, trim( (string) $view_key ), $start_output, $can_continue );
		$matches = array();
		foreach ( $result['matches'] as $match ) {
			$target = $targets[$match['_spend_key']];
			unset( $match['_spend_key'] );
			if ( ! $this->carrot_payment_id_matches( $target['address'], $target['network_byte'], $match ) ) { continue; }
			if ( $multiple ) { $match['_target_key'] = $target['key']; }
			$matches[] = $match;
		}
		$result['matches'] = $matches;
		if ( ! $result['readable'] ) { $this->unsupported_outputs = count( $tx['vout'] ); }
		return $result;
	}

	private static function canonical_evidence( $value ) {
		if ( ! is_array( $value ) ) { return $value; }
		ksort( $value );
		foreach ( $value as $key => $child ) { $value[$key] = self::canonical_evidence( $child ); }
		return $value;
	}

	private static function transaction_evidence_hash( $tx ) {
		$evidence = array( $tx['version'] ?? null, $tx['vin'] ?? array(), $tx['extra'] ?? array(), $tx['vout'] ?? array(),
			$tx['rct_signatures']['type'] ?? null, $tx['rct_signatures']['ecdhInfo'] ?? array(),
			$tx['rct_signatures']['outPk'] ?? ( $tx['rctsig_prunable']['outPk'] ?? array() ),
			$tx['unlock_time'] ?? 0, $tx['_block_height'] ?? null, ! empty( $tx['_in_pool'] ), ! empty( $tx['_double_spend_seen'] ) );
		$json = json_encode( self::canonical_evidence( $evidence ), JSON_PRESERVE_ZERO_FRACTION );
		return $json === false ? null : hash( 'sha256', $json );
	}

	private function carrot_payment_id_matches( $address, $network_byte, $match ) {
		if ( ! in_array( $network_byte, array( '13', '19', '36' ), true ) ) { return true; }
		try {
			$decoded = ( new \MoneroIntegrations\MoneroPhp\base58() )->decode( $address );
		} catch ( \Throwable $e ) {
			return false;
		}
		if ( 154 !== strlen( $decoded ) || ! isset( $match['payment_id'] ) ) { return false; }
		return hash_equals( substr( $decoded, 130, 16 ), bin2hex( $match['payment_id'] ) );
	}


	private function classify_tx( $tx, $address, $view_key, $tip, $require_commitment ) {
		$m = $this->detect_in_tx( $tx, $address, $view_key );
		if ( $this->budget_exhausted() ) { return array( 'found' => false, 'budget_exhausted' => true, 'reason' => 'time budget exhausted' ); }
		if ( null === $m ) { return array( 'found' => false, 'unsupported_outputs' => $this->unsupported_outputs, 'reason' => $this->unsupported_outputs ? 'unsupported output format' : 'no output to this address' ); }
		return $this->classify_match( $m, $tx, $tip, $require_commitment );
	}

	private function classify_match( $m, $tx, $tip, $require_commitment ) {
		$bh   = isset( $tx['_block_height'] ) ? $tx['_block_height'] : null;
		$conf = ( null !== $bh && null !== $tip && $bh > 0 ) ? max( 0, $tip - $bh ) : ( ! empty( $tx['_in_pool'] ) ? 0 : null );
		$result = array(
			'found'         => true,
			'txid'          => $tx['_txid'] ?? '',
			'block_height'  => $tx['_block_height'] ?? null,
			'amount_atomic' => $m['amount_atomic'],
			'output_index'  => $m['output_index'],
			'confirmations' => $conf,
			'in_pool'       => ! empty( $tx['_in_pool'] ),
			'double_spend_seen' => ! empty( $tx['_double_spend_seen'] ),
			'unlock_time'   => $tx['unlock_time'] ?? 0,
			'locked'        => self::is_locked( $tx['unlock_time'] ?? 0, $tip ),
			'out_key'       => isset( $m['out_key'] ) ? $m['out_key'] : '',
			'commitment_ok' => $m['commitment_ok'],
			'commitment_present' => ! empty( $m['commitment_present'] ),
			'carrot'        => ! empty( $m['carrot'] ),
			'janus_ok'      => ! empty( $m['janus_ok'] ),
			'payment_id'    => isset( $m['payment_id'] ) ? bin2hex( $m['payment_id'] ) : '',
			'reason'        => 'ok',
		);
		if ( $require_commitment && empty( $m['commitment_ok'] ) ) {
			$result['reason'] = $result['commitment_present']
				? 'commitment mismatch: decoded amount not committed on-chain'
				: 'commitment unavailable: the node may be pruned; use a full (non-pruned) node';
		}
		return $result;
	}

	private static function subaddress_index( $value ) {
		if ( ! is_int( $value ) && ! ( is_string( $value ) && preg_match( '/\A[0-9]+\z/', $value ) ) ) {
			return null;
		}
		if ( $value < 0 || $value > min( 4294967295, PHP_INT_MAX ) ) { return null; }
		return (int) $value;
	}

	public function subaddress( $major, $minor, $view_key, $primary_address ) {
		$major = self::subaddress_index( $major );
		$minor = self::subaddress_index( $minor );
		if ( null === $major || null === $minor ) { return null; }
		$dec = $this->primary_keys( $primary_address );
		$view_key = strtolower( trim( (string) $view_key ) );
		if ( ! $dec || ! $this->view_key_matches( $view_key, $dec['viewKey'] ) ) {
			return null;
		}
		if ( 0 === $major && 0 === $minor ) {
			return array( 'address' => $primary_address, 'spend_pub' => $dec['spendKey'] );
		}
		$addr = $this->cn->generate_subaddress( $major, $minor, $view_key, $dec['spendKey'] );
		$sdec = $this->cn->decode_address( $addr );
		return array( 'address' => $addr, 'spend_pub' => isset( $sdec['spendKey'] ) ? $sdec['spendKey'] : '' );
	}

	/** First-match compatibility API, using the same complete-block rules as scan_all. */
	public function scan( $address, $view_key, $from_height, $to_height, $opts = array() ) {
		$result = $this->scan_all( $address, $view_key, $from_height, $to_height, $opts );
		if ( $result['matches'] ) {
			$match = $result['matches'][0];
			unset( $result['matches'] );
			return $match + array( 'found' => true ) + $result;
		}
		unset( $result['matches'] );
		return array( 'found' => false ) + $result;
	}

	/** Scan all owned outputs; checkpoint hashes are optional adapter-owned continuity evidence. */
	public function scan_all( $address, $view_key, $from_height, $to_height, $opts = array() ) {
		return $this->scan_targets( $address, $view_key, $from_height, $to_height, $opts );
	}

	/** Share acquisition and ownership detection across at most 25 addresses from one wallet. */
	public function scan_many( array $addresses, $view_key, $from_height, $to_height, array $opts = array() ): array {
		$started = hrtime( true ) / 1000000000;
		if ( ! $addresses ) { return array(); }
		if ( count( $addresses ) > 25 || ! is_string( $view_key ) || ! preg_match( '/^[0-9a-fA-F]{64}$/D', $view_key ) ) {
			throw new \InvalidArgumentException( 'Invalid wallet scan batch.' );
		}
		$targets = array();
		foreach ( $addresses as $key => $address ) {
			if ( ! is_string( $address ) || ! $this->address_valid( $address ) ) {
				throw new \InvalidArgumentException( 'Invalid wallet scan address.' );
			}
			$decoded = $this->cn->decode_address( $address );
			$spend = $decoded['spendKey'];
			if ( array_key_exists( $spend, $targets ) ) {
				throw new \InvalidArgumentException( 'Duplicate wallet scan spend key.' );
			}
			$targets[$spend] = $this->scan_target( $address, $decoded, $key );
		}
		if ( isset( $opts['partial_block'] ) ) { throw new \InvalidArgumentException( 'Use individual partial blocks for a wallet scan.' ); }
		$partials = $opts['partial_blocks'] ?? array();
		unset( $opts['partial_blocks'] );
		if ( ! is_array( $partials ) ) { throw new \InvalidArgumentException( 'Invalid wallet scan cursors.' ); }
		if ( $partials ) { $opts['partial_block'] = $this->merge_partial_blocks( $addresses, $view_key, $partials ); }
		$budget = isset( $opts['time_budget'] ) ? (float) $opts['time_budget'] : 8.0;
		if ( $budget >= 0 ) { $opts['time_budget'] = max( 0, $budget - ( hrtime( true ) / 1000000000 - $started ) ); }
		$result = $this->scan_targets( reset( $addresses ), $view_key, $from_height, $to_height, $opts, $targets );
		$failures = $result['_target_failures'] ?? array();
		unset( $result['_target_failures'] );
		$results = array();
		foreach ( $addresses as $key => $address ) {
			$individual = $result;
			$individual['matches'] = $this->target_matches( $result['matches'], $key );
			if ( isset( $individual['partial_block'] ) ) {
				$individual['partial_block']['identity'] = hash( 'sha256', $address . ':' . $view_key );
				$individual['partial_block']['matches'] = $this->target_matches( $individual['partial_block']['matches'], $key );
			}
			if ( isset( $failures[$key] ) && empty( $result['checkpoint_error'] )
				&& empty( $result['reorg_detected'] ) && empty( $result['budget_exhausted'] ) ) {
				$failure = $failures[$key];
				if ( $individual['scanned_to'] >= $failure['scanned_to'] ) {
					$individual['scanned_to'] = $failure['scanned_to'];
					$individual['checkpoint'] = $failure['checkpoint'];
				}
				if ( $individual['checkpoint'] !== null && CarrotScanner::BETA_3_1 !== $this->carrot_revision ) {
					$individual['checkpoint']['carrot_revision'] = $this->carrot_revision;
				}
				$individual['matches'] = $failure['matches'];
				$individual['unsupported_outputs'] = $failure['unsupported_outputs'];
				unset( $individual['partial_block'] );
				$individual['scan_status'] = 'unverified-commitment';
			}
			$results[$key] = $this->scan_diagnostics( $individual, (int) $from_height, (int) $to_height );
		}
		return $results;
	}

	private function merge_partial_blocks( $addresses, $view_key, $partials ) {
		if ( ! is_array( $partials ) || count( $partials ) !== count( $addresses ) ) {
			throw new \InvalidArgumentException( 'Incompatible wallet scan cursors.' );
		}
		$merged = null;
		$common = null;
		foreach ( $addresses as $key => $address ) {
			$partial = $partials[$key] ?? null;
			if ( ! is_array( $partial ) || ( $partial['identity'] ?? null ) !== hash( 'sha256', $address . ':' . $view_key )
				|| ! is_array( $partial['matches'] ?? null ) ) {
				throw new \InvalidArgumentException( 'Invalid wallet scan cursor identity.' );
			}
			$cursor = $partial;
			unset( $cursor['identity'], $cursor['matches'] );
			$cursor = self::canonical_evidence( $cursor );
			if ( $common !== null && $cursor !== $common ) { throw new \InvalidArgumentException( 'Incompatible wallet scan cursors.' ); }
			$common = $cursor;
			if ( $merged === null ) { $merged = $partial; $merged['matches'] = array(); }
			foreach ( $partial['matches'] as $match ) {
				if ( ! is_array( $match ) ) { throw new \InvalidArgumentException( 'Invalid wallet scan cursor matches.' ); }
				$match['_target_key'] = $key;
				$merged['matches'][] = $match;
			}
		}
		return $merged;
	}

	private function target_matches( $matches, $key ) {
		$selected = array();
		foreach ( $matches as $match ) {
			if ( ( $match['_target_key'] ?? null ) !== $key ) { continue; }
			unset( $match['_target_key'] );
			$selected[] = $match;
		}
		return $selected;
	}

	private function scan_targets( $address, $view_key, $from_height, $to_height, $opts, $targets = null ) {
		$this->reset_node_error();
		$previous_deadline = $this->deadline;
		$budget = isset( $opts['time_budget'] ) ? (float) $opts['time_budget'] : 8.0;
		$this->set_time_budget( $budget );
		if ( $previous_deadline !== null ) { $this->deadline = min( $this->deadline, $previous_deadline ); }
		try {
			if ( $this->two_of_three_fallback ) {
				$result = $this->watch_scan( $address, $view_key, $from_height, $to_height, $opts, $targets );
			} elseif ( isset( $opts['checkpoint']['watch_cohort'] ) || isset( $opts['partial_block']['watch_cohort'] ) ) {
				$result = $this->watch_restart( $opts, $from_height );
			} else {
				$result = $this->scan_all_budgeted( $address, $view_key, $from_height, $to_height, $opts, $targets );
			}
			$result['budget_exhausted'] = $this->budget_exhausted();
			if ( ! empty( $result['checkpoint_error'] ) ) { unset( $result['partial_block'] ); }
			if ( $result['budget_exhausted'] ) {
				$result['matches'] = array();
				$result['scanned_to'] = (int) $from_height - 1;
				$result['checkpoint'] = null;
				unset( $result['partial_block'] );
				$result['checkpoint_error'] = 'budget-exhausted';
			}
			// Historical beta cursors have no revision field.
			if ( CarrotScanner::BETA_3_1 !== $this->carrot_revision ) {
				foreach ( array( 'checkpoint', 'partial_block' ) as $cursor ) {
					if ( isset( $result[ $cursor ] ) ) { $result[ $cursor ]['carrot_revision'] = $this->carrot_revision; }
				}
			}
			return $this->scan_diagnostics( $result, (int) $from_height, (int) $to_height );
		} finally {
			$this->deadline = $previous_deadline;
			$this->watch_nodes = null;
			$this->watch_read_failed = false;
		}
	}

	private function watch_restart( $opts, $from ) {
		return array( 'matches' => array(), 'scanned_to' => $from - 1, 'checkpoint' => null, 'unsupported_outputs' => 0,
			'reorg_detected' => false, 'rescan_required' => true, 'scan_status' => 'node-policy-changed',
			'rescan_from' => $opts['restore_height'] ?? null );
	}

	private function watch_scan( $address, $view_key, $from, $to, $opts, $targets ) {
		$unavailable = array( 'matches' => array(), 'scanned_to' => $from - 1, 'checkpoint' => null,
			'unsupported_outputs' => 0, 'reorg_detected' => false, 'checkpoint_error' => 'unavailable' );
		$this->watch_read_failed = false;
		$start = $this->watch_snapshot();
		if ( $start === null || $to >= $start['height'] || ( $opts['tip'] ?? 0 ) > $start['height'] ) { return $unavailable; }
		$opts['tip'] = $opts['tip'] ?? $start['height'];
		$witnesses = $this->watch_witnesses( $start['nodes'] );
		foreach ( array( 'checkpoint', 'partial_block' ) as $key ) {
			if ( ! isset( $opts[$key] ) ) { continue; }
			$prior = $opts[$key]['watch_cohort'] ?? null;
			if ( ! is_array( $prior ) || count( $prior ) > 3 || count( array_filter( $prior, 'is_string' ) ) !== count( $prior ) ) {
				return $this->watch_restart( $opts, $from );
			}
			// Retain only witnesses that have covered every window since this invoice was first scanned.
			$witnesses = array_values( array_intersect( $witnesses, $prior ) );
			if ( count( $witnesses ) < 2 ) { return $this->watch_restart( $opts, $from ); }
		}
		$result = $this->scan_all_budgeted( $address, $view_key, $from, $to, $opts, $targets );
		if ( $this->watch_read_failed || ( $result['scan_status'] ?? null ) === 'inconsistent-data' ) {
			return $unavailable + array( 'node_error' => $result['node_error'] ?? $this->last_node_error() );
		}

		// A returning or disappearing endpoint requires a new pass over the same window.
		$end = $this->watch_snapshot();
		if ( $end === null || $end['nodes'] !== $start['nodes'] || $end['height'] < $start['height'] ) { return $unavailable; }
		if ( $end['height'] !== $start['height'] && $this->block_tx_hashes( $start['height'] - 1 ) === null ) { return $unavailable; }
		if ( $this->last_block_hash !== $start['hash'] ) { return $unavailable; }
		foreach ( array( 'checkpoint', 'partial_block' ) as $key ) {
			if ( isset( $result[$key] ) ) { $result[$key]['watch_cohort'] = $witnesses; }
		}
		foreach ( $result['_target_failures'] ?? array() as $key => $failure ) {
			if ( isset( $failure['checkpoint'] ) ) { $result['_target_failures'][$key]['checkpoint']['watch_cohort'] = $witnesses; }
		}
		return $result;
	}

	private function scan_diagnostics( $result, $from, $to ) {
		$result['node_error'] = $result['node_error'] ?? $this->last_node_error();
		$status = $result['scan_status'] ?? null;
		if ( ! empty( $result['budget_exhausted'] ) ) { $status = 'budget-exhausted'; }
		elseif ( ! empty( $result['reorg_detected'] ) ) { $status = 'reorg-detected'; }
		elseif ( ( $result['checkpoint_error'] ?? '' ) === 'invalid' ) { $status = 'invalid-context'; }
		elseif ( ! empty( $result['unsupported_outputs'] ) ) { $status = 'unverifiable-outputs'; }
		elseif ( $result['node_error']['code'] === 'node-disagreement' ) { $status = 'node-disagreement'; }
		elseif ( ! empty( $result['checkpoint_error'] ) ) { $status = 'unavailable'; }
		if ( $status === null ) {
			$checkpoint = $result['checkpoint'] ?? null;
			if ( is_array( $checkpoint ) && $checkpoint['height'] === $result['scanned_to']
				&& $result['scanned_to'] >= $to && empty( $result['partial_block'] ) ) { $status = 'complete'; }
			else { $status = $from > $to ? 'waiting-blocks' : 'incomplete'; }
		}
		$result['scan_status'] = $status;
		$result['scan_complete'] = $status === 'complete';
		return $result;
	}

	private function scan_all_budgeted( $address, $view_key, $from_height, $to_height, $opts, $targets ) {
		$max_blocks = isset( $opts['max_blocks'] ) ? max( 1, (int) $opts['max_blocks'] ) : 30;
		$require = isset( $opts['require_commitment'] ) ? (bool) $opts['require_commitment'] : true;
		$tip = isset( $opts['tip'] ) ? (int) $opts['tip'] : (int) $to_height;
		$from = (int) $from_height;
		$result = array( 'matches' => array(), 'scanned_to' => $from - 1, 'unsupported_outputs' => 0, 'checkpoint' => null, 'reorg_detected' => false );
		foreach ( array( 'checkpoint', 'partial_block' ) as $cursor ) {
			if ( isset( $opts[ $cursor ] ) && ( ! is_array( $opts[ $cursor ] )
				|| ( $opts[ $cursor ]['carrot_revision'] ?? CarrotScanner::BETA_3_1 ) !== $this->carrot_revision ) ) {
				$result['checkpoint_error'] = 'invalid';
				return $result;
			}
		}
		$partial = $opts['partial_block'] ?? null;
		$pending_transaction = is_array( $partial ) ? ( $partial['transaction'] ?? null ) : null;
		$identity = hash( 'sha256', $address . ':' . $view_key );
		if ( $partial !== null && ( ! is_array( $partial ) || ( $partial['identity'] ?? null ) !== $identity
			|| ( $partial['height'] ?? null ) !== $from || ! is_string( $partial['hash'] ?? null )
			|| ! preg_match( '/^[0-9a-f]{64}$/D', $partial['hash'] )
			|| ! is_string( $partial['transaction_list_hash'] ?? null )
			|| ! is_int( $partial['next_transaction'] ?? null ) || $partial['next_transaction'] < 0
			|| ! is_array( $partial['matches'] ?? null ) ) ) {
			$result['checkpoint_error'] = 'invalid';
			return $result;
		}
		if ( $pending_transaction !== null && ( ! is_array( $pending_transaction )
			|| ! is_string( $pending_transaction['txid'] ?? null ) || ! preg_match( '/^[0-9a-f]{64}$/D', $pending_transaction['txid'] )
			|| ! is_string( $pending_transaction['evidence_hash'] ?? null ) || ! preg_match( '/^[0-9a-f]{64}$/D', $pending_transaction['evidence_hash'] )
			|| ! is_int( $pending_transaction['next_output'] ?? null ) || $pending_transaction['next_output'] < 0 || $pending_transaction['next_output'] >= 256 ) ) {
			$result['checkpoint_error'] = 'invalid';
			return $result;
		}
		if ( isset( $opts['checkpoint'] ) ) {
			$failure = $this->check_checkpoint( $opts, $result );
			if ( $failure !== null ) { return $failure; }
			$result['checkpoint'] = $opts['checkpoint'];
		}
		$acquired = array();
		$previous = isset( $opts['checkpoint'] ) && $opts['checkpoint']['height'] === $from - 1 ? $opts['checkpoint']['hash'] : null;
		// Keep half the remaining budget for final anchor and acquired-header validation.
		$acquisition_end = hrtime( true ) / 1000000000 + $this->remaining_time() / 2;
		$last_block_duration = 0.0;
		$end = min( (int) $to_height, $from + $max_blocks - 1 );
		for ( $height = $from; $height <= $end; $height++ ) {
			$block_started = hrtime( true ) / 1000000000;
			if ( $block_started + $last_block_duration >= $acquisition_end ) { break; }
			$hashes = $this->block_tx_hashes( $height );
			if ( $hashes === null ) {
				$result['scan_status'] = 'unavailable';
				$result['node_error'] = $this->last_node_error();
				if ( isset( $opts['partial_block'] ) ) { $result['checkpoint_error'] = 'unavailable'; }
				break;
			}
			$block_hash = $this->last_block_hash;
			if ( $previous !== null && $this->last_previous_hash !== null && $previous !== $this->last_previous_hash ) {
				return $this->reorg_result( $opts, $from - 1 );
			}
			$previous = $block_hash;
			if ( $block_hash !== null ) { $acquired[$height] = $block_hash; }
			$block_matches = array();
			$incomplete = false;
			$next_transaction = 0;
			$list_hash = hash( 'sha256', implode( '', $hashes ) );
			if ( $partial !== null ) {
				if ( $partial['hash'] !== $block_hash || $partial['transaction_list_hash'] !== $list_hash ) {
					return $this->reorg_result( $opts, $from - 1 );
				}
				if ( $partial['next_transaction'] >= count( $hashes ) ) { $result['checkpoint_error'] = 'invalid'; return $result; }
				$next_transaction = $partial['next_transaction'];
				$block_matches = $partial['matches'];
				foreach ( $block_matches as &$match ) {
					$match['confirmations'] = max( 0, $tip - $height );
					$match['locked'] = self::is_locked( $match['unlock_time'] ?? null, $tip );
				}
				unset( $match );
				$partial = null;
			}
			$paused = false;
			foreach ( array_chunk( array_slice( $hashes, $next_transaction ), 10 ) as $batch ) {
				if ( hrtime( true ) / 1000000000 >= $acquisition_end ) { $paused = true; break; }
				$transactions = $this->fetch_txs( $batch );
				if ( $transactions === null ) {
					$result['scan_status'] = 'unavailable';
					$result['node_error'] = $this->last_node_error();
					if ( isset( $opts['partial_block'] ) ) {
						$result['checkpoint_error'] = 'unavailable';
						return $this->finish_scan( $opts, $result, $acquired, $from );
					}
					$incomplete = true;
					continue;
				}
				// Daemons may return a batch in any order; the cursor follows the block's list.
				$by_hash = array();
				foreach ( $transactions as $tx ) { $by_hash[$tx['_txid']] = $tx; }
				foreach ( $batch as $txid ) {
					if ( ! isset( $by_hash[$txid] ) ) { $incomplete = true; break 2; }
					$tx = $by_hash[$txid];
					if ( hrtime( true ) / 1000000000 >= $acquisition_end ) { $paused = true; break 2; }
					if ( $this->budget_exhausted() ) { return $result; }
					$start_output = 0;
					$evidence_hash = self::transaction_evidence_hash( $tx );
					if ( $pending_transaction !== null ) {
						if ( $pending_transaction['txid'] !== $txid || $pending_transaction['evidence_hash'] !== $evidence_hash ) {
							return $this->reorg_result( $opts, $from - 1 );
						}
						$start_output = $pending_transaction['next_output'];
						if ( $start_output >= count( $tx['vout'] ?? array() ) ) { $result['checkpoint_error'] = 'invalid'; return $result; }
					}
					if ( ! empty( $tx['_in_pool'] ) || ! isset( $tx['_block_height'] ) || (int) $tx['_block_height'] !== $height ) {
						$result['scan_status'] = 'inconsistent-data';
						$incomplete = true;
						continue;
					}
					$chunk = $this->scan_transaction_chunk( $tx, $address, $view_key, $start_output, $acquisition_end, $targets );
					if ( $this->budget_exhausted() ) { return $result; }
					$result['unsupported_outputs'] += $this->unsupported_outputs;
					if ( $this->unsupported_outputs ) { $incomplete = true; }
					if ( ! $chunk['readable'] ) {
						// An unreadable later enote invalidates this transaction's earlier chunks.
						$retained = array();
						foreach ( $block_matches as $row ) {
							if ( $row['txid'] !== $txid ) { $retained[] = $row; }
						}
						$block_matches = $retained;
					}
					foreach ( $chunk['matches'] as $match ) {
						if ( $require && empty( $match['commitment_ok'] ) ) {
							if ( $targets === null ) {
								$result['scan_status'] = 'unverified-commitment';
								$incomplete = true;
							} elseif ( ! isset( $result['_target_failures'][$match['_target_key']] ) ) {
								$result['_target_failures'][$match['_target_key']] = array( 'height' => $height,
									'scanned_to' => $result['scanned_to'], 'checkpoint' => $result['checkpoint'] );
							}
							continue;
						}
						$row = $this->classify_match( $match, $tx, max( $tip, $height ), $require );
						unset( $row['found'], $row['reason'] );
						if ( $targets !== null ) { $row['_target_key'] = $match['_target_key']; }
						$row['block_hash'] = $block_hash;
						$block_matches[] = $row;
					}
					if ( ! $chunk['complete'] && $chunk['readable'] ) {
						if ( $evidence_hash !== null && $chunk['next_output'] > 0 ) {
							$pending_transaction = array( 'txid' => $txid, 'evidence_hash' => $evidence_hash, 'next_output' => $chunk['next_output'] );
						}
						$paused = true;
						break 2;
					}
					$pending_transaction = null;
					$next_transaction++;
				}
			}
			foreach ( $result['_target_failures'] ?? array() as $key => $failure ) {
				if ( $failure['height'] !== $height ) { continue; }
				$verified = $result['matches'];
				if ( $this->watch_nodes === null ) { $verified = array_merge( $verified, $block_matches ); }
				$result['_target_failures'][$key]['matches'] = $this->target_matches( $verified, $key );
				$result['_target_failures'][$key]['unsupported_outputs'] = $result['unsupported_outputs'];
			}
			// Recheck the canonical header after acquisition; never mix branches in one result.
			if ( $block_hash !== null ) {
				$again = $this->block_tx_hashes( $height );
				if ( $again === null ) { return $this->finish_scan( $opts, $result, $acquired, $from ); }
				if ( $this->last_block_hash !== $block_hash || $again !== $hashes ) {
					return $this->reorg_result( $opts, $from - 1 );
				}
			}
			if ( $incomplete ) {
				// Fallback observations must be covered by a durable checkpoint with the same witnesses.
				if ( $this->watch_nodes === null ) { $result['matches'] = array_merge( $result['matches'], $block_matches ); }
				return $this->finish_scan( $opts, $result, $acquired, $from );
			}
			if ( $paused ) {
				if ( $block_hash !== null && ( $next_transaction > 0 || $pending_transaction !== null ) ) {
					$result['partial_block'] = array( 'identity' => $identity, 'height' => $height, 'hash' => $block_hash,
						'transaction_list_hash' => $list_hash, 'next_transaction' => $next_transaction, 'matches' => $block_matches );
					if ( $pending_transaction !== null ) { $result['partial_block']['transaction'] = $pending_transaction; }
				}
				return $this->finish_scan( $opts, $result, $acquired, $from );
			}
			$result['matches'] = array_merge( $result['matches'], $block_matches );
			$last_block_duration = hrtime( true ) / 1000000000 - $block_started;
			$result['scanned_to'] = $height;
			$result['checkpoint'] = $block_hash === null ? null : array( 'height' => $height, 'hash' => $block_hash );
		}
		return $this->finish_scan( $opts, $result, $acquired, $from );
	}

	private function finish_scan( $opts, $result, $acquired, $from ) {
		// Every exit revalidates the caller's anchor, including incomplete acquisition.
		if ( isset( $opts['checkpoint'] ) ) {
			$failure = $this->check_checkpoint( $opts, $result );
			if ( $failure !== null ) { return $failure; }
		}
		foreach ( $acquired as $height => $hash ) {
			if ( $this->block_tx_hashes( $height ) === null || $this->last_block_hash === null ) {
				$result['matches'] = array();
				$result['scanned_to'] = $from - 1;
				$result['checkpoint'] = null;
				$result['checkpoint_error'] = 'unavailable';
				unset( $result['partial_block'] );
				return $result;
			}
			if ( $this->last_block_hash !== $hash ) { return $this->reorg_result( $opts, $from - 1 ); }
		}
		return $result;
	}

	private function check_checkpoint( $opts, $result ) {
		$checkpoint = $opts['checkpoint'];
		if ( ! is_array( $checkpoint ) || ! isset( $checkpoint['height'], $checkpoint['hash'] ) || ! is_int( $checkpoint['height'] ) || $checkpoint['height'] < 0 || ! is_string( $checkpoint['hash'] ) || ! preg_match( '/^[0-9a-f]{64}$/D', $checkpoint['hash'] ) ) {
			$result['matches'] = array(); $result['checkpoint_error'] = 'invalid'; return $result;
		}
		if ( $this->block_tx_hashes( $checkpoint['height'] ) === null || $this->last_block_hash === null ) {
			$result['matches'] = array();
			$result['scanned_to'] = min( $result['scanned_to'], $checkpoint['height'] );
			$result['checkpoint'] = null;
			$result['checkpoint_error'] = 'unavailable';
			return $result;
		}
		if ( $checkpoint['hash'] !== $this->last_block_hash ) {
			return $this->reorg_result( $opts, (int) ( $opts['restore_height'] ?? ( $checkpoint['height'] + 1 ) ) - 1 );
		}
		return null;
	}

	private function reorg_result( $opts, $last ) {
		$restore = isset( $opts['restore_height'] ) && is_int( $opts['restore_height'] ) && $opts['restore_height'] >= 0 ? $opts['restore_height'] : null;
		return array( 'matches' => array(), 'scanned_to' => $restore === null ? $last : $restore - 1, 'unsupported_outputs' => 0, 'checkpoint' => null, 'reorg_detected' => true, 'rescan_from' => $restore );
	}

	private function outpk_mask( $outpk, $i ) {
		if ( ! isset( $outpk[ $i ] ) ) { return null; }
		$v = $outpk[ $i ];
		if ( is_string( $v ) ) { return $v; }
		if ( is_array( $v ) && isset( $v['mask'] ) ) { return $v['mask']; }
		return null;
	}

	public static function is_locked( $unlock_time, $tip ) {
		if ( ! is_int( $unlock_time ) || $unlock_time < 0 ) {
			return true;
		}
		$ut = $unlock_time;
		if ( 0 === $ut ) { return false; }
		if ( $ut < 500000000 ) {
			if ( null === $tip ) { return true; }
			return $ut > ( $tip - 1 );
		}
		return $ut > ( time() - 1 );
	}
}
