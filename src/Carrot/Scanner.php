<?php

namespace XmrPay\Carrot;

/** Fail-closed external receiver scan for CARROT enotes. */
class Scanner {

	const BETA_3_1 = 'beta-3.1';
	const CARROT_B3B634B9 = 'carrot-b3b634b9';

	private $revision;
	private $ed;
	private $readable = false;
	private $ecdh_count = 0;

	public function __construct( $revision = self::BETA_3_1 ) {
		self::validate_revision( $revision );
		$this->revision = $revision;
		if ( ! extension_loaded( 'xmrpay_receiver' ) ) {
			throw new \RuntimeException( 'This native receiver build requires ext-xmrpay_receiver' );
		}
		$this->ed = new Ed25519();
	}

	public static function validate_revision( $revision ) {
		if ( self::BETA_3_1 !== $revision && self::CARROT_B3B634B9 !== $revision ) {
			throw new \InvalidArgumentException( 'carrot: unknown receiver revision' );
		}
	}

	/** Whether the last transaction was structurally parseable as CARROT. */
	public function readable() { return $this->readable; }
	/** Diagnostic used to pin the per-D_e ECDH cache. */
	public function ecdh_count() { return $this->ecdh_count; }

	/**
	 * Scan every CARROT output in a decoded daemon transaction for one watched spend key.
	 * Returns a credited match only after view tag, commitment and Janus all pass.
	 */
	public function detect_in_tx( $tx, $watched_spend_hex, $view_key_hex, $is_subaddress ) {
		$matches = $this->detect_all_in_tx( $tx, $watched_spend_hex, $view_key_hex, $is_subaddress );
		return $matches ? $matches[0] : null;
	}

	/** Return every independently verified owned output, preserving transaction indices. */
	public function detect_all_in_tx( $tx, $watched_spend_hex, $view_key_hex, $is_subaddress, $can_continue = null ) {
		$result = $this->scan_chunk( $tx, $watched_spend_hex, $view_key_hex, $is_subaddress, 0, $can_continue );
		return $result['complete'] ? $result['matches'] : array();
	}

	/** Resume between fully verified enotes; derived secrets remain local to this call. */
	public function scan_chunk( $tx, $watched_spend_hex, $view_key_hex, $is_subaddress, $start_output = 0, $can_continue = null ) {
		$spend = is_string( $watched_spend_hex ) ? strtolower( $watched_spend_hex ) : '';
		$result = $this->scan_targets_chunk( $tx, array( $spend => (bool) $is_subaddress ), $view_key_hex, $start_output, $can_continue );
		foreach ( $result['matches'] as &$match ) { unset( $match['_spend_key'] ); }
		return $result;
	}

	/** Scan one transaction once for the validated spend keys sharing an incoming view key. */
	public function scan_targets_chunk( $tx, array $targets, $view_key_hex, $start_output = 0, $can_continue = null ) {
		$this->readable   = false;
		$this->ecdh_count = 0;
		$result = array( 'matches' => array(), 'next_output' => 0, 'complete' => false, 'readable' => false );
		try {
			$parsed = Transaction::parse( $tx );
			$count = count( $tx['vout'] );
			if ( ! is_int( $start_output ) || $start_output < 0 || $start_output > $count
				|| array_keys( $tx['vout'] ) !== range( 0, $count - 1 ) ) {
				throw new \InvalidArgumentException( 'carrot scanner: invalid output cursor' );
			}
			$result['next_output'] = $start_output;
			foreach ( $targets as $spend => $subaddress ) {
				$this->ed->decode_subgroup( self::hex( $spend, 32 ) );
			}
			$view_key      = self::hex( $view_key_hex, 32 );
			self::scalar( $view_key );
			if ( null !== $parsed['first_input'] ) { $this->ed->decode_subgroup( $parsed['first_input'] ); }
			$this->readable = true;
			$result['readable'] = true;

			$cache = array();
			foreach ( $parsed['enotes'] as $enote ) {
				if ( $enote['output_index'] < $start_output ) { continue; }
				if ( $can_continue !== null && ! call_user_func( $can_continue ) ) { return $result; }
				$D_e = $enote['enote_ephemeral_pubkey'];
				$key = bin2hex( $D_e );
				if ( ! isset( $cache[ $key ] ) ) {
					X25519::validate_public( $D_e, $this->ed );
					$shared = X25519::scalarmult( $view_key, $D_e );
					if ( hash_equals( str_repeat( "\0", 32 ), $shared ) ) {
						$result['next_output'] = $enote['output_index'] + 1;
						continue;
					}
					$cache[ $key ] = $shared;
					$this->ecdh_count++;
				}
				$match = $this->scan_external_checked( $enote, $cache[ $key ], $view_key, $targets );
				if ( null !== $match ) {
					$match['output_index'] = $enote['output_index'];
					$match['out_key']      = bin2hex( $enote['onetime_address'] );
					$result['matches'][] = $match;
				}
				$result['next_output'] = $enote['output_index'] + 1;
			}
		} catch ( \Throwable $e ) {
			$this->readable = false;
			return array( 'matches' => array(), 'next_output' => 0, 'complete' => false, 'readable' => false );
		}
		$result['next_output'] = $count;
		$result['complete'] = true;
		return $result;
	}

	/** One-enote entry point used by convergence and adversarial tests. */
	public function scan_external( $enote, $shared_secret, $view_key, $watched_spend, $is_subaddress ) {
		try {
			X25519::validate_public( $enote['enote_ephemeral_pubkey'], $this->ed );
			$this->ed->decode_subgroup( $watched_spend );
			self::scalar( $view_key );
			if ( hash_equals( str_repeat( "\0", 32 ), $shared_secret ) ) { return null; }
			$match = $this->scan_external_checked( $enote, $shared_secret, $view_key,
				array( bin2hex( $watched_spend ) => (bool) $is_subaddress ) );
			if ( null !== $match ) { unset( $match['_spend_key'] ); }
			return $match;
		} catch ( \Throwable $e ) {
			return null;
		}
	}

	private function scan_external_checked( $enote, $shared_secret, $view_key, $targets ) {
		self::need( $shared_secret, 32 ); self::need( $view_key, 32 );
		$Ko      = self::need( $enote['onetime_address'], 32 );
		$context = self::need( $enote['input_context'], 33 );
		$tag     = self::need( $enote['view_tag'], 3 );

		// This is intentionally before every Ed25519 multiplication. A foreign enote reaches
		// the expensive path only with probability 2^-24.
		if ( ! hash_equals( $tag, Enote::view_tag( $shared_secret, $context, $Ko ) ) ) { return null; }

		$this->ed->decode_subgroup( $Ko );
		$typed = self::CARROT_B3B634B9 === $this->revision;
		$s_ctx = Enote::contextualized_secret( $shared_secret,
			self::need( $enote['enote_ephemeral_pubkey'], 32 ), $context, $typed ? Enote::TYPE_PAYMENT : null );
		$encrypted_anchor = self::need( $enote['anchor_enc'], 16 );
		$anchor = $typed
			? $encrypted_anchor ^ Enote::external_anchor_mask( $shared_secret, $context, $Ko )
			: Enote::decrypt_anchor( $encrypted_anchor, $s_ctx, $Ko );

		if ( ! empty( $enote['coinbase'] ) ) {
			$amount = isset( $enote['amount'] ) ? (string) $enote['amount'] : '';
			$pid = str_repeat( "\0", 8 );
			foreach ( $targets as $spend_hex => $is_subaddress ) {
				if ( $typed && $is_subaddress ) { continue; }
				$spend = hex2bin( $spend_hex );
				if ( ! hash_equals( $spend, Enote::recover_spend_pubkey_coinbase( $Ko, $s_ctx, $amount, $spend ) ) ) { continue; }
				if ( ! Enote::verify_normal_janus( $anchor, $context, $spend, $pid,
					$enote['enote_ephemeral_pubkey'], false, $this->address_view_pubkey( $spend, $view_key, false ) ) ) { continue; }
				return array( '_spend_key' => $spend_hex, 'amount_atomic' => $amount, 'payment_id' => $pid,
					'enote_type' => Enote::TYPE_PAYMENT, 'commitment_present' => false, 'commitment_ok' => true,
					'janus_ok' => true, 'carrot' => true );
			}
			return null;
		}

		$commitment = self::need( $enote['amount_commitment'], 32 );
		$this->ed->decode_subgroup( $commitment );
		$spend = Enote::recover_spend_pubkey( $Ko, $s_ctx, $commitment );
		$spend_hex = bin2hex( $spend );
		if ( ! array_key_exists( $spend_hex, $targets ) ) { return null; }
		$is_subaddress = $targets[ $spend_hex ];

		$amount = Enote::decrypt_amount( self::need( $enote['amount_enc'], 8 ), $s_ctx, $Ko );
		if ( $typed ) {
			$type = Enote::TYPE_PAYMENT;
			$mask = Enote::amount_blinding_factor_from_typed_context( $s_ctx, $amount, $spend );
			if ( ! hash_equals( $commitment, Enote::amount_commitment( $amount, $mask ) ) ) { return null; }
		} else {
			$type = null;
			foreach ( array( Enote::TYPE_PAYMENT, Enote::TYPE_CHANGE ) as $candidate_type ) {
				$mask = Enote::amount_blinding_factor( $s_ctx, $amount, $spend, $candidate_type );
				if ( hash_equals( $commitment, Enote::amount_commitment( $amount, $mask ) ) ) {
					$type = $candidate_type;
					break;
				}
			}
			if ( null === $type ) { return null; }
		}

		$pid = null === $enote['payment_id_enc']
			? str_repeat( "\0", 8 )
			: Enote::decrypt_payment_id( self::need( $enote['payment_id_enc'], 8 ), $s_ctx, $Ko );
		$address_view = $this->address_view_pubkey( $spend, $view_key, $is_subaddress );
		$normal = Enote::verify_normal_janus( $anchor, $context, $spend, $pid,
			$enote['enote_ephemeral_pubkey'], $is_subaddress, $address_view );
		if ( ! $normal && ! hash_equals( $pid, str_repeat( "\0", 8 ) ) ) {
			$pid    = str_repeat( "\0", 8 );
			$normal = Enote::verify_normal_janus( $anchor, $context, $spend, $pid,
				$enote['enote_ephemeral_pubkey'], $is_subaddress, $address_view );
		}
		$special = ! $typed && ! $normal && hash_equals( $anchor, Enote::janus_anchor_special(
			$enote['enote_ephemeral_pubkey'], $context, $Ko, $view_key ) );
		if ( ! $normal && ! $special ) { return null; }

		return array(
			'_spend_key'         => $spend_hex,
			'amount_atomic'      => $amount,
			'payment_id'         => $pid,
			'enote_type'         => $type,
			'commitment_present' => true,
			'commitment_ok'      => true,
			'janus_ok'           => true,
			'janus_special'      => $special,
			'carrot'             => true,
		);
	}

	private function address_view_pubkey( $spend, $view_key, $is_subaddress ) {
		if ( $is_subaddress ) {
			$this->ed->decode_subgroup( $spend );
			return \xmrpay_ed_product( $view_key, $spend );
		}
		return \xmrpay_ed_product( $view_key );
	}

	private static function hex( $hex, $length ) {
		if ( ! is_string( $hex ) || 2 * $length !== strlen( $hex ) || ! ctype_xdigit( $hex ) ) {
			throw new \InvalidArgumentException( 'carrot scanner: malformed hex' );
		}
		return hex2bin( $hex );
	}

	private static function need( $bytes, $length ) {
		if ( ! is_string( $bytes ) || $length !== strlen( $bytes ) ) {
			throw new \InvalidArgumentException( 'carrot scanner: malformed byte string' );
		}
		return $bytes;
	}

	private static function scalar( $bytes ) {
		self::need( $bytes, 32 );
		if ( ! \xmrpay_valid_view_scalar( $bytes ) ) {
			throw new \InvalidArgumentException( 'carrot scanner: invalid view scalar' );
		}
		return $bytes;
	}
}
