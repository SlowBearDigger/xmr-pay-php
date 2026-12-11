<?php
// Adapted from Monero carrot_core/enote_utils.cpp at b13ab0cabadeb301b2ce5282b077945e9ab3a7ba.
// The typed context, untyped commitment mask and external anchor follow Monero b3b634b9.
// Copyright (c) 2024-2026 The Monero Project. See licenses/BSD-3-MONERO.txt.

namespace XmrPay\Carrot;

/**
 * CARROT enote derivations used by an external receiver scan.
 *
 * This is a direct decomposition of carrot_core/enote_utils.cpp. Byte strings are raw and
 * amounts are unsigned decimal strings so PHP never narrows Monero money through a float.
 */
class Enote {

	const TYPE_PAYMENT = 0;
	const TYPE_CHANGE  = 1;

	const DS_AMOUNT_BLINDING     = 'Carrot commitment mask';
	const DS_EXTENSION_G_COINBASE = 'Carrot coinbase extension G';
	const DS_EXTENSION_T_COINBASE = 'Carrot coinbase extension T';
	const DS_EXTENSION_G          = 'Carrot key extension G';
	const DS_EXTENSION_T          = 'Carrot key extension T';
	const DS_ANCHOR_MASK          = 'Carrot encryption mask anchor';
	const DS_AMOUNT_MASK          = 'Carrot encryption mask a';
	const DS_PAYMENT_ID_MASK      = 'Carrot encryption mask pid';
	const DS_JANUS_SPECIAL        = 'Carrot janus anchor special';
	const DS_EPHEMERAL_PRIVKEY    = 'Carrot sending key normal';
	const DS_VIEW_TAG             = 'Carrot view tag';
	const DS_CONTEXT_SECRET       = 'Carrot sender-receiver secret';

	/** input_context = "R" || first RingCT key image. */
	public static function input_context_ringct( $first_key_image ) {
		self::need( $first_key_image, 32, 'first key image' );
		return 'R' . $first_key_image;
	}

	/** input_context = "C" || IntToBytes256(block index). */
	public static function input_context_coinbase( $block_index ) {
		return 'C' . self::amount_bytes( (string) $block_index ) . str_repeat( "\0", 24 );
	}

	/** Beta omits the output type. The b3b634b9 transcript appends one byte. */
	public static function contextualized_secret( $shared_secret, $enote_ephemeral_pubkey, $input_context, $enote_type = null ) {
		self::need( $shared_secret, 32, 'sender-receiver secret' );
		self::need( $enote_ephemeral_pubkey, 32, 'ephemeral public key' );
		self::need( $input_context, 33, 'input context' );
		$fields = array( $enote_ephemeral_pubkey, $input_context );
		if ( null !== $enote_type ) {
			$fields[] = self::type_byte( $enote_type );
		}
		return Hash::bytes32( Hash::transcript( self::DS_CONTEXT_SECRET, $fields ), $shared_secret );
	}

	/** vt = H_3[s_sr](input_context, K_o). */
	public static function view_tag( $shared_secret, $input_context, $onetime_address ) {
		self::need( $shared_secret, 32, 'sender-receiver secret' );
		self::need( $input_context, 33, 'input context' );
		self::need( $onetime_address, 32, 'onetime address' );
		return Hash::bytes3( Hash::transcript( self::DS_VIEW_TAG,
			array( $input_context, $onetime_address ) ), $shared_secret );
	}

	/** K_o = K_s^j + k_g^o G + k_t^o T for a RingCT enote. */
	public static function onetime_address( $address_spend_pubkey, $context_secret, $amount_commitment ) {
		$ed = new Ed25519();
		$ed->decode_subgroup( self::need( $address_spend_pubkey, 32, 'address spend pubkey' ) );
		$ed->decode_subgroup( self::need( $amount_commitment, 32, 'amount commitment' ) );
		list( $g, $t ) = self::sender_extensions( $context_secret, $amount_commitment );
		return \xmrpay_ed_combine( $g, $t, hex2bin( Ed25519::T_HEX ), $address_spend_pubkey );
	}

	/** Coinbase uses plaintext amount and the main spend key in both extension transcripts. */
	public static function onetime_address_coinbase( $main_spend_pubkey, $context_secret, $amount ) {
		$ed = new Ed25519();
		$ed->decode_subgroup( self::need( $main_spend_pubkey, 32, 'main spend pubkey' ) );
		list( $g, $t ) = self::sender_extensions_coinbase( $context_secret, $amount, $main_spend_pubkey );
		return \xmrpay_ed_combine( $g, $t, hex2bin( Ed25519::T_HEX ), $main_spend_pubkey );
	}

	/** Strip the deterministic key extension and require the recovered address key to be safe. */
	public static function recover_spend_pubkey( $onetime_address, $context_secret, $amount_commitment ) {
		$ed = new Ed25519();
		$ed->decode_subgroup( self::need( $onetime_address, 32, 'onetime address' ) );
		$ed->decode_subgroup( self::need( $amount_commitment, 32, 'amount commitment' ) );
		list( $g, $t ) = self::sender_extensions( $context_secret, $amount_commitment );
		return self::strip_extension( $onetime_address, $g, $t );
	}

	public static function recover_spend_pubkey_coinbase( $onetime_address, $context_secret, $amount, $main_spend_pubkey ) {
		$ed = new Ed25519();
		$ed->decode_subgroup( self::need( $onetime_address, 32, 'onetime address' ) );
		$ed->decode_subgroup( self::need( $main_spend_pubkey, 32, 'main spend pubkey' ) );
		list( $g, $t ) = self::sender_extensions_coinbase( $context_secret, $amount, $main_spend_pubkey );
		return self::strip_extension( $onetime_address, $g, $t );
	}

	private static function strip_extension( $onetime_address, $g, $t ) {
		$key = \xmrpay_ed_combine( $g, $t, hex2bin( Ed25519::T_HEX ), $onetime_address, true );
		// The input and both generators are in the prime subgroup, so only identity is invalid.
		if ( hash_equals( "\x01" . str_repeat( "\0", 31 ), $key ) ) {
			throw new \InvalidArgumentException( 'ed25519: identity spend key' );
		}
		return $key;
	}

	/** k_a = H_n[s^ctx_sr](amount, K_s^j, enote_type). */
	public static function amount_blinding_factor( $context_secret, $amount, $address_spend_pubkey, $enote_type ) {
		self::need( $context_secret, 32, 'context secret' );
		self::need( $address_spend_pubkey, 32, 'address spend pubkey' );
		return Hash::scalar( Hash::transcript( self::DS_AMOUNT_BLINDING,
			array( self::amount_bytes( $amount ), $address_spend_pubkey, self::type_byte( $enote_type ) ) ), $context_secret );
	}

	private static function type_byte( $enote_type ) {
		if ( self::TYPE_PAYMENT !== $enote_type && self::TYPE_CHANGE !== $enote_type ) {
			throw new \InvalidArgumentException( 'carrot: unknown enote type' );
		}
		return chr( $enote_type );
	}

	/** b3b634b9 binds the output type in the context instead of the commitment mask. */
	public static function amount_blinding_factor_from_typed_context( $context_secret, $amount, $address_spend_pubkey ) {
		self::need( $context_secret, 32, 'context secret' );
		self::need( $address_spend_pubkey, 32, 'address spend pubkey' );
		return Hash::scalar( Hash::transcript( self::DS_AMOUNT_BLINDING,
			array( self::amount_bytes( $amount ), $address_spend_pubkey ) ), $context_secret );
	}

	/** b3b634b9 uses the raw shared secret for the external anchor. */
	public static function external_anchor_mask( $shared_secret, $input_context, $onetime_address ) {
		self::need( $shared_secret, 32, 'sender-receiver secret' );
		self::need( $input_context, 33, 'input context' );
		self::need( $onetime_address, 32, 'onetime address' );
		return Hash::bytes16( Hash::transcript( self::DS_ANCHOR_MASK,
			array( $input_context, $onetime_address ) ), $shared_secret );
	}

	/** C_a = k_a G + amount H. */
	public static function amount_commitment( $amount, $amount_blinding_factor ) {
		self::need( $amount_blinding_factor, 32, 'amount blinding factor' );
		// The original public API also accepts a 32-digit ASCII decimal mask.
		// Canonical binary scalars always have a high byte below ASCII '0'.
		if ( ord( $amount_blinding_factor[31] ) >= 48 && ctype_digit( $amount_blinding_factor ) ) {
			$value = gmp_init( $amount_blinding_factor, 10 );
			$amount_blinding_factor = str_pad( gmp_export( $value, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 32, "\0" );
		}
		return \xmrpay_ed_combine( $amount_blinding_factor, self::amount_bytes( $amount ) . str_repeat( "\0", 24 ),
			hex2bin( Ed25519::H_HEX ) );
	}

	public static function anchor_encryption_mask( $context_secret, $onetime_address ) {
		return self::mask( self::DS_ANCHOR_MASK, 16, $context_secret, $onetime_address );
	}

	public static function amount_encryption_mask( $context_secret, $onetime_address ) {
		return self::mask( self::DS_AMOUNT_MASK, 8, $context_secret, $onetime_address );
	}

	public static function payment_id_encryption_mask( $context_secret, $onetime_address ) {
		return self::mask( self::DS_PAYMENT_ID_MASK, 8, $context_secret, $onetime_address );
	}

	public static function decrypt_amount( $encrypted_amount, $context_secret, $onetime_address ) {
		self::need( $encrypted_amount, 8, 'encrypted amount' );
		return self::amount_from_bytes( $encrypted_amount ^ self::amount_encryption_mask( $context_secret, $onetime_address ) );
	}

	public static function decrypt_anchor( $encrypted_anchor, $context_secret, $onetime_address ) {
		self::need( $encrypted_anchor, 16, 'encrypted anchor' );
		return $encrypted_anchor ^ self::anchor_encryption_mask( $context_secret, $onetime_address );
	}

	public static function decrypt_payment_id( $encrypted_payment_id, $context_secret, $onetime_address ) {
		self::need( $encrypted_payment_id, 8, 'encrypted payment id' );
		return $encrypted_payment_id ^ self::payment_id_encryption_mask( $context_secret, $onetime_address );
	}

	/** anchor_sp = H_16[k_v](D_e, input_context, K_o). */
	public static function janus_anchor_special( $enote_ephemeral_pubkey, $input_context, $onetime_address, $view_key ) {
		self::need( $enote_ephemeral_pubkey, 32, 'ephemeral public key' );
		self::need( $input_context, 33, 'input context' );
		self::need( $onetime_address, 32, 'onetime address' );
		self::need( $view_key, 32, 'view key' );
		return Hash::bytes16( Hash::transcript( self::DS_JANUS_SPECIAL,
			array( $enote_ephemeral_pubkey, $input_context, $onetime_address ) ), $view_key );
	}

	/** Recompute D_e from the decrypted anchor, recovered destination and payment id. */
	public static function verify_normal_janus( $anchor, $input_context, $address_spend_pubkey,
		$payment_id, $enote_ephemeral_pubkey, $is_subaddress, $address_view_pubkey ) {
		self::need( $anchor, 16, 'janus anchor' );
		self::need( $input_context, 33, 'input context' );
		self::need( $address_spend_pubkey, 32, 'address spend pubkey' );
		self::need( $address_view_pubkey, 32, 'address view pubkey' );
		self::need( $payment_id, 8, 'payment id' );
		self::need( $enote_ephemeral_pubkey, 32, 'ephemeral public key' );

		$d_e = Hash::scalar( Hash::transcript( self::DS_EPHEMERAL_PRIVKEY,
			array( $anchor, $input_context, $address_spend_pubkey, $address_view_pubkey, $payment_id ) ) );
		if ( $is_subaddress ) {
			$ed = new Ed25519();
			$ed->decode_subgroup( $address_spend_pubkey );
			$D = \xmrpay_ed_product( $d_e, $address_spend_pubkey, true );
		} else {
			$D = X25519::scalarmult_base( $d_e );
		}
		return hash_equals( $enote_ephemeral_pubkey, $D );
	}

	/** Unsigned uint64 decimal to eight little-endian bytes. */
	public static function amount_bytes( $amount ) {
		if ( ! is_int( $amount ) && ! ( is_string( $amount ) && preg_match( '/^[0-9]+$/D', $amount ) ) ) {
			throw new \InvalidArgumentException( 'carrot: amount must be an unsigned decimal integer' );
		}
		$n   = gmp_init( (string) $amount, 10 );
		$max = gmp_sub( gmp_pow( 2, 64 ), 1 );
		if ( gmp_cmp( $n, 0 ) < 0 || gmp_cmp( $n, $max ) > 0 ) {
			throw new \InvalidArgumentException( 'carrot: amount exceeds uint64' );
		}
		return str_pad( gmp_export( $n, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 8, "\0" );
	}

	public static function amount_from_bytes( $bytes ) {
		self::need( $bytes, 8, 'amount' );
		return gmp_strval( gmp_import( $bytes, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ) );
	}

	private static function sender_extensions( $context_secret, $amount_commitment ) {
		self::need( $context_secret, 32, 'context secret' );
		self::need( $amount_commitment, 32, 'amount commitment' );
		return array(
			Hash::scalar( Hash::transcript( self::DS_EXTENSION_G, array( $amount_commitment ) ), $context_secret ),
			Hash::scalar( Hash::transcript( self::DS_EXTENSION_T, array( $amount_commitment ) ), $context_secret ),
		);
	}

	private static function sender_extensions_coinbase( $context_secret, $amount, $main_spend_pubkey ) {
		self::need( $context_secret, 32, 'context secret' );
		self::need( $main_spend_pubkey, 32, 'main spend pubkey' );
		$args = array( self::amount_bytes( $amount ), $main_spend_pubkey );
		return array(
			Hash::scalar( Hash::transcript( self::DS_EXTENSION_G_COINBASE, $args ), $context_secret ),
			Hash::scalar( Hash::transcript( self::DS_EXTENSION_T_COINBASE, $args ), $context_secret ),
		);
	}

	private static function mask( $domain, $length, $context_secret, $onetime_address ) {
		self::need( $context_secret, 32, 'context secret' );
		self::need( $onetime_address, 32, 'onetime address' );
		$transcript = Hash::transcript( $domain, array( $onetime_address ) );
		if ( 8 === $length ) { return Hash::bytes8( $transcript, $context_secret ); }
		return Hash::bytes16( $transcript, $context_secret );
	}

	private static function need( $bytes, $length, $name ) {
		if ( ! is_string( $bytes ) || $length !== strlen( $bytes ) ) {
			throw new \InvalidArgumentException( 'carrot: ' . $name . ' must be ' . $length . ' bytes' );
		}
		return $bytes;
	}
}
