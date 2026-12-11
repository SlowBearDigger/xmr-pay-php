<?php

namespace XmrPay;

use MoneroIntegrations\MoneroPhp\Cryptonote;

/** Use Monero primitives for the scanner while preserving the vendored PHP API. */
class ReceiverCryptonote extends Cryptonote {

	public function sc_reduce( $input ) {
		// The original classic decoder consumes the first 256 bits.
		$bytes = hex2bin( substr( $input, 0, 64 ) );
		return bin2hex( \xmrpay_reduce_wide( str_pad( $bytes, 64, "\0" ) ) );
	}

	/** Normalize the historical decoder's public Edwards encodings before native decoding. */
	public static function classic_point( $hex ) {
		$encoded = hex2bin( $hex );
		if ( strlen( $encoded ) !== 32 ) {
			throw new \InvalidArgumentException( 'Expected a 32-byte classic point' );
		}
		$sign = ord( $encoded[31] ) & 128;
		$encoded[31] = chr( ord( $encoded[31] ) & 127 );
		$prime = gmp_init( Carrot\Ed25519::Q );
		$y = gmp_mod( gmp_import( $encoded, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), $prime );
		$encoded = str_pad( gmp_export( $y, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 32, "\0" );
		// Both encodings of x = 0 represent the same classic point.
		if ( gmp_cmp( $y, 1 ) !== 0 && gmp_cmp( $y, gmp_sub( $prime, 1 ) ) !== 0 ) {
			$encoded[31] = chr( ord( $encoded[31] ) | $sign );
		}
		return $encoded;
	}

	public function pk_from_sk( $privKey ) {
		return bin2hex( \xmrpay_ed_product( hex2bin( $this->sc_reduce( $privKey ) ) ) );
	}

	public function gen_key_derivation( $public, $private ) {
		return bin2hex( \xmrpay_classic_derivation( hex2bin( $private ), self::classic_point( $public ) ) );
	}

	public function derive_public_key( $der, $index, $pub ) {
		$scalar = $this->derivation_to_scalar( $der, $index );
		return bin2hex( \xmrpay_ed_offset( hex2bin( $scalar ), self::classic_point( $pub ) ) );
	}

	public function generate_subaddress_spend_public_key( $spend_public_key, $subaddr_secret_key ) {
		return bin2hex( \xmrpay_ed_offset( hex2bin( $subaddr_secret_key ), self::classic_point( $spend_public_key ) ) );
	}

	public function generate_subaddr_view_public_key( $subaddr_spend_public_key, $view_secret_key ) {
		return bin2hex( \xmrpay_ed_product( hex2bin( $this->sc_reduce( $view_secret_key ) ), self::classic_point( $subaddr_spend_public_key ) ) );
	}
}
