<?php
// Adapted from Monero carrot_core/hash_functions.cpp and transcript_fixed.h at
// b13ab0cabadeb301b2ce5282b077945e9ab3a7ba. See licenses/BSD-3-MONERO.txt.

namespace XmrPay\Carrot;

/**
 * CARROT's derivation layer: the H_x[k](transcript) family and the fixed transcript encoding
 * everything is hashed under. Ports src/carrot_core/hash_functions.cpp and transcript_fixed.h.
 *
 * All byte arguments and return values are RAW BYTES, not hex — hex only shows up at the
 * edges, where the tx JSON is parsed.
 */
class Hash {

	/** Ed25519 group order l = 2^252 + 27742317777372353535851937790883648493. */
	const L = '7237005577332262213973186563042994240857116359379907606001950938285454250989';

	/**
	 * FixedTranscript: a single length byte, the domain separator, then the arguments
	 * concatenated. Unsigned ints go in little-endian; signed ints are not allowed.
	 *
	 * The length prefix is what makes two different domain separators impossible to confuse,
	 * so callers must never hand-roll the concatenation.
	 *
	 * $args entries are raw byte strings, or array( 'u32' | 'u64' | 'u8', $value ) for ints.
	 */
	public static function transcript( $domain_sep, $args = array() ) {
		$ds = (string) $domain_sep;
		if ( strlen( $ds ) > 255 ) {
			throw new \InvalidArgumentException( 'carrot transcript: domain separator too long' );
		}
		$out = chr( strlen( $ds ) ) . $ds;
		foreach ( $args as $arg ) {
			if ( is_array( $arg ) ) {
				list( $type, $value ) = $arg;
				if ( 'u8' === $type )       { $out .= chr( $value & 0xff ); }
				elseif ( 'u32' === $type )  { $out .= pack( 'V', $value ); }
				elseif ( 'u64' === $type )  { $out .= pack( 'P', $value ); }
				else { throw new \InvalidArgumentException( 'carrot transcript: unknown arg type ' . $type ); }
				continue;
			}
			$out .= (string) $arg;
		}
		return $out;
	}

	/** H_3(x) — the 3-byte view tag. */
	public static function bytes3( $data, $key = '' )  { return Blake2b::monero( $data, 3, $key ); }
	/** H_8(x) — amount and payment-id encryption masks. */
	public static function bytes8( $data, $key = '' )  { return Blake2b::monero( $data, 8, $key ); }
	/** H_16(x) — janus anchor and its mask. */
	public static function bytes16( $data, $key = '' ) { return Blake2b::monero( $data, 16, $key ); }
	/** H_32(x) — secrets that are byte strings, not scalars. */
	public static function bytes32( $data, $key = '' ) { return Blake2b::monero( $data, 32, $key ); }
	/** H_64(x). */
	public static function bytes64( $data, $key = '' ) { return Blake2b::monero( $data, 64, $key ); }

	/**
	 * H_n(x) — a group scalar. Hashes WIDE (64 bytes) and reduces mod l, so the result is
	 * uniform over the group; hashing straight to 32 bytes and reducing would be biased.
	 */
	public static function scalar( $data, $key = '' ) {
		return self::sc_reduce_wide( Blake2b::monero( $data, 64, $key ) );
	}

	/** 64 little-endian bytes → mod l → 32 little-endian bytes. C's sc_reduce(). */
	public static function sc_reduce_wide( $wide ) {
		if ( 64 !== strlen( $wide ) ) {
			throw new \InvalidArgumentException( 'carrot sc_reduce: needs 64 bytes' );
		}
		return \xmrpay_reduce_wide( $wide );
	}
}
