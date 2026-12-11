<?php

namespace XmrPay\Carrot;

/** Byte interface to beta mx25519 and the public coordinate maps in RFC 7748 section 4.1. */
class X25519 {

	const P = '57896044618658097711785492504343953926634992332820282019728792003956564819949';
	const A24 = 121666;
	const BASE_U = 9;

	public static function scalarmult( $scalar, $u_bytes ) {
		if ( strlen( $scalar ) !== 32 || strlen( $u_bytes ) !== 32 ) {
			throw new \InvalidArgumentException( 'x25519: scalar and point must be 32 bytes each' );
		}
		return \xmrpay_montgomery_multiply( $scalar, $u_bytes );
	}

	public static function scalarmult_base( $scalar ) {
		if ( strlen( $scalar ) !== 32 ) {
			throw new \InvalidArgumentException( 'x25519: scalar must be 32 bytes' );
		}
		return \xmrpay_montgomery_multiply( $scalar );
	}

	/** Compatibility helper. The native multiplier prepares its own scalar. */
	public static function clamp( $scalar ) {
		$value = gmp_import( $scalar, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN );
		gmp_clrbit( $value, 255 );
		return $value;
	}

	/** Encode a public field element after the RFC 7748 coordinate map. */
	private static function quotient( $numerator, $denominator ) {
		$prime = gmp_init( self::P );
		$inverse = gmp_powm( $denominator, gmp_sub( $prime, 2 ), $prime );
		$field = gmp_mod( gmp_mul( $numerator, $inverse ), $prime );
		return str_pad( gmp_export( $field, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 32, "\0" );
	}

	public static function from_ed25519_y( $y ) {
		if ( gmp_sign( $y ) < 0 || gmp_cmp( $y, self::P ) >= 0 ) {
			throw new \InvalidArgumentException( 'x25519: non-canonical Ed25519 y coordinate' );
		}
		// Monero encodes a zero denominator as zero, including the identity.
		return self::quotient( gmp_add( 1, $y ), gmp_sub( 1, $y ) );
	}

	public static function validate_public( $u_bytes, Ed25519 $ed ) {
		if ( strlen( $u_bytes ) !== 32 ) {
			throw new \InvalidArgumentException( 'x25519: public point must be 32 bytes' );
		}
		$coordinate = gmp_import( $u_bytes, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN );
		if ( gmp_cmp( $coordinate, self::P ) >= 0 ) {
			throw new \InvalidArgumentException( 'x25519: non-canonical u coordinate' );
		}
		$denominator = gmp_add( $coordinate, 1 );
		if ( gmp_cmp( $denominator, self::P ) === 0 ) {
			throw new \InvalidArgumentException( 'x25519: u = -1 has no Edwards image' );
		}
		$ed->decode_subgroup( self::quotient( gmp_sub( $coordinate, 1 ), $denominator ) );
		return true;
	}
}
