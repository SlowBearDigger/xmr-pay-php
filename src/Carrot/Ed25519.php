<?php

namespace XmrPay\Carrot;

use MoneroIntegrations\MoneroPhp\ed25519 as VendoredEd25519;

require_once __DIR__ . '/Ed25519Fast.php';

/**
 * The Ed25519 operations CARROT needs, backed by extended-coordinate arithmetic.
 *
 * Two things are added, and both matter for money:
 *
 *   1. CANONICAL decoding. The vendored decodepoint() reads y from bits 0..254 without ever
 *      checking y < q, so the 19 non-canonical encodings above q decode happily to a valid
 *      point. Two different byte strings mapping to one point is a dedup hazard for anything
 *      keyed on the encoding — including the burning-bug guard, which keys on the one-time
 *      output key.
 *   2. SUBGROUP validation. The vendored isoncurve() only checks the curve equation. Ed25519
 *      has a cofactor of 8, so being on the curve does not mean being in the prime-order
 *      subgroup, and CARROT's acceptance rules require rejecting small-order and torsioned
 *      points before an enote is credited.
 *
 * Public points remain array( x, y ) affine pairs, so callers do not depend on the backend's
 * projective representation; byte strings are RAW, not hex. Extended points exist only for
 * the duration of an operation and are converted once at the API boundary.
 */
class Ed25519 {

	/** q = 2^255 - 19, the field prime. */
	const Q = '57896044618658097711785492504343953926634992332820282019728792003956564819949';
	/** l = 2^252 + 27742317777372353535851937790883648493, the prime subgroup order. */
	const L = '7237005577332262213973186563042994240857116359379907606001950938285454250989';

	/**
	 * FCMP++ generator T = unbiased_hash_to_ec(keccak("Monero Generator T")).
	 * Copied from monero src/crypto/generators.cpp line 72. It is a fixed constant, so
	 * nothing has to run hash-to-point at scan time.
	 */
	const T_HEX = 'dc42e1d3307b2d4b3b02729abe577e231d79478141cb5b310ca9fa6e127616a3';

	/** Monero's second generator H, for amount commitments. Same file, line 68. */
	const H_HEX = '8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94';

	private $fast;

	/**
	 * The optional argument remains accepted for source compatibility with the reference
	 * backend constructor. Arithmetic always uses the fast backend; the vendored class stays
	 * available independently for differential tests.
	 */
	public function __construct( ?VendoredEd25519 $ed = null ) {
		$this->fast = new Ed25519Fast();
	}

	/**
	 * Decode a 32-byte compressed point, rejecting anything a strict verifier must reject:
	 * a wrong length, a non-canonical y (y >= q), or a point off the curve.
	 * Returns the affine point; throws otherwise. Never returns a half-validated point.
	 */
	public function decode( $bytes ) {
		if ( 32 !== strlen( $bytes ) ) {
			throw new \InvalidArgumentException( 'ed25519: point must be 32 bytes' );
		}
		return $this->from_extended( $this->fast->decode_canonical( $bytes ) );
	}

	/** Decode and additionally require membership of the prime-order subgroup. */
	public function decode_subgroup( $bytes ) {
		return $this->from_extended( $this->fast->decode_subgroup( $bytes ) );
	}

	/** Compressed 32-byte encoding. */
	public function encode( $P ) {
		return $this->fast->encode( $this->to_extended( $P ) );
	}

	public function encode_hex( $P ) {
		return bin2hex( $this->encode( $P ) );
	}

	/** The identity, ( 0, 1 ). */
	public function identity() {
		return array( gmp_init( 0 ), gmp_init( 1 ) );
	}

	public function is_identity( $P ) {
		return 0 === gmp_cmp( $P[0], 0 ) && 0 === gmp_cmp( $P[1], 1 );
	}

	/**
	 * Order 1, 2, 4 or 8 — the cofactor subgroup. Such a point carries no information and
	 * must never be accepted as a key. Cheap: three doublings.
	 */
	public function is_small_order( $P ) {
		return $this->fast->is_small_order( $this->to_extended( $P ) );
	}

	/**
	 * Is the point in the prime-order subgroup, i.e. l·P == identity?
	 *
	 * This is a full scalar multiplication and therefore the single most expensive check in
	 * the scan path. It is still required: a point can be on the curve, not small-order, and
	 * still carry a torsion component. Do not "optimize" it away without replacing it with
	 * something that proves the same thing.
	 */
	public function is_torsion_free( $P ) {
		return $this->fast->is_torsion_free( $this->to_extended( $P ) );
	}

	public function add( $P, $Q ) {
		return $this->from_extended( $this->fast->add( $this->to_extended( $P ), $this->to_extended( $Q ) ) );
	}

	/** -P is ( -x, y ) on a twisted Edwards curve. */
	public function negate( $P ) {
		$q = gmp_init( self::Q, 10 );
		return array( gmp_mod( gmp_sub( $q, $P[0] ), $q ), $P[1] );
	}

	/** P - Q, needed for K_s^j = K_o - (k_g^o·G + k_t^o·T). */
	public function sub( $P, $Q ) {
		return $this->from_extended( $this->fast->sub( $this->to_extended( $P ), $this->to_extended( $Q ) ) );
	}

	/** k·P for an arbitrary base. $k is a GMP int or decimal string. */
	public function mul( $P, $k ) {
		return $this->from_extended( $this->fast->scalar_mult( $this->to_extended( $P ), self::scalar_magnitude( $k ) ) );
	}

	/** k·G against the standard base point. */
	public function mul_base( $k ) {
		return $this->from_extended( $this->fast->scalar_mult_base( self::scalar_magnitude( $k ) ) );
	}

	/**
	 * k1·G + k2·T — the onetime-address key extension, using one Straus doubling stream.
	 */
	public function double_mul_base_t( $k1, $k2 ) {
		return $this->from_extended( $this->fast->double_scalar_mult_base_t( self::scalar_magnitude( $k1 ), self::scalar_magnitude( $k2 ) ) );
	}

	/** k1·G + k2·H — the amount commitment, using one Straus doubling stream. */
	public function double_mul_base_h( $k1, $k2 ) {
		return $this->from_extended( $this->fast->double_scalar_mult_base_h( self::scalar_magnitude( $k1 ), self::scalar_magnitude( $k2 ) ) );
	}

	public function generator_t() {
		static $T = null;
		if ( null === $T ) { $T = $this->decode( hex2bin( self::T_HEX ) ); }
		return $T;
	}

	public function generator_h() {
		static $H = null;
		if ( null === $H ) { $H = $this->decode( hex2bin( self::H_HEX ) ); }
		return $H;
	}

	/** Affine inputs are normalized so the extended formulas receive field elements. */
	private function to_extended( $P ) {
		$q = gmp_init( self::Q, 10 );
		$x = gmp_mod( $P[0], $q );
		$y = gmp_mod( $P[1], $q );
		return array( $x, $y, gmp_init( 1 ), gmp_mod( gmp_mul( $x, $y ), $q ) );
	}

	/** Convert once on return so projective coordinates never become caller-visible state. */
	private function from_extended( $P ) {
		$q = gmp_init( self::Q, 10 );
		$z_inv = gmp_invert( $P[2], $q );
		if ( false === $z_inv ) {
			throw new \InvalidArgumentException( 'ed25519: invalid projective point' );
		}
		return array(
			gmp_mod( gmp_mul( $P[0], $z_inv ), $q ),
			gmp_mod( gmp_mul( $P[1], $z_inv ), $q ),
		);
	}

	/** A 32-byte little-endian scalar as a GMP int. Accepts GMP ints and decimal strings too. */
	public static function scalar( $k ) {
		if ( is_string( $k ) && 32 === strlen( $k ) && ! ctype_digit( $k ) ) {
			return gmp_import( $k, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN );
		}
		return ( $k instanceof \GMP ) ? $k : gmp_init( (string) $k, 10 );
	}

	/** Preserve the vendored recursion's observable treatment of negative multipliers. */
	private static function scalar_magnitude( $k ) {
		$scalar = self::scalar( $k );
		return gmp_cmp( $scalar, 0 ) < 0 ? gmp_neg( $scalar ) : $scalar;
	}

	/** A GMP scalar back to 32 little-endian bytes. */
	public static function scalar_bytes( $k ) {
		return str_pad( gmp_export( self::scalar( $k ), 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN ), 32, "\0" );
	}
}
