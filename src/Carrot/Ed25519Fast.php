<?php

namespace XmrPay\Carrot;

/**
 * Variable-time Ed25519 arithmetic in extended Edwards coordinates.
 *
 * PHP and GMP cannot promise constant-time execution. Some scalars derive from the
 * private view key or shared secrets; variable-time arithmetic is a confidentiality
 * limitation. Extended coordinates avoid the inversions in the vendored affine code.
 */
class Ed25519Fast {

	const P_DEC = '57896044618658097711785492504343953926634992332820282019728792003956564819949';
	const L_DEC = '7237005577332262213973186563042994240857116359379907606001950938285454250989';
	const G_HEX = '5866666666666666666666666666666666666666666666666666666666666666';
	const H_HEX = '8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94';
	const T_HEX = 'dc42e1d3307b2d4b3b02729abe577e231d79478141cb5b310ca9fa6e127616a3';

	private static $p;
	private static $l;
	private static $d;
	private static $two_d;
	private static $sqrt_m1;
	private static $sqrt_exponent;
	private static $base_point;
	private static $generator_h;
	private static $generator_t;
	private static $base_table;
	private static $h_table;
	private static $t_table;

	public function __construct() {
		if ( ! extension_loaded( 'gmp' ) ) {
			throw new \RuntimeException( 'Ed25519Fast requires the GMP extension' );
		}
		self::init_constants();
	}

	private static function init_constants() {
		if ( null !== self::$p ) {
			return;
		}

		self::$p = gmp_init( self::P_DEC, 10 );
		self::$l = gmp_init( self::L_DEC, 10 );
		self::$d = gmp_init( '37095705934669439343138083508754565189542113879843219016388785533085940283555', 10 );
		self::$two_d = gmp_mod( gmp_mul( 2, self::$d ), self::$p );
		self::$sqrt_m1 = gmp_init( '19681161376707505956807079304988542015446066515923890162744021073123829784752', 10 );
		self::$sqrt_exponent = gmp_div_q( gmp_add( self::$p, 3 ), 8 );
	}

	/** Decode a canonical compressed point without imposing subgroup policy. */
	public function decode_canonical( $bytes ) {
		if ( 32 !== strlen( $bytes ) ) {
			throw new \InvalidArgumentException( 'ed25519: point must be 32 bytes' );
		}

		$sign = ord( $bytes[31] ) >> 7;
		$encoded_y = $bytes;
		$encoded_y[31] = chr( ord( $encoded_y[31] ) & 0x7f );
		$y = gmp_import( $encoded_y, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN );
		if ( false === $y || gmp_cmp( $y, self::$p ) >= 0 ) {
			throw new \InvalidArgumentException( 'ed25519: non-canonical point encoding (y >= q)' );
		}

		$y2 = self::mul_field( $y, $y );
		$u = self::sub_field( $y2, gmp_init( 1 ) );
		$v = self::add_field( self::mul_field( self::$d, $y2 ), gmp_init( 1 ) );
		$v_inv = gmp_invert( $v, self::$p );
		if ( false === $v_inv ) {
			throw new \InvalidArgumentException( 'ed25519: point is not on curve' );
		}
		$x2 = self::mul_field( $u, $v_inv );
		$x = gmp_powm( $x2, self::$sqrt_exponent, self::$p );

		if ( 0 !== gmp_cmp( self::mul_field( $x, $x ), $x2 ) ) {
			$x = self::mul_field( $x, self::$sqrt_m1 );
		}
		if ( 0 !== gmp_cmp( self::mul_field( $x, $x ), $x2 ) ) {
			throw new \InvalidArgumentException( 'ed25519: point is not on curve' );
		}

		$x_is_odd = gmp_testbit( $x, 0 ) ? 1 : 0;
		if ( $x_is_odd !== $sign ) {
			// The sign bit has no second representative when x is zero.
			if ( 0 === gmp_cmp( $x, 0 ) ) {
				throw new \InvalidArgumentException( 'ed25519: non-canonical point encoding' );
			}
			$x = gmp_sub( self::$p, $x );
		}

		return array( $x, $y, gmp_init( 1 ), self::mul_field( $x, $y ) );
	}

	/** Decode with the policy required at a CARROT input boundary. */
	public function decode_subgroup( $bytes ) {
		$point = $this->decode_canonical( $bytes );
		if ( $this->is_small_order( $point ) ) {
			throw new \InvalidArgumentException( 'ed25519: small-order point' );
		}
		if ( ! $this->is_torsion_free( $point ) ) {
			throw new \InvalidArgumentException( 'ed25519: point has torsion' );
		}
		return $point;
	}

	/** Encode an extended point as canonical Ed25519 bytes. */
	public function encode( $point ) {
		$this->assert_point_shape( $point );
		$z_inv = gmp_invert( $point[2], self::$p );
		if ( false === $z_inv ) {
			throw new \InvalidArgumentException( 'ed25519: invalid projective point' );
		}
		$x = self::mul_field( $point[0], $z_inv );
		$y = self::mul_field( $point[1], $z_inv );
		$bytes = gmp_export( $y, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN );
		$bytes = false === $bytes ? '' : $bytes;
		$bytes = str_pad( $bytes, 32, "\0", STR_PAD_RIGHT );
		if ( gmp_testbit( $x, 0 ) ) {
			$bytes[31] = chr( ord( $bytes[31] ) | 0x80 );
		}
		return $bytes;
	}

	public function identity() {
		return array( gmp_init( 0 ), gmp_init( 1 ), gmp_init( 1 ), gmp_init( 0 ) );
	}

	public function generator_base() {
		if ( null === self::$base_point ) {
			self::$base_point = $this->decode_canonical( self::hex_bytes( self::G_HEX ) );
		}
		return self::$base_point;
	}

	public function generator_t() {
		if ( null === self::$generator_t ) {
			self::$generator_t = $this->decode_canonical( self::hex_bytes( self::T_HEX ) );
		}
		return self::$generator_t;
	}

	public function generator_h() {
		if ( null === self::$generator_h ) {
			self::$generator_h = $this->decode_canonical( self::hex_bytes( self::H_HEX ) );
		}
		return self::$generator_h;
	}

	/** Complete a = -1 addition formula; no field inversion is required. */
	public function add( $p, $q ) {
		$this->assert_point_shape( $p );
		$this->assert_point_shape( $q );

		$a = self::mul_field( self::sub_field( $p[1], $p[0] ), self::sub_field( $q[1], $q[0] ) );
		$b = self::mul_field( self::add_field( $p[1], $p[0] ), self::add_field( $q[1], $q[0] ) );
		$c = self::mul_field( self::mul_field( $p[3], $q[3] ), self::$two_d );
		$z_product = self::mul_field( $p[2], $q[2] );
		$d = self::add_field( $z_product, $z_product );
		$e = self::sub_field( $b, $a );
		$f = self::sub_field( $d, $c );
		$g = self::add_field( $d, $c );
		$h = self::add_field( $b, $a );

		return array(
			self::mul_field( $e, $f ),
			self::mul_field( $g, $h ),
			self::mul_field( $f, $g ),
			self::mul_field( $e, $h ),
		);
	}

	/** Double without field inversion. */
	public function double( $p ) {
		$this->assert_point_shape( $p );
		$a = self::mul_field( $p[0], $p[0] );
		$b = self::mul_field( $p[1], $p[1] );
		$z2 = self::mul_field( $p[2], $p[2] );
		$c = self::add_field( $z2, $z2 );
		$d = self::neg_field( $a );
		$xy = self::add_field( $p[0], $p[1] );
		$e = self::sub_field( self::sub_field( self::mul_field( $xy, $xy ), $a ), $b );
		$g = self::add_field( $d, $b );
		$f = self::sub_field( $g, $c );
		$h = self::sub_field( $d, $b );

		return array(
			self::mul_field( $e, $f ),
			self::mul_field( $g, $h ),
			self::mul_field( $f, $g ),
			self::mul_field( $e, $h ),
		);
	}

	public function negate( $point ) {
		$this->assert_point_shape( $point );
		return array( self::neg_field( $point[0] ), $point[1], $point[2], self::neg_field( $point[3] ) );
	}

	public function sub( $p, $q ) {
		return $this->add( $p, $this->negate( $q ) );
	}

	public function is_identity( $point ) {
		$this->assert_point_shape( $point );
		return 0 === gmp_cmp( $point[0], 0 ) && 0 === gmp_cmp( $point[1], $point[2] );
	}

	public function is_small_order( $point ) {
		$point = $this->double( $point );
		$point = $this->double( $point );
		$point = $this->double( $point );
		return $this->is_identity( $point );
	}

	public function is_torsion_free( $point ) {
		return $this->is_identity( $this->scalar_mult( $point, self::$l ) );
	}

	/** Width-5 wNAF for a base supplied at runtime. */
	public function scalar_mult( $point, $scalar ) {
		$k = self::scalar_value( $scalar );
		if ( 0 === gmp_cmp( $k, 0 ) ) {
			return $this->identity();
		}

		$table = $this->odd_multiples( $point, 5 );
		return $this->scalar_mult_with_table( $k, $table, 5 );
	}

	/** Width-6 wNAF with a process-local table for G. */
	public function scalar_mult_base( $scalar ) {
		$k = self::scalar_value( $scalar );
		if ( null === self::$base_table ) {
			self::$base_table = $this->odd_multiples( $this->generator_base(), 6 );
		}
		return $this->scalar_mult_with_table( $k, self::$base_table, 6 );
	}

	/** Width-6 wNAF with a process-local table for T. */
	public function scalar_mult_t( $scalar ) {
		$k = self::scalar_value( $scalar );
		if ( null === self::$t_table ) {
			self::$t_table = $this->odd_multiples( $this->generator_t(), 6 );
		}
		return $this->scalar_mult_with_table( $k, self::$t_table, 6 );
	}

	/** k_g·G + k_t·T with one shared doubling stream. */
	public function double_scalar_mult_base_t( $k_g, $k_t ) {
		$scalar_g = self::scalar_value( $k_g );
		$scalar_t = self::scalar_value( $k_t );
		if ( null === self::$base_table ) {
			self::$base_table = $this->odd_multiples( $this->generator_base(), 6 );
		}
		if ( null === self::$t_table ) {
			self::$t_table = $this->odd_multiples( $this->generator_t(), 6 );
		}

		return $this->double_scalar_mult_with_tables( $scalar_g, self::$base_table, $scalar_t, self::$t_table, 6 );
	}

	/** k_g·G + k_h·H for amount commitments. */
	public function double_scalar_mult_base_h( $k_g, $k_h ) {
		$scalar_g = self::scalar_value( $k_g );
		$scalar_h = self::scalar_value( $k_h );
		if ( null === self::$base_table ) {
			self::$base_table = $this->odd_multiples( $this->generator_base(), 6 );
		}
		if ( null === self::$h_table ) {
			self::$h_table = $this->odd_multiples( $this->generator_h(), 6 );
		}
		return $this->double_scalar_mult_with_tables( $scalar_g, self::$base_table, $scalar_h, self::$h_table, 6 );
	}

	private function double_scalar_mult_with_tables( $scalar_a, $table_a, $scalar_b, $table_b, $width ) {
		$digits_a = self::wnaf( $scalar_a, $width );
		$digits_b = self::wnaf( $scalar_b, $width );
		$count_a = count( $digits_a );
		$count_b = count( $digits_b );
		$top = max( $count_a, $count_b ) - 1;
		$result = $this->identity();
		for ( $i = $top; $i >= 0; --$i ) {
			$result = $this->double( $result );
			if ( $i < $count_a && 0 !== $digits_a[ $i ] ) {
				$result = $this->add_signed_table_point( $result, $table_a, $digits_a[ $i ] );
			}
			if ( $i < $count_b && 0 !== $digits_b[ $i ] ) {
				$result = $this->add_signed_table_point( $result, $table_b, $digits_b[ $i ] );
			}
		}
		return $result;
	}

	private function scalar_mult_with_table( $scalar, $table, $width ) {
		if ( 0 === gmp_cmp( $scalar, 0 ) ) {
			return $this->identity();
		}
		$digits = self::wnaf( $scalar, $width );
		$result = $this->identity();
		for ( $i = count( $digits ) - 1; $i >= 0; --$i ) {
			$result = $this->double( $result );
			if ( 0 !== $digits[ $i ] ) {
				$result = $this->add_signed_table_point( $result, $table, $digits[ $i ] );
			}
		}
		return $result;
	}

	private function add_signed_table_point( $accumulator, $table, $digit ) {
		if ( $digit > 0 ) {
			return $this->add( $accumulator, $table[ intdiv( $digit - 1, 2 ) ] );
		}
		return $this->add( $accumulator, $this->negate( $table[ intdiv( -$digit - 1, 2 ) ] ) );
	}

	private function odd_multiples( $point, $width ) {
		$count = 1 << ( $width - 2 );
		$table = array( $point );
		$twice = $this->double( $point );
		for ( $i = 1; $i < $count; ++$i ) {
			$table[] = $this->add( $table[ $i - 1 ], $twice );
		}
		return $table;
	}

	private static function wnaf( $scalar, $width ) {
		$digits = array();
		$mask = ( 1 << $width ) - 1;
		$half = 1 << ( $width - 1 );
		$radix = 1 << $width;
		$n = $scalar;
		while ( gmp_cmp( $n, 0 ) > 0 ) {
			$digit = 0;
			if ( gmp_testbit( $n, 0 ) ) {
				$digit = gmp_intval( gmp_and( $n, $mask ) );
				if ( $digit >= $half ) {
					$digit -= $radix;
				}
				$n = $digit > 0 ? gmp_sub( $n, $digit ) : gmp_add( $n, -$digit );
			}
			$digits[] = $digit;
			$n = gmp_div_q( $n, 2 );
		}
		return $digits;
	}

	private static function scalar_value( $scalar ) {
		if ( $scalar instanceof \GMP ) {
			$value = $scalar;
		} elseif ( is_string( $scalar ) && 32 === strlen( $scalar ) ) {
			$value = gmp_import( $scalar, 1, GMP_LSW_FIRST | GMP_LITTLE_ENDIAN );
		} elseif ( is_int( $scalar ) || ( is_string( $scalar ) && ctype_digit( $scalar ) ) ) {
			$value = gmp_init( (string) $scalar, 10 );
		} else {
			throw new \InvalidArgumentException( 'ed25519: scalar must be a non-negative integer or 32 little-endian bytes' );
		}
		if ( false === $value || gmp_cmp( $value, 0 ) < 0 ) {
			throw new \InvalidArgumentException( 'ed25519: scalar must be non-negative' );
		}
		return $value;
	}

	private static function add_field( $a, $b ) {
		$result = gmp_add( $a, $b );
		return gmp_cmp( $result, self::$p ) >= 0 ? gmp_sub( $result, self::$p ) : $result;
	}

	private static function sub_field( $a, $b ) {
		$result = gmp_sub( $a, $b );
		return gmp_cmp( $result, 0 ) < 0 ? gmp_add( $result, self::$p ) : $result;
	}

	private static function neg_field( $a ) {
		return 0 === gmp_cmp( $a, 0 ) ? gmp_init( 0 ) : gmp_sub( self::$p, $a );
	}

	private static function mul_field( $a, $b ) {
		return gmp_mod( gmp_mul( $a, $b ), self::$p );
	}

	private function assert_point_shape( $point ) {
		if ( 4 !== count( $point ) ) {
			throw new \InvalidArgumentException( 'ed25519: expected an extended point' );
		}
	}

	private static function hex_bytes( $hex ) {
		$bytes = hex2bin( $hex );
		if ( false === $bytes ) {
			throw new \RuntimeException( 'ed25519: invalid built-in hexadecimal constant' );
		}
		return $bytes;
	}
}
