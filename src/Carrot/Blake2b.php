<?php
// Adapted from Monero src/crypto/blake2b.c at b13ab0cabadeb301b2ce5282b077945e9ab3a7ba.
// Copyright (c) 2018-2019 tevador. Original Argon2 credits and applicable notices:
// licenses/BLAKE2B-UPSTREAM-NOTICES.txt.

namespace XmrPay\Carrot;

/**
 * BLAKE2b with a full parameter block — the hash CARROT derives everything from.
 *
 * ext-sodium cannot stand in for this, for three independent reasons:
 *   1. sodium_crypto_generichash exposes no `personal`, and CARROT sets personal="Monero";
 *   2. it refuses digests under SODIUM_CRYPTO_GENERICHASH_BYTES_MIN (16), while CARROT needs
 *      3 bytes (view tag) and 8 bytes (amount/pid masks);
 *   3. a 3-byte digest is NOT the first 3 bytes of a 32-byte one — the length goes into the
 *      parameter block and changes the IV, so truncating gives a different value.
 * Hence a port of Monero's src/crypto/blake2b.c. Differential-tested against that C code.
 *
 * PHP has no unsigned 64-bit int and `$a + $b` overflows to float, losing the low bits. So
 * 64-bit words live in native ints as two's complement and every add is done in two 32-bit
 * halves (see add64). Shifts and XOR are already exact on the two's complement pattern; only
 * the right shift needs masking, because PHP's `>>` propagates the sign bit.
 *
 * Requires a 64-bit PHP build (PHP_INT_SIZE === 8), which every supported host is.
 */
class Blake2b {

	const BLOCKBYTES = 128;
	const OUTBYTES   = 64;

	/** Fractional parts of sqrt of the first 8 primes — the BLAKE2b IV. */
	private static $iv_hex = array(
		'6a09e667f3bcc908', 'bb67ae8584caa73b', '3c6ef372fe94f82b', 'a54ff53a5f1d36f1',
		'510e527fade682d1', '9b05688c2b3e6c1f', '1f83d9abfb41bd6b', '5be0cd19137e2179',
	);

	/** Message-word permutation, 12 rounds × 16. */
	private static $sigma = array(
		array(  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 ),
		array( 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 ),
		array( 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 ),
		array(  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 ),
		array(  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 ),
		array(  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 ),
		array( 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 ),
		array( 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 ),
		array(  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 ),
		array( 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 ),
		array(  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 ),
		array( 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 ),
	);

	/**
	 * Monero's blake2b_monero(): personal="Monero", key either absent or exactly 32 bytes.
	 * $data/$key are RAW BYTES, not hex. Returns raw bytes of length $outlen (1..64).
	 */
	public static function monero( $data, $outlen, $key = '' ) {
		if ( '' !== $key && 32 !== strlen( $key ) ) {
			throw new \InvalidArgumentException( 'carrot blake2b: key must be absent or 32 bytes' );
		}
		return self::hash( $data, $outlen, $key, 'Monero' );
	}

	/**
	 * General BLAKE2b. $personal and $salt are zero-padded to 16 bytes (empty = all zeros,
	 * which is what the published BLAKE2b test vectors use — that is how the core here gets
	 * validated independently of anything Monero-specific).
	 */
	public static function hash( $data, $outlen, $key = '', $personal = '', $salt = '' ) {
		$outlen = (int) $outlen;
		if ( $outlen < 1 || $outlen > self::OUTBYTES ) {
			throw new \InvalidArgumentException( 'carrot blake2b: outlen must be 1..64' );
		}
		if ( strlen( $key ) > self::OUTBYTES ) {
			throw new \InvalidArgumentException( 'carrot blake2b: key too long' );
		}
		if ( strlen( $personal ) > 16 || strlen( $salt ) > 16 ) {
			throw new \InvalidArgumentException( 'carrot blake2b: salt/personal max 16 bytes' );
		}
		if ( 8 !== PHP_INT_SIZE ) {
			throw new \RuntimeException( 'carrot blake2b: needs a 64-bit PHP build' );
		}

		$h = self::init( $outlen, strlen( $key ), $personal, $salt );

		// a key is fed as one full 128-byte zero-padded block ahead of the message, exactly as
		// blake2b_monero does — it is NOT the same as prepending the raw key bytes.
		$msg = ( '' !== $key ? str_pad( $key, self::BLOCKBYTES, "\0" ) : '' ) . $data;

		// the final block is always held back so it can be compressed with the last-block flag,
		// even when the message is empty (then it is one all-zero block with counter 0).
		$len   = strlen( $msg );
		$full  = $len > 0 ? intdiv( $len - 1, self::BLOCKBYTES ) : 0;   // blocks before the last
		$t     = 0;
		for ( $i = 0; $i < $full; $i++ ) {
			$t += self::BLOCKBYTES;
			self::compress( $h, substr( $msg, $i * self::BLOCKBYTES, self::BLOCKBYTES ), $t, false );
		}
		$rest = substr( $msg, $full * self::BLOCKBYTES );
		$t   += strlen( $rest );                                        // padding is not counted
		self::compress( $h, str_pad( $rest, self::BLOCKBYTES, "\0" ), $t, true );

		$out = '';
		foreach ( $h as $word ) { $out .= pack( 'P', $word ); }         // little-endian
		return substr( $out, 0, $outlen );
	}

	/** IV XOR the 64-byte parameter block. Only the first 64 bytes of the block matter here. */
	private static function init( $outlen, $keylen, $personal, $salt ) {
		$param = pack( 'CCCC', $outlen, $keylen, 1, 1 )   // digest_length, key_length, fanout, depth
			. pack( 'V', 0 )                              // leaf_length
			. pack( 'P', 0 )                              // node_offset
			. pack( 'CC', 0, 0 )                          // node_depth, inner_length
			. str_repeat( "\0", 14 )                      // reserved
			. str_pad( $salt, 16, "\0" )
			. str_pad( $personal, 16, "\0" );
		$words = unpack( 'P8', $param );
		$h     = array();
		foreach ( self::iv() as $i => $iv ) { $h[] = $iv ^ $words[ $i + 1 ]; }
		return $h;
	}

	private static function iv() {
		static $iv = null;
		if ( null === $iv ) {
			// the constants exceed PHP_INT_MAX, so a hex literal would be parsed as a float.
			// unpack() lands them on the right two's complement int instead.
			$iv = array();
			foreach ( self::$iv_hex as $hex ) { $u = unpack( 'J', hex2bin( $hex ) ); $iv[] = $u[1]; }
		}
		return $iv;
	}

	/** The F compression function. $block is exactly 128 bytes; $t is the byte counter. */
	private static function compress( &$h, $block, $t, $last ) {
		$m = array_values( unpack( 'P16', $block ) );
		$v = $h;
		foreach ( self::iv() as $iv ) { $v[] = $iv; }

		$v[12] ^= $t;               // low half of the 128-bit counter; the high half stays 0
		if ( $last ) { $v[14] = ~$v[14]; }

		for ( $r = 0; $r < 12; $r++ ) {
			$s = self::$sigma[ $r ];
			self::g( $v, 0, 4,  8, 12, $m[ $s[0] ],  $m[ $s[1] ] );
			self::g( $v, 1, 5,  9, 13, $m[ $s[2] ],  $m[ $s[3] ] );
			self::g( $v, 2, 6, 10, 14, $m[ $s[4] ],  $m[ $s[5] ] );
			self::g( $v, 3, 7, 11, 15, $m[ $s[6] ],  $m[ $s[7] ] );
			self::g( $v, 0, 5, 10, 15, $m[ $s[8] ],  $m[ $s[9] ] );
			self::g( $v, 1, 6, 11, 12, $m[ $s[10] ], $m[ $s[11] ] );
			self::g( $v, 2, 7,  8, 13, $m[ $s[12] ], $m[ $s[13] ] );
			self::g( $v, 3, 4,  9, 14, $m[ $s[14] ], $m[ $s[15] ] );
		}

		for ( $i = 0; $i < 8; $i++ ) { $h[ $i ] ^= $v[ $i ] ^ $v[ $i + 8 ]; }
	}

	private static function g( &$v, $a, $b, $c, $d, $x, $y ) {
		$v[ $a ] = self::add64( self::add64( $v[ $a ], $v[ $b ] ), $x );
		$v[ $d ] = self::rotr64( $v[ $d ] ^ $v[ $a ], 32 );
		$v[ $c ] = self::add64( $v[ $c ], $v[ $d ] );
		$v[ $b ] = self::rotr64( $v[ $b ] ^ $v[ $c ], 24 );
		$v[ $a ] = self::add64( self::add64( $v[ $a ], $v[ $b ] ), $y );
		$v[ $d ] = self::rotr64( $v[ $d ] ^ $v[ $a ], 16 );
		$v[ $c ] = self::add64( $v[ $c ], $v[ $d ] );
		$v[ $b ] = self::rotr64( $v[ $b ] ^ $v[ $c ], 63 );
	}

	/** ($a + $b) mod 2^64, in halves so the intermediate never leaves the int range. */
	private static function add64( $a, $b ) {
		$lo = ( $a & 0xffffffff ) + ( $b & 0xffffffff );
		$hi = ( ( $a >> 32 ) & 0xffffffff ) + ( ( $b >> 32 ) & 0xffffffff ) + ( ( $lo >> 32 ) & 0xffffffff );
		return ( $hi << 32 ) | ( $lo & 0xffffffff );
	}

	/** Rotate right, 1 <= $n <= 63. The mask turns PHP's arithmetic >> into a logical one. */
	private static function rotr64( $x, $n ) {
		return ( ( $x >> $n ) & ( PHP_INT_MAX >> ( $n - 1 ) ) ) | ( $x << ( 64 - $n ) );
	}
}
