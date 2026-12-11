<?php

namespace XmrPay\Carrot;

/** Strict conversion of daemon `as_json` transactions into CARROT enotes. */
class Transaction {

	/**
	 * Parse transaction-wide data once, preserving output indices for the scanner.
	 * Throws on ambiguous or truncated data so callers can report an unreadable CARROT tx.
	 */
	public static function parse( $tx ) {
		if ( ! is_array( $tx ) ) { throw new \InvalidArgumentException( 'carrot tx: expected an array' ); }
		$vout = isset( $tx['vout'] ) && is_array( $tx['vout'] ) ? $tx['vout'] : array();
		$nout = count( $vout );
		if ( 0 === $nout || $nout > 256 ) { throw new \InvalidArgumentException( 'carrot tx: invalid output count' ); }

		list( $coinbase, $input_context, $first_input ) = self::input_context( $tx );
		$extra = self::parse_extra( isset( $tx['extra'] ) ? $tx['extra'] : array() );

		if ( null !== $extra['main'] ) {
			$pubkeys = array( $extra['main'] );
			$shared  = true;
		} else {
			$pubkeys = $extra['additional'];
			$shared  = false;
		}
		if ( $coinbase ) {
			if ( count( $pubkeys ) !== $nout ) { throw new \InvalidArgumentException( 'carrot tx: coinbase needs one D_e per output' ); }
		} elseif ( ( $shared && 1 !== count( $pubkeys ) ) || ( ! $shared && count( $pubkeys ) !== $nout ) ) {
			throw new \InvalidArgumentException( 'carrot tx: D_e count does not match outputs' );
		}

		$ecdh  = isset( $tx['rct_signatures']['ecdhInfo'] ) && is_array( $tx['rct_signatures']['ecdhInfo'] )
			? $tx['rct_signatures']['ecdhInfo'] : array();
		$outpk = isset( $tx['rct_signatures']['outPk'] ) && is_array( $tx['rct_signatures']['outPk'] )
			? $tx['rct_signatures']['outPk'] : array();
		if ( ! $coinbase && ( count( $ecdh ) !== $nout || count( $outpk ) !== $nout ) ) {
			throw new \InvalidArgumentException( 'carrot tx: RingCT arrays do not match outputs' );
		}

		$enotes = array();
		foreach ( $vout as $i => $output ) {
			if ( isset( $output['target']['carrot_v1'] ) && count( $output['target'] ) !== 1 ) {
				throw new \InvalidArgumentException( 'carrot tx: ambiguous output target' );
			}
			$c = isset( $output['target']['carrot_v1'] ) && is_array( $output['target']['carrot_v1'] )
				? $output['target']['carrot_v1'] : null;
			if ( null === $c ) { continue; }
			$D_e = $shared ? $pubkeys[0] : $pubkeys[ $i ];
			$enote = array(
				'output_index'          => $i,
				'onetime_address'        => self::hex( isset( $c['key'] ) ? $c['key'] : '', 32, 'K_o' ),
				'anchor_enc'             => self::hex( isset( $c['encrypted_janus_anchor'] ) ? $c['encrypted_janus_anchor'] : '', 16, 'anchor_enc' ),
				'view_tag'               => self::hex( isset( $c['view_tag'] ) ? $c['view_tag'] : '', 3, 'view tag' ),
				'enote_ephemeral_pubkey' => $D_e,
				'input_context'          => $input_context,
				'payment_id_enc'         => $extra['payment_id_enc'],
				'coinbase'               => $coinbase,
			);
			if ( $coinbase ) {
				$enote['amount'] = isset( $output['amount'] ) ? (string) $output['amount'] : '';
				Enote::amount_bytes( $enote['amount'] );
			} else {
				$amount_field = isset( $ecdh[ $i ]['amount'] ) ? $ecdh[ $i ]['amount'] : '';
				$enote['amount_enc']        = self::hex( $amount_field, 8, 'encrypted amount' );
				$enote['amount_commitment'] = self::outpk( $outpk[ $i ] );
			}
			$enotes[] = $enote;
		}
		if ( ! $enotes ) { throw new \InvalidArgumentException( 'carrot tx: no carrot_v1 outputs' ); }

		return array(
			'coinbase'       => $coinbase,
			'input_context'  => $input_context,
			'first_input'    => $first_input,
			'payment_id_enc' => $extra['payment_id_enc'],
			'enotes'         => $enotes,
		);
	}

	private static function input_context( $tx ) {
		$vin = isset( $tx['vin'] ) && is_array( $tx['vin'] ) ? $tx['vin'] : array();
		if ( ! isset( $vin[0] ) || ! is_array( $vin[0] ) ) { throw new \InvalidArgumentException( 'carrot tx: missing first input' ); }
		if ( isset( $vin[0]['gen']['height'] ) ) {
			$height = $vin[0]['gen']['height'];
			return array( true, Enote::input_context_coinbase( $height ), null );
		}
		if ( isset( $vin[0]['key']['k_image'] ) ) {
			$key_image = self::hex( $vin[0]['key']['k_image'], 32, 'first key image' );
			return array( false, Enote::input_context_ringct( $key_image ), $key_image );
		}
		throw new \InvalidArgumentException( 'carrot tx: unsupported first input' );
	}

	private static function parse_extra( $bytes ) {
		if ( ! is_array( $bytes ) ) { throw new \InvalidArgumentException( 'carrot tx: extra must be byte array' ); }
		$b = array_values( $bytes ); $n = count( $b ); $pos = 0;
		$main = null; $additional = array(); $payment_id = null;
		while ( $pos < $n ) {
			$tag = self::byte( $b[ $pos++ ] );
			if ( 0 === $tag ) {
				while ( $pos < $n ) { if ( 0 !== self::byte( $b[ $pos++ ] ) ) { throw new \InvalidArgumentException( 'carrot tx: non-zero data after padding' ); } }
				break;
			}
			if ( 1 === $tag ) {
				$value = self::take( $b, $pos, 32 );
				if ( null === $main ) { $main = $value; }
				continue;
			}
			if ( 2 === $tag ) {
				$length = self::varint( $b, $pos );
				$nonce  = self::take( $b, $pos, $length );
				if ( null === $payment_id && 9 === $length && "\x01" === $nonce[0] ) { $payment_id = substr( $nonce, 1 ); }
				continue;
			}
			if ( 4 === $tag ) {
				$count = self::varint( $b, $pos );
				$keys  = array();
				for ( $i = 0; $i < $count; $i++ ) { $keys[] = self::take( $b, $pos, 32 ); }
				if ( ! $additional ) { $additional = $keys; }
				continue;
			}
			// Merge-mining and Minergate fields are length-prefixed strings. They are irrelevant
			// to scanning, but consuming them correctly prevents a later byte being misread as D_e.
			if ( 3 === $tag || 0xde === $tag ) {
				self::take( $b, $pos, self::varint( $b, $pos ) );
				continue;
			}
			throw new \InvalidArgumentException( 'carrot tx: unsupported tx_extra tag' );
		}
		if ( null === $main && ! $additional ) { throw new \InvalidArgumentException( 'carrot tx: missing D_e' ); }
		return array( 'main' => $main, 'additional' => $additional, 'payment_id_enc' => $payment_id );
	}

	private static function outpk( $value ) {
		if ( is_array( $value ) && isset( $value['mask'] ) ) { $value = $value['mask']; }
		return self::hex( $value, 32, 'amount commitment' );
	}

	private static function hex( $hex, $length, $name ) {
		if ( ! is_string( $hex ) || 2 * $length !== strlen( $hex ) || ! ctype_xdigit( $hex ) ) {
			throw new \InvalidArgumentException( 'carrot tx: invalid ' . $name );
		}
		$bytes = hex2bin( $hex );
		if ( false === $bytes ) { throw new \InvalidArgumentException( 'carrot tx: invalid ' . $name ); }
		return $bytes;
	}

	private static function byte( $value ) {
		if ( ! is_int( $value ) || $value < 0 || $value > 255 ) { throw new \InvalidArgumentException( 'carrot tx: invalid byte' ); }
		return $value;
	}

	private static function take( $bytes, &$pos, $length ) {
		$n = count( $bytes );
		if ( ! is_int( $length ) || $length < 0 || $pos + $length > $n ) { throw new \InvalidArgumentException( 'carrot tx: truncated tx_extra' ); }
		$out = '';
		for ( $i = 0; $i < $length; $i++ ) { $out .= chr( self::byte( $bytes[ $pos++ ] ) ); }
		return $out;
	}

	private static function varint( $bytes, &$pos ) {
		$value = 0; $shift = 0; $start = $pos; $n = count( $bytes );
		while ( $pos < $n && $shift <= 28 ) {
			$byte   = self::byte( $bytes[ $pos++ ] );
			$value |= ( $byte & 0x7f ) << $shift;
			if ( 0 === ( $byte & 0x80 ) ) {
				if ( $pos - $start > 1 && 0 === ( $byte & 0x7f ) ) { throw new \InvalidArgumentException( 'carrot tx: non-canonical varint' ); }
				return $value;
			}
			$shift += 7;
		}
		throw new \InvalidArgumentException( 'carrot tx: invalid varint' );
	}
}
