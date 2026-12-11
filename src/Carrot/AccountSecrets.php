<?php
// Adapted from Monero carrot_core/account_secrets.cpp and config.h at
// b13ab0cabadeb301b2ce5282b077945e9ab3a7ba. See licenses/BSD-3-MONERO.txt.

namespace XmrPay\Carrot;

/**
 * The CARROT key hierarchy, hash side only. Ports src/carrot_core/account_secrets.cpp.
 *
 * A merchant gateway does NOT need these to detect a payment — for that the legacy view key
 * and address are enough, which is the whole point of CARROT's backwards compatibility. They
 * are here because they are the only part of the hierarchy that can be checked against
 * monero-project's own convergence vectors without any curve arithmetic, which makes them the
 * cheapest end-to-end proof that the hash layer under everything else is correct.
 *
 * The steps that need the curve (K_ps = k_ps·T, K_s = k_gi·G + k_ps·T) are deliberately absent
 * until the Ed25519 work lands.
 *
 * Domain separators are copied from src/carrot_core/config.h — never retyped from carrot.md,
 * which is out of date with the implementation.
 */
class AccountSecrets {

	const DS_PROVE_SPEND_KEY          = 'Carrot prove-spend key';
	const DS_VIEW_BALANCE_SECRET      = 'Carrot view-balance secret';
	const DS_GENERATE_IMAGE_PREIMAGE  = 'Carrot generate-image preimage secret';
	const DS_GENERATE_IMAGE_KEY       = 'Carrot generate-image key';
	const DS_INCOMING_VIEW_KEY        = 'Carrot incoming view key';
	const DS_GENERATE_ADDRESS_SECRET  = 'Carrot generate-address secret';

	/** k_ps = H_n[s_m]() */
	public static function prove_spend_key( $s_master ) {
		return Hash::scalar( Hash::transcript( self::DS_PROVE_SPEND_KEY ), $s_master );
	}

	/** s_vb = H_32[s_m]() */
	public static function view_balance_secret( $s_master ) {
		return Hash::bytes32( Hash::transcript( self::DS_VIEW_BALANCE_SECRET ), $s_master );
	}

	/** s_gp = H_32[s_vb]() — note the C comment says H_n, the code calls derive_bytes_32. */
	public static function generate_image_preimage( $s_view_balance ) {
		return Hash::bytes32( Hash::transcript( self::DS_GENERATE_IMAGE_PREIMAGE ), $s_view_balance );
	}

	/** k_gi = H_n[s_gp](K_ps) */
	public static function generate_image_key( $s_generate_image_preimage, $partial_spend_pubkey ) {
		return Hash::scalar( Hash::transcript( self::DS_GENERATE_IMAGE_KEY, array( $partial_spend_pubkey ) ), $s_generate_image_preimage );
	}

	/** k_v = H_n[s_vb]() — the incoming view key. */
	public static function view_incoming_key( $s_view_balance ) {
		return Hash::scalar( Hash::transcript( self::DS_INCOMING_VIEW_KEY ), $s_view_balance );
	}

	/** s_ga = H_32[s_vb]() — lets an address-generator tier mint addresses with no view key. */
	public static function generate_address_secret( $s_view_balance ) {
		return Hash::bytes32( Hash::transcript( self::DS_GENERATE_ADDRESS_SECRET ), $s_view_balance );
	}
}
