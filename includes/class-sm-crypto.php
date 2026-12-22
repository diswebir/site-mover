<?php
/**
 * Authenticated AES-256-GCM Backup Encryption & Deterministic PII Anonymizer (v7.0.0).
 *
 * @package SiteMover
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SM_Crypto {

	const CIPHER        = 'aes-256-gcm';
	const PBKDF2_ITERS  = 100000;
	const MAGIC_HEADER  = 'SME1:';

	/**
	 * Check whether OpenSSL AES-256-GCM encryption is available in this PHP runtime.
	 */
	public static function is_available() {
		return function_exists( 'openssl_encrypt' )
			&& function_exists( 'openssl_decrypt' )
			&& function_exists( 'openssl_get_cipher_methods' )
			&& in_array( self::CIPHER, array_map( 'strtolower', openssl_get_cipher_methods() ), true );
	}

	/**
	 * Encrypt a UTF-8 plaintext string using AES-256-GCM with PBKDF2-HMAC-SHA256 derived key.
	 *
	 * @param string $plaintext  Raw JSON or text payload.
	 * @param string $passphrase User passphrase (minimum 8 chars).
	 * @return string|false Encoded envelope string starting with MAGIC_HEADER, or false on failure.
	 */
	public static function encrypt_string( $plaintext, $passphrase ) {
		$passphrase = (string) $passphrase;
		if ( ! self::is_available() || strlen( $passphrase ) < 8 ) {
			return false;
		}
		try {
			$salt = random_bytes( 16 );
			$iv   = random_bytes( 12 );
		} catch ( Throwable $e ) {
			return false;
		}
		$key = hash_pbkdf2( 'sha256', $passphrase, $salt, self::PBKDF2_ITERS, 32, true );
		$tag = '';
		$ct  = openssl_encrypt( (string) $plaintext, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, self::MAGIC_HEADER );
		if ( false === $ct || '' === $tag ) {
			return false;
		}
		return self::MAGIC_HEADER . base64_encode( $salt . $iv . $tag . $ct );
	}

	/**
	 * Decrypt a SME1 envelope produced by encrypt_string().
	 *
	 * @param string $envelope   Encrypted string.
	 * @param string $passphrase User passphrase.
	 * @return string|false Decrypted plaintext or false on wrong passphrase / tampering.
	 */
	public static function decrypt_string( $envelope, $passphrase ) {
		if ( ! self::is_available() || ! self::is_encrypted_payload( $envelope ) ) {
			return false;
		}
		$raw = base64_decode( substr( (string) $envelope, strlen( self::MAGIC_HEADER ) ), true );
		if ( false === $raw || strlen( $raw ) < 44 ) {
			return false;
		}
		$salt = substr( $raw, 0, 16 );
		$iv   = substr( $raw, 16, 12 );
		$tag  = substr( $raw, 28, 16 );
		$ct   = substr( $raw, 44 );
		$key  = hash_pbkdf2( 'sha256', (string) $passphrase, $salt, self::PBKDF2_ITERS, 32, true );
		$pt   = openssl_decrypt( $ct, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, self::MAGIC_HEADER );
		return false === $pt ? false : $pt;
	}

	/**
	 * Detect whether a string is a Site Mover encrypted payload.
	 */
	public static function is_encrypted_payload( $payload ) {
		return is_string( $payload ) && strpos( $payload, self::MAGIC_HEADER ) === 0;
	}

	/**
	 * Compute a non-reversible passphrase verification token stored in manifest.json.
	 */
	public static function create_passphrase_verifier( $passphrase ) {
		try {
			$salt = bin2hex( random_bytes( 16 ) );
		} catch ( Throwable $e ) {
			$salt = hash( 'sha256', uniqid( 'sm_salt_', true ) );
		}
		$hash = hash_pbkdf2( 'sha256', (string) $passphrase, $salt, self::PBKDF2_ITERS, 32 );
		return array(
			'algo' => 'pbkdf2-sha256',
			'salt' => $salt,
			'hash' => $hash,
		);
	}

	/**
	 * Verify a passphrase against a manifest verifier block.
	 */
	public static function verify_passphrase( $passphrase, $verifier ) {
		if ( ! is_array( $verifier ) || empty( $verifier['salt'] ) || empty( $verifier['hash'] ) ) {
			return false;
		}
		$calc = hash_pbkdf2( 'sha256', (string) $passphrase, (string) $verifier['salt'], self::PBKDF2_ITERS, 32 );
		return hash_equals( strtolower( (string) $verifier['hash'] ), strtolower( $calc ) );
	}

	/**
	 * Deterministic fake identity generator so anonymized users & their orders stay relationally linked.
	 */
	public static function deterministic_token( $seed ) {
		return substr( hash( 'sha256', 'sm_anon_v7|' . (string) $seed ), 0, 10 );
	}

	public static function anonymize_email( $email, $seed = '' ) {
		$key = '' !== trim( (string) $email ) ? strtolower( trim( (string) $email ) ) : (string) $seed;
		if ( '' === $key ) {
			return '';
		}
		return 'user_' . self::deterministic_token( $key ) . '@anonymized.local';
	}

	public static function anonymize_mobile( $phone, $seed = '' ) {
		$norm = SM_Security::normalize_mobile( (string) $phone );
		$key  = '' !== $norm ? $norm : (string) $seed;
		if ( '' === $key ) {
			return '';
		}
		$num = abs( crc32( 'sm_phone_' . $key ) ) % 90000000;
		return '090' . str_pad( (string) $num, 8, '0', STR_PAD_LEFT );
	}

	public static function anonymize_user_record( $u ) {
		if ( ! is_array( $u ) ) {
			return $u;
		}
		$seed      = ! empty( $u['old_id'] ) ? 'uid_' . (int) $u['old_id'] : ( isset( $u['user_email'] ) ? (string) $u['user_email'] : 'u' );
		$anon_mail = self::anonymize_email( isset( $u['user_email'] ) ? $u['user_email'] : '', $seed );
		$anon_mob  = ! empty( $u['mobile'] ) ? self::anonymize_mobile( $u['mobile'], $seed ) : '';
		$tok       = self::deterministic_token( $seed );

		$u['user_login']   = 'anon_' . $tok;
		$u['user_email']   = $anon_mail;
		$u['mobile']       = $anon_mob;
		$u['user_pass']    = ''; // Never transfer real customer password hashes to anonymized staging sites
		$u['display_name'] = 'کاربر آزمایشی ' . substr( $tok, 0, 6 );
		$u['first_name']   = 'کاربر';
		$u['last_name']    = substr( $tok, 0, 6 );

		if ( ! empty( $u['meta'] ) && is_array( $u['meta'] ) ) {
			$u['meta']['first_name'] = 'کاربر';
			$u['meta']['last_name']  = substr( $tok, 0, 6 );
			$u['meta']['nickname']   = 'anon_' . $tok;
			foreach ( array( 'billing_first_name', 'shipping_first_name' ) as $k ) {
				if ( isset( $u['meta'][ $k ] ) ) {
					$u['meta'][ $k ] = 'کاربر';
				}
			}
			foreach ( array( 'billing_last_name', 'shipping_last_name' ) as $k ) {
				if ( isset( $u['meta'][ $k ] ) ) {
					$u['meta'][ $k ] = substr( $tok, 0, 6 );
				}
			}
			foreach ( array( 'billing_email' ) as $k ) {
				if ( isset( $u['meta'][ $k ] ) ) {
					$u['meta'][ $k ] = $anon_mail;
				}
			}
			foreach ( array( 'billing_phone', 'shipping_phone', 'digits_phone', 'digits_phone_no', 'mobile' ) as $k ) {
				if ( isset( $u['meta'][ $k ] ) && '' !== (string) $u['meta'][ $k ] ) {
					$u['meta'][ $k ] = '' !== $anon_mob ? $anon_mob : self::anonymize_mobile( $u['meta'][ $k ], $seed );
				}
			}
			foreach ( array( 'billing_address_1', 'billing_address_2', 'shipping_address_1', 'shipping_address_2', 'billing_company', 'shipping_company' ) as $k ) {
				if ( isset( $u['meta'][ $k ] ) && '' !== (string) $u['meta'][ $k ] ) {
					$u['meta'][ $k ] = 'آدرس آزمایشی ' . substr( $tok, 0, 4 );
				}
			}
			foreach ( array( 'billing_postcode', 'shipping_postcode' ) as $k ) {
				if ( isset( $u['meta'][ $k ] ) && '' !== (string) $u['meta'][ $k ] ) {
					$u['meta'][ $k ] = '1111111111';
				}
			}
		}
		return $u;
	}

	public static function anonymize_order_record( $ord ) {
		if ( ! is_array( $ord ) ) {
			return $ord;
		}
		$seed      = ! empty( $ord['customer_id'] ) ? 'uid_' . (int) $ord['customer_id'] : ( ! empty( $ord['customer_email'] ) ? (string) $ord['customer_email'] : 'ord_' . (int) ( isset( $ord['old_id'] ) ? $ord['old_id'] : 0 ) );
		$tok       = self::deterministic_token( $seed );
		$anon_mail = self::anonymize_email( isset( $ord['customer_email'] ) ? $ord['customer_email'] : '', $seed );
		$anon_mob  = ! empty( $ord['customer_mobile'] ) ? self::anonymize_mobile( $ord['customer_mobile'], $seed ) : '';

		$ord['customer_email']      = $anon_mail;
		$ord['customer_mobile']     = $anon_mob;
		$ord['customer_ip']         = '192.0.2.1';
		$ord['customer_user_agent'] = 'SiteMover-Anonymized/7.0';

		foreach ( array( 'billing', 'shipping' ) as $addr_key ) {
			if ( ! empty( $ord[ $addr_key ] ) && is_array( $ord[ $addr_key ] ) ) {
				$ord[ $addr_key ]['first_name'] = 'کاربر';
				$ord[ $addr_key ]['last_name']  = substr( $tok, 0, 6 );
				if ( ! empty( $ord[ $addr_key ]['company'] ) ) {
					$ord[ $addr_key ]['company'] = 'شرکت آزمایشی';
				}
				if ( ! empty( $ord[ $addr_key ]['address_1'] ) ) {
					$ord[ $addr_key ]['address_1'] = 'آدرس آزمایشی ' . substr( $tok, 0, 4 );
				}
				if ( ! empty( $ord[ $addr_key ]['address_2'] ) ) {
					$ord[ $addr_key ]['address_2'] = '';
				}
				if ( ! empty( $ord[ $addr_key ]['postcode'] ) ) {
					$ord[ $addr_key ]['postcode'] = '1111111111';
				}
				if ( isset( $ord[ $addr_key ]['email'] ) && '' !== (string) $ord[ $addr_key ]['email'] ) {
					$ord[ $addr_key ]['email'] = $anon_mail;
				}
				if ( isset( $ord[ $addr_key ]['phone'] ) && '' !== (string) $ord[ $addr_key ]['phone'] ) {
					$ord[ $addr_key ]['phone'] = '' !== $anon_mob ? $anon_mob : self::anonymize_mobile( $ord[ $addr_key ]['phone'], $seed );
				}
			}
		}
		return $ord;
	}

	public static function anonymize_comment_record( $c ) {
		if ( ! is_array( $c ) ) {
			return $c;
		}
		$seed = ! empty( $c['user_old_id'] ) ? 'uid_' . (int) $c['user_old_id'] : ( isset( $c['comment_author_email'] ) ? (string) $c['comment_author_email'] : 'c_' . (int) ( isset( $c['old_id'] ) ? $c['old_id'] : 0 ) );
		$tok  = self::deterministic_token( $seed );
		$c['comment_author']       = 'کاربر ' . substr( $tok, 0, 6 );
		$c['comment_author_email'] = self::anonymize_email( isset( $c['comment_author_email'] ) ? $c['comment_author_email'] : '', $seed );
		if ( isset( $c['comment_author_url'] ) ) {
			$c['comment_author_url'] = '';
		}
		return $c;
	}
}
