#include "types.h"

#include "openssl/bn.h"
#include "openssl/ec.h"
#include "openssl/hmac.h"
#include "openssl/obj_mac.h"
#include "openssl/ripemd.h"
#include "openssl/sha.h"

#include "secp256k1.h"

#include "helpers.c"

#define WALLET_NAME "wallet_069"
#define EXTENDED_PRIVATE_KEY "REDACTED"

#define BASE58_ALPHABET "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
#define BASE58_ALPHABET_LEN 58

#define SECP256K1_POINT_COORD_SIZE 32
#define SECP256K1_ORDER_HEX "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"

#define PUB_KEY_COMPRESSED_LEN 33

#define CHILD_INDEX_NUM_BYTES 4

#define P2WPKH_WITNESS_PROGRAM_NUM_BYTES 22

#define BITCOIN_BLOCK_HASH_HEX_NUM_BYTES 64	 // It is 32 bytes, but is represented by a hex string with 64

#if DEBUG
#define MAX_CHILDREN_KEYS 5
#else
#define MAX_CHILDREN_KEYS 2000
#endif

DecodedBase58 decodeBase58(const char *base58String) {
	BIGNUM *base10Result = BN_new();
	BN_zero(base10Result);
	uint8 leadingOnes = 0;
	{  // Get decimal representation
		uint8 base58StringLen = strlen(base58String);

		// Probably unnecessary since I will only use this for my extended private key,
		// which has no leading 1s. Still, it felt important to add this.
		for (uint8 i = 0; i < base58StringLen && base58String[i] == '1'; ++i) {
			leadingOnes++;
		}

		// Create an alphabet to int (decimal) map, to avoid nested for loops
		// when converting base58String.
		uint16 maxAsciiCode = 255;
		uint8  alphabetIntMap[maxAsciiCode + 1];  // +1 since array is 0-indexed

		for (int i = 0; i < BASE58_ALPHABET_LEN; ++i) {
			// The key is the i-eth value of BASE58_ALPHABET cast to
			// byte (uint8) which yields that char's ASCII code.

			// The value is "i", the int (decimal) equivalent of
			// the i-eth item in BASE58_ALPHABET.

			alphabetIntMap[(uint8)BASE58_ALPHABET[i]] = i;
		}

		BIGNUM *multResult = BN_new();
		BIGNUM *multiplier = BN_new();
		BN_set_word(multiplier, 58);
		BIGNUM *base58BigNum = BN_new();

		BN_CTX *bnCtx = BN_CTX_new();

		for (int i = 0; i < base58StringLen; ++i) {
			// Multiply by 58
			BN_mul(multResult, base10Result, multiplier, bnCtx);  // multResult = base10Result * 58

			// Add base58Value
			int base58Value = alphabetIntMap[(uint8)base58String[i]];

			BN_set_word(base58BigNum, base58Value);
			BN_add(base10Result, multResult, base58BigNum);	 // base10Result = multResult + base58Value
		}

		BN_CTX_free(bnCtx);
		BN_free(base58BigNum);
		BN_free(multiplier);
		BN_free(multResult);
	}

	byte  *decodedBytes;
	size_t decodedBytesLen = 0;
	{  // Decode base 10 result into bytes
		byte *partialDecodedBytes = malloc(BN_num_bytes(base10Result));
		decodedBytesLen			  = BN_bn2bin(base10Result, partialDecodedBytes);

		BN_free(base10Result);

		decodedBytesLen += leadingOnes;
		decodedBytes = malloc(decodedBytesLen);

		memset(decodedBytes, 0, leadingOnes);									   // Set leading zeroes
		memcpy(decodedBytes + leadingOnes, partialDecodedBytes, decodedBytesLen);  // Copy the rest of the bytes

		free(partialDecodedBytes);
	}

	// Final result
	DecodedBase58 decodedBase58;

	byte extractedChecksum[4];
	{  // Extract checksum
		size_t checksumOffset = decodedBytesLen - 4;

		memcpy(extractedChecksum, decodedBytes + checksumOffset, 4);

		// Removing last 4 bytes (checksum)
		decodedBase58.len	= decodedBytesLen - 4;
		decodedBase58.bytes = malloc(decodedBase58.len);
		memcpy(decodedBase58.bytes, decodedBytes, decodedBase58.len);

		free(decodedBytes);
	}

	{  // Verify checksum
		// Two hashes for double SHA-256
		byte firstHash[SHA256_DIGEST_LENGTH];
		byte finalHash[SHA256_DIGEST_LENGTH];

		SHA256(decodedBase58.bytes, decodedBase58.len, firstHash);
		SHA256(firstHash, SHA256_DIGEST_LENGTH, finalHash);

		if (memcmp(extractedChecksum, finalHash, 4) != 0) {
			fprintf(stderr, "Error: invalid checksum.");
			exit(EXIT_FAILURE);
		}
	}

	// Caller should free decodedBase58->bytes
	return decodedBase58;
}

DeserializedKey deserializeKey(byte *keyBytes, size_t len) {
	if (len != EXTENDED_KEY_NUM_BYTES_TOTAL) {
		fprintf(stderr, "Error: wrong key size in bytes. Should be %d, is %lu",
				EXTENDED_KEY_NUM_BYTES_TOTAL, len);
		exit(EXIT_FAILURE);
	}

	DeserializedKey deserializedKey;

	size_t i = 0;

	memcpy(deserializedKey.version, keyBytes, EXTENDED_KEY_NUM_BYTES_VERSION);
	i += EXTENDED_KEY_NUM_BYTES_VERSION;

	memcpy(deserializedKey.depth, keyBytes + i, EXTENDED_KEY_NUM_BYTES_DEPTH);
	i += EXTENDED_KEY_NUM_BYTES_DEPTH;

	memcpy(deserializedKey.parentFingerprint, keyBytes + i, EXTENDED_KEY_NUM_BYTES_PARENT_FINGERPRINT);
	i += EXTENDED_KEY_NUM_BYTES_PARENT_FINGERPRINT;

	memcpy(deserializedKey.childNumber, keyBytes + i, EXTENDED_KEY_NUM_BYTES_CHILD_NUMBER);
	i += EXTENDED_KEY_NUM_BYTES_CHILD_NUMBER;

	memcpy(deserializedKey.chainCode, keyBytes + i, EXTENDED_KEY_NUM_BYTES_CHAIN_CODE);
	i += EXTENDED_KEY_NUM_BYTES_CHAIN_CODE;

	memcpy(deserializedKey.keyData, keyBytes + i, EXTENDED_KEY_NUM_BYTES_KEY_DATA);
	i += EXTENDED_KEY_NUM_BYTES_KEY_DATA;

	return deserializedKey;
}

byte *getPubFromPrivWithLib(byte *privKey) {
	secp256k1_context *secpCtx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);

	secp256k1_pubkey pubKey;
	int				 firstResult = secp256k1_ec_pubkey_create(secpCtx, &pubKey, privKey);

	byte  *compressedPubKey = malloc(PUB_KEY_COMPRESSED_LEN);
	size_t pubKeyLen		= PUB_KEY_COMPRESSED_LEN;
	int	   finalResult		= secp256k1_ec_pubkey_serialize(secpCtx,
															compressedPubKey,
															&pubKeyLen,
															&pubKey,
															SECP256K1_EC_COMPRESSED);

	// Caller should free compressedPubKey
	return compressedPubKey;
}

// Caller responsible for allocatin space (PUB_KEY_COMPRESSED_LEN) for result
void getPubFromPriv(byte *privKey, byte *result) {
	EC_GROUP *curve;

	if (NULL == (curve = EC_GROUP_new_by_curve_name(NID_secp256k1))) {
		fprintf(stderr, "Error: couldn't create curve for secp256k1.");
		exit(EXIT_FAILURE);
	}

	BN_CTX *bnCtx = BN_CTX_new();

	EC_POINT *ecResult = EC_POINT_new(curve);

	BIGNUM *key = BN_bin2bn(privKey, PRIVATE_KEY_NUM_BYTES, NULL);

	if (EC_POINT_mul(curve, ecResult, key, NULL, NULL, bnCtx) != 1) {
		fprintf(stderr, "Error: elliptic curve point multiplication failed.");
		exit(EXIT_FAILURE);
	}

	BN_free(key);

	BIGNUM *Gx = BN_new();
	BIGNUM *Gy = BN_new();

	if (EC_POINT_get_affine_coordinates(curve, ecResult, Gx, Gy, bnCtx) != 1) {
		fprintf(stderr, "Error: couldn't get coordinates from point multiplication result.");
		exit(EXIT_FAILURE);
	}

	EC_POINT_free(ecResult);
	BN_CTX_free(bnCtx);

	byte *binGx = malloc(SECP256K1_POINT_COORD_SIZE);
	BN_bn2bin(Gx, binGx);
	BN_free(Gx);

	if (BN_is_odd(Gy)) {
		memcpy(result, "\x03", 1);
	} else {
		memcpy(result, "\x02", 1);
	}

	BN_free(Gy);

	memcpy(result + 1, binGx, SECP256K1_POINT_COORD_SIZE);

	free(binGx);
}

// Expecting key data without leading 0x00
ChildKey derivePrivChild(byte parentKeyData[32], byte chainCode[32], uint32 index, bool hardened) {
	size_t valueToHashLen = 1 + PRIVATE_KEY_NUM_BYTES + CHILD_INDEX_NUM_BYTES;	// The 1 is for either leading 0x00
																				// or pubKey leading byte, total should
																				// be 37
	byte valueToHash[valueToHashLen];

	uint8 i = 0;

	if (hardened) {
		index |= 0x80000000;
		valueToHash[0] = 0x00;
		memcpy(valueToHash + 1, parentKeyData, PRIVATE_KEY_NUM_BYTES);
	} else {
		byte *pubKey = malloc(PUB_KEY_COMPRESSED_LEN);
		getPubFromPriv(parentKeyData, pubKey);
		memcpy(valueToHash, pubKey, PUB_KEY_COMPRESSED_LEN);
		free(pubKey);
	}

	i += 1 + PRIVATE_KEY_NUM_BYTES;	 // Same as PUB_KEY_COMPRESSED_LEN: 33

	byte indexBytes[4];

	// Convert index to big-endian byte array (always 4 bytes)
	indexBytes[0] = (byte)(index >> 24);
	indexBytes[1] = (byte)(index >> 16);
	indexBytes[2] = (byte)(index >> 8);
	indexBytes[3] = (byte)(index);

	memcpy(valueToHash + i, indexBytes, CHILD_INDEX_NUM_BYTES);

	unsigned int hashLen = SHA512_DIGEST_LENGTH;
	byte		 hash[hashLen];

	HMAC_CTX *hmacCtx = HMAC_CTX_new();
	HMAC_Init_ex(hmacCtx, chainCode, EXTENDED_KEY_NUM_BYTES_CHAIN_CODE, EVP_sha512(), NULL);
	HMAC_Update(hmacCtx, valueToHash, valueToHashLen);
	HMAC_Final(hmacCtx, hash, &hashLen);
	HMAC_CTX_free(hmacCtx);

	ChildKey childKey;
	memcpy(childKey.chainCode, hash + PRIVATE_KEY_NUM_BYTES, EXTENDED_KEY_NUM_BYTES_CHAIN_CODE);

	{  // Adding left 32 bytes to parent key
		/* Compute child private key = (parse32(I_L) + parent_priv) mod n */
		unsigned char il[32];
		unsigned char parent_priv[32];
		unsigned char child_priv[32];
		memcpy(il, hash, 32);
		memcpy(parent_priv, parentKeyData, 32);

		int		ok	   = 0;
		BN_CTX *bn_ctx = NULL;
		BIGNUM *bn_il = NULL, *bn_parent = NULL, *bn_n = NULL, *bn_child = NULL;

		bn_ctx = BN_CTX_new();
		if (bn_ctx == NULL) goto bn_cleanup;

		bn_il	  = BN_bin2bn(il, 32, NULL);
		bn_parent = BN_bin2bn(parent_priv, 32, NULL);
		if (!bn_il || !bn_parent) goto bn_cleanup;

		bn_n = BN_new();
		if (!bn_n) goto bn_cleanup;
		if (!BN_hex2bn(&bn_n, SECP256K1_ORDER_HEX))
			goto bn_cleanup;

		// If I_L >= n, invalid per BIP32
		if (BN_cmp(bn_il, bn_n) >= 0) goto bn_cleanup;

		bn_child = BN_new();
		if (!bn_child) goto bn_cleanup;

		if (!BN_mod_add(bn_child, bn_il, bn_parent, bn_n, bn_ctx)) goto bn_cleanup;

		// child == 0 is invalid
		if (BN_is_zero(bn_child)) goto bn_cleanup;

		if (!BN_bn2binpad(bn_child, child_priv, 32)) goto bn_cleanup;

		ok = 1;

	bn_cleanup:
		if (bn_il) {
			BN_clear_free(bn_il);
			bn_il = NULL;
		}
		if (bn_parent) {
			BN_clear_free(bn_parent);
			bn_parent = NULL;
		}
		if (bn_child) {
			BN_clear_free(bn_child);
			bn_child = NULL;
		}
		if (bn_n) {
			BN_free(bn_n);
			bn_n = NULL;
		}
		if (bn_ctx) {
			BN_CTX_free(bn_ctx);
			bn_ctx = NULL;
		}

		OPENSSL_cleanse(il, sizeof(il));
		OPENSSL_cleanse(parent_priv, sizeof(parent_priv));
		OPENSSL_cleanse(valueToHash, valueToHashLen);
		OPENSSL_cleanse(hash, sizeof(hash));

		if (!ok) {
			fprintf(stderr, "Error: invalid index for child key derivation\n");
			exit(1);
		}

		memcpy(childKey.key, child_priv, 32);

		OPENSSL_cleanse(child_priv, sizeof(child_priv));
	}

	return childKey;
}

// Expects parentKey in 32 bytes
ChildKey *getWalletPrivs(byte *parentKey, byte *chainCode) {
	ChildKey *walletPrivs = malloc(sizeof(*walletPrivs) * MAX_CHILDREN_KEYS);

	/* m/84' */
	ChildKey child0 = derivePrivChild(parentKey, chainCode, 84, true);

	/* m/84'/1' */
	ChildKey child1 = derivePrivChild(child0.key, child0.chainCode, 1, true);

	/* m/84'/1'/0' */
	ChildKey child2 = derivePrivChild(child1.key, child1.chainCode, 0, true);

	/* m/84'/1'/0'/0 */
	ChildKey child3 = derivePrivChild(child2.key, child2.chainCode, 0, false);

	TupleIndexHardened path;
	for (path.index = 0; path.index < MAX_CHILDREN_KEYS; ++path.index) {
		path.hardened			= false;
		walletPrivs[path.index] = derivePrivChild(child3.key,
												  child3.chainCode,
												  path.index,
												  path.hardened);
	}

	// Caller should free walletPrivs
	return walletPrivs;
}

// Caller responsible for allocating space (P2WPKH_WITNESS_PROGRAM_NUM_BYTES) to result
void getP2WPKHProgram(byte *pubKey, byte version, byte **result) {
	byte sha256Hash[SHA256_DIGEST_LENGTH];
	SHA256(pubKey, PUB_KEY_COMPRESSED_LEN, sha256Hash);

	byte ripemd160Hash[RIPEMD160_DIGEST_LENGTH];
	RIPEMD160(sha256Hash, SHA256_DIGEST_LENGTH, ripemd160Hash);

	memcpy(*result, "\x00\x14", 2);	 // First two bytes: 0x00 for version, 0x14 (20) for length of hash
	memcpy(*result + 2, ripemd160Hash, RIPEMD160_DIGEST_LENGTH);
}

