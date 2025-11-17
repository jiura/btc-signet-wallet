#include <omp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "openssl/bn.h"
#include "openssl/ec.h"
#include "openssl/hmac.h"
#include "openssl/obj_mac.h"
#include "openssl/ripemd.h"
#include "openssl/sha.h"

#include "secp256k1.h"

#include "yyjson.h"

#include "types.h"

#include "helpers.c"
#include "wpset.c"

#if !defined(DEBUG)
#define DEBUG 0
#endif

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

#define ONE_MB 1024 * 1024

#if DEBUG
#define MAX_CHILDREN_KEYS 5
#else
#define MAX_CHILDREN_KEYS 2000
#endif

// FUNCTIONS START ----------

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

void runBtcSignetCmd(const char *cmd) {
	// Creating a copy because strTok modifies original
	char *cmdCopy = malloc(strlen(cmd) + 1);  // +1 for \0
	memcpy(cmdCopy, cmd, strlen(cmd) + 1);

	int	  argCount = 2;
	uint8 maxArgs  = 32;
	char *args[maxArgs];

	args[0] = "bitcoin-cli";
	args[1] = "-signet";

	char *token = strtok(cmdCopy, " ");
	while (token != NULL) {
		args[argCount++] = token;
		token			 = strtok(NULL, " ");
	}

	// NULL-terminate args array for execvp,
	// so that it know when to stop
	args[argCount] = NULL;

	execvp(args[0], args);
	perror("execvp failed");

	free(cmdCopy);
}

/*
 * result should have space equal to bufferSize allocated.
 */
void bcli(const char *cmd, char **result, ssize_t bufferSize) {
	// Creating a pipe to capture output
	int pipefd[2];
	if (pipe(pipefd) == -1) {
		perror("pipe");
		exit(EXIT_FAILURE);
	}

	// Fork child process
	pid_t pid = fork();
	if (pid == -1) {
		perror("fork");
		exit(EXIT_FAILURE);
	}

	if (pid == 0) {						 // Child process
		close(pipefd[0]);				 // Close read fd of the pipe, since it won't be used
		dup2(pipefd[1], STDOUT_FILENO);	 // Redirect stdout to pipe
		close(pipefd[1]);				 // Close write fd of the pipe, it won't be used anymore

		// Run cmd
		runBtcSignetCmd(cmd);
		exit(EXIT_SUCCESS);
	} else {			   // Parent process
		close(pipefd[1]);  // Close write fd of the pipe, since it won't be used

		ssize_t total_len = 0;
		int		i		  = 0;
		while (1) {
			ssize_t len = read(pipefd[0], *result + total_len, bufferSize - total_len);
			if (len < 0) {
				perror("read from pipe failed");
				exit(EXIT_FAILURE);
			}

			total_len += len;

			if (len == 0) {
				break;
			}

			// If buffer is full, realloc
			if (total_len >= bufferSize) {
				bufferSize *= 2;
				*result = realloc(*result, bufferSize);
				if (!*result) {
					perror("realloc failed");
					exit(EXIT_FAILURE);
				}
			}
		}

		(*result)[total_len] = '\0';  // Null-terminate the string

		close(pipefd[0]);
		wait(NULL);	 // Wait for child process to finish
	}
}

/**
 * Looks for balance in transactions within block's JSON for
 * all specified witnessPrograms.
 *
 * Balance is incremented from within function, so it takes
 * a pointer to double.
 */
void updateBalFromBlockJson(char	   *wpSet[WPSET_CAP],
							double	   *balance,
							const char *blockJson) {
	// Parse the JSON with yyjson
	yyjson_doc *doc = yyjson_read(blockJson, strlen(blockJson), 0);
	if (!doc) {
		fprintf(stderr, "Error: couldn't parse JSON\n");
		exit(EXIT_FAILURE);
	}

	// Get the root object
	yyjson_val *root = yyjson_doc_get_root(doc);

	// Extract "tx" array from the root object
	yyjson_val *txArr = yyjson_obj_get(root, "tx");
	if (!yyjson_is_arr(txArr)) {
		fprintf(stderr, "Error: tx is not an array on JSON root\n");
		yyjson_doc_free(doc);
		exit(EXIT_FAILURE);
	}

	size_t		txIndex, txMax;
	yyjson_val *txItem;

	double tmpBalance = 0;

	yyjson_arr_foreach(txArr, txIndex, txMax, txItem) {
		/* Handle vins (- balance) */
		yyjson_val *vinArr = yyjson_obj_get(txItem, "vin");
		if (!yyjson_is_arr(vinArr)) {
			fprintf(stderr, "Error: vin is not an array on JSON root.tx[%lu]\n", txIndex);
			yyjson_doc_free(doc);
			exit(EXIT_FAILURE);
		}

		size_t		vinIndex, vinMax;
		yyjson_val *vinItem;

		yyjson_arr_foreach(vinArr, vinIndex, vinMax, vinItem) {
			yyjson_val *prevout		 = yyjson_obj_get(vinItem, "prevout");
			yyjson_val *value		 = yyjson_obj_get(prevout, "value");
			yyjson_val *scriptPubKey = yyjson_obj_get(prevout, "scriptPubKey");

			if (!yyjson_is_num(value) || !yyjson_is_obj(scriptPubKey)) {
				continue;  // Some tx don't have these in their vin
			}

			yyjson_val *hex = yyjson_obj_get(scriptPubKey, "hex");
			if (!yyjson_is_str(hex)) {
				fprintf(stderr, "Error: invalid type for root.tx[%lu].vin[%lu].scriptPubKey.hex\n", txIndex, vinIndex);
				yyjson_doc_free(doc);
				exit(EXIT_FAILURE);
			}

			const char *hexValue = yyjson_get_str(hex);

			// Check if witness program is one of mine
			// Remove value from balance if so
			if (wpset_contains(wpSet, hexValue)) {
				tmpBalance -= yyjson_get_real(value);
			}
		}

		/* Handle vouts (+ balance) */
		yyjson_val *voutArr = yyjson_obj_get(txItem, "vout");
		if (!yyjson_is_arr(voutArr)) {
			fprintf(stderr, "Error: vout is not an array on JSON root.tx[%lu]\n", txIndex);
			yyjson_doc_free(doc);
			exit(EXIT_FAILURE);
		}

		size_t		voutIndex, voutMax;
		yyjson_val *voutItem;
		yyjson_arr_foreach(voutArr, voutIndex, voutMax, voutItem) {
			yyjson_val *value		 = yyjson_obj_get(voutItem, "value");
			yyjson_val *scriptPubKey = yyjson_obj_get(voutItem, "scriptPubKey");

			if (!yyjson_is_num(value) || !yyjson_is_obj(scriptPubKey)) {
				fprintf(stderr, "Error: invalid type for value or scriptPubKey (root.txid[%lu].vin[%lu])\n", txIndex, voutIndex);
				yyjson_doc_free(doc);
				exit(EXIT_FAILURE);
			}

			yyjson_val *hex = yyjson_obj_get(scriptPubKey, "hex");
			if (!yyjson_is_str(hex)) {
				fprintf(stderr, "Error: invalid type for root.tx[%lu].vout[%lu].scriptPubKey.hex\n", txIndex, voutIndex);
				yyjson_doc_free(doc);
				exit(EXIT_FAILURE);
			}

			const char *hexValue = yyjson_get_str(hex);

			// Check if witness program is one of mine
			// Remove value from balance if so
			if (wpset_contains(wpSet, hexValue)) {
				tmpBalance += yyjson_get_real(value);
			}
		}
	}

#pragma omp critical
	*balance += tmpBalance;

	// Free the JSON document
	yyjson_doc_free(doc);
}

void recoverWalletState() {
	DecodedBase58 decodedTprv = decodeBase58(EXTENDED_PRIVATE_KEY);

	DeserializedKey deserializedKey = deserializeKey(decodedTprv.bytes, decodedTprv.len);

	free(decodedTprv.bytes);

	byte *privateKey = deserializedKey.keyData + 1;

	ChildKey *walletPrivs	 = getWalletPrivs(privateKey, deserializedKey.chainCode);
	size_t	  walletPrivsLen = MAX_CHILDREN_KEYS;

	byte *pubKey = malloc(PUB_KEY_COMPRESSED_LEN);
	byte *wp	 = malloc(P2WPKH_WITNESS_PROGRAM_NUM_BYTES);

	char *wpSet[WPSET_CAP];
	wpset_init(wpSet);

	char witnessHexString[P2WPKH_WITNESS_PROGRAM_NUM_BYTES * 2 + 1];

	for (size_t i = 0; i < walletPrivsLen; ++i) {
		getPubFromPriv(walletPrivs[i].key, pubKey);

		getP2WPKHProgram(pubKey, 0, &wp);  // Version is always 0 for P2WPKH
		bytesToHexString(wp, P2WPKH_WITNESS_PROGRAM_NUM_BYTES, witnessHexString);

		int insertResult = wpset_insert(wpSet, witnessHexString);
		if (insertResult != 1) {
			fprintf(stderr, "Error: wpset_insert returned status %d for %s", insertResult, witnessHexString);
			exit(EXIT_FAILURE);
		}
	}

	free(pubKey);
	free(wp);

	double balance = 0;

	uint16 finalBlock = 310;
#pragma omp parallel for
	for (uint16 block = 0; block <= finalBlock; ++block) {
		char *result = malloc(ONE_MB);
		char  blockHash[BITCOIN_BLOCK_HASH_HEX_NUM_BYTES + 1];

		char cmd[512];
		sprintf(cmd, "getblockhash %d", block);
		bcli(cmd, &result, 512);

		memcpy(blockHash, result, BITCOIN_BLOCK_HASH_HEX_NUM_BYTES);
		blockHash[BITCOIN_BLOCK_HASH_HEX_NUM_BYTES] = '\0';
		sprintf(cmd, "getblock %s 3", blockHash);

		bcli(cmd, &result, ONE_MB);

		updateBalFromBlockJson(wpSet, &balance, result);

		free(result);
	}

	// Cleanup
	wpset_free(wpSet);
	free(walletPrivs);

	printf("wallet_069 %.8f", balance);
}

// FUNCTIONS END ------------

// ENTRY POINT ----------

int main(void) {
#if DEBUG
	DecodedBase58 decodedTprv = decodeBase58(EXTENDED_PRIVATE_KEY);

	printf("DECODED TPRV:\n");
	printBytesInHex(decodedTprv.bytes, decodedTprv.len);
	printf("\n\n");

	DeserializedKey deserializedKey = deserializeKey(decodedTprv.bytes, decodedTprv.len);

	free(decodedTprv.bytes);

	printf("DESERIALIZED KEY:\n");

	printf("Version: ");
	printBytesInHex(deserializedKey.version, EXTENDED_KEY_NUM_BYTES_VERSION);

	printf("\nDepth: ");
	printBytesInHex(deserializedKey.depth, EXTENDED_KEY_NUM_BYTES_DEPTH);

	printf("\nParent Fingerprint: ");
	printBytesInHex(deserializedKey.parentFingerprint, EXTENDED_KEY_NUM_BYTES_PARENT_FINGERPRINT);

	printf("\nChild Number: ");
	printBytesInHex(deserializedKey.childNumber, EXTENDED_KEY_NUM_BYTES_CHILD_NUMBER);

	printf("\nChain Code: ");
	printBytesInHex(deserializedKey.chainCode, EXTENDED_KEY_NUM_BYTES_CHAIN_CODE);

	printf("\nKey Data: ");
	printBytesInHex(deserializedKey.keyData, EXTENDED_KEY_NUM_BYTES_KEY_DATA);

	printf("\n\n");

	byte *privateKey = deserializedKey.keyData + 1;

	byte *pubKeyWithLib = getPubFromPrivWithLib(privateKey);  // +1 to offset 0x00 padding

	printf("COMPRESSED PUBLIC KEY (with lib):\n");
	printBytesInHex(pubKeyWithLib, PUB_KEY_COMPRESSED_LEN);
	printf("\n\n");

	free(pubKeyWithLib);

	byte *pubKey = malloc(PUB_KEY_COMPRESSED_LEN);
	getPubFromPriv(privateKey, pubKey);	 // +1 to offset 0x00 padding

	printf("COMPRESSED PUBLIC KEY:\n");
	printBytesInHex(pubKey, PUB_KEY_COMPRESSED_LEN);
	printf("\n\n");

	free(pubKey);

	ChildKey childKey = derivePrivChild(privateKey, deserializedKey.chainCode, 0, true);

	printf("CHILD KEY (index 0, hardened):\n");
	printf("Key: ");
	printBytesInHex(childKey.key, PRIVATE_KEY_NUM_BYTES);
	printf("\nChain Code: ");
	printBytesInHex(childKey.chainCode, EXTENDED_KEY_NUM_BYTES_CHAIN_CODE);
	printf("\n\n");

	{  // Test hardened
		const char *master_priv_hex = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
		const char *master_cc_hex	= "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508";

		byte parent[32];
		byte cc[32];
		hexStringToBytes(master_priv_hex, parent, 32);
		hexStringToBytes(master_cc_hex, cc, 32);

		ChildKey child = derivePrivChild(parent, cc, 0, true);

		printf("HARDENED CHILD KEY TEST:\nExpected:\nKey - edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea\nChain Code - 47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141\nResult:\nKey - ");
		printBytesInHex(child.key, 32);
		printf("\nChaind Code - ");
		printBytesInHex(child.chainCode, 32);
		printf("\n\n");
	}

	{  // Test non-hardened
		const char *master_priv_hex = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
		const char *master_cc_hex	= "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508";

		byte parent[32];
		byte cc[32];
		hexStringToBytes(master_priv_hex, parent, 32);
		hexStringToBytes(master_cc_hex, cc, 32);

		/* m/0' */
		ChildKey child0 = derivePrivChild(parent, cc, 0, true);

		/* m/0'/1 */
		ChildKey child1 = derivePrivChild(child0.key, child0.chainCode, 1, false);

		/* m/0'/1/2' */
		ChildKey child2 = derivePrivChild(child1.key, child1.chainCode, 2, true);

		/* m/0'/1/2'/2 */
		ChildKey child3 = derivePrivChild(child2.key, child2.chainCode, 2, false);

		printf("NON-HARDENED CHILD KEY TEST:\nExpected:\nKey - 0f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4\nChain Code - cfb71883f01676f587d023cc53a35bc7f88f724b1f8c2892ac1275ac822a3edd\nResult:\nKey - ");
		printBytesInHex(child3.key, 32);
		printf("\nChaind Code - ");
		printBytesInHex(child3.chainCode, 32);
		printf("\n\n");
	}
#else
	recoverWalletState();
#endif
	return 0;
}
