#include <omp.h>
#include <stdlib.h>
#include <string.h>
#include "yyjson.h"

#include "types.h"
#include "cli.h"
#include "maps/wpmap.h"
#include "maps/voutmap.h"

#include "wallet.c"

#if !defined(DEBUG)
#define DEBUG 0
#endif

#define OP_2 0x52
#define OP_CHECKMULTISIG 0xAE

#define MAX_CHILDREN_KEYS 2000

#define MULTISIG_SCRIPT_LEN 71
#define P2WSH_SCRIPT_PUB_KEY_LEN 34
#define P2WPKH_SCRIPT_PUB_KEY_LEN 22

#define TXID_LEN 32

#define TRANSACTION_INPUT_LEN 41

#define OP_DUP 0x76
#define OP_HASH160 0xA9
#define OP_EQUALVERIFY 0x88
#define OP_CHECKSIG 0xAC
#define P2WPKH_SCRIPT_CODE_LEN 25

#define DER_MAX_LEN 73

#define P2WPKH_WITNESS_MAX_LEN 110	// 1 + (1 + DER_MAX_LEN) + (1 + PUB_KEY_COMPRESSED_LEN)
#define P2WSH_WITNESS_MAX_LEN 260

// Returns len of out. In case of error, returns -1.
int createMultisigScript(byte pubKey1[PUB_KEY_COMPRESSED_LEN],
						 byte pubKey2[PUB_KEY_COMPRESSED_LEN],
						 byte out[PUB_KEY_COMPRESSED_LEN * 2 + 5]) {
	if (!pubKey1 || !pubKey2) return -1;
	if (pubKey1[0] != 0x02 && pubKey1[0] != 0x03) return -1;
	if (pubKey2[0] != 0x02 && pubKey2[0] != 0x03) return -1;

	// Sorting according to BIP67
	const byte *a = (const byte *)pubKey1;
	const byte *b = (const byte *)pubKey2;

	int cmpResult = memcmp(a, b, PUB_KEY_COMPRESSED_LEN);
	if (cmpResult == 0) {
		return -1;
	} else if (cmpResult > 0) {
		const byte *tmp = a;
		a				= b;
		b				= tmp;
	}

	size_t byteCount = 0;

	out[byteCount++] = OP_2;

	out[byteCount++] = 0x21;

	memcpy(out + byteCount, a, PUB_KEY_COMPRESSED_LEN);
	byteCount += PUB_KEY_COMPRESSED_LEN;

	out[byteCount++] = 0x21;

	memcpy(out + byteCount, b, PUB_KEY_COMPRESSED_LEN);
	byteCount += PUB_KEY_COMPRESSED_LEN;

	out[byteCount++] = OP_2;

	out[byteCount++] = OP_CHECKMULTISIG;

	return byteCount;
}

// Returns -1 for error, 0 for success.
int getP2wshProgram(byte *multisigScript, byte out[P2WSH_SCRIPT_PUB_KEY_LEN]) {
	if (!multisigScript || !out) return -1;

	byte sha256Hash[SHA256_DIGEST_LENGTH];
	SHA256(multisigScript, MULTISIG_SCRIPT_LEN, sha256Hash);

	out[0] = 0x00;
	out[1] = SHA256_DIGEST_LENGTH;
	memcpy(out + 2, sha256Hash, SHA256_DIGEST_LENGTH);

	return 0;
}

int getVoutsFromBlock(char *wpMap[WPMAP_CAP], const char *blockJson) {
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

	uint64 tmpSats;

	yyjson_arr_foreach(txArr, txIndex, txMax, txItem) {
		/* Handle vouts */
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
			if (wpmap_contains(wpMap, hexValue)) {
				// Outpoint
				const char *txid  = yyjson_get_str(yyjson_obj_get(txItem, "txid"));
				int			voutN = yyjson_get_int(yyjson_obj_get(voutItem, "n"));

				byte txidBytes[TXID_LEN];
				hexStringToBytes(txid, txidBytes, TXID_LEN);

				outpoint_t outpointInstance = (outpoint_t){.txid = {0}, .vout = (uint32)voutN};
				memcpy(outpointInstance.txid, txidBytes, TXID_LEN);

				const outpoint_t *outpoint = &outpointInstance;

				// Sats
				char buf[32];

				double tmpVal = yyjson_get_real(value);

				snprintf(buf, sizeof buf, "%.17g", tmpVal);

				if (btcStrToSatsUint64(buf, &tmpSats) != 0) {
					fprintf(stderr,
							"Error: couldn't convert BTC to SATs for root.tx[%lu].vout[%lu]\n",
							txIndex,
							voutIndex);
					exit(EXIT_FAILURE);
				}

				// scriptPubKey
				size_t scriptPubKeyLen = strlen(hexValue) / 2;
				byte  *scriptPubKey	   = malloc(scriptPubKeyLen);
				hexStringToBytes(hexValue, scriptPubKey, scriptPubKeyLen);

				// Derivation index
				int			   derivationIndex;
				wpmap_value_t *val = wpmap_find(wpMap, hexValue);
				derivationIndex	   = val->derivationIndex;

				if (voutmap_insert(outpoint, tmpSats, scriptPubKey, scriptPubKeyLen, derivationIndex) != 0) {
					fprintf(stderr,
							"Error: failed to insert vout into vout map for root.tx[%lu].vout[%lu]\n",
							txIndex,
							voutIndex);
					exit(EXIT_FAILURE);
				}

				++voutMapLen;
			}
		}

		/* Handle vins */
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
			if (wpmap_contains(wpMap, hexValue)) {
				const char *txid	  = yyjson_get_str(yyjson_obj_get(vinItem, "txid"));
				int			voutIndex = yyjson_get_int(yyjson_obj_get(vinItem, "vout"));

				byte txidBytes[TXID_LEN];
				hexStringToBytes(txid, txidBytes, TXID_LEN);

				outpoint_t outpoint_instance = (outpoint_t){.txid = {0}, .vout = (uint32)voutIndex};
				memcpy(outpoint_instance.txid, txidBytes, TXID_LEN);

				const outpoint_t *outpoint = &outpoint_instance;

				// Removes if found
				voutmap_remove(outpoint);

				--voutMapLen;
			}
		}
	}

	// Free the JSON document
	yyjson_doc_free(doc);
}

int getUtxos(char *wpMap[WPMAP_CAP]) {
	uint16 finalBlock = 310;

	for (uint16 block = 0; block <= finalBlock; ++block) {
		char *bcliResult = malloc(ONE_MB);
		char  blockHash[BITCOIN_BLOCK_HASH_HEX_NUM_BYTES + 1];

		char cmd[512];
		sprintf(cmd, "getblockhash %d", block);
		bcli(cmd, &bcliResult, 512);

		memcpy(blockHash, bcliResult, BITCOIN_BLOCK_HASH_HEX_NUM_BYTES);
		blockHash[BITCOIN_BLOCK_HASH_HEX_NUM_BYTES] = '\0';
		sprintf(cmd, "getblock %s 3", blockHash);

		bcli(cmd, &bcliResult, ONE_MB);

		if (getVoutsFromBlock(wpMap, bcliResult) != 0) {
			return -1;
		}

		free(bcliResult);
	}

	return 0;
}

// Returns len of out (should always be 41), -1 for error.
int inputFromUtxo(byte txid[TXID_LEN], uint32 index, byte out[TRANSACTION_INPUT_LEN]) {
	if (!txid || !out) return -1;

	size_t byteCount = 0;

	// txid little-endian (reverse)
	for (size_t i = 0; i < TXID_LEN; ++i) {
		out[byteCount++] = txid[TXID_LEN - 1 - i];
	}

	// vout (4 bytes little-endian)
	out[byteCount++] = (byte)(index & 0xff);
	out[byteCount++] = (byte)((index >> 8) & 0xff);
	out[byteCount++] = (byte)((index >> 16) & 0xff);
	out[byteCount++] = (byte)((index >> 24) & 0xff);

	// empty scriptSig (compact size = 0)
	out[byteCount++] = 0x00;

	// sequence (0xffffffff little-endian)
	out[byteCount++] = 0xff;
	out[byteCount++] = 0xff;
	out[byteCount++] = 0xff;
	out[byteCount++] = 0xff;

	if (byteCount != TRANSACTION_INPUT_LEN) return -1;
	return (int)byteCount;
}

// Returns len of out (should always be scriptLen), -1 for error.
int outputFromOptions(byte *scriptPubKey, size_t scriptLen, uint64 sats, byte *out) {
	if (!scriptPubKey || !out)
		return -1;

	// Compact-size for script length: handle only small lengths (<0xFD)
	// which covers typical P2WPKH (22) and P2WSH (34).
	if (scriptLen >= 0xFD)
		return -1;

	size_t byteCount = 0;

	// sats (8 bytes little-endian)
	for (uint8 i = 0; i < 8; ++i) {
		out[byteCount++] = (byte)((sats >> (8 * i)) & 0xff);
	}

	// script length (single-byte compact size)
	out[byteCount++] = (byte)scriptLen;

	// script bytes
	memcpy(out + byteCount, scriptPubKey, scriptLen);
	byteCount += scriptLen;

	return (int)byteCount;
}

// Returns len of out (should always be 25), -1 for error.
int getP2wpkhScriptCode(VoutRecord *utxo, byte out[P2WPKH_SCRIPT_CODE_LEN]) {
	if (!utxo || !out) return -1;

	byte pubKey[PUB_KEY_COMPRESSED_LEN];

	ChildKey *walletPrivs = NULL;
	if (getWalletPrivsForFirstNChildren(&walletPrivs, utxo->derivationIndex + 1) != 0) {
		fprintf(stderr, "Error: couldn't get wallet privs for P2WPKH Script Code\n");
		return -1;
	}

	getPubFromPriv(walletPrivs[utxo->derivationIndex].key, pubKey);

	free(walletPrivs);

	byte *wp = malloc(RIPEMD160_DIGEST_LENGTH + 2);
	getP2wpkhProgram(pubKey, 0, &wp);

	size_t byteCount = 0;

	out[byteCount++] = OP_DUP;
	out[byteCount++] = OP_HASH160;
	out[byteCount++] = RIPEMD160_DIGEST_LENGTH;

	// +2 to skip version and length; only want the pubKey hash
	memcpy(out + byteCount, wp + 2, RIPEMD160_DIGEST_LENGTH);
	byteCount += RIPEMD160_DIGEST_LENGTH;
	free(wp);

	out[byteCount++] = OP_EQUALVERIFY;
	out[byteCount++] = OP_CHECKSIG;

	return byteCount;
}

int getCommitmentHash(VoutRecord *utxo,
					  byte		  pubKey1[PUB_KEY_COMPRESSED_LEN],
					  byte		  pubKey2[PUB_KEY_COMPRESSED_LEN],
					  uint64	  multisigSats,
					  byte		  out[SHA256_DIGEST_LENGTH]) {
	if (!out) {
		fprintf(stderr, "Error: out wasn't properly allocated\n");
		return -1;
	}

	size_t bufCap = 300;  // Arbitrary value that should fit everything
	byte   buf[bufCap];
	int	   byteCount = 0;

	{  // nVersion
		memset(buf, 0, 4);
		buf[byteCount] = 0x02;
		byteCount += 4;
	}

	byte outpointData[TXID_LEN + sizeof(uint32)];
	{  // hashPrevouts
		for (uint8 i = 0; i < TXID_LEN; ++i) {
			outpointData[i] = utxo->outpoint.txid[TXID_LEN - i - 1];
		}

		for (uint8 i = TXID_LEN; i < TXID_LEN + sizeof(uint32); ++i) {
			outpointData[i] = (byte)((utxo->outpoint.vout >> (8 * (i - TXID_LEN))) & 0xff);
		}

		byte firstHash[SHA256_DIGEST_LENGTH];
		byte finalHash[SHA256_DIGEST_LENGTH];

		SHA256(outpointData, TXID_LEN + sizeof(uint32), firstHash);
		SHA256(firstHash, SHA256_DIGEST_LENGTH, finalHash);

		memcpy(buf + byteCount, finalHash, SHA256_DIGEST_LENGTH);
		byteCount += SHA256_DIGEST_LENGTH;
	}

	{  // hashSequence
		byte transactionInput[TRANSACTION_INPUT_LEN];
		if (inputFromUtxo(utxo->outpoint.txid,
						  utxo->outpoint.vout,
						  transactionInput) != TRANSACTION_INPUT_LEN) {
			fprintf(stderr, "Error: inputFromUtxo() failed\n");
			return -1;
		}

		byte firstHash[SHA256_DIGEST_LENGTH];
		byte finalHash[SHA256_DIGEST_LENGTH];

		SHA256(transactionInput + (TRANSACTION_INPUT_LEN - 4), 4, firstHash);
		SHA256(firstHash, SHA256_DIGEST_LENGTH, finalHash);

		memcpy(buf + byteCount, finalHash, SHA256_DIGEST_LENGTH);
		byteCount += SHA256_DIGEST_LENGTH;
	}

	{  // outpoint
		memcpy(buf + byteCount, outpointData, TXID_LEN + sizeof(uint32));
		byteCount += TXID_LEN + sizeof(uint32);
	}

	{  // scriptCode
		buf[byteCount++] = P2WPKH_SCRIPT_CODE_LEN;

		byte scriptCode[P2WPKH_SCRIPT_CODE_LEN];
		int	 resultCode = getP2wpkhScriptCode(utxo, scriptCode);
		if (resultCode != P2WPKH_SCRIPT_CODE_LEN) {
			fprintf(stderr, "Error: getP2WPKHScriptCode() failed with code %d\n", resultCode);
			exit(EXIT_FAILURE);
		}

		memcpy(buf + byteCount, scriptCode, P2WPKH_SCRIPT_CODE_LEN);
		byteCount += P2WPKH_SCRIPT_CODE_LEN;
	}

	{  // value of output
		uint64 val = utxo->valueSats;
		for (uint8 i = 0; i < 8; ++i) {
			buf[byteCount++] = (byte)(val & 0xFF);
			val >>= 8;
		}
	}

	{  // nSequence
		for (uint8 i = 0; i < 4; ++i) {
			buf[byteCount++] = 0xFF;
		}
	}

	{  // hashOutputs
		byte   multisigScript[MULTISIG_SCRIPT_LEN];
		size_t multisigScriptLen = createMultisigScript(pubKey1, pubKey2, multisigScript);
		if (multisigScriptLen != MULTISIG_SCRIPT_LEN) {
			fprintf(stderr, "Error: couldn't create multisig script\n");
			return -1;
		}

		byte multisigScriptPubKey[P2WSH_SCRIPT_PUB_KEY_LEN];
		if (getP2wshProgram(multisigScript, multisigScriptPubKey) == -1) {
			fprintf(stderr, "Error: getP2WSHProgram() failed\n");
			return -1;
		}

		uint64 feeSats = 1000;	// 0.00001 BTC, hardcoded arbitrary value

		if (multisigSats + feeSats > utxo->valueSats && multisigSats != utxo->valueSats) {
			fprintf(stderr, "Error: multisigSats + feeSats is bigger than utxo->valueSats\n");
			return -1;
		}

		uint64 changeSats = utxo->valueSats - multisigSats - feeSats;

		size_t multisigOutputLen = sizeof(uint64) + sizeof(uint8) + P2WSH_SCRIPT_PUB_KEY_LEN;
		size_t changeOutputLen	 = sizeof(uint64) + sizeof(uint8) + P2WPKH_SCRIPT_PUB_KEY_LEN;
		byte   outputsBuf[multisigOutputLen + changeOutputLen];

		size_t outputsBufBytesCounter = 0;

		{  // multisig output
			uint64 val = multisigSats;
			for (uint8 i = 0; i < 8; ++i) {
				outputsBuf[outputsBufBytesCounter++] = (byte)(val & 0xFF);
				val >>= 8;
			}

			outputsBuf[outputsBufBytesCounter++] = P2WSH_SCRIPT_PUB_KEY_LEN;

			memcpy(outputsBuf + outputsBufBytesCounter, multisigScriptPubKey, P2WSH_SCRIPT_PUB_KEY_LEN);
			outputsBufBytesCounter += P2WSH_SCRIPT_PUB_KEY_LEN;
		}

		{  // change output
			byte *changeScriptPubKey = malloc(P2WPKH_SCRIPT_PUB_KEY_LEN);
			getP2wpkhProgram(pubKey1, 0, &changeScriptPubKey);

			uint64 val = changeSats;
			for (uint8 i = 0; i < 8; ++i) {
				outputsBuf[outputsBufBytesCounter++] = (byte)(val & 0xFF);
				val >>= 8;
			}

			outputsBuf[outputsBufBytesCounter++] = P2WPKH_SCRIPT_PUB_KEY_LEN;

			memcpy(outputsBuf + outputsBufBytesCounter, changeScriptPubKey, P2WPKH_SCRIPT_PUB_KEY_LEN);
			outputsBufBytesCounter += P2WPKH_SCRIPT_PUB_KEY_LEN;

			free(changeScriptPubKey);
		}

		byte firstHash[SHA256_DIGEST_LENGTH];
		byte hashOutputs[SHA256_DIGEST_LENGTH];

		SHA256(outputsBuf, outputsBufBytesCounter, firstHash);
		SHA256(firstHash, SHA256_DIGEST_LENGTH, hashOutputs);

		memcpy(buf + byteCount, hashOutputs, SHA256_DIGEST_LENGTH);
		byteCount += SHA256_DIGEST_LENGTH;
	}

	{  // nLockTime
		memset(buf + byteCount, 0, 4);
		byteCount += 4;
	}

	{  // sighash type
		buf[byteCount++] = 0x01;
		memset(buf + byteCount, 0, 3);
		byteCount += 3;
	}

	{  // Write final hash to out
		byte firstHash[SHA256_DIGEST_LENGTH];

		SHA256(buf, byteCount, firstHash);
		SHA256(firstHash, SHA256_DIGEST_LENGTH, out);
	}

	return byteCount;
}

/* Sign 'msg' (32 bytes) with private key 'privKey' (32 bytes).
 * Output: length of 'out'. 'out' set to DER+SIGHASH byte.
 * Returns -1 on error.
 */
int sign(byte privKey[PRIVATE_KEY_NUM_BYTES],
		 byte msg[32],
		 byte out[DER_MAX_LEN + 1]) {
	if (!privKey || !msg || !out) return -1;

	secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
	if (ctx == NULL) return -1;

	// Verify privKey validity
	if (!secp256k1_ec_seckey_verify(ctx, privKey)) {
		secp256k1_context_destroy(ctx);
		return -1;
	}

	secp256k1_ecdsa_signature sig;

	byte   der_buf[DER_MAX_LEN + 1];
	size_t derLen = DER_MAX_LEN + 1;

	/* Try a few attempts, passing extra ndata to RFC6979 on retries to vary nonce.
	 * libsecp256k1's normalization will enforce low-S; this loop is defensive.
	 */
	for (uint8 attempt = 0; attempt < 16; ++attempt) {
		const void *ndata = NULL;
		byte		ndata_buf[1];
		if (attempt > 0) {
			ndata_buf[0] = (byte)attempt;
			ndata		 = ndata_buf;
		}

		// sign (RFC6979 default when noncefn is NULL; ndata influences RFC6979)
		if (!secp256k1_ecdsa_sign(ctx, &sig, msg, privKey, NULL, ndata)) {
			secp256k1_context_destroy(ctx);
			return -1;
		}

		// normalize to low-S
		secp256k1_ecdsa_signature_normalize(ctx, &sig, &sig);

		// serialize to strict DER
		derLen = DER_MAX_LEN + 1;
		if (!secp256k1_ecdsa_signature_serialize_der(ctx, der_buf, &derLen, &sig)) {
			// try again
			continue;
		}

		// ensure we have room for sighash byte
		if (derLen > DER_MAX_LEN) {
			secp256k1_context_destroy(ctx);
			return -1;
		}

		// copy DER and append SIGHASH_ALL
		memcpy(out, der_buf, derLen);
		out[derLen] = 0x01;	 // SIGHASH_ALL

		secp256k1_context_destroy(ctx);
		return (int)(derLen + 1);
	}

	secp256k1_context_destroy(ctx);
	return -1;
}

/* Build P2WPKH witness (2 stack items: signature, compressed pubkey)
 * - privKey: 32-byte private key
 * - msg: 32-byte BIP-143 digest to sign
 * - out: output buffer to write witness bytes
 * Returns len of out on success, -1 on error.
 *
 * Witness format produced:
 * [stack_count=0x02][sig_len][DER+SIGHASH][pubKey_len=0x21][33-byte compressed pubKey]
 */
int getP2wpkhWitness(byte privKey[32],
					 byte msg[32],
					 byte out[P2WPKH_WITNESS_MAX_LEN]) {
	if (!privKey || !msg || !out) return -1;

	byte sig[DER_MAX_LEN + 1];
	int	 sigLen = sign(privKey, msg, sig);

	if (sigLen <= 0 || sigLen > (int)(DER_MAX_LEN + 1)) return -1;

	byte pubKey[PUB_KEY_COMPRESSED_LEN];
	getPubFromPriv(privKey, pubKey);

	size_t byteCount = 0;

	// stack count
	out[byteCount++] = 0x02;

	// signature
	out[byteCount++] = (byte)sigLen;
	memcpy(out + byteCount, sig, sigLen);
	byteCount += sigLen;

	// pubKey
	out[byteCount++] = 0x21;  // 33
	memcpy(out + byteCount, pubKey, PUB_KEY_COMPRESSED_LEN);
	byteCount += PUB_KEY_COMPRESSED_LEN;

	return byteCount;
}

/* Build P2WSH (multisig) witness for a 2-of-2 redeem script.
 * - privkey1: first 32-byte private key
 * - privkey2: second 32-byte private key
 * - msg: 32-byte BIP-143 digest to sign
 * - redeemScript: bytes of redeem script (raw script, e.g. OP_2 <pub0> <pub1> OP_2 OP_CHECKMULTISIG)
 * - redeemScriptLen: length of redeemScript
 * - out: output buffer for witness bytes
 * Returns 0 on success, -1 on error.
 *
 * Witness format produced (CHECKMULTISIG ordering):
 * [stack_count=0x04][0x00][sig1_len][DER+SIGHASH][sig2_len][DER+SIGHASH][redeem_len varint][redeem_script bytes]
 *
 * Note: stack_count is 4 here: empty + sig1 + sig2 + redeemScript
 */
int getP2wshWitness(byte   privKey1[PRIVATE_KEY_NUM_BYTES],
					byte   privKey2[PRIVATE_KEY_NUM_BYTES],
					byte   msg[32],
					byte  *redeemScript,
					size_t redeemScriptLen,
					byte   out[P2WSH_WITNESS_MAX_LEN]) {
	if (!privKey1 || !privKey2 || !msg || !redeemScript || !out) return -1;

	byte sig1[DER_MAX_LEN + 1];
	byte sig2[DER_MAX_LEN + 1];

	int sig1len = sign(privKey1, msg, sig1);
	if (sig1len <= 0 || sig1len > DER_MAX_LEN + 1)
		return -1;

	int sig2len = sign(privKey2, msg, sig2);
	if (sig2len <= 0 || sig2len > DER_MAX_LEN + 1)
		return -1;

	size_t byteCount = 0;

	// stack count = 4 (empty, sig1, sig2, redeemScript)
	out[byteCount++] = 0x04;

	// empty item required for OP_CHECKMULTISIG bug
	out[byteCount++] = 0x00;

	// sig1
	out[byteCount++] = (byte)sig1len;
	memcpy(out + byteCount, sig1, sig1len);
	byteCount += sig1len;

	// sig2
	out[byteCount++] = (byte)sig2len;
	memcpy(out + byteCount, sig2, sig2len);
	byteCount += sig2len;

	// redeem script (redeemScriptLen < 0xFD expected)
	out[byteCount++] = redeemScriptLen;
	memcpy(out + byteCount, redeemScript, redeemScriptLen);
	byteCount += redeemScriptLen;

	return byteCount;
}

/* assemble segwit transaction into out buffer without inserting any varints.
   caller must provide inputs[] and outputs[] that are already serialized
   exactly as they should appear (including any varints).
   - inputs: array of pointers to serialized input blobs (no extra count varint written)
   - inputlens: lengths of each input blob
   - nInputs: number of inputs
   - outputs: array of pointers to serialized output blobs
   - outputlens: lengths of each output blob
   - nOutputs: number of outputs
   - witnesses: array of pointers to each input's witness blob (full witness per input)
   - witnessLens: lengths of witness blobs
   - out: destination buffer
   - outCap: capacity of out buffer
   returns bytes written on success, -1 on error (insufficient capacity or null args). */
int assembleTransaction(
	byte **inputs, size_t *inputLens, size_t nInputs,
	byte **outputs, size_t *outputLens, size_t nOutputs,
	byte **witnesses, size_t *witnessLens,
	byte *out, size_t outCap) {
	if (!inputLens || !outputLens || !witnessLens || !out) return -1;

	if (nInputs > 0 && !inputs) return -1;
	if (nOutputs > 0 && !outputs) return -1;
	if (nInputs > 0 && !witnesses) return -1;

	if (nInputs > 252 || nOutputs > 252) return -1; /* single-byte counts only */

	byte version[4]		= {0x02, 0x00, 0x00, 0x00};
	byte marker_flag[2] = {0x00, 0x01};
	byte locktime[4]	= {0x00, 0x00, 0x00, 0x00};

	int has_witness = 0;
	for (size_t i = 0; i < nInputs; ++i) {
		if (witnessLens[i] > 0) {
			has_witness = 1;
			break;
		}
	}

	size_t needed = 0;

	needed += sizeof(version);

	if (has_witness)
		needed += sizeof(marker_flag);

	needed += 1;  // single-byte nInputs

	for (size_t i = 0; i < nInputs; ++i) {
		if (!inputs[i] && inputLens[i] > 0)
			return -1;

		needed += inputLens[i];
	}

	needed += 1;  // single-byte nOutputs
				  //
	for (size_t i = 0; i < nOutputs; ++i) {
		if (!outputs[i] && outputLens[i] > 0)
			return -1;

		needed += outputLens[i];
	}

	if (has_witness) {
		for (size_t i = 0; i < nInputs; ++i) {
			if (!witnesses[i] && witnessLens[i] > 0)
				return -1;

			needed += witnessLens[i] ? witnessLens[i] : 1;	// zero-length witness -> 1 byte 0x00
		}
	}

	needed += sizeof(locktime);

	if (needed > outCap)
		return -1;

	size_t byteCount = 0;

	memcpy(out + byteCount, version, sizeof(version));

	byteCount += sizeof(version);

	if (has_witness) {
		memcpy(out + byteCount, marker_flag, sizeof(marker_flag));
		byteCount += sizeof(marker_flag);
	}

	// single-byte nInputs
	out[byteCount++] = (byte)nInputs;

	for (size_t i = 0; i < nInputs; ++i) {
		if (inputLens[i] > 0) {
			memcpy(out + byteCount, inputs[i], inputLens[i]);
			byteCount += inputLens[i];
		}
	}

	//  single-byte nOutputs
	out[byteCount++] = (byte)nOutputs;

	for (size_t i = 0; i < nOutputs; ++i) {
		if (outputLens[i] > 0) {
			memcpy(out + byteCount, outputs[i], outputLens[i]);
			byteCount += outputLens[i];
		}
	}

	if (has_witness) {
		for (size_t i = 0; i < nInputs; ++i) {
			if (witnessLens[i] == 0) {
				out[byteCount++] = 0x00;
			} else {
				memcpy(out + byteCount, witnesses[i], witnessLens[i]);
				byteCount += witnessLens[i];
			}
		}
	}

	memcpy(out + byteCount, locktime, sizeof(locktime));
	byteCount += sizeof(locktime);

	return (int)byteCount;
}

/* Assemble non-witness tx serialization and compute txid (reversed hex).
 * - inputs: array of pointers to input blobs
 * - inputLens: lengths of each input blob
 * - nInputs: number of inputs
 * - outputs: array of pointers to output blobs
 * - outputLens: lengths of each output blob
 * - nOutputs: number of outputs
 * Returns 0 on success, -1 on error.
 */
int getTxid(
	byte **inputs, size_t *inputLens, size_t nInputs,
	byte **outputs, size_t *outputLens, size_t nOutputs,
	char out[TXID_LEN * 2 + 1]) {
	if (!inputLens || !outputLens) return -1;

	if (nInputs > 0 && !inputs) return -1;
	if (nOutputs > 0 && !outputs) return -1;
	if (nInputs > 252 || nOutputs > 252) return -1;	 // single-byte counts only

	const byte version[4]  = {0x02, 0x00, 0x00, 0x00};
	const byte locktime[4] = {0x00, 0x00, 0x00, 0x00};

	// compute needed buffer size
	size_t needed = 0;

	needed += sizeof(version);
	needed += 1;  // single-byte nInputs

	for (size_t i = 0; i < nInputs; ++i) {
		if (!inputs[i] && inputLens[i] > 0)
			return -1;

		needed += inputLens[i];
	}

	needed += 1;  // single-byte nOutputs
	for (size_t i = 0; i < nOutputs; ++i) {
		if (!outputs[i] && outputLens[i] > 0)
			return -1;

		needed += outputLens[i];
	}
	needed += sizeof(locktime);

	byte *buf = (byte *)malloc(needed);
	if (!buf) return -1;

	size_t pos = 0;
	memcpy(buf + pos, version, sizeof(version));
	pos += sizeof(version);

	buf[pos++] = (byte)nInputs;

	for (size_t i = 0; i < nInputs; ++i) {
		if (inputLens[i] > 0) {
			memcpy(buf + pos, inputs[i], inputLens[i]);
			pos += inputLens[i];
		}
	}

	buf[pos++] = (byte)nOutputs;

	for (size_t i = 0; i < nOutputs; ++i) {
		if (outputLens[i] > 0) {
			memcpy(buf + pos, outputs[i], outputLens[i]);
			pos += outputLens[i];
		}
	}

	memcpy(buf + pos, locktime, sizeof(locktime));
	pos += sizeof(locktime);

	if (pos != needed) {
		free(buf);
		return -1;
	}

	byte firstHash[SHA256_DIGEST_LENGTH];
	byte finalHash[SHA256_DIGEST_LENGTH];

	SHA256(buf, needed, firstHash);
	SHA256(firstHash, SHA256_DIGEST_LENGTH, finalHash);

	free(buf);

	byte finalHashLE[32];
	for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
		finalHashLE[i] = finalHash[SHA256_DIGEST_LENGTH - 1 - i];
	}

	bytesToHexString(finalHashLE, SHA256_DIGEST_LENGTH, out);

	return 0;
}

/* Return: 0 on success; -1 on error.
 * Outputs via outTxid (33 bytes including null) and outRawhex.
 */
int spendP2wpkh(char outTxid[TXID_LEN * 2 + 1], char *outRawHex, size_t outRawHexCap, outpoint_t *outOP) {
	const unsigned long long FEE = 1000ULL;
	const unsigned long long AMT = 1000000ULL;

	if (!outTxid || !outRawHex || !outOP) {
		fprintf(stderr, "Error: invalid pointer\n");
		return -1;
	}

	VoutRecord *utxo = NULL;

	do {
		utxo = voutmap_popHead();
		if (!utxo) {
			fprintf(stderr, "Error: value of every utxo is smaller than amount + fee\n");
			return -1;
		}
	} while (utxo->valueSats < AMT + FEE);

	// build tx input
	byte inputBlob[TRANSACTION_INPUT_LEN];
	if (inputFromUtxo(utxo->outpoint.txid, utxo->outpoint.vout, inputBlob) != TRANSACTION_INPUT_LEN) {
		fprintf(stderr, "Error: inputFromUtxo() failed\n");
		return -1;
	}

	// build outputs: multisig P2WSH and change P2WPKH
	// derive pubkeys for multisig: use wallet privs function to get pubkeys from utxo derivation index
	// The helpers use getWalletPrivsForFirstNChildren/getPubFromPriv; here we assume access to the priv keys:
	// We'll derive pubKey1 = pub of utxo priv; pubKey2 use next child (derivationIndex+1) for simplicity.

	ChildKey *walletPrivs = NULL;
	if (getWalletPrivsForFirstNChildren(&walletPrivs, utxo->derivationIndex + 2) != 0) {
		fprintf(stderr, "Error: getWalletPrivsForFirstNChildren() failed\n");
		return -1;
	}

	byte priv1[PRIVATE_KEY_NUM_BYTES], priv2[PRIVATE_KEY_NUM_BYTES];
	memcpy(priv1, walletPrivs[utxo->derivationIndex].key, PRIVATE_KEY_NUM_BYTES);
	memcpy(priv2, walletPrivs[utxo->derivationIndex + 1].key, PRIVATE_KEY_NUM_BYTES);
	free(walletPrivs);

	byte pub1[PUB_KEY_COMPRESSED_LEN], pub2[PUB_KEY_COMPRESSED_LEN];
	getPubFromPriv(priv1, pub1);
	getPubFromPriv(priv2, pub2);

	// multisig redeem script and p2wsh program
	byte multisigScript[MULTISIG_SCRIPT_LEN];
	if (createMultisigScript(pub1, pub2, multisigScript) != MULTISIG_SCRIPT_LEN) {
		fprintf(stderr, "Error: createMultisigScript() failed\n");
		return -1;
	}

	byte multisigScriptPubKey[P2WSH_SCRIPT_PUB_KEY_LEN];
	if (getP2wshProgram(multisigScript, multisigScriptPubKey) != 0) {
		fprintf(stderr, "Error: getP2wshProgram() failed\n");
		return -1;
	}

	// change scriptPubKey (P2WPKH program from pub1) - use helper getP2wpkhProgram used in other helpers.
	byte *changeProg = malloc(P2WPKH_WITNESS_PROGRAM_NUM_BYTES);
	getP2wpkhProgram(pub1, 0, &changeProg);

	// outputs serialization
	byte multisigOutput[8 + 1 + P2WSH_SCRIPT_PUB_KEY_LEN];	// value(8) + scriptlen(1) + 34
	if (outputFromOptions(multisigScriptPubKey,
						  P2WSH_SCRIPT_PUB_KEY_LEN,
						  AMT,
						  multisigOutput) <= 0) {
		fprintf(stderr, "Error: outputFromOptions() for multisigOutput failed\n");
		free(changeProg);
		return -1;
	}

	byte   changeOutput[8 + 1 + P2WPKH_SCRIPT_PUB_KEY_LEN];
	uint64 changeSats = utxo->valueSats - AMT - FEE;
	if (outputFromOptions(changeProg,
						  P2WPKH_SCRIPT_PUB_KEY_LEN,
						  changeSats,
						  changeOutput) <= 0) {
		fprintf(stderr, "Error: outputFromOptions() for changeOutput failed\n");
		free(changeProg);
		return -1;
	}

	free(changeProg);

	// Prepare arrays for assemble/getTxid
	byte  *inputs[1]	= {inputBlob};
	size_t inputLens[1] = {TRANSACTION_INPUT_LEN};
	byte  *outputs[2];
	size_t outputLens[2];

	outputs[0]	  = multisigOutput;
	outputLens[0] = 8 + 1 + P2WSH_SCRIPT_PUB_KEY_LEN;
	outputs[1]	  = changeOutput;
	outputLens[1] = 8 + 1 + P2WPKH_SCRIPT_PUB_KEY_LEN;

	// Compute commitment hash (BIP-143) to sign for P2WPKH input
	byte sighash[SHA256_DIGEST_LENGTH];
	if (getCommitmentHash(utxo, pub1, pub2, AMT, sighash) <= 0) {
		fprintf(stderr, "Error: getCommitmentHash() failed\n");
		return -1;
	}

	// Build witness for input: P2WPKH (signature + pubkey)
	byte witnessBlob[P2WPKH_WITNESS_MAX_LEN];
	int	 witnessLen = getP2wpkhWitness(priv1, sighash, witnessBlob);
	if (witnessLen <= 0) {
		fprintf(stderr, "Error: getP2wpkhWitness() failed\n");
		return -1;
	}

	byte  *witnesses[1]	  = {witnessBlob};
	size_t witnessLens[1] = {(size_t)witnessLen};

	// Assemble final tx (with witness)
	byte finalTx[2000];
	int	 finalLen = assembleTransaction(inputs, inputLens, 1, outputs, outputLens, 2, witnesses, witnessLens, finalTx, sizeof(finalTx));
	if (finalLen <= 0) {
		fprintf(stderr, "Error: assembleTransaction() failed\n");
		return -1;
	}

	// Hex encode final_tx into out_rawhex
	extern void bytesToHexString(byte * b, size_t len, char *out_hex);
	if (outRawHexCap < (size_t)(finalLen * 2 + 1)) {
		fprintf(stderr, "Error: bytesToHexString() failed\n");
		return -1;
	}
	bytesToHexString(finalTx, (size_t)finalLen, outRawHex);

	// Compute txid (non-witness serialization)
	char txidHex[TXID_LEN * 2 + 1];
	if (getTxid(inputs, inputLens, 1, outputs, outputLens, 2, txidHex) != 0) {
		fprintf(stderr, "Error: getTxid() failed\n");
		return -1;
	}

	// txidHex is little-endian hex of non-witness serialization returned by getTxid().
	// Convert hex string to raw bytes in same order your map expects (big-endian raw bytes).
	for (int i = 0; i < TXID_LEN; ++i) {
		// txidHex is hex string MSB first; store raw bytes in newop.txid (big-endian)
		unsigned int bytev;
		sscanf(txidHex + (i * 2), "%2x", &bytev);
		outOP->txid[i] = (byte)bytev;
	}

	// Index of the multisig output in this tx: we placed it as outputs[0] above
	outOP->vout = 0;

	// Insert using the multisig output amount and scriptPubKey we created earlier
	if (voutmap_insert(outOP,
					   AMT,						  // value in sats for multisig output
					   multisigScriptPubKey,	  // pointer to scriptPubKey bytes
					   P2WSH_SCRIPT_PUB_KEY_LEN,  // length
					   utxo->derivationIndex) != 0) {
		fprintf(stderr, "Error: voutmap_insert() failed\n");
	}

	// Copy outputs
	strncpy(outTxid, txidHex, TXID_LEN * 2 + 1);
	outRawHex[finalLen * 2] = '\0';

	return 0;
}

static int makeOpReturnOutput(const char *ascii, byte *outOutput, size_t outCap) {
	size_t dataLen = strlen(ascii);
	if (dataLen > 80) return -1;  // standard limit

	// value = 0 (8 bytes), script pubkey: OP_RETURN (0x6a) + pushdata opcode + data
	byte   script[1 + 2 + 80];
	size_t scriptLen	= 0;
	script[scriptLen++] = 0x6a;	 // OP_RETURN

	if (dataLen < 0x4c) {
		script[scriptLen++] = (byte)dataLen;
	} else if (dataLen <= 0xff) {
		script[scriptLen++] = 0x4c;
		script[scriptLen++] = (byte)dataLen;
	} else {
		return -1;
	}

	memcpy(script + scriptLen, ascii, dataLen);
	scriptLen += dataLen;

	// call outputFromOptions with value 0
	int wl = outputFromOptions(script, scriptLen, 0ULL, outOutput);

	return wl;
}

int signDigestWithPriv(const byte priv[PRIVATE_KEY_NUM_BYTES], const byte digest[32], byte *outSig, size_t outCap) {
	if (!priv || !digest || !outSig) return -1;
	if (outCap < 74) return -1;	 // conservative minimum (DER max 72 + 1 sighash)

	// Prefer a global/reused context in real code; create/destroy here for simplicity.
	secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
	if (!ctx) return -1;

	secp256k1_ecdsa_signature sig;
	if (!secp256k1_ecdsa_sign(ctx, &sig, digest, priv, NULL, NULL)) {
		secp256k1_context_destroy(ctx);
		return -1;
	}

	// Normalize to lower-S form
	secp256k1_ecdsa_signature_normalize(ctx, &sig, &sig);

	byte   der[72];
	size_t der_len = sizeof(der);
	if (!secp256k1_ecdsa_signature_serialize_der(ctx, der, &der_len, &sig)) {
		secp256k1_context_destroy(ctx);
		return -1;
	}

	if (der_len + 1 > outCap) {
		secp256k1_context_destroy(ctx);
		return -1;
	}

	memcpy(outSig, der, der_len);
	outSig[der_len]	 = 0x01;  // SIGHASH_ALL
	size_t total_len = der_len + 1;

	secp256k1_context_destroy(ctx);
	return (int)total_len;
}

// Write Bitcoin CompactSize into buf. Returns bytes written or -1 on error.
static int compactWrite(byte *buf, size_t bufcap, uint64_t v) {
	if (bufcap == 0) return -1;
	if (v < 0xFD) {
		if (bufcap < 1) return -1;
		buf[0] = (byte)(v & 0xFF);
		return 1;
	} else if (v <= 0xFFFF) {
		if (bufcap < 3) return -1;
		buf[0] = 0xFD;
		buf[1] = (byte)(v & 0xFF);
		buf[2] = (byte)((v >> 8) & 0xFF);
		return 3;
	} else if (v <= 0xFFFFFFFF) {
		if (bufcap < 5) return -1;
		buf[0] = 0xFE;
		buf[1] = (byte)(v & 0xFF);
		buf[2] = (byte)((v >> 8) & 0xFF);
		buf[3] = (byte)((v >> 16) & 0xFF);
		buf[4] = (byte)((v >> 24) & 0xFF);
		return 5;
	} else {
		if (bufcap < 9) return -1;
		buf[0] = 0xFF;
		for (int i = 0; i < 8; ++i) buf[1 + i] = (byte)((v >> (8 * i)) & 0xFF);
		return 9;
	}
}

/* Compute BIP-143 sighash (double-SHA256 preimage) for single-input P2WSH SIGHASH_ALL.
   Params:
	 - foundRec: VoutRecord* for the UTXO spent (provides outpoint.txid[32] in big-endian/raw hex order and vout)
	 - scriptCode: redeem script bytes (no length prefix)
	 - scriptCodeLen: length of redeem script
	 - amount: value of UTXO in satoshis
	 - out32: 32-byte buffer to receive dsha256(preimage)
	 - outputs: array of pointers to each serialized output (each must be value(8LE)||compactSize(scriptLen)||script)
	 - outputLens: lengths for each outputs[i]
	 - outputsCount: number of outputs
   Returns >0 on success, <=0 on error.
*/
int getCommitmentHashForP2wsh(const VoutRecord *foundRec,
							  const byte	   *scriptCode,
							  int				scriptCodeLen,
							  uint64_t			amount,
							  byte				out32[32],
							  const byte	  **outputs,
							  const size_t	   *outputLens,
							  size_t			outputsCount) {
	if (!foundRec || !scriptCode || scriptCodeLen <= 0 || !out32 || !outputs || !outputLens || outputsCount == 0) return -1;

	byte tmp[32];

	/* 1) hashPrevouts (double-sha256 of all outpoints: txid LE || vout LE) */
	byte   prevoutsBuf[36];
	size_t ppos = 0;
	for (int i = TXID_LEN - 1; i >= 0; --i) prevoutsBuf[ppos++] = foundRec->outpoint.txid[i];
	uint32_t voutle		= (uint32_t)foundRec->outpoint.vout;
	prevoutsBuf[ppos++] = (byte)(voutle & 0xFF);
	prevoutsBuf[ppos++] = (byte)((voutle >> 8) & 0xFF);
	prevoutsBuf[ppos++] = (byte)((voutle >> 16) & 0xFF);
	prevoutsBuf[ppos++] = (byte)((voutle >> 24) & 0xFF);
	SHA256(prevoutsBuf, ppos, tmp);
	SHA256(tmp, 32, tmp);
	byte hashPrevouts[32];
	memcpy(hashPrevouts, tmp, 32);

	/* 2) hashSequence: assume single-input sequence 0xFFFFFFFF */
	byte	 seqBuf[4];
	uint32_t sequence = 0xFFFFFFFFu;
	seqBuf[0]		  = (byte)(sequence & 0xFF);
	seqBuf[1]		  = (byte)((sequence >> 8) & 0xFF);
	seqBuf[2]		  = (byte)((sequence >> 16) & 0xFF);
	seqBuf[3]		  = (byte)((sequence >> 24) & 0xFF);
	SHA256(seqBuf, 4, tmp);
	SHA256(tmp, 32, tmp);
	byte hashSequence[32];
	memcpy(hashSequence, tmp, 32);

	/* 3) hashOutputs: double-sha256 of concatenated outputs (must match final tx non-witness outputs exactly) */
	SHA256_CTX ctx;
	SHA256_Init(&ctx);
	for (size_t i = 0; i < outputsCount; ++i) {
		SHA256_Update(&ctx, outputs[i], outputLens[i]);
	}
	SHA256_Final(tmp, &ctx);
	SHA256(tmp, 32, tmp);
	byte hashOutputs[32];
	memcpy(hashOutputs, tmp, 32);

	/* Build preimage */
	byte   pre[1024];
	size_t pos	   = 0;
	uint32 version = 2;
	pre[pos++]	   = (byte)(version & 0xFF);
	pre[pos++]	   = (byte)((version >> 8) & 0xFF);
	pre[pos++]	   = (byte)((version >> 16) & 0xFF);
	pre[pos++]	   = (byte)((version >> 24) & 0xFF);

	memcpy(pre + pos, hashPrevouts, 32);
	pos += 32;
	memcpy(pre + pos, hashSequence, 32);
	pos += 32;

	for (int i = TXID_LEN - 1; i >= 0; --i) pre[pos++] = foundRec->outpoint.txid[i];
	pre[pos++] = (byte)(foundRec->outpoint.vout & 0xFF);
	pre[pos++] = (byte)((foundRec->outpoint.vout >> 8) & 0xFF);
	pre[pos++] = (byte)((foundRec->outpoint.vout >> 16) & 0xFF);
	pre[pos++] = (byte)((foundRec->outpoint.vout >> 24) & 0xFF);

	byte vbuf[9];
	int	 vblen = compactWrite(vbuf, sizeof(vbuf), (uint64)scriptCodeLen);
	if (vblen < 0) return -1;
	memcpy(pre + pos, vbuf, vblen);
	pos += vblen;
	memcpy(pre + pos, scriptCode, (size_t)scriptCodeLen);
	pos += scriptCodeLen;

	uint64 amount_le = amount;
	for (int i = 0; i < 8; ++i) pre[pos++] = (byte)((amount_le >> (8 * i)) & 0xFF);

	uint32 seq_le = sequence;
	pre[pos++]	  = (byte)(seq_le & 0xFF);
	pre[pos++]	  = (byte)((seq_le >> 8) & 0xFF);
	pre[pos++]	  = (byte)((seq_le >> 16) & 0xFF);
	pre[pos++]	  = (byte)((seq_le >> 24) & 0xFF);

	memcpy(pre + pos, hashOutputs, 32);
	pos += 32;

	pre[pos++] = 0x00;
	pre[pos++] = 0x00;
	pre[pos++] = 0x00;
	pre[pos++] = 0x00;
	pre[pos++] = 0x01;
	pre[pos++] = 0x00;
	pre[pos++] = 0x00;
	pre[pos++] = 0x00;

	SHA256(pre, pos, tmp);
	SHA256(tmp, 32, out32);
	return 1;
}

/* spendP2wsh: builds and signs a single-input tx spending a P2WSH multisig UTXO.
   Returns 0 on success, -1 on error. Produces outTxid (hex) and outRawHex (hex full tx).
   Expects helper semantics matching your codebase.
*/
int spendP2wsh(char outTxid[TXID_LEN * 2 + 1], char *outRawHex, size_t outRawHexCap, outpoint_t *inMultisigOp) {
	if (!outRawHex || !inMultisigOp) return -1;

	const uint64 FEE = 1000ULL;
	const uint64 AMT = 0ULL;

	byte inputBlob[TRANSACTION_INPUT_LEN];
	if (inputFromUtxo(inMultisigOp->txid, inMultisigOp->vout, inputBlob) != TRANSACTION_INPUT_LEN) return -1;

	VoutRecord *foundRec = voutmap_find(inMultisigOp);
	if (!foundRec) return -1;
	uint64 utxoValue	   = foundRec->valueSats;
	int	   derivationIndex = foundRec->derivationIndex;

	if (utxoValue < AMT + FEE) return -1;

	ChildKey *walletPrivs = NULL;
	if (getWalletPrivsForFirstNChildren(&walletPrivs, derivationIndex + 2) != 0) return -1;
	byte priv1[PRIVATE_KEY_NUM_BYTES], priv2[PRIVATE_KEY_NUM_BYTES];
	memcpy(priv1, walletPrivs[derivationIndex].key, PRIVATE_KEY_NUM_BYTES);
	memcpy(priv2, walletPrivs[derivationIndex + 1].key, PRIVATE_KEY_NUM_BYTES);
	free(walletPrivs);

	byte pub1[PUB_KEY_COMPRESSED_LEN], pub2[PUB_KEY_COMPRESSED_LEN];
	getPubFromPriv(priv1, pub1);
	getPubFromPriv(priv2, pub2);

	byte *changeProg = malloc(P2WPKH_WITNESS_PROGRAM_NUM_BYTES);
	if (!changeProg) return -1;
	getP2wpkhProgram(pub1, 0, &changeProg);

	const char *name = "jiura";
	byte		opReturnBuf[512];
	int			opRetLen = makeOpReturnOutput(name, opReturnBuf, sizeof(opReturnBuf));
	if (opRetLen <= 0) {
		free(changeProg);
		return -1;
	}

	uint64 changeSats = utxoValue - AMT - FEE;
	byte   changeBuf[256];
	int	   changeLen = outputFromOptions(changeProg, P2WPKH_SCRIPT_PUB_KEY_LEN, changeSats, changeBuf);
	free(changeProg);
	if (changeLen <= 0) return -1;

	byte redeemScript[128];
	int	 redeemScriptLen = createMultisigScript(pub1, pub2, redeemScript);
	if (redeemScriptLen <= 0) return -1;

	const byte *outputs[2];
	size_t		outputLens[2];
	outputs[0]	  = opReturnBuf;
	outputLens[0] = (size_t)opRetLen;
	outputs[1]	  = changeBuf;
	outputLens[1] = (size_t)changeLen;

	byte sighash[32];
	if (getCommitmentHashForP2wsh(foundRec, redeemScript, redeemScriptLen, utxoValue, sighash, outputs, outputLens, 2) <= 0) {
		return -1;
	}

	byte sig1[96], sig2[96];
	int	 sig1Len = signDigestWithPriv(priv1, sighash, sig1, sizeof(sig1));
	int	 sig2Len = signDigestWithPriv(priv2, sighash, sig2, sizeof(sig2));
	if (sig1Len <= 0 || sig2Len <= 0) return -1;
	if (sig1[sig1Len - 1] != 0x01) sig1[sig1Len++] = 0x01;
	if (sig2[sig2Len - 1] != 0x01) sig2[sig2Len++] = 0x01;

	size_t maxW = 1024;
	byte   witnessBlob[1024];
	size_t wpos = 0;
	int	   w;
	w = compactWrite(witnessBlob + wpos, maxW - wpos, 4);
	if (w < 0) return -1;
	wpos += w;
	w = compactWrite(witnessBlob + wpos, maxW - wpos, 0);
	if (w < 0) return -1;
	wpos += w;
	w = compactWrite(witnessBlob + wpos, maxW - wpos, (uint64_t)sig1Len);
	if (w < 0) return -1;
	wpos += w;
	memcpy(witnessBlob + wpos, sig1, sig1Len);
	wpos += sig1Len;
	w = compactWrite(witnessBlob + wpos, maxW - wpos, (uint64_t)sig2Len);
	if (w < 0) return -1;
	wpos += w;
	memcpy(witnessBlob + wpos, sig2, sig2Len);
	wpos += sig2Len;
	w = compactWrite(witnessBlob + wpos, maxW - wpos, (uint64_t)redeemScriptLen);
	if (w < 0) return -1;
	wpos += w;
	memcpy(witnessBlob + wpos, redeemScript, redeemScriptLen);
	wpos += redeemScriptLen;

	byte   finalTx[4096];
	byte  *inputs[]		 = {inputBlob};
	size_t inputLens[]	 = {TRANSACTION_INPUT_LEN};
	byte  *witnesses[]	 = {witnessBlob};
	size_t witnessLens[] = {wpos};
	int	   finalLen		 = assembleTransaction((byte **)inputs, inputLens, 1, (byte **)outputs, outputLens, 2, (byte **)witnesses, witnessLens, finalTx, sizeof(finalTx));
	if (finalLen <= 0) return -1;

	if (outRawHexCap < (size_t)(finalLen * 2 + 1)) return -1;
	bytesToHexString(finalTx, (size_t)finalLen, outRawHex);

	char txidHex[TXID_LEN * 2 + 1];
	if (getTxid((byte **)inputs, inputLens, 1, (byte **)outputs, outputLens, 2, txidHex) != 0) return -1;
	strncpy(outTxid, txidHex, TXID_LEN * 2 + 1);
	outRawHex[finalLen * 2] = '\0';

	outpoint_t newOp;
	for (int i = 0; i < TXID_LEN; ++i) {
		unsigned int b;
		sscanf(txidHex + (i * 2), "%2x", &b);
		newOp.txid[i] = (byte)b;
	}

	newOp.vout = 1;
	voutmap_insert(&newOp, changeSats, NULL, 0, derivationIndex);

	return 0;
}

int main() {
	int resultCode = 0;

	ChildKey *walletPrivs = NULL;
	if (getWalletPrivsForFirstNChildren(&walletPrivs, MAX_CHILDREN_KEYS) != 0) {
		fprintf(stderr, "Error: getWalletPrivsForFirstNChildren() failed\n");
		exit(EXIT_FAILURE);
	}

	char *wpMap[WPMAP_CAP];
	if (createWpMap(walletPrivs, MAX_CHILDREN_KEYS, &wpMap) != 0) {
		fprintf(stderr, "Error: createWpMap() failed\n");
		exit(EXIT_FAILURE);
	}

	// uint64 balance = recoverBalanceForWitnessPrograms(wpMap);

	// getUtxos() inserts values into global vouts map.
	// It can be accessed with pointer voutMapHead.
	// For this program, voutmap_popHead() is enough.
	// Should work on making this clearer later.
	if (getUtxos(wpMap) != 0) {
		exit(EXIT_FAILURE);
	}

	if (voutMapLen <= 0) {
		exit(EXIT_FAILURE);
	}

	// VoutRecord *utxo = voutmap_popHead();
	//
	// size_t transactionOutputLen = sizeof(utxo->valueSats) + 1 + P2WPKH_SCRIPT_PUB_KEY_LEN;
	// byte   transactionOutput[transactionOutputLen];
	// resultCode = outputFromOptions(utxo->scriptPubKey,
	// 							   utxo->valueSats,
	// 							   transactionOutput);
	// if (resultCode != transactionOutputLen) {
	// 	fprintf(stderr, "Error: outputFromOptions() failed with code %d\n", resultCode);
	// 	exit(EXIT_FAILURE);
	// }
	//
	// byte pubKey1[PUB_KEY_COMPRESSED_LEN], pubKey2[PUB_KEY_COMPRESSED_LEN];
	//
	// getPubFromPriv(walletPrivs[0].key, pubKey1);
	// getPubFromPriv(walletPrivs[1].key, pubKey2);
	//
	// uint64 multisigSats = 1000000;	// 0.01 BTC
	//
	// byte commitmentHash[SHA256_DIGEST_LENGTH];
	// resultCode = getCommitmentHash(utxo,
	// 							   pubKey1,
	// 							   pubKey2,
	// 							   multisigSats,
	// 							   commitmentHash);
	// if (resultCode != SHA256_DIGEST_LENGTH) {
	// 	fprintf(stderr, "Error: getCommitmentHash() failed with code %d\n", resultCode);
	// 	exit(EXIT_FAILURE);
	// }
	//
	// byte   p2wpkhWitness[P2WPKH_WITNESS_MAX_LEN];
	// size_t p2wpkhWitnessLen = getP2wpkhWitness(walletPrivs[0].key,
	// 										   commitmentHash,
	// 										   p2wpkhWitness);
	// if (p2wpkhWitnessLen == -1) {
	// 	fprintf(stderr, "Error: getP2wpkhWitness() failed with code %d\n", resultCode);
	// 	exit(EXIT_FAILURE);
	// }
	//
	// byte   multisigScript[MULTISIG_SCRIPT_LEN];
	// size_t multisigScriptLen = createMultisigScript(pubKey1, pubKey2, multisigScript);
	// if (multisigScriptLen != MULTISIG_SCRIPT_LEN) {
	// 	fprintf(stderr, "Error: couldn't create multisig script\n");
	// 	return -1;
	// }
	//
	// byte   p2wshWitness[P2WSH_WITNESS_MAX_LEN];
	// size_t p2wshWitnessLen = getP2wshWitness(walletPrivs[0].key,
	// 										 walletPrivs[1].key,
	// 										 commitmentHash,
	// 										 multisigScript,
	// 										 p2wshWitness);
	// if (p2wshWitnessLen == -1) {
	// 	fprintf(stderr, "Error: getP2wshWitness() failed with code %d\n", resultCode);
	// 	exit(EXIT_FAILURE);
	// }
	//
	// // Build input blob: [32-byte txid][4-byte vout LE][scriptSig_len=0x00][4-byte sequence LE]
	// byte   inputBlob[TXID_LEN + sizeof(uint32) + 1 + 4];
	// size_t ibByteCounter = 0;
	//
	// // txid: copy as-is from utxo->outpoint.txid (32 bytes)
	// memcpy(inputBlob + ibByteCounter, utxo->outpoint.txid, TXID_LEN);
	// ibByteCounter += TXID_LEN;
	//
	// // vout: 4-byte little-endian
	// uint32 vout_le = utxo->outpoint.vout;
	// for (uint8 i = 0; i < 4; ++i) {
	// 	inputBlob[ibByteCounter++] = (byte)(vout_le & 0xFF);
	// 	vout_le >>= 8;
	// }
	//
	// // empty scriptSig length varint = 0x00
	// inputBlob[ibByteCounter++] = 0x00;
	//
	// // sequence
	// uint32 seq = (uint32)(0xFFFFFFFFu);
	// for (uint8 i = 0; i < 4; ++i) {
	// 	inputBlob[ibByteCounter++] = (byte)(seq & 0xFF);
	// 	seq >>= 8;
	// }
	//
	// size_t inputBlobLen = ibByteCounter;
	//
	// // Prepare arrays for assembleTransaction/getTxid
	// byte  *inputs_arr[1];
	// size_t input_lens_arr[1];
	//
	// byte  *outputs_arr[1];
	// size_t output_lens_arr[1];
	//
	// byte  *witnesses_arr[1];
	// size_t witness_lens_arr[1];
	//
	// inputs_arr[0]	  = inputBlob;
	// input_lens_arr[0] = inputBlobLen;
	//
	// outputs_arr[0]	   = transactionOutput;
	// output_lens_arr[0] = transactionOutputLen;
	//
	// // Choose witness: p2wshWitness (multisig) or p2wpkhWitness
	// witnesses_arr[0]	= p2wpkhWitness;
	// witness_lens_arr[0] = p2wpkhWitnessLen;
	// // witnesses_arr[0]  = p2wshWitness;
	// // witness_lens_arr[0] = p2wshWitnessLen;
	//
	// // Compute txid (reversed-hex as shown by explorers)
	// char txidHex[TXID_LEN * 2 + 1];	 // 64 chars + NUL
	// if (getTxid(inputs_arr, input_lens_arr, 1,
	// 			outputs_arr, output_lens_arr, 1,
	// 			txidHex) != 0) {
	// 	fprintf(stderr, "Error: getTxid failed\n");
	// 	exit(EXIT_FAILURE);
	// }
	//
	// byte	txBuf[2048];
	// ssize_t txLen = assembleTransaction(
	// 	inputs_arr, input_lens_arr, 1,
	// 	outputs_arr, output_lens_arr, 1,
	// 	witnesses_arr, witness_lens_arr,
	// 	txBuf, sizeof(txBuf));
	//
	// if (txLen < 0) {
	// 	fprintf(stderr, "Error: assembleTransaction failed\n");
	// 	exit(EXIT_FAILURE);
	// }
	//
	// char txHex[txLen * 2 + 1];
	// bytesToHexString(txBuf, (size_t)txLen, txHex);
	// printf("rawtx: %s\n", txHex);

	char   txid1[TXID_LEN * 2 + 1];
	size_t rawcap = 4000;
	char   raw1[rawcap];

	outpoint_t newOP;

	if (spendP2wpkh(txid1, raw1, rawcap, &newOP) != 0) {
		fprintf(stderr, "Error: spendP2wpkh() failed\n");
		return -1;
	}
	printf("%s\n", raw1);  // raw hex of tx1

	// Spend the created 2-of-2 p2wsh utxo created by tx1
	char txid2[TXID_LEN * 2 + 1];
	char raw2[rawcap];

	if (spendP2wsh(txid2, raw2, rawcap, &newOP) != 0) {
		fprintf(stderr, "Error: spendP2wsh() failed\n");
		return -1;
	}

	printf("%s\n", raw2);  // raw hex of tx2

	// Cleanup
	voutmap_free();
	wpmap_free(wpMap);

	free(walletPrivs);

	return 0;
}
