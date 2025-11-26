#include <omp.h>
#include <stdlib.h>
#include <string.h>

#include "yyjson.h"

#include "types.h"

#include "wpset.c"
#include "wallet.c"
#include "cli.c"

#if !defined(DEBUG)
#define DEBUG 0
#endif

#define WALLET_NAME "wallet_069"
#define EXTENDED_PRIVATE_KEY "REDACTED"

#define ONE_MB 1024 * 1024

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

	printf("%s %.8f", WALLET_NAME, balance);
}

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
