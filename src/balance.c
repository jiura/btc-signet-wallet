#include "maps/wpmap.h"

#include "wallet.c"

#if !defined(DEBUG)
#define DEBUG 0
#endif

#if DEBUG
#define MAX_CHILDREN_KEYS 5
#else
#define MAX_CHILDREN_KEYS 2000
#endif

int main() {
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
	ChildKey *walletPrivs;
	if (getWalletPrivsForFirstNChildren(&walletPrivs, MAX_CHILDREN_KEYS) != 0) {
		exit(EXIT_FAILURE);
	}

	char *wpMap[WPMAP_CAP];
	if (createWpMap(walletPrivs, MAX_CHILDREN_KEYS, &wpMap) != 0) {
		exit(EXIT_FAILURE);
	}

	uint64 balance = recoverBalanceForWitnessPrograms(wpMap);

	char buf[32];
	if (satsUint64ToBtcStr(balance, buf, sizeof buf) != 0) {
		exit(EXIT_FAILURE);
	}

	// Cleanup
	free(walletPrivs);
	wpmap_free(wpMap);

	printf("%s %s", WALLET_NAME, buf);
#endif
	return 0;
}
