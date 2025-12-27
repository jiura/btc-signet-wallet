#ifndef VOUTMAP_H
#define VOUTMAP_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../include/uthash.h"

#include "../types.h"

typedef struct {
	byte   txid[32];  // raw txid bytes (big-endian hex->bytes)
	uint32 vout;	  // host-endian
} outpoint_t;

typedef struct {
	outpoint_t outpoint;   // key (36 bytes)
	uint64	   valueSats;  // amount in satoshis
						   //
	byte  *scriptPubKey;   // raw bytes (malloc'd), scriptpubkey_len bytes
	size_t scriptPubKeyLen;

	int derivationIndex;

	UT_hash_handle hh;	// makes this structure hashable
} VoutRecord;

// Head pointer
VoutRecord *voutMapHead = NULL;
size_t		voutMapLen	= 0;

// Add/replace a VoutRecord. Caller may pass scriptPubKey buffer.
int voutmap_insert(const outpoint_t *op,
				   uint64			 valueSats,
				   const byte		*scriptPubKey,
				   size_t			 scriptPubKeyLen,
				   int				 derivationIndex) {
	VoutRecord *record = NULL;

	HASH_FIND(hh, voutMapHead, op, sizeof(outpoint_t), record);

	if (record) {
		free(record->scriptPubKey);

		record->scriptPubKey	= NULL;
		record->scriptPubKeyLen = 0;
	} else {
		record = calloc(1, sizeof(*record));

		if (!record) return -1;

		memcpy(&record->outpoint, op, sizeof(outpoint_t));

		HASH_ADD(hh, voutMapHead, outpoint, sizeof(outpoint_t), record);
	}

	record->valueSats		= valueSats;
	record->derivationIndex = derivationIndex;

	if (scriptPubKeyLen) {
		record->scriptPubKey = malloc(scriptPubKeyLen);

		if (!record->scriptPubKey)
			return -1;

		memcpy(record->scriptPubKey, scriptPubKey, scriptPubKeyLen);

		record->scriptPubKeyLen = scriptPubKeyLen;
	} else {
		record->scriptPubKey	= NULL;
		record->scriptPubKeyLen = 0;
	}

	return 0;
}

// Remove a VoutRecord by outpoint. Returns 1 if removed, 0 if not found.
int voutmap_remove(const outpoint_t *op) {
	VoutRecord *record = NULL;

	HASH_FIND(hh, voutMapHead, op, sizeof(outpoint_t), record);

	if (!record) return 0;

	HASH_DEL(voutMapHead, record);

	free(record->scriptPubKey);
	free(record);

	return 1;
}

// Find a VoutRecord by outpoint. Returns pointer (do not free).
VoutRecord *voutmap_find(const outpoint_t *op) {
	VoutRecord *record = NULL;

	HASH_FIND(hh, voutMapHead, op, sizeof(outpoint_t), record);

	return record;
}

// Pop any one VoutRecord from map (remove and return pointer). Caller must free scriptpubkey and struct when done.
VoutRecord *voutmap_popHead() {
	VoutRecord *record = voutMapHead;

	if (!record) return NULL;

	HASH_DEL(voutMapHead, record);

	return record;
}

// Free all entries
void voutmap_free() {
	VoutRecord *current, *tmp;

	HASH_ITER(hh, voutMapHead, current, tmp) {
		HASH_DEL(voutMapHead, current);
		free(current->scriptPubKey);
		free(current);
	}

	voutMapHead = NULL;
}

#endif	// VOUTMAP_H
