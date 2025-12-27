#ifndef WPMAP_H
#define WPMAP_H

//	A simple map tailor-made for the 2000 witness programs

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "../types.h"

#define WPMAP_MAX_ITEMS 2000
#define WPMAP_KEY_LEN 45  // 44 hex chars (22 bytes) + '\0'
#define WPMAP_CAP 4096	  // smallest power of two >= 2 * WPMAP_MAX_ITEMS

/* Simple djb2 hash over WPMAP_KEY_LEN - 1 chars (ignoring null terminator) */
uint64 hash64(const char key[WPMAP_KEY_LEN]) {
	uint64 h = 5381;

	for (int i = 0; i < WPMAP_KEY_LEN - 1; ++i)
		h = ((h << 5) + h) + (byte)key[i];

	return h;
}

/* Public callers still use char* map[WPMAP_CAP] array.
 * Internally allocates wpmap_rec_t and store its pointer in those slots.
 */

/* Value struct that callers may supply.  Start with derivation_index; extend later. */
typedef struct {
	uint32 derivationIndex;
} wpmap_value_t;

/* Internal record stored in each allocated slot. */
typedef struct {
	char		   key[WPMAP_KEY_LEN]; /* null-terminated key copy */
	wpmap_value_t *value;			   /* pointer to value (may be NULL) */
} wpmap_rec_t;

/* Initialize map */
void wpmap_init(char *map[WPMAP_CAP]) {
	for (int i = 0; i < WPMAP_CAP; ++i)
		map[i] = NULL;
}

/* Returns 1 if inserted, 0 if already present, -1 on malloc error.
 * When inserting via this function we allocate a record with value = NULL.
 * (so existing callers that don't provide a value keep working)
 */
int wpmap_insert(char *map[WPMAP_CAP], const char key[WPMAP_KEY_LEN]) {
	uint64	 h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPMAP_CAP - 1));

	for (unsigned probe = 0; probe < WPMAP_CAP; ++probe) {
		char *slot = map[idx];

		if (slot == NULL) {
			wpmap_rec_t *rec = malloc(sizeof(*rec));

			if (!rec) return -1;

			memcpy(rec->key, key, WPMAP_KEY_LEN);
			rec->value = NULL;
			map[idx]   = (char *)rec;

			return 1;
		}

		wpmap_rec_t *rec = (wpmap_rec_t *)slot;

		if (memcmp(rec->key, key, WPMAP_KEY_LEN) == 0)
			return 0;

		idx = (idx + 1) & (WPMAP_CAP - 1);
	}

	return -1;
}

/* Insertion function that stores a value pointer together with the key.
 * Value may be NULL (acceptable).
 * Returns 1 if inserted, 0 if already present (does NOT replace existing value), -1 on malloc error.
 * If key already present, the function leaves the existing value intact and returns 0.
 */
int wpmap_insertWithValue(char *map[WPMAP_CAP], const char key[WPMAP_KEY_LEN], wpmap_value_t *value) {
	uint64	 h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPMAP_CAP - 1));

	for (unsigned probe = 0; probe < WPMAP_CAP; ++probe) {
		char *slot = map[idx];

		if (slot == NULL) {
			wpmap_rec_t *rec = malloc(sizeof(*rec));

			if (!rec)
				return -1;

			memcpy(rec->key, key, WPMAP_KEY_LEN);
			rec->value = value;
			map[idx]   = (char *)rec;

			return 1;
		}

		wpmap_rec_t *rec = (wpmap_rec_t *)slot;
		if (memcmp(rec->key, key, WPMAP_KEY_LEN) == 0)
			return 0;

		idx = (idx + 1) & (WPMAP_CAP - 1);
	}

	return -1;
}

/* Returns 1 if present, 0 if not */
int wpmap_contains(char *map[WPMAP_CAP], const char key[WPMAP_KEY_LEN]) {
	uint64	 h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPMAP_CAP - 1));

	for (unsigned probe = 0; probe < WPMAP_CAP; ++probe) {
		char *slot = map[idx];

		if (slot == NULL)
			return 0;

		wpmap_rec_t *rec = (wpmap_rec_t *)slot;

		if (memcmp(rec->key, key, WPMAP_KEY_LEN) == 0)
			return 1;

		idx = (idx + 1) & (WPMAP_CAP - 1);
	}

	return 0;
}

/* Retrieve the stored value pointer for a key.
 * Returns the value pointer if found (may be NULL if inserted with NULL data).
 * Returns NULL if key not found.
 * Note: because value pointers may legitimately be NULL, callers should use wpmap_contains()
 * if they need to distinguish "key present with NULL value" vs "key absent".
 */
wpmap_value_t *wpmap_find(char *map[WPMAP_CAP], const char key[WPMAP_KEY_LEN]) {
	uint64	 h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPMAP_CAP - 1));

	for (unsigned probe = 0; probe < WPMAP_CAP; ++probe) {
		char *slot = map[idx];

		if (slot == NULL)
			return NULL;

		wpmap_rec_t *rec = (wpmap_rec_t *)slot;

		if (memcmp(rec->key, key, WPMAP_KEY_LEN) == 0)
			return rec->value;

		idx = (idx + 1) & (WPMAP_CAP - 1);
	}

	return NULL;
}

/* Set the derivation index for key.
 * Returns 1 if key exists and rec->value is non-NULL, 0 otherwise.
 */
int wpmap_setIndex(char *map[WPMAP_CAP], const char key[WPMAP_KEY_LEN], uint32 index) {
	uint64	 h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPMAP_CAP - 1));

	for (unsigned probe = 0; probe < WPMAP_CAP; ++probe) {
		char *slot = map[idx];

		if (slot == NULL) return 0;

		wpmap_rec_t *rec = (wpmap_rec_t *)slot;

		if (memcmp(rec->key, key, WPMAP_KEY_LEN) == 0) {
			if (rec->value == NULL) return 0;

			rec->value->derivationIndex = index;
			return 1;
		}

		idx = (idx + 1) & (WPMAP_CAP - 1);
	}

	return 0;
}

/* Get the derivation index for key.
 * Returns 1 and writes *out_index if found and rec->value is non-NULL; returns 0 otherwise.
 */
int wpmap_getIndex(char *map[WPMAP_CAP], const char key[WPMAP_KEY_LEN], uint32 *out_index) {
	uint64	 h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPMAP_CAP - 1));

	for (unsigned probe = 0; probe < WPMAP_CAP; ++probe) {
		char *slot = map[idx];

		if (slot == NULL) return 0;

		wpmap_rec_t *rec = (wpmap_rec_t *)slot;

		if (memcmp(rec->key, key, WPMAP_KEY_LEN) == 0) {
			if (rec->value == NULL) return 0;

			*out_index = rec->value->derivationIndex;
			return 1;
		}

		idx = (idx + 1) & (WPMAP_CAP - 1);
	}

	return 0;
}

void wpmap_free(char *map[WPMAP_CAP]) {
	for (int i = 0; i < WPMAP_CAP; ++i) {
		free(map[i]);
		map[i] = NULL;
	}
}

#endif
