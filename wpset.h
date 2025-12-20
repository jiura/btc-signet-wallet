#ifndef WPSET_H
#define WPSET_H

/* A simple set tailor-made for the 2000 witness programs */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define WPSET_MAX_ITEMS 2000
#define WPSET_KEY_LEN 45  // 44 hex chars (22 bytes) + '\0'
#define WPSET_CAP 4096	  // Smallest power of two that is >= 2 * WPSET_MAX_ITEMS.
						  // Higher cap that is power of two to guarantee fast probing.

// Simple djb2 hash over WPSET_KEY_LEN - 1 chars (ignoring null terminator)
static uint64_t hash64(const char key[WPSET_KEY_LEN]) {
	uint64_t h = 5381;

	for (int i = 0; i < WPSET_KEY_LEN-1; ++i)
		h = ((h << 5) + h) + (uint8_t)key[i];

	return h;
}

void wpset_init(char *set[WPSET_CAP]) {
	for (int i = 0; i < WPSET_CAP; ++i)
		set[i] = NULL;
}

// Returns 1 if inserted, 0 if already present, -1 on malloc error
int wpset_insert(char *set[WPSET_CAP], const char key[WPSET_KEY_LEN]) {
	uint64_t h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPSET_CAP - 1));

	for (unsigned probe = 0; probe < WPSET_CAP; ++probe) {
		char *slot = set[idx];

		if (slot == NULL) {
			char *copy = malloc(WPSET_KEY_LEN);

			if (!copy)
				return -1;

			memcpy(copy, key, WPSET_KEY_LEN);
			set[idx] = copy;

			return 1;
		}

		if (memcmp(slot, key, WPSET_KEY_LEN) == 0)
			return 0;

		idx = (idx + 1) & (WPSET_CAP - 1);
	}

	return -1;
}

// Returns 1 if present, 0 if not
uint8_t wpset_contains(char *set[WPSET_CAP], const char key[WPSET_KEY_LEN]) {
	uint64_t h	 = hash64(key);
	unsigned idx = (unsigned)(h & (WPSET_CAP - 1));

	for (unsigned probe = 0; probe < WPSET_CAP; ++probe) {
		char *slot = set[idx];

		if (slot == NULL)
			return 0;

		if (memcmp(slot, key, WPSET_KEY_LEN) == 0)
			return 1;

		idx = (idx + 1) & (WPSET_CAP - 1);
	}

	return 0;
}

void wpset_free(char *set[WPSET_CAP]) {
	for (int i = 0; i < WPSET_CAP; ++i) {
		free(set[i]);
		set[i] = NULL;
	}
}

#endif
