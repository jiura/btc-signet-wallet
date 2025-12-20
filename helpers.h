#ifndef HELPERS_H
#define HELPERS_H

#include <stdio.h>

#include "types.h"

void printBytesInHex(byte *bytes, size_t len) {
	for (int i = 0; i < len; ++i) printf("%02x ", bytes[i]);
}

// Caller is responsible for ensuring result can fit bytesLen * 2 + 1
// (each byte becomes two digits in HEX + \0)
void bytesToHexString(byte *bytes, size_t bytesLen, char *result) {
	result[0] = '\0';

	size_t resultFinalLen = bytesLen * 2 + 1;

	char *cur = result, *end = result + resultFinalLen;

	size_t i = 0;
	while (cur < end) {
		cur += snprintf(cur, end - cur, "%02x", bytes[i]);
		++i;
	}
}

static void hexStringToBytes(const char *hex, byte *out, size_t out_len) {
	for (size_t i = 0; i < out_len; i++) {
		unsigned int v;
		sscanf(hex + 2 * i, "%2x", &v);
		out[i] = (byte)v;
	}
}

#endif
