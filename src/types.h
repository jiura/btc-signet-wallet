#ifndef TYPES_H
#define TYPES_H

#include <stdbool.h>
#include <stddef.h>

#define EXTENDED_KEY_NUM_BYTES_TOTAL 78
#define EXTENDED_KEY_NUM_BYTES_VERSION 4
#define EXTENDED_KEY_NUM_BYTES_DEPTH 1
#define EXTENDED_KEY_NUM_BYTES_PARENT_FINGERPRINT 4
#define EXTENDED_KEY_NUM_BYTES_CHILD_NUMBER 4
#define EXTENDED_KEY_NUM_BYTES_CHAIN_CODE 32
#define EXTENDED_KEY_NUM_BYTES_KEY_DATA 33

#define PRIVATE_KEY_NUM_BYTES 32

typedef unsigned char byte;	 // For actual byte representation

typedef unsigned char	   uint8;
typedef unsigned short int uint16;
typedef unsigned int	   uint32;
typedef unsigned long int  uint64;

typedef short int int16;
typedef long int  int64;

typedef struct {
	byte  *bytes;
	size_t len;
} DecodedBase58;

typedef struct {
	byte version[EXTENDED_KEY_NUM_BYTES_VERSION];
	byte depth[EXTENDED_KEY_NUM_BYTES_DEPTH];
	byte parentFingerprint[EXTENDED_KEY_NUM_BYTES_PARENT_FINGERPRINT];
	byte childNumber[EXTENDED_KEY_NUM_BYTES_CHILD_NUMBER];
	byte chainCode[EXTENDED_KEY_NUM_BYTES_CHAIN_CODE];
	byte keyData[EXTENDED_KEY_NUM_BYTES_KEY_DATA];
} DeserializedKey;

typedef struct {
	byte key[PRIVATE_KEY_NUM_BYTES];
	byte chainCode[EXTENDED_KEY_NUM_BYTES_CHAIN_CODE];
} ChildKey;

typedef struct {
	uint32 index;
	bool   hardened;
} TupleIndexHardened;

#endif
