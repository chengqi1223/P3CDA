#ifndef P3_MERKLE_H
#define P3_MERKLE_H
#include "crypto.h"
#define MAX_PSEUDONYMS 256
#define MAX_PROOF 16 /* 2*log2(MAX_PSEUDONYMS) */
#define BLOCK_SIZE (IDS+PS+8)
typedef struct { byte pid[IDS],pk[PS],expires[8]; } pseudonym;
typedef struct { size_t n,base; byte node[2*MAX_PSEUDONYMS][HS]; } merkle;
void leaf_hash(const pseudonym *m,byte out[HS]);
int merkle_build(merkle *t,const pseudonym *m,size_t n);
size_t merkle_prove(const merkle *t,size_t start,size_t count,byte proof[MAX_PROOF][HS]);
int merkle_recover(size_t n,size_t start,size_t count,const pseudonym *m,const byte proof[MAX_PROOF][HS],size_t used,byte lr[2][HS]);
#endif
