#ifndef P3_CHAMELEON_H
#define P3_CHAMELEON_H
#include "crypto.h"
typedef struct { byte r[HS],K[PS]; } delta;
/* TA: sample K and compute opening for a fixed trapdoor root rroot*G. */
int ch_adapt(const params *p,scalar sk,scalar rroot,const byte lr[2][HS],uint64_t tp,csprng *rng,delta *d);
/* Public evaluation: recover the root point from the opening and the two subtree hashes. */
int ch_recover(const params *p,const point *PKpub,const byte lr[2][HS],uint64_t tp,const delta *d,byte root[PS]);
#endif
