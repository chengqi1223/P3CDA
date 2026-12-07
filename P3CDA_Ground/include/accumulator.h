#ifndef P3_ACCUMULATOR_H
#define P3_ACCUMULATOR_H
#include "crypto.h"
/* Type-III mapping: Acc,w in G1; Y in G2. All scalars are modulo the subgroup order. */
void acc_init(const params *p,csprng *rng,scalar y,point2 *Y,point *acc);
/* Addition issues a witness without changing Acc; caller manages membership records. */
int acc_witness(const params *p,const point *acc,scalar y,scalar x,point *w);
int acc_verify(const params *p,const point *acc,const point2 *Y,scalar x,const point *w);
int acc_remove(const params *p,const point *acc,scalar y,scalar z,point *next);
/* Returns 0 for the removed element or a noninvertible denominator. */
int acc_update_witness(const params *p,const point *w,const point *next,scalar x,scalar z,point *out);
#endif
