#ifndef P3_CRYPTO_H
#define P3_CRYPTO_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "core.h"
#include "randapi.h"
#include "ecp_BN254.h"
#include "ecp2_BN254.h"
#include "pair_BN254.h"
#if CHUNK == 64
#define BIG_API_(x) BIG_256_56_##x
 typedef BIG_256_56 scalar;
#elif CHUNK == 32
#define BIG_API_(x) BIG_256_28_##x
 typedef BIG_256_28 scalar;
#else
#error "BN254: use matching MIRACL config32.py or config64.py"
#endif
#define B(x) BIG_API_(x)
#define HS 32
#define PS 65
#define IDS 8
typedef uint8_t byte;
typedef ECP_BN254 point;
typedef ECP2_BN254 point2;
typedef struct { const void *p; size_t n; } field;
#define F(p,n) ((field){(p),(n)})
#define A(a) F((a),sizeof(a))
typedef struct { scalar order; point g; point2 g2; } params;
void wipe(void *p,size_t n);
int rng_init(csprng *rng);
int params_init(params *p);
void u64be(byte out[8],uint64_t v);
uint64_t read64(const byte in[8]);
void hash_fields(const char *tag,const field *f,size_t n,byte out[HS]);
#define HASH(tag,out,...) hash_fields(tag,(field[]){__VA_ARGS__},sizeof((field[]){__VA_ARGS__})/sizeof(field),out)
void expand(const char *tag,const byte seed[HS],byte *out,size_t n);
void mask(const char *tag,const byte seed[HS],byte *data,size_t n);
int eq(const void *a,const void *b,size_t n);
void srandom(const params *p,csprng *rng,scalar x);
void shash(const params *p,const byte h[HS],scalar x);
void sadd(const params *p,scalar z,scalar a,scalar b);
void ssub(const params *p,scalar z,scalar a,scalar b);
void smul(const params *p,scalar z,scalar a,scalar b);
int sinv(const params *p,scalar z,scalar a);
void sencode(byte out[HS],scalar x);
int sdecode(const params *p,scalar x,const byte in[HS]);
void pmul(point *out,const point *base,scalar x);
void padd(point *out,const point *a,const point *b);
void psub(point *out,const point *a,const point *b);
int peq(const point *a,const point *b);
int pencode(byte out[PS],const point *p);
int pdecode(point *p,const byte in[PS]);
void p2mul(point2 *out,const point2 *base,scalar x);
int pair_eq(const point *a,const point2 *b,const point *c,const point2 *d);
/* Additional Schnorr signature for authenticated control messages (revocation and pseudonym update). */
typedef struct { byte R[PS],z[HS]; } authsig;
int auth_sign(const params *p,csprng *rng,scalar sk,const byte msg[HS],authsig *sig);
int auth_verify(const params *p,const point *pk,const byte msg[HS],const authsig *sig);
#endif
