#include "crypto.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
void wipe(void *p,size_t n){
    volatile byte *q=p;
    while(n--) *q++=0;
}
int rng_init(csprng *rng){
    char seed[48];
    FILE *f=fopen("/dev/urandom","rb");
    if(!f)return 0;
    size_t n=fread(seed,1,sizeof seed,f);
    fclose(f);
    if(n!=sizeof seed){
        wipe(seed,sizeof seed);
        return 0;
    }
    octet o={
        sizeof seed,sizeof seed,seed
    };
    CREATE_CSPRNG(rng,&o);
    wipe(seed,sizeof seed);
    return 1;
}
int params_init(params *p){
    B(rcopy)(p->order,CURVE_Order_BN254);
    return ECP_BN254_generator(&p->g)&&ECP2_BN254_generator(&p->g2);
}
void u64be(byte out[8],uint64_t v){
    for(int i=7;i>=0;i--){
        out[i]=(byte)v;
        v>>=8;
    }
}
uint64_t read64(const byte in[8]){
    uint64_t v=0;
    for(int i=0;i<8;i++)v=(v<<8)|in[i];
    return v;
}
static void feed(hash256 *h,const void *p,size_t n){
    const byte *q=p;
    for(size_t i=0;i<n;i++)HASH256_process(h,q[i]);
}
static void framed(hash256 *h,const void *p,size_t n){
    byte b[8];
    u64be(b,n);
    feed(h,b,8);
    feed(h,p,n);
}
void hash_fields(const char *tag,const field *f,size_t n,byte out[HS]){
    hash256 h;
    HASH256_init(&h);
    framed(&h,"P3CDA-v1",8);
    framed(&h,tag,strlen(tag));
    for(size_t i=0;i<n;i++)framed(&h,f[i].p,f[i].n);
    HASH256_hash(&h,(char*)out);
    wipe(&h,sizeof h);
}
void expand(const char *tag,const byte seed[HS],byte *out,size_t n){
    byte h[HS],c[8];
    uint64_t k=0;
    while(n){
        u64be(c,k++);
        HASH(tag,h,F(seed,HS),A(c));
        size_t z=n<HS?n:HS;
        memcpy(out,h,z);
        out+=z;
        n-=z;
    }
    wipe(h,sizeof h);
}
void mask(const char *tag,const byte seed[HS],byte *data,size_t n){
    byte h[HS],c[8];
    uint64_t k=0;
    while(n){
        u64be(c,k++);
        HASH(tag,h,F(seed,HS),A(c));
        size_t z=n<HS?n:HS;
        for(size_t i=0;i<z;i++)data[i]^=h[i];
        data+=z;
        n-=z;
    }
    wipe(h,sizeof h);
}
int eq(const void *a,const void *b,size_t n){
    const byte *x=a,*y=b;
    unsigned v=0;
    for(size_t i=0;i<n;i++)v|=x[i]^y[i];
    return v==0;
}
static void order(const params *p,scalar n){
    memcpy(n,p->order,sizeof(scalar));
}
void srandom(const params *p,csprng *rng,scalar x){
    scalar n;
    order(p,n);
    do{
        B(randomnum)(x,n,rng);
    }while(B(iszilch)(x));
}
void shash(const params *p,const byte h[HS],scalar x){
    scalar n;
    order(p,n);
    B(fromBytesLen)(x,(char*)h,HS);
    B(mod)(x,n);
}
void sadd(const params *p,scalar z,scalar a,scalar b){
    scalar n,t;
    order(p,n);
    B(add)(t,a,b);
    B(norm)(t);
    B(mod)(t,n);
    B(copy)(z,t);
}
void ssub(const params *p,scalar z,scalar a,scalar b){
    scalar n,t;
    order(p,n);
    B(add)(t,a,n);
    B(sub)(t,t,b);
    B(norm)(t);
    B(mod)(t,n);
    B(copy)(z,t);
}
void smul(const params *p,scalar z,scalar a,scalar b){
    scalar n,t,u,v;
    order(p,n);
    B(copy)(u,a);
    B(copy)(v,b);
    B(modmul)(t,u,v,n);
    B(copy)(z,t);
}
int sinv(const params *p,scalar z,scalar a){
    scalar n,t;
    order(p,n);
    B(copy)(t,a);
    if(B(iszilch)(t))return 0;
    B(invmodp)(z,t,n);
    return 1;
}
void sencode(byte out[HS],scalar x){
    scalar t;
    B(copy)(t,x);
    B(toBytes)((char*)out,t);
}
int sdecode(const params *p,scalar x,const byte in[HS]){
    scalar n;
    order(p,n);
    B(fromBytesLen)(x,(char*)in,HS);
    return B(comp)(x,n)<0;
}
void pmul(point *out,const point *base,scalar x){
    point q=*base;
    scalar k;
    B(copy)(k,x);
    ECP_BN254_mul(&q,k);
    *out=q;
}
void padd(point *out,const point *a,const point *b){
    point q=*a,r=*b;
    ECP_BN254_add(&q,&r);
    *out=q;
}
void psub(point *out,const point *a,const point *b){
    point q=*a,r=*b;
    ECP_BN254_sub(&q,&r);
    *out=q;
}
int peq(const point *a,const point *b){
    point q=*a,r=*b;
    return ECP_BN254_equals(&q,&r);
}
int pencode(byte out[PS],const point *p){
    point q=*p;
    octet o={
        0,PS,(char*)out
    };
    if(ECP_BN254_isinf(&q))return 0;
    ECP_BN254_toOctet(&o,&q,false);
    return o.len==PS&&out[0]==4;
}
int pdecode(point *p,const byte in[PS]){
    byte b[PS],check[PS];
    memcpy(b,in,PS);
    octet o={
        PS,PS,(char*)b
    };
    if(b[0]!=4||!ECP_BN254_fromOctet(p,&o)||ECP_BN254_isinf(p))return 0;
    return pencode(check,p)&&eq(in,check,PS);
    /* BN254 G1 cofactor=1 */
}
void p2mul(point2 *out,const point2 *base,scalar x){
    point2 q=*base;
    scalar k;
    B(copy)(k,x);
    ECP2_BN254_mul(&q,k);
    *out=q;
}
int pair_eq(const point *a,const point2 *b,const point *c,const point2 *d){
    point aa=*a,cc=*c;
    point2 bb=*b,dd=*d;
    FP12_BN254 x,y;
    if(ECP_BN254_isinf(&aa)||ECP_BN254_isinf(&cc)||ECP2_BN254_isinf(&bb)||ECP2_BN254_isinf(&dd))return 0;
    PAIR_BN254_ate(&x,&bb,&aa);
    PAIR_BN254_fexp(&x);
    PAIR_BN254_ate(&y,&dd,&cc);
    PAIR_BN254_fexp(&y);
    return FP12_BN254_equals(&x,&y);
}
int auth_sign(const params *p,csprng *rng,scalar sk,const byte msg[HS],authsig *sig){
    scalar k,c,z;
    point R,pk;
    byte pub[PS],h[HS];
    srandom(p,rng,k);
    pmul(&R,&p->g,k);
    pmul(&pk,&p->g,sk);
    if(!pencode(sig->R,&R)||!pencode(pub,&pk))return 0;
    HASH("broadcast-sign",h,A(sig->R),A(pub),F(msg,HS));
    shash(p,h,c);
    smul(p,z,c,sk);
    sadd(p,z,z,k);
    sencode(sig->z,z);
    wipe(k,sizeof k);
    wipe(z,sizeof z);
    return 1;
}
int auth_verify(const params *p,const point *pk,const byte msg[HS],const authsig *sig){
    point R,L,Q;
    scalar c,z;
    byte pub[PS],h[HS];
    if(!pdecode(&R,sig->R)||!sdecode(p,z,sig->z)||!pencode(pub,pk))return 0;
    HASH("broadcast-sign",h,A(sig->R),A(pub),F(msg,HS));
    shash(p,h,c);
    pmul(&L,&p->g,z);
    pmul(&Q,pk,c);
    padd(&Q,&Q,&R);
    return peq(&L,&Q);
}
