#include "chameleon.h"

/* Section V-C and V-G: root-preserving chameleon hash. */
static void ch_challenge(const params *p,scalar h,const byte lr[2][HS],uint64_t tp,const byte K[PS]){
    byte b[HS],t[8];
    u64be(t,tp);
    HASH("ch",b,F(lr[0],HS),F(lr[1],HS),A(t),F(K,PS));
    shash(p,b,h);
}
int ch_adapt(const params *p,scalar sk,scalar rroot,const byte lr[2][HS],uint64_t tp,csprng *rng,delta *d){
    scalar k,h,t,r;
    srandom(p,rng,k);
    point K;
    pmul(&K,&p->g,k);
    if(!pencode(d->K,&K))return 0;
    ch_challenge(p,h,lr,tp,d->K);
    sadd(p,t,k,sk);
    smul(p,t,h,t);
    ssub(p,r,rroot,t);
    sencode(d->r,r);
    wipe(k,sizeof k);
    wipe(t,sizeof t);
    wipe(r,sizeof r);
    return 1;
}
int ch_recover(const params *p,const point *PKpub,const byte lr[2][HS],uint64_t tp,const delta *d,byte root[PS]){
    point K,R;
    scalar h,r;
    if(!pdecode(&K,d->K)||!sdecode(p,r,d->r))return 0;
    ch_challenge(p,h,lr,tp,d->K);
    padd(&K,&K,PKpub);
    pmul(&K,&K,h);
    pmul(&R,&p->g,r);
    padd(&R,&R,&K);
    return pencode(root,&R);
}
