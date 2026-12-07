#include "accumulator.h"

void acc_init(const params *p,csprng *rng,scalar y,point2 *Y,point *acc){
    scalar u;
    srandom(p,rng,y);
    srandom(p,rng,u);
    p2mul(Y,&p->g2,y);
    pmul(acc,&p->g,u);
    wipe(u,sizeof u);
}
int acc_witness(const params *p,const point *acc,scalar y,scalar x,point *w){
    scalar den,inv;
    sadd(p,den,y,x);
    int ok=sinv(p,inv,den);
    if(ok)pmul(w,acc,inv);
    wipe(den,sizeof den);
    wipe(inv,sizeof inv);
    return ok;
}
int acc_verify(const params *p,const point *acc,const point2 *Y,scalar x,const point *w){
    point2 q=*Y,xg;
    p2mul(&xg,&p->g2,x);
    ECP2_BN254_add(&q,&xg);
    return pair_eq(acc,&p->g2,w,&q);
}
int acc_remove(const params *p,const point *acc,scalar y,scalar z,point *next){
    return acc_witness(p,acc,y,z,next);
}
int acc_update_witness(const params *p,const point *w,const point *next,scalar x,scalar z,point *out){
    scalar den,inv;
    point diff;
    ssub(p,den,z,x);
    if(!sinv(p,inv,den))return 0;
    psub(&diff,w,next);
    pmul(out,&diff,inv);
    wipe(inv,sizeof inv);
    return 1;
}
