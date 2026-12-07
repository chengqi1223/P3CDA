#include "crypto.h"
#include "chameleon.h"
#include "accumulator.h"
#include <stdio.h>
#include <string.h>
#define REQUIRE(e) do { if(!(e)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#e); return 0;} } while(0)

static int test_crypto(const params *p,csprng *rng){
    static const byte expected[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    hash256 h; byte out[HS],buf[PS]; scalar sk; point pk,q; authsig sig;
    HASH256_init(&h); HASH256_process(&h,'a'); HASH256_process(&h,'b'); HASH256_process(&h,'c'); HASH256_hash(&h,(char*)out);
    REQUIRE(eq(out,expected,HS));
    srandom(p,rng,sk); pmul(&pk,&p->g,sk);
    REQUIRE(pencode(buf,&pk)&&pdecode(&q,buf)&&peq(&q,&pk));
    REQUIRE(auth_sign(p,rng,sk,out,&sig)&&auth_verify(p,&pk,out,&sig));
    out[0]^=1; REQUIRE(!auth_verify(p,&pk,out,&sig));
    wipe(sk,sizeof sk); puts("PASS: SHA-256 known vector, point encoding, control signature"); return 1;
}
static int test_ch(const params *p,csprng *rng){
    scalar sk,rroot; point pk,root; delta d1,d2;
    byte lr[2][HS]={{1},{2}},expected[PS],got[PS];
    srandom(p,rng,sk); srandom(p,rng,rroot); pmul(&pk,&p->g,sk); pmul(&root,&p->g,rroot);
    REQUIRE(pencode(expected,&root));
    REQUIRE(ch_adapt(p,sk,rroot,lr,100,rng,&d1));
    REQUIRE(ch_recover(p,&pk,lr,100,&d1,got)&&eq(expected,got,PS));
    lr[0][0]^=1;
    REQUIRE(ch_recover(p,&pk,lr,100,&d1,got)&&!eq(expected,got,PS));
    REQUIRE(ch_adapt(p,sk,rroot,lr,200,rng,&d2));
    REQUIRE(ch_recover(p,&pk,lr,200,&d2,got)&&eq(expected,got,PS));
    wipe(sk,sizeof sk); wipe(rroot,sizeof rroot); puts("PASS: chameleon root, modified leaf rejection, root-preserving adaptation"); return 1;
}
static int test_acc(const params *p,csprng *rng){
    scalar y,x,z; point acc,old,wx,wz,next,updated; point2 Y;
    acc_init(p,rng,y,&Y,&acc); old=acc;
    srandom(p,rng,x); do {srandom(p,rng,z);}while(B(comp)(x,z)==0);
    REQUIRE(acc_witness(p,&acc,y,x,&wx));
    REQUIRE(acc_witness(p,&acc,y,z,&wz));
    REQUIRE(peq(&acc,&old));
    REQUIRE(acc_verify(p,&acc,&Y,x,&wx)&&acc_verify(p,&acc,&Y,z,&wz));
    REQUIRE(acc_remove(p,&acc,y,z,&next));
    REQUIRE(!acc_verify(p,&next,&Y,z,&wz));
    REQUIRE(!acc_update_witness(p,&wz,&next,z,z,&updated));
    REQUIRE(acc_update_witness(p,&wx,&next,x,z,&updated));
    REQUIRE(acc_verify(p,&next,&Y,x,&updated));
    wipe(y,sizeof y); puts("PASS: accumulator witness, deletion, witness update"); return 1;
}
int main(void){
    params p; csprng rng;
    if(!params_init(&p)||!rng_init(&rng))return 1;
    puts("P3CDA cryptographic module tests");
    int ok=test_crypto(&p,&rng)&&test_ch(&p,&rng)&&test_acc(&p,&rng);
    if(ok)puts("Result: PASS (all module checks)");
    KILL_CSPRNG(&rng); return ok?0:1;
}
