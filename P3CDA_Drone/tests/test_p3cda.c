#include "p3cda.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
/* In-process test with one TA, two issuers, one GCS and two drones. */
static public_ctx ctx;
static authority ta;
static dea issuers[2];
static drone a,b,fresh;
static gcs ground;
static csprng rng;
static int failures;
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);failures++;return 0;}}while(0)
static int register_one(drone *d,uint64_t id,size_t n,uint64_t now,uint64_t tp){
    reg_req q;
    reg_resp r;
    reg_state s;
    CHECK(drone_prepare(&ctx,d,id,n,now,tp,&rng,&q,&s));
    CHECK(ta_register(&ctx,&ta,&q,&rng,&r));
    CHECK(drone_finish(&ctx,d,&s,&r));
    for(size_t j=0;j<2;j++)CHECK(dea_sync_record(&issuers[j],&ta,d->id));
    return 1;
}
static int login_one(drone *d,dea *issuer,size_t start,size_t count,uint64_t now,int negative){

    idl_req q;
    idl_state s;
    idl_resp r;
    CHECK(idl_request(&ctx,d,&issuer->pub,start,count,now,&rng,&q,&s));
    if(negative){
        idl_req bad=q;
        bad.sig[0]^=1;
        CHECK(!idl_authorize(&ctx,issuer,&bad,now,&r));
        bad=q;
        if(bad.proof_n)bad.proof[0][0]^=1;
        else bad.blocks[0][0]^=1;
        CHECK(!idl_authorize(&ctx,issuer,&bad,now,&r));
        CHECK(!idl_authorize(&ctx,issuer,&q,now+DELTA_T+1,&r));
    }
    CHECK(idl_authorize(&ctx,issuer,&q,now,&r));
    if(negative){
        idl_resp bad=r;
        bad.h2[0]^=1;
        CHECK(!idl_finish(d,&s,&bad,now));
        CHECK(!idl_authorize(&ctx,issuer,&q,now,&bad));
    }
    CHECK(idl_finish(d,&s,&r,now));
    return 1;
}
static int authenticate(drone *d,size_t index,uint64_t eid,uint64_t now,int negative,cda_req *transcript){

    cda_req q;
    cda_state s;
    cda_resp r;
    byte ka[HS],kb[HS];
    CHECK(cda_request(&ctx,d,index,eid,ground.id,now,&rng,&q,&s));
    if(negative){
        cda_req bad=q;
        bad.tk.V[0]^=1;
        CHECK(!cda_respond(&ctx,&ground,&bad,now,&rng,&r,kb));
        CHECK(!cda_respond(&ctx,&ground,&q,now+DELTA_T+1,&rng,&r,kb));
    }
    CHECK(cda_respond(&ctx,&ground,&q,now,&rng,&r,kb));
    if(negative){
        cda_state copy=s;
        cda_resp bad=r;
        bad.h4[0]^=1;
        CHECK(!cda_finish(&ctx,d,&copy,&bad,now,ka));
        CHECK(!cda_respond(&ctx,&ground,&q,now,&rng,&bad,ka));
    }
    CHECK(cda_finish(&ctx,d,&s,&r,now,ka));
    CHECK(eq(ka,kb,HS));
    if(transcript)*transcript=q;
    wipe(ka,HS);
    wipe(kb,HS);
    return 1;
}
static int test_merkle(void){
    static merkle tree;
    static pseudonym m[MAX_PSEUDONYMS];
    byte proof[MAX_PROOF][HS],lr[2][HS];
    size_t sizes[]={
        2,3,6,8,15,16,31,64,256
    };
    for(size_t t=0;t<sizeof sizes/sizeof sizes[0];t++){
        size_t n=sizes[t];
        for(size_t i=0;i<n;i++){
            u64be(m[i].pid,i+1);
            u64be(m[i].expires,i+100);
        }
        CHECK(merkle_build(&tree,m,n));
        for(size_t i=0;i<n;i++)for(size_t j=1;j<=n-i&&j<=MAX_BATCH;j++){
            size_t k=merkle_prove(&tree,i,j,proof);
            CHECK(k<=MAX_PROOF&&merkle_recover(n,i,j,m+i,proof,k,lr));
            CHECK(eq(lr,tree.node+2,2*HS));
            if(k){
                proof[0][0]^=1;
                CHECK(merkle_recover(n,i,j,m+i,proof,k,lr));
                CHECK(!eq(lr,tree.node+2,2*HS));
            }
        }
    }
    return 1;
}
static int scenario(size_t n,size_t batch,int negative){
    uint64_t now=100000,tp=200000;

    CHECK(setup(&ctx,&ta,&rng));
    CHECK(dea_init(&ctx,&issuers[0],1,&rng));
    CHECK(dea_init(&ctx,&issuers[1],2,&rng));
    CHECK(gcs_register(&ctx,&ta,&ground,301,3,&rng));

    for(size_t i=0;i<2;i++)CHECK(gcs_sync_initial(&ground,&issuers[i].pub));
    CHECK(register_one(&a,101,n,now,tp));
    CHECK(register_one(&b,102,n,now,tp));
    puts("PASS: Initialization and identity registration");
    printf("  Registered drones: %" PRIu64 ", %" PRIu64 "; pseudonyms per drone: %zu\n",
           read64(a.id), read64(b.id), a.n);
    printf("  Merkle leaf capacity: %zu; validity period end: %" PRIu64 "\n",
           a.tree.base, a.tp);
    /* A authorizes a batch in domain 1 and a single pseudonym in domain 2.
     * B has surviving authorizations in both domains. */
    CHECK(login_one(&a,&issuers[0],0,batch,now,negative));
    CHECK(login_one(&a,&issuers[1],0,1,now,negative));
    CHECK(login_one(&b,&issuers[0],0,batch,now,negative));
    CHECK(login_one(&b,&issuers[1],0,1,now,negative));
    puts("PASS: Single and batch intra-domain login");
    byte path[MAX_PROOF][HS];
    size_t single_nodes=merkle_prove(&a.tree,0,1,path);
    size_t batch_nodes=merkle_prove(&a.tree,0,batch,path);
    CHECK(single_nodes<=MAX_PROOF&&batch_nodes<=MAX_PROOF);
    printf("  Merkle proof: %zu node(s) for one pseudonym; %zu for %zu pseudonym(s)\n",
           single_nodes,batch_nodes,batch);
    printf("  Authorizations per drone: domain 1 = %zu, domain 2 = 1\n",batch);
    cda_req report;
    CHECK(authenticate(&a,0,1,now,negative,&report));
    CHECK(authenticate(&b,0,1,now,negative,NULL));
    CHECK(authenticate(&b,0,2,now,negative,NULL));
    puts("PASS: Cross-domain authentication and session key agreement");
    printf("  Target GCS: %" PRIu64 " (domain %" PRIu64 "); session key length: %d bits\n",
           read64(ground.id),ground.domain,8*HS);
    puts("  Session keys match; tampered and replayed messages rejected.");
    /* Fresh requests using old witnesses, saved before revocation. */
    cda_req revoked[2];
    cda_state pending;
    for(size_t i=0;i<2;i++){
        CHECK(cda_request(&ctx,&a,0,i+1,ground.id,now,&rng,&revoked[i],&pending));
        wipe(&pending,sizeof pending);
    }
    byte id[IDS];
    CHECK(ta_trace(&ctx,&ta,&issuers[0].pub,&report,ground.id,id));
    CHECK(eq(id,a.id,IDS));
    CHECK(ta_revoke(&ta,id));
    size_t removed[2]={
        0,0
    };
    for(size_t i=0;i<2;i++){
        for(;;){
            domain_pub old=issuers[i].pub;
            rev_update u;

            int rc=dea_revoke_next(&ctx,&issuers[i],&ta,id,&rng,&u);
            if(rc==0)break;
            CHECK(rc==1);

            removed[i]++;
            if(negative){
                rev_update bad=u;
                bad.acc[10]^=1;
                CHECK(!apply_update(&ctx,&ground.view[i],&bad));
                bad=u;
                bad.version++;
                CHECK(!apply_update(&ctx,&ground.view[i],&bad));
            }
            CHECK(apply_update(&ctx,&ground.view[i],&u));
            CHECK(drone_update_witnesses(&ctx,&b,&old,&u));
            CHECK(drone_update_witnesses(&ctx,&a,&old,&u));
            if(negative)CHECK(!apply_update(&ctx,&ground.view[i],&u));
        }
    }
    CHECK(removed[0]==batch&&removed[1]==1);
    for(size_t i=0;i<2;i++){
        cda_resp r;
        byte key[HS];
        CHECK(!cda_respond(&ctx,&ground,&revoked[i],now,&rng,&r,key));
        CHECK(!a.tickets[i][0].valid);
        CHECK(authenticate(&b,0,i+1,now,negative,NULL));
        idl_req q;
        idl_resp ir;
        idl_state is;
        CHECK(idl_request(&ctx,&a,&issuers[i].pub,0,1,now,&rng,&q,&is));
        CHECK(!idl_authorize(&ctx,&issuers[i],&q,now,&ir));
        wipe(&is,sizeof is);
    }
    puts("PASS: Identity tracing, all-domain revocation and witness updates");
    printf("  Traced identity: %" PRIu64 "; revoked authorizations: %zu\n",
           read64(id),removed[0]+removed[1]);
    for(size_t i=0;i<2;i++){
        CHECK(ground.view[i].version==issuers[i].pub.version);
        printf("  Domain %" PRIu64 ": %zu removed, accumulator version %" PRIu64 "\n",
               issuers[i].pub.eid,removed[i],ground.view[i].version);
    }
    puts("  Revoked requests rejected; surviving drone authenticated using both issuing domains.");
    /* Expiration and root-preserving update of a non-revoked drone. */
    byte root[PS],pk[PS],Pi[PS],old_sk[HS],new_sk[HS];
    sencode(old_sk,b.sk);
    memcpy(root,b.root,PS);
    memcpy(pk,b.PK,PS);
    memcpy(Pi,b.Pi,PS);
    drone_expire(&b,tp);
    for(size_t j=0;j<2;j++)dea_expire(&issuers[j],tp);
    CHECK(B(iszilch)(b.psk[0]));
    CHECK(!b.tickets[0][0].valid);
    CHECK(!pseudonym_update(&ctx,&ta,&a,n,tp,tp+100000,&rng));
    size_t new_n=n==MAX_PSEUDONYMS?n-1:n+1;
    update_req uq;
    delta nd;

    CHECK(drone_update_prepare(&ctx,&b,&fresh,new_n,tp,tp+100000,&rng,&uq));

    if(negative){
        update_req bad=uq;
        bad.lr[0][0]^=1;
        CHECK(!ta_update(&ctx,&ta,&bad,tp,&rng,&nd));
    }

    CHECK(ta_update(&ctx,&ta,&uq,tp,&rng,&nd));

    if(negative)CHECK(!ta_update(&ctx,&ta,&uq,tp,&rng,&nd));

    CHECK(drone_update_finish(&ctx,&b,&fresh,&nd));

    CHECK(eq(root,b.root,PS)&&eq(pk,b.PK,PS)&&eq(Pi,b.Pi,PS));
    sencode(new_sk,b.sk);
    int key_preserved=eq(old_sk,new_sk,HS);
    wipe(old_sk,sizeof old_sk);
    wipe(new_sk,sizeof new_sk);
    CHECK(key_preserved);
    for(size_t i=0;i<2;i++)CHECK(dea_sync_record(&issuers[i],&ta,b.id));
    CHECK(login_one(&b,&issuers[0],0,1,tp,negative));
    CHECK(authenticate(&b,0,1,tp,negative,NULL));
    puts("PASS: Pseudonym expiration and batch update");
    printf("  Pseudonyms: %zu -> %zu; validity period end: %" PRIu64 " -> %" PRIu64 "\n",
           n,b.n,tp,b.tp);
    puts("  Chameleon root and long-term key unchanged; authentication successful.");
    wipe(&a,sizeof a);
    wipe(&b,sizeof b);
    wipe(&ta,sizeof ta);
    wipe(&ground,sizeof ground);
    wipe(issuers,sizeof issuers);
    return 1;
}
static int number(const char *s,unsigned long *v){
    char *end;
    errno=0;
    *v=strtoul(s,&end,10);
    return !errno&&*s&&!*end&&s[0]!='-';
}
int main(int argc,char **argv){
    unsigned long n=16,batch=4;
    if(argc>3||(argc>1&&!number(argv[1],&n))||(argc>2&&!number(argv[2],&batch))||n<2||n>MAX_PSEUDONYMS||batch<1||batch>MAX_BATCH||batch>n){
        fprintf(stderr,"Usage: %s [pseudonyms 2..256] [batch 1..16]\n",argv[0]);
        return 2;
    }
    if(!rng_init(&rng)){
        fprintf(stderr,"Cannot read OS entropy\n");
        return 1;
    }
    printf("\nP3CDA protocol test\n");
    printf("  Curve: BN254; hash: SHA-256; MIRACL word size: %d bits\n",CHUNK);
    printf("  Drones: 2; issuing domains: 2; target GCS: 1\n");
    printf("  Pseudonyms: %lu; batch size: %lu; freshness window: %d\n",n,batch,DELTA_T);
    if(!test_merkle()){
        KILL_CSPRNG(&rng);
        return 1;
    }
    puts("PASS: Merkle range proofs (including non-power-of-two trees)");
    int ok=scenario(n,batch,1);
    KILL_CSPRNG(&rng);
    if(failures||!ok)return 1;
    puts("Result: PASS (all protocol checks)");
    return 0;
}
