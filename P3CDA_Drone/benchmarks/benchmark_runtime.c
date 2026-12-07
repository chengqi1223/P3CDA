#define _POSIX_C_SOURCE 200809L
#include "p3cda.h"
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>

/* Protocol timestamps are independent of the measurement clock. */
static public_ctx ctx;
static authority ta;
static dea issuer, issuer_initial;
static gcs ground;
static drone target, registered, survivor, fresh;
static csprng rng;
static size_t N, trial;
static int warm, selection; /* 0=all, 1=ground, 2=drone */
static const uint64_t now=100000, tp=200000;
#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr,"FAIL N=%zu trial=%zu line=%d: %s\n",N,trial,__LINE__,#x); \
    return 0; } } while(0)

static uint64_t stamp(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)!=0) { perror("clock_gettime"); exit(1); }
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
#define TIMED(out,expr) do { \
    uint64_t t0_=stamp(); int ok_=(expr); uint64_t t1_=stamp(); \
    CHECK(t1_>=t0_); CHECK(ok_); (out)=(double)(t1_-t0_)/1000000.0; \
} while(0)
static void emit(const char *phase,const char *variant,const char *role,
                 const char *step,size_t batch,int proof,double ms) {
    int is_drone=!strcmp(role,"Drone");
    if(warm || (selection==1 && is_drone) || (selection==2 && !is_drone))return;
    printf("%s,%s,%zu,%zu,%d,%zu,%s,%s,%.9f,%d\n",
           phase,variant,N,batch,proof,trial,role,step,ms,CHUNK);
}
static int register_untimed(drone *d,uint64_t id) {
    reg_req q; reg_resp r; reg_state s;
    CHECK(drone_prepare(&ctx,d,id,N,now,tp,&rng,&q,&s));
    CHECK(ta_register(&ctx,&ta,&q,&rng,&r));
    CHECK(drone_finish(&ctx,d,&s,&r));
    CHECK(dea_sync_record(&issuer,&ta,d->id));
    return 1;
}
static int login(drone *d,size_t batch,int measured,const char *variant) {
    idl_req q; idl_resp r; idl_state s;
    double a,b,c;
    if(measured) {
        TIMED(a,idl_request(&ctx,d,&issuer.pub,0,batch,now,&rng,&q,&s));
        TIMED(b,idl_authorize(&ctx,&issuer,&q,now,&r));
        TIMED(c,idl_finish(d,&s,&r,now));
        emit("idl",variant,"Drone","idl_request",batch,(int)q.proof_n,a);
        emit("idl",variant,"DEA","idl_authorize",batch,(int)q.proof_n,b);
        emit("idl",variant,"Drone","idl_finish",batch,(int)q.proof_n,c);
    } else {
        CHECK(idl_request(&ctx,d,&issuer.pub,0,batch,now,&rng,&q,&s));
        CHECK(idl_authorize(&ctx,&issuer,&q,now,&r));
        CHECK(idl_finish(d,&s,&r,now));
    }
    for(size_t i=0;i<batch;i++) CHECK(d->tickets[0][i].valid);
    return 1;
}
static int authenticate(drone *d,size_t index,int measured,cda_req *transcript) {
    cda_req q; cda_resp r; cda_state s;
    byte ka[HS],kb[HS]; double a,b,c;
    if(measured) {
        TIMED(a,cda_request(&ctx,d,index,1,ground.id,now,&rng,&q,&s));
        TIMED(b,cda_respond(&ctx,&ground,&q,now,&rng,&r,kb));
        TIMED(c,cda_finish(&ctx,d,&s,&r,now,ka));
        emit("cda","single","Drone","cda_request",1,-1,a);
        emit("cda","single","GCS","cda_respond",1,-1,b);
        emit("cda","single","Drone","cda_finish",1,-1,c);
    } else {
        CHECK(cda_request(&ctx,d,index,1,ground.id,now,&rng,&q,&s));
        CHECK(cda_respond(&ctx,&ground,&q,now,&rng,&r,kb));
        CHECK(cda_finish(&ctx,d,&s,&r,now,ka));
    }
    int equal=eq(ka,kb,HS); wipe(ka,HS); wipe(kb,HS);
    CHECK(equal);
    if(transcript)*transcript=q;
    return 1;
}
static int run_trial(void) {
    double a,b,c,dt;
    reg_req rq; reg_resp rr; reg_state rs;
    cda_req report, stale; cda_resp rejected; cda_state pending;
    byte id[IDS],key[HS],root[PS],pk[PS];
    update_req uq; delta nd;
    TIMED(a,setup(&ctx,&ta,&rng));
    TIMED(b,dea_init(&ctx,&issuer,1,&rng));
    TIMED(c,gcs_register(&ctx,&ta,&ground,301,3,&rng));
    CHECK(gcs_sync_initial(&ground,&issuer.pub));
    emit("initialization","one_domain","TA","setup",0,-1,a);
    emit("initialization","one_domain","DEA","dea_init",0,-1,b);
    emit("initialization","one_domain","TA_GCS","gcs_register",0,-1,c);

    TIMED(a,drone_prepare(&ctx,&target,101,N,now,tp,&rng,&rq,&rs));
    TIMED(b,ta_register(&ctx,&ta,&rq,&rng,&rr));
    TIMED(c,drone_finish(&ctx,&target,&rs,&rr));
    CHECK(dea_sync_record(&issuer,&ta,target.id));
    emit("registration","full","Drone","drone_prepare",0,-1,a);
    emit("registration","full","TA","ta_register",0,-1,b);
    emit("registration","full","Drone","drone_finish",0,-1,c);
    /* Restore the registration state before timing full-batch IDL. */
    registered=target; issuer_initial=issuer;
    CHECK(login(&target,1,1,"single"));
    CHECK(authenticate(&target,0,1,NULL));
    target=registered; issuer=issuer_initial;
    CHECK(login(&target,N,1,"full_batch"));
    CHECK(authenticate(&target,0,0,&report));
    CHECK(register_untimed(&survivor,102));
    CHECK(login(&survivor,N,0,"full_batch"));
    CHECK(authenticate(&survivor,0,0,NULL));

    TIMED(a,ta_trace(&ctx,&ta,&issuer.pub,&report,ground.id,id));
    CHECK(eq(id,target.id,IDS));
    emit("tracing","single_report","TA","ta_trace",1,-1,a);
    TIMED(a,ta_revoke(&ta,id));
    emit("revocation","all_tokens","TA","ta_revoke",N,-1,a);
    double remove_ms=0,gcs_ms=0,witness_ms=0,view_ms=0;
    domain_pub local=issuer.pub;
    for(size_t i=0;i<N;i++) {
        rev_update u;
        TIMED(dt,dea_revoke_next(&ctx,&issuer,&ta,id,&rng,&u)==1);
        remove_ms+=dt;
        TIMED(dt,apply_update(&ctx,&ground.view[0],&u)); gcs_ms+=dt;
        TIMED(dt,drone_update_witnesses(&ctx,&survivor,&local,&u)); witness_ms+=dt;
        TIMED(dt,apply_update(&ctx,&local,&u)); view_ms+=dt;
    }
    rev_update unused;
    TIMED(dt,dea_revoke_next(&ctx,&issuer,&ta,id,&rng,&unused)==0);
    remove_ms+=dt;
    CHECK(local.version==N && issuer.pub.version==N && ground.view[0].version==N);
    for(size_t i=0;i<N;i++) CHECK(survivor.tickets[0][i].valid && survivor.tickets[0][i].version==N);
    CHECK(cda_request(&ctx,&target,0,1,ground.id,now,&rng,&stale,&pending));
    CHECK(!cda_respond(&ctx,&ground,&stale,now,&rng,&rejected,key));
    CHECK(authenticate(&survivor,0,0,NULL));
    CHECK(authenticate(&survivor,N-1,0,NULL));
    emit("revocation","all_tokens","DEA","dea_revoke_all",N,-1,remove_ms);
    emit("revocation","all_tokens","GCS","apply_all_updates",N,-1,gcs_ms);
    emit("witness_update","all_tokens","Drone","update_all_witnesses",N,-1,witness_ms);
    emit("witness_update","all_tokens","Drone","commit_all_views",N,-1,view_ms);

    /* Time expiration separately from replenishment. */
    memcpy(root,survivor.root,PS); memcpy(pk,survivor.PK,PS);
    uint64_t update_now=tp, new_tp=tp+(tp-now);
    uint64_t t0=stamp(); drone_expire(&survivor,update_now); uint64_t t1=stamp();
    CHECK(t1>=t0);
    emit("expiration","full","Drone","drone_expire",0,-1,(double)(t1-t0)/1000000.0);
    TIMED(a,drone_update_prepare(&ctx,&survivor,&fresh,N,update_now,new_tp,&rng,&uq));
    TIMED(b,ta_update(&ctx,&ta,&uq,update_now,&rng,&nd));
    TIMED(c,drone_update_finish(&ctx,&survivor,&fresh,&nd));
    CHECK(survivor.n==N && survivor.tp==new_tp && eq(root,survivor.root,PS) && eq(pk,survivor.PK,PS));
    CHECK(dea_sync_record(&issuer,&ta,survivor.id));
    emit("pseudonym_update","full","Drone","drone_update_prepare",0,-1,a);
    emit("pseudonym_update","full","TA","ta_update",0,-1,b);
    emit("pseudonym_update","full","Drone","drone_update_finish",0,-1,c);
    return 1;
}
static int parse(const char *s,size_t lo,size_t hi,size_t *out) {
    char *end=NULL; errno=0;
    if(!s || *s<'0' || *s>'9')return 0;
    unsigned long x=strtoul(s,&end,10);
    if(errno||!end||*end||x<lo||x>hi)return 0;
    *out=(size_t)x;return 1;
}
int main(int argc,char **argv) {
    size_t repeats=30, warmups=3, sizes[MAX_BATCH], ns=0;
    if(argc>1) {
        if(!strcmp(argv[1],"ground"))selection=1;
        else if(!strcmp(argv[1],"drone"))selection=2;
        else if(strcmp(argv[1],"all"))goto usage;
    }
    if(argc>2&&!parse(argv[2],1,10000,&repeats))goto usage;
    if(argc>3&&!parse(argv[3],0,1000,&warmups))goto usage;
    for(int i=4;i<argc;i++) {
        size_t n;
        if(ns>=MAX_BATCH||!parse(argv[i],2,MAX_BATCH,&n))goto usage;
        for(size_t j=0;j<ns;j++)if(sizes[j]==n)goto usage;
        sizes[ns++]=n;
    }
    if(!ns)for(size_t n=2;n<=16 && n<=MAX_BATCH;n+=2)sizes[ns++]=n;
    if(!rng_init(&rng)){fputs("CSPRNG initialization failed\n",stderr);return 1;}
    fprintf(stderr,"P3CDA compute-only benchmark | BN254 / SHA-256 | CHUNK=%d | samples=%zu | warmups=%zu\n",CHUNK,repeats,warmups);
    puts("phase,variant,N,B,proof_nodes,trial,role,step,time_ms,chunk");
    for(size_t i=0;i<ns;i++) {
        N=sizes[i];
        for(size_t j=0;j<warmups;j++){warm=1;trial=j+1;if(!run_trial())return 1;}
        for(size_t j=0;j<repeats;j++){warm=0;trial=j+1;if(!run_trial())return 1;}
        if(fflush(stdout)||ferror(stdout)){perror("CSV output");return 1;}
        fprintf(stderr,"N=%zu: PASS (%zu measured trials)\n",N,repeats);
    }
    fprintf(stderr,"Result: PASS (all computation benchmark trials)\n");
    return 0;
usage:
    fprintf(stderr,"Usage: %s [all|ground|drone] [repeats=30] [warmups=3] [N ... (2..16)]\n",argv[0]);
    return 2;
}
