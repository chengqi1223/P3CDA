/* Missed revocation updates: deterministic protocol test and TCP test client. */
#include "wire.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define REQUIRE(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); return 0; \
} } while (0)
#define N_TEST 16
#define B_TEST 4
#define LIFETIME 21600

static public_ctx ctx;
static authority ta;
static dea issuer[ISSUERS];
static gcs station, prior_station;
static drone target, survivor, snapshot, expired;
static domain_pub local[ISSUERS];
static rev_update log_entries[ISSUERS][B_TEST];
static size_t log_count[ISSUERS];
static csprng rng;
static byte gid[IDS];
static const char *host;

static int register_local(drone *d, uint64_t id, uint64_t now, uint64_t tp)
{
    reg_req q;
    reg_resp r;
    reg_state s;
    REQUIRE(drone_prepare(&ctx,d,id,N_TEST,now,tp,&rng,&q,&s));
    REQUIRE(ta_register(&ctx,&ta,&q,&rng,&r));
    REQUIRE(drone_finish(&ctx,d,&s,&r));
    for (size_t i=0;i<ISSUERS;i++) REQUIRE(dea_sync_record(&issuer[i],&ta,d->id));
    wipe(&s,sizeof s);
    wipe(&r,sizeof r);
    return 1;
}

static int login_local(drone *d, size_t domain, size_t start, size_t count, uint64_t now)
{
    idl_req q;
    idl_resp r;
    idl_state s;
    REQUIRE(idl_request(&ctx,d,&issuer[domain].pub,start,count,now,&rng,&q,&s));
    REQUIRE(idl_authorize(&ctx,&issuer[domain],&q,now,&r));
    REQUIRE(idl_finish(d,&s,&r,now));
    wipe(&s,sizeof s);
    return 1;
}

static int auth_local(drone *d, size_t domain, size_t index, uint64_t now, cda_req *report)
{
    cda_req q;
    cda_resp r;
    cda_state s;
    byte a[HS],b[HS];
    REQUIRE(cda_request(&ctx,d,index,domain+1,station.id,now,&rng,&q,&s));
    REQUIRE(cda_respond(&ctx,&station,&q,now,&rng,&r,b));
    REQUIRE(cda_finish(&ctx,d,&s,&r,now,a));
    int match=eq(a,b,HS);
    wipe(a,sizeof a); wipe(b,sizeof b);
    REQUIRE(match);
    if (report) *report=q;
    return 1;
}

static size_t token_count(const drone *d, size_t domain)
{
    size_t n=0;
    for (size_t i=0;i<d->n;i++) n+=d->tickets[domain][i].valid;
    return n;
}

/* The same element encoding as element_hash() in p3cda.c. */
static int membership(const domain_pub *v, const pseudonym *m, const token *tk)
{
    byte h[HS]; scalar x; point w;
    if (!pdecode(&w,tk->w)) return 0;
    HASH("acc-x",h,A(m->pid),A(m->pk),A(m->expires),A(tk->V));
    shash(&ctx.p,h,x);
    return acc_verify(&ctx.p,&v->acc,&v->Y,x,&w);
}

static int preserved(const drone *d, drone *old)
{
    byte a[HS],b[HS];
    REQUIRE(d->n==old->n && d->tp==old->tp && eq(d->id,old->id,IDS));
    REQUIRE(eq(d->PK,old->PK,PS) && eq(d->Pi,old->Pi,PS) && eq(d->root,old->root,PS));
    sencode(a,(chunk*)d->sk); sencode(b,old->sk);
    int same=eq(a,b,HS); wipe(a,sizeof a); wipe(b,sizeof b);
    REQUIRE(same);
    for (size_t i=0;i<d->n;i++) {
        REQUIRE(eq(d->m[i].pid,old->m[i].pid,IDS) && eq(d->m[i].pk,old->m[i].pk,PS));
        REQUIRE(eq(d->m[i].expires,old->m[i].expires,8));
        sencode(a,(chunk*)d->psk[i]); sencode(b,old->psk[i]);
        same=eq(a,b,HS); wipe(a,sizeof a); wipe(b,sizeof b);
        REQUIRE(same);
    }
    for (size_t k=0;k<ISSUERS;k++) for (size_t i=0;i<d->n;i++) {
        const stored_token *t=&d->tickets[k][i], *o=&old->tickets[k][i];
        REQUIRE(t->valid==o->valid);
        if (o->valid) REQUIRE(t->eid==o->eid && eq(t->tk.V,o->tk.V,IDS));
    }
    return 1;
}

/* Rejected updates must leave the local accumulator and all tickets unchanged. */
static int rejected_update(drone *d, domain_pub *v, const rev_update *u)
{
    domain_pub before;
    stored_token tickets[MAX_PSEUDONYMS];
    memcpy(&before,v,sizeof before);
    memcpy(tickets,d->tickets[v->eid-1],sizeof tickets);
    REQUIRE(!apply_update(&ctx,v,u));
    REQUIRE(!drone_update_witnesses(&ctx,d,v,u));
    REQUIRE(eq(&before,v,sizeof before));
    REQUIRE(eq(tickets,d->tickets[v->eid-1],sizeof tickets));
    return 1;
}

static int apply_one(drone *d, domain_pub *v, const rev_update *u)
{
    domain_pub next=*v;
    REQUIRE(apply_update(&ctx,&next,u));
    REQUIRE(drone_update_witnesses(&ctx,d,v,u));
    *v=next;
    return 1;
}

static int local_case(size_t batch)
{
    const uint64_t start=100000, now=start+1, tp=start+LIFETIME;
    size_t index[ISSUERS]={0,batch};
    size_t expected[ISSUERS]={batch,1};
    cda_req report;
    byte traced[IDS];
    memset(log_count,0,sizeof log_count);
    REQUIRE(setup(&ctx,&ta,&rng));
    REQUIRE(gcs_register(&ctx,&ta,&station,301,3,&rng));
    for(size_t i=0;i<ISSUERS;i++) {
        REQUIRE(dea_init(&ctx,&issuer[i],i+1,&rng));
        REQUIRE(gcs_sync_initial(&station,&issuer[i].pub));
        local[i]=issuer[i].pub;
    }
    REQUIRE(register_local(&target,101,start,tp));
    REQUIRE(register_local(&survivor,102,start,tp));
    for(size_t i=0;i<ISSUERS;i++) {
        REQUIRE(login_local(&target,i,index[i],expected[i],start));
        REQUIRE(login_local(&survivor,i,index[i],expected[i],start));
        REQUIRE(auth_local(&survivor,i,index[i],start,NULL));
    }
    REQUIRE(auth_local(&target,0,0,start,&report));
    memcpy(&snapshot,&survivor,sizeof snapshot);
    memcpy(&expired,&survivor,sizeof expired);
    memcpy(&prior_station,&station,sizeof prior_station);
    printf("\nCase: %zu + 1 missed updates; N=%d\n",batch,N_TEST);
    puts("  Initial authentication: PASS");

    /* Only the ground receives updates while the other drone is offline. */
    REQUIRE(ta_trace(&ctx,&ta,&issuer[0].pub,&report,station.id,traced));
    REQUIRE(eq(traced,target.id,IDS) && ta_revoke(&ta,traced));
    for(size_t i=0;i<ISSUERS;i++) {
        rev_update u;
        int rc;
        while((rc=dea_revoke_next(&ctx,&issuer[i],&ta,traced,&rng,&u))==1) {
            REQUIRE(log_count[i]<B_TEST);
            log_entries[i][log_count[i]++]=u;
            REQUIRE(apply_update(&ctx,&station.view[i],&u));
        }
        REQUIRE(rc==0 && log_count[i]==expected[i]);
        REQUIRE(local[i].version==0 && station.view[i].version==expected[i]);
        REQUIRE(token_count(&survivor,i)==expected[i]);
        printf("  DEA %zu: local=%" PRIu64 ", current=%" PRIu64 ", missed=%zu\n",
               i+1,local[i].version,station.view[i].version,log_count[i]);
    }
    REQUIRE(preserved(&survivor,&snapshot));

    /* Same fresh request, same time, different accumulator snapshots. */
    for(size_t i=0;i<ISSUERS;i++) {
        cda_req q; cda_state s; cda_resp r;
        byte key[HS],ground_key[HS];
        const token *tk=&survivor.tickets[i][index[i]].tk;
        REQUIRE(membership(&local[i],&survivor.m[index[i]],tk));
        REQUIRE(!membership(&station.view[i],&survivor.m[index[i]],tk));
        REQUIRE(cda_request(&ctx,&survivor,index[i],i+1,station.id,now,&rng,&q,&s));
        REQUIRE(cda_respond(&ctx,&prior_station,&q,now,&rng,&r,ground_key));
        REQUIRE(cda_finish(&ctx,&survivor,&s,&r,now,key));
        REQUIRE(eq(key,ground_key,HS));
        wipe(key,sizeof key); wipe(ground_key,sizeof ground_key);
        REQUIRE(!cda_respond(&ctx,&station,&q,now,&rng,&r,ground_key));
        wipe(ground_key,sizeof ground_key);
        printf("  DEA %zu: fresh request accepted by old state, rejected by current state: PASS\n",i+1);
    }

    /* Recover in order. A second copy loses one ticket through expiry. */
    drone_expire(&expired,read64(expired.m[0].expires));
    REQUIRE(!expired.tickets[0][0].valid);
    for(size_t i=0;i<ISSUERS;i++) {
        domain_pub revoked_view=local[i], expired_view=local[i];
        rev_update bad=log_entries[i][0];
        bad.sig.z[0]^=1;
        REQUIRE(rejected_update(&survivor,&local[i],&bad));
        if(log_count[i]>1) REQUIRE(rejected_update(&survivor,&local[i],&log_entries[i][1]));
        for(size_t j=0;j<log_count[i];j++) {
            const rev_update *u=&log_entries[i][j];
            REQUIRE(apply_one(&survivor,&local[i],u));
            REQUIRE(apply_one(&target,&revoked_view,u));
            REQUIRE(apply_one(&expired,&expired_view,u));
            REQUIRE(rejected_update(&survivor,&local[i],u));
        }
        REQUIRE(local[i].version==station.view[i].version && peq(&local[i].acc,&station.view[i].acc));
        REQUIRE(token_count(&survivor,i)==expected[i] && token_count(&target,i)==0);
        for(size_t j=0;j<expected[i];j++) {
            size_t k=index[i]+j;
            REQUIRE(survivor.tickets[i][k].version==local[i].version);
            REQUIRE(!eq(survivor.tickets[i][k].tk.w,snapshot.tickets[i][k].tk.w,PS));
            REQUIRE(membership(&local[i],&survivor.m[k],&survivor.tickets[i][k].tk));
            REQUIRE(auth_local(&survivor,i,k,now,NULL));
        }
        cda_req q; cda_state s;
        REQUIRE(!cda_request(&ctx,&target,index[i],i+1,station.id,now,&rng,&q,&s));
        printf("  DEA %zu: recovered version=%" PRIu64 ", original authorizations=%zu, authentication=PASS\n",
               i+1,local[i].version,expected[i]);
    }
    REQUIRE(preserved(&survivor,&snapshot));
    REQUIRE(!expired.tickets[0][0].valid);
    cda_req q; cda_state s;
    REQUIRE(!cda_request(&ctx,&expired,0,1,station.id,read64(expired.m[0].expires),&rng,&q,&s));
    puts("  Tampered and duplicate updates rejected; signed out-of-order update rejected when applicable.");
    puts("  Revoked and expired authorizations not restored: PASS");
    puts("  Original identity, pseudonyms and authorizations preserved; session keys match: PASS");
    puts("  Re-registration and re-authorization: not performed");
    wipe(&snapshot,sizeof snapshot); wipe(&expired,sizeof expired);
    wipe(&target,sizeof target); wipe(&survivor,sizeof survivor);
    wipe(&prior_station,sizeof prior_station); wipe(&station,sizeof station);
    wipe(&ta,sizeof ta); wipe(issuer,sizeof issuer);
    return 1;
}

/* TCP recovery test client. */
static int fetch_updates(size_t domain, size_t *applied)
{
    domain_pub *v=&local[domain];
    *applied=0;
    for(size_t i=0;i<4097;i++) {
        wire q,r; rev_update u;
        winit(&q); wnum(&q,domain+1); wnum(&q,v->version);
        REQUIRE(exchange(host,PUBLIC_PORT,W_SYNC,&q,&r));
        uint64_t more=rnum(&r);
        if(more==0) { REQUIRE(wdone(&r)); return 1; }
        REQUIRE(more==1 && get_rev(&r,&u) && wdone(&r));
        REQUIRE(apply_one(&survivor,v,&u));
        (*applied)++;
    }
    return 0;
}

static int register_net(uint64_t id)
{
    reg_req q; reg_resp r; reg_state s; wire out,in;
    uint64_t now=wall_now();
    REQUIRE(now && drone_prepare(&ctx,&survivor,id,N_TEST,now,now+LIFETIME,&rng,&q,&s));
    winit(&out); put_reg_req(&out,&q);
    REQUIRE(exchange("127.0.0.1",ENROLL_PORT,W_REGISTER,&out,&in));
    REQUIRE(get_reg_resp(&in,&r) && wdone(&in) && drone_finish(&ctx,&survivor,&s,&r));
    wipe(&s,sizeof s); wipe(&r,sizeof r); wipe(&in,sizeof in);
    return 1;
}

static int login_net(size_t domain,size_t start,size_t count)
{
    idl_req q; idl_resp r; idl_state s; wire out,in;
    uint64_t now=wall_now();
    REQUIRE(now && idl_request(&ctx,&survivor,&local[domain],start,count,now,&rng,&q,&s));
    winit(&out); wnum(&out,domain+1); wnum(&out,local[domain].version); put_idl_req(&out,&q);
    REQUIRE(exchange(host,PUBLIC_PORT,W_IDL,&out,&in));
    REQUIRE(get_idl_resp(&in,&r));
    REQUIRE(wdone(&in));

    uint64_t checked = wall_now();

    if (!idl_finish(&survivor,&s,&r,checked)) {
        fprintf(stderr,
            "FAIL: IDL response verification | "
            "T1=%" PRIu64 ", T2=%" PRIu64 ", now=%" PRIu64 "\n",
            q.T1, r.T2, checked);
        return 0;
    }
    wipe(&s,sizeof s);
    return 1;
}

/* A stale witness must elicit an empty W_ERROR response. */
static int auth_net(size_t domain,size_t index,int expect_reject)
{
    wire out,in; cda_req q; cda_resp r; cda_state s;
    byte key[HS]={0},proof[HS]={0},expected[HS]={0};
    unsigned type=0; int fd=-1,ok=0;
    if(!survivor.tickets[domain][index].valid ||
       !membership(&local[domain],&survivor.m[index],&survivor.tickets[domain][index].tk)) goto done;
    uint64_t now=wall_now();
    if(!now || !cda_request(&ctx,&survivor,index,domain+1,gid,now,&rng,&q,&s)) goto done;
    winit(&out); put_cda_req(&out,&q);
    fd=net_connect(host,PUBLIC_PORT);
    if(fd<0 || !send_frame(fd,W_CDA,&out) || !recv_frame(fd,&type,&in)) goto done;
    if(expect_reject) {
        uint64_t received=wall_now();
        ok=type==W_ERROR && wdone(&in) && received>=now && received-now<=DELTA_T;
        if(ok) printf("GCS rejected fresh request with stale witness: DEA=%zu, index=%zu, local version=%" PRIu64 "\n",domain+1,index,local[domain].version);
        goto done;
    }
    if(type!=(W_CDA|W_REPLY) || !get_cda_resp(&in,&r) || !wdone(&in)) goto done;
    uint64_t checked=wall_now();
    if(!cda_finish(&ctx,&survivor,&s,&r,checked,key)) {
        fprintf(stderr,"CDA response verification failed: T3=%" PRIu64 ", T4=%" PRIu64 ", now=%" PRIu64 "\n",q.T3,r.T4,checked);
        goto done;
    }
    winit(&out); key_confirm(key,&q,&r,"drone",proof); PUT(&out,proof);
    if(!send_frame(fd,W_CONFIRM,&out) || !recv_frame(fd,&type,&in) || type!=(W_CONFIRM|W_REPLY)) goto done;
    GET(&in,proof); key_confirm(key,&q,&r,"ground",expected);
    ok=wdone(&in) && eq(proof,expected,HS);
    if(ok) printf("Authentication: PASS | DEA=%zu, index=%zu, key confirmation=PASS\n",domain+1,index);
done:
    if(fd>=0) close(fd);
    wipe(&s,sizeof s); wipe(key,sizeof key); wipe(proof,sizeof proof); wipe(expected,sizeof expected);
    if(!ok) fprintf(stderr,"FAIL: CDA | DEA=%zu, index=%zu, expected=%s, response=%u\n",domain+1,index,expect_reject?"W_ERROR":"success",type);
    return ok;
}

static int network_client(const char *ip,const char *boot,uint64_t id)
{
    size_t start[ISSUERS]={0,B_TEST}, count[ISSUERS]={B_TEST,1};
    int recovered=0, stale_checked=0;
    host=ip;
    REQUIRE(boot_read(boot,&ctx,local,gid));
    REQUIRE(register_net(id));
    for(size_t i=0;i<ISSUERS;i++) {
        size_t applied;
        REQUIRE(fetch_updates(i,&applied));
        REQUIRE(login_net(i,start[i],count[i]));
        REQUIRE(auth_net(i,start[i],0));
    }
    memcpy(&snapshot,&survivor,sizeof snapshot);
    uint64_t initial[ISSUERS];
    for(size_t i=0;i<ISSUERS;i++) {
        initial[i]=local[i].version;
        REQUIRE(token_count(&survivor,i)==count[i]);
    }
    printf("READY id=%" PRIu64 " versions=%" PRIu64 ",%" PRIu64 " tokens=%zu,%zu\n",
           id,initial[0],initial[1],token_count(&survivor,0),token_count(&survivor,1));
    char line[80];
    while(fgets(line,sizeof line,stdin)) {
        line[strcspn(line,"\r\n")]=0;
        if(!strcmp(line,"quit")) break;
        if(!strcmp(line,"status")) {
            printf("STATE id=%" PRIu64 " versions=%" PRIu64 ",%" PRIu64 " tokens=%zu,%zu\n",id,local[0].version,local[1].version,token_count(&survivor,0),token_count(&survivor,1));
        } else if(!strcmp(line,"stale")) {
            REQUIRE(!recovered && !stale_checked);
            REQUIRE(preserved(&survivor,&snapshot));
            for(size_t i=0;i<ISSUERS;i++) {
                REQUIRE(local[i].version==initial[i]);
                REQUIRE(auth_net(i,start[i],1));
            }
            stale_checked=1;
            puts("STALE: PASS (explicit GCS rejection in both domains)");
        } else if(!strcmp(line,"recover")) {
            REQUIRE(stale_checked && !recovered);
            for(size_t i=0;i<ISSUERS;i++) {
                size_t applied;
                REQUIRE(fetch_updates(i,&applied));
                REQUIRE(applied==count[i] && local[i].version==initial[i]+count[i]);
                REQUIRE(token_count(&survivor,i)==count[i]);
                printf("DEA %zu: applied %zu signed update(s), version=%" PRIu64 "\n",i+1,applied,local[i].version);
            }
            REQUIRE(preserved(&survivor,&snapshot));
            recovered=1;
            puts("RECOVERY: PASS (original authorizations preserved)");
        } else if(!strcmp(line,"verify")) {
            REQUIRE(recovered);
            for(size_t i=0;i<ISSUERS;i++) for(size_t j=0;j<count[i];j++) {
                size_t k=start[i]+j;
                REQUIRE(survivor.tickets[i][k].version==local[i].version);
                REQUIRE(!eq(survivor.tickets[i][k].tk.w,snapshot.tickets[i][k].tk.w,PS));
                REQUIRE(auth_net(i,k,0));
            }
            REQUIRE(preserved(&survivor,&snapshot));
            puts("VERIFY: PASS (5/5 original authorizations; no re-registration or re-authorization)");
        } else { fprintf(stderr,"Unknown test command: %s\n",line); return 0; }
    }
    wipe(&snapshot,sizeof snapshot); wipe(&survivor,sizeof survivor);
    return 1;
}

int main(int argc,char **argv)
{
    setvbuf(stdout,NULL,_IOLBF,0);
    if(!rng_init(&rng)) { fputs("Cannot initialize RNG.\n",stderr); return 1; }
    int ok=0;
    if(argc==1) {
        printf("P3CDA offline witness recovery | BN254 / SHA-256 | CHUNK=%d\n",CHUNK);
        ok=local_case(1) && local_case(B_TEST);
        if(ok) puts("Result: PASS (offline witness recovery)");
    } else if(argc==5 && !strcmp(argv[1],"--client")) {
        uint64_t id;
        if(parse_num(argv[4],&id) && id) ok=network_client(argv[2],argv[3],id);
    } else fprintf(stderr,"Usage: %s [--client <ground-ip> <bootstrap-file> <id>]\n",argv[0]);
    KILL_CSPRNG(&rng);
    return ok?0:1;
}
