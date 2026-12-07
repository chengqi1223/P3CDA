#include "p3cda.h"
#include <string.h>
#include <stdlib.h>
static int valid_time(uint64_t sent,uint64_t now){
    return sent<=now&&now-sent<=DELTA_T;
}
static size_t slot(uint64_t eid){
    return eid>=1&&eid<=MAX_DOMAINS?(size_t)(eid-1):MAX_DOMAINS;
}
static ta_record *ta_find(authority *a,const byte id[IDS]){
    for(size_t i=0;i<MAX_DRONES;i++)if(a->rec[i].used&&eq(a->rec[i].id,id,IDS))return &a->rec[i];
    return NULL;
}
static dea_record *dea_find(dea *a,const byte id[IDS]){
    for(size_t i=0;i<MAX_DRONES;i++)if(a->rec[i].used&&eq(a->rec[i].id,id,IDS))return &a->rec[i];
    return NULL;
}
static void pack_block(byte b[BLOCK_SIZE],const pseudonym *m){
    memcpy(b,m->pid,IDS);
    memcpy(b+IDS,m->pk,PS);
    memcpy(b+IDS+PS,m->expires,8);
}
static void unpack_block(pseudonym *m,const byte b[BLOCK_SIZE]){
    memcpy(m->pid,b,IDS);
    memcpy(m->pk,b+IDS,PS);
    memcpy(m->expires,b+IDS+PS,8);
}
static void pack_token(byte b[TOKEN_SIZE],const token *t){
    memcpy(b,t->V,IDS);
    memcpy(b+IDS,t->w,PS);
}
static void unpack_token(token *t,const byte b[TOKEN_SIZE]){
    memcpy(t->V,b,IDS);
    memcpy(t->w,b+IDS,PS);
}
static int pk_mul(const public_ctx *c,byte out[PS],scalar k){
    point q;
    pmul(&q,&c->p.g,k);
    return pencode(out,&q);
}
static int shared(byte out[PS],const point *P,scalar sk){
    point q;
    pmul(&q,P,sk);
    return pencode(out,&q);
}
static void identity_hash(const public_ctx *c,scalar h,const byte id[IDS],const byte P[PS],const byte *root){
    byte b[HS];
    if(root)HASH("id-drone",b,F(id,IDS),F(P,PS),F(root,PS));
    else HASH("id-gcs",b,F(id,IDS),F(P,PS));
    shash(&c->p,b,h);
}
static int derived_pk(const public_ctx *c,point *out,const byte id[IDS],const byte P[PS],const byte *root){
    point q;
    scalar h;
    if(!pdecode(&q,P))return 0;
    identity_hash(c,h,id,P,root);
    pmul(out,&q,h);
    padd(out,out,&c->PKpub);
    return !ECP_BN254_isinf(out);
}
static int gen_pseudonyms(const public_ctx *c,drone *d,size_t n,uint64_t now,uint64_t tp,csprng *rng){
    if(n<2||n>MAX_PSEUDONYMS||tp<=now||tp-now<=n)return 0;
    d->n=n;
    d->tp=tp;
    for(size_t i=0;i<n;i++){
        pseudonym *m=&d->m[i];
        scalar z;
        byte zb[HS],h[HS];
        do{
            for(size_t j=0;j<IDS;j++)m->pid[j]=(byte)RAND_byte(rng);
            srandom(&c->p,rng,z);
            sencode(zb,z);
            HASH("psk",h,A(m->pid),A(zb));
            shash(&c->p,h,d->psk[i]);
        }while(B(iszilch)(d->psk[i]));
        wipe(z,sizeof z);
        wipe(zb,sizeof zb);
        wipe(h,sizeof h);
        if(!pk_mul(c,m->pk,d->psk[i]))return 0;
        uint64_t step=(tp-now)/(n+1);
        u64be(m->expires,now+step*(i+1));
    }
    return merkle_build(&d->tree,d->m,n);
}
int setup(public_ctx *c,authority *ta,csprng *rng){
    memset(ta,0,sizeof *ta);
    if(!params_init(&c->p))return 0;
    srandom(&c->p,rng,ta->sk);
    pmul(&c->PKpub,&c->p.g,ta->sk);
    return 1;
}
int dea_init(const public_ctx *c,dea *d,uint64_t eid,csprng *rng){
    if(slot(eid)==MAX_DOMAINS)return 0;
    memset(d,0,sizeof *d);
    d->pub.eid=eid;
    srandom(&c->p,rng,d->sk);
    pmul(&d->pub.pk,&c->p.g,d->sk);
    acc_init(&c->p,rng,d->y,&d->pub.Y,&d->pub.acc);
    return 1;
}
/* GCS registration follows implicit-key extraction without a Merkle root. */
int gcs_register(const public_ctx *c,authority *ta,gcs *g,uint64_t id,uint64_t domain,csprng *rng){
    if(slot(domain)==MAX_DOMAINS)return 0;
    memset(g,0,sizeof *g);
    u64be(g->id,id);
    g->domain=domain;
    scalar ri,rda,h,w,t;
    point R,Q,check,pk;
    srandom(&c->p,rng,ri);
    srandom(&c->p,rng,rda);
    pmul(&R,&c->p.g,ri);
    pmul(&Q,&c->p.g,rda);
    padd(&Q,&Q,&R);
    if(!pencode(g->P,&Q))return 0;
    identity_hash(c,h,g->id,g->P,NULL);
    smul(&c->p,w,h,rda);
    sadd(&c->p,w,w,ta->sk);
    smul(&c->p,t,ri,h);
    sadd(&c->p,g->sk,t,w);
    pmul(&pk,&c->p.g,g->sk);
    int ok=pencode(g->PK,&pk)&&derived_pk(c,&check,g->id,g->P,NULL)&&peq(&pk,&check);
    wipe(ri,sizeof ri);
    wipe(rda,sizeof rda);
    wipe(w,sizeof w);
    wipe(t,sizeof t);
    return ok;
}
int drone_prepare(const public_ctx *c,drone *d,uint64_t id,size_t n,uint64_t now,uint64_t tp,csprng *rng,reg_req *q,reg_state *s){
    memset(d,0,sizeof *d);
    u64be(d->id,id);
    if(!gen_pseudonyms(c,d,n,now,tp,rng))return 0;
    srandom(&c->p,rng,s->ri);
    memcpy(q->id,d->id,IDS);
    memcpy(q->lr,d->tree.node+2,2*HS);
    q->tp=tp;
    q->n=n;
    return pk_mul(c,q->R,s->ri);
}
int ta_register(const public_ctx *c,authority *ta,const reg_req *q,csprng *rng,reg_resp *r){
    point R,P,Q;
    scalar rda,h,w;
    if(q->n<2||q->n>MAX_PSEUDONYMS||ta_find(ta,q->id)||!pdecode(&R,q->R))return 0;
    ta_record *e=NULL;
    for(size_t i=0;i<MAX_DRONES;i++)if(!ta->rec[i].used){
        e=&ta->rec[i];
        break;
    }
    if(!e)return 0;
    srandom(&c->p,rng,e->rroot);
    if(!pk_mul(c,r->root,e->rroot)||!ch_adapt(&c->p,ta->sk,e->rroot,q->lr,q->tp,rng,&r->d))return 0;
    srandom(&c->p,rng,rda);
    pmul(&Q,&c->p.g,rda);
    padd(&P,&R,&Q);
    if(!pencode(r->P,&P))return 0;
    identity_hash(c,h,q->id,r->P,r->root);
    smul(&c->p,w,h,rda);
    sadd(&c->p,w,w,ta->sk);
    sencode(r->w,w);
    e->used=true;
    e->revoked=false;
    memcpy(e->id,q->id,IDS);
    memcpy(e->Pi,r->P,PS);
    memcpy(e->root,r->root,PS);
    e->d=r->d;
    e->tp=q->tp;
    e->n=q->n;
    wipe(rda,sizeof rda);
    wipe(w,sizeof w);
    return 1;
}
int drone_finish(const public_ctx *c,drone *d,reg_state *s,const reg_resp *r){
    scalar h,w;
    point pk,check;
    byte root[PS];
    int ok=0;
    if(!sdecode(&c->p,w,r->w)||!ch_recover(&c->p,&c->PKpub,(const byte (*)[HS])(d->tree.node+2),d->tp,&r->d,root)||!eq(root,r->root,PS))goto done;
    identity_hash(c,h,d->id,r->P,r->root);
    smul(&c->p,h,h,s->ri);
    sadd(&c->p,d->sk,h,w);
    pmul(&pk,&c->p.g,d->sk);
    if(!derived_pk(c,&check,d->id,r->P,r->root)||!peq(&pk,&check)||!pencode(d->PK,&pk))goto done;
    memcpy(d->Pi,r->P,PS);
    memcpy(d->root,r->root,PS);
    d->d=r->d;
    ok=1;
done:wipe(s,sizeof *s);
     wipe(w,sizeof w);
     if(!ok)wipe(d->sk,sizeof d->sk);
     return ok;
}
int dea_sync_record(dea *d,const authority *ta,const byte id[IDS]){
    const ta_record *r=NULL;
    for(size_t i=0;i<MAX_DRONES;i++)if(ta->rec[i].used&&eq(ta->rec[i].id,id,IDS)){
        r=&ta->rec[i];
        break;
    }
    if(!r)return 0;
    dea_record *e=dea_find(d,id);
    if(!e){
        for(size_t i=0;i<MAX_DRONES;i++)if(!d->rec[i].used){
            e=&d->rec[i];
            break;
        }
    }
    if(!e|| (e->used&&e->revoked&&!r->revoked))return 0;
    e->used=true;
    e->revoked=r->revoked;
    memcpy(e->id,id,IDS);
    memcpy(e->Pi,r->Pi,PS);
    memcpy(e->root,r->root,PS);
    e->d=r->d;
    e->tp=r->tp;
    e->n=r->n;
    return 1;
}
int gcs_sync_initial(gcs *g,const domain_pub *p){
    size_t i=slot(p->eid);
    if(i==MAX_DOMAINS||g->present[i])return 0;
    g->view[i]=*p;
    g->present[i]=true;
    return 1;
}
/* V-D. Single and contiguous batch IDL share a multiproof and signature. */
static void s1_seed(const pseudonym *m,const byte sh[PS],byte h[HS]){
    HASH("S1",h,A(m->pid),F(sh,PS));
}
static void s2_seed(const byte Pi[PS],const byte S1[IDS+PS],byte h[HS]){
    HASH("S2",h,F(Pi,PS),F(S1,IDS+PS));
}
static void batch_seed(const pseudonym *prev,const byte sh[PS],size_t j,byte h[HS]){
    byte i[8];
    u64be(i,j);
    HASH("batch-block",h,A(prev->pid),F(sh,PS),A(i));
}
static void proof_seed(const idl_req *q,const byte Rs[PS],size_t j,byte h[HS]){
    byte i[8];
    u64be(i,j);
    HASH("proof-mask",h,A(q->S2),F(Rs,PS),A(i));
}
static void hash_h1(const idl_req *q,const delta *d,uint64_t tp,const byte Rs[PS],uint64_t eid,byte out[HS]){
    byte n[8],p[8],t[8],t1[8],e[8];
    u64be(n,q->count);
    u64be(p,q->proof_n);
    u64be(t,tp);
    u64be(t1,q->T1);
    u64be(e,eid);
    HASH("h1",out,A(n),F(q->blocks,q->count*BLOCK_SIZE),A(p),F(q->proof,q->proof_n*HS),A(q->start_mask),A(q->S1),A(q->S2),A(d->r),A(d->K),A(t),A(t1),F(Rs,PS),A(e));
}
static void hash_h2(const idl_resp *r,const byte Rs[PS],byte out[HS]){
    byte t[8],n[8];
    u64be(t,r->T2);
    u64be(n,r->count);
    HASH("h2",out,A(n),F(r->tokens,r->count*TOKEN_SIZE),A(t),F(Rs,PS));
}
static void token_seed(const byte Rs[PS],const byte prev[TOKEN_SIZE],size_t j,byte h[HS]){
    byte i[8];
    u64be(i,j);
    HASH("batch-token",h,F(Rs,PS),F(prev,TOKEN_SIZE),A(i));
}
static void element_hash(const public_ctx *c,const pseudonym *m,const token *tk,scalar x){
    byte h[HS];
    HASH("acc-x",h,A(m->pid),A(m->pk),A(m->expires),A(tk->V));
    shash(&c->p,h,x);
}
static int trace_mask(const public_ctx *c,const pseudonym *m,const point *dh,byte maskid[IDS]){
    byte h[HS],v[PS];
    scalar x;
    point Q;
    HASH("trace-pid",h,A(m->pid),A(m->pk));
    shash(&c->p,h,x);
    pmul(&Q,&c->p.g,x);
    padd(&Q,&Q,dh);
    if(!pencode(v,&Q))return 0;
    HASH("trace-mask",h,A(v));
    memcpy(maskid,h,IDS);
    return 1;
}
static int witness_verify(const public_ctx *c,const domain_pub *dp,const pseudonym *m,const token *tk){
    point w;
    scalar x;
    if(!pdecode(&w,tk->w))return 0;
    element_hash(c,m,tk,x);
    return acc_verify(&c->p,&dp->acc,&dp->Y,x,&w);
}
int idl_request(const public_ctx *c,const drone *d,const domain_pub *dp,size_t start,size_t count,uint64_t now,csprng *rng,idl_req *q,idl_state *s){
    if(slot(dp->eid)==MAX_DOMAINS||!count||count>MAX_BATCH||start>=d->n||count>d->n-start||now>=d->tp)return 0;
    memset(q,0,sizeof *q);
    memset(s,0,sizeof *s);
    q->count=count;
    q->T1=now;
    byte sh[PS],h[HS],rsb[PS];
    scalar rs,e,sig;
    for(size_t i=0;i<count;i++){
        size_t j=start+i;
        if(now>=read64(d->m[j].expires)||B(iszilch)((chunk*)d->psk[j]))return 0;
        pack_block(q->blocks[i],&d->m[j]);
        if(i){
            if(!shared(sh,&dp->pk,(chunk*)d->psk[j-1]))return 0;
            batch_seed(&d->m[j-1],sh,i+1,h);
            mask("block-expand",h,q->blocks[i],BLOCK_SIZE);
        }
    }
    if(!shared(sh,&dp->pk,(chunk*)d->psk[start]))return 0;
    s1_seed(&d->m[start],sh,h);
    memcpy(q->S1,d->id,IDS);
    memcpy(q->S1+IDS,d->Pi,PS);
    mask("S1-expand",h,q->S1,sizeof q->S1);
    srandom(&c->p,rng,rs);
    pmul(&s->Rs,&c->p.g,rs);
    if(!pencode(rsb,&s->Rs))return 0;
    memcpy(q->S2,rsb,PS);
    s2_seed(d->Pi,q->S1,h);
    mask("S2-expand",h,q->S2,PS);
    q->proof_n=merkle_prove(&d->tree,start,count,q->proof);
    if(q->proof_n==SIZE_MAX)return 0;
    u64be(q->start_mask,start);
    proof_seed(q,rsb,0,h);
    mask("proof-index-expand",h,q->start_mask,8);
    for(size_t i=0;i<q->proof_n;i++){
        proof_seed(q,rsb,i+1,h);
        for(size_t j=0;j<HS;j++)q->proof[i][j]^=h[j];
    }
    hash_h1(q,&d->d,d->tp,rsb,dp->eid,h);
    shash(&c->p,h,e);
    smul(&c->p,sig,e,(chunk*)d->sk);
    sadd(&c->p,sig,sig,rs);
    sencode(q->sig,sig);
    s->start=start;
    s->count=count;
    s->T1=now;
    s->eid=dp->eid;
    s->version=dp->version;
    s->active=true;
    wipe(rs,sizeof rs);
    wipe(sh,sizeof sh);
    wipe(h,sizeof h);
    return 1;
}
int idl_authorize(const public_ctx *c,dea *d,const idl_req *q,uint64_t now,idl_resp *r){
    if(!q->count||q->count>MAX_BATCH||q->proof_n>MAX_PROOF||!valid_time(q->T1,now))return 0;
    dea_expire(d,now);
    size_t n=q->count;
    pseudonym m[MAX_BATCH];
    byte sh[PS],h[HS],identity[IDS+PS],rsb[PS],startb[8],pr[MAX_PROOF][HS],lr[2][HS],root[PS];
    point pp,Rs,pk,L,R,dh;
    scalar e,sig,x;
    unpack_block(&m[0],q->blocks[0]);
    if(!pdecode(&pp,m[0].pk)||!shared(sh,&pp,d->sk))return 0;
    s1_seed(&m[0],sh,h);
    memcpy(identity,q->S1,sizeof identity);
    mask("S1-expand",h,identity,sizeof identity);
    dea_record *rec=dea_find(d,identity);
    if(!rec||rec->revoked||now>=rec->tp||!eq(identity+IDS,rec->Pi,PS))return 0;
    s2_seed(rec->Pi,q->S1,h);
    memcpy(rsb,q->S2,PS);
    mask("S2-expand",h,rsb,PS);
    if(!pdecode(&Rs,rsb))return 0;
    for(size_t i=1;i<n;i++){
        byte b[BLOCK_SIZE];
        if(!pdecode(&pp,m[i-1].pk)||!shared(sh,&pp,d->sk))return 0;
        batch_seed(&m[i-1],sh,i+1,h);
        memcpy(b,q->blocks[i],sizeof b);
        mask("block-expand",h,b,sizeof b);
        unpack_block(&m[i],b);
    }
    for(size_t i=0;i<n;i++){
        uint64_t t=read64(m[i].expires);
        if(t<=now||t>=rec->tp||!pdecode(&pp,m[i].pk)||(i&&t<=read64(m[i-1].expires)))return 0;
    }
    memcpy(startb,q->start_mask,8);
    proof_seed(q,rsb,0,h);
    mask("proof-index-expand",h,startb,8);
    uint64_t start=read64(startb);
    if(start>=rec->n||n>rec->n-start)return 0;
    for(size_t i=0;i<q->proof_n;i++){
        proof_seed(q,rsb,i+1,h);
        for(size_t j=0;j<HS;j++)pr[i][j]=q->proof[i][j]^h[j];
    }
    if(!merkle_recover(rec->n,(size_t)start,n,m,pr,q->proof_n,lr)||!ch_recover(&c->p,&c->PKpub,lr,rec->tp,&rec->d,root)||!eq(root,rec->root,PS)||!derived_pk(c,&pk,rec->id,rec->Pi,root))return 0;
    hash_h1(q,&rec->d,rec->tp,rsb,d->pub.eid,h);
    shash(&c->p,h,e);
    if(!sdecode(&c->p,sig,q->sig))return 0;
    pmul(&L,&c->p.g,sig);
    pmul(&R,&pk,e);
    padd(&R,&R,&Rs);
    if(!peq(&L,&R))return 0;
    /* Prepare all tokens before committing; duplicate authorizations rejected. */
    for(size_t i=0;i<MAX_AUTH;i++)if(d->auth[i].active&&d->auth[i].expires<=now)d->auth[i].active=false;
    size_t free_slot[MAX_BATCH],nf=0;
    for(size_t i=0;i<MAX_AUTH&&nf<n;i++)if(!d->auth[i].active)free_slot[nf++]=i;
    if(nf!=n)return 0;
    token tk[MAX_BATCH];
    byte xb[MAX_BATCH][HS];
    pmul(&dh,&c->PKpub,d->sk);
    for(size_t i=0;i<n;i++){
        if(!trace_mask(c,&m[i],&dh,tk[i].V))return 0;
        for(size_t j=0;j<IDS;j++)tk[i].V[j]^=rec->id[j];
        element_hash(c,&m[i],&tk[i],x);
        sencode(xb[i],x);
        for(size_t j=0;j<MAX_AUTH;j++)if(d->auth[j].active&&eq(xb[i],d->auth[j].x,HS))return 0;
        for(size_t j=0;j<i;j++)if(eq(xb[i],xb[j],HS))return 0;
        point w;
        if(!acc_witness(&c->p,&d->pub.acc,d->y,x,&w))return 0;
        if(!pencode(tk[i].w,&w))return 0;
    }
    memset(r,0,sizeof *r);
    r->count=n;
    r->T2=now;
    for(size_t i=0;i<n;i++){
        pack_token(r->tokens[i],&tk[i]);
        if(i){
            byte prev[TOKEN_SIZE];
            pack_token(prev,&tk[i-1]);
            token_seed(rsb,prev,i+1,h);
            mask("token-expand",h,r->tokens[i],TOKEN_SIZE);
        }
    }
    hash_h2(r,rsb,r->h2);
    for(size_t i=0;i<n;i++){
        auth_record *a=&d->auth[free_slot[i]];
        a->active=true;
        memcpy(a->id,rec->id,IDS);
        memcpy(a->x,xb[i],HS);
        a->expires=read64(m[i].expires);
    }
    wipe(sh,sizeof sh);
    return 1;
}
int idl_finish(drone *d,idl_state *s,const idl_resp *r,uint64_t now){
    byte rsb[PS],h[HS],prev[TOKEN_SIZE];
    size_t i=slot(s->eid);
    if(!s->active||i==MAX_DOMAINS||r->count!=s->count||!r->count||r->count>MAX_BATCH||s->start>=d->n||r->count>d->n-s->start||!valid_time(r->T2,now)||r->T2<s->T1||!pencode(rsb,&s->Rs))return 0;
    hash_h2(r,rsb,h);
    if(!eq(h,r->h2,HS))return 0;
    token tk[MAX_BATCH];
    for(size_t j=0;j<r->count;j++){
        byte b[TOKEN_SIZE];
        memcpy(b,r->tokens[j],sizeof b);
        if(j){
            token_seed(rsb,prev,j+1,h);
            mask("token-expand",h,b,sizeof b);
        }
        memcpy(prev,b,sizeof b);
        unpack_token(&tk[j],b);
        point w;
        if(!pdecode(&w,tk[j].w))return 0;
    }
    for(size_t j=0;j<r->count;j++){
        stored_token *t=&d->tickets[i][s->start+j];
        t->valid=true;
        t->eid=s->eid;
        t->version=s->version;
        t->tk=tk[j];
    }
    wipe(s,sizeof *s);
    return 1;
}
/* Section V-E: cross-domain authentication. */
static void hash_h3(const cda_req *q,const byte gid[IDS],byte h[HS]){
    byte t[8],eid[8];
    u64be(t,q->T3);
    u64be(eid,q->eid);
    HASH("h3",h,A(q->RA),A(q->m.pid),A(q->m.pk),A(q->m.expires),A(q->tk.V),A(q->tk.w),A(eid),A(t),F(gid,IDS));
}
static void hash_h4(const cda_resp *r,const byte k1[PS],const byte k2[PS],byte h[HS]){
    byte t[8];
    u64be(t,r->T4);
    HASH("h4",h,A(r->RB),A(r->PK),A(r->P),A(t),F(k1,PS),F(k2,PS));
}
static void hash_key(const cda_req *q,const cda_resp *r,const byte k1[PS],const byte k2[PS],byte key[HS]){
    byte a[8],b[8];
    u64be(a,q->T3);
    u64be(b,r->T4);
    HASH("session-key",key,F(k1,PS),F(k2,PS),A(q->RA),A(r->RB),A(a),A(b));
}
static int cda_check(const public_ctx *c,const domain_pub *dp,const cda_req *q,const byte gid[IDS]){
    point RA,pp,L,R;
    scalar e,s;
    byte h[HS];
    if(q->eid!=dp->eid||!pdecode(&RA,q->RA)||!pdecode(&pp,q->m.pk)||!sdecode(&c->p,s,q->sig))return 0;
    hash_h3(q,gid,h);
    shash(&c->p,h,e);
    if(B(iszilch)(e))return 0;
    pmul(&L,&c->p.g,s);
    pmul(&R,&RA,e);
    padd(&R,&R,&pp);
    return peq(&L,&R)&&witness_verify(c,dp,&q->m,&q->tk);
}
int cda_request(const public_ctx *c,const drone *d,size_t index,uint64_t eid,const byte gid[IDS],uint64_t now,csprng *rng,cda_req *q,cda_state *s){
    size_t i=slot(eid);
    if(i==MAX_DOMAINS||index>=d->n||!d->tickets[i][index].valid||now>=read64(d->m[index].expires)||B(iszilch)((chunk*)d->psk[index]))return 0;
    memset(s,0,sizeof *s);
    q->m=d->m[index];
    q->tk=d->tickets[i][index].tk;
    q->T3=now;
    q->eid=eid;
    scalar h,z;
    byte hv[HS];
    do{
        srandom(&c->p,rng,s->ra);
        if(!pk_mul(c,q->RA,s->ra))return 0;
        hash_h3(q,gid,hv);
        shash(&c->p,hv,h);
    }while(B(iszilch)(h));
    smul(&c->p,z,h,s->ra);
    sadd(&c->p,z,z,(chunk*)d->psk[index]);
    sencode(q->sig,z);
    s->req=*q;
    s->index=index;
    memcpy(s->gid,gid,IDS);
    s->active=true;
    return 1;
}
int cda_respond(const public_ctx *c,gcs *g,const cda_req *q,uint64_t now,csprng *rng,cda_resp *r,byte key[HS]){
    size_t i=slot(q->eid);
    if(i==MAX_DOMAINS||!g->present[i]||g->domain==q->eid||!valid_time(q->T3,now)||now>=read64(q->m.expires))return 0;
    byte replay[HS];
    hash_h3(q,g->id,replay);
    size_t pos=MAX_REPLAY;
    for(size_t j=0;j<MAX_REPLAY;j++){
        if(g->seen_until[j]&&g->seen_until[j]>=now){
            if(eq(g->seen[j],replay,HS))return 0;
        }else if(pos==MAX_REPLAY)pos=j;
    }
    if(pos==MAX_REPLAY||!cda_check(c,&g->view[i],q,g->id))return 0;
    point RA,pp;
    scalar rb;
    byte k1[PS],k2[PS];
    if(!pdecode(&RA,q->RA)||!pdecode(&pp,q->m.pk))return 0;
    srandom(&c->p,rng,rb);
    if(!pk_mul(c,r->RB,rb)||!shared(k1,&pp,rb)||!shared(k2,&RA,g->sk)){
        wipe(rb,sizeof rb);
        return 0;
    }
    memcpy(r->PK,g->PK,PS);
    memcpy(r->P,g->P,PS);
    r->T4=now;
    hash_h4(r,k1,k2,r->h4);
    hash_key(q,r,k1,k2,key);
    memcpy(g->seen[pos],replay,HS);
    g->seen_until[pos]=q->T3>UINT64_MAX-DELTA_T?UINT64_MAX:q->T3+DELTA_T;
    wipe(rb,sizeof rb);
    wipe(k1,sizeof k1);
    wipe(k2,sizeof k2);
    return 1;
}
int cda_finish(const public_ctx *c,const drone *d,cda_state *s,const cda_resp *r,uint64_t now,byte key[HS]){
    point pk,expected,RB;
    byte k1[PS],k2[PS],h[HS];
    int ok=0;
    if(!s->active)return 0;
    if(s->index>=d->n||now>=read64(s->req.m.expires)||!valid_time(r->T4,now)||r->T4<s->req.T3||!pdecode(&pk,r->PK)||!derived_pk(c,&expected,s->gid,r->P,NULL)||!peq(&pk,&expected)||!pdecode(&RB,r->RB)||!shared(k1,&RB,(chunk*)d->psk[s->index])||!shared(k2,&pk,s->ra))goto done;
    hash_h4(r,k1,k2,h);
    if(!eq(h,r->h4,HS))goto done;
    hash_key(&s->req,r,k1,k2,key);
    ok=1;
done:wipe(k1,sizeof k1);
     wipe(k2,sizeof k2);
     wipe(s,sizeof *s);
     if(!ok)wipe(key,HS);
     return ok;
}
/* V-F. All identity-indexed authorizations are deleted, not only reported token. */
int ta_trace(const public_ctx *c,const authority *ta,const domain_pub *dp,const cda_req *q,const byte gid[IDS],byte id[IDS]){
    if(!cda_check(c,dp,q,gid))return 0;
    point dh;
    pmul(&dh,&dp->pk,(chunk*)ta->sk);
    if(!trace_mask(c,&q->m,&dh,id))return 0;
    for(size_t j=0;j<IDS;j++)id[j]^=q->tk.V[j];
    for(size_t j=0;j<MAX_DRONES;j++)if(ta->rec[j].used&&eq(ta->rec[j].id,id,IDS))return 1;
    return 0;
}
int ta_revoke(authority *ta,const byte id[IDS]){
    ta_record *r=ta_find(ta,id);
    if(!r)return 0;
    r->revoked=true;
    wipe(r->rroot,sizeof r->rroot);
    return 1;
}
static void update_hash(const rev_update *u,byte h[HS]){
    byte eid[8],ver[8];
    u64be(eid,u->eid);
    u64be(ver,u->version);
    HASH("revocation",h,A(eid),A(ver),A(u->removed),A(u->acc));
}
int dea_revoke_next(const public_ctx *c,dea *d,const authority *ta,const byte id[IDS],csprng *rng,rev_update *u){
    int revoked=0;
    for(size_t i=0;i<MAX_DRONES;i++)if(ta->rec[i].used&&ta->rec[i].revoked&&eq(ta->rec[i].id,id,IDS))revoked=1;
    if(!revoked)return -1;
    dea_record *r=dea_find(d,id);
    if(r)r->revoked=true;
    for(size_t i=0;i<MAX_AUTH;i++){
        auth_record *a=&d->auth[i];
        if(!a->active||!eq(a->id,id,IDS))continue;
        scalar x;
        point next;
        byte h[HS];
        if(d->pub.version==UINT64_MAX||!sdecode(&c->p,x,a->x))return -1;
        if(!acc_remove(&c->p,&d->pub.acc,d->y,x,&next))return -1;
        u->eid=d->pub.eid;
        u->version=d->pub.version+1;
        memcpy(u->removed,a->x,HS);
        if(!pencode(u->acc,&next))return -1;
        update_hash(u,h);
        if(!auth_sign(&c->p,rng,d->sk,h,&u->sig))return -1;
        d->pub.acc=next;
        d->pub.version=u->version;
        a->active=false;
        return 1;
    }
    return 0;
}
int apply_update(const public_ctx *c,domain_pub *view,const rev_update *u){
    byte h[HS];
    point next;
    scalar z;
    point2 Z;
    if(u->eid!=view->eid||view->version==UINT64_MAX||u->version!=view->version+1||!sdecode(&c->p,z,u->removed)||!pdecode(&next,u->acc))return 0;
    update_hash(u,h);
    if(!auth_verify(&c->p,&view->pk,h,&u->sig))return 0;
    /* The signed update is mandatory; the pairing check is optional. */
#if defined(P3_VERIFY_ACC_TRANSITION) && P3_VERIFY_ACC_TRANSITION
    p2mul(&Z,&c->p.g2,z);
    ECP2_BN254_add(&Z,&view->Y);
    if(!pair_eq(&view->acc,&c->p.g2,&next,&Z))return 0;
#else
    (void)Z;
#endif
    view->acc=next;
    view->version=u->version;
    return 1;
}
int drone_update_witnesses(const public_ctx *c,drone *d,const domain_pub *old,const rev_update *u){
    domain_pub next=*old;
    size_t k=slot(old->eid);
    if(k==MAX_DOMAINS||!apply_update(c,&next,u))return 0;
    scalar z,x;
    if(!sdecode(&c->p,z,u->removed))return 0;
    /* Stage changes so failure does not leave half-updated witnesses. */
    stored_token tmp[MAX_PSEUDONYMS];
    memcpy(tmp,d->tickets[k],sizeof tmp);
    for(size_t i=0;i<d->n;i++){
        stored_token *t=&tmp[i];
        if(!t->valid)continue;
        if(t->version!=old->version)return 0;
        element_hash(c,&d->m[i],&t->tk,x);
        if(B(comp)(x,z)==0){
            wipe(t,sizeof *t);
            continue;
        }
        point w;
        if(!pdecode(&w,t->tk.w)||!acc_update_witness(&c->p,&w,&next.acc,x,z,&w))return 0;
        if(!pencode(t->tk.w,&w))return 0;
        t->version=u->version;
    }
    memcpy(d->tickets[k],tmp,sizeof tmp);
    return 1;
}
void dea_expire(dea *d,uint64_t now){
    for(size_t i=0;i<MAX_AUTH;i++)if(d->auth[i].active&&d->auth[i].expires<=now)wipe(&d->auth[i],sizeof d->auth[i]);
    for(size_t i=0;i<MAX_DRONES;i++)if(d->rec[i].used&&!d->rec[i].revoked&&d->rec[i].tp<=now)wipe(&d->rec[i],sizeof d->rec[i]);
}
void drone_expire(drone *d,uint64_t now){
    for(size_t i=0;i<d->n;i++)if(now>=read64(d->m[i].expires)){
        wipe(d->psk[i],sizeof(scalar));
        for(size_t k=0;k<MAX_DOMAINS;k++)wipe(&d->tickets[k][i],sizeof(stored_token));
    }
}
/* Sign the update request with the registered identity key. */
static void update_req_hash(const update_req *q,byte h[HS]){
    byte a[8],b[8],n[8];
    u64be(a,q->old_tp);
    u64be(b,q->new_tp);
    u64be(n,q->n);
    HASH("pseudonym-update-request",h,A(q->id),A(q->lr),A(a),A(b),A(n));
}
int drone_update_prepare(const public_ctx *c,const drone *d,drone *fresh,size_t n,uint64_t now,uint64_t tp,csprng *rng,update_req *q){
    if(fresh==d||now<d->tp||n<2||n>MAX_PSEUDONYMS||tp<=now||tp-now<=n)return 0;
    memset(fresh,0,sizeof *fresh);
    memcpy(fresh->id,d->id,IDS);
    if(!gen_pseudonyms(c,fresh,n,now,tp,rng))return 0;
    memcpy(fresh->Pi,d->Pi,PS);
    memcpy(fresh->PK,d->PK,PS);
    memcpy(fresh->root,d->root,PS);
    memcpy(fresh->sk,d->sk,sizeof(scalar));
    memset(q,0,sizeof *q);
    memcpy(q->id,d->id,IDS);
    memcpy(q->lr,fresh->tree.node+2,2*HS);
    q->old_tp=d->tp;
    q->new_tp=tp;
    q->n=n;
    byte h[HS];
    update_req_hash(q,h);
    return auth_sign(&c->p,rng,fresh->sk,h,&q->sig);
}
int ta_update(const public_ctx *c,authority *ta,const update_req *q,uint64_t now,csprng *rng,delta *out){
    ta_record *r=ta_find(ta,q->id);
    if(!r||r->revoked||q->old_tp!=r->tp||now<r->tp||q->n<2||q->n>MAX_PSEUDONYMS||q->new_tp<=now||q->new_tp-now<=q->n)return 0;
    byte h[HS],root[PS];
    point pk;
    update_req_hash(q,h);
    if(!derived_pk(c,&pk,r->id,r->Pi,r->root)||!auth_verify(&c->p,&pk,h,&q->sig)||!ch_adapt(&c->p,ta->sk,r->rroot,q->lr,q->new_tp,rng,out)||!ch_recover(&c->p,&c->PKpub,q->lr,q->new_tp,out,root)||!eq(root,r->root,PS))return 0;
    r->d=*out;
    r->tp=q->new_tp;
    r->n=q->n;
    return 1;
}
int drone_update_finish(const public_ctx *c,drone *d,drone *fresh,const delta *nd){
    byte root[PS];
    if(fresh==d||fresh->tp<=d->tp||!eq(fresh->id,d->id,IDS)||!eq(fresh->root,d->root,PS)||!eq(fresh->PK,d->PK,PS)||!eq(fresh->Pi,d->Pi,PS)||!ch_recover(&c->p,&c->PKpub,(const byte (*)[HS])(fresh->tree.node+2),fresh->tp,nd,root)||!eq(root,d->root,PS))return 0;
    fresh->d=*nd;
    wipe(d,sizeof *d);
    *d=*fresh;
    wipe(fresh,sizeof *fresh);
    return 1;
}
int pseudonym_update(const public_ctx *c,authority *ta,drone *d,size_t n,uint64_t now,uint64_t tp,csprng *rng){
    drone *fresh=calloc(1,sizeof *fresh);
    if(!fresh)return 0;
    update_req q;
    delta nd;
    int ok=drone_update_prepare(c,d,fresh,n,now,tp,rng,&q)&&ta_update(c,ta,&q,now,rng,&nd)&&drone_update_finish(c,d,fresh,&nd);
    wipe(fresh,sizeof *fresh);
    free(fresh);
    return ok;
}
