#ifndef P3CDA_H
#define P3CDA_H
#include "merkle.h"
#include "chameleon.h"
#include "accumulator.h"
#define MAX_DRONES 32
#define MAX_DOMAINS 4
#define MAX_AUTH 1024
#define MAX_BATCH 16
#define MAX_REPLAY 4096
#define DELTA_T 5
#define TOKEN_SIZE (IDS+PS)
typedef struct { byte V[IDS],w[PS]; } token;
typedef struct { uint64_t eid,version; point pk,acc; point2 Y; } domain_pub;
typedef struct { params p; point PKpub; } public_ctx;
typedef struct { bool used,revoked; byte id[IDS],Pi[PS],root[PS]; scalar rroot; delta d; uint64_t tp; size_t n; } ta_record;
typedef struct { scalar sk; ta_record rec[MAX_DRONES]; } authority;
typedef struct { bool used,revoked; byte id[IDS],Pi[PS],root[PS]; delta d; uint64_t tp; size_t n; } dea_record;
typedef struct { bool active; byte id[IDS],x[HS]; uint64_t expires; } auth_record;
typedef struct { scalar sk,y; domain_pub pub; dea_record rec[MAX_DRONES]; auth_record auth[MAX_AUTH]; } dea;
typedef struct { bool valid; uint64_t eid,version; token tk; } stored_token;
typedef struct { byte id[IDS],Pi[PS],PK[PS],root[PS]; scalar sk; delta d; uint64_t tp; size_t n; pseudonym m[MAX_PSEUDONYMS]; scalar psk[MAX_PSEUDONYMS]; merkle tree; stored_token tickets[MAX_DOMAINS][MAX_PSEUDONYMS]; } drone;
typedef struct { byte id[IDS],P[PS],PK[PS]; scalar sk; uint64_t domain; domain_pub view[MAX_DOMAINS]; bool present[MAX_DOMAINS]; byte seen[MAX_REPLAY][HS]; uint64_t seen_until[MAX_REPLAY]; } gcs;
typedef struct { byte id[IDS],R[PS],lr[2][HS]; uint64_t tp; size_t n; } reg_req;
typedef struct { byte P[PS],w[HS],root[PS]; delta d; } reg_resp;
typedef struct { scalar ri; } reg_state;
typedef struct { size_t count,proof_n; byte blocks[MAX_BATCH][BLOCK_SIZE],S1[IDS+PS],S2[PS],start_mask[8],proof[MAX_PROOF][HS],sig[HS]; uint64_t T1; } idl_req;
typedef struct { point Rs; size_t start,count; uint64_t T1,eid,version; bool active; } idl_state;
typedef struct { size_t count; byte tokens[MAX_BATCH][TOKEN_SIZE],h2[HS]; uint64_t T2; } idl_resp;
typedef struct { pseudonym m; token tk; byte RA[PS],sig[HS]; uint64_t eid,T3; } cda_req;
typedef struct { scalar ra; cda_req req; byte gid[IDS]; size_t index; bool active; } cda_state;
typedef struct { byte RB[PS],PK[PS],P[PS],h4[HS]; uint64_t T4; } cda_resp;
typedef struct { uint64_t eid,version; byte removed[HS],acc[PS]; authsig sig; } rev_update;
int setup(public_ctx *c,authority *ta,csprng *rng);
int dea_init(const public_ctx *c,dea *d,uint64_t eid,csprng *rng);
int gcs_register(const public_ctx *c,authority *ta,gcs *g,uint64_t id,uint64_t domain,csprng *rng);
int drone_prepare(const public_ctx *c,drone *d,uint64_t id,size_t n,uint64_t now,uint64_t tp,csprng *rng,reg_req *q,reg_state *s);
int ta_register(const public_ctx *c,authority *ta,const reg_req *q,csprng *rng,reg_resp *r);
int drone_finish(const public_ctx *c,drone *d,reg_state *s,const reg_resp *r);
int dea_sync_record(dea *d,const authority *ta,const byte id[IDS]); /* trusted channel */
int gcs_sync_initial(gcs *g,const domain_pub *p); /* trusted initial distribution */
int idl_request(const public_ctx *c,const drone *d,const domain_pub *dp,size_t start,size_t count,uint64_t now,csprng *rng,idl_req *q,idl_state *s);
int idl_authorize(const public_ctx *c,dea *d,const idl_req *q,uint64_t now,idl_resp *r);
int idl_finish(drone *d,idl_state *s,const idl_resp *r,uint64_t now);
int cda_request(const public_ctx *c,const drone *d,size_t index,uint64_t eid,const byte gid[IDS],uint64_t now,csprng *rng,cda_req *q,cda_state *s);
int cda_respond(const public_ctx *c,gcs *g,const cda_req *q,uint64_t now,csprng *rng,cda_resp *r,byte key[HS]);
int cda_finish(const public_ctx *c,const drone *d,cda_state *s,const cda_resp *r,uint64_t now,byte key[HS]);
int ta_trace(const public_ctx *c,const authority *ta,const domain_pub *dp,const cda_req *q,const byte gid[IDS],byte id[IDS]);
int ta_revoke(authority *ta,const byte id[IDS]); /* evidence already accepted by TA */
int dea_revoke_next(const public_ctx *c,dea *d,const authority *ta,const byte id[IDS],csprng *rng,rev_update *u); /* 1=one, 0=done, -1=error */
int apply_update(const public_ctx *c,domain_pub *view,const rev_update *u);
int drone_update_witnesses(const public_ctx *c,drone *d,const domain_pub *old,const rev_update *u);
void drone_expire(drone *d,uint64_t now);
void dea_expire(dea *d,uint64_t now);
typedef struct { byte id[IDS],lr[2][HS]; uint64_t old_tp,new_tp; size_t n; authsig sig; } update_req;
int drone_update_prepare(const public_ctx *c,const drone *d,drone *fresh,size_t n,uint64_t now,uint64_t tp,csprng *rng,update_req *q);
int ta_update(const public_ctx *c,authority *ta,const update_req *q,uint64_t now,csprng *rng,delta *out);
int drone_update_finish(const public_ctx *c,drone *d,drone *fresh,const delta *nd);
int pseudonym_update(const public_ctx *c,authority *ta,drone *d,size_t n,uint64_t now,uint64_t tp,csprng *rng); /* trusted update transaction */
#endif
