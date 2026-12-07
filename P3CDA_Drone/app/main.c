#define _POSIX_C_SOURCE 200809L
#include "wire.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <unistd.h>
static public_ctx ctx;
static domain_pub views[ISSUERS];
static byte gid[IDS];
static csprng rng;
static drone node,fresh;
static const char*host;
static int sync_domain(uint64_t eid){if(eid<1||eid>ISSUERS)return 0;domain_pub*v=&views[eid-1];size_t applied=0;for(size_t i=0;i<4097;i++){wire q,r;winit(&q);wnum(&q,eid);wnum(&q,v->version);if(!exchange(host,PUBLIC_PORT,W_SYNC,&q,&r))return 0;uint64_t more=rnum(&r);if(more==0&&wdone(&r)){if(applied)printf("DEA %" PRIu64 ": applied %zu signed update(s), version=%" PRIu64 "\n",eid,applied,v->version);return 1;}rev_update u;if(more!=1||!get_rev(&r,&u)||!wdone(&r)||!drone_update_witnesses(&ctx,&node,v,&u)||!apply_update(&ctx,v,&u))return 0;applied++;}return 0;}
static int sync_all(void){for(uint64_t i=1;i<=ISSUERS;i++)if(!sync_domain(i))return 0;return 1;}
static int enroll(uint64_t id,size_t n,uint64_t lifetime){wire q,r;reg_req a;reg_resp b;reg_state s;uint64_t now=wall_now();int ok=0;winit(&q);if(now&&drone_prepare(&ctx,&node,id,n,now,now+lifetime,&rng,&a,&s)){put_reg_req(&q,&a);if(exchange("127.0.0.1",ENROLL_PORT,W_REGISTER,&q,&r)&&get_reg_resp(&r,&b)&&wdone(&r)&&drone_finish(&ctx,&node,&s,&b)){printf("TA registration: PASS | ID=%" PRIu64 ", N=%zu, TP=%" PRIu64 ", tree capacity=%zu\n",id,n,node.tp,node.tree.base);ok=1;}}wipe(&s,sizeof s);wipe(&b,sizeof b);wipe(&r,sizeof r);return ok;}
static int login(uint64_t eid,size_t start,size_t count){if(eid<1||eid>ISSUERS||!sync_domain(eid))return 0;wire q,r;idl_req a;idl_resp b;idl_state s;int ok=0;uint64_t now=wall_now();drone_expire(&node,now);winit(&q);if(now&&idl_request(&ctx,&node,&views[eid-1],start,count,now,&rng,&a,&s)){wnum(&q,eid);wnum(&q,views[eid-1].version);put_idl_req(&q,&a);if(exchange(host,PUBLIC_PORT,W_IDL,&q,&r)&&get_idl_resp(&r,&b)&&wdone(&r)&&idl_finish(&node,&s,&b,wall_now())){printf("IDL: PASS | DEA=%" PRIu64 ", start=%zu, count=%zu, proof nodes=%zu\n",eid,start,count,a.proof_n);ok=1;}}wipe(&s,sizeof s);return ok;}
static int authenticate(uint64_t eid,size_t index){if(eid<1||eid>ISSUERS||!sync_domain(eid))return 0;wire q,r;cda_req a;cda_resp b;cda_state s;byte key[HS]={0},proof[HS],expected[HS];unsigned t;int ok=0,fd=-1;uint64_t now=wall_now();drone_expire(&node,now);winit(&q);if(!now||!cda_request(&ctx,&node,index,eid,gid,now,&rng,&a,&s))goto done;put_cda_req(&q,&a);fd=net_connect(host,PUBLIC_PORT);
if(fd<0){
    fprintf(stderr,"CDA failed: connection\n");
    goto done;
}
if(!send_frame(fd,W_CDA,&q)){
    fprintf(stderr,"CDA failed: request transmission\n");
    goto done;
}
if(!recv_frame(fd,&t,&r)){
    fprintf(stderr,"CDA failed: response reception\n");
    goto done;
}
if(t!=(W_CDA|W_REPLY)){
    fprintf(stderr,"CDA failed: server rejected request\n");
    goto done;
}
if(!get_cda_resp(&r,&b)||!wdone(&r)){
    fprintf(stderr,"CDA failed: response decoding\n");
    goto done;
}
uint64_t check_now=wall_now();
if(!cda_finish(&ctx,&node,&s,&b,check_now,key)){
    fprintf(stderr,
        "CDA failed: response verification; "
        "T3=%llu, T4=%llu, now=%llu\n",
        (unsigned long long)a.T3,
        (unsigned long long)b.T4,
        (unsigned long long)check_now);
    goto done;
}
winit(&q);key_confirm(key,&a,&b,"drone",proof);PUT(&q,proof);if(!send_frame(fd,W_CONFIRM,&q)||!recv_frame(fd,&t,&r)||t!=(W_CONFIRM|W_REPLY))goto done;GET(&r,proof);key_confirm(key,&a,&b,"ground",expected);if(!wdone(&r)||!eq(proof,expected,HS))goto done;printf("CDA: PASS | DEA=%" PRIu64 ", pseudonym index=%zu, GCS=%" PRIu64 ", 256-bit key confirmation=PASS\n",eid,index,read64(gid));ok=1;
done:if(fd>=0)close(fd);wipe(&s,sizeof s);wipe(key,sizeof key);wipe(proof,sizeof proof);wipe(expected,sizeof expected);return ok;}
static int update(size_t n,uint64_t lifetime){wire q,r;update_req a;delta b;uint64_t now=wall_now();int ok=0;byte old_root[PS],old_pk[PS];memcpy(old_root,node.root,PS);memcpy(old_pk,node.PK,PS);drone_expire(&node,now);if(now<node.tp){printf("Current period has not expired: TP=%" PRIu64 ", now=%" PRIu64 "\n",node.tp,now);return 0;}winit(&q);if(!drone_update_prepare(&ctx,&node,&fresh,n,now,now+lifetime,&rng,&a))goto done;put_update_req(&q,&a);if(!exchange("127.0.0.1",ENROLL_PORT,W_UPDATE,&q,&r)||!get_delta(&r,&b)||!wdone(&r)||!drone_update_finish(&ctx,&node,&fresh,&b))goto done;ok=eq(old_root,node.root,PS)&&eq(old_pk,node.PK,PS);printf("Update: %s | N=%zu, TP=%" PRIu64 ", root and identity public key unchanged=%s\n",ok?"PASS":"FAIL",node.n,node.tp,ok?"yes":"no");
done:wipe(&fresh,sizeof fresh);return ok;}
static void status(void){drone_expire(&node,wall_now());printf("ID=%" PRIu64 ", N=%zu, TP=%" PRIu64 "\n",read64(node.id),node.n,node.tp);for(size_t i=0;i<ISSUERS;i++){size_t count=0;for(size_t j=0;j<node.n;j++)count+=node.tickets[i][j].valid;printf("DEA %zu: valid local tokens=%zu, version=%" PRIu64 "\n",i+1,count,views[i].version);}}
static void help(void){puts("Commands (zero-based pseudonym indices):\n  login <eid> <start> <count>\n  auth <eid> <index>\n  sync\n  update <N> <lifetime-seconds> (after TP expires)\n  status\n  quit");}
int main(int argc,char**argv){uint64_t id=101,n=16,batch=4,lifetime=3600;if(argc<3||argc>7||(argc>3&&!parse_num(argv[3],&id))||(argc>4&&!parse_num(argv[4],&n))||(argc>5&&!parse_num(argv[5],&batch))||(argc>6&&!parse_num(argv[6],&lifetime))||!id||n<2||n>MAX_PSEUDONYMS||!batch||batch>MAX_BATCH||batch>=n||lifetime<=n||lifetime>86400){fprintf(stderr,"Usage: %s <ground-ip> <bootstrap-file> [id [N [batch [lifetime-seconds]]]]\n",argv[0]);return 2;}host=argv[1];setvbuf(stdout,NULL,_IOLBF,0);if(!rng_init(&rng)||!boot_read(argv[2],&ctx,views,gid)){fputs("Cannot load trusted public parameters or initialize RNG.\n",stderr);return 1;}
    printf("P3CDA drone | BN254 / SHA-256 | CHUNK=%d\nGround: %s:%d | ID=%" PRIu64 ", N=%" PRIu64 ", batch=%" PRIu64 "\n",CHUNK,host,PUBLIC_PORT,id,n,batch);

if(!enroll(id,n,lifetime)){
    fputs("Identity registration failed.\n",stderr);
    KILL_CSPRNG(&rng);
    wipe(&node,sizeof node);
    return 1;
}

if(!login(1,0,batch))
    puts("Initial IDL failed: DEA 1");

if(!login(2,(size_t)batch,1))
    puts("Initial IDL failed: DEA 2");

if(!authenticate(1,0))
    puts("Initial CDA failed: DEA 1");

if(!authenticate(2,(size_t)batch))
    puts("Initial CDA failed: DEA 2");
help();char line[256];while(fgets(line,sizeof line,stdin)){char cmd[32],x[32],y[32],z[32],extra[32];uint64_t a,b,c;int k=sscanf(line,"%31s %31s %31s %31s %31s",cmd,x,y,z,extra),ok=0;if(k<=0)continue;if(k==1&&!strcmp(cmd,"quit"))break;if(k==1&&!strcmp(cmd,"help")){help();continue;}if(k==1&&!strcmp(cmd,"status")){status();continue;}if(k==1&&!strcmp(cmd,"sync"))ok=sync_all();else if(k==4&&!strcmp(cmd,"login")&&parse_num(x,&a)&&parse_num(y,&b)&&parse_num(z,&c)&&b<MAX_PSEUDONYMS&&c<=MAX_BATCH)ok=login(a,b,c);else if(k==3&&!strcmp(cmd,"auth")&&parse_num(x,&a)&&parse_num(y,&b)&&b<MAX_PSEUDONYMS)ok=authenticate(a,b);else if(k==3&&!strcmp(cmd,"update")&&parse_num(x,&a)&&parse_num(y,&b)&&a>=2&&a<=MAX_PSEUDONYMS&&b>a&&b<=86400)ok=update(a,b);else{help();continue;}if(!ok)puts("Operation rejected or failed.");}
    KILL_CSPRNG(&rng);wipe(&node,sizeof node);wipe(&fresh,sizeof fresh);return 0;}
