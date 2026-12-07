#define _POSIX_C_SOURCE 200809L
#include "wire.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#define LOG_CAP 4096
#define REPORT_CAP 256
static public_ctx ctx;
static authority ta;
static dea issuers[ISSUERS];
static gcs station;
static csprng rng;
static rev_update updates[ISSUERS][LOG_CAP];
static size_t log_count[ISSUERS];
typedef struct {uint64_t seq; cda_req request;} report;
static report reports[REPORT_CAP];
static uint64_t seq;
static int sync_record(const byte id[IDS]){for(size_t i=0;i<ISSUERS;i++)if(!dea_sync_record(&issuers[i],&ta,id))return 0;return 1;}
static int revoke_report(uint64_t n){
    if(!n||reports[(n-1)%REPORT_CAP].seq!=n){puts("No retained report for that session.");return 0;}
    cda_req*q=&reports[(n-1)%REPORT_CAP].request;byte id[IDS];
    if(q->eid<1||q->eid>ISSUERS||!ta_trace(&ctx,&ta,&issuers[q->eid-1].pub,q,station.id,id)){puts("Report is not valid against the current accumulator.");return 0;}
    for(size_t i=0;i<ISSUERS;i++){size_t needed=0;for(size_t j=0;j<MAX_AUTH;j++)if(issuers[i].auth[j].active&&eq(issuers[i].auth[j].id,id,IDS))needed++;if(needed>LOG_CAP-log_count[i]){puts("Revocation log capacity exceeded.");return 0;}}
    if(!ta_revoke(&ta,id))return 0;
    printf("TA: traced identity=%" PRIu64 "; revocation approved by operator.\n",read64(id));
    for(size_t i=0;i<ISSUERS;i++){size_t removed=0;for(;;){rev_update u;int rc=dea_revoke_next(&ctx,&issuers[i],&ta,id,&rng,&u);if(rc==0)break;if(rc<0||!apply_update(&ctx,&station.view[i],&u)){fputs("Fatal: revocation transaction interrupted; stop the prototype.\n",stderr);exit(1);}updates[i][log_count[i]++]=u;removed++;}printf("DEA %zu: removed=%zu, accumulator version=%" PRIu64 "\n",i+1,removed,issuers[i].pub.version);}
    return 1;
}
static int serve(int fd,int enrollment){wire q,r;unsigned t;winit(&r);if(!recv_frame(fd,&t,&q))return 0;uint64_t now=wall_now();int ok=0;if(!now)return 0;
    if(enrollment&&t==W_REGISTER){reg_req a;reg_resp b;if(get_reg_req(&q,&a)&&wdone(&q)&&a.tp>now&&a.tp-now>a.n&&a.tp-now<=86400&&ta_register(&ctx,&ta,&a,&rng,&b)&&sync_record(a.id)){put_reg_resp(&r,&b);ok=1;printf("TA: registered identity=%" PRIu64 ", N=%zu, TP=%" PRIu64 "\n",read64(a.id),a.n,a.tp);}wipe(&b,sizeof b);}
    else if(!enrollment&&t==W_IDL){uint64_t e=rnum(&q),v=rnum(&q);idl_req a;idl_resp b;if(e>=1&&e<=ISSUERS&&v==issuers[e-1].pub.version&&get_idl_req(&q,&a)&&wdone(&q)&&idl_authorize(&ctx,&issuers[e-1],&a,now,&b)){put_idl_resp(&r,&b);ok=1;printf("DEA %" PRIu64 ": authorized %zu pseudonym(s), proof nodes=%zu, version=%" PRIu64 "\n",e,b.count,a.proof_n,v);}}
    else if(!enrollment&&t==W_CDA){cda_req a;cda_resp b;byte key[HS]={0},proof[HS],expected[HS];if(get_cda_req(&q,&a)&&wdone(&q)&&cda_respond(&ctx,&station,&a,now,&rng,&b,key)){
        put_cda_resp(&r,&b);if(send_frame(fd,t|W_REPLY,&r)){unsigned ct;if(recv_frame(fd,&ct,&q)&&ct==W_CONFIRM){GET(&q,proof);key_confirm(key,&a,&b,"drone",expected);if(wdone(&q)&&eq(proof,expected,HS)){winit(&r);key_confirm(key,&a,&b,"ground",proof);PUT(&r,proof);ok=send_frame(fd,W_CONFIRM|W_REPLY,&r);if(ok){seq++;reports[(seq-1)%REPORT_CAP]=(report){seq,a};printf("GCS: authenticated pseudonym, issuing domain=%" PRIu64 ", session=%" PRIu64 ", key confirmation=PASS\n",a.eid,seq);}}}}wipe(key,sizeof key);wipe(proof,sizeof proof);wipe(expected,sizeof expected);return ok;}wipe(key,sizeof key);}
    else if(!enrollment&&t==W_SYNC){uint64_t e=rnum(&q),v=rnum(&q);if(wdone(&q)&&e>=1&&e<=ISSUERS&&v<=log_count[e-1]){wnum(&r,v<log_count[e-1]);if(v<log_count[e-1])put_rev(&r,&updates[e-1][v]);ok=1;}}
    else if(enrollment&&t==W_UPDATE){update_req a;delta b;if(get_update_req(&q,&a)&&wdone(&q)&&a.new_tp>now&&a.new_tp-now<=86400&&ta_update(&ctx,&ta,&a,now,&rng,&b)&&sync_record(a.id)){put_delta(&r,&b);ok=1;printf("TA: pseudonym update, identity=%" PRIu64 ", N=%zu, TP=%" PRIu64 "\n",read64(a.id),a.n,a.new_tp);}}
    if(!ok){winit(&r);fprintf(stderr,"Rejected message type=%u\n",t);return send_frame(fd,W_ERROR,&r);}
    int sent=send_frame(fd,t|W_REPLY,&r);wipe(&r,sizeof r);return sent;
}
int main(int argc,char**argv){if(argc<2||argc>3){fprintf(stderr,"Usage: %s <bind-ip> [bootstrap-file]\n",argv[0]);return 2;}const char*file=argc==3?argv[2]:"public.params";setvbuf(stdout,NULL,_IOLBF,0);setvbuf(stdin,NULL,_IONBF,0);
    if(!rng_init(&rng)||!setup(&ctx,&ta,&rng)||!gcs_register(&ctx,&ta,&station,301,3,&rng))return 1;
    for(size_t i=0;i<ISSUERS;i++)if(!dea_init(&ctx,&issuers[i],i+1,&rng)||!gcs_sync_initial(&station,&issuers[i].pub))return 1;
    int pub=net_listen(argv[1],PUBLIC_PORT),reg=net_listen("127.0.0.1",ENROLL_PORT);if(pub<0||reg<0){perror("listen");return 1;}
    if(!boot_write(file,&ctx,&issuers[0].pub,&issuers[1].pub,station.id)){fputs("Cannot write public parameters.\n",stderr);return 1;}
    printf("P3CDA ground service | BN254 / SHA-256 | CHUNK=%d\nTA, DEA 1/2, GCS 301 (domain 3)\nPublic endpoint: %s:%d\nEnrollment: 127.0.0.1:%d (SSH tunnel)\nPublic parameters: %s\nOperator commands: revoke <session>, status, quit\n",CHUNK,argv[1],PUBLIC_PORT,ENROLL_PORT,file);
    struct pollfd f[3]={{pub,POLLIN,0},{reg,POLLIN,0},{STDIN_FILENO,POLLIN,0}};int running=1;while(running){if(poll(f,3,-1)<0){if(errno==EINTR)continue;break;}for(int i=0;i<2;i++)if(f[i].revents&POLLIN){int fd=net_accept(f[i].fd);if(fd>=0){serve(fd,i==1);close(fd);}}
        if(f[2].revents&(POLLIN|POLLHUP)){char line[128],arg[64],cmd[64];if(!fgets(line,sizeof line,stdin)){f[2].fd=-1;continue;}int fields=sscanf(line,"%63s %63s",cmd,arg);if(fields<=0)continue;if(!strcmp(cmd,"quit"))running=0;else if(!strcmp(cmd,"status")){for(size_t i=0;i<ISSUERS;i++)printf("DEA %zu: version=%" PRIu64 "\n",i+1,issuers[i].pub.version);}else if(!strcmp(cmd,"revoke")&&fields==2){uint64_t n;if(parse_num(arg,&n))revoke_report(n);else puts("Invalid session number.");}else puts("Commands: revoke <session>, status, quit");}}
    close(pub);close(reg);KILL_CSPRNG(&rng);wipe(&ta,sizeof ta);wipe(issuers,sizeof issuers);wipe(&station,sizeof station);return 0;}
