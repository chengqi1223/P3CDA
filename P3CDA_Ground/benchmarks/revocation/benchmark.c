#define _POSIX_C_SOURCE 200809L
#include "wire.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

/* One DEA process and one GCS process per domain. */
#define R0 32
#define NPID 256
#define M MAX_DOMAINS
#define W_BLOCK 40
#define W_REV 41
#define W_AUDIT 42
#define W_STOP 43
#define MAXFD (2*M*M+8*M+32)
static public_ctx ctx;
static authority ta;
static dea issuers[M];
static gcs stations[M];
static drone target;
static csprng rng;
static unsigned D, per, delay_us, rate, lead_ms;
static int active_load;
static unsigned dp[M],gp[M];
static int dl[M],gl[M],tc[M][2],gc[M][2],linkfd[M][M][2];
static int fds[MAXFD], nfds;
static pid_t children[2*M]; static unsigned nchildren;
static atomic_uint_fast64_t t0_shared,t1_shared;
static atomic_int stop_load;
static uint64_t load_start;
static void die(const char *what, int line){fprintf(stderr,"FAIL line %d: %s\n",line,what);exit(1);}
#define MUST(x) do {if(!(x))die(#x,__LINE__);} while(0)
static uint64_t ns(clockid_t c){struct timespec t; MUST(clock_gettime(c,&t)==0);return (uint64_t)t.tv_sec*1000000000ull+(uint64_t)t.tv_nsec;}
static uint64_t mono(void){return ns(CLOCK_MONOTONIC);}
static uint64_t cpu(void){return ns(CLOCK_THREAD_CPUTIME_ID);}
static double ms(uint64_t t){return (double)t/1000000.;}
static void sleep_to(uint64_t t){struct timespec ts={(time_t)(t/1000000000ull),(long)(t%1000000000ull)};int r;do{r=clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&ts,NULL);}while(r==EINTR);MUST(r==0);}
static void delay(void){if(delay_us)sleep_to(mono()+1000ull*delay_us);}
static int send_d(int fd,unsigned type,const wire *w){delay();return send_frame(fd,type,w);}
static int nd(int fd){int one=1;return fd>=0 && setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one)==0;}
static int accepted(int fd){int s=net_accept(fd);if(s<0)return -1;if(!nd(s)){close(s);return -1;}return s;}
static int connect_to(unsigned port){int s=net_connect("127.0.0.1",port);if(s<0)return -1;if(!nd(s)){close(s);return -1;}return s;}
static void track(int fd){MUST(fd>=0 && nfds<MAXFD);fds[nfds++]=fd;}
static int listener(unsigned *port){int s=net_listen("127.0.0.1",0);MUST(s>=0);struct sockaddr_in a;socklen_t n=sizeof a;MUST(getsockname(s,(struct sockaddr*)&a,&n)==0);*port=ntohs(a.sin_port);return s;}
static void tcp_pair(int p[2]){unsigned port;int l=listener(&port);p[0]=connect_to(port);MUST(p[0]>=0);p[1]=accepted(l);MUST(p[1]>=0);close(l);track(p[0]);track(p[1]);}
static void close_except(const int *keep,size_t n){for(int k=0;k<nfds;k++){int ok=0;for(size_t j=0;j<n;j++)if(fds[k]==keep[j])ok=1;if(!ok)close(fds[k]);}}
static void child_init(void){pid_t parent=getppid();MUST(prctl(PR_SET_PDEATHSIG,SIGTERM)==0 && getppid()==parent && parent!=1);MUST(rng_init(&rng));}
static void reap(void){for(unsigned i=0;i<nchildren;i++)if(children[i]>0)kill(children[i],SIGTERM);for(unsigned i=0;i<nchildren;i++)if(children[i]>0){while(waitpid(children[i],NULL,0)<0&&errno==EINTR){}children[i]=0;}}
static int poll_wait(struct pollfd *p,nfds_t n){int r;do{r=poll(p,n,20000);}while(r<0&&errno==EINTR);return r;}
static int is_blocked(const dea *d,const byte id[IDS]){for(size_t i=0;i<MAX_DRONES;i++)if(d->rec[i].used&&eq(d->rec[i].id,id,IDS))return d->rec[i].revoked;return 0;}
static size_t count_auth(const dea *d,const byte id[IDS]){size_t n=0;for(size_t i=0;i<MAX_AUTH;i++)if(d->auth[i].active&&eq(d->auth[i].id,id,IDS))n++;return n;}
static int send_error(int fd){wire w;winit(&w);return send_d(fd,W_ERROR,&w);}
/* Public DEA handler retains version and timestamp checks, and the original
 * IDL authorization routine. One serial worker; control has priority only
 * between requests, not while an IDL operation is in flight. */
static int serve_idl(int fd,dea *d,uint64_t *issued,uint64_t grants[NPID]){wire q,r;unsigned t;idl_req a;idl_resp b;if(!recv_frame(fd,&t,&q))return 0;
    uint64_t now=wall_now(),e=rnum(&q),v=rnum(&q);
    if(t!=W_IDL||e!=d->pub.eid||v!=d->pub.version||!get_idl_req(&q,&a)||!wdone(&q)||!idl_authorize(&ctx,d,&a,now,&b))return send_error(fd);
    MUST(*issued+b.count<=NPID);for(size_t k=0;k<b.count;k++)grants[(*issued)++]=mono();winit(&r);put_idl_resp(&r,&b);return send_d(fd,W_IDL|W_REPLY,&r);
}
/* CDA with the TCP harness's explicit key confirmation. */
static int serve_cda(int fd,gcs *g){wire q,r;unsigned t;cda_req a;cda_resp b;byte key[HS],proof[HS],expected[HS];int ok=0;
    if(!recv_frame(fd,&t,&q))return 0;
    if(t!=W_CDA||!get_cda_req(&q,&a)||!wdone(&q)||!cda_respond(&ctx,g,&a,wall_now(),&rng,&b,key))return send_error(fd);
    winit(&r);put_cda_resp(&r,&b);
    if(send_d(fd,W_CDA|W_REPLY,&r)&&recv_frame(fd,&t,&q)&&t==W_CONFIRM){GET(&q,proof);key_confirm(key,&a,&b,"drone",expected);
        if(wdone(&q)&&eq(proof,expected,HS)){winit(&r);key_confirm(key,&a,&b,"ground",proof);PUT(&r,proof);ok=send_d(fd,W_CONFIRM|W_REPLY,&r);}}
    wipe(key,sizeof key);wipe(proof,sizeof proof);wipe(expected,sizeof expected);return ok;
}
/* Each ACK reports the applied version, accumulator and apply_update() CPU time. */
static void gcs_worker(unsigned j){int keep[M+2];keep[0]=gl[j];keep[1]=gc[j][1];for(unsigned i=0;i<D;i++)keep[2+i]=linkfd[i][j][1];close_except(keep,D+2);child_init();gcs *g=&stations[j];
    struct pollfd p[M+2];for(unsigned i=0;i<D+2;i++)p[i]=(struct pollfd){keep[i],POLLIN,0};
    for(;;){MUST(poll_wait(p,D+2)>0);for(unsigned k=1;k<D+2;k++)if(p[k].revents){wire q,r;unsigned t;MUST(recv_frame(p[k].fd,&t,&q));winit(&r);
            if(k==1){if(t==W_STOP){MUST(wdone(&q));MUST(send_d(p[k].fd,W_STOP|W_REPLY,&r));_exit(0);}MUST(t==W_AUDIT&&wdone(&q));for(unsigned i=0;i<D;i++){byte acc[PS];MUST(pencode(acc,&g->view[i].acc));wnum(&r,g->view[i].version);PUT(&r,acc);}MUST(send_d(p[k].fd,W_AUDIT|W_REPLY,&r));}
            else{unsigned i=k-2;rev_update u;MUST(t==W_REV&&get_rev(&q,&u)&&wdone(&q)&&u.eid==i+1);uint64_t start=cpu();MUST(apply_update(&ctx,&g->view[i],&u));uint64_t cost=cpu()-start;byte acc[PS];MUST(pencode(acc,&g->view[i].acc));wnum(&r,u.eid);wnum(&r,g->view[i].version);PUT(&r,acc);wnum(&r,cost);MUST(send_d(p[k].fd,W_REV|W_REPLY,&r));}}
        if(p[0].revents&POLLIN){int fd=accepted(p[0].fd);MUST(fd>=0);(void)serve_cda(fd,g);close(fd);}}
}
/* Block first, delete every matching authorization (including new grants),
 * then disseminate signed updates in order. Per-issuer fanout sends one
 * update to all GCSs before waiting for their authenticated-state ACKs.
 * Distinct issuers run concurrently. */
static void dea_worker(unsigned i){int keep[M+2];keep[0]=dl[i];keep[1]=tc[i][1];for(unsigned j=0;j<D;j++)keep[2+j]=linkfd[i][j][0];close_except(keep,D+2);child_init();dea *d=&issuers[i];uint64_t issued=0,grants[NPID]={0};int blocked=0;
    struct pollfd p[2]={{keep[1],POLLIN,0},{keep[0],POLLIN,0}};
    for(;;){MUST(poll_wait(p,2)>0);if(p[0].revents){wire q,r;unsigned t;MUST(recv_frame(p[0].fd,&t,&q));winit(&r);
            if(t==W_STOP){MUST(wdone(&q));MUST(send_d(p[0].fd,W_STOP|W_REPLY,&r));_exit(0);}
            MUST(t==W_BLOCK&&!blocked);byte id[IDS];GET(&q,id);MUST(wdone(&q)&&eq(id,target.id,IDS));uint64_t block=mono(),start=cpu();
            MUST(ta_revoke(&ta,id)&&dea_sync_record(d,&ta,id)&&is_blocked(d,id));blocked=1;
            size_t before=count_auth(d,id),n=0;MUST(before==per+issued);rev_update upd[MAX_AUTH];
            for(;;){MUST(n<MAX_AUTH);int rc=dea_revoke_next(&ctx,d,&ta,id,&rng,&upd[n]);MUST(rc>=0);if(!rc)break;n++;}
            MUST(n==before&&count_auth(d,id)==0&&d->pub.version==n);uint64_t comp=cpu()-start, sync_start=mono(), gcs_cpu=0, max_gcs_cpu=0, per_gcs[M]={0};
            for(size_t k=0;k<n;k++){winit(&r);put_rev(&r,&upd[k]);MUST(r.ok&&r.len==210);delay(); /* concurrent fanout dispatch delay, then real TCP sends */
                for(unsigned j=0;j<D;j++)MUST(send_frame(keep[2+j],W_REV,&r));
                for(unsigned j=0;j<D;j++){unsigned at;byte acc[PS];MUST(recv_frame(keep[2+j],&at,&q)&&at==(W_REV|W_REPLY));uint64_t eid=rnum(&q),v=rnum(&q);GET(&q,acc);uint64_t c=rnum(&q);MUST(wdone(&q)&&eid==i+1&&v==upd[k].version&&eq(acc,upd[k].acc,PS));gcs_cpu+=c;per_gcs[j]+=c;}}
            uint64_t sync_end=mono();for(unsigned j=0;j<D;j++)if(per_gcs[j]>max_gcs_cpu)max_gcs_cpu=per_gcs[j];
            byte acc[PS];MUST(pencode(acc,&d->pub.acc));winit(&r);wnum(&r,before);wnum(&r,n);wnum(&r,issued);wnum(&r,d->pub.version);wnum(&r,block);wnum(&r,comp);wnum(&r,sync_start);wnum(&r,sync_end);wnum(&r,gcs_cpu);wnum(&r,max_gcs_cpu);PUT(&r,acc);for(uint64_t k=0;k<issued;k++)wnum(&r,grants[k]);MUST(send_d(p[0].fd,W_BLOCK|W_REPLY,&r));}
        if(p[1].revents&POLLIN){int fd=accepted(p[1].fd);MUST(fd>=0);(void)serve_idl(fd,d,&issued,grants);close(fd);}}
}
/* Return 1=verified success, 0=explicit server rejection, -1=transport,
 * -2=local request/response validation failure. */
static int net_idl(drone *d,unsigned issuer,size_t index,uint64_t version,csprng *r){domain_pub pub=issuers[issuer].pub;pub.version=version;idl_req a;idl_state s;idl_resp b;wire q,w;unsigned t;int ret=-1;
    if(!idl_request(&ctx,d,&pub,index,1,wall_now(),r,&a,&s))return -2;
    winit(&q);wnum(&q,pub.eid);wnum(&q,pub.version);put_idl_req(&q,&a);int fd=connect_to(dp[issuer]);if(fd<0)return -1;
    if(send_d(fd,W_IDL,&q)&&recv_frame(fd,&t,&w)){if(t==W_ERROR&&wdone(&w))ret=0;else if(t==(W_IDL|W_REPLY))ret=get_idl_resp(&w,&b)&&wdone(&w)&&idl_finish(d,&s,&b,wall_now())?1:-2;}
    close(fd);return ret;
}
static int net_cda(drone *d,unsigned issuer,unsigned dst,size_t index,csprng *r,cda_req *transcript){cda_req a;cda_state s;cda_resp b;wire q,w;unsigned t;byte key[HS]={0},proof[HS],expected[HS];int ret=-1;
    if(!cda_request(&ctx,d,index,issuer+1,stations[dst].id,wall_now(),r,&a,&s))return -2;
    winit(&q);put_cda_req(&q,&a);int fd=connect_to(gp[dst]);if(fd<0)return -1;
    if(!send_d(fd,W_CDA,&q)||!recv_frame(fd,&t,&w))goto done;
    if(t==W_ERROR&&wdone(&w)){ret=0;goto done;}
    if(t!=(W_CDA|W_REPLY)||!get_cda_resp(&w,&b)||!wdone(&w)||!cda_finish(&ctx,d,&s,&b,wall_now(),key)){ret=-2;goto done;}
    winit(&q);key_confirm(key,&a,&b,"drone",proof);PUT(&q,proof);
    if(!send_d(fd,W_CONFIRM,&q)||!recv_frame(fd,&t,&w))goto done;
    if(t!=(W_CONFIRM|W_REPLY)){ret=-2;goto done;}GET(&w,proof);key_confirm(key,&a,&b,"ground",expected);ret=wdone(&w)&&eq(proof,expected,HS)?1:-2;
    if(ret==1&&transcript)*transcript=a;
done:close(fd);wipe(key,sizeof key);return ret;
}
typedef struct {int cda;uint64_t attempts,success,rejected,transport,invalid,missed,exhausted,overlap,during,first,last;} load_result;
/* Two paced flows, each at half the offered total rate, one outstanding
 * request per flow. Missed slots are reported instead of silently catching
 * up with bursts. Fresh pseudonyms are used for all IDL attempts. */
static void *load_worker(void *arg){load_result *s=arg;drone *d=malloc(sizeof *d);MUST(d);*d=target;csprng r;MUST(rng_init(&r));uint64_t period=2000000000ull/rate,next=load_start+(s->cda?1000000ull:0),k=0;size_t spare=R0;
    while(!atomic_load(&stop_load)){sleep_to(next);if(atomic_load(&stop_load))break;uint64_t begin=mono();unsigned i=k%D,j=(i+1+(k/D)%(D-1))%D;int rc;
        if(s->cda)rc=net_cda(d,i,j,i*per,&r,NULL);else if(spare<NPID)rc=net_idl(d,i,spare++,0,&r);else{s->exhausted++;break;}
        uint64_t end=mono();if(!s->attempts)s->first=begin;s->last=end;s->attempts++;if(rc==1)s->success++;else if(rc==0)s->rejected++;else if(rc==-1)s->transport++;else s->invalid++;
        uint64_t a=atomic_load(&t0_shared),b=atomic_load(&t1_shared);if(a&&end>=a&&(!b||begin<=b))s->overlap++;if(a&&begin>=a&&(!b||begin<=b))s->during++;
        k++;next+=period;if(end>next){uint64_t skip=(end-next)/period+1;s->missed+=skip;next+=skip*period;}}
    KILL_CSPRNG(&r);wipe(d,sizeof *d);free(d);return NULL;
}
static void prepare(void){MUST(rng_init(&rng)&&setup(&ctx,&ta,&rng));for(unsigned i=0;i<D;i++)MUST(dea_init(&ctx,&issuers[i],i+1,&rng)&&gcs_register(&ctx,&ta,&stations[i],301+i,i+1,&rng));
    reg_req q;reg_resp r;reg_state s;uint64_t now=wall_now();MUST(drone_prepare(&ctx,&target,101,NPID,now,now+86400,&rng,&q,&s)&&ta_register(&ctx,&ta,&q,&rng,&r)&&drone_finish(&ctx,&target,&s,&r));
    for(unsigned i=0;i<D;i++){MUST(dea_sync_record(&issuers[i],&ta,target.id));idl_req a;idl_resp b;idl_state t;now=wall_now();MUST(idl_request(&ctx,&target,&issuers[i].pub,i*per,per,now,&rng,&a,&t)&&idl_authorize(&ctx,&issuers[i],&a,now,&b)&&idl_finish(&target,&t,&b,now)&&count_auth(&issuers[i],target.id)==per);for(unsigned j=0;j<D;j++)MUST(gcs_sync_initial(&stations[j],&issuers[i].pub));}
}
typedef struct {uint64_t before,removed,extra,extra_after,version,block,comp,ss,se,gcpu,maxgcpu,ack;byte acc[PS];} record;
static void launch(void){for(unsigned i=0;i<D;i++){dl[i]=listener(&dp[i]);gl[i]=listener(&gp[i]);track(dl[i]);track(gl[i]);tcp_pair(tc[i]);tcp_pair(gc[i]);for(unsigned j=0;j<D;j++)tcp_pair(linkfd[i][j]);}
    for(unsigned i=0;i<D;i++){pid_t p=fork();MUST(p>=0);if(!p){nchildren=0;dea_worker(i);_exit(1);}children[nchildren++]=p;p=fork();MUST(p>=0);if(!p){nchildren=0;gcs_worker(i);_exit(1);}children[nchildren++]=p;}
    int keep[2*M];for(unsigned i=0;i<D;i++){keep[2*i]=tc[i][0];keep[2*i+1]=gc[i][0];}close_except(keep,2*D);
}
static void stop_nodes(void){wire w,q;winit(&w);
    /* Close GCSs first: DEAs no longer read the dissemination links. */
    for(unsigned i=0;i<D;i++)MUST(send_d(gc[i][0],W_STOP,&w));
    for(unsigned i=0;i<D;i++){unsigned t;MUST(recv_frame(gc[i][0],&t,&q)&&t==(W_STOP|W_REPLY)&&wdone(&q));close(gc[i][0]);}
    for(unsigned i=0;i<D;i++)MUST(send_d(tc[i][0],W_STOP,&w));
    for(unsigned i=0;i<D;i++){unsigned t;MUST(recv_frame(tc[i][0],&t,&q)&&t==(W_STOP|W_REPLY)&&wdone(&q));close(tc[i][0]);}
    for(unsigned i=0;i<nchildren;i++){int st;pid_t p;do{p=waitpid(children[i],&st,0);}while(p<0&&errno==EINTR);MUST(p==children[i]&&WIFEXITED(st)&&WEXITSTATUS(st)==0);children[i]=0;}}
static void run(void){prepare();launch();cda_req evidence;for(unsigned i=0;i<D;i++)MUST(net_cda(&target,i,(i+1)%D,i*per,&rng,i==0?&evidence:NULL)==1);
    pthread_t threads[2];load_result lr[2]={{.cda=0},{.cda=1}};if(active_load){load_start=mono()+50000000ull;for(unsigned i=0;i<2;i++)MUST(pthread_create(&threads[i],NULL,load_worker,&lr[i])==0);sleep_to(load_start+1000000ull*lead_ms);}
    uint64_t t0=mono();atomic_store(&t0_shared,t0);uint64_t start=cpu();byte id[IDS];MUST(ta_trace(&ctx,&ta,&issuers[0].pub,&evidence,stations[1].id,id)&&eq(id,target.id,IDS)&&ta_revoke(&ta,id));uint64_t ta_cpu=cpu()-start;
    wire w,q;winit(&w);PUT(&w,id);delay();for(unsigned i=0;i<D;i++)MUST(send_frame(tc[i][0],W_BLOCK,&w));
    record rec[M]={0};struct pollfd p[M];for(unsigned i=0;i<D;i++)p[i]=(struct pollfd){tc[i][0],POLLIN,0};unsigned remaining=D;while(remaining){MUST(poll_wait(p,D)>0);for(unsigned i=0;i<D;i++)if(p[i].fd>=0&&p[i].revents){unsigned t;MUST(recv_frame(p[i].fd,&t,&q)&&t==(W_BLOCK|W_REPLY));record *r=&rec[i];r->before=rnum(&q);r->removed=rnum(&q);r->extra=rnum(&q);r->version=rnum(&q);r->block=rnum(&q);r->comp=rnum(&q);r->ss=rnum(&q);r->se=rnum(&q);r->gcpu=rnum(&q);r->maxgcpu=rnum(&q);GET(&q,r->acc);MUST(r->extra<=NPID);for(uint64_t k=0;k<r->extra;k++){uint64_t g=rnum(&q);MUST(g>0&&g<=r->block);if(g>=t0)r->extra_after++;}MUST(wdone(&q)&&r->before==r->removed&&r->removed==per+r->extra&&r->removed==r->version&&r->block>=t0&&r->ss>=r->block&&r->se>=r->ss);r->ack=mono();p[i].fd=-1;remaining--;}}
    uint64_t t1=mono();atomic_store(&t1_shared,t1);atomic_store(&stop_load,1);if(active_load)for(unsigned i=0;i<2;i++)MUST(pthread_join(threads[i],NULL)==0);
    uint64_t total=0,extra=0,extra_after=0,first_sync=UINT64_MAX,last_sync=0,dea_cpu=0,gcs_cpu=0,max_dea_cpu=0,max_block=0,max_sync=0;
    for(unsigned i=0;i<D;i++){record *r=&rec[i];total+=r->removed;extra+=r->extra;extra_after+=r->extra_after;dea_cpu+=r->comp;gcs_cpu+=r->gcpu;if(r->comp>max_dea_cpu)max_dea_cpu=r->comp;if(r->block-t0>max_block)max_block=r->block-t0;if(r->ss<first_sync)first_sync=r->ss;if(r->se>last_sync)last_sync=r->se;if(r->se-r->ss>max_sync)max_sync=r->se-r->ss;}
    MUST(total==R0+extra);
    /* Independent post-timing audits: all GCSs hold the final issuer state;
     * a fresh, never-authorized IDL with the current version must fail at
     * every DEA, and fresh CDA requests with old valid-time tickets must fail
     * at every foreign GCS. Transport or local errors do not count as denial. */
    unsigned audits=0;for(unsigned j=0;j<D;j++){unsigned t;winit(&w);MUST(send_d(gc[j][0],W_AUDIT,&w)&&recv_frame(gc[j][0],&t,&q)&&t==(W_AUDIT|W_REPLY));for(unsigned i=0;i<D;i++){byte acc[PS];uint64_t v=rnum(&q);GET(&q,acc);MUST(v==rec[i].version&&eq(acc,rec[i].acc,PS));}MUST(wdone(&q));}
    for(unsigned i=0;i<D;i++){MUST(net_idl(&target,i,NPID-1,rec[i].version,&rng)==0);audits++;for(unsigned j=0;j<D;j++)if(i!=j){MUST(net_cda(&target,i,j,i*per,&rng,NULL)==0);audits++;}}
    stop_nodes();
    int valid=!active_load||(lr[0].first<t0&&lr[1].first<t0&&lr[0].overlap&&lr[1].overlap&&!lr[0].transport&&!lr[1].transport&&!lr[0].invalid&&!lr[1].invalid&&!lr[0].exhausted&&lr[0].success==extra);
    /* Account for every successful IDL grant in the removal count. */
    printf("{\"kind\":\"trial\",\"domains\":%u,\"condition\":\"%s\",\"initial_R\":%d,\"extra_R\":%"PRIu64",\"extra_after_trigger\":%"PRIu64",\"removed_R\":%"PRIu64",\"update_deliveries\":%"PRIu64",\"delay_us\":%u,\"offered_rate\":%u,\"lead_ms\":%u,\"total_ms\":%.6f,\"sync_span_ms\":%.6f,\"max_issuer_sync_ms\":%.6f,\"ta_cpu_ms\":%.6f,\"dea_cpu_sum_ms\":%.6f,\"gcs_cpu_sum_ms\":%.6f,\"compute_cpu_sum_ms\":%.6f,\"max_dea_cpu_ms\":%.6f,\"max_block_arrival_ms\":%.6f,\"post_denials\":%u,\"valid\":%d}\n",D,active_load?"sustained":"baseline",R0,extra,extra_after,total,total*D,delay_us,active_load?rate:0,active_load?lead_ms:0,ms(t1-t0),ms(last_sync-first_sync),ms(max_sync),ms(ta_cpu),ms(dea_cpu),ms(gcs_cpu),ms(ta_cpu+dea_cpu+gcs_cpu),ms(max_dea_cpu),ms(max_block),audits,valid);
    for(unsigned i=0;i<D;i++){record *r=&rec[i];printf("{\"kind\":\"domain\",\"issuer\":%u,\"initial_R\":%u,\"extra_R\":%"PRIu64",\"extra_after_trigger\":%"PRIu64",\"removed_R\":%"PRIu64",\"version\":%"PRIu64",\"block_ms\":%.6f,\"delete_cpu_ms\":%.6f,\"sync_start_ms\":%.6f,\"sync_end_ms\":%.6f,\"sync_ms\":%.6f,\"gcs_apply_cpu_sum_ms\":%.6f,\"max_recipient_apply_cpu_ms\":%.6f,\"ta_ack_ms\":%.6f}\n",i+1,per,r->extra,r->extra_after,r->removed,r->version,ms(r->block-t0),ms(r->comp),ms(r->ss-t0),ms(r->se-t0),ms(r->se-r->ss),ms(r->gcpu),ms(r->maxgcpu),ms(r->ack-t0));}
    if(active_load)for(unsigned i=0;i<2;i++){load_result *s=&lr[i];printf("{\"kind\":\"load\",\"flow\":\"%s\",\"attempts\":%"PRIu64",\"success\":%"PRIu64",\"rejected\":%"PRIu64",\"transport\":%"PRIu64",\"invalid\":%"PRIu64",\"missed_slots\":%"PRIu64",\"exhausted\":%"PRIu64",\"overlap\":%"PRIu64",\"started_during\":%"PRIu64",\"first_start_rel_ms\":%.6f,\"last_end_rel_ms\":%.6f}\n",s->cda?"CDA":"IDL",s->attempts,s->success,s->rejected,s->transport,s->invalid,s->missed,s->exhausted,s->overlap,s->during,((double)s->first-(double)t0)/1e6,((double)s->last-(double)t0)/1e6);}
    MUST(valid);
}
int main(int argc,char **argv){setvbuf(stdout,NULL,_IOLBF,0);signal(SIGPIPE,SIG_IGN);MUST(atexit(reap)==0);wire w;rev_update u={0};winit(&w);put_rev(&w,&u);MUST(w.ok&&w.len==210);
    if(argc==2&&!strcmp(argv[1],"--message-size")){printf("rev_update_payload_bytes=%zu\n",w.len);return 0;}
    if(argc!=6){fprintf(stderr,"Usage: %s D baseline|sustained delay_us offered_rate lead_ms\n",argv[0]);return 2;}
    uint64_t a,b,c,e;MUST(parse_num(argv[1],&a)&&parse_num(argv[3],&b)&&parse_num(argv[4],&c)&&parse_num(argv[5],&e));MUST((a==2||a==4||a==8||a==16)&&a<=M&&b<=100000&&c>=2&&c<=200&&c%2==0&&e>=100&&e<=1000);D=(unsigned)a;per=R0/D;delay_us=(unsigned)b;rate=(unsigned)c;lead_ms=(unsigned)e;MUST(!strcmp(argv[2],"baseline")||!strcmp(argv[2],"sustained"));active_load=!strcmp(argv[2],"sustained");run();KILL_CSPRNG(&rng);return 0;
}
