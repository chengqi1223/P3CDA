#define _POSIX_C_SOURCE 200809L
#include "wire.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
void winit(wire *w){w->len=w->pos=0;w->ok=1;}
void wput(wire *w,const void *p,size_t n){if(!w->ok||n>WIRE_MAX-w->len){w->ok=0;return;}memcpy(w->data+w->len,p,n);w->len+=n;}
void wget(wire *w,void *p,size_t n){if(!w->ok||w->pos>w->len||n>w->len-w->pos){w->ok=0;memset(p,0,n);return;}memcpy(p,w->data+w->pos,n);w->pos+=n;}
void wnum(wire *w,uint64_t n){byte b[8];u64be(b,n);PUT(w,b);}
uint64_t rnum(wire *w){byte b[8];GET(w,b);return read64(b);}
int wdone(const wire *w){return w->ok&&w->pos==w->len;}
static size_t bounded(wire *w,size_t max){uint64_t n=rnum(w);if(n>max){w->ok=0;return 0;}return (size_t)n;}
void put_delta(wire*w,const delta*d){PUT(w,d->r);PUT(w,d->K);}
int get_delta(wire*w,delta*d){GET(w,d->r);GET(w,d->K);return w->ok;}
static void put_sig(wire*w,const authsig*s){PUT(w,s->R);PUT(w,s->z);}
static void get_sig(wire*w,authsig*s){GET(w,s->R);GET(w,s->z);}
void put_reg_req(wire*w,const reg_req*q){PUT(w,q->id);PUT(w,q->R);PUT(w,q->lr);wnum(w,q->tp);wnum(w,q->n);}
int get_reg_req(wire*w,reg_req*q){memset(q,0,sizeof *q);GET(w,q->id);GET(w,q->R);GET(w,q->lr);q->tp=rnum(w);q->n=bounded(w,MAX_PSEUDONYMS);return w->ok&&q->n>=2;}
void put_reg_resp(wire*w,const reg_resp*r){PUT(w,r->P);PUT(w,r->w);PUT(w,r->root);put_delta(w,&r->d);}
int get_reg_resp(wire*w,reg_resp*r){memset(r,0,sizeof *r);GET(w,r->P);GET(w,r->w);GET(w,r->root);return get_delta(w,&r->d);}
void put_idl_req(wire*w,const idl_req*q){if(!q->count||q->count>MAX_BATCH||q->proof_n>MAX_PROOF){w->ok=0;return;}wnum(w,q->count);wnum(w,q->proof_n);wput(w,q->blocks,q->count*BLOCK_SIZE);PUT(w,q->S1);PUT(w,q->S2);PUT(w,q->start_mask);wput(w,q->proof,q->proof_n*HS);PUT(w,q->sig);wnum(w,q->T1);}
int get_idl_req(wire*w,idl_req*q){memset(q,0,sizeof *q);q->count=bounded(w,MAX_BATCH);q->proof_n=bounded(w,MAX_PROOF);wget(w,q->blocks,q->count*BLOCK_SIZE);GET(w,q->S1);GET(w,q->S2);GET(w,q->start_mask);wget(w,q->proof,q->proof_n*HS);GET(w,q->sig);q->T1=rnum(w);return w->ok&&q->count>0;}
void put_idl_resp(wire*w,const idl_resp*r){if(!r->count||r->count>MAX_BATCH){w->ok=0;return;}wnum(w,r->count);wput(w,r->tokens,r->count*TOKEN_SIZE);PUT(w,r->h2);wnum(w,r->T2);}
int get_idl_resp(wire*w,idl_resp*r){memset(r,0,sizeof *r);r->count=bounded(w,MAX_BATCH);wget(w,r->tokens,r->count*TOKEN_SIZE);GET(w,r->h2);r->T2=rnum(w);return w->ok&&r->count>0;}
void put_cda_req(wire*w,const cda_req*q){PUT(w,q->m.pid);PUT(w,q->m.pk);PUT(w,q->m.expires);PUT(w,q->tk.V);PUT(w,q->tk.w);PUT(w,q->RA);PUT(w,q->sig);wnum(w,q->eid);wnum(w,q->T3);}
int get_cda_req(wire*w,cda_req*q){memset(q,0,sizeof *q);GET(w,q->m.pid);GET(w,q->m.pk);GET(w,q->m.expires);GET(w,q->tk.V);GET(w,q->tk.w);GET(w,q->RA);GET(w,q->sig);q->eid=rnum(w);q->T3=rnum(w);return w->ok;}
void put_cda_resp(wire*w,const cda_resp*r){PUT(w,r->RB);PUT(w,r->PK);PUT(w,r->P);PUT(w,r->h4);wnum(w,r->T4);}
int get_cda_resp(wire*w,cda_resp*r){memset(r,0,sizeof *r);GET(w,r->RB);GET(w,r->PK);GET(w,r->P);GET(w,r->h4);r->T4=rnum(w);return w->ok;}
void put_update_req(wire*w,const update_req*q){PUT(w,q->id);PUT(w,q->lr);wnum(w,q->old_tp);wnum(w,q->new_tp);wnum(w,q->n);put_sig(w,&q->sig);}
int get_update_req(wire*w,update_req*q){memset(q,0,sizeof *q);GET(w,q->id);GET(w,q->lr);q->old_tp=rnum(w);q->new_tp=rnum(w);q->n=bounded(w,MAX_PSEUDONYMS);get_sig(w,&q->sig);return w->ok&&q->n>=2;}
void put_rev(wire*w,const rev_update*u){wnum(w,u->eid);wnum(w,u->version);PUT(w,u->removed);PUT(w,u->acc);put_sig(w,&u->sig);}
int get_rev(wire*w,rev_update*u){memset(u,0,sizeof *u);u->eid=rnum(w);u->version=rnum(w);GET(w,u->removed);GET(w,u->acc);get_sig(w,&u->sig);return w->ok;}
static int put_point(wire*w,const point*p){byte b[PS];if(!pencode(b,p))return 0;PUT(w,b);return w->ok;}
static int get_point(wire*w,point*p){byte b[PS];GET(w,b);return w->ok&&pdecode(p,b);}
static int put_g2(wire*w,const point2*p){byte b[G2_SIZE];point2 q=*p;octet o={0,G2_SIZE,(char*)b};if(ECP2_BN254_isinf(&q))return 0;ECP2_BN254_toOctet(&o,&q,false);if(o.len!=G2_SIZE||b[0]!=4)return 0;PUT(w,b);return w->ok;}
static int get_g2(wire*w,const params*p,point2*q){byte b[G2_SIZE],enc[G2_SIZE];GET(w,b);octet o={G2_SIZE,G2_SIZE,(char*)b},out={0,G2_SIZE,(char*)enc};if(!w->ok||b[0]!=4||!ECP2_BN254_fromOctet(q,&o)||ECP2_BN254_isinf(q))return 0;point2 t=*q;ECP2_BN254_toOctet(&out,&t,false);if(out.len!=G2_SIZE||!eq(b,enc,G2_SIZE))return 0;scalar n;B(copy)(n,(chunk*)p->order);ECP2_BN254_mul(&t,n);return ECP2_BN254_isinf(&t);}
static int put_domain(wire*w,const domain_pub*d){wnum(w,d->eid);wnum(w,d->version);return put_point(w,&d->pk)&&put_point(w,&d->acc)&&put_g2(w,&d->Y);}
static int get_domain(wire*w,const params*p,domain_pub*d){d->eid=rnum(w);d->version=rnum(w);return get_point(w,&d->pk)&&get_point(w,&d->acc)&&get_g2(w,p,&d->Y);}
static const byte boot_magic[8]={'P','3','B','O','O','T',1,0};
int boot_write(const char*path,const public_ctx*c,const domain_pub*d1,const domain_pub*d2,const byte gid[IDS]){wire w;winit(&w);PUT(&w,boot_magic);if(!put_point(&w,&c->PKpub)||!put_domain(&w,d1)||!put_domain(&w,d2))return 0;wput(&w,gid,IDS);FILE*f=fopen(path,"wb");if(!f)return 0;int ok=fwrite(w.data,1,w.len,f)==w.len;if(fclose(f))ok=0;return ok;}
int boot_read(const char*path,public_ctx*c,domain_pub d[ISSUERS],byte gid[IDS]){wire w;winit(&w);FILE*f=fopen(path,"rb");if(!f)return 0;w.len=fread(w.data,1,WIRE_MAX,f);int ok=!ferror(f)&&feof(f);fclose(f);byte magic[8];GET(&w,magic);if(!ok||!eq(magic,boot_magic,8)||!params_init(&c->p)||!get_point(&w,&c->PKpub))return 0;for(size_t i=0;i<ISSUERS;i++)if(!get_domain(&w,&c->p,&d[i])||d[i].eid!=i+1||d[i].version!=0)return 0;wget(&w,gid,IDS);return wdone(&w);}
static int addr(struct sockaddr_in*a,const char*ip,unsigned port){memset(a,0,sizeof *a);a->sin_family=AF_INET;a->sin_port=htons((uint16_t)port);return inet_pton(AF_INET,ip,&a->sin_addr)==1;}
static void timeouts(int fd){struct timeval t={15,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t);}
int net_listen(const char*ip,unsigned port){struct sockaddr_in a;if(!addr(&a,ip,port))return -1;int fd=socket(AF_INET,SOCK_STREAM,0),v=1;if(fd<0)return -1;setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&v,sizeof v);if(bind(fd,(struct sockaddr*)&a,sizeof a)||listen(fd,16)){close(fd);return -1;}return fd;}
int net_connect(const char*ip,unsigned port){struct sockaddr_in a;if(!addr(&a,ip,port))return -1;int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return -1;int fl=fcntl(fd,F_GETFL,0);if(fl<0||fcntl(fd,F_SETFL,fl|O_NONBLOCK)<0){close(fd);return -1;}if(connect(fd,(struct sockaddr*)&a,sizeof a)){if(errno!=EINPROGRESS){close(fd);return -1;}struct pollfd p={fd,POLLOUT,0};int err=0;socklen_t z=sizeof err;if(poll(&p,1,5000)<=0||getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&z)||err){close(fd);return -1;}}if(fcntl(fd,F_SETFL,fl)<0){close(fd);return -1;}timeouts(fd);return fd;}
int net_accept(int fd){int s=accept(fd,NULL,NULL);if(s>=0)timeouts(s);return s;}
static int transfer(int fd,byte*p,size_t n,int sending){while(n){ssize_t z=sending?send(fd,p,n,MSG_NOSIGNAL):recv(fd,p,n,0);if(z<0&&errno==EINTR)continue;if(z<=0)return 0;p+=z;n-=(size_t)z;}return 1;}
int send_frame(int fd,unsigned type,const wire*w){if(!w->ok||w->len>WIRE_MAX||type>255)return 0;byte h[8]={'P','3',1,(byte)type,0,0,0,0};uint32_t n=htonl((uint32_t)w->len);memcpy(h+4,&n,4);return transfer(fd,h,8,1)&&transfer(fd,(byte*)w->data,w->len,1);}
int recv_frame(int fd,unsigned*type,wire*w){byte h[8];uint32_t n;winit(w);if(!transfer(fd,h,8,0)||h[0]!='P'||h[1]!='3'||h[2]!=1)return 0;memcpy(&n,h+4,4);w->len=ntohl(n);if(w->len>WIRE_MAX)return 0;*type=h[3];return transfer(fd,w->data,w->len,0);}
int exchange(const char*ip,unsigned port,unsigned type,const wire*q,wire*r){int fd=net_connect(ip,port);if(fd<0){perror("connect");return 0;}unsigned t=0;int ok=send_frame(fd,type,q)&&recv_frame(fd,&t,r)&&t==(type|W_REPLY);close(fd);if(!ok)fprintf(stderr,"Request %u failed or was rejected.\n",type);return ok;}
int parse_num(const char*s,uint64_t*v){char*e;errno=0;if(!s||!*s||*s=='-'||*s=='+')return 0;unsigned long long n=strtoull(s,&e,10);if(errno||*e)return 0;*v=(uint64_t)n;return 1;}
uint64_t wall_now(void){time_t t=time(NULL);return t>0?(uint64_t)t:0;}
/* Explicit key confirmation for the TCP testbed. */
void key_confirm(const byte key[HS],const cda_req*q,const cda_resp*r,const char*role,byte out[HS]){byte h[HS];HASH("network-test-confirm",h,F(role,strlen(role)),A(q->RA),A(r->RB),A(r->h4));octet K={HS,HS,(char*)key},M={HS,HS,(char*)h},T={0,HS,(char*)out};HMAC(MC_SHA2,SHA256,&T,HS,&K,&M);wipe(h,sizeof h);}
