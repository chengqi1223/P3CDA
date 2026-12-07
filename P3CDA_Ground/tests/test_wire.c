#include "wire.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(void){
    wire a,b;unsigned t;int f[2];winit(&a);wnum(&a,UINT64_C(0x0102030405060708));CHECK(a.len==8&&a.data[0]==1&&a.data[7]==8);CHECK(rnum(&a)==UINT64_C(0x0102030405060708)&&wdone(&a));
    idl_req q={0},r; q.count=2;q.proof_n=3;q.T1=UINT64_C(0xabcdef1234567890);memset(q.blocks,0x71,sizeof q.blocks);memset(q.proof,0x72,sizeof q.proof);memset(q.sig,0x73,sizeof q.sig);winit(&a);put_idl_req(&a,&q);CHECK(get_idl_req(&a,&r)&&wdone(&a));CHECK(r.count==2&&r.proof_n==3&&r.T1==q.T1);winit(&b);put_idl_req(&b,&r);CHECK(a.len==b.len&&eq(a.data,b.data,a.len));
    b.len--;CHECK(!get_idl_req(&b,&r));winit(&a);wnum(&a,UINT64_MAX);wnum(&a,0);CHECK(!get_idl_req(&a,&r));
    CHECK(socketpair(AF_UNIX,SOCK_STREAM,0,f)==0);winit(&a);wnum(&a,42);CHECK(send_frame(f[0],W_SYNC,&a)&&recv_frame(f[1],&t,&b)&&t==W_SYNC&&rnum(&b)==42&&wdone(&b));
    byte bad[8]={'P','3',1,W_SYNC,0,0,0x40,0};CHECK(write(f[0],bad,8)==8&&!recv_frame(f[1],&t,&b));close(f[0]);close(f[1]);
    puts("PASS: wire integers, variable-length messages, truncated/oversized rejection, socket framing");return 0;
}
