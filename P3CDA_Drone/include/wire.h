#ifndef P3_WIRE_H
#define P3_WIRE_H
#include "p3cda.h"
#define PUBLIC_PORT 47000
#define ENROLL_PORT 47001
#define WIRE_MAX 8192
#define G2_SIZE 129
#define ISSUERS 2
/* Versioned, bounded frames; no native C structures cross the network. */
enum { W_REGISTER=1,W_IDL=2,W_CDA=3,W_SYNC=4,W_UPDATE=5,W_CONFIRM=6,W_BOOT=7,W_ERROR=255,W_REPLY=128 };
typedef struct { byte data[WIRE_MAX]; size_t len,pos; int ok; } wire;
void winit(wire *w);
void wput(wire *w,const void *p,size_t n);
void wget(wire *w,void *p,size_t n);
void wnum(wire *w,uint64_t n);
uint64_t rnum(wire *w);
int wdone(const wire *w);
#define PUT(w,a) wput(w,(a),sizeof(a))
#define GET(w,a) wget(w,(a),sizeof(a))
void put_reg_req(wire*,const reg_req*); int get_reg_req(wire*,reg_req*);
void put_reg_resp(wire*,const reg_resp*); int get_reg_resp(wire*,reg_resp*);
void put_idl_req(wire*,const idl_req*); int get_idl_req(wire*,idl_req*);
void put_idl_resp(wire*,const idl_resp*); int get_idl_resp(wire*,idl_resp*);
void put_cda_req(wire*,const cda_req*); int get_cda_req(wire*,cda_req*);
void put_cda_resp(wire*,const cda_resp*); int get_cda_resp(wire*,cda_resp*);
void put_update_req(wire*,const update_req*); int get_update_req(wire*,update_req*);
void put_delta(wire*,const delta*); int get_delta(wire*,delta*);
void put_rev(wire*,const rev_update*); int get_rev(wire*,rev_update*);
int boot_write(const char*,const public_ctx*,const domain_pub*,const domain_pub*,const byte gid[IDS]);
int boot_read(const char*,public_ctx*,domain_pub views[ISSUERS],byte gid[IDS]);
int net_listen(const char*,unsigned);
int net_connect(const char*,unsigned);
int net_accept(int);
int send_frame(int,unsigned,const wire*);
int recv_frame(int,unsigned*,wire*);
int exchange(const char*,unsigned,unsigned,const wire*,wire*);
int parse_num(const char*,uint64_t*);
uint64_t wall_now(void);
void key_confirm(const byte key[HS],const cda_req*,const cda_resp*,const char*,byte out[HS]);
#endif
