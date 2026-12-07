/* Closed-loop TCP load generator. */
#define _POSIX_C_SOURCE 200809L
#include "wire.h"
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#define PSEUDONYMS 16u
#define MAX_CLIENTS 512u
#define NO_DRONE ((size_t)-1)
enum outcome { OK, CONNECT, TRANSPORT, TIMEOUT, REJECT, VERIFY, CONFIRM };
static const char *const outcome_name[] = {
    "success", "connect_failure", "transport_failure", "socket_timeout",
    "server_rejected", "client_verification_failure", "confirmation_failure"
};
typedef struct {
    double start_ms, end_ms, generation_ms, latency_ms;
    enum outcome result;
} sample;
typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    size_t ready;
    int go, record;
    double start, end;
    atomic_int fatal, exhausted;
} phase;
typedef struct {
    size_t id, current, offset, len, cap, attempted, success;
    csprng rng;
    phase *p;
    sample *rows;
} worker;
static public_ctx ctx;
static domain_pub views[ISSUERS];
static byte gid[IDS];
static drone *pool;
static size_t pool_count, batch, clients;
static int is_cda, tcp_nodelay;
static const char *ip;
static unsigned public_port, enroll_port;
static long server_pid;
static atomic_size_t next_drone;

static double clock_s(clockid_t id) {
    struct timespec t;
    if (clock_gettime(id, &t)) { perror("clock_gettime"); exit(1); }
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static double mono(void) { return clock_s(CLOCK_MONOTONIC); }
static int num(const char *s, size_t lo, size_t hi, size_t *out) {
    uint64_t v;
    if (!parse_num(s, &v) || v < lo || v > hi) return 0;
    *out = (size_t)v;
    return 1;
}
static int register_one(drone *d, uint64_t id, csprng *rng) {
    reg_req q; reg_resp r; reg_state s; wire out, in;
    uint64_t now = wall_now();
    if (!drone_prepare(&ctx, d, id, PSEUDONYMS, now, now + 80000, rng, &q, &s)) return 0;
    winit(&out); put_reg_req(&out, &q);
    return exchange("127.0.0.1", enroll_port, W_REGISTER, &out, &in) &&
           get_reg_resp(&in, &r) && wdone(&in) && drone_finish(&ctx, d, &s, &r);
}
static int authorize_one(drone *d, csprng *rng) {
    idl_req q; idl_resp r; idl_state s; wire out, in;
    if (!idl_request(&ctx, d, &views[0], 0, 1, wall_now(), rng, &q, &s)) return 0;
    winit(&out); wnum(&out, 1); wnum(&out, views[0].version); put_idl_req(&out, &q);
    return exchange(ip, public_port, W_IDL, &out, &in) && get_idl_resp(&in, &r) &&
           wdone(&in) && idl_finish(d, &s, &r, wall_now()) && d->tickets[0][0].valid;
}
static enum outcome socket_error(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT ? TIMEOUT : TRANSPORT;
}
static enum outcome idl_round(int fd, const wire *out, drone *d, idl_state *s) {
    wire in; unsigned t; idl_resp r;
    errno = 0;
    if (!send_frame(fd, W_IDL, out) || !recv_frame(fd, &t, &in)) return socket_error();
    if (t == W_ERROR) return REJECT;
    if (t != (W_IDL | W_REPLY) || !get_idl_resp(&in, &r) || !wdone(&in)) return VERIFY;
    return idl_finish(d, s, &r, wall_now()) ? OK : VERIFY;
}
static enum outcome cda_round(int fd, const wire *out, const drone *d,
                              const cda_req *q, cda_state *s) {
    wire in, w; unsigned t; cda_resp r;
    byte key[HS] = {0}, proof[HS], expected[HS];
    enum outcome result;
    errno = 0;
    if (!send_frame(fd, W_CDA, out) || !recv_frame(fd, &t, &in)) return socket_error();
    if (t == W_ERROR) return REJECT;
    if (t != (W_CDA | W_REPLY) || !get_cda_resp(&in, &r) || !wdone(&in) ||
        !cda_finish(&ctx, d, s, &r, wall_now(), key)) { result = VERIFY; goto done; }
    winit(&w); key_confirm(key, q, &r, "drone", proof); PUT(&w, proof);
    errno = 0;
    if (!send_frame(fd, W_CONFIRM, &w) || !recv_frame(fd, &t, &in)) {
        result = socket_error(); goto done;
    }
    key_confirm(key, q, &r, "ground", expected); GET(&in, proof);
    result = t == (W_CONFIRM | W_REPLY) && wdone(&in) && eq(proof, expected, HS) ? OK : CONFIRM;
done:
    wipe(key, sizeof key); wipe(proof, sizeof proof); wipe(expected, sizeof expected);
    return result;
}
static int add_sample(worker *w, sample s) {
    if (w->len == w->cap) {
        size_t cap = w->cap ? w->cap * 2 : 256;
        sample *v = realloc(w->rows, cap * sizeof *v);
        if (!v) return 0;
        w->rows = v; w->cap = cap;
    }
    w->rows[w->len++] = s;
    return 1;
}
static void *run_worker(void *arg) {
    worker *w = arg; phase *p = w->p;
    pthread_mutex_lock(&p->lock);
    ++p->ready; pthread_cond_broadcast(&p->cond);
    while (!p->go) pthread_cond_wait(&p->cond, &p->lock);
    pthread_mutex_unlock(&p->lock);
    while (!atomic_load(&p->fatal) && !atomic_load(&p->exhausted) && mono() < p->end) {
        if (!is_cda && (w->current == NO_DRONE || w->offset == PSEUDONYMS)) {
            w->current = atomic_fetch_add(&next_drone, 1);
            w->offset = 0;
            if (w->current >= pool_count) {
                atomic_store(&p->exhausted, 1); break;
            }
        }
        drone *d = &pool[w->current];
        idl_req iq; idl_state is;
        cda_req cq; cda_state cs;
        wire out;
        double gen_start = mono();
        winit(&out);
        int prepared;
        if (is_cda) {
            prepared = cda_request(&ctx, d, 0, 1, gid, wall_now(), &w->rng, &cq, &cs);
            if (prepared) put_cda_req(&out, &cq);
        } else {
            size_t index = w->offset;
            /* Never reuse a batch, even if its request fails after DEA commit. */
            w->offset += batch;
            prepared = idl_request(&ctx, d, &views[0], index, batch, wall_now(), &w->rng, &iq, &is);
            if (prepared) { wnum(&out, 1); wnum(&out, views[0].version); put_idl_req(&out, &iq); }
        }
        if (!prepared || !out.ok) { atomic_store(&p->fatal, 1); break; }
        double start = mono();
        if (start >= p->end) break; /* No request starts after the window. */
        enum outcome result = CONNECT;
        int fd = net_connect(ip, public_port);
        if (fd >= 0) {
            if (tcp_nodelay && setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                                          &tcp_nodelay, sizeof tcp_nodelay)) {
                close(fd); atomic_store(&p->fatal, 1); break;
            }
            result = is_cda ? cda_round(fd, &out, d, &cq, &cs) : idl_round(fd, &out, d, &is);
            close(fd);
        }
        double end = mono();
        ++w->attempted; w->success += result == OK;
        if (p->record) {
            sample row = {(start-p->start)*1000, (end-p->start)*1000,
                          (start-gen_start)*1000, (end-start)*1000, result};
            if (!add_sample(w, row)) { atomic_store(&p->fatal, 1); break; }
        }
    }
    return NULL;
}
static double server_cpu(void) {
    if (server_pid <= 0) return -1;
    char path[80], line[4096];
    snprintf(path, sizeof path, "/proc/%ld/stat", server_pid);
    FILE *f=fopen(path,"r");
    if (!f) return -1;
    int ok=fgets(line,sizeof line,f)!=NULL; fclose(f);
    char *end=ok?strrchr(line,')'):NULL;
    if (!end) return -1;
    char *save=NULL, *t=strtok_r(end+1," ",&save);
    unsigned long long ut=0, st=0;
    for (int field=3; t && field<=15; ++field, t=strtok_r(NULL," ",&save)) {
        if (field==14) ut=strtoull(t,NULL,10);
        if (field==15) { st=strtoull(t,NULL,10); long ticks=sysconf(_SC_CLK_TCK); return ticks>0?(double)(ut+st)/ticks:-1; }
    }
    return -1;
}
static int run_phase(worker *w, unsigned seconds, int record) {
    if (!seconds) return 1;
    phase p = {.lock=PTHREAD_MUTEX_INITIALIZER, .cond=PTHREAD_COND_INITIALIZER, .record=record};
    atomic_init(&p.fatal, 0); atomic_init(&p.exhausted, 0);
    pthread_t *threads = calloc(clients, sizeof *threads);
    if (!threads) return 0;
    size_t created = 0;
    for (; created < clients; ++created) {
        w[created].p = &p; w[created].attempted = w[created].success = 0;
        if (pthread_create(&threads[created], NULL, run_worker, &w[created])) break;
    }
    pthread_mutex_lock(&p.lock);
    while (p.ready < created) pthread_cond_wait(&p.cond, &p.lock);
    if (created != clients) atomic_store(&p.fatal, 1);
    p.start = mono(); p.end = p.start + seconds; p.go = 1;
    double cpu0 = clock_s(CLOCK_PROCESS_CPUTIME_ID), server0 = server_cpu();
    pthread_cond_broadcast(&p.cond); pthread_mutex_unlock(&p.lock);
    for (size_t i = 0; i < created; ++i) pthread_join(threads[i], NULL);
    double elapsed = mono()-p.start, cpu = clock_s(CLOCK_PROCESS_CPUTIME_ID)-cpu0;
    double server1=server_cpu(), scpu=server0>=0 && server1>=server0 ? server1-server0 : -1;
    size_t attempts=0, successes=0;
    for (size_t i=0; i<created; ++i) { attempts+=w[i].attempted; successes+=w[i].success; }
    fprintf(stderr, "%s attempted=%zu successful=%zu elapsed_with_drain_s=%.6f load_cpu_s=%.6f server_cpu_s=%.6f\n",
            record ? "MEASURE" : "WARMUP", attempts, successes, elapsed, cpu, scpu);
    int ok = !atomic_load(&p.fatal) && !atomic_load(&p.exhausted);
    if (atomic_load(&p.exhausted)) fprintf(stderr, "INVALID: unused DEA credential pool exhausted; increase --pool or shorten the window.\n");
    if (atomic_load(&p.fatal)) fprintf(stderr, "INVALID: local generation, allocation, worker creation or socket configuration failed.\n");
    if (!attempts) { fprintf(stderr, "INVALID: no requests started.\n"); ok=0; }
    free(threads); pthread_mutex_destroy(&p.lock); pthread_cond_destroy(&p.cond);
    return ok;
}
static int write_samples(const char *path, const worker *w, unsigned seconds) {
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "mode,batch,concurrency,worker,start_offset_ms,end_offset_ms,generation_ms,latency_ms,outcome,completed_in_window,authorized_pseudonyms\n");
    for (size_t i = 0; i < clients; ++i) for (size_t j=0; j<w[i].len; ++j) {
        sample s=w[i].rows[j];
        fprintf(f, "%s,%zu,%zu,%zu,%.6f,%.6f,%.6f,%.6f,%s,%d,%zu\n",
                is_cda ? "gcs" : "dea", batch, clients, i, s.start_ms, s.end_ms,
                s.generation_ms, s.latency_ms, outcome_name[s.result],
                s.end_ms <= seconds*1000.0, !is_cda && s.result==OK ? batch : 0);
    }
    int ok=!ferror(f); if (fclose(f)) ok=0; return ok;
}
int main(int argc, char **argv) {
    size_t sec, warm, pub, enroll;
    if (argc != 11 || (strcmp(argv[1],"gcs") && strcmp(argv[1],"dea")) ||
        !num(argv[2],1,4,&batch) || (batch!=1 && batch!=4) ||
        !num(argv[3],1,MAX_CLIENTS,&clients) || !num(argv[4],1,600,&sec) ||
        !num(argv[5],0,120,&warm) || !num(argv[6],clients,MAX_DRONES,&pool_count) ||
        !num(argv[8],1,65535,&pub) || !num(argv[9],1,65535,&enroll)) {
        fprintf(stderr,"Usage: %s dea|gcs B CLIENTS SECONDS WARMUP POOL BOOT PUBLIC_PORT ENROLL_PORT OUTPUT_CSV\n",argv[0]); return 2;
    }
    is_cda = !strcmp(argv[1],"gcs");
    const char *setting = getenv("P3CDA_BENCH_NODELAY");
    tcp_nodelay = !setting || strcmp(setting,"0") != 0;
    if ((is_cda && (batch != 1 || pool_count != clients)) || pool_count*PSEUDONYMS > MAX_AUTH || pub==enroll) return 2;
    ip=getenv("P3CDA_BENCH_HOST"); if (!ip || !*ip) ip="127.0.0.1";
    const char *pid=getenv("P3CDA_BENCH_SERVER_PID");
    if (pid) server_pid=strtol(pid,NULL,10);
    public_port=(unsigned)pub; enroll_port=(unsigned)enroll;
    if (!boot_read(argv[7],&ctx,views,gid)) { fprintf(stderr,"Cannot read bootstrap parameters.\n"); return 1; }
    pool=calloc(pool_count,sizeof *pool); worker *w=calloc(clients,sizeof *w); csprng init_rng;
    if (!pool || !w || !rng_init(&init_rng)) return 1;
    fprintf(stderr,"PREPARE mode=%s B=%zu N=%u C=%zu identities=%zu (excluded from timing)\n",
            argv[1],batch,PSEUDONYMS,clients,pool_count);
    for (size_t i=0;i<pool_count;++i) {
        if (!register_one(&pool[i],1000+i,&init_rng) || (is_cda && !authorize_one(&pool[i],&init_rng))) {
            fprintf(stderr,"INVALID: credential preparation failed at identity %zu.\n",i); return 1;
        }
        if ((i+1)%128==0 || i+1==pool_count) fprintf(stderr,"Prepared %zu/%zu identities\n",i+1,pool_count);
    }
    KILL_CSPRNG(&init_rng);
    /* All credentials must remain valid for the entire warm-up, window and drain. */
    uint64_t now=wall_now();
    for (size_t i=0;i<pool_count;++i) if (read64(pool[i].m[0].expires)<=now+sec+warm+60) {
        fprintf(stderr,"INVALID: prepared credentials too close to expiry.\n"); return 1;
    }
    atomic_init(&next_drone,0);
    for (size_t i=0;i<clients;++i) {
        w[i].id=i; w[i].current=is_cda?i:NO_DRONE;
        if (!rng_init(&w[i].rng)) return 1;
    }
    int ok=run_phase(w,(unsigned)warm,0) && run_phase(w,(unsigned)sec,1);
    if (ok) ok=write_samples(argv[10],w,(unsigned)sec);
    for(size_t i=0;i<clients;++i) { KILL_CSPRNG(&w[i].rng); free(w[i].rows); }
    free(w); free(pool);
    if (ok) fprintf(stderr,"Result: COMPLETE (all measured outcomes recorded; failures are not hidden)\n");
    return ok?0:1;
}
