/* Reuse the serial TCP request handler. */
#define main p3cda_original_main
#include "../../app/main.c"
#undef main
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

static int bench_port(const char *s, unsigned *p) {
    uint64_t v;
    if (!parse_num(s, &v) || !v || v > 65535) return 0;
    *p = (unsigned)v;
    return 1;
}
int main(int argc, char **argv) {
    unsigned public_port, enroll_port;
    const char *setting = getenv("P3CDA_BENCH_NODELAY");
    int tcp_nodelay = !setting || strcmp(setting, "0") != 0;
    if (argc != 5 || !bench_port(argv[3], &public_port) ||
        !bench_port(argv[4], &enroll_port) || public_port == enroll_port) {
        fprintf(stderr, "Usage: %s BIND_IP BOOT_FILE PUBLIC_PORT ENROLL_PORT\n", argv[0]);
        return 2;
    }
    if (!rng_init(&rng) || !setup(&ctx, &ta, &rng) ||
        !gcs_register(&ctx, &ta, &station, 301, 3, &rng)) return 1;
    for (size_t i = 0; i < ISSUERS; ++i)
        if (!dea_init(&ctx, &issuers[i], i + 1, &rng) ||
            !gcs_sync_initial(&station, &issuers[i].pub)) return 1;
    int pub = net_listen(argv[1], public_port);
    int reg = net_listen("127.0.0.1", enroll_port);
    if (pub < 0 || reg < 0 || listen(pub, 1024) || listen(reg, 1024)) {
        perror("benchmark listen");
        return 1;
    }
    if (!boot_write(argv[2], &ctx, &issuers[0].pub, &issuers[1].pub, station.id)) {
        fputs("Cannot write public parameters.\n", stderr);
        return 1;
    }
    printf("READY CHUNK=%d MAX_DRONES=%d MAX_AUTH=%d MAX_REPLAY=%d workers=1 backlog=1024 tcp_nodelay=%d\n",
           CHUNK, MAX_DRONES, MAX_AUTH, MAX_REPLAY, tcp_nodelay);
    fflush(stdout);
    /* Exclude per-request logging from the measurement. */
    if (!freopen("/dev/null", "w", stdout) || !freopen("/dev/null", "w", stderr)) return 1;
    struct pollfd f[2] = {{pub, POLLIN, 0}, {reg, POLLIN, 0}};
    for (;;) {
        if (poll(f, 2, -1) < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        for (int i = 0; i < 2; ++i) if (f[i].revents & POLLIN) {
            int fd = net_accept(f[i].fd);
            if (fd >= 0) {
                if (tcp_nodelay && setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                                              &tcp_nodelay, sizeof tcp_nodelay)) {
                    close(fd); return 1;
                }
                serve(fd, i == 1); close(fd);
            }
        }
    }
}
