#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

/*
 * Dynamically linked musl C probe (`ET_DYN` PIE, `PT_INTERP: /lib/ld-musl-x86_64.so.1`)
 * proving unmodified Linux musl C programs run seamlessly alongside Nilix's Rust core
 * services (both directly on the FHS rootfs and inside `nilix-run` OCI containers).
 */

static volatile sig_atomic_t g_stop = 0;

static void on_term(int sig) {
    (void)sig;
    g_stop = 1;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--daemon") == 0) {
        signal(SIGTERM, on_term);
        signal(SIGINT, on_term);
        printf("HEARTBEAT-DAEMON-START pid=%d\n", (int)getpid());
        fflush(stdout);
        while (!g_stop) {
            usleep(100000);
        }
        printf("HEARTBEAT-DAEMON-STOP pid=%d\n", (int)getpid());
        fflush(stdout);
        return 0;
    }

    struct utsname u;
    memset(&u, 0, sizeof(u));
    if (uname(&u) != 0) {
        fprintf(stderr, "uname failed errno=%d\n", errno);
        return 1;
    }

    const char *tag = (argc >= 2) ? argv[1] : "host";
    printf("MUSL-DYN-HELLO-OK tag=%s host=%s sys=%s pid=%d\n",
           tag, u.nodename, u.sysname, (int)getpid());
    fflush(stdout);
    return 0;
}
