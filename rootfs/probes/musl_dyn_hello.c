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

    char cg_val[128] = "unknown";
    FILE *cgf = fopen("/proc/self/cgroup", "r");
    if (cgf != NULL) {
        char line[256];
        if (fgets(line, sizeof(line), cgf) != NULL) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                line[--len] = '\0';
            }
            const char *p = line;
            if (strncmp(p, "0::", 3) == 0) {
                p += 3;
            }
            if (*p != '\0') {
                snprintf(cg_val, sizeof(cg_val), "%s", p);
            }
        }
        fclose(cgf);
    }

    const char *tag = (argc >= 2) ? argv[1] : "host";
    printf("MUSL-DYN-HELLO-OK tag=%s host=%s sys=%s cgroup=%s pid=%d\n",
           tag, u.nodename, u.sysname, cg_val, (int)getpid());
    fflush(stdout);
    return 0;
}
