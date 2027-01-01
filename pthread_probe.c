// A pthread-like static workload on musl's real pthread code.
// pthread_create issues CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|
// CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|
// CLONE_CHILD_CLEARTID|CLONE_DETACHED, and pthread_join sleeps on the
// CLONE_CHILD_CLEARTID word with a private FUTEX_WAIT until the exiting
// thread's clear-and-wake. pthread_cond_broadcast wakes the first parked
// worker and each worker requeues the next one to the mutex with
// FUTEX_REQUEUE, so the broadcast leg hangs if that op is missing.
// Included by hello_musl.c.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PTHREAD_PROBE_THREADS 4
#define PTHREAD_PROBE_ROUNDS 2000

static pthread_mutex_t pthread_probe_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pthread_probe_cond = PTHREAD_COND_INITIALIZER;
static long pthread_probe_counter;
static int pthread_probe_parked;
static int pthread_probe_go;
static __thread long pthread_probe_tls = -1;

struct pthread_probe_slot {
    long index;
    pid_t pid;
    pid_t tid;
    int fd;
    int tls_ok;
};

static void *pthread_probe_worker(void *arg) {
    struct pthread_probe_slot *slot = arg;
    pthread_probe_tls = slot->index; // per-thread TLS (CLONE_SETTLS)
    slot->pid = getpid();
    slot->tid = (pid_t)syscall(SYS_gettid);
    for (int round = 0; round < PTHREAD_PROBE_ROUNDS; ++round) {
        pthread_mutex_lock(&pthread_probe_lock);
        ++pthread_probe_counter;
        pthread_mutex_unlock(&pthread_probe_lock);
        if ((round & 63) == 0) sched_yield();
    }
    // Park until the main thread broadcasts.
    pthread_mutex_lock(&pthread_probe_lock);
    ++pthread_probe_parked;
    while (!pthread_probe_go) pthread_cond_wait(&pthread_probe_cond, &pthread_probe_lock);
    pthread_mutex_unlock(&pthread_probe_lock);
    // A descriptor opened here lands in the shared table (CLONE_FILES).
    slot->fd = dup(1);
    slot->tls_ok = pthread_probe_tls == slot->index;
    return (void *)(slot->index + 100);
}

static int pthread_smoke(void) {
    pthread_t threads[PTHREAD_PROBE_THREADS];
    struct pthread_probe_slot slots[PTHREAD_PROBE_THREADS];
    const char *stage = "create";
    pid_t self = getpid();
    pid_t self_tid = (pid_t)syscall(SYS_gettid);
    int created = 0;
    int ok = 0;

    pthread_probe_tls = 42;
    for (int i = 0; i < PTHREAD_PROBE_THREADS; ++i) {
        slots[i] = (struct pthread_probe_slot){.index = i, .fd = -1};
        int error = pthread_create(&threads[i], NULL, pthread_probe_worker, &slots[i]);
        if (error) {
            printf("MUSL-PTHREAD-FAIL stage=%s error=%d\n", stage, error);
            goto join;
        }
        ++created;
    }

join:
    // Broadcast once every created worker is parked (all of them are
    // condition waiters by then: musl enqueues before releasing the mutex).
    for (;;) {
        pthread_mutex_lock(&pthread_probe_lock);
        int parked = pthread_probe_parked == created;
        if (parked) {
            pthread_probe_go = 1;
            pthread_cond_broadcast(&pthread_probe_cond);
        }
        pthread_mutex_unlock(&pthread_probe_lock);
        if (parked) break;
        sched_yield();
    }
    stage = "join";
    for (int i = 0; i < created; ++i) {
        void *value = NULL;
        int error = pthread_join(threads[i], &value);
        if (error || value != (void *)(long)(i + 100)) {
            printf("MUSL-PTHREAD-FAIL stage=%s thread=%d error=%d\n", stage, i, error);
            created = -1;
            break;
        }
    }
    if (created != PTHREAD_PROBE_THREADS) return 1;

    stage = "identity";
    for (int i = 0; i < PTHREAD_PROBE_THREADS; ++i) {
        if (slots[i].pid != self || slots[i].tid == self_tid || slots[i].tid <= 0) goto fail;
        for (int j = 0; j < i; ++j)
            if (slots[j].tid == slots[i].tid) goto fail;
    }
    stage = "tls";
    if (pthread_probe_tls != 42) goto fail;
    for (int i = 0; i < PTHREAD_PROBE_THREADS; ++i)
        if (!slots[i].tls_ok) goto fail;
    stage = "mutex";
    if (pthread_probe_counter != (long)PTHREAD_PROBE_THREADS * PTHREAD_PROBE_ROUNDS) goto fail;
    stage = "timedwait";
    {
        // A 5 ms deadline that nothing signals: musl turns it into a relative
        // FUTEX_WAIT timeout, which must expire as ETIMEDOUT.
        struct timespec deadline;
        if (clock_gettime(CLOCK_REALTIME, &deadline)) goto fail;
        deadline.tv_nsec += 5 * 1000 * 1000;
        if (deadline.tv_nsec >= 1000000000L) {
            ++deadline.tv_sec;
            deadline.tv_nsec -= 1000000000L;
        }
        pthread_mutex_lock(&pthread_probe_lock);
        int error = pthread_cond_timedwait(&pthread_probe_cond, &pthread_probe_lock, &deadline);
        pthread_mutex_unlock(&pthread_probe_lock);
        if (error != ETIMEDOUT) goto fail;
    }
    stage = "shared files";
    for (int i = 0; i < PTHREAD_PROBE_THREADS; ++i) {
        if (slots[i].fd < 0 || fcntl(slots[i].fd, F_GETFD) < 0) goto fail;
        if (close(slots[i].fd)) goto fail;
    }
    ok = 1;

fail:
    if (!ok) {
        printf("MUSL-PTHREAD-FAIL stage=%s counter=%ld errno=%d\n", stage, pthread_probe_counter,
               errno);
        return 1;
    }
    puts("MUSL-PTHREAD-OK");
    return 0;
}

// G7: process-directed signals in a thread group. kill(2) queues in the
// group's shared set; the member chosen for the signal must be woken from a
// blocking wait (leg A), and a member whose pselect6 mask opens for a signal
// queued while every member blocked it must return EINTR at once (leg B,
// Linux set_user_sigmask). Each signal is delivered exactly once, to the
// worker. Prints MUSL-PTHREAD-SIGNAL-OK.

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal handler needs lock-free atomics");
static atomic_int pthread_sig_hits, pthread_sig_tid;
static atomic_int pthread_sig_ready, pthread_sig_go;

// Only the worker writes these fields. The parent reads them after join.
static pid_t pthread_sig_worker_tid;
static int pthread_sig_interrupted;
static long pthread_sig_elapsed_ms;

static void pthread_sig_handler(int sig) {
    (void)sig;
    int saved = errno;
    atomic_store(&pthread_sig_tid, (int)syscall(SYS_gettid));
    atomic_fetch_add(&pthread_sig_hits, 1);
    errno = saved;
}

static long pthread_sig_now_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return now.tv_sec * 1000L + now.tv_nsec / 1000000L;
}

// Positive means ready, negative carries the peer's setup error.
static int pthread_sig_wait(atomic_int *flag) {
    long start = pthread_sig_now_ms();
    if (start < 0) return errno;
    for (;;) {
        int value = atomic_load_explicit(flag, memory_order_acquire);
        if (value) return value > 0 ? 0 : -value;
        long now = pthread_sig_now_ms();
        if (now < 0) return errno;
        if (now - start >= 2000) return ETIMEDOUT;
        sched_yield();
    }
}

static void *pthread_sig_worker(void *arg) {
    int sig = (int)(intptr_t)arg;
    pthread_sig_worker_tid = (pid_t)syscall(SYS_gettid);
    sigset_t mask;
    int error = sigemptyset(&mask) ? errno : 0;
    if (!error && sig == SIGUSR2) {
        // Leg A: only this worker unblocks the signal, before sleeping.
        if (sigaddset(&mask, sig)) error = errno;
        else error = pthread_sigmask(SIG_UNBLOCK, &mask, NULL);
    }
    atomic_store_explicit(&pthread_sig_ready, error ? -error : 1, memory_order_release);
    if (error) return NULL;
    // Leg B: the signal is already queued when pselect opens the mask.
    if (sig == SIGUSR1 && pthread_sig_wait(&pthread_sig_go)) return NULL;

    const struct timespec limit = {3, 0};
    long start = pthread_sig_now_ms();
    if (start < 0) return NULL;
    int ret = sig == SIGUSR2 ? nanosleep(&limit, NULL)
                             : pselect(0, NULL, NULL, NULL, &limit, &mask);
    pthread_sig_interrupted = ret == -1 && errno == EINTR;
    long end = pthread_sig_now_ms();
    if (end >= start) pthread_sig_elapsed_ms = end - start;
    return NULL;
}

static int pthread_signal_leg(int sig, const char *stage) {
    struct sigaction sa = {.sa_handler = pthread_sig_handler}, previous;
    sigset_t one, old;
    pthread_t thread;
    int error = 0, joined = 0;
    atomic_store(&pthread_sig_hits, 0);
    atomic_store(&pthread_sig_tid, 0);
    atomic_store(&pthread_sig_ready, 0);
    atomic_store(&pthread_sig_go, 0);
    pthread_sig_worker_tid = -1;
    pthread_sig_interrupted = 0;
    pthread_sig_elapsed_ms = -1;

    if (sigemptyset(&sa.sa_mask) || sigemptyset(&one) || sigaddset(&one, sig) ||
        sigaction(sig, &sa, &previous)) {
        error = errno;
        goto fail;
    }
    // Both threads start blocked. This also handles an inherited blocked mask.
    error = pthread_sigmask(SIG_BLOCK, &one, &old);
    if (error) goto restore_action;
    error = pthread_create(&thread, NULL, pthread_sig_worker, (void *)(intptr_t)sig);
    if (!error) {
        error = pthread_sig_wait(&pthread_sig_ready);
        if (!error && sig == SIGUSR2) {
            // Allow the worker to enter nanosleep. Only EINTR proves a wake.
            const struct timespec settle = {.tv_nsec = 5000000};
            if (nanosleep(&settle, NULL)) error = errno;
        }
        if (!error && kill(getpid(), sig)) error = errno;
        atomic_store_explicit(&pthread_sig_go, error ? -error : 1, memory_order_release);
        int join_error = pthread_join(thread, NULL);
        joined = !join_error;
        if (join_error) error = join_error;
    }
    int mask_error = pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (mask_error) error = mask_error;

restore_action:
    if (sigaction(sig, &previous, NULL)) error = errno;
    if (!error && joined && pthread_sig_interrupted && atomic_load(&pthread_sig_hits) == 1 &&
        pthread_sig_worker_tid > 0 && atomic_load(&pthread_sig_tid) == pthread_sig_worker_tid &&
        pthread_sig_elapsed_ms >= 0 && pthread_sig_elapsed_ms <= 2000)
        return 0;
fail:
    printf("MUSL-PTHREAD-SIGNAL-FAIL stage=%s hits=%d tid=%d worker=%d result=%d elapsed=%ld "
           "errno=%d\n",
           stage, atomic_load(&pthread_sig_hits), atomic_load(&pthread_sig_tid),
           joined ? (int)pthread_sig_worker_tid : -1, joined ? pthread_sig_interrupted : 0,
           joined ? pthread_sig_elapsed_ms : -1L, error);
    return 1;
}

static int pthread_signal_smoke(void) {
    if (pthread_signal_leg(SIGUSR2, "wake") || pthread_signal_leg(SIGUSR1, "pselect"))
        return 1;
    puts("MUSL-PTHREAD-SIGNAL-OK");
    return 0;
}
