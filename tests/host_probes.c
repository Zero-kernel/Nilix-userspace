/* Linux x86-64 host checks. Never call the guest entry points on the host. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <time.h>

static int hide_interruption;

static int test_nanosleep(const struct timespec *delay, struct timespec *remaining) {
    int ret = nanosleep(delay, remaining);
    // Simulate a delivered signal without a reported sleep interruption.
    if (hide_interruption && ret == -1 && errno == EINTR) return 0;
    return ret;
}

#define nanosleep test_nanosleep
#define main hello_guest_main
#include "../hello_musl.c"
#undef main
#undef nanosleep

#define main stress_guest_main
#include "../stress_runner_advanced.c"
#undef main

static void test_signal_handoff(void) {
    sigset_t signals, old, current;
    assert(!sigemptyset(&signals));
    assert(!sigaddset(&signals, SIGUSR1));
    assert(!sigaddset(&signals, SIGUSR2));
    assert(!pthread_sigmask(SIG_BLOCK, &signals, &old));
    assert(!pthread_signal_smoke());

    hide_interruption = 1;
    assert(pthread_signal_leg(SIGUSR2, "expected-missing-EINTR") == 1);
    assert(atomic_load(&pthread_sig_hits) == 1 && !pthread_sig_interrupted);
    hide_interruption = 0;

    assert(!pthread_sigmask(SIG_SETMASK, &old, &current));
    assert(sigismember(&current, SIGUSR1) == 1 && sigismember(&current, SIGUSR2) == 1);
}

enum behavior { NORMAL, EARLY_EXIT, STALLED, STALLED_AFTER_PUBLICATION };

struct worker {
    struct vctx_mapped_child record;
    enum behavior behavior;
};

static int run_worker(void *arg) {
    struct worker *worker = arg;
    if (worker->behavior == EARLY_EXIT) return 42;
    if (worker->behavior != STALLED)
        __atomic_store_n(&worker->record.completed, 1, __ATOMIC_RELEASE);
    if (worker->behavior == NORMAL) return 0;
    // Bound the fixture itself even if the parent fails to terminate it.
    const struct timespec delay = {3, 0};
    nanosleep(&delay, NULL);
    return 43;
}

static void test_mapped_wait(enum behavior behavior) {
    // Leave out CLONE_NEWUSER and mapping setup. As in the guest, the child
    // shares memory, exits without SIGCHLD and must be reaped with __WALL.
    static _Alignas(16) unsigned char stack[64 * 1024];
    struct worker worker = {.behavior = behavior};
    pid_t pid = clone(run_worker, stack + sizeof(stack), CLONE_VM, &worker, NULL, NULL, NULL);
    assert(pid > 0);
    int status = -1;
    if (behavior == STALLED || behavior == STALLED_AFTER_PUBLICATION) {
        long start = vctx_now_ms();
        assert(vctx_wait_mapped(pid, &worker.record, &status, 200) == ETIMEDOUT);
        assert(vctx_now_ms() - start >= 200);
        assert(!kill(pid, SIGKILL));
        assert(!vctx_wait_mapped(pid, &worker.record, &status, 2000));
        assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    } else {
        assert(!vctx_wait_mapped(pid, &worker.record, &status, 2000));
        assert(WIFEXITED(status) && WEXITSTATUS(status) == (behavior == NORMAL ? 0 : 42));
    }
    int completed = __atomic_load_n(&worker.record.completed, __ATOMIC_ACQUIRE);
    assert(completed == (behavior == NORMAL || behavior == STALLED_AFTER_PUBLICATION));
    assert(waitpid(pid, &status, WNOHANG | __WALL) == -1 && errno == ECHILD);
}

int main(void) {
    PhaseResult phase = {0};
    assert(!check_bounded_write(&phase));
    struct sigaction sentinel = {.sa_handler = SIG_IGN}, previous, restored;
    assert(!sigemptyset(&sentinel.sa_mask));
    assert(!sigaction(SIGUSR1, &sentinel, &previous));
    assert(!run_signal_workload(0, &phase));
    assert(!sigaction(SIGUSR1, &previous, &restored));
    assert(restored.sa_handler == sentinel.sa_handler);
    test_signal_handoff();
    test_mapped_wait(NORMAL);
    test_mapped_wait(EARLY_EXIT);
    test_mapped_wait(STALLED);
    test_mapped_wait(STALLED_AFTER_PUBLICATION);
    puts("Host probe checks passed");
    return 0;
}
