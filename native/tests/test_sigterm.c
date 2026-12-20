/* Offline service-stop regression; no radio or controller is required. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#define main capagent_main
#include "../capagent.c"
#undef main

static int fixture_hostapd(const char *path, const char *pidfile)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    assert(strlen(path) < sizeof(addr.sun_path));
    strcpy(addr.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    assert(fd >= 0 && bind(fd, (void *)&addr, sizeof(addr)) == 0);
    sigset_t term;
    sigemptyset(&term);
    sigaddset(&term, SIGTERM);
    assert(sigprocmask(SIG_BLOCK, &term, NULL) == 0);
    int ready = atoi(getenv("CAP_TEST_READY_FD"));
    pid_t pid = getpid();
    FILE *f = fopen(pidfile, "w");
    assert(f && fprintf(f, "%d\n", pid) > 0 && fclose(f) == 0);
    assert(write(ready, &pid, sizeof(pid)) == sizeof(pid));
    int terms = strstr(path, "stuck") ? 2 : 1;
    int sigfd = signalfd(-1, &term, SFD_CLOEXEC);
    struct pollfd p[] = {{ fd, POLLIN, 0 }, { sigfd, POLLIN, 0 }};
    assert(sigfd >= 0);
    while (terms) {
        assert(poll(p, 2, -1) > 0);
        if (p[1].revents & POLLIN) {
            struct signalfd_siginfo info;
            assert(read(sigfd, &info, sizeof(info)) == sizeof(info));
            terms--;
        }
        if (p[0].revents & POLLIN) {
            struct sockaddr_un peer;
            socklen_t len = sizeof(peer);
            char cmd[8];
            assert(recvfrom(fd, cmd, sizeof(cmd), 0, (void *)&peer, &len) == 4);
            assert(memcmp(cmd, "PING", 4) == 0);
            assert(sendto(fd, "PONG\n", 5, 0, (void *)&peer, len) == 5);
        }
    }
    if (!strstr(path, "dirty")) {
        assert(unlink(path) == 0);
        unlink(pidfile);
    }
    return 0;
}

static FILE *wait_for_idle(int fd)
{
    FILE *f = fdopen(fd, "r");
    char line[512];
    struct pollfd p = { .fd = fd, .events = POLLIN };
    assert(f);
    setvbuf(f, NULL, _IONBF, 0);
    while (poll(&p, 1, 4000) == 1 && fgets(line, sizeof(line), f)) {
        if (strstr(line, "reconnect in")) return f;
    }
    assert(!"agent did not enter reconnect backoff");
    return NULL;
}


static int test_adoption(const char *dir, const char *socket_path,
                         const char *pidfile)
{
    int ready[2];
    assert(pipe(ready) == 0);
    pid_t owner = fork();
    assert(owner >= 0);
    if (!owner) {
        close(ready[0]);
        char fd[24];
        snprintf(fd, sizeof(fd), "%d", ready[1]);
        assert(setenv("CAP_TEST_READY_FD", fd, 1) == 0);
        execl("/proc/self/exe", "hostapd", "-P", pidfile, socket_path, (char *)NULL);
        _exit(127);
    }
    close(ready[1]);
    pid_t reported;
    assert(read(ready[0], &reported, sizeof(reported)) == sizeof(reported));
    assert(reported == owner);
    close(ready[0]);
    pid_t agent = fork();
    assert(agent >= 0);
    if (!agent) {
        assert(setenv("CAPAGENT_HOSTAPD", "/proc/self/exe", 1) == 0);
        struct hostapd_ctrl ctrl = { .dir = dir, .count = 1,
                         .names = { strrchr(socket_path, '/') + 1 } };

        assert(!vap_adopt_hostapd(owner, pidfile, "/wrong.conf", &ctrl));
        if (!vap_adopt_hostapd(owner, pidfile, socket_path, &ctrl)) _exit(2);
        _exit(vap_stop_hostapds() != 0);
    }
    int status;
    assert(waitpid(agent, &status, 0) == agent);
    int remained = access(socket_path, F_OK) == 0;
    if (remained) kill(owner, SIGTERM);
    assert(waitpid(owner, NULL, 0) == owner);
    assert(rmdir(dir) == 0);
    assert(!remained && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("SIGTERM releases a verified adopted owner without trusting a look-alike argv");
    return 0;
}

/* The test subreaper stands in for PID 1 when the previous agent exits. */
static int test_rewritten_adoption(const char *dir)
{
    const char *pidfile = OWN_RUN_DIR "/vap-lo.pid";
    char path[128], journal[128];
    snprintf(path, sizeof(path), "%s/lo", dir);
    snprintf(journal, sizeof(journal), "%s/vaps.state", dir);
    int ready[2];
    assert(pipe(ready) == 0);
    pid_t previous = fork();
    assert(previous >= 0);
    if (!previous) {
        close(ready[0]);
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            char fd[24];
            snprintf(fd, sizeof(fd), "%d", ready[1]);
            assert(setenv("CAP_TEST_READY_FD", fd, 1) == 0);
            assert(setenv("CAP_TEST_REWRITE_TITLE", "1", 1) == 0);
            execl("/proc/self/exe", "hostapd", "-P", pidfile, path, (char *)NULL);
            _exit(127);
        }
        FILE *f = fopen(journal, "w");
        assert(f && fprintf(f, "port=0100 ifname=lo ifindex=%u owner=capagent "
                         "pid=%d active=1 created=1 start=0003000474657374\n",
                         if_nametoindex("lo"), child) > 0 && fclose(f) == 0);
        _exit(42);
    }
    close(ready[1]);
    pid_t owner;
    struct pollfd p = {ready[0], POLLIN, 0};
    assert(poll(&p, 1, 4000) == 1 && read(ready[0], &owner, sizeof(owner)) == sizeof(owner));
    close(ready[0]);
    int status;
    assert(waitpid(previous, &status, 0) == previous && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    pid_t agent = fork();
    assert(agent >= 0);
    if (!agent) {
        assert(setenv("CAPAGENT_HOSTAPD", "/proc/self/exe", 1) == 0);
        g_own_path = journal;
        own_load();
        g_own_probe_state = OWN_PROBE_OK;
        struct cfg c = { .ext_ctrl_dir = dir };
        /* Even a matching title and socket do not override netifd ownership. */
        assert(nd_parse("{\"radio0\":{\"up\":true,\"interfaces\":[{\"ifname\":\"lo\"}]}}",
                        &g_own_nd) == 0 && own_nd_has("lo", NULL, 0));
        assert(vap_collect_adopted(&c) != 0 && !vap_tracked_hostapd(owner));
        assert(vap_stop_hostapds() == 0 && kill(owner, 0) == 0);
        memset(&g_own_nd, 0, sizeof(g_own_nd));
        g_own[0].owner = OWN_NETIFD;
        assert(vap_collect_adopted(&c) == 0 && !vap_tracked_hostapd(owner));
        assert(vap_stop_hostapds() == 0 && kill(owner, 0) == 0);
        g_own[0].owner = OWN_CAPAGENT;
        /* A netifd BSS elsewhere makes the session coarse-legacy, but it
         * does not change who owns this journaled row. */
        assert(nd_parse("{\"radio1\":{\"up\":true,\"interfaces\":[{\"ifname\":\"phy1-ap0\"}]}}",
                        &g_own_nd) == 0 && own_nd_has("phy1-ap0", NULL, 0) &&
               !own_nd_has("lo", NULL, 0));
        g_wl_legacy = 1;
        /* An explicitly forced read-only mode still refuses. */
        c.wireless_mode = 1;
        assert(vap_collect_adopted(&c) != 0 && !vap_tracked_hostapd(owner));
        c.wireless_mode = -1;
        if (vap_collect_adopted(&c) != 0 || !vap_tracked_hostapd(owner)) _exit(2);
        _exit(vap_stop_hostapds() != 0 || own_save() != 0);
    }
    assert(waitpid(agent, &status, 0) == agent);
    int remained = access(path, F_OK) == 0;
    if (remained) assert(kill(owner, SIGTERM) == 0);
    assert(waitpid(owner, NULL, 0) == owner);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        g_own_path = journal;
        own_load();
        const struct own_entry *row = own_by_port(0x0100);
        assert(row && row->active && row->created && row->start_len == 8 && row->pid == 0);
    }
    assert(unlink(journal) == 0 && rmdir(dir) == 0);
    assert(!remained && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("SIGTERM releases the reparented, journal-backed hostapd with a rewritten title");
    return 0;
}

static int test_legacy_relay(const char *dir)
{
    struct vap v = { .used = 1, .extfd = -1, .ifname = "phy0-ap0" };
    assert(ext_auth_bind(&v, dir) == 0);
    char path[sizeof(v.extpath)];
    strcpy(path, v.extpath);
    assert(unlink(path) == 0);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    assert(strlen(path) < sizeof(addr.sun_path));
    strcpy(addr.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    assert(fd >= 0 && bind(fd, (void *)&addr, sizeof(addr)) == 0);
    ext_auth_close(&v);
    int preserved = access(path, F_OK) == 0;
    close(fd);
    unlink(path);
    assert(rmdir(dir) == 0);
    assert(preserved);
    puts("legacy relay cleanup preserves a foreign replacement socket");
    return 0;
}

static int test_unmirror_relay(const char *dir)
{
    struct vap *v = &g_vap[0][0];
    *v = (struct vap){ .used = 1, .extfd = -1, .ifname = "phy0-ap0" };
    struct own_entry row = { .port = 0, .ifname = "phy0-ap0" };
    assert(ext_auth_bind(v, dir) == 0);
    char path[sizeof(v->extpath)];
    strcpy(path, v->extpath);
    own_unmirror(&row);
    /* Retire while still holding the descriptor that identifies our socket. */
    assert(v->extfd == -1 && !v->extpath[0]);
    assert(access(path, F_OK) < 0 && errno == ENOENT);
    assert(rmdir(dir) == 0);
    puts("ownership detach removes only its own legacy relay binding");
    return 0;
}

static int test_repeated_exits(const char *dir)
{
    char path[128];
    snprintf(path, sizeof(path), "%s/vap-phy0-ap0.pid", dir);
    FILE *f = fopen(path, "w");
    assert(f && fputs("stale\n", f) >= 0 && fclose(f) == 0);
    struct hostapd_ctrl ctrl = { .dir = dir, .names = {"phy0-ap0"}, .count = 1 };
    /* Failed launches reuse the same paths before a later reconcile
     * clears the residue. They must not consume every tracking slot. */
    for (size_t i = 0; i <= OWN_MAX + MAX_RADIOS; i++) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) _exit(1);
        vap_track_hostapd(child, path, &ctrl);
        assert(waitpid(child, NULL, 0) == child);
    }
    assert(unlink(path) == 0);
    assert(vap_stop_hostapds() == 0);
    assert(rmdir(dir) == 0);
    puts("repeated exits with the same stale paths do not exhaust stop tracking");
    return 0;
}

/* Run the real init script with the relevant rc.common/procd dispatch
 * boundary stubbed. A stop in the hook sends TERM to the real fixture agent. */
static int test_init_reload(const char *init, const char *event, pid_t agent)
{
    char pid[24];
    snprintf(pid, sizeof(pid), "%d", agent);
    pid_t shell = fork();
    assert(shell >= 0);
    if (!shell) {
        execl("/bin/sh", "sh", "-ec",
              ". \"$1\"; CONF=/dev/null; agent=$2; event=$3; stopped=no; "
              "stop() { kill -TERM \"$agent\"; stopped=yes; }; start() { :; }; "
              "procd_add_reload_trigger() { "
              "  if [ \"$event:$1\" = config:network ]; then reload_service; fi; }; "
              "procd_add_reload_interface_trigger() { "
              "  if [ \"$event:$1\" = interface:wan ]; then reload_service; fi; }; "
              "if [ \"$event\" = manual ]; then reload_service; "
              "elif command -v service_triggers >/dev/null; then service_triggers; fi; "
              "[ \"$stopped\" = no ]",
              "reload-fixture", init, pid, event, (char *)NULL);
        _exit(127);
    }
    int status;
    assert(waitpid(shell, &status, 0) == shell && WIFEXITED(status));
    assert(WEXITSTATUS(status) <= 1);
    return WEXITSTATUS(status) == 0;
}

int main(int argc, char **argv)
{
    if (!strcmp(argv[0], "hostapd")) {
        if (getenv("CAP_TEST_REWRITE_TITLE")) {
            char path[128], pidfile[128];
            snprintf(path, sizeof(path), "%s", argv[argc - 1]);
            snprintf(pidfile, sizeof(pidfile), "%s", argv[argc - 2]);
            size_t capacity = 0;
            for (int i = 0; i < argc; i++) capacity += strlen(argv[i]) + 1;
            memset(argv[0], 0, capacity);
            assert(snprintf(argv[0], capacity, "hostapd: %s", strrchr(path, '/') + 1) < (int)capacity);
            return fixture_hostapd(path, pidfile);
        }
        return fixture_hostapd(argv[argc - 1], argv[argc - 2]);
    }
    if (argc > 1 && !strcmp(argv[1], "readiness")) {
        int ready[2];
        assert(pipe(ready) == 0);
        pid_t waiter = fork();
        assert(waiter >= 0);
        if (!waiter) {
            close(ready[0]);
            struct sigaction sa = { .sa_handler = cap_request_stop };
            sigemptyset(&sa.sa_mask);
            assert(sigaction(SIGTERM, &sa, NULL) == 0);
            assert(write(ready[1], "r", 1) == 1);
            vap_wait_ap_enabled("/dev/null", 2500);
            _exit(0);
        }
        close(ready[1]);
        char b;
        assert(read(ready[0], &b, 1) == 1);
        close(ready[0]);
        uint64_t start = own_now_ms();
        assert(kill(waiter, SIGTERM) == 0 && waitpid(waiter, NULL, 0) == waiter);
        assert(own_now_ms() - start < 1000);
        puts("SIGTERM cancels hostapd readiness wait");
        return 0;
    }
    int stuck = argc > 1 && !strcmp(argv[1], "stuck");
    int replaced = argc > 1 && !strcmp(argv[1], "replaced");
    int rebound = argc > 1 && !strcmp(argv[1], "rebound");
    int handshake = argc > 1 && !strcmp(argv[1], "handshake");
    int reload = argc == 4 && !strcmp(argv[1], "reload");
    int dirty = argc > 1 && !strcmp(argv[1], "dirty");
    int pre_exited = argc > 1 && !strcmp(argv[1], "pre-exited");
    int stale = argc > 1 && !strcmp(argv[1], "stale");
    assert(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    char dir[] = OWN_TMP_DIR "/term.XXXXXX";
    assert(mkdtemp(dir));
    if (argc > 1 && !strcmp(argv[1], "rewritten-adoption")) return test_rewritten_adoption(dir);
    if (argc > 1 && !strcmp(argv[1], "repeated-exits")) return test_repeated_exits(dir);
    if (argc > 1 && !strcmp(argv[1], "legacy-relay")) return test_legacy_relay(dir);
    if (argc > 1 && !strcmp(argv[1], "unmirror-relay")) return test_unmirror_relay(dir);
    char sockets[2][128], pids[2][128], log[128], state[128], ready_env[24];
    snprintf(sockets[0], sizeof(sockets[0]), "%s/phy0-ap0", dir);
    snprintf(sockets[1], sizeof(sockets[1]), "%s/%s", dir,
             stuck ? "stuck-phy1-ap0" : dirty || pre_exited ? "dirty-phy1-ap0" : "phy1-ap0");
    snprintf(log, sizeof(log), "%s/hostapd.log", dir);
    snprintf(state, sizeof(state), "%s/vaps.state", dir);
    snprintf(pids[0], sizeof(pids[0]), "%s/cap-phy0.pid", dir);
    snprintf(pids[1], sizeof(pids[1]), "%s/vap-phy1-ap0.pid", dir);
    if (argc > 1 && !strcmp(argv[1], "adopted"))
        return test_adoption(dir, sockets[0], pids[0]);
    int listener = -1;
    char port[16] = "5246";
    if (handshake) {
        struct sockaddr_in local = { .sin_family = AF_INET,
                                      .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t len = sizeof(local);
        listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        assert(listener >= 0 && bind(listener, (void *)&local, len) == 0);
        assert(getsockname(listener, (void *)&local, &len) == 0 && listen(listener, 1) == 0);
        snprintf(port, sizeof(port), "%u", ntohs(local.sin_port));
    }
    int ready[2], output[2];
    assert(pipe(ready) == 0 && pipe(output) == 0);
    pid_t agent = fork();
    assert(agent >= 0);
    if (!agent) {
        close(ready[0]);
        close(output[0]);
        if (listener >= 0) close(listener);
        snprintf(ready_env, sizeof(ready_env), "%d", ready[1]);
        assert(setenv("CAP_TEST_READY_FD", ready_env, 1) == 0);
        assert(setenv("CAPAGENT_HOSTAPD", "/proc/self/exe", 1) == 0);
        char netifd[128];
        snprintf(netifd, sizeof(netifd), "%s/netifd.json", dir);
        FILE *f = fopen(netifd, "w");
        assert(f && fputs("{}\n", f) >= 0 && fclose(f) == 0);
        assert(setenv("CAPAGENT_NETIFD_STATUS", netifd, 1) == 0);
        f = fopen(state, "w");
        assert(f);
        for (int i = 0; i < 2; i++) {
            struct hostapd_ctrl ctrl = { .dir = dir, .count = 1,
                                       .names = { strrchr(sockets[i], '/') + 1 } };
            pid_t pid = vap_pervap_fork(sockets[i], pids[i], log, &ctrl);
            assert(pid > 0);
            assert(fprintf(f, "port=%04x ifname=phy%d-ap0 owner=capagent "
                          "pid=%d active=1 created=1 start=00030004%08x\n",
                          i << 8, i, pid, 0x74657374 + i) > 0);
        }
        assert(fclose(f) == 0);
        close(ready[1]);
        assert(dup2(output[1], STDERR_FILENO) == STDERR_FILENO);
        close(output[1]);
        char *args[] = { "capagent", "--macs", "02:00:00:00:00:01", "--port", port,
            "--manager", "127.0.0.1", handshake ? "--enroll" : "--no-enroll", "--cert", state,
            "--vap-state", state, "--wireless-owner", "legacy", NULL };
        return capagent_main((int)(sizeof(args) / sizeof(args[0])) - 1, args);
    }
    close(ready[1]);
    close(output[1]);
    pid_t children[2];
    for (int i = 0; i < 2; i++) {
        struct pollfd p = { .fd = ready[0], .events = POLLIN };
        assert(poll(&p, 1, 4000) == 1);
        assert(read(ready[0], &children[i], sizeof(pid_t)) == sizeof(pid_t));
    }
    close(ready[0]);
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(pids[i], "r");
        int pid;
        assert(f && fscanf(f, "%d", &pid) == 1 && fclose(f) == 0);
        children[i] = pid;
    }
    FILE *events = NULL;
    int peer = -1;
    if (handshake) {
        struct pollfd p = { listener, POLLIN, 0 };
        assert(poll(&p, 1, 4000) == 1);
        peer = accept(listener, NULL, NULL);
        assert(peer >= 0);
        close(listener);
        p.fd = peer;
        assert(poll(&p, 1, 4000) == 1);
        uint8_t hello;
        assert(read(peer, &hello, 1) == 1 && hello == 22); /* TLS handshake */
    } else {
        events = wait_for_idle(output[0]);
    }
    /* Losing the manager (reconnect backoff, stalled handshake) must leave
     * hostapd serving; only SIGTERM stops it. */
    for (int i = 0; i < 2; i++)
        assert(access(sockets[i], F_OK) == 0 && kill(children[i], 0) == 0);
    int foreign = -1;
    if (stale) {
        struct sockaddr_un addr = { .sun_family = AF_UNIX };
        strcpy(addr.sun_path, sockets[0]);
        assert(unlink(addr.sun_path) == 0);
        int dead = socket(AF_UNIX, SOCK_DGRAM, 0);
        assert(dead >= 0 && bind(dead, (void *)&addr, sizeof(addr)) == 0);
        close(dead); /* leaves a path with no listener */
    }
    if (rebound) {
        struct sockaddr_un addr = { .sun_family = AF_UNIX };
        assert(strlen(sockets[1]) < sizeof(addr.sun_path));
        strcpy(addr.sun_path, sockets[1]);
        foreign = socket(AF_UNIX, SOCK_DGRAM, 0);
        assert(foreign >= 0 && unlink(addr.sun_path) == 0);
        assert(bind(foreign, (void *)&addr, sizeof(addr)) == 0);
    }
    if (replaced) {
        /* A different live process has reused this pathname. hostapd's
         * own TERM path unlinks -P even when the file no longer names it. */
        FILE *f = fopen(pids[1], "w");
        assert(f && fprintf(f, "%d\n", getpid()) > 0 && fclose(f) == 0);
    }
    if (pre_exited) {
        int fd = syscall(SYS_pidfd_open, children[1], 0);
        struct pollfd p = { fd, POLLIN, 0 };
        assert(fd >= 0 && kill(children[1], SIGTERM) == 0);
        assert(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        close(fd);
        assert(access(sockets[1], F_OK) == 0 && access(pids[1], F_OK) == 0);
    }
    int reload_preserved = !reload || test_init_reload(argv[2], argv[3], agent);
    if (reload && reload_preserved) {
        for (int i = 0; i < 2; i++)
            assert(vap_ctrl_owner(dir, strrchr(sockets[i], '/') + 1, children[i],
                                  own_now_ms() + 250) == 1);
    }
    uint64_t started = own_now_ms();
    if (reload_preserved) assert(kill(agent, SIGTERM) == 0);
    int status = 0;
    assert(waitpid(agent, &status, 0) == agent);
    if (events) fclose(events);
    else close(output[0]);
    if (peer >= 0) close(peer);
    int foreign_path_survived = !rebound || access(sockets[1], F_OK) == 0;
    long new_owner = 0;
    if (replaced) {
        FILE *f = fopen(pids[1], "r");
        if (f) { if (fscanf(f, "%ld", &new_owner) != 1) new_owner = 0; fclose(f); }
    }
    int remaining = 0;
    if (pre_exited) assert(access(pids[1], F_OK) == 0);
    for (int i = 0; i < 2; i++) {
        if (access(sockets[i], F_OK) == 0) {
            remaining |= 1 << i;
            if (waitpid(children[i], NULL, WNOHANG) == 0) {
                kill(children[i], SIGTERM);
                waitpid(children[i], NULL, 0);
            }
            unlink(sockets[i]);
            unlink(pids[i]);
        }
    }
    unlink(log);
    FILE *journal = fopen(state, "r");
    assert(journal);
    char row[2048];
    int zero_pid_rows = 0;
    while (fgets(row, sizeof(row), journal))
        if (strstr(row, " pid=0 ")) zero_pid_rows++;
    fclose(journal);
    g_own_path = state;
    own_load();
    for (int i = 0; i < 2; i++) {
        const struct own_entry *e = own_by_port((uint16_t)(i << 8));
        uint8_t bytes[] = {0, 3, 0, 4, 't', 'e', 's', 't' + i};
        assert(e && e->active && e->created && !e->retiring && e->owner == OWN_CAPAGENT);
        assert(e->start_len == sizeof(bytes) && !memcmp(e->start, bytes, sizeof(bytes)));
    }
    assert(unlink(state) == 0);
    if (foreign >= 0) close(foreign);
    char netifd[128];
    snprintf(netifd, sizeof(netifd), "%s/netifd.json", dir);
    assert(unlink(netifd) == 0);
    assert(rmdir(dir) == 0);
    assert(foreign_path_survived);
    assert(!replaced || new_owner == getpid());
    int incomplete = stuck || replaced || rebound || dirty || pre_exited;
    assert(remaining == (incomplete ? 2 : 0));
    assert(WIFEXITED(status) && WEXITSTATUS(status) == incomplete);
    assert(zero_pid_rows == (stuck || replaced || rebound || pre_exited ? 1 : 2));
    assert(own_now_ms() - started < 4000);
    assert(reload_preserved && "network or manual reload must not stop the fixture agent");
    if (reload) printf("%s: %s reload preserved both BSS owners until explicit stop\n", argv[2], argv[3]);
    puts(stale ? "SIGTERM does not strand a direct child behind a listenerless stale socket"
         : dirty || pre_exited ? "SIGTERM reports incomplete cleanup when exited hostapd leaves paths behind"
         : handshake ? "SIGTERM interrupts stalled TLS handshake and stops both BSSes"
         : rebound ? "SIGTERM preserves replacement control socket and reports incomplete stop"
         : replaced ? "SIGTERM preserves replaced PID file and reports incomplete stop"
         : stuck ? "SIGTERM reports incomplete stop within its budget"
               : "SIGTERM stopped both owned BSS processes during reconnect backoff");
    return 0;
}
