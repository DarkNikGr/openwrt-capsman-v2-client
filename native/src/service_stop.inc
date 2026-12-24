/* Hold hostapd identity from fork, before readiness or pidfile bookkeeping. */
/* A PHY has at most sixteen manager VAP slots. */
struct hostapd_ctrl {
    const char *dir;
    const char *names[16];
    size_t count;
};

static struct hostapd_handle {
    int fd;
    pid_t pid;
    char pidfile[128];
    char ctrl_dir[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char names[16][OWN_NAME_MAX];
    size_t count;
    int adopted;
} g_hostapd_handles[OWN_MAX + MAX_RADIOS];
static size_t g_hostapd_count;
static int g_hostapd_untracked;
static int vap_stop_paths_gone(const struct hostapd_handle *h);

static int vap_handle_exited(int fd)
{
    struct pollfd p = { fd, POLLIN, 0 };
    return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
}

static int vap_same_stop_paths(const struct hostapd_handle *h, const char *pidfile,
                               const struct hostapd_ctrl *ctrl)
{
    if (strcmp(h->pidfile, pidfile) || strcmp(h->ctrl_dir, ctrl->dir ? ctrl->dir : "") ||
        h->count != ctrl->count)
        return 0;
    for (size_t i = 0; i < h->count; i++)
        if (strcmp(h->names[i], ctrl->names[i])) return 0;
    return 1;
}

static int vap_remember_hostapd(int fd, pid_t pid, const char *pidfile,
                                const struct hostapd_ctrl *ctrl, int adopted)
{
    if (fd < 0 || strlen(pidfile) >= sizeof(g_hostapd_handles[0].pidfile) ||
        (ctrl->dir && strlen(ctrl->dir) >= sizeof(g_hostapd_handles[0].ctrl_dir)) ||
        ctrl->count > sizeof(ctrl->names) / sizeof(ctrl->names[0]))
        return 0;
    for (size_t i = 0; i < g_hostapd_count;) {
        struct hostapd_handle *old = &g_hostapd_handles[i];
        /* Keep residual paths visible at stop, but one handle suffices
         * when a new launch takes over the same complete set of paths. */
        if (vap_handle_exited(old->fd) &&
            (vap_same_stop_paths(old, pidfile, ctrl) || vap_stop_paths_gone(old))) {
            close(old->fd);
            *old = g_hostapd_handles[--g_hostapd_count];
        } else {
            i++;
        }
    }
    if (g_hostapd_count >= sizeof(g_hostapd_handles) / sizeof(g_hostapd_handles[0]))
        return 0;
    struct hostapd_handle *h = &g_hostapd_handles[g_hostapd_count++];
    h->fd = fd;
    h->pid = pid;
    strcpy(h->pidfile, pidfile);
    strcpy(h->ctrl_dir, ctrl->dir ? ctrl->dir : "");
    h->count = ctrl->count;
    h->adopted = adopted;
    for (size_t i = 0; i < ctrl->count; i++)
        snprintf(h->names[i], sizeof(h->names[i]), "%s", ctrl->names[i]);
    return 1;
}

static void vap_track_hostapd(pid_t pid, const char *pidfile,
                              const struct hostapd_ctrl *ctrl)
{
    int fd = syscall(SYS_pidfd_open, pid, 0);
    if (!vap_remember_hostapd(fd, pid, pidfile, ctrl, 0)) {
        if (fd >= 0) close(fd);
        g_hostapd_untracked = 1;
    }
}

static int vap_tracked_hostapd(pid_t pid)
{
    for (size_t i = 0; i < g_hostapd_count; i++)
        if (g_hostapd_handles[i].pid == pid && !vap_handle_exited(g_hostapd_handles[i].fd))
            return 1;
    return 0;
}

/* The native hostapd TERM path unlinks -P. Don't let it remove a replaced
 * PID file (or follow a symlink/FIFO during this check). */
static int vap_pidfile_matches(const char *path, pid_t pid, int missing_ok)
{
    struct stat st;
    char buf[32], *end;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return missing_ok && errno == ENOENT;
    ssize_t n = fstat(fd, &st) == 0 && S_ISREG(st.st_mode)
              ? read(fd, buf, sizeof(buf) - 1) : -1;
    close(fd);
    if (n <= 0 || n >= (ssize_t)sizeof(buf) - 1) return 0;
    buf[n] = 0;
    if (strtol(buf, &end, 10) != pid) return 0;
    return end == buf + n || (end == buf + n - 1 && *end == '\n');
}

static int vap_adopt_hostapd(pid_t pid, const char *pidfile, const char *conf,
                             const struct hostapd_ctrl *ctrl)
{
    char proc[64], buf[512], argv[512];
    struct stat exe, expected;
    int ok = 0;
    if (pid <= 1 || !ctrl->dir || !ctrl->count) return 0;
    int handle = syscall(SYS_pidfd_open, pid, 0);
    if (handle < 0) return 0;
    if (!vap_pidfile_matches(pidfile, pid, 0)) goto out;
    snprintf(proc, sizeof(proc), "/proc/%d/exe", pid);
    if (stat(proc, &exe) < 0 || stat(hostapd_exe_path(), &expected) < 0 ||
        exe.st_dev != expected.st_dev || exe.st_ino != expected.st_ino)
        goto out;
    snprintf(proc, sizeof(proc), "/proc/%d/stat", pid);
    int fd = open(proc, O_RDONLY | O_CLOEXEC);
    if (fd < 0) goto out;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) goto out;
    buf[n] = 0;
    char *end = strrchr(buf, ')');
    int parent;
    /* A surviving owner's prior capagent must no longer be its parent. */
    if (!end || sscanf(end + 1, " %*c %d", &parent) != 1 ||
        (parent != 1 && parent != getppid()))
        goto out;
    snprintf(proc, sizeof(proc), "/proc/%d/cmdline", pid);
    fd = open(proc, O_RDONLY | O_CLOEXEC);
    if (fd < 0) goto out;
    n = read(fd, buf, sizeof(buf));
    close(fd);
    int size = snprintf(argv, sizeof(argv), "hostapd%c-P%c%s%c%s", 0, 0, pidfile, 0, conf);
    if (size < 0 || size >= (int)sizeof(argv)) goto out;
    if (n != size + 1 || memcmp(buf, argv, (size_t)size + 1)) {
        size = snprintf(argv, sizeof(argv), "hostapd%c-dd%c-P%c%s%c%s", 0, 0, 0, pidfile, 0, conf);
        if (size < 0 || size >= (int)sizeof(argv)) goto out;
        if (n != size + 1 || memcmp(buf, argv, (size_t)size + 1)) {
            /* OpenWrt may replace argv with the primary BSS's title. This
             * is only a naming check; it never replaces the pidfd, exe,
             * pidfile, journal policy or credential-checked control reply. */
            size_t prefix = n >= 9 && !memcmp(buf, "hostapd: ", 9) ? 9 :
                            n >= 6 && !memcmp(buf, "wpad: ", 6) ? 6 : 0;
            int named = 0;
            for (size_t i = 0; prefix && i < ctrl->count; i++) {
                size_t len = strlen(ctrl->names[i]);
                if ((size_t)n > prefix + len && buf[prefix + len] == '\0' &&
                    !memcmp(buf + prefix, ctrl->names[i], len)) {
                    named = 1;
                    break;
                }
            }
            if (!named) goto out;
        }
    }
    /* A pidfd opened before /proc validation fences exit and PID reuse.
     * The stop path also demands a credential-checked control reply. */
    if (!vap_handle_exited(handle))
        ok = vap_remember_hostapd(handle, pid, pidfile, ctrl, 1);
out:
    if (!ok) close(handle);
    return ok;
}

/* Before hostapd's own teardown unlinks a path, check that it is absent
 * or still serves this process. A connected datagram socket restricts
 * replies to the selected socket; SCM_CREDENTIALS identifies its sender. */
static int vap_ctrl_owner(const char *dir, const char *name, pid_t pid,
                          uint64_t deadline)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    struct stat st, current;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= sizeof(addr.sun_path)) return -1;
    if (lstat(addr.sun_path, &st) < 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISSOCK(st.st_mode)) return -1;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    /* SO_PASSCRED autobinds a Linux abstract local address; no temp file. */
    int on = 1, result = -1;
    if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) < 0)
        goto out;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        /* No listener means no live owner of this path; hostapd's own stale
         * socket cleanup cannot remove another process's socket. */
        if (errno == ECONNREFUSED) result = 0;
        goto out;
    }
    if (send(fd, "PING", 4, 0) != 4)
        goto out;
    uint64_t now = own_now_ms();
    if (now >= deadline) goto out;
    struct pollfd p = { fd, POLLIN, 0 };
    int pr;
    do {
        now = own_now_ms();
        if (now >= deadline) goto out;
        pr = poll(&p, 1, (int)(deadline - now));
    } while (pr < 0 && errno == EINTR);
    if (pr != 1) goto out;
    char reply[8];
    struct iovec iov = { .iov_base = reply, .iov_len = sizeof(reply) };
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(struct ucred))]; } cmsg;
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = cmsg.data, .msg_controllen = sizeof(cmsg.data) };
    if (recvmsg(fd, &msg, MSG_CMSG_CLOEXEC) != 5 || memcmp(reply, "PONG\n", 5) ||
        (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
        goto out;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
        c->cmsg_len == CMSG_LEN(sizeof(struct ucred))) {
        struct ucred cred;
        memcpy(&cred, CMSG_DATA(c), sizeof(cred));
        if (cred.pid == pid && lstat(addr.sun_path, &current) == 0 &&
            st.st_dev == current.st_dev && st.st_ino == current.st_ino)
            result = 1;
    }
out:
    close(fd);
    return result;
}

static int vap_stop_paths_gone(const struct hostapd_handle *h)
{
    struct stat st;
    if (lstat(h->pidfile, &st) == 0 || errno != ENOENT) return 0;
    for (size_t i = 0; h->ctrl_dir[0] && i < h->count; i++) {
        char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
        int n = snprintf(path, sizeof(path), "%s/%s", h->ctrl_dir, h->names[i]);
        if (n < 0 || (size_t)n >= sizeof(path) || lstat(path, &st) == 0 || errno != ENOENT)
            return 0;
    }
    return 1;
}

static int vap_stop_hostapds(void)
{
    struct pollfd waiting[OWN_MAX + MAX_RADIOS];
    uint8_t sent[OWN_MAX + MAX_RADIOS] = {0};
    size_t pending = 0;
    int failed = g_hostapd_untracked;
    uint64_t end_checks = own_now_ms() + 2500;
    for (size_t i = 0; i < g_hostapd_count; i++) {
        const struct hostapd_handle *h = &g_hostapd_handles[i];
        if (vap_handle_exited(h->fd)) continue;
        if (!vap_pidfile_matches(h->pidfile, h->pid, !h->adopted)) {
            fprintf(stderr, "capagent: refusing hostapd TERM: unsafe pidfile %s\n",
                    h->pidfile);
            failed = 1;
            continue;
        }
        int safe = 1, verified = 0;
        for (size_t j = 0; h->ctrl_dir[0] && j < h->count; j++) {
            uint64_t deadline = own_now_ms() + 250;
            if (deadline > end_checks) deadline = end_checks;
            int owner = vap_ctrl_owner(h->ctrl_dir, h->names[j], h->pid, deadline);
            if (owner < 0) {
                fprintf(stderr, "capagent: refusing hostapd TERM: unverifiable control socket for %s\n",
                        h->names[j]);
                safe = 0;
                break;
            }
            if (owner > 0) verified = 1;
        }
        if (!safe || (h->adopted && !verified) ||
            !vap_pidfile_matches(h->pidfile, h->pid, !h->adopted)) {
            failed = 1;
            continue;
        }
        if (syscall(SYS_pidfd_send_signal, h->fd, SIGTERM, NULL, 0) == 0) {
            sent[i] = 1;
            waiting[pending++] = (struct pollfd){h->fd, POLLIN, 0};
        } else if (errno != ESRCH) {
            failed = 1;
        }
    }
    /* One shared grace period. A forced kill can leave radio and sockets
     * behind; do not claim exclusive handoff after a timeout. */
    uint64_t end = own_now_ms() + 2000;
    while (pending) {
        uint64_t now = own_now_ms();
        if (now >= end) break;
        int r = poll(waiting, pending, (int)(end - now));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        for (size_t i = 0; i < pending;) {
            if (!(waiting[i].revents & POLLIN)) { i++; continue; }
            waiting[i] = waiting[--pending];
        }
    }
    for (size_t i = 0; i < g_hostapd_count; i++) {
        const struct hostapd_handle *h = &g_hostapd_handles[i];
        if (vap_handle_exited(h->fd)) {
            if (!vap_stop_paths_gone(h)) {
                fprintf(stderr, "capagent: hostapd pid=%d exited but runtime paths remain\n", h->pid);
                failed = 1;
            }
            /* A stopped daemon's PID is no longer a valid replay hint. Do
             * not change the BSS's active/created state or START body. */
            for (int j = 0; sent[i] && j < OWN_MAX; j++) {
                struct own_entry *e = &g_own[j];
                if (e->used && e->owner == OWN_CAPAGENT && e->pid == h->pid) {
                    e->pid = 0;
                    g_own_dirty = 1;
                }
            }
        }
        close(h->fd);
    }
    g_hostapd_count = 0;
    own_reap_children();
    if (failed || pending) {
        fprintf(stderr, "capagent: incomplete SIGTERM hostapd shutdown\n");
        return -1;
    }
    return 0;
}
