/* ownership.inc — W34: one ownership model for every wireless netdev.
 *
 * Part of capagent.c (single translation unit; included after vap.inc).
 *
 * Problem
 * -------
 * The old rule was "if /etc/config/wireless contains a wifi-iface, netifd owns
 * the wireless interfaces".  That is intent, not reality: netifd can own
 * auto-generated radios, a config can have one section and no matching BSS, and
 * stale /tmp/vap-*.conf files survived reboots.  Acting on it either skipped
 * the manager's VAPs or spawned a second hostapd on a netifd BSS.
 *
 * Model
 * -----
 * `ubus call network.wireless status` is the only authority for netifd.  For
 * every netdev we can be in exactly one state (see g_own[] and REPORT.md):
 *
 *   NONE     no netdev, not reserved            -> may be created
 *   NETIFD   named by network.wireless status   -> never create/start/delete
 *   CAPAGENT OURS: created, or adopted because  -> full lifecycle
 *            our pid file points at live hostapd
 *   FOREIGN  exists, neither netifd nor ours    -> never touch
 *   PENDING  manager asked while the netifd      -> retry on next reconcile
 *            probe was unusable
 *
 * The table is the single source of truth for port -> ifname/ifindex/pid/owner
 * at runtime.  It is mirrored to a small journal (default
 * /var/run/capagent-vaps.state) so a capagent restart, a netifd reload or a
 * wifi reload can be repaired without orphaning a netdev or starting a second
 * hostapd.  The journal holds no key material: the manager is the RSN
 * authenticator and the CAP never receives a PSK.
 *
 * Safety rules
 * ------------
 *  - probe UNKNOWN (ubus failed / netifd restarting) or BUSY (pending=true):
 *    never delete, never steal a name, and only adopt netdevs already proven
 *    ours by the journal or by a live hostapd pid file;
 *  - netifd always wins a name collision.  The manager's VAP is placed on an
 *    alternate name (cap<phy>-<vapid>) instead of fighting it;
 *  - a netdev is deleted only when the manager destroys a CAPAGENT entry and
 *    netifd does not list the name.
 */

#include "netifd_status.inc"
#include <fcntl.h>
#include <sys/wait.h>

#ifndef OWN_RUN_DIR
#define OWN_RUN_DIR        "/var/run"
#endif
#ifndef OWN_TMP_DIR
#define OWN_TMP_DIR        "/tmp"
#endif
#ifndef OWN_PROBE_MS
#define OWN_PROBE_MS       1500
#endif

#define OWN_MAX            128
#define OWN_NAME_MAX       32
#define OWN_SECTION_MAX    32
#define OWN_START_MAX      512
#define OWN_DEFAULT_STATE  OWN_RUN_DIR "/capagent-vaps.state"
#define OWN_FALLBACK_STATE OWN_TMP_DIR "/capagent-vaps.state"

#define OWN_PROBE_UNKNOWN  0
#define OWN_PROBE_OK       1
#define OWN_PROBE_BUSY     2

#define OWN_NONE      0
#define OWN_NETIFD    1
#define OWN_CAPAGENT  2
#define OWN_FOREIGN   3
#define OWN_PENDING   4

struct own_applied_identity {
    uint64_t start_ticks;       /* /proc/<pid>/stat, field 22 */
    uint32_t context;           /* hostapd layout and effective channel */
    int pid, ifindex;            /* tuple at successful Apply, not adoption */
};

struct own_entry {
    int used;
    int owner;
    uint16_t port;              /* manager port; 0xffff = netifd-only row */
    int ifindex;
    int pid;                    /* hostapd pid when owner == CAPAGENT */
    int created;                /* netdev was created by capagent */
    int active;                 /* manager sent 0x6016 for this port */
    int retiring;               /* do not replay after interrupted 0x6017 */
    uint64_t created_at;        /* when the netdev was created (orphan grace) */
    int fail_count;             /* hostapd start backoff */
    int start_given_up;         /* bounded retries exhausted, reported */
    int starting;               /* a start is in flight (serialises callers) */
    uint64_t starting_at;
    uint64_t retry_at;
    uint8_t bssid[6];
    uint16_t vlan;
    uint32_t freq;
    char ifname[OWN_NAME_MAX];
    char section[OWN_SECTION_MAX];
    uint16_t start_len;         /* last 0x6016 body, for auto-heal */
    int handed_over;            /* hostapd owns this BSS netdev */
    uint32_t applied_hash;      /* body hash in the live phy config */
    uint32_t applied_cfg_hash;  /* hash of the configuration-relevant TLVs */
    uint16_t applied_len;       /* 0 = not in the live config */
    struct own_applied_identity applied_to;
    uint8_t start[OWN_START_MAX];
};

static uint32_t own_body_hash(const uint8_t *b, uint16_t n);
static uint32_t own_cfg_hash(const uint8_t *b, uint16_t n);
static uint32_t vap_replay_cfg_hash(const struct own_entry *e);

#define OWN_ORPHAN_GRACE_MS 10000u
#define OWN_PHY_DEBOUNCE_MS 2000u

/* Last time a 0x6016 arrived for each phy: the phy-wide hostapd is only
 * (re)built once the manager has finished sending that radio's start bodies,
 * so the config is written once with every BSS and the monitor VIF can still
 * find a free vif slot. */
static uint64_t g_phy_start_ms[MAX_RADIOS];

/* TX power the manager put in 0x500b TLV 0x61 (dBm).  It is a radio setting,
 * so it goes in the phy-wide hostapd section, not in a BSS. */
static int g_phy_txpower[MAX_RADIOS];

static struct own_entry g_own[OWN_MAX];
static const char *g_own_path;
static int g_own_dirty;
static int g_own_ubus_missing = -1;
static int g_own_probe_state = OWN_PROBE_UNKNOWN;
static uint64_t g_own_probe_at;
static struct nd_status g_own_nd;

/* ---- small helpers ---------------------------------------------------- */

static uint64_t own_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int own_name_ok(const char *s)
{
    size_t n;
    if (!s) return 0;
    n = strlen(s);
    if (n == 0 || n >= OWN_NAME_MAX) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == ':'))
            return 0;
    }
    return 1;
}

static const char *own_owner_name(int owner)
{
    switch (owner) {
    case OWN_NETIFD:   return "netifd";
    case OWN_CAPAGENT: return "capagent";
    case OWN_FOREIGN:  return "foreign";
    case OWN_PENDING:  return "pending";
    default:           return "none";
    }
}

static int own_owner_parse(const char *s)
{
    if (!strcmp(s, "netifd")) return OWN_NETIFD;
    if (!strcmp(s, "capagent")) return OWN_CAPAGENT;
    if (!strcmp(s, "foreign")) return OWN_FOREIGN;
    if (!strcmp(s, "pending")) return OWN_PENDING;
    return OWN_NONE;
}

/* --wireless-owner legacy / CAPAGENT_WIRELESS_MODE=legacy: no netdev is ever
 * created.  In auto mode ownership is per name (see own_claim). */
static int own_forced_readonly(const struct cfg *c)
{
    const char *env = getenv("CAPAGENT_WIRELESS_MODE");
    if (c && c->wireless_mode == 1)
        return 1;
    return env && *env && !strcmp(env, "legacy");
}

static struct own_entry *own_by_port(uint16_t port)
{
    if (port == 0xffff)
        return NULL;
    for (int i = 0; i < OWN_MAX; i++)
        if (g_own[i].used && g_own[i].port == port)
            return &g_own[i];
    return NULL;
}

static struct own_entry *own_by_name(const char *ifname)
{
    if (!ifname || !*ifname)
        return NULL;
    for (int i = 0; i < OWN_MAX; i++)
        if (g_own[i].used && !strcmp(g_own[i].ifname, ifname))
            return &g_own[i];
    return NULL;
}

/* Find by name first (a netifd row may already exist), then by port, then a
 * free slot.  Never clears an existing row: claim/restore keeps its journal
 * data (start body, VLAN, BSSID) across a name change. */
static struct own_entry *own_alloc(uint16_t port, const char *ifname)
{
    struct own_entry *e = own_by_name(ifname);
    int slot = -1;

    if (!e && port != 0xffff)
        e = own_by_port(port);
    for (int i = 0; i < OWN_MAX && !e; i++) {
        if (!g_own[i].used) { slot = i; break; }
    }
    if (!e) {
        if (slot < 0)
            return NULL;
        e = &g_own[slot];
        memset(e, 0, sizeof(*e));
        e->used = 1;
        e->port = port;
        if (ifname && own_name_ok(ifname))
            snprintf(e->ifname, sizeof(e->ifname), "%s", ifname);
        g_own_dirty = 1;
    } else if (port != 0xffff && e->port != port) {
        e->port = port;                    /* netifd row adopted by a port */
        g_own_dirty = 1;
    }
    return e;
}

static void own_set_name(struct own_entry *e, const char *ifname)
{
    if (!e || !own_name_ok(ifname))
        return;
    if (strcmp(e->ifname, ifname)) {
        snprintf(e->ifname, sizeof(e->ifname), "%s", ifname);
        g_own_dirty = 1;
    }
}

static void own_free(struct own_entry *e)
{
    if (!e || !e->used) return;
    memset(e, 0, sizeof(*e));
    g_own_dirty = 1;
}

/* ---- netifd probe ----------------------------------------------------- */

static int own_nd_has(const char *ifname, char *section, size_t section_len)
{
    return nd_find(&g_own_nd, ifname, section, section_len);
}

static int own_probe(int force)
{
    uint64_t now = own_now_ms();
    const uint64_t interval = (uint64_t)OWN_PROBE_MS;
    const char *ub = NULL;
    char cmd[160];
    FILE *p;
    char *buf;
    size_t n = 0;
    int rc, state;

    if (!force && g_own_probe_at && now - g_own_probe_at < interval)
        return g_own_probe_state;
    g_own_probe_at = now;

    /* Test/diagnostic override: parse a saved ubus payload instead of running
     * ubus.  Used by tests/test_ownership.c; absent on production devices. */
    {
        const char *jf = getenv("CAPAGENT_NETIFD_STATUS");
        if (jf) {
            FILE *jfp = fopen(jf, "r");
            char *jbuf = malloc(ND_JSON_MAX);
            if (!jbuf) {
                if (jfp) fclose(jfp);
                g_own_probe_state = OWN_PROBE_UNKNOWN;
                return g_own_probe_state;
            }
            size_t jn = 0;
            if (jfp) {
                jn = fread(jbuf, 1, ND_JSON_MAX - 1, jfp);
                fclose(jfp);
            }
            jbuf[jn] = 0;
            if (!jfp || !strchr(jbuf, '{')) {
                state = OWN_PROBE_UNKNOWN;
            } else {
                struct nd_status st;
                if (nd_parse(jbuf, &st) == 0) {
                    g_own_nd = st;
                    state = st.pending ? OWN_PROBE_BUSY : OWN_PROBE_OK;
                } else {
                    state = OWN_PROBE_UNKNOWN;
                }
            }
            free(jbuf);
            g_own_probe_state = state;
            return state;
        }
    }

    if (g_own_ubus_missing < 0) {
        if (access("/bin/ubus", X_OK) == 0)
            ub = "/bin/ubus";
        else if (access("/usr/bin/ubus", X_OK) == 0)
            ub = "/usr/bin/ubus";
        g_own_ubus_missing = (ub == NULL);
        if (g_own_ubus_missing) {
            printf("own: ubus not found; netifd ownership unavailable\n");
            fflush(stdout);
        }
    }
    if (g_own_ubus_missing) {
        memset(&g_own_nd, 0, sizeof(g_own_nd));
        g_own_nd.ok = 1;
        g_own_probe_state = OWN_PROBE_OK;
        return g_own_probe_state;
    }

    snprintf(cmd, sizeof(cmd), "%s -t 1 call network.wireless status "
             "2>/dev/null",
             access("/bin/ubus", X_OK) == 0 ? "/bin/ubus" : "/usr/bin/ubus");
    p = popen(cmd, "r");
    if (!p) {
        g_own_probe_state = OWN_PROBE_UNKNOWN;
        return g_own_probe_state;
    }
    buf = malloc(ND_JSON_MAX);
    if (!buf) {
        pclose(p);
        g_own_probe_state = OWN_PROBE_UNKNOWN;
        return g_own_probe_state;
    }
    while (n + 4096 < ND_JSON_MAX) {
        size_t r = fread(buf + n, 1, 4096, p);
        if (!r) break;
        n += r;
    }
    buf[n] = 0;
    rc = pclose(p);

    if (rc != 0 || !strchr(buf, '{')) {
        /* Command failed or netifd is restarting.  Keep the last known set:
         * it is a safe over-approximation (we may refuse a name that was
         * just released, never steal one that is still netifd's). */
        state = OWN_PROBE_UNKNOWN;
    } else {
        struct nd_status st;
        if (nd_parse(buf, &st) == 0) {
            g_own_nd = st;
            state = st.pending ? OWN_PROBE_BUSY : OWN_PROBE_OK;
        } else {
            state = OWN_PROBE_UNKNOWN;
        }
    }
    free(buf);

    if (state != g_own_probe_state) {
        printf("own: netifd status -> %s (%d ifnames%s)\n",
               state == OWN_PROBE_OK ? "ok" :
               state == OWN_PROBE_BUSY ? "busy" : "unknown",
               g_own_nd.n, state == OWN_PROBE_BUSY ? ", pending" : "");
        fflush(stdout);
    }
    g_own_probe_state = state;
    return state;
}

/* ---- hostapd process identity ---------------------------------------- */

/* A zombie still answers kill(pid, 0), so a dead hostapd would look alive and
 * the reconcile would never restart it.  Read the state from /proc. */
static int pid_is_zombie(pid_t pid)
{
    char p[64], buf[256];
    snprintf(p, sizeof(p), "/proc/%ld/stat", (long)pid);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return 0;
    return rp[2] == 'Z';
}

/* F45: hostapd is capagent's direct child.  A child killed by own_stop_pid()
 * or by the "not ready" path used to stay a zombie forever: kill(pid, 0)
 * keeps succeeding, pidof keeps counting it, and the next start saw a dead
 * daemon as alive.  Reap every exited child; there is no other child type. */
static void own_reap_children(void)
{
    int st;
    while (waitpid(-1, &st, WNOHANG) > 0)
        ;
}

#ifndef OWN_TEST_PID_OK
static uint64_t own_pid_start_ticks(int pid)
{
    char path[64], line[1024], *p, *save = NULL;
    if (pid <= 0) return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int got = fgets(line, sizeof(line), f) != NULL;
    fclose(f);
    if (!got || !(p = strrchr(line, ')')) || p[1] != ' ') return 0;
    /* The process name can contain spaces or parentheses. Start at state
     * (field 3), after the closing parenthesis of comm (field 2). */
    if (p[2] == 'Z' || p[2] == 'X') return 0;
    p = strtok_r(p + 2, " ", &save);
    for (int field = 3; p && field < 22; field++)
        p = strtok_r(NULL, " ", &save);
    return p ? strtoull(p, NULL, 10) : 0;
}
#endif

static int own_pid_alive(int pid)
{
    if (pid <= 0) return 0;
    if (pid_is_zombie((pid_t)pid)) return 0;
    if (kill((pid_t)pid, 0) == 0) return 1;
    return errno == EPERM;
}

#ifndef OWN_TEST_PID_OK
static int own_pid_is_hostapd(int pid)
{
    char path[64], b[96];
    FILE *f;

    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    f = fopen(path, "r");
    if (f) {
        if (fgets(b, sizeof(b), f))
            b[strcspn(b, "\r\n")] = 0;
        else
            b[0] = 0;
        fclose(f);
        if (!strncmp(b, "hostapd", 7) || !strncmp(b, "wpad", 4))
            return 1;
    }
    /* -B rewrites the proctitle; fall back to argv[0] when available. */
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    f = fopen(path, "r");
    if (f) {
        size_t r = fread(b, 1, sizeof(b) - 1, f);
        fclose(f);
        b[r] = 0;
        if (!strncmp(b, "hostapd", 7) || strstr(b, "/hostapd"))
            return 1;
    }
    return 0;
}

/* Unit-test seam: the host test has no real hostapd process. */
#define own_pid_ok(pid) own_pid_is_hostapd(pid)
#else
#define own_pid_ok(pid) (1)
#endif

/* A pid file is ours only when it names the per-ifname path we pass to
 * hostapd -P and the process really is a hostapd.  This is a secondary
 * signal for journal loss, never the primary ownership rule. */
static pid_t own_hostapd_fallback(const char *ifname)
{
    pid_t found = vap_find_hostapd(ifname);
    return found > 0 ? found : 0;
}

/* A pid file is ours only when it names the per-ifname path we pass to
 * hostapd -P and the process really is a hostapd.  This is a secondary
 * signal for journal loss, never the primary ownership rule.
 *
 * hostapd -B creates the file before it daemonizes, so it can be present but
 * empty for a moment (and stays empty on some builds).  Every failure path
 * therefore falls back to the process table: treating a live instance as dead
 * restarted all VAPs on every 1 s reconcile tick. */
static int own_hostapd_pid(const char *ifname)
{
    char pidf[96];
    long pid = 0;
    FILE *f;

    if (!own_name_ok(ifname))
        return 0;
    /* The VAP may live in the phy-wide hostapd (bss= section): its own pid
     * file does not exist, the phy one does. */
    {
        pid_t ph = vap_phy_pid_for_ifname(ifname);
        if (ph > 0) return (int)ph;
    }
    snprintf(pidf, sizeof(pidf), OWN_RUN_DIR "/vap-%s.pid", ifname);
    f = fopen(pidf, "r");
    if (!f)
        return (int)own_hostapd_fallback(ifname);
    if (fscanf(f, "%ld", &pid) != 1)
        pid = 0;
    fclose(f);
    if (pid <= 0)
        return (int)own_hostapd_fallback(ifname);
    if (!own_pid_alive((int)pid)) {
        unlink(pidf);
        return (int)own_hostapd_fallback(ifname);
    }
    if (!own_pid_ok((int)pid))
        return (int)own_hostapd_fallback(ifname);
    return (int)pid;
}

static void own_stop_pid(int pid)
{
    if (!own_pid_alive(pid))
        return;
    kill((pid_t)pid, SIGTERM);
    for (int i = 0; i < 20; i++) {
        if (!own_pid_alive(pid))
            return;
        usleep(50000);
    }
    kill((pid_t)pid, SIGKILL);
    /* hostapd is our child: reap it, otherwise it stays a zombie that
     * kill(pid, 0) reports as alive on the very next check. */
    for (int i = 0; i < 40; i++) {
        int st = 0;
        pid_t w = waitpid((pid_t)pid, &st, WNOHANG);
        if (w == (pid_t)pid || w < 0) break;
        usleep(25000);
    }
    own_reap_children();
}

static void own_files_remove(const char *ifname)
{
    char p[128];
    if (!own_name_ok(ifname))
        return;
    snprintf(p, sizeof(p), OWN_TMP_DIR "/vap-%s.conf", ifname);
    unlink(p);
    snprintf(p, sizeof(p), OWN_RUN_DIR "/vap-%s.pid", ifname);
    unlink(p);
}

static void own_forget_applied(struct own_entry *e)
{
    e->handed_over = 0;
    e->applied_len = 0;
    e->applied_hash = e->applied_cfg_hash = 0;
    e->applied_to = (struct own_applied_identity){0};
}

/* Called only after hostapd has successfully applied this configuration. */
static void own_mark_applied(struct own_entry *e, uint32_t cfg, uint32_t ctx)
{
    e->applied_len = e->start_len;
    e->applied_hash = own_body_hash(e->start, e->start_len);
    e->applied_cfg_hash = cfg;
    e->applied_to = (struct own_applied_identity){
        .start_ticks = own_pid_start_ticks(e->pid), .context = ctx,
        .pid = e->pid, .ifindex = e->ifindex,
    };
}

/* ---- journal ---------------------------------------------------------- */

static int own_save(void)
{
    char tmp[192];
    FILE *f;

    if (!g_own_dirty)
        return 0;
    if (!g_own_path)
        return -1;
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_own_path);
    f = fopen(tmp, "w");
    if (!f)
        return -1;
    fprintf(f, "# capagent ownership v1: port ifname ifindex pid owner "
               "created active bssid vlan freq section start\n");
    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *e = &g_own[i];
        if (!e->used || !e->ifname[0])
            continue;
        const struct own_applied_identity *a = &e->applied_to;
        int bound = a->pid == e->pid && a->ifindex == e->ifindex;
        fprintf(f, "port=%04x ifname=%s ifindex=%d owner=%s pid=%d "
                   "created=%d active=%d retiring=%d handed=%d app_len=%u app_hash=%08x "
                   "app_identity=%08x:%llu "
                   "bssid=%02x:%02x:%02x:%02x:%02x:%02x "
                   "vlan=%u freq=%u section=%s start=",
                e->port, e->ifname, e->ifindex, own_owner_name(e->owner),
                e->pid, e->created, e->active, e->retiring, e->handed_over,
                e->applied_len, e->applied_hash,
                bound ? a->context : 0,
                (unsigned long long)(bound ? a->start_ticks : 0),
                e->bssid[0], e->bssid[1], e->bssid[2],
                e->bssid[3], e->bssid[4], e->bssid[5],
                e->vlan, e->freq, e->section[0] ? e->section : "-");
        if (e->start_len)
            for (uint16_t k = 0; k < e->start_len; k++)
                fprintf(f, "%02x", e->start[k]);
        else
            fputc('-', f);
        fputc('\n', f);
    }
    int write_error = ferror(f);
    if (fclose(f) != 0 || write_error || rename(tmp, g_own_path) != 0) {
        unlink(tmp);
        fprintf(stderr, "own: cannot update %s: %s\n",
                g_own_path, strerror(errno));
        return -1;
    }
    g_own_dirty = 0;
    return 0;
}

/* Persist the entire invalidation before the first destructive operation. */
static int own_mark_session_retiring(void)
{
    int marked[OWN_MAX], count = 0;
    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *e = &g_own[i];
        if (!e->used || e->owner != OWN_CAPAGENT || e->retiring)
            continue;
        marked[count++] = i;
        e->ifindex = read_sysfs_int(e->ifname, "ifindex");
        e->retiring = 1;
    }
    if (!count)
        return 0;
    g_own_dirty = 1;
    if (own_save() == 0)
        return 0;
    while (count)
        g_own[marked[--count]].retiring = 0;
    return -1;
}

static int own_has_retiring(void)
{
    for (int i = 0; i < OWN_MAX; i++)
        if (g_own[i].used && g_own[i].retiring)
            return 1;
    return 0;
}

static void own_load(void)
{
    char line[2048];
    FILE *f;

    if (!g_own_path || !(f = fopen(g_own_path, "r")))
        return;
    while (fgets(line, sizeof(line), f)) {
        struct own_entry tmp;
        char *tok, *save = NULL;
        int have_name = 0;

        if (line[0] == '#' || line[0] == '\n')
            continue;
        memset(&tmp, 0, sizeof(tmp));
        tmp.port = 0xffff;
        tmp.owner = OWN_NONE;
        for (tok = strtok_r(line, " \t\r\n", &save); tok;
             tok = strtok_r(NULL, " \t\r\n", &save)) {
            char *eq = strchr(tok, '=');
            const char *key, *val;
            if (!eq) continue;
            *eq = 0;
            key = tok;
            val = eq + 1;
            if (!strcmp(key, "port")) {
                unsigned p = 0;
                if (sscanf(val, "%x", &p) == 1) tmp.port = (uint16_t)p;
            } else if (!strcmp(key, "ifname")) {
                if (own_name_ok(val)) {
                    snprintf(tmp.ifname, sizeof(tmp.ifname), "%s", val);
                    have_name = 1;
                }
            } else if (!strcmp(key, "ifindex")) {
                tmp.ifindex = atoi(val);
            } else if (!strcmp(key, "owner")) {
                tmp.owner = own_owner_parse(val);
            } else if (!strcmp(key, "pid")) {
                tmp.pid = atoi(val);
            } else if (!strcmp(key, "handed")) {
                tmp.handed_over = atoi(val);
            } else if (!strcmp(key, "app_len")) {
                tmp.applied_len = (uint16_t)atoi(val);
            } else if (!strcmp(key, "app_hash")) {
                tmp.applied_hash = (uint32_t)strtoul(val, NULL, 16);
            } else if (!strcmp(key, "app_identity")) {
                unsigned context;
                unsigned long long ticks;
                char tail;
                if (sscanf(val, "%8x:%llu%c", &context, &ticks, &tail) == 2) {
                    tmp.applied_to.context = context;
                    tmp.applied_to.start_ticks = ticks;
                }
            } else if (!strcmp(key, "created")) {
                tmp.created = atoi(val) ? 1 : 0;
            } else if (!strcmp(key, "active")) {
                tmp.active = atoi(val) ? 1 : 0;
            } else if (!strcmp(key, "retiring")) {
                tmp.retiring = atoi(val) ? 1 : 0;
            } else if (!strcmp(key, "vlan")) {
                tmp.vlan = (uint16_t)atoi(val);
            } else if (!strcmp(key, "freq")) {
                tmp.freq = (uint32_t)strtoul(val, NULL, 10);
            } else if (!strcmp(key, "section")) {
                if (own_name_ok(val))
                    snprintf(tmp.section, sizeof(tmp.section), "%s", val);
            } else if (!strcmp(key, "bssid")) {
                unsigned m[6];
                if (sscanf(val, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2],
                           &m[3], &m[4], &m[5]) == 6)
                    for (int k = 0; k < 6; k++)
                        tmp.bssid[k] = (uint8_t)m[k];
            } else if (!strcmp(key, "start")) {
                if (strcmp(val, "-") != 0)
                    tmp.start_len = (uint16_t)parse_hex(
                        val, tmp.start, sizeof(tmp.start));
            }
        }
        if (!have_name)
            continue;
        struct own_entry *e = own_alloc(tmp.port, tmp.ifname);
        if (!e) continue;
        /* Keep a previously journaled start body if this row does not have
         * one (e.g. an older format), but otherwise trust the file. */
        uint8_t keep[OWN_START_MAX];
        uint16_t keep_len = e->start_len;
        memcpy(keep, e->start, sizeof(keep));
        e->owner = tmp.owner;
        e->ifindex = tmp.ifindex;
        e->pid = tmp.retiring ? 0 : tmp.pid;
        e->created = tmp.created;
        e->active = tmp.active;
        e->retiring = tmp.retiring;
        e->vlan = tmp.vlan;
        e->freq = tmp.freq;
        memcpy(e->bssid, tmp.bssid, 6);
        if (tmp.section[0])
            snprintf(e->section, sizeof(e->section), "%s", tmp.section);
        if (tmp.start_len) {
            e->start_len = tmp.start_len;
            memcpy(e->start, tmp.start, tmp.start_len);
        } else {
            e->start_len = keep_len;
            memcpy(e->start, keep, keep_len);
        }
        /* Provisional until the whole journal and current ownership have
         * been checked. Older rows lack the applied process identity. */
        own_forget_applied(e);
        if (tmp.owner == OWN_CAPAGENT && !tmp.retiring && tmp.active &&
            tmp.start_len && tmp.applied_to.start_ticks) {
            e->handed_over = tmp.handed_over != 0;
            e->applied_len = tmp.applied_len;
            e->applied_hash = tmp.applied_hash;
            e->applied_to = tmp.applied_to;
            e->applied_to.pid = tmp.pid;
            e->applied_to.ifindex = tmp.ifindex;
        }
        if (!e->pid)
            e->pid = own_hostapd_pid(e->ifname);
        g_own_dirty = 1;
        if (getenv("CAPAGENT_DBG_PHY") || getenv("CAPAGENT_DBG_OWN"))
            printf("dbg-own: load port=0x%04x if=%s active=%d start=%u "
                   "handed=%d app_len=%u owner=%s pid=%d ifindex=%d\n",
                   e->port, e->ifname, e->active, e->start_len,
                   e->handed_over, e->applied_len, own_owner_name(e->owner),
                   e->pid, e->ifindex);
    }
    fclose(f);
    printf("own: journal %s loaded\n", g_own_path);
    fflush(stdout);
}

/* Adoption can update pid and ifindex, but it cannot prove the adopted
 * process applied the desired START. Compare against the original tuple. */
static void own_verify_applied_replay(int netifd_known)
{
    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *e = &g_own[i];
        if (!e->used || !e->applied_to.start_ticks)
            continue;
        const struct own_applied_identity *a = &e->applied_to;
        uint32_t cfg = 0;
        if (netifd_known && e->owner == OWN_CAPAGENT && !e->retiring &&
            e->active && !own_nd_has(e->ifname, NULL, 0) && e->start_len &&
            e->applied_len == e->start_len &&
            e->applied_hash == own_body_hash(e->start, e->start_len) &&
            a->pid > 0 && a->pid == e->pid &&
            a->ifindex > 0 && a->ifindex == read_sysfs_int(e->ifname, "ifindex") &&
            iface_is_ap(a->ifindex) && own_pid_start_ticks(a->pid) == a->start_ticks)
            cfg = vap_replay_cfg_hash(e);
        if (cfg)
            e->applied_cfg_hash = cfg;
        else
            own_forget_applied(e);
    }
}

/* ---- discovery of processes/files that survived a journal loss -------- */

/* Tagged hostapd pid files are named vap-phy<phy>-<tag>.pid, while the
 * netdev is phy<phy>-<tag>ap<m>.  The pid-file base is therefore a prefix of
 * the real interface; a live netdev with that prefix means the daemon is not
 * an orphan.  Without this the solo (one identity, several logical radios per
 * phy) startup killed its own 5 GHz hostapd and never converged. */
static int own_netdev_prefix(const char *prefix)
{
    DIR *d = opendir("/sys/class/net");
    size_t n = strlen(prefix);
    int found = 0;
    struct dirent *de;

    if (!d) return 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strncmp(de->d_name, prefix, n) != 0) continue;
        if (de->d_name[n] == '\0') continue;
        if (if_nametoindex(de->d_name) > 0) { found = 1; break; }
    }
    closedir(d);
    return found;
}

static void own_adopt_pidfiles(void)
{
    DIR *d = opendir(OWN_RUN_DIR);
    struct dirent *de;

    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        const char *n = de->d_name;
        char ifname[OWN_NAME_MAX];
        size_t len;
        int pid;

        if (strncmp(n, "vap-", 4) != 0)
            continue;
        len = strlen(n);
        if (len <= 4 + 4 || strcmp(n + len - 4, ".pid") != 0)
            continue;
        if (len - 4 - 4 >= sizeof(ifname))
            continue;
        memcpy(ifname, n + 4, len - 4 - 4);
        ifname[len - 4 - 4] = 0;
        if (!own_name_ok(ifname))
            continue;
        pid = own_hostapd_pid(ifname);
        if (!pid)
            continue;
        if (own_nd_has(ifname, NULL, 0))
            continue;                      /* netifd's pid naming never "vap-" */
        int ifindex = read_sysfs_int(ifname, "ifindex");
        struct own_entry *e = own_by_name(ifname);
        if (e && e->owner == OWN_NETIFD)
            continue;
        if (!e)
            e = own_alloc(0xffff, ifname);
        if (!e)
            continue;
        if (ifindex <= 0 && own_netdev_prefix(ifname))
            continue;                      /* tagged pidfile base, live netdev */
        if (ifindex <= 0) {
            /* hostapd without its netdev is an orphan: stop it */
            printf("own: orphan hostapd pid=%d %s (no netdev), stopping\n",
                   pid, ifname);
            own_stop_pid(pid);
            own_files_remove(ifname);
            if (e->owner != OWN_CAPAGENT)
                own_free(e);
            continue;
        }
        e->owner = OWN_CAPAGENT;
        e->ifindex = ifindex;
        e->pid = pid;
        e->created = 0;
        g_own_dirty = 1;
        printf("own: adopted hostapd pid=%d %s (journal missing)\n",
               pid, ifname);
        fflush(stdout);
    }
    closedir(d);
}

static void own_cleanup_stale(void)
{
    DIR *d = opendir(OWN_TMP_DIR);
    struct dirent *de;

    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        const char *n = de->d_name;
        char ifname[OWN_NAME_MAX];
        size_t len;

        if (strncmp(n, "vap-", 4) != 0)
            continue;
        len = strlen(n);
        if (len <= 4 + 5 || strcmp(n + len - 5, ".conf") != 0)
            continue;
        if (len - 5 - 4 >= sizeof(ifname))
            continue;
        memcpy(ifname, n + 4, len - 5 - 4);
        ifname[len - 5 - 4] = 0;
        if (!own_name_ok(ifname))
            continue;
        struct own_entry *e = own_by_name(ifname);
        int alive = own_hostapd_pid(ifname);
        if (e && e->owner == OWN_CAPAGENT)
            continue;
        if (alive && (!e || e->owner != OWN_NETIFD)) {
            /* journal lost but the process is real; adopt instead of kill */
            int ifindex = read_sysfs_int(ifname, "ifindex");
            if (ifindex > 0 && !own_nd_has(ifname, NULL, 0)) {
                if (!e)
                    e = own_alloc(0xffff, ifname);
                if (e) {
                    e->owner = OWN_CAPAGENT;
                    e->ifindex = ifindex;
                    e->pid = alive;
                    e->created = 0;
                    g_own_dirty = 1;
                    continue;
                }
            }
        }
        /* Nothing in the table, no live process: this is exactly the stale
         * /tmp/vap-*.conf that used to poison ownership.  Drop it. */
        printf("own: removing stale %s (owner=%s)\n", n,
               e ? own_owner_name(e->owner) : "none");
        {
            /* OWN_TMP_DIR (5) + "/" + d_name (NAME_MAX 255) + NUL. */
            char path[320];
            snprintf(path, sizeof(path), OWN_TMP_DIR "/%s", n);
            unlink(path);
        }
        own_files_remove(ifname);
    }
    closedir(d);
}

/* ---- state transitions ------------------------------------------------- */

static void own_unmirror(const struct own_entry *e)
{
    if (e->port == 0xffff) return;
    struct vap *v = &g_vap[(e->port >> 8) % MAX_RADIOS][e->port & 0x0f];
    if (v->used && (!strcmp(v->ifname, e->ifname) ||
                    (e->ifindex > 0 && v->ifindex == e->ifindex))) {
        printf("own: detaching port=0x%04x %s from the datapath\n",
               e->port, e->ifname);
        if (v->ifindex > 0)
            dp_del_ifindex(v->ifindex);
        v->used = 0;
        if (v->extfd >= 0) { close(v->extfd); v->extfd = -1; }
        v->l2fd = -1;
    }
    if (g_extmux && e->port != 0xffff)
        extmux_del_vap(g_extmux, e->port);
    pmap_del(e->port);
}

/* Stop our hostapd and forget the netdev, but never delete it: the name now
 * belongs to netifd (or to an unknown process), so the netdev is not ours. */
static void own_detach(struct own_entry *e, const char *why)
{
    int pid = e->pid ? e->pid : own_hostapd_pid(e->ifname);
    if (pid) {
        printf("own: %s: stopping hostapd pid=%d (%s)\n", e->ifname, pid, why);
        own_stop_pid(pid);
    }
    own_files_remove(e->ifname);
    own_unmirror(e);
    e->pid = 0;
    e->created = 0;
    e->active = 0;
    own_forget_applied(e);
    g_own_dirty = 1;
}

/* Full removal of a CAPAGENT netdev (manager 0x600c or an orphan). */
static void own_release(struct own_entry *e, const char *why)
{
    int pid = e->pid ? e->pid : own_hostapd_pid(e->ifname);
    int ifindex = e->ifindex > 0 ? e->ifindex
                                 : read_sysfs_int(e->ifname, "ifindex");

    if (pid) {
        printf("own: %s: stopping hostapd pid=%d (%s)\n", e->ifname, pid, why);
        own_stop_pid(pid);
    }
    /* Never delete a netdev while the phy-wide hostapd is running: the BSS is
       in its config, and removing the interface makes hostapd try to recreate
       it and fail with -23 (that killed every BSS). */
    if (ifindex > 0 && vap_phy_pid_for_ifname(e->ifname) > 0) {
        printf("own: %s: phy hostapd running, keeping netdev (%s)\n",
               e->ifname, why);
    } else if (ifindex > 0 && !own_nd_has(e->ifname, NULL, 0)) {
        int rc = vap_netdev_del(ifindex);
        printf("own: %s: delete netdev ifindex=%d rc=%d (%s)\n",
               e->ifname, ifindex, rc, why);
    } else if (ifindex > 0) {
        printf("own: %s: netifd owns the name, leaving netdev (%s)\n",
               e->ifname, why);
    }
    own_unmirror(e);
    own_files_remove(e->ifname);
    own_free(e);
}

/* A restarted process must re-check ownership before finishing a saved
 * retirement. Do not signal a journaled PID or delete a reused ifindex. */
static void own_resume_retirement(struct own_entry *e)
{
    int live = read_sysfs_int(e->ifname, "ifindex");
    if (own_nd_has(e->ifname, NULL, 0) ||
        (live > 0 && live != e->ifindex)) {
        own_free(e);
        return;
    }
    e->ifindex = live;
    e->pid = own_hostapd_pid(e->ifname);
    own_release(e, "interrupted manager retirement");
}

static void own_mirror(struct own_entry *e)
{
    struct vap *v;

    if (e->port == 0xffff || !e->active || e->ifindex <= 0)
        return;
    v = &g_vap[(e->port >> 8) % MAX_RADIOS][e->port & 0x0f];
    if (!v->used) {
        v->used = 1;
        v->rid = e->port >> 8;
        v->wid = e->port & 0x0f;
        v->vlan = e->vlan;
        v->extfd = -1;
        v->l2fd = -1;
    }
    v->ifindex = e->ifindex;
    snprintf(v->ifname, sizeof(v->ifname), "%s", e->ifname);
    memcpy(v->bssid, e->bssid, 6);
    if (e->freq)
        v->freq = e->freq;
}

/* Bring up the netdev/hostapd recorded in the journal without waiting for the
 * manager to repeat 0x6016 (netifd reload, wifi reload, agent restart). */
#define OWN_START_TRIES 5

static void own_try_start(const struct cfg *c, struct own_entry *e)
{
    uint64_t now = own_now_ms();
    struct vap vp;
    int pid;

    if (e->retiring || !e->active || !e->start_len || e->ifindex <= 0)
        return;
    if (own_forced_readonly(c))
        return;                    /* forced legacy: never spawn hostapd */
    if (e->port != 0xffff && mlme_owns_port(e->port))
        return;                    /* W36: in-CAP MLME, never hostapd */
    if (e->fail_count >= OWN_START_TRIES) {
        if (!e->start_given_up) {
            printf("own: %s: hostapd start gave up after %d attempts; "
                   "waiting for a new 0x6016\n", e->ifname, OWN_START_TRIES);
            fflush(stdout);
            e->start_given_up = 1;
            g_own_dirty = 1;
        }
        return;
    }
    if (e->retry_at && now < e->retry_at)
        return;
    /* 0x6016 and own_service() can race on the same entry; a start takes up
       to 3 s, during which e->pid is still 0.  Without this lock both would
       spawn a daemon and the loser would take the interface down. */
    if (e->starting) {
        if (now - e->starting_at < 15000)
            return;
        e->starting = 0;
    }
    if (own_nd_has(e->ifname, NULL, 0)) {
        own_detach(e, "netifd claimed the name before start");
        e->owner = OWN_NETIFD;
        return;
    }
    pid = own_hostapd_pid(e->ifname);
    if (pid > 0) {
        e->pid = pid;
        return;
    }
    /* The pid file can be missing while the daemon is alive (hostapd -B
       detaches before writing it, or someone removed the file).  Use the
       config path in /proc so we never spawn a second daemon.  The unit test
       has no /proc scan shim, so skip it there. */
#ifndef OWN_TEST_PID_OK
    {
        pid_t hp = vap_find_hostapd(e->ifname);
        if (hp > 0) {
            e->pid = (int)hp;
            return;
        }
    }
#endif
    memset(&vp, 0, sizeof(vp));
    vp.used = 1;
    vp.rid = e->port >> 8;
    vp.wid = e->port & 0x0f;
    vp.vlan = e->vlan;
    vp.freq = e->freq;
    vp.ifindex = e->ifindex;
    snprintf(vp.ifname, sizeof(vp.ifname), "%s", e->ifname);
    memcpy(vp.bssid, e->bssid, 6);
    vp.extfd = -1;
    vp.l2fd = -1;

    e->starting = 1;
    e->starting_at = now;
    (void)vp;
    /* One hostapd per phy: this row is a bss= section of it, so the start
     * rebuilds the phy config with every journaled VAP. */
    pid = vap_phy_apply(e->port >> 8, c);
    /* Per-VAP mode starts one daemon per BSS and returns the leader's pid;
     * never journal the leader as this row's pid.  The exact per-ifname pid
     * is available from the pid file /proc scan after apply. */
    {
        pid_t rp = vap_phy_pid_for_ifname(e->ifname);
        if (rp > 0) pid = (int)rp;
    }
    e->starting = 0;
    if (pid > 0) {
        e->pid = pid;
        e->fail_count = 0;
        e->retry_at = 0;
        e->start_given_up = 0;
        printf("own: %s: hostapd restored pid=%d\n", e->ifname, pid);
    } else {
        int shift = e->fail_count < 5 ? e->fail_count : 5;
        e->fail_count++;
        if (e->fail_count >= OWN_START_TRIES) {
            e->retry_at = 0;
            e->start_given_up = 1;
            printf("own: %s: hostapd start failed %d/%d, giving up "
                   "(reported; a new 0x6016 resets the budget)\n",
                   e->ifname, e->fail_count, OWN_START_TRIES);
        } else {
            e->retry_at = now + (uint64_t)(2000u << shift);
            printf("own: %s: hostapd start failed %d/%d, retry in %ums\n",
                   e->ifname, e->fail_count, OWN_START_TRIES, 2000u << shift);
        }
    }
    fflush(stdout);
    g_own_dirty = 1;
}

/* netifd is the authority: mark, adopt or detach rows it now reports. */
static void own_sync_netifd(void)
{
    char section[OWN_SECTION_MAX];

    if (g_own_probe_state != OWN_PROBE_OK)
        return;

    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *e = &g_own[i];
        int in;
        if (!e->used || !e->ifname[0])
            continue;
        in = own_nd_has(e->ifname, section, sizeof(section));
        if (in) {
            if (e->retiring) {
                own_free(e);
                continue;
            }
            if (e->owner == OWN_CAPAGENT || e->owner == OWN_PENDING)
                own_detach(e, "netifd now owns this name");
            e->owner = OWN_NETIFD;
            e->pid = 0;
            e->created = 0;
            e->ifindex = read_sysfs_int(e->ifname, "ifindex");
            if (section[0])
                snprintf(e->section, sizeof(e->section), "%s", section);
            g_own_dirty = 1;
        } else if (e->owner == OWN_NETIFD) {
            e->ifindex = read_sysfs_int(e->ifname, "ifindex");
            if (e->ifindex <= 0) {
                printf("own: netifd released %s\n", e->ifname);
                own_free(e);
            }
        }
    }
    for (int i = 0; i < g_own_nd.n; i++) {
        const struct nd_iface *ni = &g_own_nd.iface[i];
        struct own_entry *e = own_by_name(ni->ifname);
        if (!e)
            e = own_alloc(0xffff, ni->ifname);
        if (!e)
            continue;
        if (e->owner != OWN_CAPAGENT) {
            e->owner = OWN_NETIFD;
            e->created = 0;
            e->pid = 0;
            e->ifindex = read_sysfs_int(ni->ifname, "ifindex");
            snprintf(e->section, sizeof(e->section), "%s", ni->section);
            g_own_dirty = 1;
        }
    }
}

/* Try to repair CAPAGENT rows; only runs with a usable netifd probe. */
/* FNV-1a over a 0x6016 body: identifies which configuration the live phy
 * hostapd carries, so a row whose body is already applied is never rebuilt. */
static uint32_t own_body_hash(const uint8_t *b, uint16_t n)
{
    uint32_t h = 2166136261u;
    for (uint16_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 16777619u;
    }
    return h ? h : 1u;
}

/* FNV-1a over only the configuration-bearing TLVs of a 0x6016 body.  The
 * manager repeats start bodies whose non-configuration bytes differ; those
 * must not restart hostapd, while a security/SSID/channel/VLAN change must. */
static uint32_t own_cfg_hash(const uint8_t *b, uint16_t n)
{
    uint32_t h = 2166136261u;
    uint16_t i = 0;
    while (i + 4 <= n) {
        uint16_t t = (uint16_t)((b[i] << 8) | b[i + 1]);
        uint16_t l = (uint16_t)((b[i + 2] << 8) | b[i + 3]);
        if (i + 4 + l > n) break;
        if (t == 0x03 || t == 0x04 || t == 0x09 || t == 0x0a ||
            t == 0x7d || t == 0x24) {
            h ^= t; h *= 16777619u;
            h ^= l; h *= 16777619u;
            for (uint16_t k = 0; k < l; k++) {
                h ^= b[i + 4 + k];
                h *= 16777619u;
            }
        }
        i = (uint16_t)(i + 4 + l);
    }
    return h ? h : 1u;
}

/* F45: has this row's start body ever reached a live phy hostapd config?
 * applied_len stays 0 for a row that no successful vap_phy_apply() covered
 * (typically a 0x6016 that arrived after the phy had already been rebuilt).
 * A non-zero applied_len with a different hash means the manager repeated the
 * start with new non-configuration bytes: that must NOT trigger a rebuild
 * (the old restart loop). */
static int own_row_missing(const struct own_entry *e)
{
    return e->start_len > 0 && e->applied_len == 0;
}

static void own_reconcile(const struct cfg *c)
{
    own_sync_netifd();

    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *e = &g_own[i];
        int ifindex;
        if (!e->used || !e->ifname[0])
            continue;
        if (e->retiring) {
            if (e->owner == OWN_CAPAGENT && !own_forced_readonly(c))
                own_resume_retirement(e);
            continue;
        }
        if (e->owner != OWN_CAPAGENT && e->owner != OWN_PENDING) {
            if (e->owner == OWN_FOREIGN &&
                read_sysfs_int(e->ifname, "ifindex") <= 0) {
                printf("own: foreign netdev %s disappeared\n", e->ifname);
                own_free(e);
            }
            continue;
        }
        if (own_nd_has(e->ifname, NULL, 0)) {
            if (e->owner == OWN_CAPAGENT)
                own_detach(e, "name reserved by netifd");
            e->owner = OWN_NETIFD;
            e->pid = 0;
            e->ifindex = read_sysfs_int(e->ifname, "ifindex");
            continue;
        }

        ifindex = read_sysfs_int(e->ifname, "ifindex");
        /* A BSS handed over to the phy hostapd is created by hostapd, not by
         * us.  Wait for it: recreating it here deletes the netdev hostapd
         * just made, hostapd's BSS dies and the radio restarts.  That was the
         * remaining live loop. */
        if (e->handed_over && e->start_len &&
            e->applied_len == e->start_len &&
            e->applied_hash == own_body_hash(e->start, e->start_len)) {
            pid_t pp = vap_phy_pid_for_ifname(e->ifname);
            if (pp > 0) {
                e->pid = (int)pp;
                e->ifindex = ifindex > 0 ? ifindex : 0;
                if (ifindex > 0) own_mirror(e);
                continue;
            }
        }
        if (getenv("CAPAGENT_DBG_OWN") && ifindex > 0)
            printf("dbg: %s port=0x%04x pid=%d alive=%d idx=%d active=%d "
                   "start_len=%u owner=%d\n", e->ifname, e->port, e->pid,
                   e->pid ? own_pid_alive(e->pid) : -1, ifindex, e->active,
                   e->start_len, e->owner);
        if (ifindex > 0) {
            if (e->owner == OWN_PENDING) {
                int pid = own_hostapd_pid(e->ifname);
                e->owner = pid > 0 ? OWN_CAPAGENT : OWN_FOREIGN;
                e->pid = pid;
                if (!pid) {
                    printf("own: %s appeared but is not ours; leaving it\n",
                           e->ifname);
                    continue;
                }
            }
            e->ifindex = ifindex;
            if (e->pid && !own_pid_alive(e->pid))
                e->pid = 0;
            if (!e->pid)
                e->pid = own_hostapd_pid(e->ifname);
            own_mirror(e);
            /* F45: the phy-wide hostapd is alive but this row is not in its
             * config (applied_len == 0 after a manager destroy/create burst).
             * own_hostapd_pid() returns the phy pid for every ifname, so
             * "pid != 0" used to mean "this BSS is configured" and the row
             * was never rebuilt.  Rebuild the phy; the idempotency check in
             * vap_phy_apply() keeps this from churning once it is applied. */
            if (e->pid && own_row_missing(e)) {
                printf("own: %s: live hostapd pid=%d does not carry this "
                       "start (app_len=%u start=%u), rebuilding phy%d\n",
                       e->ifname, e->pid, e->applied_len, e->start_len,
                       e->port >> 8);
                fflush(stdout);
                vap_phy_apply(e->port >> 8, c);
                continue;
            }
            if (!e->pid)
                own_try_start(c, e);
            continue;
        }

        /* netdev vanished: recreate only when the manager asked for it and we
         * have its last start body.  Otherwise this is an orphan. */
        e->pid = 0;
        if (e->owner == OWN_CAPAGENT)
            own_unmirror(e);
        if (!e->active) {
            /* A create (0x500b) is followed by the start (0x6016) a moment
             * later.  Do not reap the row in that window: deleting the netdev
             * there killed the hostapd that was already up and made the whole
             * VAP churn.  Give the manager OWN_ORPHAN_GRACE_MS to send it. */
            uint64_t now = own_now_ms();
            if (e->created_at && now - e->created_at < OWN_ORPHAN_GRACE_MS) {
                ifindex = read_sysfs_int(e->ifname, "ifindex");
                if (ifindex > 0) {
                    e->ifindex = ifindex;
                    if (!e->pid)
                        e->pid = own_hostapd_pid(e->ifname);
                }
                continue;
            }
            if (e->owner == OWN_CAPAGENT || e->owner == OWN_PENDING) {
                printf("own: dropping orphan row %s (active=%d)\n",
                       e->ifname, e->active);
                own_release(e, "orphan");
            }
            continue;
        }
        if (!e->start_len) {
            printf("own: %s vanished but no 0x6016 body to rebuild it; "
                   "waiting for the manager\n", e->ifname);
            continue;
        }
        if (own_forced_readonly(c))
            continue;
        ifindex = vap_netdev_create(e->port >> 8, e->ifname, e->bssid);
        if (ifindex > 0) {
            e->owner = OWN_CAPAGENT;
            e->created = 1;
            e->ifindex = ifindex;
            own_mirror(e);
            own_try_start(c, e);
        } else if (ifindex == -2) {
            printf("own: %s reappeared while recreating; re-checking\n",
                   e->ifname);
        }
    }
}

/* While netifd is restarting we must not create or delete anything, but a
 * crashed hostapd on a netdev that still exists is safe to restart. */
static void own_reconcile_soft(const struct cfg *c)
{
    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *e = &g_own[i];
        int pid;
        if (!e->used || e->retiring || e->owner != OWN_CAPAGENT || !e->ifname[0])
            continue;
        if (read_sysfs_int(e->ifname, "ifindex") <= 0)
            continue;
        if (e->pid && own_pid_alive(e->pid))
            continue;
        pid = own_hostapd_pid(e->ifname);
        if (pid > 0) {
            e->pid = pid;
            continue;
        }
        own_try_start(c, e);
    }
}

/* ---- public entry points ---------------------------------------------- */

/* Resolve the netdev for (phy, vapid), creating it only when allowed.
 * Returns 1 with ifindex and managed filled (managed=0 means a netifd or
 * foreign netdev exists and is reported read-only), 0 when the decision must
 * be retried, -1 on a hard create error. */
static int own_claim(const struct cfg *c, int phy, int vapid,
                     const char *preferred, const uint8_t mac[6],
                     char *ifname, size_t ifname_len,
                     int *ifindex, int *managed)
{
    uint16_t port = (uint16_t)((phy << 8) | (vapid & 0xff));
    struct {
        char name[OWN_NAME_MAX];
        int safe_unknown;
    } cand[5];
    int nc = 0, state;
    struct own_entry *e;
    int fb_idx = 0, fb_owner = OWN_NONE, hard_err = 0;
    char fb_name[OWN_NAME_MAX] = "";
    char conv[OWN_NAME_MAX], alt[OWN_NAME_MAX], macname[OWN_NAME_MAX];

    (void)c;
    if (ifname && ifname_len) ifname[0] = 0;
    if (ifindex) *ifindex = 0;
    if (managed) *managed = 0;

    state = own_probe(0);
    e = own_by_port(port);
    if (e && e->retiring)
        return 0;

    /* One row per port: once the VAP is up and its hostapd is alive, keep it.
       Re-claiming with a different preferred name used to create a second
       netdev/hostapd for the same port (the live restart loop). */
    if (e && e->used && e->ifname[0]) {
        int live = read_sysfs_int(e->ifname, "ifindex");
        /* Handed over to the phy hostapd: the port already has its BSS, even
         * when the netdev is not visible yet (hostapd creates it). */
        if (live <= 0 && e->handed_over &&
            vap_phy_pid_for_ifname(e->ifname) > 0) {
            e->owner = OWN_CAPAGENT;
            if (ifname) snprintf(ifname, ifname_len, "%.*s",
                                 (int)ifname_len - 1, e->ifname);
            if (ifindex) *ifindex = 0;
            if (managed) *managed = 1;
            return 1;
        }
        if (live > 0) {
            /* The journal already chose this name for the port: reuse it
               unconditionally, so a later ubus claim or a missing hostapd
               cannot rename phyN-apM to capN-M between ticks. */
            int lpid = own_hostapd_pid(e->ifname);
            e->ifindex = live;
            if (lpid > 0) e->pid = lpid;
            e->owner = OWN_CAPAGENT;
            if (ifname) snprintf(ifname, ifname_len, "%.*s",
                                 (int)ifname_len - 1, e->ifname);
            if (ifindex) *ifindex = live;
            if (managed) *managed = 1;
            return 1;
        }
    }

    ap_ifname(conv, sizeof(conv), phy, vapid);
    snprintf(alt, sizeof(alt), "cap%d-%d", phy, vapid);

    /* Own mode: a stale AP netdev with the conventional name but no hostapd
       (left by a previous run) used to be treated as foreign, which pushed the
       master VAP to the capN-M alias.  Reclaim the name by deleting it. */
    if (wl_own() && !own_nd_has(conv, NULL, 0)) {
        int ci = read_sysfs_int(conv, "ifindex");
        if (ci > 0 && iface_is_ap(ci) && own_hostapd_pid(conv) <= 0) {
            printf("own: reclaiming stale %s (ifindex=%d)\n", conv, ci);
            fflush(stdout);
            vap_netdev_del(ci);
        }
    }

#define OWN_ADD_CAND(nm, safe)                                             \
    do {                                                                   \
        const char *nm_ = (nm);                                            \
        int dup = 0;                                                       \
        if (nm_ && own_name_ok(nm_)) {                                     \
            for (int ci_ = 0; ci_ < nc; ci_++)                             \
                if (!strcmp(cand[ci_].name, nm_)) { dup = 1; break; }      \
            if (!dup && nc < 5) {                                          \
                snprintf(cand[nc].name, OWN_NAME_MAX, "%s", nm_);          \
                cand[nc].safe_unknown = (safe);                            \
                nc++;                                                      \
            }                                                              \
        }                                                                  \
    } while (0)

    OWN_ADD_CAND(e && e->ifname[0] ? e->ifname : NULL, 1);
    OWN_ADD_CAND(preferred, 0);
    /* W33 R1: a MAC is not a name.  Only an AP/AP_VLAN netdev of this phy is
     * allowed to stand in for the VAP, picked deterministically. */
    if (!wl_own() && mac &&
        (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) &&
        ifindex_by_mac_ap(mac, phy, macname, sizeof(macname)) > 0)
        OWN_ADD_CAND(macname, 1);
    /* In own mode there is no netifd to consult, so the conventional name is
       as safe as the alias; marking it unsafe made the loop pick capN-M
       whenever the ubus probe was not ready yet. */
    OWN_ADD_CAND(conv, wl_own() ? 1 : 0);
    OWN_ADD_CAND(alt, 1);
#undef OWN_ADD_CAND

    for (int i = 0; i < nc; i++) {
        const char *nm = cand[i].name;
        int idx, pid, ours, created = 0;

        if (state != OWN_PROBE_OK && !cand[i].safe_unknown)
            continue;                      /* cannot verify netifd right now */
        /* netifd always wins a name it claims.  The claim is checked against
           its own ubus data, not against a live ifindex: netifd may create
           the BSS a moment after the probe, and taking the name here would
           collide with it. */
        if (own_nd_has(nm, NULL, 0)) {
            /* netifd always wins the name; remember its ifindex so a legacy
             * 0xd00b can report the existing BSS read-only. */
            int nidx = read_sysfs_int(nm, "ifindex");
            if (nidx > 0 && !fb_idx) {
                fb_idx = nidx;
                fb_owner = OWN_NETIFD;
                snprintf(fb_name, sizeof(fb_name), "%.*s",
                         (int)sizeof(fb_name) - 1, nm);
            }
            continue;
        }

        idx = read_sysfs_int(nm, "ifindex");
        if (idx > 0) {
            if (!iface_is_ap(idx)) {
                printf("own: %s is not an AP/AP_VLAN netdev, ignoring\n", nm);
                continue;
            }
            pid = own_hostapd_pid(nm);
            ours = pid > 0 ||
                   (e && !strcmp(e->ifname, nm) && e->owner == OWN_CAPAGENT);
            if (!ours) {
                if (!fb_idx) {
                    fb_idx = idx;
                    fb_owner = OWN_FOREIGN;
                    snprintf(fb_name, sizeof(fb_name), "%.*s",
                             (int)sizeof(fb_name) - 1, nm);
                }
                continue;
            }
            if (!e) e = own_alloc(port, nm);
            if (!e) continue;
            own_set_name(e, nm);
            e->owner = OWN_CAPAGENT;
            e->ifindex = idx;
            e->pid = pid;
            memcpy(e->bssid, mac, 6);
            if (ifname) snprintf(ifname, ifname_len, "%.*s",
                                 (int)ifname_len - 1, nm);
            if (ifindex) *ifindex = idx;
            if (managed) *managed = 1;
            g_own_dirty = 1;
            printf("own: port=0x%04x -> %s ifindex=%d (adopted)\n",
                   port, nm, idx);
            fflush(stdout);
            own_save();
            return 1;
        }

        if (own_forced_readonly(c))
            continue;                  /* forced legacy: read-only */

        idx = vap_netdev_create(phy, nm, mac);
        if (idx > 0) {
            created = 1;
        } else if (idx == -2) {
            /* Lost a race: something created the name between the check and
             * the NEW_INTERFACE.  Classify it on the next pass. */
            int nidx = read_sysfs_int(nm, "ifindex");
            if (nidx > 0) {
                pid = own_hostapd_pid(nm);
                if (pid > 0) {
                    if (!e) e = own_alloc(port, nm);
                    if (e) {
                        e->owner = OWN_CAPAGENT;
                        e->ifindex = nidx;
                        e->pid = pid;
                        memcpy(e->bssid, mac, 6);
                        own_set_name(e, nm);
                        if (ifname) snprintf(ifname, ifname_len, "%.*s",
                                 (int)ifname_len - 1, nm);
                        if (ifindex) *ifindex = nidx;
                        if (managed) *managed = 1;
                        g_own_dirty = 1;
                        own_save();
                        return 1;
                    }
                }
                if (!fb_idx) {
                    fb_idx = nidx;
                    fb_owner = own_nd_has(nm, NULL, 0) ? OWN_NETIFD
                                                      : OWN_FOREIGN;
                    snprintf(fb_name, sizeof(fb_name), "%.*s",
                             (int)sizeof(fb_name) - 1, nm);
                }
            }
            continue;
        } else {
            hard_err = 1;
            continue;
        }

        if (!e) e = own_alloc(port, nm);
        if (!e) continue;
        own_set_name(e, nm);
        e->owner = OWN_CAPAGENT;
        e->ifindex = idx;
        e->pid = 0;
        e->created = 1;
        e->created_at = own_now_ms();
        memcpy(e->bssid, mac, 6);
        if (ifname) snprintf(ifname, ifname_len, "%.*s",
                                 (int)ifname_len - 1, nm);
        if (ifindex) *ifindex = idx;
        if (managed) *managed = 1;
        g_own_dirty = 1;
        printf("own: port=0x%04x -> %s ifindex=%d (created%s)\n",
               port, nm, idx, created ? "" : "");
        fflush(stdout);
        own_save();
        return 1;
    }

    if (!e) {
        const char *pend = own_nd_has(conv, NULL, 0) ? alt : conv;
        if (fb_idx && fb_name[0])
            pend = fb_name;
        e = own_alloc(port, pend);
    }
    if (!e)
        return -1;

    if (fb_idx) {
        e->owner = fb_owner;
        e->ifindex = fb_idx;
        e->pid = 0;
        e->created = 0;
        own_set_name(e, fb_name);
        if (ifname) snprintf(ifname, ifname_len, "%s", fb_name);
        if (ifindex) *ifindex = fb_idx;
        if (managed) *managed = 0;
        g_own_dirty = 1;
        printf("own: port=0x%04x -> %s (%s), read-only\n",
               port, fb_name, own_owner_name(fb_owner));
        fflush(stdout);
        own_save();
        return 1;
    }

    e->owner = OWN_PENDING;
    e->ifindex = 0;
    e->pid = 0;
    memcpy(e->bssid, mac, 6);
    if (!e->ifname[0])
        own_set_name(e, conv);
    if (ifname) snprintf(ifname, ifname_len, "%s", e->ifname);
    if (managed) *managed = 0;
    g_own_dirty = 1;
    printf("own: port=0x%04x deferred (netifd probe %s, hard_err=%d)\n",
           port, state == OWN_PROBE_BUSY ? "busy" :
                 state == OWN_PROBE_OK ? "ok" : "unknown", hard_err);
    fflush(stdout);
    own_save();
    return hard_err && state == OWN_PROBE_OK ? -1 : 0;
}

/* Local 0x03 (SSID) reader: ownership.inc is also compiled standalone by the
 * W34 unit test, which does not pull in util.inc's find_el(). */
static int own_ssid_of(const uint8_t *b, uint16_t n, const uint8_t **s,
                       uint16_t *l)
{
    uint16_t p = 0;
    if (!b) return 0;
    while (p + 4 <= n) {
        uint16_t id = (uint16_t)((b[p] << 8) | b[p + 1]);
        uint16_t len = (uint16_t)((b[p + 2] << 8) | b[p + 3]);
        if (p + 4 + len > n) break;
        if (id == 0x03) {
            *s = b + p + 4;
            *l = len;
            return len > 0;
        }
        p = (uint16_t)(p + 4 + len);
    }
    return 0;
}

/* F45: a manager reconnect can renumber its interfaces.  The same SSID then
 * arrives on a new port (phy1-ap4..6) while the journal still carries the
 * previous generation (phy1-ap1..3).  Both would be written into the phy
 * config: duplicate SSIDs and every extra netdev burns a vif slot.  The SSID
 * identifies a VAP within one radio, so release the older twin.  The W34
 * unit test drives several VAPs from one synthetic body, so it is exempt. */
#ifndef OWN_TEST_PID_OK
static void own_drop_ssid_twins(const struct own_entry *keep, uint16_t port,
                                const uint8_t *body, uint16_t len)
{
    const uint8_t *ns = NULL;
    uint16_t nl = 0;

    if (!own_ssid_of(body, len, &ns, &nl))
        return;
    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *o = &g_own[i];
        const uint8_t *os = NULL;
        uint16_t ol = 0;

        if (o == keep || !o->used || !o->ifname[0])
            continue;
        if (o->owner != OWN_CAPAGENT || o->port == 0xffff)
            continue;
        if ((o->port >> 8) != (port >> 8) || (o->port & 0xff) == (port & 0xff))
            continue;
        if (keep && !strcmp(o->ifname, keep->ifname))
            continue;
        if (!own_ssid_of(o->start, o->start_len, &os, &ol))
            continue;
        if (ol != nl || memcmp(os, ns, nl))
            continue;
        printf("own: %s (port=0x%04x): superseded by the same SSID on "
               "port=0x%04x, releasing\n", o->ifname, o->port, port);
        fflush(stdout);
        own_release(o, "superseded by the current manager slot");
    }
}
#else
#define own_drop_ssid_twins(keep, port, body, len) ((void)0)
#endif

static void own_note_start(const struct cfg *c, int port, const uint8_t *body,
                           uint16_t len, const struct vap *vp, int ifindex,
                           int managed)
{
    struct own_entry *e = own_by_port((uint16_t)port);

    if (e && e->retiring)
        return;
    if ((port >> 8) >= 0 && (port >> 8) < MAX_RADIOS)
        g_phy_start_ms[port >> 8] = own_now_ms();
    if (!e)
        e = own_alloc((uint16_t)port, NULL);
    if (!e)
        return;
    e->active = 1;
    if (ifindex > 0)
        e->ifindex = ifindex;
    if (vp) {
        memcpy(e->bssid, vp->bssid, 6);
        e->vlan = vp->vlan;
        e->freq = vp->freq;
    }
    int same_body = body && len && len == e->start_len &&
                    len <= OWN_START_MAX && !memcmp(e->start, body, len);
    if (body && len && len <= OWN_START_MAX) {
        memcpy(e->start, body, len);
        e->start_len = len;
    } else if (len > OWN_START_MAX) {
        e->start_len = 0;          /* never restart from a stale body */
    }
    g_own_dirty = 1;

    if (!managed || !c->vap_auto || e->owner != OWN_CAPAGENT)
        return;
    if (own_forced_readonly(c))
        return;
    if (own_nd_has(e->ifname, NULL, 0)) {
        printf("own: %s appeared in netifd status, not starting\n", e->ifname);
        e->pid = 0;
        own_save();
        return;
    }
    /* A renumbered manager slot: retire the previous generation of the same
     * SSID before deciding whether the phy hostapd is up to date. */
    own_drop_ssid_twins(e, (uint16_t)port, body, len);
    if (e->pid && own_pid_alive(e->pid) && own_row_missing(e)) {
        /* The phy-wide daemon is alive but this row is not in its config
         * (the common F45 case: the manager's destroy/create burst rebuilt
         * the phy before this row's 0x6016 arrived).  Adopting the live pid
         * and "ignoring the repeat" dropped the BSS for good. */
        printf("vap: %s: live pid=%d does not carry this start, rebuilding "
               "phy%d\n", e->ifname, e->pid, (port >> 8) & 0xff);
        fflush(stdout);
        vap_phy_apply(e->port >> 8, c);
        own_save();
        return;
    }
    if (e->pid && own_pid_alive(e->pid)) {
        /* The official manager re-sends 0x6016 with a body that differs in
         * non-configuration bytes; restarting on every repeat killed the
         * daemon in a tight loop and left the BSS unusable.  Only a change in
         * the configuration-bearing TLVs (SSID/RSN/channel/VLAN/DTIM) is a
         * real profile update and must be applied: the manager marks the VAP
         * INACTIVE until the CAP does. */
        uint32_t cfg = own_cfg_hash(e->start, e->start_len);
        if (!same_body && cfg != e->applied_cfg_hash) {
            printf("vap: %s: 0x6016 changed the configuration, rebuilding "
                   "phy%d\n", e->ifname, (port >> 8) & 0xff);
            fflush(stdout);
            vap_phy_apply(e->port >> 8, c);
            own_save();
            return;
        }
        printf("vap: %s already running pid=%d, repeated 0x6016 ignored "
               "(body %s)\n", e->ifname, e->pid,
               same_body ? "identical" : "updated");
        g_own_dirty = 1;
        own_save();
        return;
    }
    /* A new start request gets a fresh bounded retry budget. */
    e->fail_count = 0;
    e->retry_at = 0;
    e->start_given_up = 0;
    own_try_start(c, e);
    own_save();
}

static int own_ifname_for_port(int port, char *out, size_t n)
{
    struct own_entry *e = own_by_port((uint16_t)port);
    if (!e || !e->ifname[0])
        return 0;
    snprintf(out, n, "%s", e->ifname);
    return 1;
}

/* Re-adopt everything that survived a manager reconnect or agent restart. */
static void own_restore_vaps(const struct cfg *c)
{
    int state;

    own_adopt_pidfiles();
    own_cleanup_stale();
    state = own_probe(1);
    if (state == OWN_PROBE_OK)
        own_sync_netifd();

    for (int i = 0; i < OWN_MAX; i++) {
        struct own_entry *e = &g_own[i];
        int ifindex;
        if (!e->used || !e->ifname[0])
            continue;
        if (e->owner != OWN_CAPAGENT)
            continue;
        if (e->retiring) {
            if (state == OWN_PROBE_OK && !own_forced_readonly(c) && !wl_legacy())
                own_resume_retirement(e);
            continue;
        }
        if (state == OWN_PROBE_OK && own_nd_has(e->ifname, NULL, 0)) {
            own_detach(e, "netifd owns the name at restore");
            e->owner = OWN_NETIFD;
            continue;
        }
        ifindex = read_sysfs_int(e->ifname, "ifindex");
        if (ifindex <= 0) {
            if (!e->active || !e->start_len || state != OWN_PROBE_OK)
                continue;              /* wait for a usable probe */
            if (own_forced_readonly(c))
                continue;
            ifindex = vap_netdev_create(e->port >> 8, e->ifname, e->bssid);
            if (ifindex <= 0)
                continue;
            e->created = 1;
            e->ifindex = ifindex;
            printf("own: recreated %s ifindex=%d after reload\n",
                   e->ifname, ifindex);
        }
        e->ifindex = ifindex;
        e->pid = own_hostapd_pid(e->ifname);
        own_mirror(e);
        if (e->port != 0xffff) {
            cap_vap_ready(e->port >> 8, e->port & 0x0f, ifindex, e->ifname,
                          e->bssid, c);
            if (e->active && !e->pid)
                own_try_start(c, e);
        }
        g_own_dirty = 1;
        printf("own: restored port=0x%04x %s ifindex=%d pid=%d\n",
               e->port, e->ifname, ifindex, e->pid);
        fflush(stdout);
    }
    own_save();
}

/* 0x600c: delete only what capagent owns. */
static void own_destroy(const struct cfg *c, int port)
{
    struct own_entry *e = own_by_port((uint16_t)port);
    char conv[OWN_NAME_MAX];

    (void)c;
    if (!e) {
        ap_ifname(conv, sizeof(conv), port >> 8, port & 0xff);
        e = own_by_name(conv);
    }
    if (!e) {
        printf("own: destroy port=0x%04x: unknown, nothing to do\n", port);
        fflush(stdout);
        return;
    }
    if (e->owner != OWN_CAPAGENT) {
        printf("own: destroy port=0x%04x %s: owned by %s, refusing\n",
               port, e->ifname, own_owner_name(e->owner));
        fflush(stdout);
        return;
    }
    printf("own: destroy port=0x%04x %s (manager request)\n", port, e->ifname);
    if ((c && c->vap_teardown == 0) || own_forced_readonly(c)) {
        /* W33 --no-vap-teardown / forced legacy: keep the netdev/hostapd,
         * drop our claim. */
        printf("own: %s kept (no-vap-teardown), forgetting the row\n",
               e->ifname);
        own_unmirror(e);
        own_free(e);
    } else {
        own_release(e, "manager destroy");
    }
    fflush(stdout);
    own_save();
}

static int own_has_entry(int port)
{
    return own_by_port((uint16_t)port) != NULL;
}

/* Watchdog helpers: never reap a name that the journal still owns (the
   reconcile loop is the only path that may restart/recreate it) or that
   netifd reports as its own. */
static int own_name_claimed(const char *ifname)
{
    return own_by_name(ifname) != NULL;
}

static int own_name_is_netifd(const char *ifname)
{
    return own_nd_has(ifname, NULL, 0);
}

static int own_created_port(int port)
{
    struct own_entry *e = own_by_port((uint16_t)port);
    return e && e->owner == OWN_CAPAGENT && e->created;
}

static int own_managed_strict(int port)
{
    struct own_entry *e = own_by_port((uint16_t)port);
    return e && e->owner == OWN_CAPAGENT;
}

static int own_count_owner(int owner)
{
    int n = 0;
    for (int i = 0; i < OWN_MAX; i++)
        if (g_own[i].used && g_own[i].owner == owner)
            n++;
    return n;
}

static int own_netifd_count(void)
{
    return g_own_nd.n;
}

static int own_managed_count(void)
{
    return own_count_owner(OWN_CAPAGENT);
}

static int own_any_managed(void)
{
    return own_managed_count() > 0;
}

/* Read-only journal+probe load for --check-wireless: no cleanup, no sync, no
 * save, no hostapd/netdev action. */
static void own_inspect(struct cfg *c)
{
    if (c->vap_state && *c->vap_state)
        g_own_path = c->vap_state;
    else if (access(OWN_RUN_DIR, W_OK) == 0)
        g_own_path = OWN_DEFAULT_STATE;
    else
        g_own_path = OWN_FALLBACK_STATE;
    own_load();
    own_probe(1);
}

/* Session-start policy refresh: probe netifd, reconcile its rows into the
 * table, and persist.  Called from wl_classify() before every session. */
static void own_policy_refresh(void)
{
    own_probe(1);
    if (g_own_probe_state == OWN_PROBE_OK)
        own_sync_netifd();
    own_save();
}

static void own_service(const struct cfg *c)
{
    int state;

    /* Read-only contract: when netifd (or any other owner) owns the BSSes we
     * must not reconcile, restart or create anything, even for journal rows
     * left behind by an earlier manager-only session. */
    if (wl_legacy())
        return;

    state = own_probe(0);

    if (state == OWN_PROBE_OK)
        own_reconcile(c);
    else
        own_reconcile_soft(c);
    own_save();
}

static void own_init(struct cfg *c)
{
    if (c->vap_state && *c->vap_state) {
        g_own_path = c->vap_state;
    } else if (access(OWN_RUN_DIR, W_OK) == 0) {
        g_own_path = OWN_DEFAULT_STATE;
    } else {
        g_own_path = OWN_FALLBACK_STATE;
    }

    own_load();
    own_adopt_pidfiles();
    own_cleanup_stale();
    int netifd_known = own_probe(1) == OWN_PROBE_OK;
    if (netifd_known)
        own_sync_netifd();
    /* Unknown netifd ownership proves nothing: fail closed. */
    own_verify_applied_replay(netifd_known);
    own_save();

    int n = 0;
    for (int i = 0; i < OWN_MAX; i++)
        if (g_own[i].used)
            n++;
    printf("own: ready state=%s entries=%d netifd=%s(%d)\n",
           g_own_path, n,
           g_own_probe_state == OWN_PROBE_OK ? "ok" :
           g_own_probe_state == OWN_PROBE_BUSY ? "busy" : "unknown",
           g_own_nd.n);
    fflush(stdout);
}
