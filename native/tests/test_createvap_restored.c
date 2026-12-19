/* CREATEVAP for a BSS the journal restored before the manager's first create.
 *
 * After an agent restart or crash adoption, own_mirror() rebuilds the VAP
 * registry (g_vap) from the ownership journal, but the session allocation map
 * (g_vmap) starts empty.  The manager's first CREATEVAP for such a BSS must
 * rebind it in place: no vap_destroy(), no relay or ownership change, and a
 * reply carrying the restored slot and ifindex.
 *
 * Built from the production translation unit; the only fixtures are the
 * sysfs reads, the TLS write and the nl80211 family lookup.  No radio, kernel
 * object, manager or AP is touched. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <sys/socket.h>
#include <mbedtls/ssl.h>
/* noinline: the length assert below is not visible to -Warray-bounds when the
 * stub is folded into an unrelated caller's smaller buffer. */
static __attribute__((noinline)) ssize_t fixture_sendto(int fd, const void *buf,
        size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen);
static FILE *fixture_fopen(const char *path, const char *mode);
static int fixture_tls_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len);
#define sendto fixture_sendto
#define fopen fixture_fopen
#define mbedtls_ssl_write fixture_tls_write
#define main capagent_unused_main
#include "../capagent.c"
#undef main
#undef sendto
#undef fopen
#undef mbedtls_ssl_write

#define NRADIO 2

static char live_if[NRADIO][32], live_index[NRADIO][16], live_address[NRADIO][24];
static unsigned char create_reply[BODY_MAX + 16];
static size_t create_reply_len;

/* Serve /sys/class/net/<if>/{ifindex,address} for the restored interfaces
 * only; every other path is absent. */
static FILE *fixture_fopen(const char *path, const char *mode)
{
    char name[128];
    assert(!strcmp(mode, "r"));
    for (int r = 0; r < NRADIO; r++) {
        snprintf(name, sizeof(name), "/sys/class/net/%s/ifindex", live_if[r]);
        if (live_if[r][0] && !strcmp(path, name))
            return fmemopen(live_index[r], strlen(live_index[r]), "r");
        snprintf(name, sizeof(name), "/sys/class/net/%s/address", live_if[r]);
        if (live_if[r][0] && !strcmp(path, name))
            return fmemopen(live_address[r], strlen(live_address[r]), "r");
    }
    errno = ENOENT;
    return NULL;
}

static int fixture_tls_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len)
{
    assert(!ssl && len <= sizeof(create_reply));
    memcpy(create_reply, buf, len);
    create_reply_len = len;
    return (int)len;
}

/* nl80211 family resolution is the only netlink request this path makes. */
static ssize_t fixture_sendto(int fd, const void *buf, size_t len, int flags,
                              const struct sockaddr *addr, socklen_t addrlen)
{
    const struct nlmsghdr *req = buf;
    assert(len >= NLMSG_HDRLEN + GENL_HDRLEN && req->nlmsg_type == GENL_ID_CTRL);
    assert(((const struct genlmsghdr *)NLMSG_DATA(req))->cmd == CTRL_CMD_GETFAMILY);
    errno = ENODEV;
    return -1;
}

static void assert_create_reply(const uint8_t mac[6], uint32_t slot, uint32_t ifindex)
{
    const uint8_t *v, *b = create_reply + 14;
    uint16_t z, n = rd16(create_reply + 12);
    assert(create_reply_len == (size_t)n + 14 && rd16(create_reply) == TYPE_CREATEVAP_RESP);
    assert(find_el(b, n, 0x08, &v, &z) && z == 6 && !memcmp(v, mac, 6));
    assert(find_el(b, n, 0x47, &v, &z) && z == 4 && rd32(v) == slot);
    assert(find_el(b, n, 0x48, &v, &z) && z == 4 && rd32(v) == ifindex);
    create_reply_len = 0;
}

static void create(const struct cfg *c, int phy, const uint8_t mac[6])
{
    const uint8_t hdr[10] = {0};
    uint8_t body[16];
    uint16_t len = (uint16_t)put_el(body, 0x08, mac, 6);
    createvap_response(NULL, hdr, phy, 0, c, body, len);
}

int main(void)
{
    const struct cfg c = { .nradios = NRADIO, .vap_teardown = 0 };
    struct own_entry foreign_netifd = { .used = 1, .owner = OWN_NETIFD,
        .port = 0xffff, .ifindex = 900, .ifname = "wlan9",
        .bssid = {2, 0, 0, 0, 9, 9} };
    struct own_entry foreign_before;
    struct vap vap_before;
    int relay[NRADIO][2];

    g_own_ubus_missing = 1;
    assert(!setenv("CAPAGENT_IW", "/bin/false", 1));

    /* A netifd-owned row that is not ours must survive everything below. */
    g_own[OWN_MAX - 1] = foreign_netifd;
    foreign_before = g_own[OWN_MAX - 1];

    /* Restored state of both radios: one active capagent BSS in slot 0, an
     * allocation map that is empty, and a live relay socket per BSS. */
    for (unsigned r = 0; r != NRADIO; r++) {
        const uint8_t mac[6] = {2, 0, 0, 0, 0, (uint8_t)(r + 1)};
        struct own_entry saved = { .used = 1, .active = 1,
            .port = (uint16_t)(r << 8), .owner = OWN_CAPAGENT, .ifindex = 700 + (int)r };
        ap_ifname(saved.ifname, sizeof(saved.ifname), (int)r, 0);
        assert(if_nametoindex(saved.ifname) == 0);   /* nothing real is touched */
        snprintf(live_if[r], sizeof(live_if[r]), "%s", saved.ifname);
        snprintf(live_index[r], sizeof(live_index[r]), "%d\n", saved.ifindex);
        snprintf(live_address[r], sizeof(live_address[r]),
                 "02:00:00:00:00:%02x\n", mac[5]);
        memcpy(saved.bssid, mac, sizeof(mac));
        assert(!g_vmap[r][0].used);
        g_own[r] = saved;
        own_mirror(&g_own[r]);
        assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, relay[r]) == 0);
        g_vap[r][0].extfd = relay[r][0];
        assert(g_vap[r][0].used && !g_vmap[r][0].used);
    }

    for (unsigned r = 0; r != NRADIO; r++) {
        const uint8_t mac[6] = {2, 0, 0, 0, 0, (uint8_t)(r + 1)};
        const struct own_entry saved = g_own[r];

        /* A different, genuinely new BSS goes to a free slot and leaves the
         * restored one alone (this also orders the new create first). */
        uint8_t other[6];
        memcpy(other, mac, sizeof(other));
        other[4] = 1;
        create(&c, (int)r, other);
        assert_create_reply(other, 1, 0);
        assert(vapid_lookup((int)r, other) == 1);
        assert(vapid_lookup((int)r, mac) == -1);
        assert(g_vap[r][0].used && g_vap[r][0].extfd == relay[r][0]);
        assert(fcntl(relay[r][0], F_GETFD) >= 0);
        assert(!memcmp(&g_own[r], &saved, sizeof(saved)));

        /* The restored BSS is rebound in place, and a repeat is idempotent. */
        vap_before = g_vap[r][0];
        for (int attempt = 0; attempt < 2; attempt++) {
            create(&c, (int)r, mac);
            assert_create_reply(mac, 0, (uint32_t)saved.ifindex);
            assert(vapid_lookup((int)r, mac) == 0);
            assert(g_own[r].used && g_own[r].active && g_own[r].owner == OWN_CAPAGENT);
            assert(g_own[r].ifindex == saved.ifindex);
            assert(g_vap[r][0].used && g_vap[r][0].extfd == relay[r][0]);
            assert(g_vap[r][0].ifindex == vap_before.ifindex);
            assert(!memcmp(g_vap[r][0].bssid, vap_before.bssid, 6));
            assert(fcntl(relay[r][0], F_GETFD) >= 0);
            assert(vapid_lookup((int)r, other) == 1);
        }
    }

    /* A registry row that names this MAC but whose slot is allocated to a
     * different identity is never rebound over that allocation: the live
     * allocation, its relay and its ownership row stay as they are and the
     * create takes a free slot. */
    {
        const uint8_t mac0[6] = {2, 0, 0, 0, 0, 1}, drift[6] = {2, 0, 0, 0, 0, 0x77};
        const struct own_entry own0 = g_own[0];
        uint8_t keep[6];
        memcpy(keep, g_vap[0][0].bssid, 6);
        memcpy(g_vap[0][0].bssid, drift, 6);
        create(&c, 0, drift);
        assert_create_reply(drift, 2, 0);
        assert(vapid_lookup(0, mac0) == 0 && vapid_lookup(0, drift) == 2);
        assert(g_vap[0][0].used && g_vap[0][0].extfd == relay[0][0]);
        assert(fcntl(relay[0][0], F_GETFD) >= 0);
        assert(!memcmp(&g_own[0], &own0, sizeof(own0)));
        memcpy(g_vap[0][0].bssid, keep, 6);
    }

    /* Unrelated ownership is untouched. */
    assert(!memcmp(&g_own[OWN_MAX - 1], &foreign_before, sizeof(foreign_before)));
    for (unsigned r = 0; r != NRADIO; r++) {
        close(relay[r][0]);
        close(relay[r][1]);
        g_vap[r][0].extfd = -1;
    }
    puts("CREATEVAP for restored BSS (empty session map): PASS");
    return 0;
}
