#define _POSIX_C_SOURCE 200809L
#include "advanced.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

/* Native dual-stack CIDR blacklist. IPv4 addresses are stored as 4-byte values;
   IPv6 addresses retain all 128 bits. Matching is prefix-bit exact. */
typedef struct {
    uint8_t addr[16], family, bits;
} BLNet;
static BLNet blnets[4096];
static size_t blcount;
static pthread_mutex_t blmu = PTHREAD_MUTEX_INITIALIZER;
void arids_bl_reset(void) {
    pthread_mutex_lock(&blmu);
    blcount = 0;
    pthread_mutex_unlock(&blmu);
}
size_t arids_bl_count(void) {
    pthread_mutex_lock(&blmu);
    size_t n = blcount;
    pthread_mutex_unlock(&blmu);
    return n;
}
int arids_bl_add(const char *input) {
    if (!input || !*input || strlen(input) >= INET6_ADDRSTRLEN + 5)
        return 0;
    char tmp[INET6_ADDRSTRLEN + 5];
    snprintf(tmp, sizeof tmp, "%s", input);
    char *slash = strchr(tmp, '/');
    long bits = -1;
    if (slash) {
        *slash++ = 0;
        if (!*slash)
            return 0;
        char *end = NULL;
        errno = 0;
        bits = strtol(slash, &end, 10);
        if (errno || !end || *end)
            return 0;
    }
    uint8_t addr[16] = {0};
    int fam = 0, max = 0;
    if (inet_pton(AF_INET, tmp, addr + 12) == 1) {
        fam = 4;
        max = 32;
    } else if (inet_pton(AF_INET6, tmp, addr) == 1) {
        fam = 6;
        max = 128;
    } else
        return 0;
    if (bits < 0)
        bits = max;
    if (bits > max)
        return 0;
    if (fam == 4) {
        uint32_t v;
        memcpy(&v, addr + 12, 4);
        v = ntohl(v);
        uint32_t mask = bits ? 0xffffffffu << (32 - (unsigned)bits) : 0;
        v &= mask;
        v = htonl(v);
        memcpy(addr + 12, &v, 4);
    } else {
        for (int i = 0; i < 16; i++) {
            int rem = (int)bits - i * 8;
            if (rem >= 8)
                continue;
            if (rem <= 0)
                addr[i] = 0;
            else
                addr[i] &= (uint8_t)(0xffu << (8 - rem));
        }
    }
    pthread_mutex_lock(&blmu);
    for (size_t i = 0; i < blcount; i++)
        if (blnets[i].family == fam && blnets[i].bits == (uint8_t)bits && !memcmp(blnets[i].addr, addr, 16)) {
            pthread_mutex_unlock(&blmu);
            return 1;
        }
    if (blcount >= 4096) {
        pthread_mutex_unlock(&blmu);
        return 0;
    }
    BLNet *e = &blnets[blcount++];
    memcpy(e->addr, addr, 16);
    e->family = (uint8_t)fam;
    e->bits = (uint8_t)bits;
    pthread_mutex_unlock(&blmu);
    return 1;
}
int arids_bl_match(const uint8_t addr[16], int family) {
    if (!addr || (family != 4 && family != 6))
        return 0;
    pthread_mutex_lock(&blmu);
    int hit = 0;
    for (size_t i = 0; i < blcount && !hit; i++) {
        BLNet *e = &blnets[i];
        if (e->family != family)
            continue;
        unsigned bits = e->bits;
        size_t n = bits / 8;
        unsigned rem = bits % 8;
        size_t base = family == 4 ? 12 : 0;
        if (n && memcmp(addr + base, e->addr + base, n))
            continue;
        if (rem && ((addr[base + n] ^ (e->addr[base + n])) & (uint8_t)(0xffu << (8 - rem))))
            continue;
        hit = 1;
    }
    pthread_mutex_unlock(&blmu);
    return hit;
}

static int copy_token(char *out, size_t cap, const uint8_t *p, size_t n) {
    if (!cap || !p)
        return 0;
    size_t z = n < cap - 1 ? n : cap - 1;
    for (size_t i = 0; i < z; i++) {
        unsigned char c = p[i];
        out[i] = (c >= 32 && c < 127) ? (char)c : '?';
    }
    out[z] = 0;
    return z > 0;
}
int arids_appmeta_extract(uint8_t proto, uint16_t sport, uint16_t dport, const uint8_t *p, size_t n, AridsMeta *m) {
    if (!p || !m || !n)
        return 0;
    memset(m, 0, sizeof *m);
    if (proto == 17 && (sport == 53 || dport == 53) && n >= 17) {
        /* Parse one complete, uncompressed question only. Do not mistake a
           response, an empty-question message, or a truncated name for a query. */
        if ((p[2] & 0x80) || (((size_t)p[4] << 8) | p[5]) != 1)
            return 0;
        size_t i = 12, o = 0, wire_name_len = 0;
        int terminated = 0;
        while (i < n) {
            unsigned l = p[i++];
            if (!l) {
                terminated = 1;
                break;
            }
            if ((l & 0xc0) || l > 63 || l > n - i)
                return 0; /* compression/reserved label forms are not decoded */
            if (wire_name_len && wire_name_len + 1 + l > 253)
                return 0;
            if (o) {
                if (o >= sizeof m->dns_name - 1)
                    return 0;
                m->dns_name[o++] = '.';
            }
            if (l > sizeof m->dns_name - 1 - o)
                return 0;
            for (unsigned k = 0; k < l; k++) {
                unsigned char c = p[i++];
                m->dns_name[o++] = (c >= 33 && c <= 126) ? (char)c : '?';
            }
            wire_name_len += (wire_name_len ? 1 : 0) + l;
        }
        if (!terminated || !o || i + 4 > n)
            return 0; /* QTYPE and QCLASS must both be present */
        snprintf(m->protocol, sizeof m->protocol, "DNS");
        m->dns_name[o] = 0;
        return 1;
    }
    if (proto == 6 &&
        (dport == 80 || dport == 8080 || dport == 8000 || dport == 8888 || sport == 80 || sport == 8080) && n >= 8) {
        size_t e = 0;
        while (e < n && p[e] != '\n' && e < 1024)
            e++;
        if (e >= n || e < 5)
            return 0;
        size_t sp = 0;
        while (sp < e && p[sp] != ' ')
            sp++;
        if (!sp || sp >= sizeof m->method)
            return 0;
        copy_token(m->method, sizeof m->method, p, sp);
        size_t ps = sp + 1, pe = ps;
        while (pe < e && p[pe] != ' ')
            pe++;
        copy_token(m->path, sizeof m->path, p + ps, pe - ps);
        for (size_t i = e + 1; i + 5 < n; i++) {
            if ((i == 0 || p[i - 1] == '\n') && (p[i] == 'H' || p[i] == 'h') && (p[i + 1] == 'o' || p[i + 1] == 'O') &&
                (p[i + 2] == 's' || p[i + 2] == 'S') && (p[i + 3] == 't' || p[i + 3] == 'T') && p[i + 4] == ':') {
                size_t v = i + 5;
                while (v < n && (p[v] == ' ' || p[v] == '\t'))
                    v++;
                size_t z = v;
                while (z < n && p[z] != '\r' && p[z] != '\n')
                    z++;
                copy_token(m->host, sizeof m->host, p + v, z - v);
                break;
            }
        }
        snprintf(m->protocol, sizeof m->protocol, "HTTP");
        return 1;
    }
    if (proto == 6 && (dport == 443 || sport == 443) && n >= 9 && p[0] == 22 && p[5] == 1) {
        size_t end = 5 + (((size_t)p[3] << 8) | p[4]);
        if (end > n)
            end = n;
        size_t i = 9;
        if (i + 34 > end)
            return 0;
        i += 34;
        if (i + 1 > end)
            return 0;
        size_t sid = p[i++];
        if (sid > end - i)
            return 0;
        i += sid;
        if (i + 2 > end)
            return 0;
        size_t cs = ((size_t)p[i] << 8) | p[i + 1];
        i += 2;
        if (cs > end - i)
            return 0;
        i += cs;
        if (i + 1 > end)
            return 0;
        size_t cm = p[i++];
        if (cm > end - i)
            return 0;
        i += cm;
        if (i + 2 > end)
            return 0;
        size_t ex = ((size_t)p[i] << 8) | p[i + 1];
        i += 2;
        if (ex > end - i)
            return 0;
        size_t ee = i + ex;
        while (i + 4 <= ee) {
            unsigned typ = (p[i] << 8) | p[i + 1];
            size_t z = ((size_t)p[i + 2] << 8) | p[i + 3];
            i += 4;
            if (z > ee - i)
                return 0;
            if (typ == 0 && z >= 5) {
                size_t j = i;
                size_t list = ((size_t)p[j] << 8) | p[j + 1];
                j += 2;
                if (list > i + z - j)
                    return 0;
                while (j + 3 <= i + z) {
                    unsigned nt = p[j++];
                    size_t nl = ((size_t)p[j] << 8) | p[j + 1];
                    j += 2;
                    if (nl > i + z - j)
                        return 0;
                    if (nt == 0) {
                        copy_token(m->sni, sizeof m->sni, p + j, nl);
                        snprintf(m->protocol, sizeof m->protocol, "TLS");
                        return 1;
                    }
                    j += nl;
                }
            }
            i += z;
        }
        return 0;
    }
    return 0;
}

/* Aho-Corasick: bounded trie, failure links, and multi-pattern matching. */
typedef struct {
    int next[256];
    int fail;
    unsigned char output;
} ACNode;
static ACNode ac[ARIDS_AC_MAX_NODES];
static size_t ac_nodes;
static int ac_ready;
static void ac_init_node(size_t n) {
    for (int i = 0; i < 256; i++)
        ac[n].next[i] = -1;
    ac[n].fail = 0;
    ac[n].output = 0;
}
void arids_ac_reset(void) {
    ac_nodes = 1;
    ac_init_node(0);
    ac_ready = 0;
}
int arids_ac_build(const char *const *p, size_t count) {
    arids_ac_reset();
    if (count > ARIDS_AC_MAX_PATTERNS)
        return -1;
    for (size_t k = 0; k < count; k++) {
        if (!p[k] || !*p[k])
            continue;
        int s = 0;
        for (const unsigned char *q = (const unsigned char *)p[k]; *q; q++) {
            unsigned char c = *q;
            if (c >= 'A' && c <= 'Z')
                c = (unsigned char)(c + 32);
            if (ac[s].next[c] < 0) {
                if (ac_nodes >= ARIDS_AC_MAX_NODES)
                    return -1;
                ac_init_node(ac_nodes);
                ac[s].next[c] = (int)ac_nodes++;
            }
            s = ac[s].next[c];
        }
        ac[s].output = 1;
    }
    int queue[ARIDS_AC_MAX_NODES];
    size_t head = 0, tail = 0;
    for (int c = 0; c < 256; c++) {
        int s = ac[0].next[c];
        if (s < 0)
            ac[0].next[c] = 0;
        else {
            ac[s].fail = 0;
            queue[tail++] = s;
        }
    }
    while (head < tail) {
        int r = queue[head++];
        for (int c = 0; c < 256; c++) {
            int s = ac[r].next[c];
            if (s < 0)
                ac[r].next[c] = ac[ac[r].fail].next[c];
            else {
                queue[tail++] = s;
                ac[s].fail = ac[ac[r].fail].next[c];
                ac[s].output |= ac[ac[s].fail].output;
            }
        }
    }
    ac_ready = 1;
    return 0;
}
int arids_ac_match(const uint8_t *d, size_t n) {
    if (!ac_ready || !d)
        return 0;
    int s = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = d[i];
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c + 32);
        s = ac[s].next[c];
        if (ac[s].output)
            return 1;
    }
    return 0;
}


/*
 * Bounded, complete IPv4/IPv6 fragment reassembly.
 * A datagram is emitted only after offset zero, a final fragment, and every
 * byte in the interval [0, final_length) have arrived. Any overlap is rejected
 * (RFC 5722-style conservative policy); incomplete datagrams expire after 30s.
 * Resource ceilings are explicit: 64 concurrent datagrams, 65535 fragmentable
 * bytes per datagram, and at most 16 KiB of unfragmentable headers.
 */
#define IP_REASM_SLOTS 64
#define IP_REASM_MAX 65535u
#define IP_REASM_BITMAP ((IP_REASM_MAX + 7u) / 8u)
#define IP_REASM_HEADER 16384u
#define IP_REASM_FRAME (IP_REASM_HEADER + IP_REASM_MAX)
typedef struct {
    int used, have_first, have_last;
    uint8_t family, proto, src[16], dst[16];
    uint32_t id, final_len, received;
    time_t last;
    size_t prefix_len, l3off, next_header_off;
    uint8_t frag_next;
    uint8_t prefix[IP_REASM_HEADER];
    uint8_t bytes[IP_REASM_MAX];
    uint8_t present[IP_REASM_BITMAP];
} IpFragEntry;
static IpFragEntry ipfrags[IP_REASM_SLOTS];
static uint64_t ipfrag_completed, ipfrag_drops, ipfrag_evictions, ipfrag_timeouts, ipfrag_overlaps;

static uint16_t ip_checksum(const uint8_t *p, size_t n) {
    uint32_t sum = 0;
    while (n > 1) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2; n -= 2;
    }
    if (n) sum += (uint32_t)p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}
static int ip_link_offset(const uint8_t *p, size_t n, int dlt, size_t *off, uint16_t *etype) {
    *off = 0; *etype = 0;
    if (dlt == 1) { /* DLT_EN10MB */
        if (n < 14) return 0;
        *etype = (uint16_t)((p[12] << 8) | p[13]); *off = 14;
        for (int i = 0; i < 2 && (*etype == 0x8100 || *etype == 0x88a8 || *etype == 0x9100); i++) {
            if (n < *off + 4) return 0;
            *etype = (uint16_t)((p[*off + 2] << 8) | p[*off + 3]); *off += 4;
        }
        return 1;
    }
    if (dlt == 113) { /* DLT_LINUX_SLL */
        if (n < 16) return 0;
        *etype = (uint16_t)((p[14] << 8) | p[15]); *off = 16; return 1;
    }
    if (dlt == 12 || dlt == 101) { /* DLT_RAW / raw IP */
        if (!n) return 0;
        *off = 0; *etype = (p[0] >> 4) == 4 ? 0x0800 : (p[0] >> 4) == 6 ? 0x86dd : 0;
        return 1;
    }
    if (dlt == 0 || dlt == 108) { /* DLT_NULL / DLT_LOOP */
        if (n < 5) return 0;
        *off = 4; *etype = (p[4] >> 4) == 4 ? 0x0800 : (p[4] >> 4) == 6 ? 0x86dd : 0;
        return 1;
    }
    return 0;
}
static IpFragEntry *ipfrag_get(uint8_t family, const uint8_t src[16], const uint8_t dst[16],
                               uint32_t id, uint8_t proto, time_t now) {
    IpFragEntry *match = NULL, *free_slot = NULL, *oldest = NULL;
    for (unsigned i = 0; i < IP_REASM_SLOTS; i++) {
        IpFragEntry *e = &ipfrags[i];
        if (e->used && now - e->last > 30) {
            if (!free_slot) free_slot = e;
            continue;
        }
        if (e->used && e->family == family && e->id == id && e->proto == proto &&
            !memcmp(e->src, src, 16) && !memcmp(e->dst, dst, 16)) {
            match = e; break;
        }
        if (!e->used && !free_slot) free_slot = e;
        if (e->used && (!oldest || e->last < oldest->last)) oldest = e;
    }
    if (match) return match;
    IpFragEntry *e = free_slot ? free_slot : oldest;
    if (!e) return NULL;
    if (e->used) {
        if (now - e->last > 30) __atomic_add_fetch(&ipfrag_timeouts, 1, __ATOMIC_RELAXED);
        else __atomic_add_fetch(&ipfrag_evictions, 1, __ATOMIC_RELAXED);
    }
    memset(e, 0, sizeof *e);
    e->used = 1; e->family = family; e->id = id; e->proto = proto; e->last = now;
    memcpy(e->src, src, 16); memcpy(e->dst, dst, 16);
    return e;
}
static int ipfrag_add(IpFragEntry *e, uint32_t offset, const uint8_t *data, size_t len,
                      int more, time_t now) {
    if (!e || !data || !len || offset > IP_REASM_MAX || len > IP_REASM_MAX - offset ||
        (more && (len & 7u))) return 0;
    uint32_t end = offset + (uint32_t)len;
    if (!more) {
        if (e->have_last && e->final_len != end) return 0;
        e->have_last = 1; e->final_len = end;
    } else if (e->have_last && end >= e->final_len) return 0;
    for (uint32_t i = offset; i < end; i++) {
        uint8_t mask = (uint8_t)(1u << (i & 7u));
        if (e->present[i >> 3] & mask) {
            __atomic_add_fetch(&ipfrag_overlaps, 1, __ATOMIC_RELAXED);
            return 0;
        }
    }
    memcpy(e->bytes + offset, data, len);
    for (uint32_t i = offset; i < end; i++)
        e->present[i >> 3] |= (uint8_t)(1u << (i & 7u));
    e->received += (uint32_t)len; e->last = now;
    return 1;
}
static int ipfrag_complete(const IpFragEntry *e) {
    if (!e->have_first || !e->have_last || e->received != e->final_len) return 0;
    for (uint32_t i = 0; i < e->final_len; i++)
        if (!(e->present[i >> 3] & (uint8_t)(1u << (i & 7u)))) return 0;
    return 1;
}
/* Return 1 for an ordinary unfragmented frame, 0 for pending/rejected input,
   and 2 when out contains a fully reconstructed frame. */
int arids_ip_reasm_feed(const uint8_t *frame, size_t caplen, int dlt, time_t now,
                        uint8_t *out, size_t outcap, size_t *outlen) {
    size_t l3 = 0; uint16_t et = 0;
    if (!frame || !out || !outlen || !ip_link_offset(frame, caplen, dlt, &l3, &et)) return 1;
    *outlen = caplen;
    if (et == 0x0800) {
        if (caplen < l3 + 20 || (frame[l3] >> 4) != 4) return 1;
        const uint8_t *ip = frame + l3;
        size_t ihl = (size_t)(ip[0] & 15u) * 4u, total = ((size_t)ip[2] << 8) | ip[3];
        if (ihl < 20 || ihl > 60 || total < ihl || caplen < l3 + total) return 1;
        uint16_t ff = (uint16_t)((ip[6] << 8) | ip[7]);
        uint32_t off = (uint32_t)(ff & 0x1fffu) * 8u;
        int more = (ff & 0x2000u) != 0;
        if (!off && !more) return 1;
        if ((ff & 0x8000u) || ((ff & 0x4000u) && (off || more))) { __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0; }
        size_t n = total - ihl;
        if (!n || (more && (n & 7u)) || off > 65535u - ihl || n > 65535u - ihl - off) {
            __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0;
        }
        uint8_t src[16] = {0}, dst[16] = {0};
        memcpy(src + 12, ip + 12, 4); memcpy(dst + 12, ip + 16, 4);
        uint32_t id = ((uint32_t)ip[4] << 8) | ip[5];
        IpFragEntry *e = ipfrag_get(4, src, dst, id, ip[9], now);
        if (!e || !ipfrag_add(e, off, ip + ihl, n, more, now)) {
            if (e) memset(e, 0, sizeof *e);
            __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0;
        }
        if (!off) {
            if (l3 + ihl > sizeof e->prefix) { memset(e,0,sizeof *e); __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0; }
            memcpy(e->prefix, frame, l3 + ihl); e->prefix_len = l3 + ihl; e->l3off = l3; e->have_first = 1;
        }
        if (!ipfrag_complete(e)) return 0;
        size_t total_out = e->prefix_len + e->final_len;
        if (total_out > outcap || total_out - l3 > 65535u) { memset(e,0,sizeof *e); __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0; }
        memcpy(out, e->prefix, e->prefix_len); memcpy(out + e->prefix_len, e->bytes, e->final_len);
        uint8_t *h = out + l3;
        h[2] = (uint8_t)((total_out - l3) >> 8); h[3] = (uint8_t)(total_out - l3);
        h[6] &= 0x40u; h[7] = 0; h[10] = h[11] = 0;
        uint16_t sum = ip_checksum(h, (size_t)(h[0] & 15u) * 4u);
        h[10] = (uint8_t)(sum >> 8); h[11] = (uint8_t)sum;
        *outlen = total_out; memset(e, 0, sizeof *e); __atomic_add_fetch(&ipfrag_completed, 1, __ATOMIC_RELAXED); return 2;
    }
    if (et == 0x86dd) {
        if (caplen < l3 + 40 || (frame[l3] >> 4) != 6) return 1;
        const uint8_t *ip = frame + l3;
        size_t declared = 40u + ((size_t)ip[4] << 8) + ip[5];
        if (declared > caplen - l3) return 1;
        uint8_t nh = ip[6]; size_t pos = l3 + 40, end = l3 + declared, prev_nh = l3 + 6;
        for (unsigned count = 0; count < 16; count++) {
            size_t hlen = 0;
            if (nh == 44) {
                if (end - pos < 8) { __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0; }
                uint16_t field = (uint16_t)((frame[pos + 2] << 8) | frame[pos + 3]);
                uint32_t off = (uint32_t)(field & 0xfff8u);
                int more = (field & 1u) != 0;
                if (field & 0x0006u) { __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0; }
                uint32_t id = ((uint32_t)frame[pos+4] << 24) | ((uint32_t)frame[pos+5] << 16) |
                              ((uint32_t)frame[pos+6] << 8) | frame[pos+7];
                uint8_t fnh = frame[pos];
                size_t n = end - (pos + 8);
                if (!n || (more && (n & 7u))) { __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0; }
                IpFragEntry *e = ipfrag_get(6, ip + 8, ip + 24, id, fnh, now);
                if (!e || !ipfrag_add(e, off, frame + pos + 8, n, more, now)) {
                    if (e) memset(e, 0, sizeof *e);
                    __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED);
                    return 0;
                }
                if (!off) {
                    size_t prefix = pos;
                    if (prefix > sizeof e->prefix || prefix < l3 + 40) { memset(e,0,sizeof *e); __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0; }
                    memcpy(e->prefix, frame, prefix); e->prefix_len = prefix; e->l3off = l3;
                    e->next_header_off = prev_nh; e->frag_next = fnh; e->have_first = 1;
                }
                if (!ipfrag_complete(e)) return 0;
                size_t pre = e->prefix_len - (e->l3off + 40);
                size_t payload = pre + e->final_len;
                size_t total_out = e->prefix_len + e->final_len;
                if (payload > 65535u || total_out > outcap || e->next_header_off >= e->prefix_len) {
                    memset(e,0,sizeof *e); __atomic_add_fetch(&ipfrag_drops, 1, __ATOMIC_RELAXED); return 0;
                }
                memcpy(out, e->prefix, e->prefix_len); memcpy(out + e->prefix_len, e->bytes, e->final_len);
                out[e->next_header_off] = e->frag_next;
                uint8_t *h = out + l3;
                h[4] = (uint8_t)(payload >> 8); h[5] = (uint8_t)payload;
                *outlen = total_out; memset(e,0,sizeof *e); __atomic_add_fetch(&ipfrag_completed, 1, __ATOMIC_RELAXED); return 2;
            }
            if (nh == 0 || nh == 43 || nh == 60 || nh == 135) {
                if (end - pos < 2) return 1;
                hlen = ((size_t)frame[pos+1] + 1u) * 8u;
            } else if (nh == 51) {
                if (end - pos < 2) return 1;
                hlen = ((size_t)frame[pos+1] + 2u) * 4u;
            } else break;
            if (hlen < 8 || hlen > end - pos) return 1;
            prev_nh = pos; nh = frame[pos]; pos += hlen;
        }
    }
    return 1;
}
void arids_ip_reasm_stats(uint64_t *completed, uint64_t *drops, uint64_t *evictions,
                          uint64_t *timeouts, uint64_t *overlaps) {
    if (completed) *completed = __atomic_load_n(&ipfrag_completed, __ATOMIC_RELAXED);
    if (drops) *drops = __atomic_load_n(&ipfrag_drops, __ATOMIC_RELAXED);
    if (evictions) *evictions = __atomic_load_n(&ipfrag_evictions, __ATOMIC_RELAXED);
    if (timeouts) *timeouts = __atomic_load_n(&ipfrag_timeouts, __ATOMIC_RELAXED);
    if (overlaps) *overlaps = __atomic_load_n(&ipfrag_overlaps, __ATOMIC_RELAXED);
}


/* IPv6 parser with bounded extension-header traversal. */
int arids_ipv6_parse(const uint8_t *p, size_t n, uint8_t src[16], uint8_t dst[16], uint8_t *proto, size_t *off,
                     int *nonfirst, uint32_t *fragment_id, uint32_t *fragment_offset,
                     uint32_t *fragment_length, int *more_fragments, int *fragment_bad, int *fragment_present, uint8_t *fragment_proto) {
    if (!p || !src || !dst || !proto || !off || !nonfirst || !fragment_id || !fragment_offset ||
        !fragment_length || !more_fragments || !fragment_bad || !fragment_present || !fragment_proto || n < 40 || (p[0] >> 4) != 6)
        return 0;
    size_t plen = ((size_t)p[4] << 8) | p[5];
    if (plen > n - 40)
        plen = n - 40;
    memcpy(src, p + 8, 16);
    memcpy(dst, p + 24, 16);
    uint8_t nh = p[6];
    size_t pos = 40, end = 40 + plen, declared_end = 40 + (((size_t)p[4] << 8) | p[5]);
    *nonfirst = *more_fragments = *fragment_bad = *fragment_present = 0;
    *fragment_proto = 0;
    *fragment_id = *fragment_offset = *fragment_length = 0;
    int saw_fragment = 0;
    for (int count = 0; count < 8; count++) {
        size_t hlen = 0;
        if (nh == 0 || nh == 43 || nh == 60 || nh == 135) {
            if (end - pos < 2)
                return 0;
            hlen = ((size_t)p[pos + 1] + 1) * 8;
        } else if (nh == 51) {
            if (end - pos < 2)
                return 0;
            hlen = ((size_t)p[pos + 1] + 2) * 4;
        } else if (nh == 44) {
            if (saw_fragment || end - pos < 8)
                return 0;
            saw_fragment = 1;
            *fragment_present = 1;
            *fragment_proto = p[pos];
            uint16_t field = (uint16_t)((p[pos + 2] << 8) | p[pos + 3]);
            *fragment_bad = (field & 0x0006u) != 0;
            *fragment_offset = (uint32_t)(field & 0xfff8u);
            *more_fragments = (field & 1u) != 0;
            *fragment_id = ((uint32_t)p[pos + 4] << 24) | ((uint32_t)p[pos + 5] << 16) |
                           ((uint32_t)p[pos + 6] << 8) | p[pos + 7];
            *fragment_length = (uint32_t)(declared_end - (pos + 8));
            nh = p[pos];
            pos += 8;
            if (*fragment_offset) {
                *nonfirst = 1;
                break;
            }
            continue;
        } else
            break;
        if (hlen < 8 || hlen > end - pos)
            return 0;
        nh = p[pos];
        pos += hlen;
    }
    if (!*nonfirst && (nh == 0 || nh == 43 || nh == 44 || nh == 51 || nh == 60 || nh == 135))
        return 0;
    if (saw_fragment && *more_fragments && (*fragment_length == 0 || (*fragment_length & 7u)))
        *fragment_bad = 1;
    *proto = nh;
    *off = pos;
    return 1;
}

/* Collision-free IPv6 identity. Every distinct 128-bit address gets its own monotonically assigned 31-bit id
   (never reused), so an attacker cannot craft two addresses that share a host/flow slot. The table is bounded:
   when full, the oldest probed entry is evicted and a returning address simply receives a fresh id. */
#define V6_SLOTS 8192
#define V6_PROBE 32
typedef struct {
    uint8_t addr[16];
    uint32_t id;
    uint32_t stamp;
    char text[INET6_ADDRSTRLEN];
} V6Entry;
static V6Entry v6map[V6_SLOTS];
static uint32_t v6counter = 1, v6tick, v6seed;
static uint64_t v6_evictions;
static pthread_mutex_t v6mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t v6hash(const uint8_t a[16]) {
    uint32_t h = 2166136261u ^ v6seed;
    for (int i = 0; i < 16; i++) {
        h ^= a[i];
        h *= 16777619u;
    }
    h ^= h >> 15;
    return h;
}
uint32_t arids_ipv6_id(const uint8_t a[16]) {
    pthread_mutex_lock(&v6mu);
    if (!v6seed)
        v6seed = (uint32_t)time(NULL) * 2654435761u ^ (uint32_t)(uintptr_t)&v6map ^ 1u;
    uint32_t base = v6hash(a) % V6_SLOTS, id;
    V6Entry *free_slot = NULL, *oldest = NULL;
    for (int k = 0; k < V6_PROBE; k++) {
        V6Entry *e = &v6map[(base + (uint32_t)k) % V6_SLOTS];
        if (e->id && !memcmp(e->addr, a, 16)) {
            e->stamp = ++v6tick;
            id = e->id;
            pthread_mutex_unlock(&v6mu);
            return id;
        }
        if (!e->id && !free_slot)
            free_slot = e;
        if (e->id && (!oldest || e->stamp < oldest->stamp))
            oldest = e;
    }
    V6Entry *e = free_slot ? free_slot : oldest;
    if (!free_slot && e && e->id)
        v6_evictions++;
    memcpy(e->addr, a, 16);
    id = 0x80000000u | (v6counter++ & 0x7fffffffu);
    if (!(id & 0x7fffffffu))
        id = 0x80000000u | (v6counter++ & 0x7fffffffu);
    e->id = id;
    e->stamp = ++v6tick;
    if (!inet_ntop(AF_INET6, a, e->text, sizeof e->text))
        snprintf(e->text, sizeof e->text, "::");
    pthread_mutex_unlock(&v6mu);
    return id;
}
int arids_ipv6_text(uint32_t id, char *out, size_t n) {
    int found = 0;
    if (!(id & 0x80000000u))
        return 0;
    pthread_mutex_lock(&v6mu);
    for (size_t i = 0; i < V6_SLOTS; i++)
        if (v6map[i].id == id) {
            snprintf(out, n, "%s", v6map[i].text);
            found = 1;
            break;
        }
    pthread_mutex_unlock(&v6mu);
    return found;
}

/* Bounded directional TCP reassembly with a four-segment reorder queue. Gaps are
   buffered briefly; overlap/retransmit ambiguity is dropped, never guessed. */
typedef struct {
    uint32_t seq;
    uint16_t len;
    uint8_t data[1500];
    int used;
} PendingSeg;
typedef struct {
    int used;
    uint8_t src[16], dst[16];
    uint16_t sp, dp;
    uint32_t next, base, isn;
    int syn_seen;
    time_t last;
    uint8_t data[ARIDS_REASM_MAX];
    size_t len;
    PendingSeg pending[16];
} Reasm;
static Reasm rs[ARIDS_REASM_SLOTS];
static pthread_mutex_t rmu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t reasm_evictions, reasm_drops, overlap_drops, queue_overflows;
void arids_capacity_stats(AridsCapacityStats *out) {
    if (!out) return;
    pthread_mutex_lock(&rmu);
    out->reassembly_evictions = reasm_evictions;
    out->reassembly_drops = reasm_drops;
    out->overlap_drops = overlap_drops;
    out->queue_overflows = queue_overflows;
    pthread_mutex_unlock(&rmu);
    pthread_mutex_lock(&v6mu);
    out->ipv6_map_evictions = v6_evictions;
    pthread_mutex_unlock(&v6mu);
    arids_ip_reasm_stats(&out->ip_frag_completed, &out->ip_frag_drops, &out->ip_frag_evictions,
                         &out->ip_frag_timeouts, &out->ip_frag_overlaps);
}
static uint32_t khash(const uint8_t *a, const uint8_t *b, uint16_t sp, uint16_t dp) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) {
        h = (h ^ a[i]) * 16777619u;
        h = (h ^ b[i]) * 16777619u;
    }
    h = (h ^ sp) * 16777619u;
    return (h ^ dp) * 16777619u;
}
static int stream_append(Reasm *r, const uint8_t *data, size_t len) {
    if (len > ARIDS_REASM_MAX)
        return 0;
    if (len > ARIDS_REASM_MAX - r->len) {
        size_t keep = ARIDS_REASM_MAX - len;
        if (r->len > keep) {
            size_t drop = r->len - keep;
            memmove(r->data, r->data + drop, keep);
            r->len = keep;
            r->base += (uint32_t)drop;
        }
    }
    if (len > ARIDS_REASM_MAX - r->len)
        return 0;
    memcpy(r->data + r->len, data, len);
    r->len += len;
    return 1;
}
size_t arids_tcp_reasm_feed(const uint8_t src[16], const uint8_t dst[16], uint16_t sp, uint16_t dp, uint32_t seq,
                            uint8_t flags, const uint8_t *data, size_t len, time_t now, uint8_t *out, size_t cap) {
    if (!src || !dst || (!data && len) || !out || !cap)
        return 0;
    pthread_mutex_lock(&rmu);
    uint32_t hash = khash(src, dst, sp, dp) % ARIDS_REASM_SLOTS;
    Reasm *r = NULL, *free_slot = NULL, *oldest = NULL;
    for (int k = 0; k < 8; k++) {
        Reasm *x = &rs[(hash + (uint32_t)k) % ARIDS_REASM_SLOTS];
        if (x->used && x->sp == sp && x->dp == dp && !memcmp(x->src, src, 16) && !memcmp(x->dst, dst, 16)) {
            r = x;
            break;
        }
        if ((!x->used || now - x->last > 30) && !free_slot)
            free_slot = x;
        else if (x->used && now - x->last <= 30 && (!oldest || x->last < oldest->last))
            oldest = x;
    }
    if (!r) {
        r = free_slot ? free_slot : oldest;
        if (!free_slot && r && r->used)
            reasm_evictions++;
    }
    if (!r) {
        reasm_drops++;
        pthread_mutex_unlock(&rmu);
        return 0;
    }
    int syn = (flags & 0x02u) != 0;
    int rst = (flags & 0x04u) != 0;
    int fin = (flags & 0x01u) != 0;
    if (rst) {
        if (r->used && r->sp == sp && r->dp == dp && !memcmp(r->src, src, 16) && !memcmp(r->dst, dst, 16))
            memset(r, 0, sizeof *r);
        pthread_mutex_unlock(&rmu);
        return 0;
    }
    if (!r->used || now - r->last > 30 || (syn && (!r->syn_seen || r->isn != seq))) {
        memset(r, 0, sizeof *r);
        r->used = 1;
        memcpy(r->src, src, 16);
        memcpy(r->dst, dst, 16);
        r->sp = sp;
        r->dp = dp;
        r->isn = seq;
        r->syn_seen = syn;
        r->next = seq + (syn ? 1u : 0u);
        r->base = r->next;
    }
    r->last = now;
    if (!len) {
        if (fin || rst)
            memset(r, 0, sizeof *r);
        pthread_mutex_unlock(&rmu);
        return 0;
    }
    uint32_t data_seq = seq + (syn ? 1u : 0u);
    int32_t delta = (int32_t)(data_seq - r->next); /* TCP serial arithmetic, valid within 2^31 bytes. */
    if (delta < 0) {
        size_t overlap = (size_t)(-(int64_t)delta);
        if (overlap >= len) {
            int32_t rel = (int32_t)(data_seq - r->base);
            if (rel < 0 || (size_t)rel + len > r->len ||
                memcmp(r->data + (size_t)rel, data, len)) {
                overlap_drops++;
                memset(r, 0, sizeof *r);
            }
            pthread_mutex_unlock(&rmu);
            return 0;
        }
        int32_t rel = (int32_t)(data_seq - r->base);
        if (rel < 0 || (size_t)rel + overlap > r->len ||
            memcmp(r->data + (size_t)rel, data, overlap)) {
            overlap_drops++;
            memset(r, 0, sizeof *r);
            pthread_mutex_unlock(&rmu);
            return 0;
        }
        data += overlap;
        len -= overlap;
        data_seq = r->next;
        delta = 0;
    }
    if (delta > 0) {
        if (len > sizeof r->pending[0].data) {
            reasm_drops++;
            pthread_mutex_unlock(&rmu);
            return 0;
        }
        for (int k = 0; k < 16; k++) {
            PendingSeg *q = &r->pending[k];
            if (q->used && q->seq == data_seq) {
                if (q->len != len || memcmp(q->data, data, len)) {
                    overlap_drops++;
                    memset(r, 0, sizeof *r);
                }
                pthread_mutex_unlock(&rmu);
                return 0;
            }
            if (q->used) {
                int32_t qdelta = (int32_t)(data_seq - q->seq);
                if ((qdelta >= 0 && (uint32_t)qdelta < q->len) ||
                    (qdelta < 0 && (uint32_t)(-(int64_t)qdelta) < len)) {
                    overlap_drops++;
                    memset(r, 0, sizeof *r);
                    pthread_mutex_unlock(&rmu);
                    return 0;
                }
            }
        }
        for (int k = 0; k < 16; k++)
            if (!r->pending[k].used) {
                PendingSeg *q = &r->pending[k];
                q->used = 1;
                q->seq = data_seq;
                q->len = (uint16_t)len;
                memcpy(q->data, data, len);
                pthread_mutex_unlock(&rmu);
                return 0;
            }
        queue_overflows++;
        memset(r, 0, sizeof *r);
        pthread_mutex_unlock(&rmu);
        return 0;
    }
    if (!stream_append(r, data, len)) {
        reasm_drops++;
        pthread_mutex_unlock(&rmu);
        return 0;
    }
    r->next += (uint32_t)len;
    for (int pass = 0; pass < 16; pass++) {
        int found = 0;
        for (int k = 0; k < 16; k++)
            if (r->pending[k].used && r->pending[k].seq == r->next) {
                size_t z = r->pending[k].len;
                if (!stream_append(r, r->pending[k].data, z)) {
                    reasm_drops++;
                    memset(r, 0, sizeof *r);
                } else
                    r->next += (uint32_t)z;
                r->pending[k].used = 0;
                found = 1;
                break;
            }
        if (!found)
            break;
    }
    size_t emit = r->len < cap ? r->len : cap;
    if (emit)
        memcpy(out, r->data, emit);
    if (fin)
        memset(r, 0, sizeof *r);
    pthread_mutex_unlock(&rmu);
    return emit;
}
