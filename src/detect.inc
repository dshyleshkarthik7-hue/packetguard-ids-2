/* detect.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- detection ---------- */
typedef enum { K_OTHER, K_IP, K_ARP } Kind;
typedef struct {
    time_t ts;
    Kind kind;
    uint32_t len, src, dst, plen, seq;
    uint8_t proto, flags, family;
    uint16_t sport, dport;
    uint8_t srcaddr[16], dstaddr[16];
    const uint8_t *pl;
    uint8_t smac[6];
    uint8_t frag, fproto, fmf;
    uint32_t fid;
    uint32_t foff, flen;
    uint8_t frag_bad;
} Pkt;

static Host *host_get(uint32_t ip, time_t ts) {
    uint32_t i = h32(ip) % HOST_SLOTS;
    Host *cand = NULL, *oldest = NULL;
    for (int k = 0; k < 32; k++) {
        Host *h = &hosts[(i + (uint32_t)k) % HOST_SLOTS];
        if (h->used && h->ip == ip) {
            if (ts - h->first >= (time_t)G.window) {
                h->first = ts;
                h->syn = h->icmp = h->udp = h->nullc = h->xmas = h->fin = h->bad = h->brute = h->ftpfail = h->nports =
                    0;
            }
            h->last = ts;
            return h;
        }
        if (!h->used) {
            if (!cand)
                cand = h;
            break;
        }
        if (!cand && ts - h->last > 60)
            cand = h;
        if (!oldest || h->last < oldest->last)
            oldest = h;
    }
    if (!cand) {
        cand = oldest;
        S.evict++;
    }
    memset(cand, 0, sizeof *cand);
    cand->used = 1;
    cand->ip = ip;
    cand->first = cand->last = ts;
    return cand;
}
static int port_new(Host *h, uint16_t p) {
    for (unsigned i = 0; i < h->nports; i++)
        if (h->ports[i] == p)
            return 0;
    if (h->nports >= SCAN_CAP)
        return 0;
    h->ports[h->nports++] = p;
    return 1;
}
static int payload_port_ok(uint16_t d) {
    switch (d) {
    case 22:
    case 443:
    case 465:
    case 853:
    case 993:
    case 995:
        return 0;
    default:
        break;
    }
    return d < 1024 || d == 8080 || d == 8000 || d == 8888 || d == 3000 || d == 5000;
}
static void arp_check(const Pkt *p) {
    if (!p->src)
        return;
    uint32_t i = h32(p->src) % ARP_SLOTS;
    for (int k = 0; k < 16; k++) {
        ArpEnt *e = &arptab[(i + (uint32_t)k) % ARP_SLOTS];
        if (!e->used) {
            e->used = 1;
            e->ip = p->src;
            memcpy(e->mac, p->smac, 6);
            return;
        }
        if (e->ip == p->src) {
            if (memcmp(e->mac, p->smac, 6)) {
                Host *h = host_get(p->src, p->ts);
                char o[18], n[18];
                snprintf(o, sizeof o, "%02x:%02x:%02x:%02x:%02x:%02x", e->mac[0], e->mac[1], e->mac[2], e->mac[3],
                         e->mac[4], e->mac[5]);
                snprintf(n, sizeof n, "%02x:%02x:%02x:%02x:%02x:%02x", p->smac[0], p->smac[1], p->smac[2], p->smac[3],
                         p->smac[4], p->smac[5]);
                fire(h, R_ARP, p->ts, p->src, 0, "MAC changed %s -> %s", o, n);
                memcpy(e->mac, p->smac, 6);
            }
            return;
        }
    }
    S.evict++; /* bounded ARP map full: record lost visibility */
}
static void dns_check(Host *h, const Pkt *p) {
    if (!rules[R_DNS].en || p->plen < 17)
        return;
    /* Only inspect well-formed DNS queries, not responses or arbitrary UDP/53 data. */
    const uint8_t *d = p->pl;
    if ((d[2] & 0x80) || be16(d + 4) != 1)
        return;
    const uint8_t *q = d + 12;
    size_t left = p->plen - 12, total = 0, maxl = 0, nn = 0;
    char name[72];
    for (;;) {
        if (!left)
            return;
        size_t l = *q++;
        left--;
        if (l == 0)
            break;
        if ((l & 0xc0) || l > 63 || l > left)
            return; /* compression/reserved label forms */
        if (total)
            total++;
        if (total + l > 253)
            return;
        total += l;
        if (l > maxl)
            maxl = l;
        for (size_t i = 0; i < l && nn < sizeof name - 2; i++) {
            unsigned char c = q[i];
            name[nn++] = (isalnum(c) || c == '-' || c == '_') ? (char)c : '?';
        }
        if (nn < sizeof name - 2)
            name[nn++] = '.';
        q += l;
        left -= l;
    }
    if (left < 4)
        return; /* QTYPE + QCLASS must be present */
    name[nn] = 0;
    if (total >= rules[R_DNS].th)
        fire(h, R_DNS, p->ts, p->src, p->dst, "Query name %zu chars (label %zu): %.48s", total, maxl, name);
}
static struct {
    uint32_t ip;
    unsigned n;
    time_t first, alerted;
} dsyn[1024];
static void dsyn_check(const Pkt *p) {
    uint32_t i = h32(p->dst) % 1024;
    if (dsyn[i].ip != p->dst) {
        if (dsyn[i].ip && p->ts - dsyn[i].first < (time_t)G.window) S.evict++;
        dsyn[i].ip = p->dst;
        dsyn[i].n = 0;
        dsyn[i].first = p->ts;
        dsyn[i].alerted = 0;
    }
    if (p->ts - dsyn[i].first >= (time_t)G.window) {
        dsyn[i].first = p->ts;
        dsyn[i].n = 0;
    }
    if (++dsyn[i].n >= rules[R_DSYN].th && (!dsyn[i].alerted || p->ts - dsyn[i].alerted >= (time_t)G.cooldown) &&
        fire(NULL, R_DSYN, p->ts, 0, p->dst, "%u SYNs to one destination in %us", dsyn[i].n, G.window)) {
        dsyn[i].alerted = p->ts;
        dsyn[i].n = 0;
    }
}
/* Dual-stack fragment anomaly tracking (tiny / overlapping / malformed fragments are classic IDS evasion). */
#define FRAG_SLOTS 256
#define FRAG_IVS 8
typedef struct {
    uint8_t src[16], dst[16];
    uint32_t id;
    uint8_t proto, used, n, family;
    time_t first;
    uint32_t s[FRAG_IVS], e[FRAG_IVS];
} FragEnt;
static FragEnt frg[FRAG_SLOTS];
static void frag_check(Host *h, const Pkt *p) {
    if (!p->frag)
        return;
    uint32_t hash = 2166136261u ^ p->fid ^ p->fproto ^ (uint32_t)p->family;
    for (unsigned j = 0; j < 16; j++) {
        hash = (hash ^ p->srcaddr[j]) * 16777619u;
        hash = (hash ^ p->dstaddr[j]) * 16777619u;
    }
    uint32_t i = h32(hash) % FRAG_SLOTS;
    FragEnt *e = NULL, *oldest = NULL;
    for (unsigned k = 0; k < 8; k++) {
        FragEnt *x = &frg[(i + k) % FRAG_SLOTS];
        if (x->used && !memcmp(x->src, p->srcaddr, 16) && !memcmp(x->dst, p->dstaddr, 16) && x->id == p->fid &&
            x->proto == p->fproto && x->family == p->family && p->ts - x->first <= 30) {
            e = x;
            break;
        }
        if (!x->used || p->ts - x->first > 30) {
            if (!e) e = x;
            continue;
        }
        if (!oldest || x->first < oldest->first) oldest = x;
    }
    if (!e) {
        e = oldest;
        if (e) S.evict++;
    }
    if (!e) { S.evict++; return; }
    if (!e->used || memcmp(e->src, p->srcaddr, 16) || memcmp(e->dst, p->dstaddr, 16) || e->id != p->fid ||
        e->proto != p->fproto || e->family != p->family || p->ts - e->first > 30) {
        memset(e, 0, sizeof *e);
        e->used = 1;
        memcpy(e->src, p->srcaddr, 16);
        memcpy(e->dst, p->dstaddr, 16);
        e->id = p->fid;
        e->proto = p->fproto;
        e->family = p->family;
        e->first = p->ts;
    }
    uint32_t start = p->foff, end = p->foff + p->flen;
    if (p->frag_bad || (p->fmf && (!p->flen || (p->flen & 7u)))) {
        fire(h, R_FRAG, p->ts, p->src, p->dst, "Malformed IPv%u fragment (id %u, offset %u, length %u)",
             p->family, p->fid, p->foff, p->flen);
        return;
    }
    if (end < start || end > (p->family == 4 ? 65535u : 65535u)) {
        fire(h, R_FRAG, p->ts, p->src, p->dst, "Fragment reassembles past 65535 bytes (id %u)", p->fid);
        return;
    }
    if (p->foff == 0 && p->fmf && ((p->fproto == 6 && p->flen < 20) || (p->fproto == 17 && p->flen < 8))) {
        fire(h, R_FRAG, p->ts, p->src, p->dst, "Tiny first fragment (%u bytes, proto %u, id %u)", p->flen, p->fproto,
             p->fid);
        return;
    }
    for (unsigned k = 0; k < e->n; k++) {
        if (start == e->s[k] && end == e->e[k])
            return; /* identical retransmission */
        if (start < e->e[k] && end > e->s[k]) {
            fire(h, R_FRAG, p->ts, p->src, p->dst, "Overlapping IPv%u fragments (id %u, bytes %u-%u vs %u-%u)", p->family, p->fid, start,
                 end, e->s[k], e->e[k]);
            return;
        }
    }
    if (e->n < FRAG_IVS) {
        e->s[e->n] = start;
        e->e[e->n] = end;
        e->n++;
    } else {
        S.evict++; /* interval capacity exhausted: report lost fragment visibility */
    }
}
static void analyze(const Pkt *p) {
    if (p->kind == K_ARP) {
        arp_check(p);
        return;
    }
    Host *h = host_get(p->src, p->ts);
    if (!h)
        return;
    frag_check(h, p);
    if (rules[R_BLACK].en && arids_bl_count()) {
        if (arids_bl_match(p->srcaddr, p->family))
            fire(h, R_BLACK, p->ts, p->src, p->dst, "Traffic from blacklisted source");
        else if (arids_bl_match(p->dstaddr, p->family))
            fire(h, R_BLACK, p->ts, p->src, p->dst, "Contact with blacklisted destination");
    }
    if (p->src == p->dst)
        fire(h, R_LAND, p->ts, p->src, p->dst, "Source equals destination (proto %u)", p->proto);
    if (p->proto == 6) {
        uint8_t f = p->flags & 0x3f;
        int syn = (f & 2) && !(f & 0x10);
        if (syn) {
            dsyn_check(p);
            if (++h->syn >= rules[R_SYN].th &&
                fire(h, R_SYN, p->ts, p->src, p->dst, "%u SYN packets in %us", h->syn, G.window))
                h->syn = 0;
            if (port_new(h, p->dport) && h->nports >= rules[R_SCAN].th &&
                fire(h, R_SCAN, p->ts, p->src, p->dst, "Scanned %u distinct ports in %us", h->nports, G.window))
                h->nports = 0;
            switch (p->dport) {
            case 21:
            case 22:
            case 23:
            case 3389:
            case 5900:
                if (++h->brute >= rules[R_BRUTE].th &&
                    fire(h, R_BRUTE, p->ts, p->src, p->dst, "%u connection attempts (last port %u)", h->brute,
                         p->dport))
                    h->brute = 0;
                break;
            default:
                break;
            }
            if (p->dport == 21 || p->dport == 23 || p->dport == 445)
                fire(h, R_CLEAR, p->ts, p->src, p->dst, "%s connection to port %u",
                     p->dport == 21   ? "FTP"
                     : p->dport == 23 ? "Telnet"
                                      : "SMB",
                     p->dport);
        }
        if (f == 0 && ++h->nullc >= rules[R_NULL].th &&
            fire(h, R_NULL, p->ts, p->src, p->dst, "NULL flags x%u to port %u", h->nullc, p->dport))
            h->nullc = 0;
        if ((f & 0x29) == 0x29 && ++h->xmas >= rules[R_XMAS].th &&
            fire(h, R_XMAS, p->ts, p->src, p->dst, "XMAS flags x%u to port %u", h->xmas, p->dport))
            h->xmas = 0;
        if (f == 0x01 && ++h->fin >= rules[R_FIN].th &&
            fire(h, R_FIN, p->ts, p->src, p->dst, "Bare FIN x%u to port %u", h->fin, p->dport))
            h->fin = 0;
        if (((f & 3) == 3 || (f & 6) == 6 || (f & 5) == 5) && ++h->bad >= rules[R_BAD].th &&
            fire(h, R_BAD, p->ts, p->src, p->dst, "Illegal flag combination 0x%02x to port %u", f, p->dport))
            h->bad = 0;
    } else if (p->proto == 17) {
        if (++h->udp >= rules[R_UDP].th &&
            fire(h, R_UDP, p->ts, p->src, p->dst, "%u UDP packets in %us", h->udp, G.window))
            h->udp = 0;
        if (p->dport == 53)
            dns_check(h, p);
    } else if (p->proto == 1 || p->proto == 58) {
        if (++h->icmp >= rules[R_ICMP].th &&
            fire(h, R_ICMP, p->ts, p->src, p->dst, "%u ICMP packets in %us", h->icmp, G.window))
            h->icmp = 0;
    }
    /* FTP is cleartext, so a 530 reply is an observed login rejection (counted against the client) */
    if (p->proto == 6 && p->sport == 21 && p->plen >= 4 && !memcmp(p->pl, "530 ", 4)) {
        Host *c = host_get(p->dst, p->ts);
        if (++c->ftpfail >= 5 &&
            fire(c, R_BRUTE, p->ts, p->dst, p->src, "%u rejected FTP logins (530 replies)", c->ftpfail))
            c->ftpfail = 0;
    }
    if (p->plen && (p->proto == 6 || p->proto == 17)) {
        const uint8_t *meta_payload = p->pl;
        size_t meta_len = p->plen;
        AridsMeta meta;
        if (meta_len && arids_appmeta_extract(p->proto, p->sport, p->dport, meta_payload, meta_len, &meta)) {
            char sm[INET6_ADDRSTRLEN], dm[INET6_ADDRSTRLEN], line[900];
            ip2s(p->src, sm);
            ip2s(p->dst, dm);
            if (!strcmp(meta.protocol, "DNS"))
                snprintf(line, sizeof line, "[META] DNS %s -> %s query=%s", sm, dm, meta.dns_name);
            else if (!strcmp(meta.protocol, "HTTP"))
                snprintf(line, sizeof line, "[META] HTTP %s -> %s %s %s host=%s", sm, dm, meta.method, meta.path,
                         meta.host);
            else
                snprintf(line, sizeof line, "[META] TLS %s -> %s SNI=%s", sm, dm, meta.sni);
            logw(line);
        }
    }
    if (rules[R_PAY].en && p->plen && (p->proto == 6 || p->proto == 17) && payload_port_ok(p->dport)) {
        uint8_t assembled[ARIDS_REASM_MAX];
        const uint8_t *scan = p->pl;
        size_t n = p->plen;
        if (p->proto == 6) {
            n = arids_tcp_reasm_feed(p->srcaddr, p->dstaddr, p->sport, p->dport, p->seq, p->flags, p->pl, p->plen,
                                     p->ts, assembled, sizeof assembled);
            scan = assembled;
        }
        if (n && arids_ac_match(scan, n))
            fire(h, R_PAY, p->ts, p->src, p->dst, "Matched configured signature on port %u (%zu inspected bytes)",
                 p->dport, n);
    }
}
static void flow_touch(const Pkt *p) {
    uint32_t a = p->src, b = p->dst;
    uint16_t pa = p->sport, pb = p->dport;
    if (a > b || (a == b && pa > pb)) {
        uint32_t t = a;
        a = b;
        b = t;
        uint16_t u = pa;
        pa = pb;
        pb = u;
    }
    uint32_t i = h32(a ^ h32(b) ^ ((uint32_t)pa << 16 | pb) ^ p->proto) % FLOW_SLOTS;
    Flow *cand = NULL, *old = NULL;
    for (int k = 0; k < 16; k++) {
        Flow *f = &flows[(i + (uint32_t)k) % FLOW_SLOTS];
        if (f->used && f->a == a && f->b == b && f->pa == pa && f->pb == pb && f->proto == p->proto) {
            f->pkts++;
            f->bytes += p->len;
            f->last = p->ts;
            return;
        }
        if (!cand && (!f->used || p->ts - f->last > FLOW_TTL))
            cand = f;
        if (!old || f->last < old->last)
            old = f;
    }
    if (!cand) {
        cand = old;
        if (cand) S.evict++;
    }
    if (!cand) { S.evict++; return; }
    memset(cand, 0, sizeof *cand);
    cand->used = 1;
    cand->a = a;
    cand->b = b;
    cand->pa = pa;
    cand->pb = pb;
    cand->proto = p->proto;
    cand->pkts = 1;
    cand->bytes = p->len;
    cand->first = cand->last = p->ts;
    S.flows_total++;
}
static void ingest(const Pkt *p) {
    pthread_mutex_lock(&mu);
    tick(time(NULL));
    Sec *s = &series[cur_sec % SERIES_LEN];
    s->pkts++;
    s->bytes += p->len;
    S.pkts++;
    S.bytes += p->len;
    last_pkt_ts = p->ts;
    if (p->kind == K_ARP) {
        S.arp++;
        analyze(p);
    } else if (p->kind == K_IP) {
        if (p->proto == 6) {
            tcp_ports[p->dport]++;
            if (p->dport == 53 || p->sport == 53)
                S.dns++;
            else if (p->dport == 80 || p->dport == 8080 || p->dport == 8000 || p->dport == 8888 || p->sport == 80)
                S.http++;
            else if (p->dport == 443 || p->sport == 443)
                S.https++;
            else
                S.tcp++;
        } else if (p->proto == 17) {
            udp_ports[p->dport]++;
            if (p->dport == 53 || p->sport == 53)
                S.dns++;
            else
                S.udp++;
        } else if (p->proto == 1 || p->proto == 58)
            S.icmp++;
        else
            S.other++;
        flow_touch(p);
        analyze(p);
    } else
        S.other++;
    pthread_mutex_unlock(&mu);
}
