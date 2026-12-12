/* api.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- JSON API ---------- */
static const char *svc(unsigned p) {
    switch (p) {
    case 21:
        return "FTP";
    case 22:
        return "SSH";
    case 23:
        return "Telnet";
    case 25:
        return "SMTP";
    case 53:
        return "DNS";
    case 80:
        return "HTTP";
    case 110:
        return "POP3";
    case 123:
        return "NTP";
    case 143:
        return "IMAP";
    case 443:
        return "HTTPS";
    case 445:
        return "SMB";
    case 993:
        return "IMAPS";
    case 3306:
        return "MySQL";
    case 3389:
        return "RDP";
    case 5432:
        return "PostgreSQL";
    case 5900:
        return "VNC";
    case 8080:
        return "HTTP-alt";
    default:
        return "";
    }
}
static const char *pname(unsigned p) {
    return p == 6 ? "TCP" : p == 17 ? "UDP" : p == 58 ? "ICMPv6" : p == 1 ? "ICMP" : "IP";
}
static int active_alerts(time_t now, time_t within) {
    int n = 0;
    uint64_t cnt = S.alerts < ALERT_RING ? S.alerts : ALERT_RING;
    for (uint64_t i = 0; i < cnt; i++)
        if (now - aring[i].ts <= within)
            n++;
    return n;
}
static void api_summary(Buf *b) {
    tick(time(NULL));
    time_t now = now_ref(), up = time(NULL) - S.start;
    uint32_t pps = cur_sec > 1 ? series[(cur_sec - 1) % SERIES_LEN].pkts : 0;
    double avg = 0;
    for (int i = 2; i <= 61 && cur_sec - i > 0; i++)
        avg += series[(cur_sec - i) % SERIES_LEN].pkts;
    avg /= 60.0;
    int enabled = 0, flows_active = 0;
    for (int i = 0; i < R_COUNT; i++)
        enabled += rules[i].en;
    for (int i = 0; i < FLOW_SLOTS; i++)
        if (flows[i].used && now - flows[i].last <= FLOW_TTL)
            flows_active++;
    double th = threat > 100 ? 100 : threat;
    AridsCapacityStats caps = {0};
    arids_capacity_stats(&caps);
    char st[24];
    tstr(S.start, st, sizeof st, "%H:%M:%S");
    bp(b, "{\"version\":\"" VERSION "\",\"mode\":\"%s\",\"iface\":", G.mode);
    jesc(b, G.iface);
    bp(b, ",\"ip\":");
    jesc(b, G.ip);
    bp(b,
       ",\"uptime\":%ld,\"started\":\"%s\",\"pkts\":%llu,\"bytes\":%llu,\"pps\":%u,\"pps_avg60\":%.1f,"
       "\"alerts_total\":%llu,\"active_alerts\":%d,\"new_alerts_1m\":%d,\"threat\":%.0f,\"threat_level\":\"%s\","
       "\"flows_active\":%d,\"flows_total\":%llu,\"cpu\":%.1f,\"mem\":%.1f,\"rss_kb\":%ld,"
       "\"rules_loaded\":%d,\"rules_total\":%d,\"pcap_recv\":%u,\"pcap_drop\":%u,\"evictions\":%llu,"
       "\"reassembly_evictions\":%llu,\"reassembly_drops\":%llu,\"overlap_drops\":%llu,"
       "\"reassembly_queue_overflows\":%llu,\"ipv6_map_evictions\":%llu,"
       "\"window\":%u,\"cooldown\":%u,\"auth\":%s,"
       "\"protocols\":{\"TCP\":%llu,\"UDP\":%llu,\"ICMP\":%llu,\"DNS\":%llu,\"HTTP\":%llu,\"HTTPS\":%llu,\"ARP\":%llu,"
       "\"Other\":%llu}}",
       (long)up, st, (unsigned long long)S.pkts, (unsigned long long)S.bytes, pps, avg, (unsigned long long)S.alerts,
       active_alerts(now, 900), active_alerts(now, 60), th,
       th < 25   ? "Low"
       : th < 50 ? "Medium"
       : th < 75 ? "High"
                 : "Critical",
       flows_active, (unsigned long long)S.flows_total, cpu_pct, mem_pct, rss_kb, enabled, R_COUNT, ps_recv, ps_drop,
       (unsigned long long)S.evict, (unsigned long long)caps.reassembly_evictions,
       (unsigned long long)caps.reassembly_drops, (unsigned long long)caps.overlap_drops,
       (unsigned long long)caps.queue_overflows, (unsigned long long)caps.ipv6_map_evictions,
       (unsigned long long)caps.ip_frag_completed, (unsigned long long)caps.ip_frag_drops,
       (unsigned long long)caps.ip_frag_evictions, (unsigned long long)caps.ip_frag_timeouts,
       (unsigned long long)caps.ip_frag_overlaps,
       G.window, G.cooldown, G.token[0] ? "true" : "false", (unsigned long long)S.tcp,
       (unsigned long long)S.udp, (unsigned long long)S.icmp, (unsigned long long)S.dns, (unsigned long long)S.http,
       (unsigned long long)S.https, (unsigned long long)S.arp, (unsigned long long)S.other);
}
static void api_series(Buf *b, int n) {
    tick(time(NULL));
    if (n < 1)
        n = 60;
    if (n > SERIES_LEN - 2)
        n = SERIES_LEN - 2;
    if (!cur_sec) {
        bp(b, "{\"t\":[],\"pps\":[],\"alerts\":[],\"bps\":[]}");
        return;
    }
    const char *k[4] = {"t", "pps", "alerts", "bps"};
    for (int f = 0; f < 4; f++) {
        bp(b, "%s\"%s\":[", f ? "," : "{", k[f]);
        for (int i = n; i >= 1; i--) {
            time_t t = cur_sec - i;
            Sec *s = &series[t % SERIES_LEN];
            int ok = s->t == t;
            if (f == 0) {
                char x[16];
                tstr(t, x, sizeof x, "%H:%M:%S");
                bp(b, "%s\"%s\"", i < n ? "," : "", x);
            } else
                bp(b, "%s%llu", i < n ? "," : "",
                   (unsigned long long)(!ok      ? 0
                                        : f == 1 ? s->pkts
                                        : f == 2 ? s->alerts
                                                 : s->bytes * 8));
        }
        bp(b, "]");
    }
    bp(b, "}");
}
static void api_alerts(Buf *b, int limit, int minsev, const char *q, int csv) {
    uint64_t cnt = S.alerts < ALERT_RING ? S.alerts : ALERT_RING;
    int out = 0;
    if (csv)
        bp(b, "id,time,rule,severity,source,destination,detail\n");
    else
        bp(b, "[");
    for (uint64_t i = 0; i < cnt && out < limit; i++) {
        Alert *a = &aring[(S.alerts - 1 - i) % ALERT_RING];
        Rule *r = &rules[a->rule];
        char t[24], s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
        ip2s(a->src, s);
        ip2s(a->dst, d);
        if ((int)r->sev < minsev)
            continue;
        if (q && *q && !strcasestr(a->detail, q) && !strcasestr(r->name, q) && !strstr(s, q) && !strstr(d, q))
            continue;
        if (csv) {
            tstr(a->ts, t, sizeof t, "%Y-%m-%d %H:%M:%S");
            bp(b, "%llu,%s,%s,%s,%s,%s,\"", (unsigned long long)a->id, t, r->name, SEVN[r->sev], s, d);
            for (const char *c = a->detail; *c; c++)
                bp(b, "%s", *c == '"' ? "\"\"" : (char[2]){*c, 0});
            bp(b, "\"\n");
        } else {
            tstr(a->ts, t, sizeof t, "%H:%M:%S");
            bp(b, "%s{\"id\":%llu,\"time\":\"%s\",\"rule\":", out ? "," : "", (unsigned long long)a->id, t);
            jesc(b, r->name);
            bp(b, ",\"sev\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\",\"detail\":", SEVN[r->sev], s, d);
            jesc(b, a->detail);
            bp(b, "}");
        }
        out++;
    }
    if (!csv)
        bp(b, "]");
}
static int cmpatk(const void *a, const void *b) {
    const Attacker *x = a, *y = b;
    return x->n < y->n ? 1 : x->n > y->n ? -1 : 0;
}
static void api_hosts(Buf *b) {
    Attacker t[ATTACKERS];
    memcpy(t, atk, sizeof(Attacker) * (size_t)atk_n);
    qsort(t, (size_t)atk_n, sizeof t[0], cmpatk);
    bp(b, "[");
    for (int i = 0; i < atk_n && i < 25; i++) {
        char s[INET6_ADDRSTRLEN], tm[16];
        ip2s(t[i].ip, s);
        tstr(t[i].last, tm, sizeof tm, "%H:%M:%S");
        bp(b, "%s{\"ip\":\"%s\",\"alerts\":%u,\"last\":\"%s\",\"rule\":", i ? "," : "", s, t[i].n, tm);
        jesc(b, rules[t[i].rule].name);
        bp(b, "}");
    }
    bp(b, "]");
}
typedef struct {
    uint16_t port;
    uint8_t proto;
    uint32_t n;
} PC;
static void api_ports(Buf *b) {
    PC top[15];
    int c = 0;
    for (int pr = 0; pr < 2; pr++) {
        const uint32_t *arr = pr ? udp_ports : tcp_ports;
        for (int p = 0; p < 65536; p++) {
            if (!arr[p] || (c == 15 && arr[p] <= top[14].n))
                continue;
            int j = c < 15 ? c++ : 14;
            while (j > 0 && top[j - 1].n < arr[p]) {
                top[j] = top[j - 1];
                j--;
            }
            top[j].port = (uint16_t)p;
            top[j].proto = pr ? 17 : 6;
            top[j].n = arr[p];
        }
    }
    bp(b, "[");
    for (int i = 0; i < c; i++)
        bp(b, "%s{\"port\":%u,\"proto\":\"%s\",\"svc\":\"%s\",\"count\":%u}", i ? "," : "", top[i].port,
           pname(top[i].proto), svc(top[i].port), top[i].n);
    bp(b, "]");
}
static void api_flows(Buf *b) {
    const Flow *top[20];
    int c = 0;
    time_t now = now_ref();
    for (int i = 0; i < FLOW_SLOTS; i++) {
        const Flow *f = &flows[i];
        if (!f->used || now - f->last > FLOW_TTL)
            continue;
        if (c == 20 && f->bytes <= top[19]->bytes)
            continue;
        int j = c < 20 ? c++ : 19;
        while (j > 0 && top[j - 1]->bytes < f->bytes) {
            top[j] = top[j - 1];
            j--;
        }
        top[j] = f;
    }
    bp(b, "[");
    for (int i = 0; i < c; i++) {
        char x[INET6_ADDRSTRLEN], y[INET6_ADDRSTRLEN];
        ip2s(top[i]->a, x);
        ip2s(top[i]->b, y);
        bp(b,
           "%s{\"a\":\"%s\",\"pa\":%u,\"b\":\"%s\",\"pb\":%u,\"proto\":\"%s\",\"pkts\":%llu,\"bytes\":%llu,\"age\":%"
           "ld}",
           i ? "," : "", x, top[i]->pa, y, top[i]->pb, pname(top[i]->proto), (unsigned long long)top[i]->pkts,
           (unsigned long long)top[i]->bytes, (long)(now - top[i]->first));
    }
    bp(b, "]");
}
static void api_rules(Buf *b) {
    bp(b, "[");
    for (int i = 0; i < R_COUNT; i++) {
        bp(b, "%s{\"id\":%d,\"key\":\"%s\",\"name\":", i ? "," : "", i, rules[i].key);
        jesc(b, rules[i].name);
        bp(b, ",\"desc\":");
        jesc(b, rules[i].desc);
        bp(b, ",\"unit\":\"%s\",\"sev\":\"%s\",\"enabled\":%s,\"threshold\":%u,\"default\":%u,\"hits\":%llu}",
           rules[i].unit, SEVN[rules[i].sev], rules[i].en ? "true" : "false", rules[i].th, rules[i].def,
           (unsigned long long)rules[i].hits);
    }
    bp(b, "]");
}
static void api_logs(Buf *b, int n) {
    if (n < 1)
        n = 100;
    if (n > 500)
        n = 500;
    FILE *f = fopen(logpath, "r");
    bp(b, "[");
    if (f) {
        fseek(f, 0, SEEK_END);
        long sz = ftell(f), from = sz > 65536 ? sz - 65536 : 0;
        fseek(f, from, SEEK_SET);
        char *buf = malloc(65537);
        size_t r = buf ? fread(buf, 1, 65536, f) : 0;
        fclose(f);
        if (buf) {
            buf[r] = 0;
            char *ln[500];
            int c = 0;
            char *p = buf, *sv;
            for (char *s = strtok_r(p, "\n", &sv); s; s = strtok_r(NULL, "\n", &sv)) {
                if (c == n) {
                    memmove(ln, ln + 1, sizeof(char *) * (size_t)(n - 1));
                    c--;
                }
                ln[c++] = s;
            }
            for (int i = 0; i < c; i++) {
                if (i)
                    bp(b, ",");
                jesc(b, ln[i]);
            }
            free(buf);
        }
    }
    bp(b, "]");
}
static void api_report(Buf *b) {
    char t[32];
    tstr(time(NULL), t, sizeof t, "%Y-%m-%d %H:%M:%S");
    tick(time(NULL));
    bp(b, "PacketGuard IDS 2 v" VERSION " security report\nGenerated : %s\nMode      : %s (%s)\nUptime    : %lds\n\n", t, G.mode,
       G.iface, (long)(time(NULL) - S.start));
    bp(b,
       "Packets %llu | Bytes %llu | Alerts %llu | Threat score %.0f/100\nTCP %llu UDP %llu ICMP %llu DNS %llu HTTP "
       "%llu HTTPS %llu ARP %llu Other %llu\n\nDetections by rule\n",
       (unsigned long long)S.pkts, (unsigned long long)S.bytes, (unsigned long long)S.alerts,
       threat > 100 ? 100 : threat, (unsigned long long)S.tcp, (unsigned long long)S.udp, (unsigned long long)S.icmp,
       (unsigned long long)S.dns, (unsigned long long)S.http, (unsigned long long)S.https, (unsigned long long)S.arp,
       (unsigned long long)S.other);
    for (int i = 0; i < R_COUNT; i++)
        if (rules[i].hits)
            bp(b, "  %-20s %-9s %llu\n", rules[i].name, SEVN[rules[i].sev], (unsigned long long)rules[i].hits);
    bp(b, "\nTop sources\n");
    Attacker a[ATTACKERS];
    memcpy(a, atk, sizeof(Attacker) * (size_t)atk_n);
    qsort(a, (size_t)atk_n, sizeof a[0], cmpatk);
    for (int i = 0; i < atk_n && i < 10; i++) {
        char s[INET6_ADDRSTRLEN];
        ip2s(a[i].ip, s);
        bp(b, "  %-16s %u alerts (last: %s)\n", s, a[i].n, rules[a[i].rule].name);
    }
    bp(b, "\nRecent CRITICAL/HIGH alerts\n");
    Buf al = {0};
    api_alerts(&al, 15, SEV_HIGH, "", 1);
    bp(b, "%s", al.p ? al.p : "");
    free(al.p);
}
