/* telemetry.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- time series + system sampling ---------- */
static void sample_sys(void) {
    static unsigned long long pt, pi;
    FILE *f = fopen("/proc/stat", "r");
    if (f) {
        unsigned long long u, n, s, i, w, q, sq, st = 0;
        if (fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu", &u, &n, &s, &i, &w, &q, &sq, &st) >= 7) {
            unsigned long long t = u + n + s + i + w + q + sq + st, idle = i + w;
            if (pt && t > pt)
                cpu_pct = 100.0 * (double)((t - pt) - (idle - pi)) / (double)(t - pt);
            pt = t;
            pi = idle;
        }
        fclose(f);
    }
    f = fopen("/proc/meminfo", "r");
    if (f) {
        char k[64], line[128];
        unsigned long long v, tot = 0, av = 0;
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "%63s %llu", k, &v) == 2) {
                if (!strcmp(k, "MemTotal:"))
                    tot = v;
                else if (!strcmp(k, "MemAvailable:"))
                    av = v;
            }
        fclose(f);
        if (tot)
            mem_pct = 100.0 * (double)(tot - av) / (double)tot;
    }
    f = fopen("/proc/self/statm", "r");
    if (f) {
        unsigned long a, r;
        if (fscanf(f, "%lu %lu", &a, &r) == 2)
            rss_kb = (long)(r * (unsigned long)(sysconf(_SC_PAGESIZE) / 1024));
        fclose(f);
    }
    if (ph && !strcmp(G.mode, "live")) {
        struct pcap_stat st;
        if (pcap_stats(ph, &st) == 0) {
            ps_recv = st.ps_recv;
            ps_drop = st.ps_drop;
        }
    }
}
static void tick(time_t now) {
    if (!cur_sec) {
        cur_sec = now;
        series[now % SERIES_LEN].t = now;
        sample_sys();
        return;
    }
    if (now <= cur_sec)
        return;
    if (now - cur_sec > SERIES_LEN)
        cur_sec = now - SERIES_LEN;
    while (cur_sec < now) {
        cur_sec++;
        threat *= 0.99424; /* half-life 120 s */
        Sec *s = &series[cur_sec % SERIES_LEN];
        memset(s, 0, sizeof *s);
        s->t = cur_sec;
        if (cur_sec % 2 == 0)
            sample_sys();
    }
}

/* ---------- alerting ---------- */
static void attacker_hit(uint32_t ip, time_t ts, int rule) {
    if (!ip)
        return;
    int min = 0;
    for (int i = 0; i < atk_n; i++) {
        if (atk[i].ip == ip) {
            atk[i].n++;
            atk[i].last = ts;
            atk[i].rule = (uint8_t)rule;
            return;
        }
        if (atk[i].n < atk[min].n)
            min = i;
    }
    int k = atk_n < ATTACKERS ? atk_n++ : min;
    atk[k].ip = ip;
    atk[k].n = 1;
    atk[k].last = ts;
    atk[k].rule = (uint8_t)rule;
}
static int fire(Host *h, int r, time_t ts, uint32_t src, uint32_t dst, const char *fmt, ...) {
    if (!rules[r].en)
        return 0;
    if (h) {
        if (h->last_alert[r] && ts - h->last_alert[r] < (time_t)G.cooldown)
            return 0;
        h->last_alert[r] = ts;
    }
    Alert *a = &aring[S.alerts % ALERT_RING];
    a->ts = ts;
    a->rule = (uint8_t)r;
    a->src = src;
    a->dst = dst;
    a->id = ++S.alerts;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(a->detail, sizeof a->detail, fmt, ap);
    va_end(ap);
    rules[r].hits++;
    threat += SEVW[rules[r].sev];
    if (threat > 100)
        threat = 100;
    if (cur_sec)
        series[cur_sec % SERIES_LEN].alerts++;
    attacker_hit(src, ts, r);
    char t[24], s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN], line[384];
    tstr(ts, t, sizeof t, "%Y-%m-%d %H:%M:%S");
    ip2s(src, s);
    ip2s(dst, d);
    snprintf(line, sizeof line, "[%s] [%s] %s | %s -> %s | %s", t, SEVN[rules[r].sev], rules[r].name, s, d, a->detail);
    logw(line);
    if (jsonfp) {
        Buf j = {0};
        bp(&j, "{\"id\":%llu,\"ts\":%lld,\"severity\":\"%s\",\"rule\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\",\"detail\":",
           (unsigned long long)a->id, (long long)ts, SEVN[rules[r].sev], rules[r].key, s, d);
        jesc(&j, a->detail);
        fprintf(jsonfp, "%s}\n", j.p);
        fflush(jsonfp);
        free(j.p);
        if (ftell(jsonfp) > LOG_MAX) {
            char old[340];
            fclose(jsonfp);
            snprintf(old, sizeof old, "%s.1", jsonpath);
            rename(jsonpath, old);
            jsonfp = fopen(jsonpath, "a");
        }
    }
    if (!G.quiet) {
        puts(line);
        fflush(stdout);
    }
    return 1;
}
