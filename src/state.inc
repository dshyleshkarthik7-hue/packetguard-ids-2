/* state.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- global state (guarded by mu) ---------- */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t running = 1, reload_req = 0;
static pcap_t *ph = NULL;
static int dlt = DLT_EN10MB;
static FILE *logfp = NULL, *jsonfp = NULL;
static pcap_dumper_t *evid = NULL;
static char jsonpath[320];
static char logpath[320];

static struct {
    char dir[200], iface[64], ip[INET_ADDRSTRLEN], bind[64], token[96], filter[256], pcapfile[256];
    const char *mode;
    unsigned window, cooldown;
    int port, quiet, noweb, demo, exit_after, promisc;
} G = {".",  "",
       "-",  "127.0.0.1",
       "",   "ip or ip6 or arp or (vlan and (ip or ip6 or arp)) or (vlan and vlan and (ip or ip6 or arp))",
       "",   "live",
       10,   30,
       8080, 0,
       0,    0,
       0,    0};

static struct {
    uint64_t pkts, bytes, tcp, udp, icmp, arp, dns, http, https, other, alerts, flows_total, evict;
    time_t start;
} S;
static uint32_t ps_recv, ps_drop;
static time_t last_pkt_ts;
static double threat;
static double cpu_pct, mem_pct;
static long rss_kb;

typedef struct {
    time_t t;
    uint32_t pkts, alerts;
    uint64_t bytes;
} Sec;
static Sec series[SERIES_LEN];
static time_t cur_sec;

typedef struct {
    uint32_t ip;
    int used;
    time_t first, last;
    unsigned syn, icmp, udp, nullc, xmas, fin, bad, brute, ftpfail, nports;
    uint16_t ports[SCAN_CAP];
    time_t last_alert[R_COUNT];
} Host;
static Host hosts[HOST_SLOTS];

typedef struct {
    uint32_t a, b;
    uint16_t pa, pb;
    uint8_t proto, used;
    uint64_t pkts, bytes;
    time_t first, last;
} Flow;
static Flow flows[FLOW_SLOTS];

typedef struct {
    time_t ts;
    uint8_t rule;
    uint32_t src, dst;
    uint64_t id;
    char detail[112];
} Alert;
static Alert aring[ALERT_RING];

typedef struct {
    uint32_t ip;
    uint32_t n;
    time_t last;
    uint8_t rule;
} Attacker;
static Attacker atk[ATTACKERS];
static int atk_n;

typedef struct {
    uint32_t ip;
    uint8_t mac[6];
    int used;
} ArpEnt;
static ArpEnt arptab[ARP_SLOTS];

static uint32_t tcp_ports[65536], udp_ports[65536];

static char pats[MAX_PAT][PAT_LEN];
static int pat_n;

/* ---------- helpers ---------- */
static uint32_t h32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x;
}
static void ip2s(uint32_t ip, char *b) {
    if (arids_ipv6_text(ip, b, INET6_ADDRSTRLEN))
        return;
    if (!ip) {
        snprintf(b, INET6_ADDRSTRLEN, "-");
        return;
    }
    snprintf(b, 16, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}
static char *trim(char *s) {
    while (isspace((unsigned char)*s))
        s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1]))
        *--e = 0;
    return s;
}
static inline uint16_t be16(const uint8_t *p) {
    return (uint16_t)(p[0] << 8 | p[1]);
}
static inline uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static void tstr(time_t t, char *b, size_t n, const char *fmt) {
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(b, n, fmt, &tm);
}

typedef struct {
    char *p;
    size_t n, cap;
} Buf;
static void bp(Buf *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    for (;;) {
        if (!b->p || b->cap - b->n < 256) {
            b->cap = b->cap ? b->cap * 2 : 4096;
            b->p = realloc(b->p, b->cap);
            if (!b->p)
                abort();
        }
        va_list c;
        va_copy(c, ap);
        int r = vsnprintf(b->p + b->n, b->cap - b->n, fmt, c);
        va_end(c);
        if (r < 0)
            break;
        if ((size_t)r < b->cap - b->n) {
            b->n += (size_t)r;
            break;
        }
        b->cap = b->n + (size_t)r + 256;
        b->p = realloc(b->p, b->cap);
        if (!b->p)
            abort();
    }
    va_end(ap);
}
static void jesc(Buf *b, const char *s) {
    bp(b, "\"");
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
            bp(b, "\\%c", c);
        else if (c < 32 || c > 126)
            bp(b, "\\u%04x", c);
        else
            bp(b, "%c", c);
    }
    bp(b, "\"");
}
static time_t now_ref(void) {
    return (!strcmp(G.mode, "replay") && last_pkt_ts) ? last_pkt_ts : time(NULL);
}
