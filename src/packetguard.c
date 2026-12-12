/*
 * PacketGuard IDS 2 v4.1 - Advanced Rule-Based IDS in C
 * libpcap sensor + detection engine + built-in HTTP/JSON dashboard server.
 * Detection only (no blocking / IPS). Linux.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <pcap.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "assets.h"
#include "advanced.h"

#define VERSION "2.0.0"
#define HOST_SLOTS 4096
#define FLOW_SLOTS 16384
#define SCAN_CAP 256
#define ALERT_RING 1024
#define SERIES_LEN 600
#define ATTACKERS 256
#define ARP_SLOTS 1024
#define MAX_BL 4096
#define MAX_CIDR 64
#define MAX_PAT 64
#define PAT_LEN 48
#define FLOW_TTL 30
#define LOG_MAX (10L * 1024 * 1024)

typedef enum { SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL } Sev;
static const char *SEVN[] = {"LOW", "MEDIUM", "HIGH", "CRITICAL"};
static const int SEVW[] = {2, 5, 8, 15};

enum {
    R_SYN,
    R_SCAN,
    R_NULL,
    R_XMAS,
    R_FIN,
    R_BAD,
    R_ICMP,
    R_UDP,
    R_BLACK,
    R_PAY,
    R_BRUTE,
    R_CLEAR,
    R_ARP,
    R_DNS,
    R_LAND,
    R_DSYN,
    R_FRAG,
    R_COUNT
};

typedef struct {
    const char *key, *name, *desc, *unit;
    Sev sev;
    int en;
    unsigned th, def;
    uint64_t hits;
} Rule;
#define RL(k, n, d, u, s, t) {k, n, d, u, s, 1, t, t, 0}
static Rule rules[R_COUNT] = {
    RL("syn_flood", "SYN Flood", "Many TCP SYNs from one source", "SYNs/window", SEV_HIGH, 100),
    RL("port_scan", "Port Scan", "SYNs to many distinct ports from one source", "ports/window", SEV_MEDIUM, 20),
    RL("null_scan", "TCP NULL Scan", "TCP packets with no flags set", "pkts/window", SEV_HIGH, 5),
    RL("xmas_scan", "XMAS Scan", "FIN+PSH+URG flags set together", "pkts/window", SEV_HIGH, 5),
    RL("fin_scan", "TCP FIN Scan", "Bare FIN packets outside a session", "pkts/window", SEV_MEDIUM, 5),
    RL("bad_flags", "Invalid TCP Flags", "SYN+FIN, SYN+RST or FIN+RST combinations", "pkts/window", SEV_MEDIUM, 1),
    RL("icmp_flood", "ICMP Flood", "ICMP packet burst from one source", "pkts/window", SEV_MEDIUM, 200),
    RL("udp_flood", "UDP Flood", "UDP packet burst from one source", "pkts/window", SEV_MEDIUM, 500),
    RL("blacklist", "Blacklisted IP", "Traffic to/from an address in blacklist.txt", "hit", SEV_CRITICAL, 1),
    RL("payload", "Suspicious Payload", "Attack signature in client-to-server payload", "match", SEV_HIGH, 1),
    RL("brute_force", "Brute Force", "Repeated connects to SSH/FTP/Telnet/RDP/VNC", "SYNs/window", SEV_HIGH, 15),
    RL("cleartext", "Cleartext Service", "New FTP / Telnet / SMB connection", "conn", SEV_LOW, 1),
    RL("arp_spoof", "ARP Spoofing", "IPv4 address announced from a different MAC", "change", SEV_HIGH, 1),
    RL("dns_tunnel", "DNS Tunnelling", "Abnormally long DNS query name", "chars", SEV_MEDIUM, 60),
    RL("land_attack", "LAND Attack", "Source address equals destination address", "pkt", SEV_HIGH, 1),
    RL("dist_syn", "Distributed SYN Flood", "Many SYNs to one destination, any source", "SYNs/window", SEV_CRITICAL,
       500),
    RL("frag_evasion", "Fragment Anomaly", "Tiny, overlapping or oversized IPv4 fragments (IDS evasion)", "pkt",
       SEV_HIGH, 1),
};

/* Modules (kept as one translation unit so shared state can stay file-static). */
#include "state.inc"
#include "logging_config.inc"
#include "telemetry.inc"
#include "detect.inc"
#include "decode.inc"
#include "api.inc"
#include "http.inc"
#include "demo.inc"

/* ---------- main ---------- */
static void on_sig(int s) {
    if (s == SIGHUP) {
        reload_req = 1;
        return;
    }
    running = 0;
    if (ph)
        pcap_breakloop(ph);
}
static void usage(const char *a) {
    printf("PacketGuard IDS 2 v" VERSION " - rule-based IDS in C\n\nUsage: %s [options]\n"
           "  -i IFACE     interface to sniff (default: first non-loopback)\n"
           "  -r FILE      replay a .pcap file instead of live capture\n"
           "  -x           exit after replay finishes (prints summary)\n"
           "      --demo   synthetic traffic generator (no root needed, clearly labelled DEMO)\n"
           "  -p PORT      dashboard port (default 8080)\n"
           "  -b ADDR      dashboard bind address (default 127.0.0.1)\n"
           "  -t TOKEN     require API token (or env PACKETGUARD_TOKEN); REQUIRED when -b is not loopback\n"
           "  -n           no dashboard\n"
           "  -d DIR       data dir containing config/ and logs/ (default .)\n"
           "  -f FILTER    BPF filter (default: IPv4, IPv6, ARP, incl. VLAN)\n"
           "  -P           promiscuous capture (may require CAP_NET_ADMIN)\n"
           "  -q           quiet console\n  -L           list interfaces\n  -h           help\n",
           a);
}
static void list_ifaces(void) {
    char eb[PCAP_ERRBUF_SIZE];
    pcap_if_t *d;
    if (pcap_findalldevs(&d, eb) == -1) {
        fprintf(stderr, "%s\n", eb);
        return;
    }
    for (pcap_if_t *i = d; i; i = i->next)
        printf("%s%s\n", i->name, (i->flags & PCAP_IF_LOOPBACK) ? " (loopback)" : "");
    pcap_freealldevs(d);
}
static void find_ip(void) {
    struct ifaddrs *ia;
    if (getifaddrs(&ia))
        return;
    for (struct ifaddrs *i = ia; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && !strcmp(i->ifa_name, G.iface)) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, G.ip, sizeof G.ip);
            break;
        }
    freeifaddrs(ia);
}
static pcap_t *open_live(char *eb) {
    pcap_t *h = pcap_create(G.iface, eb);
    if (!h)
        return NULL;
    pcap_set_snaplen(h, 65535);
    pcap_set_promisc(h, G.promisc);
    pcap_set_timeout(h, 500);
    pcap_set_buffer_size(h, 8 * 1024 * 1024);
    if (pcap_set_immediate_mode(h, 1) != 0)
        fprintf(stderr, "[WARN] immediate mode unsupported\n");
    int st = pcap_activate(h);
    if (st < 0) {
        snprintf(eb, PCAP_ERRBUF_SIZE, "%s (%s)%s", pcap_statustostr(st), pcap_geterr(h),
                 st == PCAP_ERROR_PERM_DENIED ? " - run as root or setcap cap_net_raw,cap_net_admin=eip" : "");
        pcap_close(h);
        return NULL;
    }
    return h;
}
int main(int argc, char **argv) {
    static const struct option lo[] = {{"demo", 0, 0, 'D'}, {"help", 0, 0, 'h'}, {0, 0, 0, 0}};
    int c;
    char eb[PCAP_ERRBUF_SIZE] = {0};
    if (getenv("PACKETGUARD_TOKEN")) {
        const char *envtok = getenv("PACKETGUARD_TOKEN");
        if (strlen(envtok) >= sizeof G.token) {
            fprintf(stderr, "[ERROR] PACKETGUARD_TOKEN is too long (max 95 bytes)\n");
            return 1;
        }
        snprintf(G.token, sizeof G.token, "%s", envtok);
    }
    while ((c = getopt_long(argc, argv, "i:r:xp:b:t:nd:f:qLhDP", lo, NULL)) != -1)
        switch (c) {
        case 'i':
            snprintf(G.iface, sizeof G.iface, "%s", optarg);
            break;
        case 'r':
            snprintf(G.pcapfile, sizeof G.pcapfile, "%s", optarg);
            G.mode = "replay";
            break;
        case 'x':
            G.exit_after = 1;
            break;
        case 'p': {
            char *e = NULL;
            errno = 0;
            long v = strtol(optarg, &e, 10);
            if (errno || !e || *e || v < 1 || v > 65535) {
                fprintf(stderr, "[ERROR] invalid dashboard port\n");
                return 1;
            }
            G.port = (int)v;
            break;
        }
        case 'b':
            snprintf(G.bind, sizeof G.bind, "%s", optarg);
            break;
        case 't':
            if (strlen(optarg) >= sizeof G.token) {
                fprintf(stderr, "[ERROR] token too long (max 95 bytes)\n");
                return 1;
            }
            snprintf(G.token, sizeof G.token, "%s", optarg);
            break;
        case 'n':
            G.noweb = 1;
            break;
        case 'd':
            snprintf(G.dir, sizeof G.dir, "%s", optarg);
            break;
        case 'f':
            snprintf(G.filter, sizeof G.filter, "%s", optarg);
            break;
        case 'q':
            G.quiet = 1;
            break;
        case 'D':
            G.demo = 1;
            G.mode = "demo";
            break;
        case 'P':
            G.promisc = 1;
            break;
        case 'L':
            list_ifaces();
            return 0;
        default:
            usage(argv[0]);
            return c == 'h' ? 0 : 1;
        }
    if (G.port < 1 || G.port > 65535) {
        fprintf(stderr, "[ERROR] dashboard port must be 1..65535\n");
        return 1;
    }
    if (strlen(G.dir) >= sizeof G.dir - 1) {
        fprintf(stderr, "[ERROR] data directory path too long\n");
        return 1;
    }
    if (strncmp(G.bind, "127.", 4) && !G.token[0] && !G.noweb) {
        fprintf(stderr, "[ERROR] Refusing to expose the dashboard on %s without a token (-t / PACKETGUARD_TOKEN).\n", G.bind);
        return 1;
    }
    if (G.token[0] && (strlen(G.token) < 16 || !strncmp(G.token, "replace-with", 12))) {
        fprintf(stderr, "[ERROR] weak or placeholder token; use: openssl rand -hex 32\n");
        return 1;
    }
    char p[340];
    snprintf(p, sizeof p, "%s/logs", G.dir);
    mkdir(G.dir, 0755);
    mkdir(p, 0755);
    snprintf(logpath, sizeof logpath, "%s/logs/ids.log", G.dir);
    logfp = fopen(logpath, "a");
    if (!logfp)
        fprintf(stderr, "[WARN] cannot open %s: %s\n", logpath, strerror(errno));
    snprintf(jsonpath, sizeof jsonpath, "%s/logs/alerts.jsonl", G.dir);
    jsonfp = fopen(jsonpath, "a");
    load_config();
    S.start = time(NULL);
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    if (G.demo) {
        snprintf(G.iface, sizeof G.iface, "demo0");
        snprintf(G.ip, sizeof G.ip, "192.168.1.105");
        add_bl("185.220.101.1");
    } else if (G.pcapfile[0]) {
        ph = pcap_open_offline(G.pcapfile, eb);
        if (!ph) {
            fprintf(stderr, "[ERROR] %s\n", eb);
            return 1;
        }
        snprintf(G.iface, sizeof G.iface, "%.60s", G.pcapfile);
    } else {
        if (!G.iface[0]) {
            pcap_if_t *d;
            if (pcap_findalldevs(&d, eb) == -1 || !d) {
                fprintf(stderr, "[ERROR] no interface: %s (use -i, or --demo)\n", eb);
                return 1;
            }
            pcap_if_t *ch = d;
            for (pcap_if_t *i = d; i; i = i->next)
                if (!(i->flags & PCAP_IF_LOOPBACK)) {
                    ch = i;
                    break;
                }
            snprintf(G.iface, sizeof G.iface, "%s", ch->name);
            pcap_freealldevs(d);
        }
        ph = open_live(eb);
        if (!ph) {
            fprintf(stderr, "[ERROR] %s\n", eb);
            return 1;
        }
        find_ip();
    }
    if (ph) {
        dlt = pcap_datalink(ph);
        struct bpf_program fp;
        if (pcap_compile(ph, &fp, G.filter, 1, PCAP_NETMASK_UNKNOWN) == -1) {
            fprintf(stderr, "[ERROR] filter '%s': %s\n", G.filter, pcap_geterr(ph));
            pcap_close(ph);
            if (logfp)
                fclose(logfp);
            return 1;
        }
        if (pcap_setfilter(ph, &fp) == -1) {
            fprintf(stderr, "[ERROR] filter '%s': %s\n", G.filter, pcap_geterr(ph));
            pcap_freecode(&fp);
            pcap_close(ph);
            if (logfp)
                fclose(logfp);
            return 1;
        }
        pcap_freecode(&fp);
        char ev[360];
        snprintf(ev, sizeof ev, "%s/logs/evidence-%ld.pcap", G.dir, (long)time(NULL));
        evid = pcap_dump_open(ph, ev);
        if (!evid)
            fprintf(stderr, "[WARN] evidence capture disabled: %s\n", pcap_geterr(ph));
    }
    pthread_t wt;
    int web = 0;
    if (!G.noweb) {
        if (web_start() < 0) {
            if (ph)
                pcap_close(ph);
            if (logfp)
                fclose(logfp);
            return 1;
        }
        int pe = pthread_create(&wt, NULL, web_thread, NULL);
        if (pe) {
            fprintf(stderr, "[ERROR] cannot start dashboard thread: %s\n", strerror(pe));
            close(web_fd);
            if (ph)
                pcap_close(ph);
            if (logfp)
                fclose(logfp);
            return 1;
        }
        web = 1;
    }
    printf("PacketGuard IDS 2 v" VERSION " | mode=%s | source=%s | rules=%d | window=%us cooldown=%us\n", G.mode, G.iface,
           R_COUNT, G.window, G.cooldown);
    if (web)
        printf("Dashboard: http://%s:%d/  (auth: %s)\n", G.bind, G.port, G.token[0] ? "token" : "none, loopback only");
    if (G.demo)
        puts("DEMO MODE: all traffic is synthetic. Not observing any real network.");
    fflush(stdout);
    {
        char m[200];
        snprintf(m, sizeof m, "[%ld] [INFO] PacketGuard IDS 2 started mode=%s source=%s", (long)time(NULL), G.mode, G.iface);
        logw(m);
    }

    if (G.demo)
        demo_loop();
    else if (G.pcapfile[0]) {
        int r = pcap_dispatch(ph, -1, on_packet, NULL);
        while (r >= 0 && running) {
            r = pcap_dispatch(ph, -1, on_packet, NULL);
            if (r == 0)
                break;
        }
        printf("[INFO] replay complete\n");
        while (running && !G.exit_after) {
            sleep(1);
            pthread_mutex_lock(&mu);
            tick(time(NULL));
            pthread_mutex_unlock(&mu);
        }
    } else {
        while (running) {
            int r = pcap_dispatch(ph, 256, on_packet, NULL);
            if (r == PCAP_ERROR_BREAK || !running)
                break;
            if (r < 0 && !reload_req) {
                fprintf(stderr, "[ERROR] capture: %s\n", pcap_geterr(ph));
                break;
            }
            pthread_mutex_lock(&mu);
            tick(time(NULL));
            if (reload_req) {
                reload_req = 0;
                load_config();
                logw("[INFO] configuration reloaded (SIGHUP)");
            }
            pthread_mutex_unlock(&mu);
        }
    }
    running = 0;
    if (web)
        pthread_join(wt, NULL);
    printf("\n=== SESSION SUMMARY ===\nDuration %lds | Packets %llu | Bytes %llu | TCP %llu UDP %llu ICMP %llu DNS "
           "%llu ARP %llu\nFlows %llu | Alerts %llu\n",
           (long)(time(NULL) - S.start), (unsigned long long)S.pkts, (unsigned long long)S.bytes,
           (unsigned long long)S.tcp, (unsigned long long)S.udp, (unsigned long long)S.icmp, (unsigned long long)S.dns,
           (unsigned long long)S.arp, (unsigned long long)S.flows_total, (unsigned long long)S.alerts);
    for (int i = 0; i < R_COUNT; i++)
        if (rules[i].hits)
            printf("  %-20s %llu\n", rules[i].name, (unsigned long long)rules[i].hits);
    logw("[INFO] PacketGuard IDS 2 stopped");
    if (evid)
        pcap_dump_close(evid);
    if (ph)
        pcap_close(ph);
    if (jsonfp)
        fclose(jsonfp);
    if (logfp)
        fclose(logfp);
    return 0;
}
