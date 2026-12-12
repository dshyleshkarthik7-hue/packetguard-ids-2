/* Writes a synthetic classic-pcap (Ethernet/IPv4) for `make test` / `make eval`. Usage: gen_pcap OUT [all|benign|malicious]. Pure C. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static FILE *o;
static uint32_t T = 1700000000, usec;
static void w16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void w32(uint8_t *p, uint32_t v) {
    w16(p, v >> 16);
    w16(p + 2, v & 0xffff);
}
static void emit(const uint8_t *f, uint32_t n) {
    uint32_t h[4] = {T, usec++, n, n};
    fwrite(h, 16, 1, o);
    fwrite(f, 1, n, o);
}
static void ip4(uint8_t proto, uint32_t s, uint32_t d, unsigned sp, unsigned dp, unsigned fl, const char *pl,
                int plen) {
    uint8_t f[1600];
    memset(f, 0, sizeof f);
    memcpy(f, "\x02\0\0\0\0\2\x02\0\0\0\0\1", 12);
    w16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45;
    ip[8] = 64;
    ip[9] = proto;
    w32(ip + 12, s);
    w32(ip + 16, d);
    uint8_t *l4 = ip + 20;
    int l4n;
    if (proto == 6) {
        w16(l4, sp);
        w16(l4 + 2, dp);
        l4[12] = 0x50;
        l4[13] = (uint8_t)fl;
        l4n = 20;
    } else if (proto == 17) {
        w16(l4, sp);
        w16(l4 + 2, dp);
        w16(l4 + 4, 8 + plen);
        l4n = 8;
    } else {
        l4[0] = 8;
        l4n = 8;
    }
    if (plen)
        memcpy(l4 + l4n, pl, (size_t)plen);
    w16(ip + 2, 20 + l4n + plen);
    emit(f, 14 + 20 + l4n + plen);
}
static void frag4(uint8_t proto, uint32_t s, uint32_t d, unsigned id, unsigned off, int mf, int plen) {
    uint8_t f[1600];
    memset(f, 0, sizeof f);
    memcpy(f, "\x02\0\0\0\0\2\x02\0\0\0\0\1", 12);
    w16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45;
    ip[8] = 64;
    ip[9] = proto;
    w16(ip + 4, id);
    w16(ip + 6, (unsigned)((mf ? 0x2000 : 0) | (off / 8)));
    w32(ip + 12, s);
    w32(ip + 16, d);
    w16(ip + 2, (unsigned)(20 + plen));
    memset(ip + 20, 'A', (size_t)plen);
    emit(f, (uint32_t)(14 + 20 + plen));
}
static void arp(uint32_t ip, const char *mac) {
    uint8_t f[60];
    memset(f, 0, sizeof f);
    memset(f, 0xff, 6);
    memcpy(f + 6, mac, 6);
    w16(f + 12, 0x0806);
    uint8_t *a = f + 14;
    w16(a, 1);
    w16(a + 2, 0x0800);
    a[4] = 6;
    a[5] = 4;
    w16(a + 6, 1);
    memcpy(a + 8, mac, 6);
    w32(a + 14, ip);
    emit(f, 60);
}
int main(int argc, char **argv) {
    o = fopen(argc > 1 ? argv[1] : "test.pcap", "wb");
    if (!o)
        return 1;
    uint32_t hd[6] = {0xa1b2c3d4, 0x00040002, 0, 0, 65535, 1};
    hd[1] = 0x00040002; /* version 2.4 (little-endian words) */
    uint16_t v[2] = {2, 4};
    fwrite(&hd[0], 4, 1, o);
    fwrite(v, 2, 2, o);
    fwrite(&hd[2], 4, 4, o);
    const uint32_t srv = 0xC0A80169;
    int mode = argc > 2 ? (!strcmp(argv[2], "benign") ? 1 : !strcmp(argv[2], "malicious") ? 2 : 0) : 0;
    if (mode != 1) { /* attacks */
        for (int i = 0; i < 150; i++)
            ip4(6, 0x0A090909, srv, 40000 + i, 80, 0x02, 0, 0); /* SYN flood      10.9.9.9 */
        for (int i = 0; i < 30; i++)
            ip4(6, 0x0A090908, srv, 41000, 1000 + i, 0x02, 0, 0); /* port scan      10.9.9.8 */
        for (int i = 0; i < 6; i++)
            ip4(6, 0x0A090907, srv, 41001, 80, 0x29, 0, 0); /* XMAS           10.9.9.7 */
        for (int i = 0; i < 6; i++)
            ip4(6, 0x0A090906, srv, 41002, 80, 0x00, 0, 0); /* NULL           10.9.9.6 */
        for (int i = 0; i < 6; i++)
            ip4(6, 0x0A090905, srv, 41003, 80, 0x01, 0, 0); /* FIN            10.9.9.5 */
        ip4(6, 0x0A090904, srv, 41004, 80, 0x03, 0, 0);     /* SYN+FIN        10.9.9.4 */
        for (int i = 0; i < 210; i++)
            ip4(1, 0x0A090903, srv, 0, 0, 0, "abcdefgh", 8); /* ICMP flood     10.9.9.3 */
        for (int i = 0; i < 510; i++)
            ip4(17, 0x0A090902, srv, 5000, 9999, 0, "x", 1); /* UDP flood      10.9.9.2 */
        {
            const char *g = "GET /a.php?x=CMD.EXE HTTP/1.1\r\n";
            ip4(6, 0x0A090901, srv, 41005, 80, 0x18, g, (int)strlen(g));
        } /* payload */
        ip4(6, 0xB9DC6501, srv, 41006, 443, 0x02, 0, 0); /* blacklist 185.220.101.1 */
        for (int i = 0; i < 16; i++)
            ip4(6, 0x0A090910, srv, 42000 + i, 22, 0x02, 0, 0);   /* brute force    */
        ip4(6, 0x0A090911, srv, 43000, 23, 0x02, 0, 0);           /* cleartext telnet */
        ip4(6, 0x0A090912, 0x0A090912, 44000, 44000, 0x02, 0, 0); /* LAND           */
        arp(0xC0A80101, "\x02\0\0\0\0\xaa");
        arp(0xC0A80101, "\x02\0\0\0\0\xbb"); /* ARP spoof      */
        {
            uint8_t d[96];
            memset(d, 0, sizeof d);
            d[5] = 1;
            d[12] = 60;
            memset(d + 13, 'a', 60);
            d[73] = 3;
            memcpy(d + 74, "com", 3);
            d[79] = 1;
            d[81] = 1; /* QTYPE=A, QCLASS=IN */
            ip4(17, 0x0A090913, 0x08080808, 5353, 53, 0, (const char *)d, 82);
        } /* DNS tunnel     */
        frag4(17, 0x0A090914, srv, 7, 0, 1, 24); /* overlap 10.9.9.20 */
        frag4(17, 0x0A090914, srv, 7, 16, 0, 24);
        frag4(6, 0x0A090915, srv, 8, 0, 1, 8); /* tiny first frag 10.9.9.21 */
    }
    if (mode != 2) {                              /* benign */
        frag4(17, 0xC0A8011E, srv, 9, 16, 0, 16); /* benign reordered frags .30 */
        frag4(17, 0xC0A8011E, srv, 9, 0, 1, 16);
        frag4(17, 0xC0A8011E, srv, 9, 0, 1, 16); /* benign retransmit */
        for (int i = 0; i < 40; i++)
            ip4(6, 0xC0A80120 + (uint32_t)i, 0x08080808, 30000 + i, 443, 0x10, 0, 0); /* benign */
    }
    if (mode != 2) { /* extra realistic benign traffic: web browsing, short DNS lookups, NTP, a few pings */
        for (int h = 0; h < 25; h++) {
            uint32_t c = 0xC0A80200 + (uint32_t)h;
            for (int k = 0; k < 8; k++) {
                ip4(6, c, 0x5DB8D822, 50000 + k, 443, 0x02, 0, 0);
                ip4(6, 0x5DB8D822, c, 443, 50000 + k, 0x12, 0, 0);
                ip4(6, c, 0x5DB8D822, 50000 + k, 443, 0x10, 0, 0);
            }
            {
                uint8_t d[64];
                memset(d, 0, sizeof d);
                d[5] = 1;
                d[12] = 3;
                memcpy(d + 13, "www", 3);
                d[16] = 7;
                memcpy(d + 17, "example", 7);
                d[24] = 3;
                memcpy(d + 25, "com", 3);
                d[29] = 1;
                d[31] = 1;
                ip4(17, c, 0x08080808, 5000 + (unsigned)h, 53, 0, (const char *)d, 32);
            }
            ip4(17, c, 0x0A000001, 123, 123, 0, "ntp", 3);
            for (int k = 0; k < 3; k++)
                ip4(1, c, 0x08080808, 0, 0, 0, "abcdefgh", 8);
        }
    }
    fclose(o);
    return 0;
}
