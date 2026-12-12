/* demo.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- demo traffic generator (clearly labelled mode "demo") ---------- */
static void demo_pkt(Pkt *p, uint32_t s, uint32_t d, uint8_t proto, uint16_t sp, uint16_t dp, uint8_t fl,
                     const char *pl) {
    memset(p, 0, sizeof *p);
    p->ts = time(NULL);
    p->kind = K_IP;
    p->src = s;
    p->dst = d;
    p->proto = proto;
    p->sport = sp;
    p->dport = dp;
    p->flags = fl;
    p->len = 60 + (uint32_t)(rand() % 1400);
    if (pl) {
        p->pl = (const uint8_t *)pl;
        p->plen = (uint32_t)strlen(pl);
    }
}
static void demo_loop(void) {
    static const uint32_t bad[] = {0xC0A80114, 0x0A00002D, 0xCB007137, 0x0A00004D, 0xC0A80121, 0xB9DC6501, 0xAC100017};
    static const uint16_t web[] = {443, 443, 443, 443, 80, 80, 8080, 25, 993, 443, 80};
    static const char dnsq[] = "\0\0\1\0\0\1\0\0\0\0\0\0\x3f"
                               "aGVsbG8gdGhpcyBpcyBleGZpbHRyYXRlZCBkYXRhIGluIGRucyBsYWJlbHMgMTIzNDU2"
                               "\3com";
    uint32_t server = 0xC0A80169;
    time_t next = time(NULL) + 3;
    Pkt p;
    while (running) {
        for (int i = 0, n = 80 + rand() % 220; i < n; i++) {
            uint32_t c = 0xC0A80100 + 2 + (uint32_t)(rand() % 60), r = rand() % 100;
            if (r < 62)
                demo_pkt(&p, c, 0x08080800 + (uint32_t)(rand() % 20), 6, (uint16_t)(30000 + rand() % 6),
                         web[rand() % 11], rand() % 8 ? 0x10 : 0x02, NULL);
            else if (r < 80)
                demo_pkt(&p, c, 0x08080808, 17, (uint16_t)(30000 + rand() % 6), rand() % 10 ? 53 : 123, 0, NULL);
            else if (r < 90)
                demo_pkt(&p, c, server, 1, 0, 0, 8, NULL);
            else if (r < 96)
                demo_pkt(&p, 0x08080800 + (uint32_t)(rand() % 20), server, 6, 443, (uint16_t)(30000 + rand() % 6), 0x10,
                         NULL);
            else {
                demo_pkt(&p, c, server, 6, (uint16_t)(30000 + rand() % 6), 80, 0x18, "GET /index.html HTTP/1.1\r\n");
            }
            ingest(&p);
        }
        time_t now = time(NULL);
        if (now >= next) {
            next = now + 6 + rand() % 14;
            uint32_t a = bad[rand() % 7];
            int t = rand() % 11;
            switch (t) {
            case 0:
                for (int i = 0; i < 130; i++) {
                    demo_pkt(&p, a, server, 6, (uint16_t)(40000 + i), 80, 0x02, NULL);
                    ingest(&p);
                }
                break;
            case 1:
                for (int i = 0; i < 30; i++) {
                    demo_pkt(&p, a, server, 6, 41000, (uint16_t)(1000 + i * 7), 0x02, NULL);
                    ingest(&p);
                }
                break;
            case 2:
                for (int i = 0; i < 6; i++) {
                    demo_pkt(&p, a, server, 6, 41001, 80, 0x29, NULL);
                    ingest(&p);
                }
                break;
            case 3:
                for (int i = 0; i < 6; i++) {
                    demo_pkt(&p, a, server, 6, 41002, 443, 0x00, NULL);
                    ingest(&p);
                }
                break;
            case 4:
                for (int i = 0; i < 230; i++) {
                    demo_pkt(&p, a, server, 1, 0, 0, 8, NULL);
                    ingest(&p);
                }
                break;
            case 5:
                for (int i = 0; i < 520; i++) {
                    demo_pkt(&p, a, server, 17, 5000, 9999, 0, NULL);
                    ingest(&p);
                }
                break;
            case 6:
                demo_pkt(&p, a, server, 6, 41003, 80, 0x18, "GET /cgi-bin/x.php?c=cmd.exe HTTP/1.1\r\n");
                ingest(&p);
                break;
            case 7:
                demo_pkt(&p, 0xB9DC6501, server, 6, 41004, 443, 0x02, NULL);
                ingest(&p);
                break;
            case 8:
                for (int i = 0; i < 18; i++) {
                    demo_pkt(&p, a, server, 6, (uint16_t)(42000 + i), 22, 0x02, NULL);
                    ingest(&p);
                }
                break;
            case 9:
                demo_pkt(&p, a, 0x08080808, 17, 5353, 53, 0, NULL);
                p.pl = (const uint8_t *)dnsq;
                p.plen = sizeof dnsq - 1;
                ingest(&p);
                break;
            default:
                memset(&p, 0, sizeof p);
                p.ts = now;
                p.kind = K_ARP;
                p.src = 0xC0A80101;
                p.len = 60;
                memcpy(p.smac, "\x02\0\0\0\0\1", 6);
                ingest(&p);
                p.smac[5] = (uint8_t)(2 + rand() % 200);
                ingest(&p);
                break;
            }
        }
        usleep(100000);
    }
}
