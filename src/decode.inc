/* decode.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- packet decoding ---------- */
static void decode(const uint8_t *d, uint32_t cap, uint32_t wire, time_t ts, Pkt *p) {
    memset(p, 0, sizeof *p);
    p->ts = ts;
    p->len = wire;
    p->kind = K_OTHER;
    uint32_t off = 0;
    unsigned et = 0x0800;
    if (dlt == DLT_EN10MB) {
        if (cap < 14)
            return;
        et = be16(d + 12);
        off = 14;
        /* Support up to two VLAN tags (802.1Q / 802.1ad); reject truncated tags. */
        for (int vlan = 0; vlan < 2 && (et == 0x8100 || et == 0x88a8 || et == 0x9100); vlan++) {
            if (cap < off + 4)
                return;
            et = be16(d + off + 2);
            off += 4;
        }
        if (et == 0x8100 || et == 0x88a8 || et == 0x9100)
            return;
    } else if (dlt == DLT_LINUX_SLL) {
        if (cap < 16)
            return;
        et = be16(d + 14);
        off = 16;
    } else if (dlt == DLT_NULL || dlt == DLT_LOOP) {
        if (cap < 4)
            return;
        off = 4;
    } else if (dlt == DLT_RAW || dlt == 101)
        off = 0;
    else
        return;
    if (et == 0x0806) {
        if (cap < off + 28)
            return;
        const uint8_t *a = d + off;
        if (be16(a) != 1 || be16(a + 2) != 0x0800 || a[4] != 6 || a[5] != 4 || (be16(a + 6) != 1 && be16(a + 6) != 2))
            return;
        p->kind = K_ARP;
        memcpy(p->smac, a + 8, 6);
        p->src = be32(a + 14);
        return;
    }
    if (et == 0x86dd) {
        uint8_t proto = 0, a6[16], b6[16];
        size_t l4off = 0;
        int nonfirst = 0, more_fragments = 0, fragment_bad = 0, fragment_present = 0;
        uint8_t fragment_proto = 0;
        uint32_t fragment_id = 0, fragment_offset = 0, fragment_length = 0;
        if (!arids_ipv6_parse(d + off, cap - off, a6, b6, &proto, &l4off, &nonfirst,
                              &fragment_id, &fragment_offset, &fragment_length, &more_fragments, &fragment_bad, &fragment_present, &fragment_proto))
            return;
        p->kind = K_IP;
        p->family = 6;
        memcpy(p->srcaddr, a6, 16);
        memcpy(p->dstaddr, b6, 16);
        p->src = arids_ipv6_id(a6);
        p->dst = arids_ipv6_id(b6);
        p->proto = (nonfirst || fragment_present) ? 0 : proto;
        p->frag = (uint8_t)fragment_present;
        p->fid = fragment_id;
        p->foff = fragment_offset;
        p->flen = fragment_length;
        p->fmf = (uint8_t)more_fragments;
        p->fproto = fragment_present ? fragment_proto : proto;
        p->frag_bad = (uint8_t)fragment_bad;
        uint32_t avail = cap - off;
        uint32_t declared = 40u + (uint32_t)be16(d + off + 4);
        if (declared < avail)
            avail = declared;
        const uint8_t *l4 = d + off + l4off;
        uint32_t l4n = avail > (uint32_t)l4off ? avail - (uint32_t)l4off : 0;
        if (p->proto == 6) {
            if (l4n < 20) {
                p->proto = 0;
                return;
            }
            uint32_t dh = (uint32_t)(l4[12] >> 4) * 4;
            if (dh < 20 || dh > l4n) {
                p->proto = 0;
                return;
            }
            p->sport = be16(l4);
            p->dport = be16(l4 + 2);
            p->seq = be32(l4 + 4);
            p->flags = l4[13];
            p->pl = l4 + dh;
            p->plen = l4n - dh;
        } else if (p->proto == 17) {
            if (l4n < 8) {
                p->proto = 0;
                return;
            }
            uint32_t ul = be16(l4 + 4);
            if (ul < 8) {
                p->proto = 0;
                return;
            }
            if (ul > l4n)
                ul = l4n;
            p->sport = be16(l4);
            p->dport = be16(l4 + 2);
            p->pl = l4 + 8;
            p->plen = ul - 8;
        } else if (p->proto == 58 && l4n >= 1)
            p->flags = l4[0];
        return;
    }
    if (et != 0x0800 || cap < off + 20)
        return;
    const uint8_t *ip = d + off;
    if ((ip[0] >> 4) != 4)
        return;
    uint32_t ihl = (uint32_t)(ip[0] & 15) * 4;
    if (ihl < 20 || cap < off + ihl)
        return;
    uint32_t avail = cap - off, tot = be16(ip + 2);
    /* IPv4 total length must contain the complete header. A capture may be
       snaplen-truncated, but bytes beyond the declared IP datagram are ignored. */
    if (tot < ihl || tot < 20)
        return;
    if (tot < avail)
        avail = tot;
    p->kind = K_IP;
    p->family = 4;
    p->proto = ip[9];
    p->src = be32(ip + 12);
    p->dst = be32(ip + 16);
    memset(p->srcaddr, 0, 16);
    memset(p->dstaddr, 0, 16);
    p->srcaddr[10] = p->srcaddr[11] = 0xff;
    p->dstaddr[10] = p->dstaddr[11] = 0xff;
    memcpy(p->srcaddr + 12, ip + 12, 4);
    memcpy(p->dstaddr + 12, ip + 16, 4);
    /* Non-initial fragments have no transport header. Keep them as generic IP
       telemetry rather than interpreting zeroed ports/flags as TCP/UDP. */
    {
        uint16_t ff = be16(ip + 6);
        p->fmf = (ff & 0x2000) ? 1 : 0;
        p->foff = (uint32_t)(ff & 0x1fff) * 8;
        p->flen = tot - ihl;
        p->fid = be16(ip + 4);
        p->fproto = ip[9];
        p->frag = (p->fmf || p->foff) ? 1 : 0;
        p->frag_bad = ((ff & 0x8000u) != 0) ||
                      ((ff & 0x4000u) && (ff & (0x2000u | 0x1fffu))) ||
                      (p->fmf && (!p->flen || (p->flen & 7u)));
        if (p->frag_bad) p->frag = 1;
    }
    if (p->frag) {
        p->proto = 0; /* first fragments are inspected only after complete IP reassembly */
        return;
    }
    const uint8_t *l4 = ip + ihl;
    uint32_t l4n = avail > ihl ? avail - ihl : 0;
    if (p->proto == 6) {
        if (l4n < 20) {
            p->proto = 0;
            return;
        }
        uint32_t doff = (uint32_t)(l4[12] >> 4) * 4;
        if (doff < 20 || doff > l4n) {
            p->proto = 0;
            return;
        }
        p->sport = be16(l4);
        p->dport = be16(l4 + 2);
        p->seq = be32(l4 + 4);
        p->flags = l4[13];
        p->pl = l4 + doff;
        p->plen = l4n - doff;
    } else if (p->proto == 17) {
        if (l4n < 8) {
            p->proto = 0;
            return;
        }
        uint32_t ulen = be16(l4 + 4);
        if (ulen < 8) {
            p->proto = 0;
            return;
        }
        if (ulen > l4n)
            ulen = l4n; /* snaplen-truncated capture */
        p->sport = be16(l4);
        p->dport = be16(l4 + 2);
        p->pl = l4 + 8;
        p->plen = ulen - 8;
    } else if (p->proto == 1 && l4n >= 1)
        p->flags = l4[0];
}
static void on_packet(unsigned char *u, const struct pcap_pkthdr *h, const unsigned char *d) {
    (void)u;
    Pkt p;
    uint64_t before = S.alerts;
    uint8_t rebuilt[ARIDS_IP_REASM_FRAME];
    size_t rebuilt_len = 0;
    int rr = arids_ip_reasm_feed(d, h->caplen, dlt, h->ts.tv_sec,
                                 rebuilt, sizeof rebuilt, &rebuilt_len);
    decode(d, h->caplen, h->len, h->ts.tv_sec, &p);
    ingest(&p); /* preserve fragment telemetry and anomaly detection */
    if (rr == 2) {
        Pkt complete;
        decode(rebuilt, (uint32_t)rebuilt_len, (uint32_t)rebuilt_len, h->ts.tv_sec, &complete);
        ingest(&complete); /* transport and signatures see only the complete datagram */
    }
    /* Evidence retains the original wire fragment that caused an alert. */
    if (evid && S.alerts != before && pcap_dump_ftell(evid) < LOG_MAX) {
        pcap_dump((unsigned char *)evid, h, d);
        pcap_dump_flush(evid);
    }
}
