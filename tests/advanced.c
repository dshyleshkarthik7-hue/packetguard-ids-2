#include "../src/advanced.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
int main(void) {
    arids_bl_reset();
    assert(arids_bl_add("192.0.2.0/24"));
    assert(arids_bl_add("2001:db8:1234::/48"));
    assert(arids_bl_add("2001:db8:ffff::1"));
    assert(!arids_bl_add("2001:db8::/129"));
    unsigned char v4[16] = {0}, v6[16] = {0};
    assert(inet_pton(AF_INET, "192.0.2.99", v4 + 12) == 1);
    assert(arids_bl_match(v4, 4));
    assert(inet_pton(AF_INET, "192.0.3.1", v4 + 12) == 1);
    assert(!arids_bl_match(v4, 4));
    assert(inet_pton(AF_INET6, "2001:db8:1234:abcd::9", v6) == 1);
    assert(arids_bl_match(v6, 6));
    assert(inet_pton(AF_INET6, "2001:db8:9999::1", v6) == 1);
    assert(!arids_bl_match(v6, 6));
    AridsMeta meta;
    const unsigned char http[] = "GET /health HTTP/1.1\r\nHost: example.test\r\n\r\n";
    assert(arids_appmeta_extract(6, 50000, 80, http, sizeof http - 1, &meta));
    assert(!strcmp(meta.protocol, "HTTP") && !strcmp(meta.method, "GET") && !strcmp(meta.path, "/health") &&
           !strcmp(meta.host, "example.test"));
    const unsigned char dns[] = {0x12, 0x34, 0x01, 0x00, 0,   1,   0,   0, 0,   0,   0,   0, 3, 'w', 'w', 'w', 7,
                                 'e',  'x',  'a',  'm',  'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1,   0,   1};
    assert(arids_appmeta_extract(17, 53000, 53, dns, sizeof dns, &meta));
    assert(!strcmp(meta.protocol, "DNS") && !strcmp(meta.dns_name, "www.example.com"));
    /* DNS responses, zero/multiple questions, and truncated names must not
       be reported as successfully extracted query metadata. */
    {
        unsigned char bad_dns[sizeof dns];
        memcpy(bad_dns, dns, sizeof dns);
        bad_dns[2] = 0x81; /* QR=response */
        assert(!arids_appmeta_extract(17, 53000, 53, bad_dns, sizeof bad_dns, &meta));
        memcpy(bad_dns, dns, sizeof dns);
        bad_dns[5] = 0; /* QDCOUNT=0 */
        assert(!arids_appmeta_extract(17, 53000, 53, bad_dns, sizeof bad_dns, &meta));
        memcpy(bad_dns, dns, sizeof dns);
        bad_dns[5] = 2; /* QDCOUNT=2, parser intentionally supports one question */
        assert(!arids_appmeta_extract(17, 53000, 53, bad_dns, sizeof bad_dns, &meta));
        assert(!arids_appmeta_extract(17, 53000, 53, dns, 20, &meta)); /* truncated label */
    }
    unsigned char tls[160];
    size_t tn = 0;
    tls[tn++] = 22;
    tls[tn++] = 3;
    tls[tn++] = 3;
    size_t rec_len = tn;
    tn += 2;
    tls[tn++] = 1;
    size_t hs_len = tn;
    tn += 3;
    tls[tn++] = 3;
    tls[tn++] = 3;
    memset(tls + tn, 0, 32);
    tn += 32;
    tls[tn++] = 0;
    tls[tn++] = 0;
    tls[tn++] = 2;
    tls[tn++] = 0x13;
    tls[tn++] = 1;
    tls[tn++] = 1;
    tls[tn++] = 0;
    tls[tn++] = 0;
    tls[tn++] = 20;
    tls[tn++] = 0;
    tls[tn++] = 0;
    tls[tn++] = 0;
    tls[tn++] = 16;
    tls[tn++] = 0;
    tls[tn++] = 14;
    tls[tn++] = 0;
    tls[tn++] = 0;
    tls[tn++] = 11;
    memcpy(tls + tn, "example.com", 11);
    tn += 11;
    size_t hlen = tn - hs_len - 4;
    tls[hs_len] = (unsigned char)(hlen >> 16);
    tls[hs_len + 1] = (unsigned char)(hlen >> 8);
    tls[hs_len + 2] = (unsigned char)hlen;
    size_t rlen = tn - 5;
    tls[rec_len] = (unsigned char)(rlen >> 8);
    tls[rec_len + 1] = (unsigned char)rlen;
    assert(arids_appmeta_extract(6, 50001, 443, tls, tn, &meta));
    assert(!strcmp(meta.protocol, "TLS") && !strcmp(meta.sni, "example.com"));
    const char *pats[] = {"union select", "<script", "powershell -enc"};
    assert(arids_ac_build(pats, 3) == 0);
    assert(arids_ac_match((const unsigned char *)"xx UNION SELECT name", 20));
    assert(!arids_ac_match((const unsigned char *)"ordinary web request", 21));
    unsigned char ip[40] = {0x60, 0, 0, 0, 0, 0, 6, 64};
    ip[8] = 0x20;
    ip[9] = 1;
    ip[10] = 0x0d;
    ip[11] = 0xb8;
    ip[23] = 1;
    ip[24] = 0x20;
    ip[25] = 1;
    ip[26] = 0x0d;
    ip[27] = 0xb8;
    ip[39] = 2;
    unsigned char a[16], b[16], proto = 0;
    size_t off = 0;
    int nf = 0, more = 0, frag_bad = 0, frag_present = 0;
    uint32_t frag_id = 0, frag_off = 0, frag_len = 0;
    uint8_t frag_proto = 0;
    assert(arids_ipv6_parse(ip, sizeof ip, a, b, &proto, &off, &nf,
                            &frag_id, &frag_off, &frag_len, &more, &frag_bad, &frag_present, &frag_proto));
    assert(proto == 6 && off == 40 && !nf && !frag_present);
    unsigned char frag[48] = {0x60, 0, 0, 0, 0, 8, 44, 64};
    memcpy(frag + 8, ip + 8, 32);
    frag[40] = 6;
    frag[42] = 0;
    frag[43] = 8;
    assert(arids_ipv6_parse(frag, sizeof frag, a, b, &proto, &off, &nf,
                            &frag_id, &frag_off, &frag_len, &more, &frag_bad, &frag_present, &frag_proto));
    assert(proto == 6 && off == 48 && nf && frag_present && frag_off == 8);
    /* Reserved fragment-header bits are surfaced as an anomaly. */
    frag[43] = 2;
    assert(arids_ipv6_parse(frag, sizeof frag, a, b, &proto, &off, &nf,
                            &frag_id, &frag_off, &frag_len, &more, &frag_bad, &frag_present, &frag_proto));
    assert(frag_bad);
    assert(!arids_ipv6_parse(frag, 43, a, b, &proto, &off, &nf,
                             &frag_id, &frag_off, &frag_len, &more, &frag_bad, &frag_present, &frag_proto));
    /* Atomic fragments (offset=0, M=0) still have a fragment header. */
    frag[43] = 0;
    frag[5] = 8;
    assert(arids_ipv6_parse(frag, sizeof frag, a, b, &proto, &off, &nf,
                            &frag_id, &frag_off, &frag_len, &more, &frag_bad, &frag_present, &frag_proto));
    assert(frag_present && !nf && !more);
    /* Extension headers after Fragment Header must retain one fragment key. */
    unsigned char extfrag[64] = {0x60, 0, 0, 0, 0, 24, 44, 64};
    memcpy(extfrag + 8, ip + 8, 32);
    extfrag[40] = 60; /* Destination Options follows Fragment Header. */
    extfrag[48] = 6;  /* TCP follows Destination Options. */
    extfrag[49] = 0;
    assert(arids_ipv6_parse(extfrag, sizeof extfrag, a, b, &proto, &off, &nf,
                            &frag_id, &frag_off, &frag_len, &more, &frag_bad, &frag_present, &frag_proto));
    assert(frag_present && frag_proto == 60 && proto == 6 && off == 56);
    extfrag[42] = 0;
    extfrag[43] = 8; /* Non-first fragment offset = 8 bytes. */
    assert(arids_ipv6_parse(extfrag, sizeof extfrag, a, b, &proto, &off, &nf,
                            &frag_id, &frag_off, &frag_len, &more, &frag_bad, &frag_present, &frag_proto));
    assert(nf && frag_proto == 60 && proto == 60);
    unsigned char s[16] = {0}, d[16] = {0}, out[64];
    const unsigned char x[] = "union ", y[] = "select";
    assert(arids_tcp_reasm_feed(s, d, 1234, 80, 100, 0x02, NULL, 0, 1, out, sizeof out) == 0);
    assert(arids_tcp_reasm_feed(s, d, 1234, 80, 101, 0x10, x, sizeof x - 1, 2, out, sizeof out) == sizeof x - 1);
    assert(arids_tcp_reasm_feed(s, d, 1234, 80, 107, 0x18, y, sizeof y - 1, 3, out, sizeof out) ==
           sizeof x + sizeof y - 2);
    assert(arids_ac_match(out, sizeof x + sizeof y - 2)); /* signature spans TCP segments */
    unsigned char s2[16] = {1}, d2[16] = {2};
    assert(arids_tcp_reasm_feed(s2, d2, 2222, 80, 500, 0x02, NULL, 0, 10, out, sizeof out) == 0);
    assert(arids_tcp_reasm_feed(s2, d2, 2222, 80, 506, 0x18, (const unsigned char *)"world", 5, 11, out, sizeof out) ==
           0); /* held behind gap */
    assert(arids_tcp_reasm_feed(s2, d2, 2222, 80, 501, 0x18, (const unsigned char *)"hello", 5, 12, out, sizeof out) ==
           10);
    assert(!memcmp(out, "helloworld", 10));
    /* TCP serial-number arithmetic must handle 32-bit sequence wraparound. */
    {
        unsigned char sw[16] = {9}, dw[16] = {8};
        assert(arids_tcp_reasm_feed(sw, dw, 3333, 80, 0xfffffffeu, 0x02, NULL, 0, 30, out, sizeof out) == 0);
        assert(arids_tcp_reasm_feed(sw, dw, 3333, 80, 0xffffffffu, 0x18,
                                    (const unsigned char *)"ab", 2, 31, out, sizeof out) == 2);
        assert(!memcmp(out, "ab", 2));
        assert(arids_tcp_reasm_feed(sw, dw, 3333, 80, 1u, 0x18,
                                    (const unsigned char *)"cd", 2, 32, out, sizeof out) == 4);
        assert(!memcmp(out, "abcd", 4));
    }
    unsigned char s3[16] = {3}, d3[16] = {4};
    assert(arids_tcp_reasm_feed(s3, d3, 3333, 80, 1000, 0x02, NULL, 0, 20, out, sizeof out) == 0);
    assert(arids_tcp_reasm_feed(s3, d3, 3333, 80, 1001, 0x18, (const unsigned char *)"abcdef", 6, 21, out,
                                sizeof out) == 6);
    assert(arids_tcp_reasm_feed(s3, d3, 3333, 80, 1004, 0x18, (const unsigned char *)"defghi", 6, 22, out,
                                sizeof out) == 9);
    assert(!memcmp(out, "abcdefghi", 9)); /* matching partial retransmission overlap */
    assert(arids_tcp_reasm_feed(s3, d3, 3333, 80, 1004, 0x18, (const unsigned char *)"XXXghi", 6, 23, out,
                                sizeof out) == 0); /* conflicting overlap rejected */
    /* IPv6 identity must be collision-free even for adversarially similar addresses. */
    {
        enum { N = 20000 };
        static uint32_t ids[N];
        for (int i = 0; i < N; i++) {
            uint8_t a[16] = {0x20, 0x01, 0x0d, 0xb8};
            a[12] = (uint8_t)(i >> 24);
            a[13] = (uint8_t)(i >> 16);
            a[14] = (uint8_t)(i >> 8);
            a[15] = (uint8_t)i;
            ids[i] = arids_ipv6_id(a);
            assert(ids[i] & 0x80000000u);
        }
        for (int i = 1; i < N; i++)
            assert(ids[i] != ids[i - 1] && ids[i] > ids[i - 1]); /* strictly increasing, never reused */
        uint8_t last[16] = {0x20, 0x01, 0x0d, 0xb8};
        last[14] = (uint8_t)((N - 1) >> 8);
        last[15] = (uint8_t)(N - 1);
        assert(arids_ipv6_id(last) == ids[N - 1]); /* stable for a live address */
        char txt[64];
        assert(arids_ipv6_text(ids[N - 1], txt, sizeof txt) && !strcmp(txt, "2001:db8::4e1f"));
    }

    /* IPv4: out-of-order fragments reconstruct one complete datagram. */
    {
        uint8_t f0[28] = {0x45,0,0,28,0x12,0x34,0x20,0,64,17,0,0,192,0,2,1,192,0,2,2};
        uint8_t f1[28] = {0x45,0,0,28,0x12,0x34,0,1,64,17,0,0,192,0,2,1,192,0,2,2};
        uint8_t outip[128]; size_t outn=0;
        for (int i=0;i<8;i++) f0[20+i]=(uint8_t)(i+1);
        for (int i=0;i<8;i++) f1[20+i]=(uint8_t)(i+9);
        assert(arids_ip_reasm_feed(f1,sizeof f1,12,100,outip,sizeof outip,&outn)==0);
        assert(arids_ip_reasm_feed(f0,sizeof f0,12,101,outip,sizeof outip,&outn)==2);
        assert(outn==36 && outip[2]==0 && outip[3]==36);
        assert((outip[6]&0x3f)==0 && outip[7]==0);
        for(int i=0;i<16;i++) assert(outip[20+i]==(uint8_t)(i+1));
        /* IPv4 header checksum is recomputed. */
        { uint32_t sum=0; for(int i=0;i<20;i+=2) sum += ((uint32_t)outip[i]<<8)|outip[i+1]; while(sum>>16) sum=(sum&0xffffu)+(sum>>16); assert((uint16_t)sum==0xffffu); }
    }
    /* IPv4 overlapping fragments are rejected and never normalized by guessing. */
    {
        uint8_t f0[28] = {0x45,0,0,28,0x12,0x35,0x20,0,64,17,0,0,192,0,2,1,192,0,2,2};
        uint8_t f1[28] = {0x45,0,0,28,0x12,0x35,0,0,64,17,0,0,192,0,2,1,192,0,2,2};
        uint8_t outip[128]; size_t outn=0;
        memset(f0+20,'A',8); memset(f1+20,'B',8);
        assert(arids_ip_reasm_feed(f0,sizeof f0,12,110,outip,sizeof outip,&outn)==0);
        assert(arids_ip_reasm_feed(f1,sizeof f1,12,111,outip,sizeof outip,&outn)==0);
        assert(arids_ip_reasm_feed(f0,sizeof f0,12,112,outip,sizeof outip,&outn)==0);
    }
    /* IPv6: remove Fragment Header, repair Payload Length, then expose UDP. */
    {
        uint8_t f0[56] = {0x60,0,0,0,0,16,44,64};
        uint8_t f1[52] = {0x60,0,0,0,0,12,44,64};
        uint8_t outip[128]; size_t outn=0;
        f0[8]=0x20; f0[9]=1; f0[23]=1; f0[24]=0x20; f0[25]=1; f0[39]=2;
        memcpy(f1+8,f0+8,32);
        f0[40]=17; f0[42]=0; f0[43]=1; f0[47]=7;
        f1[40]=17; f1[42]=0; f1[43]=8; f1[47]=7;
        for(int i=0;i<8;i++) f0[48+i]=(uint8_t)(0xa0+i);
        for(int i=0;i<4;i++) f1[48+i]=(uint8_t)(0xb0+i);
        assert(arids_ip_reasm_feed(f1,sizeof f1,12,120,outip,sizeof outip,&outn)==0);
        assert(arids_ip_reasm_feed(f0,sizeof f0,12,121,outip,sizeof outip,&outn)==2);
        assert(outn==52 && outip[6]==17 && outip[4]==0 && outip[5]==12);
        for(int i=0;i<8;i++) assert(outip[40+i]==(uint8_t)(0xa0+i));
        for(int i=0;i<4;i++) assert(outip[48+i]==(uint8_t)(0xb0+i));
    }

    puts("PASS Aho-Corasick, dual-stack CIDR, DNS/HTTP/TLS metadata, IPv6 parser, collision-free IPv6 ids and TCP "
         "overlap handling");
    return 0;
}
