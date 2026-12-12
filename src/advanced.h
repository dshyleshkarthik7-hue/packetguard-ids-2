#ifndef ARIDS_ADVANCED_H
#define ARIDS_ADVANCED_H
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#define ARIDS_REASM_MAX 4096
#define ARIDS_IP_REASM_FRAME (16384u + 65535u)
#define ARIDS_REASM_SLOTS 512
#define ARIDS_AC_MAX_NODES 4096
#define ARIDS_AC_MAX_PATTERNS 128
void arids_bl_reset(void);
int arids_bl_add(const char *cidr);
int arids_bl_match(const uint8_t addr[16], int family);
size_t arids_bl_count(void);
typedef struct {
    char protocol[8], method[12], host[256], path[256], sni[256], dns_name[256];
} AridsMeta;
int arids_appmeta_extract(uint8_t proto, uint16_t sport, uint16_t dport, const uint8_t *payload, size_t len,
                          AridsMeta *out);
int arids_ac_build(const char *const *patterns, size_t count);
int arids_ac_match(const uint8_t *data, size_t len);
void arids_ac_reset(void);
int arids_ipv6_parse(const uint8_t *packet, size_t captured, uint8_t src[16], uint8_t dst[16], uint8_t *proto,
                     size_t *l4off, int *nonfirst_fragment, uint32_t *fragment_id,
                     uint32_t *fragment_offset, uint32_t *fragment_length, int *more_fragments, int *fragment_bad, int *fragment_present, uint8_t *fragment_proto);
typedef struct {
    uint64_t reassembly_evictions, reassembly_drops, overlap_drops, queue_overflows, ipv6_map_evictions;
    uint64_t ip_frag_completed, ip_frag_drops, ip_frag_evictions, ip_frag_timeouts, ip_frag_overlaps;
    uint64_t ip_frag_completed, ip_frag_drops, ip_frag_evictions, ip_frag_timeouts, ip_frag_overlaps;
} AridsCapacityStats;
void arids_capacity_stats(AridsCapacityStats *out);
/* Returns 1 for unfragmented input, 0 while pending/rejected, 2 when out is a
   complete reconstructed Ethernet/raw/SLL frame. */
int arids_ip_reasm_feed(const uint8_t *frame, size_t caplen, int dlt, time_t now,
                        uint8_t *out, size_t outcap, size_t *outlen);
void arids_ip_reasm_stats(uint64_t *completed, uint64_t *drops, uint64_t *evictions,
                          uint64_t *timeouts, uint64_t *overlaps);
uint32_t arids_ipv6_id(const uint8_t addr[16]);
int arids_ipv6_text(uint32_t id, char *out, size_t outlen);
size_t arids_tcp_reasm_feed(const uint8_t src[16], const uint8_t dst[16], uint16_t sport, uint16_t dport, uint32_t seq,
                            uint8_t flags, const uint8_t *data, size_t len, time_t now, uint8_t *out, size_t outcap);
#endif
