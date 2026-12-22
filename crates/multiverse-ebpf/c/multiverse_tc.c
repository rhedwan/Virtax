// SPDX-License-Identifier: MIT
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
struct mv_icmphdr {
    __u8  type;
    __u8  code;
    __u16 checksum;
    __u16 id;
    __u16 sequence;
};
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define PREFIX_MASK_BE bpf_htonl(0xFFFFFF00U)
#define HOST_MASK_BE   bpf_htonl(0x000000FFU)

#define IP_CSUM_OFF    (ETH_HLEN + 10)
#define IP_SRC_OFF     (ETH_HLEN + 12)
#define IP_DST_OFF     (ETH_HLEN + 16)

#define DIR_EGRESS  1
#define DIR_INGRESS 2

#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_ACK 0x10

struct mv_config {
    __u32 current_prefix;   // network byte order: a.b.c.0
    __u32 current_self_ip;  // network byte order: a.b.c.H
    __u32 self_host;        // host byte order: H (0..255)
    __u32 quiesce;          // 1 = drop peer egress during global-cut barrier
    __u32 active;           // 1 = translation & chaos enabled
    __u32 pad;
};

struct flow_key {
    __u8  proto;
    __u8  peer_host;
    __u16 local_port;   // network byte order
    __u16 remote_port;  // network byte order
    __u16 pad;
};

struct flow_val {
    __u32 sock_local_ip;   // network byte order
    __u32 sock_remote_ip;  // network byte order
};

struct listen_key {
    __u8  proto;
    __u8  pad;
    __u16 local_port;  // network byte order
};

struct chaos_key {
    __u8  peer_host;   // 0 = wildcard all peers
    __u8  direction;   // 1 = egress, 2 = ingress
    __u16 port;        // network byte order; 0 = wildcard all ports
};

struct chaos_rule {
    __u32 drop_ppm;    // 0..=1_000_000 (1_000_000 = 100% drop/partition)
    __u32 flags;       // bit 0 = enabled
};

struct peer_stats {
    __u64 tx_pkts;
    __u64 rx_pkts;
    __u64 tx_rewritten;
    __u64 rx_rewritten;
    __u64 tx_dropped;
    __u64 rx_dropped;
    __u64 tx_bytes;
    __u64 rx_bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct mv_config);
} CONFIG_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} ANCESTRAL_PREFIXES SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} FLOW_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct listen_key);
    __type(value, __u32);
} LISTEN_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct chaos_key);
    __type(value, struct chaos_rule);
} CHAOS_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct peer_stats);
} STATS_MAP SEC(".maps");

static __always_inline void record_stat(
    __u32 peer_host,
    int is_egress,
    int rewritten,
    int dropped,
    __u64 bytes
) {
    struct peer_stats *st = bpf_map_lookup_elem(&STATS_MAP, &peer_host);
    if (!st) {
        struct peer_stats zero = {};
        if (is_egress) {
            zero.tx_pkts = 1;
            zero.tx_bytes = bytes;
            if (rewritten) zero.tx_rewritten = 1;
            if (dropped) zero.tx_dropped = 1;
        } else {
            zero.rx_pkts = 1;
            zero.rx_bytes = bytes;
            if (rewritten) zero.rx_rewritten = 1;
            if (dropped) zero.rx_dropped = 1;
        }
        bpf_map_update_elem(&STATS_MAP, &peer_host, &zero, BPF_NOEXIST);
        return;
    }
    if (is_egress) {
        __sync_fetch_and_add(&st->tx_pkts, 1);
        __sync_fetch_and_add(&st->tx_bytes, bytes);
        if (rewritten) __sync_fetch_and_add(&st->tx_rewritten, 1);
        if (dropped) __sync_fetch_and_add(&st->tx_dropped, 1);
    } else {
        __sync_fetch_and_add(&st->rx_pkts, 1);
        __sync_fetch_and_add(&st->rx_bytes, bytes);
        if (rewritten) __sync_fetch_and_add(&st->rx_rewritten, 1);
        if (dropped) __sync_fetch_and_add(&st->rx_dropped, 1);
    }
}

static __always_inline int check_chaos_one(__u8 peer_host, __u8 dir, __u16 port) {
    struct chaos_key ck = {
        .peer_host = peer_host,
        .direction = dir,
        .port = port,
    };
    struct chaos_rule *rule = bpf_map_lookup_elem(&CHAOS_MAP, &ck);
    if (!rule || !(rule->flags & 1U) || rule->drop_ppm == 0) {
        return 0;
    }
    if (rule->drop_ppm >= 1000000U) {
        return 1;
    }
    __u32 r = bpf_get_prandom_u32() % 1000000U;
    return r < rule->drop_ppm;
}

static __always_inline int should_drop_chaos(__u8 peer_host, __u8 dir, __u16 port) {
    if (port != 0 && check_chaos_one(peer_host, dir, port)) return 1;
    if (check_chaos_one(peer_host, dir, 0)) return 1;
    if (port != 0 && check_chaos_one(0, dir, port)) return 1;
    if (check_chaos_one(0, dir, 0)) return 1;
    return 0;
}

static __always_inline int rewrite_l3_l4(
    struct __sk_buff *skb,
    __u8 proto,
    __u32 ip_hdr_len,
    __u32 old_saddr,
    __u32 new_saddr,
    __u32 old_daddr,
    __u32 new_daddr
) {
    __u32 l4_csum_off = 0;
    __u64 l4_flags = 0;
    int has_l4_csum = 0;

    if (proto == IPPROTO_TCP) {
        l4_csum_off = ETH_HLEN + ip_hdr_len + 16; // offsetof(struct tcphdr, check)
        l4_flags = BPF_F_PSEUDO_HDR | sizeof(__u32);
        has_l4_csum = 1;
    } else if (proto == IPPROTO_UDP) {
        l4_csum_off = ETH_HLEN + ip_hdr_len + 6;  // offsetof(struct udphdr, check)
        l4_flags = BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 | sizeof(__u32);
        has_l4_csum = 1;
    }

    if (old_saddr != new_saddr) {
        if (has_l4_csum) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_saddr, new_saddr, l4_flags) < 0)
                return -1;
        }
        if (bpf_l3_csum_replace(skb, IP_CSUM_OFF, old_saddr, new_saddr, sizeof(__u32)) < 0)
            return -1;
        if (bpf_skb_store_bytes(skb, IP_SRC_OFF, &new_saddr, sizeof(__u32), 0) < 0)
            return -1;
    }

    if (old_daddr != new_daddr) {
        if (has_l4_csum) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_daddr, new_daddr, l4_flags) < 0)
                return -1;
        }
        if (bpf_l3_csum_replace(skb, IP_CSUM_OFF, old_daddr, new_daddr, sizeof(__u32)) < 0)
            return -1;
        if (bpf_skb_store_bytes(skb, IP_DST_OFF, &new_daddr, sizeof(__u32), 0) < 0)
            return -1;
    }

    return 0;
}

SEC("classifier")
int mv_tc_egress(struct __sk_buff *skb) {
    __u32 zero = 0;
    struct mv_config *cfg = bpf_map_lookup_elem(&CONFIG_MAP, &zero);
    if (!cfg || !cfg->active) {
        return TC_ACT_OK;
    }

    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0) {
        return TC_ACT_OK;
    }
    if (eth.h_proto != bpf_htons(ETH_P_IP)) {
        return TC_ACT_OK;
    }

    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, ETH_HLEN, &iph, sizeof(iph)) < 0) {
        return TC_ACT_OK;
    }
    if (iph.version != 4 || iph.ihl < 5) {
        return TC_ACT_OK;
    }

    __u32 ip_hdr_len = (__u32)iph.ihl * 4U;
    __u32 saddr = iph.saddr;
    __u32 daddr = iph.daddr;
    __u32 src_prefix = saddr & PREFIX_MASK_BE;
    __u32 dst_prefix = daddr & PREFIX_MASK_BE;

    int dst_is_current = (dst_prefix == cfg->current_prefix);
    int dst_is_ancestral = (!dst_is_current && bpf_map_lookup_elem(&ANCESTRAL_PREFIXES, &dst_prefix) != 0);
    int src_is_ancestral = (src_prefix != cfg->current_prefix && bpf_map_lookup_elem(&ANCESTRAL_PREFIXES, &src_prefix) != 0);

    // Only intercept cluster peer traffic (current branch or ancestral branch)
    if (!dst_is_current && !dst_is_ancestral) {
        return TC_ACT_OK;
    }

    __u8 peer_host = (__u8)(bpf_ntohl(daddr) & 0xFFU);
    if (cfg->quiesce) {
        record_stat(peer_host, 1, 0, 1, skb->len);
        return TC_ACT_SHOT;
    }

    __u8 proto = iph.protocol;
    __u16 local_port = 0;
    __u16 remote_port = 0;
    __u8 tcp_flags = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr th;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &th, sizeof(th)) < 0) {
            return TC_ACT_OK;
        }
        local_port = th.source;
        remote_port = th.dest;
        __u8 raw_flags = 0;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len + 13, &raw_flags, 1) == 0) {
            tcp_flags = raw_flags;
        }
    } else if (proto == IPPROTO_UDP) {
        struct udphdr uh;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &uh, sizeof(uh)) < 0) {
            return TC_ACT_OK;
        }
        local_port = uh.source;
        remote_port = uh.dest;
    } else if (proto == IPPROTO_ICMP) {
        struct mv_icmphdr ih;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &ih, sizeof(ih)) < 0) {
            return TC_ACT_OK;
        }
        local_port = ih.id;
        remote_port = 0;
    }

    if (should_drop_chaos(peer_host, DIR_EGRESS, remote_port)) {
        record_stat(peer_host, 1, 0, 1, skb->len);
        return TC_ACT_SHOT;
    }

    __u32 new_saddr = saddr;
    __u32 new_daddr = daddr;
    int is_pure_syn = (proto == IPPROTO_TCP) && ((tcp_flags & TCP_FLAG_SYN) != 0) && ((tcp_flags & TCP_FLAG_ACK) == 0);

    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == IPPROTO_ICMP) {
        struct flow_key fkey = {
            .proto = proto,
            .peer_host = peer_host,
            .local_port = local_port,
            .remote_port = remote_port,
            .pad = 0,
        };

        if (src_is_ancestral || dst_is_ancestral) {
            struct flow_val fval = {
                .sock_local_ip = saddr,
                .sock_remote_ip = daddr,
            };
            bpf_map_update_elem(&FLOW_MAP, &fkey, &fval, BPF_ANY);
            new_saddr = cfg->current_self_ip;
            new_daddr = cfg->current_prefix | bpf_htonl((__u32)peer_host);
        } else if (is_pure_syn) {
            // Fresh native post-fork TCP SYN on current branch: clear any stale port-reused flow.
            bpf_map_delete_elem(&FLOW_MAP, &fkey);
        } else {
            struct flow_val *fval = bpf_map_lookup_elem(&FLOW_MAP, &fkey);
            if (fval && (fval->sock_local_ip != cfg->current_self_ip || (fval->sock_remote_ip & PREFIX_MASK_BE) != cfg->current_prefix)) {
                // Only rewrite if this packet actually came from the tracked ancestral socket
                if (saddr == fval->sock_local_ip && daddr == fval->sock_remote_ip) {
                    new_saddr = cfg->current_self_ip;
                    new_daddr = cfg->current_prefix | bpf_htonl((__u32)peer_host);
                }
            }
        }
    }

    int rewritten = 0;
    if (new_saddr != saddr || new_daddr != daddr) {
        if (rewrite_l3_l4(skb, proto, ip_hdr_len, saddr, new_saddr, daddr, new_daddr) < 0) {
            return TC_ACT_OK;
        }
        rewritten = 1;
    }

    record_stat(peer_host, 1, rewritten, 0, skb->len);
    return TC_ACT_OK;
}

SEC("classifier")
int mv_tc_ingress(struct __sk_buff *skb) {
    __u32 zero = 0;
    struct mv_config *cfg = bpf_map_lookup_elem(&CONFIG_MAP, &zero);
    if (!cfg || !cfg->active) {
        return TC_ACT_OK;
    }

    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0) {
        return TC_ACT_OK;
    }
    if (eth.h_proto != bpf_htons(ETH_P_IP)) {
        return TC_ACT_OK;
    }

    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, ETH_HLEN, &iph, sizeof(iph)) < 0) {
        return TC_ACT_OK;
    }
    if (iph.version != 4 || iph.ihl < 5) {
        return TC_ACT_OK;
    }

    __u32 ip_hdr_len = (__u32)iph.ihl * 4U;
    __u32 saddr = iph.saddr;
    __u32 daddr = iph.daddr;
    __u32 src_prefix = saddr & PREFIX_MASK_BE;

    // While quiesced (frozen inside a Point before AfterStartFromPoint flips current_prefix),
    // drop any peer packets in the same /24 so Linux TCP never emits a spurious RST during
    // the brief window between Virtax init updating eth0 and the guest hook completing.
    if (cfg->quiesce) {
        __u32 dst_prefix = daddr & PREFIX_MASK_BE;
        if (src_prefix == dst_prefix && saddr != bpf_htonl(0x0A400001U)) {
            return TC_ACT_SHOT;
        }
    }

    // Only intercept traffic from peers in our current branch network addressed to us
    if (daddr != cfg->current_self_ip || src_prefix != cfg->current_prefix) {
        return TC_ACT_OK;
    }

    __u8 peer_host = (__u8)(bpf_ntohl(saddr) & 0xFFU);
    __u8 proto = iph.protocol;
    __u16 local_port = 0;
    __u16 remote_port = 0;
    __u8 tcp_flags = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr th;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &th, sizeof(th)) < 0) {
            return TC_ACT_OK;
        }
        remote_port = th.source;
        local_port = th.dest;
        __u8 raw_flags = 0;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len + 13, &raw_flags, 1) == 0) {
            tcp_flags = raw_flags;
        }
    } else if (proto == IPPROTO_UDP) {
        struct udphdr uh;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &uh, sizeof(uh)) < 0) {
            return TC_ACT_OK;
        }
        remote_port = uh.source;
        local_port = uh.dest;
    } else if (proto == IPPROTO_ICMP) {
        struct mv_icmphdr ih;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &ih, sizeof(ih)) < 0) {
            return TC_ACT_OK;
        }
        local_port = ih.id;
        remote_port = 0;
    }

    if (should_drop_chaos(peer_host, DIR_INGRESS, local_port)) {
        record_stat(peer_host, 0, 0, 1, skb->len);
        return TC_ACT_SHOT;
    }

    __u32 new_saddr = saddr;
    __u32 new_daddr = daddr;
    int is_pure_syn = (proto == IPPROTO_TCP) && ((tcp_flags & TCP_FLAG_SYN) != 0) && ((tcp_flags & TCP_FLAG_ACK) == 0);

    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == IPPROTO_ICMP) {
        struct flow_key fkey = {
            .proto = proto,
            .peer_host = peer_host,
            .local_port = local_port,
            .remote_port = remote_port,
            .pad = 0,
        };

        if (is_pure_syn) {
            struct listen_key lkey = {
                .proto = proto,
                .pad = 0,
                .local_port = local_port,
            };
            __u32 *bound_ip = bpf_map_lookup_elem(&LISTEN_MAP, &lkey);
            if (bound_ip && *bound_ip != 0 && *bound_ip != cfg->current_self_ip) {
                __u32 bound_prefix = (*bound_ip) & PREFIX_MASK_BE;
                new_daddr = *bound_ip;
                new_saddr = bound_prefix | bpf_htonl((__u32)peer_host);
                struct flow_val fval = {
                    .sock_local_ip = new_daddr,
                    .sock_remote_ip = new_saddr,
                };
                bpf_map_update_elem(&FLOW_MAP, &fkey, &fval, BPF_ANY);
            } else {
                // Native incoming SYN on current branch: clear any stale port-reused flow.
                bpf_map_delete_elem(&FLOW_MAP, &fkey);
            }
        } else {
            struct flow_val *fval = bpf_map_lookup_elem(&FLOW_MAP, &fkey);
            if (fval) {
                new_daddr = fval->sock_local_ip;
                new_saddr = fval->sock_remote_ip;
            } else if (proto == IPPROTO_UDP) {
                struct listen_key lkey = {
                    .proto = proto,
                    .pad = 0,
                    .local_port = local_port,
                };
                __u32 *bound_ip = bpf_map_lookup_elem(&LISTEN_MAP, &lkey);
                if (bound_ip && *bound_ip != 0 && *bound_ip != cfg->current_self_ip) {
                    __u32 bound_prefix = (*bound_ip) & PREFIX_MASK_BE;
                    new_daddr = *bound_ip;
                    new_saddr = bound_prefix | bpf_htonl((__u32)peer_host);
                    struct flow_val nf = {
                        .sock_local_ip = new_daddr,
                        .sock_remote_ip = new_saddr,
                    };
                    bpf_map_update_elem(&FLOW_MAP, &fkey, &nf, BPF_ANY);
                }
            }
        }
    }

    int rewritten = 0;
    if (new_saddr != saddr || new_daddr != daddr) {
        if (rewrite_l3_l4(skb, proto, ip_hdr_len, saddr, new_saddr, daddr, new_daddr) < 0) {
            return TC_ACT_OK;
        }
        rewritten = 1;
    }

    record_stat(peer_host, 0, rewritten, 0, skb->len);
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
