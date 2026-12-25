// SPDX-License-Identifier: MIT
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/errno.h>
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

#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_ACK 0x10

// Which fields of a cut_entry hold a value. A sequence number of zero is valid.
#define LEDGER_SND      (1U << 0)
#define LEDGER_RCV      (1U << 1)
#define LEDGER_ACK_OUT  (1U << 2)
#define LEDGER_ACK_IN   (1U << 3)
#define LEDGER_FIN_OUT  (1U << 4)
#define LEDGER_FIN_IN   (1U << 5)
#define LEDGER_RST      (1U << 6)
#define LEDGER_SYN_OUT  (1U << 7)
#define LEDGER_SYN_IN   (1U << 8)

#define CHAOS_FLAG_ENABLED  (1U << 0)
#define CHAOS_FLAG_TCP_RST  (1U << 1)
#define CHAOS_FLAG_FLAP     (1U << 2)
#define CHAOS_FLAG_AFTER_N  (1U << 3)

#define CHAOS_ACT_PASS      0
#define CHAOS_ACT_DROP      1
#define CHAOS_ACT_TCP_RST   2

struct mv_config {
    __u32 current_prefix;   // network byte order: a.b.c.0
    __u32 current_self_ip;  // network byte order: a.b.c.H
    __u32 self_host;        // host byte order: H (0..255)
    __u32 quiesce;          // 1 = drop data-plane ingress and egress during checkpoint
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
    __u32 drop_ppm;           // 0..=1_000_000 (1_000_000 = 100% fault rate)
    __u32 flags;              // bitmask of CHAOS_FLAG_*
    __u32 flap_period_ms;     // cycle length when CHAOS_FLAG_FLAP is set
    __u32 flap_down_ms;       // active fault window inside each cycle
    __u32 trigger_after_pkts; // pass first N matched packets before activating
    __u32 seen_pkts;          // atomic packet counter for CHAOS_FLAG_AFTER_N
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

// What one TCP connection between branch members has carried through this
// guest's eth0, in sequence space. Every packet that crosses the wire passes
// the sender's egress hook and the receiver's ingress hook, so a receiver can
// never hold more than its sender emitted. A pair of snapshots that breaks
// that rule is not a consistent cut. Updated only for packets that pass.
struct cut_entry {
    __u32 snd_hi;   // highest seq + len (+SYN, +FIN) sent
    __u32 rcv_hi;   // highest seq + len (+SYN, +FIN) received
    __u32 ack_out;  // highest ACK sent
    __u32 ack_in;   // highest ACK received
    __u32 tx_segs;
    __u32 rx_segs;
    __u32 flags;    // LEDGER_*
    __u32 syn_seq;  // sequence number of the pure SYN that opened this entry
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct mv_config);
} CONFIG_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct cut_entry);
} CUT_LEDGER SEC(".maps");

// Slot 0 counts ledger insertions that failed. A cut over a guest with a
// non-zero count cannot be verified.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} LEDGER_ERRORS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} ANCESTRAL_PREFIXES SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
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

// Slot 0 records map/update/translation failures. Slot 1 records parse
// failures and unsupported fragments. Never forward a half-rewritten packet.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} ERROR_COUNTS SEC(".maps");

static __always_inline int reject(__u32 slot) {
    __u64 *value = bpf_map_lookup_elem(&ERROR_COUNTS, &slot);
    if (value) __sync_fetch_and_add(value, 1);
    return TC_ACT_SHOT;
}

static __always_inline int remove_if_present(struct flow_key *key) {
    long rc = bpf_map_delete_elem(&FLOW_MAP, key);
    return rc == 0 || rc == -ENOENT;
}

// Consult the kernel only for tuple conflicts and incoming SYNs that match a
// previously pinned listener, never on the normal established path.
static __always_inline int tcp_state(struct __sk_buff *skb,
                                    const struct flow_key *key,
                                    const struct flow_val *old) {
    struct bpf_sock_tuple tuple = {};
    tuple.ipv4.saddr = old->sock_remote_ip;
    tuple.ipv4.daddr = old->sock_local_ip;
    tuple.ipv4.sport = key->remote_port;
    tuple.ipv4.dport = key->local_port;
    struct bpf_sock *sk = bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4),
                                             BPF_F_CURRENT_NETNS, 0);
    if (!sk) return BPF_TCP_CLOSE;
    __u32 state = sk->state;
    bpf_sk_release(sk);
    return state;
}

// A closed connection can leave an entry until the next checkpoint. A live
// ancestral connection must keep its mapping.
static __always_inline int tcp_in_use(struct __sk_buff *skb,
                                     const struct flow_key *key,
                                     const struct flow_val *old) {
    int state = tcp_state(skb, key, old);
    return state != BPF_TCP_LISTEN && state != BPF_TCP_TIME_WAIT && state != BPF_TCP_CLOSE;
}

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
        bpf_map_update_elem(&STATS_MAP, &peer_host, &zero, BPF_NOEXIST);
        // A racing insertion is harmless. Count this packet on the winner.
        st = bpf_map_lookup_elem(&STATS_MAP, &peer_host);
        if (!st) {
            reject(0);
            return;
        }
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

static __always_inline int seq_after(__u32 a, __u32 b) {
    return (__s32)(a - b) > 0;
}

static __always_inline void ledger_error(void) {
    __u32 slot = 0;
    __u64 *value = bpf_map_lookup_elem(&LEDGER_ERRORS, &slot);
    if (value) __sync_fetch_and_add(value, 1);
}

// One guest vCPU handles a flow's ingress, and the socket lock serializes its
// egress, so plain read-modify-write of an entry does not race in practice.
static __always_inline void ledger_tcp(
    __u8 peer_host,
    __u16 local_port,
    __u16 remote_port,
    int is_egress,
    __u8 tcp_flags,
    __u32 seq,
    __u32 ack,
    __u32 payload
) {
    struct flow_key key = {
        .proto = IPPROTO_TCP,
        .peer_host = peer_host,
        .local_port = local_port,
        .remote_port = remote_port,
        .pad = 0,
    };
    int pure_syn = (tcp_flags & TCP_FLAG_SYN) && !(tcp_flags & TCP_FLAG_ACK);
    __u32 syn_bit = is_egress ? LEDGER_SYN_OUT : LEDGER_SYN_IN;
    struct cut_entry *e = bpf_map_lookup_elem(&CUT_LEDGER, &key);
    // A new pure SYN on a known tuple opens a new connection. A retransmitted
    // SYN carries the same sequence number and keeps what was recorded.
    if (!e || (pure_syn && !((e->flags & syn_bit) && e->syn_seq == seq))) {
        struct cut_entry fresh = {};
        if (pure_syn) {
            fresh.flags = syn_bit;
            fresh.syn_seq = seq;
        }
        if (bpf_map_update_elem(&CUT_LEDGER, &key, &fresh, BPF_ANY) < 0) {
            ledger_error();
            return;
        }
        e = bpf_map_lookup_elem(&CUT_LEDGER, &key);
        if (!e) {
            ledger_error();
            return;
        }
    }
    __u32 end = seq + payload + ((tcp_flags & TCP_FLAG_SYN) ? 1 : 0) + ((tcp_flags & TCP_FLAG_FIN) ? 1 : 0);
    __u32 flags = e->flags;
    if (is_egress) {
        if (!(flags & LEDGER_SND) || seq_after(end, e->snd_hi)) e->snd_hi = end;
        flags |= LEDGER_SND;
        if (tcp_flags & TCP_FLAG_ACK) {
            if (!(flags & LEDGER_ACK_OUT) || seq_after(ack, e->ack_out)) e->ack_out = ack;
            flags |= LEDGER_ACK_OUT;
        }
        if (tcp_flags & TCP_FLAG_FIN) flags |= LEDGER_FIN_OUT;
        e->tx_segs += 1;
    } else {
        if (!(flags & LEDGER_RCV) || seq_after(end, e->rcv_hi)) e->rcv_hi = end;
        flags |= LEDGER_RCV;
        if (tcp_flags & TCP_FLAG_ACK) {
            if (!(flags & LEDGER_ACK_IN) || seq_after(ack, e->ack_in)) e->ack_in = ack;
            flags |= LEDGER_ACK_IN;
        }
        if (tcp_flags & TCP_FLAG_FIN) flags |= LEDGER_FIN_IN;
        e->rx_segs += 1;
    }
    if (tcp_flags & TCP_FLAG_RST) flags |= LEDGER_RST;
    e->flags = flags;
}

static __always_inline int check_chaos_one(__u8 peer_host, __u8 dir, __u16 port) {
    struct chaos_key ck = {
        .peer_host = peer_host,
        .direction = dir,
        .port = port,
    };
    struct chaos_rule *rule = bpf_map_lookup_elem(&CHAOS_MAP, &ck);
    if (!rule || !(rule->flags & CHAOS_FLAG_ENABLED)) {
        return CHAOS_ACT_PASS;
    }
    if (rule->flags & CHAOS_FLAG_FLAP) {
        __u32 period = rule->flap_period_ms;
        if (period == 0) {
            return CHAOS_ACT_PASS;
        }
        __u32 now_ms = (__u32)(bpf_ktime_get_ns() / 1000000ULL);
        __u32 phase = now_ms % period;
        if (phase >= rule->flap_down_ms) {
            return CHAOS_ACT_PASS;
        }
    }
    if (rule->flags & CHAOS_FLAG_AFTER_N) {
        __u32 prev = rule->seen_pkts;
        __sync_fetch_and_add(&rule->seen_pkts, 1);
        if (prev < rule->trigger_after_pkts) {
            return CHAOS_ACT_PASS;
        }
    }
    if (rule->drop_ppm == 0) {
        return CHAOS_ACT_PASS;
    }
    if (rule->drop_ppm < 1000000U) {
        __u32 r = bpf_get_prandom_u32() % 1000000U;
        if (r >= rule->drop_ppm) {
            return CHAOS_ACT_PASS;
        }
    }
    return (rule->flags & CHAOS_FLAG_TCP_RST) ? CHAOS_ACT_TCP_RST : CHAOS_ACT_DROP;
}

static __always_inline int eval_chaos(__u8 peer_host, __u8 dir, __u16 local_port, __u16 remote_port) {
    int act;
    if (remote_port != 0) {
        act = check_chaos_one(peer_host, dir, remote_port);
        if (act != CHAOS_ACT_PASS) return act;
    }
    if (local_port != 0 && local_port != remote_port) {
        act = check_chaos_one(peer_host, dir, local_port);
        if (act != CHAOS_ACT_PASS) return act;
    }
    act = check_chaos_one(peer_host, dir, 0);
    if (act != CHAOS_ACT_PASS) return act;
    if (remote_port != 0) {
        act = check_chaos_one(0, dir, remote_port);
        if (act != CHAOS_ACT_PASS) return act;
    }
    if (local_port != 0 && local_port != remote_port) {
        act = check_chaos_one(0, dir, local_port);
        if (act != CHAOS_ACT_PASS) return act;
    }
    return check_chaos_one(0, dir, 0);
}

static __always_inline int inject_tcp_rst(
    struct __sk_buff *skb,
    __u32 ip_hdr_len,
    __u8 tcp_flags
) {
    if (tcp_flags & TCP_FLAG_RST) {
        return 0;
    }
    __u32 flags_word_off = ETH_HLEN + ip_hdr_len + 12;
    __u32 l4_csum_off = ETH_HLEN + ip_hdr_len + 16;
    __u16 old_word = 0;
    if (bpf_skb_load_bytes(skb, flags_word_off, &old_word, sizeof(__u16)) < 0) {
        return -1;
    }
    __u8 new_flags = (tcp_flags & TCP_FLAG_ACK) ? (TCP_FLAG_RST | TCP_FLAG_ACK) : TCP_FLAG_RST;
    __u16 new_word = (old_word & bpf_htons(0xFF00)) | bpf_htons((__u16)new_flags);
    if (old_word != new_word) {
        if (bpf_l4_csum_replace(skb, l4_csum_off, old_word, new_word, sizeof(__u16)) < 0) {
            return -1;
        }
        if (bpf_skb_store_bytes(skb, flags_word_off, &new_word, sizeof(__u16), 0) < 0) {
            return -1;
        }
    }
    return 0;
}

// One's complement arithmetic on 16-bit words as stored (RFC 1071), so it
// works on network-order values without byte swaps.
static __always_inline __u16 csum_fold32(__u32 sum) {
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    return (__u16)sum;
}

// RFC 1624: a final checksum after a 32-bit field changes from `from` to `to`.
static __always_inline __u16 csum_update32(__u16 check, __u32 from, __u32 to) {
    __u32 sum = (__u16)~check;
    sum += (__u16)~(from & 0xffff) + (__u16)~(from >> 16);
    sum += (to & 0xffff) + (to >> 16);
    return (__u16)~csum_fold32(sum);
}

// The UDP pseudo-header sum that a CHECKSUM_PARTIAL UDP header holds.
static __always_inline __u16 udp_pseudo_sum(__u32 saddr, __u32 daddr, __u16 len_be) {
    __u32 sum = (saddr & 0xffff) + (saddr >> 16) + (daddr & 0xffff) + (daddr >> 16);
    sum += bpf_htons(IPPROTO_UDP) + len_be;
    return csum_fold32(sum);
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
    int final_udp = 0;
    __u16 udp_check = 0;

    if (proto == IPPROTO_TCP) {
        l4_csum_off = ETH_HLEN + ip_hdr_len + 16; // offsetof(struct tcphdr, check)
        l4_flags = BPF_F_PSEUDO_HDR | sizeof(__u32);
        has_l4_csum = 1;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr uh;
        l4_csum_off = ETH_HLEN + ip_hdr_len + 6;  // offsetof(struct udphdr, check)
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &uh, sizeof(uh)) < 0)
            return -1;
        udp_check = uh.check;
        if (udp_check == 0) {
            // IPv4 UDP without a checksum stays without one.
        } else if (skb->gso_size == 0 &&
                   udp_check != udp_pseudo_sum(old_saddr, old_daddr, uh.len)) {
            // A final checksum. A UDP tunnel such as VXLAN that leaves its
            // inner TCP checksum to the device fills the outer field with
            // local checksum offload, and the skb is CHECKSUM_PARTIAL for
            // the inner header. bpf_l4_csum_replace would update this field
            // as a partial pseudo-header sum and corrupt it.
            final_udp = 1;
        } else {
            l4_flags = BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 | sizeof(__u32);
            has_l4_csum = 1;
        }
    }

    if (final_udp) {
        __u16 check = csum_update32(csum_update32(udp_check, old_saddr, new_saddr),
                                    old_daddr, new_daddr);
        if (check == 0)
            check = 0xffff; // CSUM_MANGLED_0: 0 would mean no checksum
        if (bpf_skb_store_bytes(skb, l4_csum_off, &check, sizeof(check), BPF_F_RECOMPUTE_CSUM) < 0)
            return -1;
    }

    if (old_saddr != new_saddr) {
        if (has_l4_csum) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_saddr, new_saddr, l4_flags) < 0)
                return -1;
        }
        if (bpf_l3_csum_replace(skb, IP_CSUM_OFF, old_saddr, new_saddr, sizeof(__u32)) < 0)
            return -1;
        if (bpf_skb_store_bytes(skb, IP_SRC_OFF, &new_saddr, sizeof(__u32), BPF_F_INVALIDATE_HASH) < 0)
            return -1;
    }

    if (old_daddr != new_daddr) {
        if (has_l4_csum) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_daddr, new_daddr, l4_flags) < 0)
                return -1;
        }
        if (bpf_l3_csum_replace(skb, IP_CSUM_OFF, old_daddr, new_daddr, sizeof(__u32)) < 0)
            return -1;
        if (bpf_skb_store_bytes(skb, IP_DST_OFF, &new_daddr, sizeof(__u32), BPF_F_INVALIDATE_HASH) < 0)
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

    // Guest management is out of band. Block every eth0 frame, including
    // external traffic and traffic carrying an as-yet unknown child prefix.
    if (cfg->quiesce) return TC_ACT_SHOT;

    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0) {
        return reject(1);
    }
    if (eth.h_proto != bpf_htons(ETH_P_IP)) {
        return TC_ACT_OK;
    }

    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, ETH_HLEN, &iph, sizeof(iph)) < 0) {
        return reject(1);
    }
    if (iph.version != 4 || iph.ihl < 5) {
        return reject(1);
    }

    __u32 ip_hdr_len = (__u32)iph.ihl * 4U;
    __u32 saddr = iph.saddr;
    __u32 daddr = iph.daddr;
    __u32 src_prefix = saddr & PREFIX_MASK_BE;
    __u32 dst_prefix = daddr & PREFIX_MASK_BE;

    int dst_is_current = (dst_prefix == cfg->current_prefix);
    int dst_is_ancestral = (!dst_is_current && bpf_map_lookup_elem(&ANCESTRAL_PREFIXES, &dst_prefix) != 0);
    int src_is_ancestral = (src_prefix != cfg->current_prefix && bpf_map_lookup_elem(&ANCESTRAL_PREFIXES, &src_prefix) != 0);

    // Never emit a pinned ancestral source to unrelated networks. External
    // sockets cannot be preserved by the branch-local projection.
    if (!dst_is_current && !dst_is_ancestral) {
        return src_is_ancestral ? reject(0) : TC_ACT_OK;
    }
    if (saddr != cfg->current_self_ip &&
        (!src_is_ancestral || (bpf_ntohl(saddr) & 0xffU) != cfg->self_host)) return reject(0);

    __u8 peer_host = (__u8)(bpf_ntohl(daddr) & 0xFFU);

    // Fragmented datagrams cannot be looked up safely by transport ports.
    if ((iph.frag_off & bpf_htons(0x3fff)) ||
        bpf_ntohs(iph.tot_len) < ip_hdr_len ||
        bpf_ntohs(iph.tot_len) + ETH_HLEN > skb->len) return reject(1);
    __u32 l4_len = bpf_ntohs(iph.tot_len) - ip_hdr_len;
    __u8 proto = iph.protocol;
    __u16 local_port = 0;
    __u16 remote_port = 0;
    __u8 tcp_flags = 0;
    __u32 tcp_seq = 0;
    __u32 tcp_ack = 0;
    __u32 tcp_payload = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr th;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &th, sizeof(th)) < 0) {
            return reject(1);
        }
        local_port = th.source;
        remote_port = th.dest;
        __u8 raw_flags = 0;
        if (th.doff < 5 || th.doff * 4U > l4_len ||
            bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len + 13, &raw_flags, 1) < 0)
            return reject(1);
        tcp_flags = raw_flags;
        tcp_seq = bpf_ntohl(th.seq);
        tcp_ack = bpf_ntohl(th.ack_seq);
        tcp_payload = l4_len - th.doff * 4U;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr uh;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &uh, sizeof(uh)) < 0) {
            return reject(1);
        }
        if (bpf_ntohs(uh.len) < sizeof(uh) || bpf_ntohs(uh.len) > l4_len) return reject(1);
        local_port = uh.source;
        remote_port = uh.dest;
    } else if (proto == IPPROTO_ICMP) {
        struct mv_icmphdr ih;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &ih, sizeof(ih)) < 0) {
            return reject(1);
        }
        if (l4_len < sizeof(ih)) return reject(1);
        if (ih.type != 0 && ih.type != 8)
            return src_is_ancestral || dst_is_ancestral ? reject(1) : TC_ACT_OK;
        local_port = ih.id;
        remote_port = 0;
    }

    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP && proto != IPPROTO_ICMP
        && (src_is_ancestral || dst_is_ancestral)) return reject(1);

    int chaos_act = eval_chaos(peer_host, DIR_EGRESS, local_port, remote_port);
    if (chaos_act == CHAOS_ACT_DROP || (chaos_act == CHAOS_ACT_TCP_RST && proto != IPPROTO_TCP)) {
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

        struct flow_val *old = bpf_map_lookup_elem(&FLOW_MAP, &fkey);
        int conflict = old && (saddr != old->sock_local_ip || daddr != old->sock_remote_ip);
        if (proto == IPPROTO_TCP && old && conflict && tcp_in_use(skb, &fkey, old))
            return reject(0);
        if (src_is_ancestral || dst_is_ancestral) {
            struct flow_val fval = {
                .sock_local_ip = saddr,
                .sock_remote_ip = daddr,
            };
            if ((!old || conflict) && bpf_map_update_elem(&FLOW_MAP, &fkey, &fval, BPF_ANY) < 0)
                return reject(0);
            new_saddr = cfg->current_self_ip;
            new_daddr = cfg->current_prefix | bpf_htonl((__u32)peer_host);
        } else if (old && (is_pure_syn || conflict)) {
            // Clear a closed ancestral socket's mapping on native port reuse.
            if (!remove_if_present(&fkey)) return reject(0);
        }
    }

    int rewritten = 0;
    if (new_saddr != saddr || new_daddr != daddr) {
        if (rewrite_l3_l4(skb, proto, ip_hdr_len, saddr, new_saddr, daddr, new_daddr) < 0) {
            return reject(0);
        }
        rewritten = 1;
    }

    int faulted = 0;
    if (chaos_act == CHAOS_ACT_TCP_RST) {
        if (inject_tcp_rst(skb, ip_hdr_len, tcp_flags) < 0) {
            return reject(0);
        }
        faulted = 1;
    }

    if (proto == IPPROTO_TCP)
        ledger_tcp(peer_host, local_port, remote_port, 1,
                   faulted ? (tcp_flags | TCP_FLAG_RST) : tcp_flags,
                   tcp_seq, tcp_ack, tcp_payload);
    record_stat(peer_host, 1, rewritten, faulted, skb->len);
    return TC_ACT_OK;
}

SEC("classifier")
int mv_tc_ingress(struct __sk_buff *skb) {
    __u32 zero = 0;
    struct mv_config *cfg = bpf_map_lookup_elem(&CONFIG_MAP, &zero);
    if (!cfg || !cfg->active) {
        return TC_ACT_OK;
    }

    // Guest management is out of band. Block every eth0 frame, including
    // external traffic and traffic carrying an as-yet unknown child prefix.
    if (cfg->quiesce) return TC_ACT_SHOT;

    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0) {
        return reject(1);
    }
    if (eth.h_proto != bpf_htons(ETH_P_IP)) {
        return TC_ACT_OK;
    }

    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, ETH_HLEN, &iph, sizeof(iph)) < 0) {
        return reject(1);
    }
    if (iph.version != 4 || iph.ihl < 5) {
        return reject(1);
    }

    __u32 ip_hdr_len = (__u32)iph.ihl * 4U;
    __u32 saddr = iph.saddr;
    __u32 daddr = iph.daddr;
    __u32 src_prefix = saddr & PREFIX_MASK_BE;

    // A pin on lo also makes the ancestral IP locally routable. It must not
    // accept unprojected packets arriving on eth0.
    if (daddr != cfg->current_self_ip || src_prefix != cfg->current_prefix) {
        __u32 dst_prefix = daddr & PREFIX_MASK_BE;
        if (bpf_map_lookup_elem(&ANCESTRAL_PREFIXES, &dst_prefix) ||
            bpf_map_lookup_elem(&ANCESTRAL_PREFIXES, &src_prefix)) return reject(0);
        return TC_ACT_OK;
    }

    __u8 peer_host = (__u8)(bpf_ntohl(saddr) & 0xFFU);
    // Fragmented datagrams cannot be looked up safely by transport ports.
    if ((iph.frag_off & bpf_htons(0x3fff)) ||
        bpf_ntohs(iph.tot_len) < ip_hdr_len ||
        bpf_ntohs(iph.tot_len) + ETH_HLEN > skb->len) return reject(1);
    __u32 l4_len = bpf_ntohs(iph.tot_len) - ip_hdr_len;
    __u8 proto = iph.protocol;
    __u16 local_port = 0;
    __u16 remote_port = 0;
    __u8 tcp_flags = 0;
    __u32 tcp_seq = 0;
    __u32 tcp_ack = 0;
    __u32 tcp_payload = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr th;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &th, sizeof(th)) < 0) {
            return reject(1);
        }
        remote_port = th.source;
        local_port = th.dest;
        __u8 raw_flags = 0;
        if (th.doff < 5 || th.doff * 4U > l4_len ||
            bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len + 13, &raw_flags, 1) < 0)
            return reject(1);
        tcp_flags = raw_flags;
        tcp_seq = bpf_ntohl(th.seq);
        tcp_ack = bpf_ntohl(th.ack_seq);
        tcp_payload = l4_len - th.doff * 4U;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr uh;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &uh, sizeof(uh)) < 0) {
            return reject(1);
        }
        if (bpf_ntohs(uh.len) < sizeof(uh) || bpf_ntohs(uh.len) > l4_len) return reject(1);
        remote_port = uh.source;
        local_port = uh.dest;
    } else if (proto == IPPROTO_ICMP) {
        struct mv_icmphdr ih;
        if (bpf_skb_load_bytes(skb, ETH_HLEN + ip_hdr_len, &ih, sizeof(ih)) < 0) {
            return reject(1);
        }
        if (l4_len < sizeof(ih)) return reject(1);
        if (ih.type != 0 && ih.type != 8) return TC_ACT_OK;
        local_port = ih.id;
        remote_port = 0;
    }

    int chaos_act = eval_chaos(peer_host, DIR_INGRESS, local_port, remote_port);
    if (chaos_act == CHAOS_ACT_DROP || (chaos_act == CHAOS_ACT_TCP_RST && proto != IPPROTO_TCP)) {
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

        struct flow_val *fval = bpf_map_lookup_elem(&FLOW_MAP, &fkey);
        if (is_pure_syn && fval && tcp_in_use(skb, &fkey, fval)) {
            // A retransmitted SYN can race a checkpoint. Deliver it to the
            // existing tuple, not a newly selected wildcard listener.
            new_daddr = fval->sock_local_ip;
            new_saddr = fval->sock_remote_ip;
        } else if (is_pure_syn) {
            struct listen_key lkey = {
                .proto = proto,
                .pad = 0,
                .local_port = local_port,
            };
            __u32 *bound_ip = bpf_map_lookup_elem(&LISTEN_MAP, &lkey);
            // A listener may have restarted and rebound to the new IP since
            // discovery. Let that live listener win over a stale LISTEN_MAP.
            struct flow_val native = { .sock_local_ip = daddr, .sock_remote_ip = saddr };
            if (bound_ip && *bound_ip != 0 && *bound_ip != cfg->current_self_ip &&
                tcp_state(skb, &fkey, &native) != BPF_TCP_LISTEN) {
                __u32 bound_prefix = (*bound_ip) & PREFIX_MASK_BE;
                new_daddr = *bound_ip;
                new_saddr = bound_prefix | bpf_htonl((__u32)peer_host);
                struct flow_val fval = {
                    .sock_local_ip = new_daddr,
                    .sock_remote_ip = new_saddr,
                };
                if (bpf_map_update_elem(&FLOW_MAP, &fkey, &fval, BPF_ANY) < 0) return reject(0);
            } else {
                // Native incoming SYN on current branch: clear any stale port-reused flow.
                if (!remove_if_present(&fkey)) return reject(0);
            }
        } else {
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
                    if (bpf_map_update_elem(&FLOW_MAP, &fkey, &nf, BPF_ANY) < 0) return reject(0);
                }
            }
        }
    }

    int rewritten = 0;
    if (new_saddr != saddr || new_daddr != daddr) {
        if (rewrite_l3_l4(skb, proto, ip_hdr_len, saddr, new_saddr, daddr, new_daddr) < 0) {
            return reject(0);
        }
        rewritten = 1;
    }

    int faulted = 0;
    if (chaos_act == CHAOS_ACT_TCP_RST) {
        if (inject_tcp_rst(skb, ip_hdr_len, tcp_flags) < 0) {
            return reject(0);
        }
        faulted = 1;
    }

    if (proto == IPPROTO_TCP)
        ledger_tcp(peer_host, local_port, remote_port, 0,
                   faulted ? (tcp_flags | TCP_FLAG_RST) : tcp_flags,
                   tcp_seq, tcp_ack, tcp_payload);
    record_stat(peer_host, 0, rewritten, faulted, skb->len);
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
