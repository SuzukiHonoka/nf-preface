// SPDX-License-Identifier: GPL-2.0
/*
 * nf_preface.c - Zero-copy-friendly Netfilter single-packet DPI preface injector
 *
 * Injects a single low-TTL (or optional bad-checksum) decoy TCP PSH+ACK packet
 * carrying a whitelisted protocol preface (e.g. SSH-2.0 banner or HTTP/2 h2c
 * preface) to classify external internet flows into an unthrottled QoS class
 * on ISP DPI boxes:
 *
 *   - Outbound flows (IP_CT_ESTABLISHED): injects the decoy immediately BEFORE
 *     the first outgoing TCP payload packet (same seq/ack).
 *   - Inbound flows (IP_CT_ESTABLISHED_REPLY, inbound_synack=1): injects the
 *     decoy (seq = synack.seq + 1) immediately AFTER the outgoing SYN+ACK so
 *     the decoy reaches the ISP DPI box before the remote client's first
 *     payload packet (e.g. TLS ClientHello) arrives.
 *
 * Key design properties:
 *   - Runs strictly once per TCP flow (tracked via one atomic bit in ct->mark).
 *   - Lockless hot path (RCU payload + per-CPU stats, zero spinlocks in hook).
 *   - Never modifies or linearizes real data packets (preserves TSO/GSO/GRO
 *     and NIC TX checksum offload on 100% of real traffic).
 *   - Compatible with nftables flowtable offloading (injects on SYN+ACK or
 *     first payload packet before flow offload engages).
 *   - Automatically passes through all internal / private / LAN / loopback /
 *     Docker / WireGuard / Tailscale / CGNAT / IPv6 ULA & link-local traffic.
 *   - Zero checksum errors in default low-TTL mode (valid IP + TCP checksums).
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/percpu.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/random.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/tcp.h>
#include <net/checksum.h>
#include <net/netfilter/nf_conntrack.h>

#define NF_PREFACE_VERSION	"0.2.0"
#define NF_PREFACE_MAX_PAYLOAD	1400
#define NF_PREFACE_PROC_DIR	"nf_preface"

static const u8 preset_ssh[] = "SSH-2.0-OpenSSH_9.6\r\n";
static const u8 preset_h2c[] = {
	'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.', '0',
	'\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
	0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* ---------- Module Parameters ---------- */

static bool enabled = true;
module_param(enabled, bool, 0644);
MODULE_PARM_DESC(enabled, "Enable/disable preface injection at runtime (default: true)");

static bool auto_mode = true;
module_param(auto_mode, bool, 0644);
MODULE_PARM_DESC(auto_mode, "Auto-inject on external TCP flows; false = require skb->mark == fwmark (default: true)");

static bool inbound_synack = true;
module_param(inbound_synack, bool, 0644);
MODULE_PARM_DESC(inbound_synack, "Inject post-SYN+ACK decoy (seq+1) on accepted inbound external TCP flows (default: true)");

static bool skip_private = true;
module_param(skip_private, bool, 0644);
MODULE_PARM_DESC(skip_private, "Pass through internal/private/LAN/loopback/CGNAT/ULA/multicast traffic untouched (default: true)");

static unsigned int ttl = 3;
module_param(ttl, uint, 0644);
MODULE_PARM_DESC(ttl, "IPv4 TTL / IPv6 Hop Limit for the decoy packet (0 = keep original TTL; default: 3)");

static bool bad_csum = false;
module_param(bad_csum, bool, 0644);
MODULE_PARM_DESC(bad_csum, "Intentionally corrupt decoy TCP checksum so remote host drops it regardless of TTL (default: false)");

static unsigned int repeat = 1;
module_param(repeat, uint, 0644);
MODULE_PARM_DESC(repeat, "Number of decoy packets to send per connection (1..4, default: 1)");

static char oif[IFNAMSIZ];
module_param_string(oif, oif, sizeof(oif), 0444);
MODULE_PARM_DESC(oif, "Optional egress interface name filter at load time (e.g. oif=eth0); empty = all non-loopback interfaces");

static char preset[16] = "ssh";
module_param_string(preset, preset, sizeof(preset), 0444);
MODULE_PARM_DESC(preset, "Initial decoy payload preset at load time: \"ssh\" or \"h2c\" (default: \"ssh\")");

static unsigned int ct_mark_bit = 30;
module_param(ct_mark_bit, uint, 0444);
MODULE_PARM_DESC(ct_mark_bit, "Bit index (0..31) in ct->mark used to mark already-handled flows (default: 30 -> 0x40000000)");

static unsigned int fwmark = 0x50520001;
module_param(fwmark, uint, 0644);
MODULE_PARM_DESC(fwmark, "Required skb->mark when auto_mode=0 (default: 0x50520001)");

static bool enable_ipv4 = true;
module_param(enable_ipv4, bool, 0644);
MODULE_PARM_DESC(enable_ipv4, "Enable IPv4 hook (default: true)");

static bool enable_ipv6 = true;
module_param(enable_ipv6, bool, 0644);
MODULE_PARM_DESC(enable_ipv6, "Enable IPv6 hook (default: true)");

/* ---------- RCU-Protected Payload & Per-CPU Stats ---------- */

struct nf_preface_payload {
	struct rcu_head rcu;
	unsigned int len;
	u8 data[];
};

static DEFINE_MUTEX(payload_write_mutex);
static struct nf_preface_payload __rcu *active_payload;

struct nf_preface_stats {
	u64 injected_v4_out;
	u64 injected_v4_in;
	u64 injected_v6_out;
	u64 injected_v6_in;
	u64 skipped_done;
	u64 skipped_private;
	u64 skipped_oif;
	u64 errors;
};

static DEFINE_PER_CPU(struct nf_preface_stats, pcpu_stats);
static struct proc_dir_entry *proc_dir;
static u32 ct_done_mask;

/* ---------- Private / Internal Address Filters ---------- */

static __always_inline bool is_internal_ipv4(__be32 addr_be)
{
	u32 a = ntohl(addr_be);

	/* 0.0.0.0/8 (this network) */
	if ((a & 0xff000000U) == 0x00000000U)
		return true;
	/* 10.0.0.0/8 (RFC 1918 / WireGuard / internal) */
	if ((a & 0xff000000U) == 0x0a000000U)
		return true;
	/* 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale) */
	if ((a & 0xffc00000U) == 0x64400000U)
		return true;
	/* 127.0.0.0/8 (loopback) */
	if ((a & 0xff000000U) == 0x7f000000U)
		return true;
	/* 169.254.0.0/16 (link-local) */
	if ((a & 0xffff0000U) == 0xa9fe0000U)
		return true;
	/* 172.16.0.0/12 (RFC 1918 / Docker bridges) */
	if ((a & 0xfff00000U) == 0xac100000U)
		return true;
	/* 192.168.0.0/16 (RFC 1918 LAN) */
	if ((a & 0xffff0000U) == 0xc0a80000U)
		return true;
	/* 192.0.0.0/24, 192.0.2.0/24 */
	if ((a & 0xffffff00U) == 0xc0000000U || (a & 0xffffff00U) == 0xc0000200U)
		return true;
	/* 198.18.0.0/15 (benchmarking) */
	if ((a & 0xfffe0000U) == 0xc6120000U)
		return true;
	/* 224.0.0.0/3 (multicast, reserved, broadcast) */
	if (a >= 0xe0000000U)
		return true;

	return false;
}

static __always_inline bool is_internal_ipv6(const struct in6_addr *addr)
{
	u32 w0 = ntohl(addr->s6_addr32[0]);

	/* ::/128, ::1/128, ::ffff:0:0/96 (top 32 bits == 0) */
	if (w0 == 0)
		return true;
	/* fc00::/7 (Unique Local Addresses: fc00::/8, fd00::/8) */
	if ((w0 & 0xfe000000U) == 0xfc000000U)
		return true;
	/* fe80::/10 (link-local) and fec0::/10 (deprecated site-local) */
	if ((w0 & 0xffc00000U) == 0xfe800000U || (w0 & 0xffc00000U) == 0xfec00000U)
		return true;
	/* ff00::/8 (multicast) */
	if ((w0 & 0xff000000U) == 0xff000000U)
		return true;
	/* 2001:db8::/32 (documentation) */
	if (w0 == 0x20010db8U)
		return true;

	return false;
}

static __always_inline bool oif_allowed(const struct net_device *out)
{
	if (unlikely(!out))
		return false;
	if (unlikely(out->flags & IFF_LOOPBACK))
		return false;
	if (oif[0] != '\0') {
		if (strncmp(out->name, oif, IFNAMSIZ) != 0)
			return false;
	}
	return true;
}

/* Atomically claim this conntrack flow so we inspect/inject strictly once */
static __always_inline bool claim_ct_flow(struct nf_conn *ct)
{
	u32 old, cur;

	old = READ_ONCE(ct->mark);
	for (;;) {
		if (likely(old & ct_done_mask))
			return false;
		cur = cmpxchg(&ct->mark, old, old | ct_done_mask);
		if (likely(cur == old))
			return true;
		old = cur;
	}
}

/* ---------- Decoy Packet Construction & Transmission ---------- */

static struct sk_buff *alloc_decoy_skb(const struct sk_buff *oskb,
				       unsigned int l3_len,
				       unsigned int payload_len)
{
	struct dst_entry *dst;
	struct sk_buff *skb;
	unsigned int total_len = l3_len + sizeof(struct tcphdr) + payload_len;

	if (unlikely(!skb_dst(oskb) || !skb_dst(oskb)->dev))
		return NULL;

	skb = alloc_skb(LL_MAX_HEADER + total_len + 16, GFP_ATOMIC);
	if (unlikely(!skb))
		return NULL;

	skb_reserve(skb, LL_MAX_HEADER);
	__skb_put(skb, total_len);
	skb->ip_summed = CHECKSUM_NONE; /* software checksum; NIC must not overwrite */
	skb->priority = oskb->priority;
	skb_copy_queue_mapping(skb, oskb);

	dst = dst_clone(skb_dst(oskb));
	skb->dev = dst->dev;
	skb_dst_set(skb, dst);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, l3_len);

	return skb;
}

static void init_decoy_tcp(struct tcphdr *th, const struct tcphdr *oth,
			   bool seq_plus_one, const u8 *pl, unsigned int pl_len)
{
	memset(th, 0, sizeof(*th));
	th->source = oth->source;
	th->dest = oth->dest;
	th->seq = seq_plus_one ? htonl(ntohl(oth->seq) + 1) : oth->seq;
	th->ack_seq = oth->ack_seq;
	th->doff = sizeof(*th) / 4; /* clean 20-byte standard TCP header */
	th->psh = 1;
	th->ack = 1;
	th->window = oth->window ? oth->window : htons(0x0080);
	th->check = 0;
	th->urg_ptr = 0;

	memcpy((u8 *)th + sizeof(*th), pl, pl_len);
}

static int send_decoy_skb(struct sk_buff *skb, const struct nf_hook_state *state)
{
	unsigned int rep = clamp(READ_ONCE(repeat), 1U, 4U);
	unsigned int i;

	for (i = 1; i < rep; i++) {
		struct sk_buff *clone = skb_clone(skb, GFP_ATOMIC);

		if (unlikely(!clone))
			break;
		if (unlikely(state->okfn(state->net, state->sk, clone)))
			break;
	}

	return state->okfn(state->net, state->sk, skb);
}

static struct sk_buff *build_decoy4(const struct sk_buff *oskb,
				    const struct iphdr *oiph,
				    const struct tcphdr *oth,
				    bool seq_plus_one,
				    int *errp)
{
	const struct nf_preface_payload *pl;
	unsigned int pl_len, tcp_len, cfg_ttl;
	struct sk_buff *skb;
	struct iphdr *iph;
	struct tcphdr *th;

	*errp = 0;

	rcu_read_lock();
	pl = rcu_dereference(active_payload);
	if (unlikely(!pl || pl->len == 0)) {
		rcu_read_unlock();
		return NULL;
	}
	pl_len = pl->len;

	skb = alloc_decoy_skb(oskb, sizeof(*iph), pl_len);
	if (unlikely(!skb)) {
		rcu_read_unlock();
		*errp = -ENOMEM;
		return NULL;
	}

	skb->protocol = htons(ETH_P_IP);
	IPCB(skb)->iif = IPCB(oskb)->iif;
	IPCB(skb)->flags = 0;

	tcp_len = sizeof(*th) + pl_len;
	cfg_ttl = READ_ONCE(ttl);

	iph = ip_hdr(skb);
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = 0;
	iph->tot_len = htons(sizeof(*iph) + tcp_len);
	iph->id = get_random_u16();
	iph->frag_off = htons(IP_DF);
	iph->ttl = (cfg_ttl > 0 && cfg_ttl <= 255) ? (u8)cfg_ttl : oiph->ttl;
	iph->protocol = IPPROTO_TCP;
	iph->check = 0;
	iph->saddr = oiph->saddr;
	iph->daddr = oiph->daddr;
	iph->check = ip_fast_csum((unsigned char *)iph, iph->ihl);

	th = tcp_hdr(skb);
	init_decoy_tcp(th, oth, seq_plus_one, pl->data, pl_len);
	rcu_read_unlock();

	th->check = tcp_v4_check(tcp_len, iph->saddr, iph->daddr,
				 csum_partial(th, tcp_len, 0));
	if (unlikely(READ_ONCE(bad_csum)))
		th->check ^= htons(0x1234);

	return skb;
}

static struct sk_buff *build_decoy6(const struct sk_buff *oskb,
				    const struct ipv6hdr *oip6h,
				    const struct tcphdr *oth,
				    bool seq_plus_one,
				    int *errp)
{
	const struct nf_preface_payload *pl;
	unsigned int pl_len, tcp_len, cfg_ttl;
	struct sk_buff *skb;
	struct ipv6hdr *ip6h;
	struct tcphdr *th;

	*errp = 0;

	rcu_read_lock();
	pl = rcu_dereference(active_payload);
	if (unlikely(!pl || pl->len == 0)) {
		rcu_read_unlock();
		return NULL;
	}
	pl_len = pl->len;

	skb = alloc_decoy_skb(oskb, sizeof(*ip6h), pl_len);
	if (unlikely(!skb)) {
		rcu_read_unlock();
		*errp = -ENOMEM;
		return NULL;
	}

	skb->protocol = htons(ETH_P_IPV6);
	IP6CB(skb)->iif = IP6CB(oskb)->iif;
	IP6CB(skb)->flags = 0;

	tcp_len = sizeof(*th) + pl_len;
	cfg_ttl = READ_ONCE(ttl);

	ip6h = ipv6_hdr(skb);
	*ip6h = *oip6h;
	ip6h->payload_len = htons(tcp_len);
	ip6h->nexthdr = IPPROTO_TCP;
	ip6h->hop_limit = (cfg_ttl > 0 && cfg_ttl <= 255) ? (u8)cfg_ttl : oip6h->hop_limit;

	th = tcp_hdr(skb);
	init_decoy_tcp(th, oth, seq_plus_one, pl->data, pl_len);
	rcu_read_unlock();

	th->check = csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr, tcp_len,
				    IPPROTO_TCP, csum_partial(th, tcp_len, 0));
	if (unlikely(READ_ONCE(bad_csum)))
		th->check ^= htons(0x1234);

	return skb;
}

/* ---------- Netfilter POST_ROUTING Hooks ---------- */

static __always_inline bool tcp_is_first_data_pkt(const struct sk_buff *skb,
						  const struct tcphdr *th)
{
	int hdr_end;

	/* Must be an established data segment: ACK set, no SYN/FIN/RST */
	if (!th->ack || th->syn || th->fin || th->rst)
		return false;

	hdr_end = skb_transport_offset(skb) + (th->doff * 4);
	return (int)skb->len > hdr_end;
}

static __always_inline bool tcp_is_synack(const struct tcphdr *th)
{
	return th->syn && th->ack && !th->rst && !th->fin;
}

static unsigned int nf_preface_hook4(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct sk_buff *decoy;
	struct iphdr *iph;
	struct tcphdr *th;
	bool is_auto, is_synack;
	int err;

	if (unlikely(!READ_ONCE(enabled) || !READ_ONCE(enable_ipv4)))
		return NF_ACCEPT;

	is_auto = READ_ONCE(auto_mode);
	if (!is_auto) {
		if (likely(skb->mark != READ_ONCE(fwmark)))
			return NF_ACCEPT;
	}

	/* Ultra-fast conntrack check: 1 predicted branch for 99.99% of packets */
	ct = nf_ct_get(skb, &ctinfo);
	if (is_auto) {
		if (unlikely(!ct))
			return NF_ACCEPT;
		if (ctinfo != IP_CT_ESTABLISHED && ctinfo != IP_CT_ESTABLISHED_REPLY)
			return NF_ACCEPT;
		if (likely(READ_ONCE(ct->mark) & ct_done_mask)) {
			this_cpu_inc(pcpu_stats.skipped_done);
			return NF_ACCEPT;
		}
	}

	if (!oif_allowed(state->out)) {
		if (is_auto && claim_ct_flow(ct))
			this_cpu_inc(pcpu_stats.skipped_oif);
		return NF_ACCEPT;
	}

	iph = ip_hdr(skb);
	if (iph->protocol != IPPROTO_TCP) {
		if (is_auto)
			claim_ct_flow(ct);
		return NF_ACCEPT;
	}

	/* Skip IP fragments */
	if (unlikely(iph->frag_off & htons(IP_MF | IP_OFFSET)))
		return NF_ACCEPT;

	if (READ_ONCE(skip_private) && is_internal_ipv4(iph->daddr)) {
		if (is_auto && claim_ct_flow(ct))
			this_cpu_inc(pcpu_stats.skipped_private);
		return NF_ACCEPT;
	}

	if (unlikely(!pskb_may_pull(skb, skb_transport_offset(skb) + sizeof(*th))))
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	th = tcp_hdr(skb);
	is_synack = tcp_is_synack(th);

	if (is_auto) {
		if (ctinfo == IP_CT_ESTABLISHED_REPLY) {
			if (!READ_ONCE(inbound_synack))
				return NF_ACCEPT;
			if (!is_synack) {
				/* Pre-existing flow from before load: fast-mark */
				if (tcp_is_first_data_pkt(skb, th))
					claim_ct_flow(ct);
				return NF_ACCEPT;
			}
			if (!claim_ct_flow(ct))
				return NF_ACCEPT;
		} else {
			if (!tcp_is_first_data_pkt(skb, th))
				return NF_ACCEPT;
			if (!claim_ct_flow(ct))
				return NF_ACCEPT;
		}
	}

	if (is_synack) {
		/*
		 * Inbound accepted flow: build decoy (seq = synack.seq + 1)
		 * BEFORE state->okfn consumes skb, transmit real SYN+ACK first
		 * untouched, then transmit the low-TTL decoy immediately behind
		 * it so the ISP DPI classifies the flow before the remote client
		 * can send its first payload packet.
		 */
		decoy = build_decoy4(skb, iph, th, true, &err);
		state->okfn(state->net, state->sk, skb);
		if (decoy) {
			if (unlikely(send_decoy_skb(decoy, state) != 0))
				this_cpu_inc(pcpu_stats.errors);
			else
				this_cpu_inc(pcpu_stats.injected_v4_in);
		} else if (unlikely(err != 0)) {
			this_cpu_inc(pcpu_stats.errors);
		}
		return NF_STOLEN;
	}

	/* Outbound flow: transmit decoy BEFORE the real first payload packet */
	decoy = build_decoy4(skb, iph, th, false, &err);
	if (decoy) {
		if (unlikely(send_decoy_skb(decoy, state) != 0))
			this_cpu_inc(pcpu_stats.errors);
		else
			this_cpu_inc(pcpu_stats.injected_v4_out);
	} else if (unlikely(err != 0)) {
		this_cpu_inc(pcpu_stats.errors);
	}

	/* Return original skb completely unmodified (preserves GSO/TSO/TX-csum) */
	return NF_ACCEPT;
}

static unsigned int nf_preface_hook6(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct sk_buff *decoy;
	struct ipv6hdr *ip6h;
	struct tcphdr *th;
	bool is_auto, is_synack;
	int err;

	if (unlikely(!READ_ONCE(enabled) || !READ_ONCE(enable_ipv6)))
		return NF_ACCEPT;

	is_auto = READ_ONCE(auto_mode);
	if (!is_auto) {
		if (likely(skb->mark != READ_ONCE(fwmark)))
			return NF_ACCEPT;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (is_auto) {
		if (unlikely(!ct))
			return NF_ACCEPT;
		if (ctinfo != IP_CT_ESTABLISHED && ctinfo != IP_CT_ESTABLISHED_REPLY)
			return NF_ACCEPT;
		if (likely(READ_ONCE(ct->mark) & ct_done_mask)) {
			this_cpu_inc(pcpu_stats.skipped_done);
			return NF_ACCEPT;
		}
	}

	if (!oif_allowed(state->out)) {
		if (is_auto && claim_ct_flow(ct))
			this_cpu_inc(pcpu_stats.skipped_oif);
		return NF_ACCEPT;
	}

	ip6h = ipv6_hdr(skb);
	if (ip6h->nexthdr != IPPROTO_TCP) {
		if (is_auto)
			claim_ct_flow(ct);
		return NF_ACCEPT;
	}

	if (READ_ONCE(skip_private) && is_internal_ipv6(&ip6h->daddr)) {
		if (is_auto && claim_ct_flow(ct))
			this_cpu_inc(pcpu_stats.skipped_private);
		return NF_ACCEPT;
	}

	if (unlikely(!pskb_may_pull(skb, skb_transport_offset(skb) + sizeof(*th))))
		return NF_ACCEPT;

	ip6h = ipv6_hdr(skb);
	th = tcp_hdr(skb);
	is_synack = tcp_is_synack(th);

	if (is_auto) {
		if (ctinfo == IP_CT_ESTABLISHED_REPLY) {
			if (!READ_ONCE(inbound_synack))
				return NF_ACCEPT;
			if (!is_synack) {
				if (tcp_is_first_data_pkt(skb, th))
					claim_ct_flow(ct);
				return NF_ACCEPT;
			}
			if (!claim_ct_flow(ct))
				return NF_ACCEPT;
		} else {
			if (!tcp_is_first_data_pkt(skb, th))
				return NF_ACCEPT;
			if (!claim_ct_flow(ct))
				return NF_ACCEPT;
		}
	}

	if (is_synack) {
		decoy = build_decoy6(skb, ip6h, th, true, &err);
		state->okfn(state->net, state->sk, skb);
		if (decoy) {
			if (unlikely(send_decoy_skb(decoy, state) != 0))
				this_cpu_inc(pcpu_stats.errors);
			else
				this_cpu_inc(pcpu_stats.injected_v6_in);
		} else if (unlikely(err != 0)) {
			this_cpu_inc(pcpu_stats.errors);
		}
		return NF_STOLEN;
	}

	decoy = build_decoy6(skb, ip6h, th, false, &err);
	if (decoy) {
		if (unlikely(send_decoy_skb(decoy, state) != 0))
			this_cpu_inc(pcpu_stats.errors);
		else
			this_cpu_inc(pcpu_stats.injected_v6_out);
	} else if (unlikely(err != 0)) {
		this_cpu_inc(pcpu_stats.errors);
	}

	return NF_ACCEPT;
}

static const struct nf_hook_ops nf_preface_hooks[] = {
	{
		.hook		= nf_preface_hook4,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP_PRI_LAST - 1,
	},
	{
		.hook		= nf_preface_hook6,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP6_PRI_LAST - 1,
	},
};

/* ---------- Payload Helper & /proc/nf_preface/{stats,payload} ---------- */

static int set_payload_bytes(const u8 *data, unsigned int len)
{
	struct nf_preface_payload *new_pl, *old_pl;

	if (len == 0 || len > NF_PREFACE_MAX_PAYLOAD)
		return -EINVAL;

	new_pl = kmalloc(sizeof(*new_pl) + len, GFP_KERNEL);
	if (!new_pl)
		return -ENOMEM;

	new_pl->len = len;
	memcpy(new_pl->data, data, len);

	mutex_lock(&payload_write_mutex);
	old_pl = rcu_dereference_protected(active_payload,
					   lockdep_is_held(&payload_write_mutex));
	rcu_assign_pointer(active_payload, new_pl);
	mutex_unlock(&payload_write_mutex);

	if (old_pl)
		kfree_rcu(old_pl, rcu);

	return 0;
}

static int stats_show(struct seq_file *m, void *v)
{
	struct nf_preface_stats total = { 0 };
	const struct nf_preface_payload *pl;
	unsigned int pl_len = 0;
	int cpu;

	for_each_possible_cpu(cpu) {
		const struct nf_preface_stats *s = per_cpu_ptr(&pcpu_stats, cpu);

		total.injected_v4_out += READ_ONCE(s->injected_v4_out);
		total.injected_v4_in += READ_ONCE(s->injected_v4_in);
		total.injected_v6_out += READ_ONCE(s->injected_v6_out);
		total.injected_v6_in += READ_ONCE(s->injected_v6_in);
		total.skipped_done += READ_ONCE(s->skipped_done);
		total.skipped_private += READ_ONCE(s->skipped_private);
		total.skipped_oif += READ_ONCE(s->skipped_oif);
		total.errors += READ_ONCE(s->errors);
	}

	rcu_read_lock();
	pl = rcu_dereference(active_payload);
	if (pl)
		pl_len = pl->len;
	rcu_read_unlock();

	seq_printf(m, "version:               %s\n", NF_PREFACE_VERSION);
	seq_printf(m, "enabled:               %u\n", READ_ONCE(enabled));
	seq_printf(m, "auto_mode:             %u\n", READ_ONCE(auto_mode));
	seq_printf(m, "inbound_synack:        %u\n", READ_ONCE(inbound_synack));
	seq_printf(m, "skip_private:          %u\n", READ_ONCE(skip_private));
	seq_printf(m, "oif:                   %s\n", oif[0] ? oif : "<all-non-lo>");
	seq_printf(m, "ttl:                   %u\n", READ_ONCE(ttl));
	seq_printf(m, "bad_csum:              %u\n", READ_ONCE(bad_csum));
	seq_printf(m, "repeat:                %u\n", READ_ONCE(repeat));
	seq_printf(m, "ct_mark_mask:          0x%08x\n", ct_done_mask);
	seq_printf(m, "payload_len:           %u\n", pl_len);
	seq_printf(m, "injected_v4_out:       %llu\n", total.injected_v4_out);
	seq_printf(m, "injected_v4_in:        %llu\n", total.injected_v4_in);
	seq_printf(m, "injected_v6_out:       %llu\n", total.injected_v6_out);
	seq_printf(m, "injected_v6_in:        %llu\n", total.injected_v6_in);
	seq_printf(m, "skipped_done_pkts:     %llu\n", total.skipped_done);
	seq_printf(m, "skipped_private_flows: %llu\n", total.skipped_private);
	seq_printf(m, "skipped_oif_flows:     %llu\n", total.skipped_oif);
	seq_printf(m, "errors:                %llu\n", total.errors);
	return 0;
}

static int stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, stats_show, NULL);
}

static const struct proc_ops stats_proc_ops = {
	.proc_open	= stats_open,
	.proc_read	= seq_read,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
};

static ssize_t payload_read(struct file *file, char __user *ubuf,
			    size_t count, loff_t *ppos)
{
	const struct nf_preface_payload *pl;
	u8 *tmp;
	unsigned int len;
	ssize_t ret;

	rcu_read_lock();
	pl = rcu_dereference(active_payload);
	if (!pl || pl->len == 0) {
		rcu_read_unlock();
		return 0;
	}
	len = pl->len;
	tmp = kmemdup(pl->data, len, GFP_ATOMIC);
	rcu_read_unlock();

	if (!tmp)
		return -ENOMEM;

	ret = simple_read_from_buffer(ubuf, count, ppos, tmp, len);
	kfree(tmp);
	return ret;
}

static ssize_t payload_write(struct file *file, const char __user *ubuf,
			     size_t count, loff_t *ppos)
{
	u8 *tmp;
	int ret;

	if (count == 0 || count > NF_PREFACE_MAX_PAYLOAD || *ppos != 0)
		return -EINVAL;

	tmp = kmalloc(count, GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;

	if (copy_from_user(tmp, ubuf, count)) {
		kfree(tmp);
		return -EFAULT;
	}

	ret = set_payload_bytes(tmp, count);
	kfree(tmp);
	if (ret)
		return ret;

	*ppos = count;
	pr_info("updated decoy payload (%zu bytes)\n", count);
	return count;
}

static const struct proc_ops payload_proc_ops = {
	.proc_read	= payload_read,
	.proc_write	= payload_write,
	.proc_lseek	= default_llseek,
};

/* ---------- Module Init / Exit ---------- */

static int __init nf_preface_init(void)
{
	struct nf_preface_payload *old_pl;
	int ret;

	if (ct_mark_bit > 31) {
		pr_err("invalid ct_mark_bit=%u (must be 0..31)\n", ct_mark_bit);
		return -EINVAL;
	}
	ct_done_mask = BIT(ct_mark_bit);

	if (strcmp(preset, "h2c") == 0)
		ret = set_payload_bytes(preset_h2c, sizeof(preset_h2c));
	else
		ret = set_payload_bytes(preset_ssh, sizeof(preset_ssh) - 1);
	if (ret)
		return ret;

	proc_dir = proc_mkdir(NF_PREFACE_PROC_DIR, NULL);
	if (proc_dir) {
		proc_create("stats", 0444, proc_dir, &stats_proc_ops);
		proc_create("payload", 0644, proc_dir, &payload_proc_ops);
	}

	ret = nf_register_net_hooks(&init_net, nf_preface_hooks,
				    ARRAY_SIZE(nf_preface_hooks));
	if (ret) {
		pr_err("nf_register_net_hooks failed: %d\n", ret);
		if (proc_dir)
			proc_remove(proc_dir);
		old_pl = rcu_dereference_raw(active_payload);
		RCU_INIT_POINTER(active_payload, NULL);
		kfree(old_pl);
		return ret;
	}

	pr_info("loaded v%s (auto_mode=%u inbound_synack=%u skip_private=%u oif=%s ttl=%u bad_csum=%u preset=%s ct_mark=0x%08x)\n",
		NF_PREFACE_VERSION, auto_mode, inbound_synack, skip_private,
		oif[0] ? oif : "<all-non-lo>",
		ttl, bad_csum, preset, ct_done_mask);
	return 0;
}

static void __exit nf_preface_exit(void)
{
	struct nf_preface_payload *old_pl;

	nf_unregister_net_hooks(&init_net, nf_preface_hooks,
				ARRAY_SIZE(nf_preface_hooks));
	if (proc_dir)
		proc_remove(proc_dir);

	synchronize_rcu();
	old_pl = rcu_dereference_raw(active_payload);
	RCU_INIT_POINTER(active_payload, NULL);
	kfree(old_pl);

	pr_info("unloaded\n");
}

module_init(nf_preface_init);
module_exit(nf_preface_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("SuzukiHonoka");
MODULE_DESCRIPTION("Single-packet Netfilter DPI preface injector with outbound & inbound post-SYN+ACK support");
MODULE_VERSION(NF_PREFACE_VERSION);
