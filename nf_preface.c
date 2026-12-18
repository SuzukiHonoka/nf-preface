// SPDX-License-Identifier: GPL-2.0
/*
 * Conservative Netfilter TCP preface observer and optional outbound
 * synthetic-packet injector
 *
 * Operates at NF_INET_POST_ROUTING (init_net only). Loads disabled by default
 * (enabled=0) and defaults to read-only passive observation (observe_only=1).
 *
 * Key invariants:
 *   - Ordinary packets are never stolen, never modified, and never linearized
 *     (headers are inspected strictly read-only via skb_header_pointer()).
 *   - Every ordinary packet returns NF_ACCEPT so normal Netfilter hooks
 *     (conntrack confirm, firewall policies, SELinux, NAT) run unaltered.
 *   - Active injection (observe_only=0, opt-in) is restricted to established
 *     outbound TCP data packets; synthetic packets are marked IP_CT_UNTRACKED
 *     and transmitted via dst_output() so POST_ROUTING policies still apply.
 *   - Active post-SYN+ACK injection is intentionally unsupported because it
 *     cannot satisfy Netfilter hook-chain ordering without stealing packets.
 *   - Unrelated flows (non-TCP, private/non-unicast, wrong oif, passive mode)
 *     never mutate conntrack marks.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/percpu.h>
#include <linux/u64_stats_sync.h>
#include <linux/overflow.h>
#include <linux/capability.h>
#include <linux/sysfs.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/random.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/dst.h>
#include <net/ip.h>
#include <net/tcp.h>
#include <net/checksum.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_ecache.h>

#if IS_ENABLED(CONFIG_IPV6)
#include <linux/ipv6.h>
#include <linux/netfilter_ipv6.h>
#include <net/ipv6.h>
#include <net/ip6_checksum.h>
#endif

#include "nf_preface_logic.h"

#if !IS_ENABLED(CONFIG_NETFILTER)
#error "nf_preface requires CONFIG_NETFILTER"
#endif

#if !IS_ENABLED(CONFIG_NF_CONNTRACK)
#error "nf_preface requires CONFIG_NF_CONNTRACK"
#endif

#if !IS_ENABLED(CONFIG_NF_CONNTRACK_MARK)
#error "nf_preface requires CONFIG_NF_CONNTRACK_MARK"
#endif

#define NF_PREFACE_PROC_DIR	"nf_preface"

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
static const bool active_tx_supported = true;
#else
static const bool active_tx_supported;
#endif

static const u8 preset_ssh[] = "SSH-2.0-OpenSSH_9.6\r\n";
static const u8 preset_h2c[] = {
	'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.', '0',
	'\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
	0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00
};

/*
 * Concurrency & Synchronization Strategy:
 *
 * 1. Mutable runtime parameters (enabled, observe_only, auto_mode,
 *    inbound_synack, skip_private, ttl, bad_csum, repeat, fwmark,
 *    enable_ipv4, enable_ipv6):
 *      - Writers: serialized by config_mutex, published with WRITE_ONCE().
 *      - Readers (packet hooks / proc): lockless via READ_ONCE().
 *
 * 2. Load-time immutable parameters (oif, preset, ct_mark_bit, ct_done_mask):
 *      - Validated during init and never modified afterwards.
 *
 * 3. Active payload (active_payload):
 *      - Writers and sleepable /proc readers: serialized by payload_write_mutex.
 *      - Packet-path readers: lockless via rcu_read_lock() + rcu_dereference().
 *      - Reclamation: kfree_rcu() on updates; synchronize_rcu() + rcu_barrier()
 *        on module exit.
 *
 * 4. Per-CPU counters (pcpu_stats):
 *      - Writers: get_cpu_ptr() + u64_stats_update_begin_irqsave().
 *      - Readers (/proc/nf_preface/stats): u64_stats_fetch_begin/retry() loop
 *        for tear-free 64-bit snapshots on both 32-bit and 64-bit systems.
 *
 * 5. Conntrack mark bit (ct->mark & ct_done_mask):
 *      - Claimed atomically via try_cmpxchg() only in active mode on confirmed,
 *        eligible external TCP flows. Never modified in passive observation.
 */

static DEFINE_MUTEX(config_mutex);
static DEFINE_MUTEX(payload_write_mutex);

/* ---------- Validated Module Parameters ---------- */

static bool enabled;
static bool observe_only = true;
static bool auto_mode = true;
static bool inbound_synack;
static bool skip_private = true;
static unsigned int ttl = 3;
static bool bad_csum;
static unsigned int repeat = 1;
static unsigned int fwmark = 0x50520001;
static bool enable_ipv4 = true;
static bool enable_ipv6 = IS_ENABLED(CONFIG_IPV6);

static char oif[IFNAMSIZ];
static char preset[16] = "ssh";
static unsigned int ct_mark_bit = 30;
static u32 ct_done_mask;

static int param_set_bool_ro_safe(const char *val, const struct kernel_param *kp)
{
	bool v;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	mutex_lock(&config_mutex);
	WRITE_ONCE(*(bool *)kp->arg, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static int param_get_bool_ro_safe(char *buffer, const struct kernel_param *kp)
{
	return sysfs_emit(buffer, "%c\n", READ_ONCE(*(bool *)kp->arg) ? 'Y' : 'N');
}

static const struct kernel_param_ops nf_preface_bool_ops = {
	.set = param_set_bool_ro_safe,
	.get = param_get_bool_ro_safe,
};

static int param_set_observe_only(const char *val, const struct kernel_param *kp)
{
	bool v;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	if (!v && !active_tx_supported) {
		pr_warn_ratelimited("observe_only=0 rejected: active packet generation is disabled in this build\n");
		return -EOPNOTSUPP;
	}

	mutex_lock(&config_mutex);
	if (!nf_preface_mode_combination_valid(v, READ_ONCE(inbound_synack))) {
		mutex_unlock(&config_mutex);
		pr_warn_ratelimited("cannot disable observe_only while inbound_synack=1\n");
		return -EOPNOTSUPP;
	}
	WRITE_ONCE(observe_only, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_observe_ops = {
	.set = param_set_observe_only,
	.get = param_get_bool_ro_safe,
};

static int param_set_inbound_synack(const char *val, const struct kernel_param *kp)
{
	bool v;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	mutex_lock(&config_mutex);
	if (!nf_preface_mode_combination_valid(READ_ONCE(observe_only), v)) {
		mutex_unlock(&config_mutex);
		pr_warn_ratelimited("inbound_synack is supported only in observe_only=1 mode\n");
		return -EOPNOTSUPP;
	}
	WRITE_ONCE(inbound_synack, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_inbound_ops = {
	.set = param_set_inbound_synack,
	.get = param_get_bool_ro_safe,
};

static int param_set_enable_ipv6(const char *val, const struct kernel_param *kp)
{
	bool v;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	if (v && !IS_ENABLED(CONFIG_IPV6)) {
		pr_warn_ratelimited("enable_ipv6=1 rejected: kernel built without CONFIG_IPV6\n");
		return -EOPNOTSUPP;
	}

	mutex_lock(&config_mutex);
	WRITE_ONCE(enable_ipv6, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_ipv6_ops = {
	.set = param_set_enable_ipv6,
	.get = param_get_bool_ro_safe,
};

static int param_set_ttl(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!nf_preface_ttl_valid(v)) {
		pr_warn_ratelimited("invalid ttl=%u (must be 0..%u)\n",
				    v, NF_PREFACE_TTL_MAX);
		return -EINVAL;
	}

	mutex_lock(&config_mutex);
	WRITE_ONCE(ttl, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static int param_get_uint_ro_safe(char *buffer, const struct kernel_param *kp)
{
	return sysfs_emit(buffer, "%u\n", READ_ONCE(*(unsigned int *)kp->arg));
}

static const struct kernel_param_ops nf_preface_ttl_ops = {
	.set = param_set_ttl,
	.get = param_get_uint_ro_safe,
};

static int param_set_repeat(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!nf_preface_repeat_valid(v)) {
		pr_warn_ratelimited("invalid repeat=%u (must be %u..%u)\n",
				    v, NF_PREFACE_REPEAT_MIN,
				    NF_PREFACE_REPEAT_MAX);
		return -EINVAL;
	}

	mutex_lock(&config_mutex);
	WRITE_ONCE(repeat, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_repeat_ops = {
	.set = param_set_repeat,
	.get = param_get_uint_ro_safe,
};

static int param_set_fwmark(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;

	mutex_lock(&config_mutex);
	WRITE_ONCE(fwmark, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_fwmark_ops = {
	.set = param_set_fwmark,
	.get = param_get_uint_ro_safe,
};

module_param_cb(enabled, &nf_preface_bool_ops, &enabled, 0644);
MODULE_PARM_DESC(enabled, "Master enable switch (default: false)");

module_param_cb(observe_only, &nf_preface_observe_ops, &observe_only, 0644);
MODULE_PARM_DESC(observe_only, "Passive observation only; false enables outbound synthetic packets (default: true)");

module_param_cb(auto_mode, &nf_preface_bool_ops, &auto_mode, 0644);
MODULE_PARM_DESC(auto_mode, "Match established external TCP flows automatically; false requires skb->mark == fwmark (default: true)");

module_param_cb(inbound_synack, &nf_preface_inbound_ops, &inbound_synack, 0644);
MODULE_PARM_DESC(inbound_synack, "Observe inbound TCP SYN+ACK flows when observe_only=1; rejected in active mode (default: false)");

module_param_cb(skip_private, &nf_preface_bool_ops, &skip_private, 0644);
MODULE_PARM_DESC(skip_private, "Skip RFC1918/CGNAT/link-local/ULA/documentation destinations (default: true)");

module_param_cb(ttl, &nf_preface_ttl_ops, &ttl, 0644);
MODULE_PARM_DESC(ttl, "Synthetic packet IPv4 TTL / IPv6 Hop Limit (0 = inherit, 1..255; default: 3)");

module_param_cb(bad_csum, &nf_preface_bool_ops, &bad_csum, 0644);
MODULE_PARM_DESC(bad_csum, "Flip bits in synthetic packet TCP checksum (default: false)");

module_param_cb(repeat, &nf_preface_repeat_ops, &repeat, 0644);
MODULE_PARM_DESC(repeat, "Synthetic packet copies per flow in active mode (1..4, default: 1)");

module_param_string(oif, oif, sizeof(oif), 0444);
MODULE_PARM_DESC(oif, "Optional egress interface allowlist at load time; empty = all non-loopback interfaces");

module_param_string(preset, preset, sizeof(preset), 0444);
MODULE_PARM_DESC(preset, "Initial payload preset at load time: \"ssh\" or \"h2c\" (default: \"ssh\")");

module_param(ct_mark_bit, uint, 0444);
MODULE_PARM_DESC(ct_mark_bit, "Bit index (0..31) in ct->mark reserved in active mode (default: 30 -> 0x40000000)");

module_param_cb(fwmark, &nf_preface_fwmark_ops, &fwmark, 0644);
MODULE_PARM_DESC(fwmark, "Required skb->mark when auto_mode=0 (default: 0x50520001)");

module_param_cb(enable_ipv4, &nf_preface_bool_ops, &enable_ipv4, 0644);
MODULE_PARM_DESC(enable_ipv4, "Enable IPv4 POST_ROUTING hook (default: true)");

module_param_cb(enable_ipv6, &nf_preface_ipv6_ops, &enable_ipv6, 0644);
MODULE_PARM_DESC(enable_ipv6, "Enable IPv6 POST_ROUTING hook (default: true if CONFIG_IPV6)");

/* ---------- RCU-Protected Payload & Per-CPU Stats ---------- */

struct nf_preface_payload {
	struct rcu_head rcu;
	unsigned int len;
	u8 data[];
};

static struct nf_preface_payload __rcu *active_payload;

struct nf_preface_stats {
	u64_stats_t observed_v4_out_packets;
	u64_stats_t observed_v4_in_synack_packets;
	u64_stats_t observed_v6_out_packets;
	u64_stats_t observed_v6_in_synack_packets;
	u64_stats_t inject_v4_out_attempts;
	u64_stats_t inject_v4_out_success;
	u64_stats_t inject_v6_out_attempts;
	u64_stats_t inject_v6_out_success;
	u64_stats_t decoy_packets_sent;
	u64_stats_t skipped_done_packets;
	u64_stats_t skipped_private_packets;
	u64_stats_t skipped_oif_packets;
	u64_stats_t skipped_unsupported_packets;
	u64_stats_t alloc_errors;
	u64_stats_t tx_errors;
	struct u64_stats_sync syncp;
};

struct nf_preface_stats_snapshot {
	u64 observed_v4_out_packets;
	u64 observed_v4_in_synack_packets;
	u64 observed_v6_out_packets;
	u64 observed_v6_in_synack_packets;
	u64 inject_v4_out_attempts;
	u64 inject_v4_out_success;
	u64 inject_v6_out_attempts;
	u64 inject_v6_out_success;
	u64 decoy_packets_sent;
	u64 skipped_done_packets;
	u64 skipped_private_packets;
	u64 skipped_oif_packets;
	u64 skipped_unsupported_packets;
	u64 alloc_errors;
	u64 tx_errors;
};

static DEFINE_PER_CPU(struct nf_preface_stats, pcpu_stats);

#if IS_ENABLED(CONFIG_PROC_FS)
static struct proc_dir_entry *proc_dir;
#endif

#define nf_preface_stat_add(field, delta)				\
do {									\
	struct nf_preface_stats *_s = get_cpu_ptr(&pcpu_stats);		\
	unsigned long _flags;						\
									\
	_flags = u64_stats_update_begin_irqsave(&_s->syncp);		\
	u64_stats_add(&_s->field, (delta));				\
	u64_stats_update_end_irqrestore(&_s->syncp, _flags);		\
	put_cpu_ptr(&pcpu_stats);					\
} while (0)

#define nf_preface_stat_inc(field) nf_preface_stat_add(field, 1)

/* ---------- Helpers ---------- */

static inline bool oif_allowed(const struct net_device *out)
{
	if (!out)
		return false;
	if (out->flags & IFF_LOOPBACK)
		return false;
	if (oif[0] != '\0' && strncmp(out->name, oif, IFNAMSIZ) != 0)
		return false;
	return true;
}

static bool claim_ct_flow(struct nf_conn *ct)
{
	u32 old = READ_ONCE(ct->mark);

	for (;;) {
		if (old & ct_done_mask)
			return false;
		if (try_cmpxchg(&ct->mark, &old, old | ct_done_mask)) {
			nf_conntrack_event_cache(IPCT_MARK, ct);
			return true;
		}
	}
}

/* ---------- Synthetic Packet Construction & Transmission ---------- */

static struct sk_buff *alloc_decoy_skb(const struct sk_buff *oskb,
				       unsigned int l3_len,
				       unsigned int payload_len,
				       int *errp)
{
	struct dst_entry *odst, *dst;
	struct sk_buff *skb;
	unsigned int total_len = l3_len + sizeof(struct tcphdr) + payload_len;
	unsigned int hh_len, tail_len;

	odst = skb_dst(oskb);
	if (!odst || !odst->dev || !odst->output) {
		*errp = -ENOENT;
		return NULL;
	}
	if (dst_xfrm(odst)) {
		*errp = -EOPNOTSUPP;
		return NULL;
	}
	if (total_len > dst_mtu(odst)) {
		*errp = -EMSGSIZE;
		return NULL;
	}

	hh_len = max_t(unsigned int, LL_RESERVED_SPACE(odst->dev), LL_MAX_HEADER);
	tail_len = odst->dev->needed_tailroom;

	skb = alloc_skb(hh_len + total_len + tail_len, GFP_ATOMIC);
	if (unlikely(!skb)) {
		*errp = -ENOMEM;
		return NULL;
	}

	skb_reserve(skb, hh_len);
	skb_put(skb, total_len);

	/* Safely obtain a refcounted dst_entry even if oskb carries SKB_DST_NOREF. */
	skb_dst_copy(skb, oskb);
	skb_dst_force(skb);
	dst = skb_dst(skb);
	if (unlikely(!dst || !dst->dev)) {
		kfree_skb(skb);
		*errp = -ENOMEM;
		return NULL;
	}

	/*
	 * Leave skb->dev NULL before dst_output() so ip_output()/ip6_output()
	 * pass indev=NULL (locally originated) and assign skb->dev = dst->dev.
	 */
	skb->dev = NULL;
	skb->ip_summed = CHECKSUM_NONE;
	skb->priority = oskb->priority;
	skb_copy_queue_mapping(skb, oskb);

	/* Mark untracked so re-entering POST_ROUTING via dst_output() cannot recurse or re-NAT. */
	nf_ct_set(skb, NULL, IP_CT_UNTRACKED);

	skb_reset_network_header(skb);
	skb_set_transport_header(skb, l3_len);

	return skb;
}

static void init_decoy_tcp(struct tcphdr *th, const struct tcphdr *oth,
			   const u8 *pl, unsigned int pl_len)
{
	memset(th, 0, sizeof(*th));
	th->source = oth->source;
	th->dest = oth->dest;
	th->seq = oth->seq;
	th->ack_seq = oth->ack_seq;
	th->doff = sizeof(*th) / 4;
	th->psh = 1;
	th->ack = 1;
	th->window = oth->window ? oth->window : htons(0x0080);
	th->check = 0;
	th->urg_ptr = 0;

	memcpy((u8 *)th + sizeof(*th), pl, pl_len);
}

static __sum16 corrupt_tcp_csum(__sum16 csum)
{
	return (__force __sum16)((__force u16)csum ^ 0x1234U);
}

static int send_decoy_skb(struct sk_buff *skb, const struct nf_hook_state *state,
			  unsigned int *sent_pkts, unsigned int *alloc_errs)
{
	unsigned int rep = READ_ONCE(repeat);
	unsigned int i;
	int ret;

	*sent_pkts = 0;
	*alloc_errs = 0;

	if (!nf_preface_repeat_valid(rep))
		rep = 1;

	for (i = 1; i < rep; i++) {
		struct sk_buff *copy = skb_copy(skb, GFP_ATOMIC);

		if (unlikely(!copy)) {
			(*alloc_errs)++;
			break;
		}
		ret = dst_output(state->net, NULL, copy);
		if (ret == NET_XMIT_SUCCESS || ret == NET_XMIT_CN)
			(*sent_pkts)++;
		else
			break;
	}

	/* dst_output() always consumes skb regardless of return value. */
	ret = dst_output(state->net, NULL, skb);
	if (ret == NET_XMIT_SUCCESS || ret == NET_XMIT_CN) {
		(*sent_pkts)++;
		return 0;
	}

	return ret < 0 ? ret : -ENOBUFS;
}

static struct sk_buff *build_decoy4(const struct sk_buff *oskb,
				    const struct iphdr *oiph,
				    const struct tcphdr *oth,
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
		*errp = -ENOENT;
		return NULL;
	}
	pl_len = pl->len;

	skb = alloc_decoy_skb(oskb, sizeof(*iph), pl_len, errp);
	if (unlikely(!skb)) {
		rcu_read_unlock();
		return NULL;
	}

	skb->protocol = htons(ETH_P_IP);
	memset(IPCB(skb), 0, sizeof(*IPCB(skb)));

	tcp_len = sizeof(*th) + pl_len;
	cfg_ttl = READ_ONCE(ttl);

	iph = ip_hdr(skb);
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = 0;
	iph->tot_len = htons(sizeof(*iph) + tcp_len);
	iph->id = htons(get_random_u16());
	iph->frag_off = htons(IP_DF);
	iph->ttl = (cfg_ttl > 0 && cfg_ttl <= NF_PREFACE_TTL_MAX) ?
		   (u8)cfg_ttl : oiph->ttl;
	iph->protocol = IPPROTO_TCP;
	iph->check = 0;
	iph->saddr = oiph->saddr;
	iph->daddr = oiph->daddr;
	iph->check = ip_fast_csum((unsigned char *)iph, iph->ihl);

	th = tcp_hdr(skb);
	init_decoy_tcp(th, oth, pl->data, pl_len);
	rcu_read_unlock();

	th->check = tcp_v4_check(tcp_len, iph->saddr, iph->daddr,
				 csum_partial(th, tcp_len, 0));
	if (READ_ONCE(bad_csum))
		th->check = corrupt_tcp_csum(th->check);

	return skb;
}

#if IS_ENABLED(CONFIG_IPV6)
static struct sk_buff *build_decoy6(const struct sk_buff *oskb,
				    const struct ipv6hdr *oip6h,
				    const struct tcphdr *oth,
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
		*errp = -ENOENT;
		return NULL;
	}
	pl_len = pl->len;

	skb = alloc_decoy_skb(oskb, sizeof(*ip6h), pl_len, errp);
	if (unlikely(!skb)) {
		rcu_read_unlock();
		return NULL;
	}

	skb->protocol = htons(ETH_P_IPV6);
	memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));

	tcp_len = sizeof(*th) + pl_len;
	cfg_ttl = READ_ONCE(ttl);

	ip6h = ipv6_hdr(skb);
	*ip6h = *oip6h;
	ip6h->payload_len = htons(tcp_len);
	ip6h->nexthdr = IPPROTO_TCP;
	ip6h->hop_limit = (cfg_ttl > 0 && cfg_ttl <= NF_PREFACE_TTL_MAX) ?
			  (u8)cfg_ttl : oip6h->hop_limit;

	th = tcp_hdr(skb);
	init_decoy_tcp(th, oth, pl->data, pl_len);
	rcu_read_unlock();

	th->check = csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr, tcp_len,
				    IPPROTO_TCP, csum_partial(th, tcp_len, 0));
	if (READ_ONCE(bad_csum))
		th->check = corrupt_tcp_csum(th->check);

	return skb;
}
#endif

/* ---------- Netfilter POST_ROUTING Hooks ---------- */

static unsigned int nf_preface_hook4(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct sk_buff *decoy;
	struct iphdr _iph, *iph;
	struct tcphdr _th, *th;
	int nh_off, err;
	unsigned int l4_off, sent_pkts, alloc_errs;
	bool observe, is_auto, is_synack, is_data;
	u32 daddr_host;

	if (!READ_ONCE(enabled) || !READ_ONCE(enable_ipv4))
		return NF_ACCEPT;

	ct = nf_ct_get(skb, &ctinfo);
	if (ctinfo == IP_CT_UNTRACKED)
		return NF_ACCEPT;

	observe = READ_ONCE(observe_only);
	is_auto = READ_ONCE(auto_mode);

	if (!is_auto) {
		if (skb->mark != READ_ONCE(fwmark))
			return NF_ACCEPT;
	} else {
		if (!ct)
			return NF_ACCEPT;
		if (ctinfo != IP_CT_ESTABLISHED &&
		    ctinfo != IP_CT_ESTABLISHED_REPLY)
			return NF_ACCEPT;
	}

	if (!observe && ct && (READ_ONCE(ct->mark) & ct_done_mask)) {
		nf_preface_stat_inc(skipped_done_packets);
		return NF_ACCEPT;
	}

	if (!oif_allowed(state->out)) {
		nf_preface_stat_inc(skipped_oif_packets);
		return NF_ACCEPT;
	}

	nh_off = skb_network_offset(skb);
	if (unlikely(nh_off < 0)) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	iph = skb_header_pointer(skb, nh_off, sizeof(_iph), &_iph);
	if (unlikely(!iph || iph->version != 4 ||
		     iph->ihl < NF_PREFACE_IP4_MIN_IHL)) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	if (iph->protocol != IPPROTO_TCP)
		return NF_ACCEPT;

	if (unlikely(ip_is_fragment(iph))) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	daddr_host = ntohl(iph->daddr);
	if (nf_preface_ipv4_is_non_unicast(daddr_host) ||
	    (READ_ONCE(skip_private) && nf_preface_ipv4_is_private(daddr_host))) {
		nf_preface_stat_inc(skipped_private_packets);
		return NF_ACCEPT;
	}

	l4_off = (unsigned int)nh_off + (unsigned int)iph->ihl * 4U;
	th = skb_header_pointer(skb, l4_off, sizeof(_th), &_th);
	if (unlikely(!th || !nf_preface_tcp_hdr_valid(skb->len, l4_off, th->doff))) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	is_synack = nf_preface_tcp_flags_is_synack(th->syn, th->ack,
						   th->fin, th->rst);
	if (is_synack) {
		if (observe && READ_ONCE(inbound_synack) &&
		    (!is_auto || ctinfo == IP_CT_ESTABLISHED_REPLY))
			nf_preface_stat_inc(observed_v4_in_synack_packets);
		return NF_ACCEPT;
	}

	is_data = nf_preface_tcp_flags_is_data(th->syn, th->ack,
					       th->fin, th->rst) &&
		  nf_preface_tcp_has_payload(skb->len, l4_off, th->doff);
	if (!is_data)
		return NF_ACCEPT;

	if (is_auto && ctinfo != IP_CT_ESTABLISHED)
		return NF_ACCEPT;

	if (observe) {
		nf_preface_stat_inc(observed_v4_out_packets);
		return NF_ACCEPT;
	}

	if (ct) {
		if (unlikely(!nf_ct_is_confirmed(ct))) {
			nf_preface_stat_inc(skipped_unsupported_packets);
			return NF_ACCEPT;
		}
		if (!claim_ct_flow(ct))
			return NF_ACCEPT;
	}

	nf_preface_stat_inc(inject_v4_out_attempts);

	decoy = build_decoy4(skb, iph, th, &err);
	if (!decoy) {
		if (err == -EMSGSIZE || err == -EOPNOTSUPP)
			nf_preface_stat_inc(skipped_unsupported_packets);
		else if (err == -ENOMEM)
			nf_preface_stat_inc(alloc_errors);
		return NF_ACCEPT;
	}

	err = send_decoy_skb(decoy, state, &sent_pkts, &alloc_errs);
	if (sent_pkts)
		nf_preface_stat_add(decoy_packets_sent, sent_pkts);
	if (alloc_errs)
		nf_preface_stat_add(alloc_errors, alloc_errs);
	if (err)
		nf_preface_stat_inc(tx_errors);
	else
		nf_preface_stat_inc(inject_v4_out_success);

	return NF_ACCEPT;
}

#if IS_ENABLED(CONFIG_IPV6)
static unsigned int nf_preface_hook6(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct sk_buff *decoy;
	struct ipv6hdr _ip6h, *ip6h;
	struct tcphdr _th, *th;
	int nh_off, err;
	unsigned int l4_off, sent_pkts, alloc_errs;
	bool observe, is_auto, is_synack, is_data;
	u32 w0, w1, w2, w3;

	if (!READ_ONCE(enabled) || !READ_ONCE(enable_ipv6))
		return NF_ACCEPT;

	ct = nf_ct_get(skb, &ctinfo);
	if (ctinfo == IP_CT_UNTRACKED)
		return NF_ACCEPT;

	observe = READ_ONCE(observe_only);
	is_auto = READ_ONCE(auto_mode);

	if (!is_auto) {
		if (skb->mark != READ_ONCE(fwmark))
			return NF_ACCEPT;
	} else {
		if (!ct)
			return NF_ACCEPT;
		if (ctinfo != IP_CT_ESTABLISHED &&
		    ctinfo != IP_CT_ESTABLISHED_REPLY)
			return NF_ACCEPT;
	}

	if (!observe && ct && (READ_ONCE(ct->mark) & ct_done_mask)) {
		nf_preface_stat_inc(skipped_done_packets);
		return NF_ACCEPT;
	}

	if (!oif_allowed(state->out)) {
		nf_preface_stat_inc(skipped_oif_packets);
		return NF_ACCEPT;
	}

	nh_off = skb_network_offset(skb);
	if (unlikely(nh_off < 0)) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	ip6h = skb_header_pointer(skb, nh_off, sizeof(_ip6h), &_ip6h);
	if (unlikely(!ip6h || ip6h->version != 6)) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	/* Only direct TCP without IPv6 extension headers is supported. */
	if (ip6h->nexthdr != IPPROTO_TCP) {
		if (ct && nf_ct_protonum(ct) == IPPROTO_TCP)
			nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	w0 = ntohl(ip6h->daddr.s6_addr32[0]);
	w1 = ntohl(ip6h->daddr.s6_addr32[1]);
	w2 = ntohl(ip6h->daddr.s6_addr32[2]);
	w3 = ntohl(ip6h->daddr.s6_addr32[3]);

	if (nf_preface_ipv6_is_non_unicast(w0, w1, w2, w3) ||
	    (READ_ONCE(skip_private) &&
	     nf_preface_ipv6_is_private(w0, w1, w2, w3))) {
		nf_preface_stat_inc(skipped_private_packets);
		return NF_ACCEPT;
	}

	l4_off = (unsigned int)nh_off + sizeof(*ip6h);
	th = skb_header_pointer(skb, l4_off, sizeof(_th), &_th);
	if (unlikely(!th || !nf_preface_tcp_hdr_valid(skb->len, l4_off, th->doff))) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	is_synack = nf_preface_tcp_flags_is_synack(th->syn, th->ack,
						   th->fin, th->rst);
	if (is_synack) {
		if (observe && READ_ONCE(inbound_synack) &&
		    (!is_auto || ctinfo == IP_CT_ESTABLISHED_REPLY))
			nf_preface_stat_inc(observed_v6_in_synack_packets);
		return NF_ACCEPT;
	}

	is_data = nf_preface_tcp_flags_is_data(th->syn, th->ack,
					       th->fin, th->rst) &&
		  nf_preface_tcp_has_payload(skb->len, l4_off, th->doff);
	if (!is_data)
		return NF_ACCEPT;

	if (is_auto && ctinfo != IP_CT_ESTABLISHED)
		return NF_ACCEPT;

	if (observe) {
		nf_preface_stat_inc(observed_v6_out_packets);
		return NF_ACCEPT;
	}

	if (ct) {
		if (unlikely(!nf_ct_is_confirmed(ct))) {
			nf_preface_stat_inc(skipped_unsupported_packets);
			return NF_ACCEPT;
		}
		if (!claim_ct_flow(ct))
			return NF_ACCEPT;
	}

	nf_preface_stat_inc(inject_v6_out_attempts);

	decoy = build_decoy6(skb, ip6h, th, &err);
	if (!decoy) {
		if (err == -EMSGSIZE || err == -EOPNOTSUPP)
			nf_preface_stat_inc(skipped_unsupported_packets);
		else if (err == -ENOMEM)
			nf_preface_stat_inc(alloc_errors);
		return NF_ACCEPT;
	}

	err = send_decoy_skb(decoy, state, &sent_pkts, &alloc_errs);
	if (sent_pkts)
		nf_preface_stat_add(decoy_packets_sent, sent_pkts);
	if (alloc_errs)
		nf_preface_stat_add(alloc_errors, alloc_errs);
	if (err)
		nf_preface_stat_inc(tx_errors);
	else
		nf_preface_stat_inc(inject_v6_out_success);

	return NF_ACCEPT;
}
#endif

static const struct nf_hook_ops nf_preface_hook_v4 = {
	.hook		= nf_preface_hook4,
	.pf		= NFPROTO_IPV4,
	.hooknum	= NF_INET_POST_ROUTING,
	.priority	= NF_IP_PRI_LAST - 1,
};

#if IS_ENABLED(CONFIG_IPV6)
static const struct nf_hook_ops nf_preface_hook_v6 = {
	.hook		= nf_preface_hook6,
	.pf		= NFPROTO_IPV6,
	.hooknum	= NF_INET_POST_ROUTING,
	.priority	= NF_IP6_PRI_LAST - 1,
};
#endif

/* ---------- Payload Helpers & /proc/nf_preface/{stats,payload} ---------- */

static void install_payload(struct nf_preface_payload *new_pl)
{
	struct nf_preface_payload *old_pl;

	mutex_lock(&payload_write_mutex);
	old_pl = rcu_dereference_protected(active_payload,
					   lockdep_is_held(&payload_write_mutex));
	rcu_assign_pointer(active_payload, new_pl);
	mutex_unlock(&payload_write_mutex);

	if (old_pl)
		kfree_rcu(old_pl, rcu);
}

static int set_payload_bytes(const u8 *data, unsigned int len)
{
	struct nf_preface_payload *new_pl;

	if (!nf_preface_payload_len_valid(len))
		return -EINVAL;

	new_pl = kmalloc(struct_size(new_pl, data, len), GFP_KERNEL);
	if (!new_pl)
		return -ENOMEM;

	new_pl->len = len;
	memcpy(new_pl->data, data, len);
	install_payload(new_pl);
	return 0;
}

#if IS_ENABLED(CONFIG_PROC_FS)
static void collect_stats_snapshot(struct nf_preface_stats_snapshot *total)
{
	int cpu;

	memset(total, 0, sizeof(*total));

	for_each_possible_cpu(cpu) {
		const struct nf_preface_stats *s = per_cpu_ptr(&pcpu_stats, cpu);
		struct nf_preface_stats_snapshot snap;
		unsigned int start;

		do {
			start = u64_stats_fetch_begin(&s->syncp);
			snap.observed_v4_out_packets =
				u64_stats_read(&s->observed_v4_out_packets);
			snap.observed_v4_in_synack_packets =
				u64_stats_read(&s->observed_v4_in_synack_packets);
			snap.observed_v6_out_packets =
				u64_stats_read(&s->observed_v6_out_packets);
			snap.observed_v6_in_synack_packets =
				u64_stats_read(&s->observed_v6_in_synack_packets);
			snap.inject_v4_out_attempts =
				u64_stats_read(&s->inject_v4_out_attempts);
			snap.inject_v4_out_success =
				u64_stats_read(&s->inject_v4_out_success);
			snap.inject_v6_out_attempts =
				u64_stats_read(&s->inject_v6_out_attempts);
			snap.inject_v6_out_success =
				u64_stats_read(&s->inject_v6_out_success);
			snap.decoy_packets_sent =
				u64_stats_read(&s->decoy_packets_sent);
			snap.skipped_done_packets =
				u64_stats_read(&s->skipped_done_packets);
			snap.skipped_private_packets =
				u64_stats_read(&s->skipped_private_packets);
			snap.skipped_oif_packets =
				u64_stats_read(&s->skipped_oif_packets);
			snap.skipped_unsupported_packets =
				u64_stats_read(&s->skipped_unsupported_packets);
			snap.alloc_errors =
				u64_stats_read(&s->alloc_errors);
			snap.tx_errors =
				u64_stats_read(&s->tx_errors);
		} while (u64_stats_fetch_retry(&s->syncp, start));

		total->observed_v4_out_packets += snap.observed_v4_out_packets;
		total->observed_v4_in_synack_packets += snap.observed_v4_in_synack_packets;
		total->observed_v6_out_packets += snap.observed_v6_out_packets;
		total->observed_v6_in_synack_packets += snap.observed_v6_in_synack_packets;
		total->inject_v4_out_attempts += snap.inject_v4_out_attempts;
		total->inject_v4_out_success += snap.inject_v4_out_success;
		total->inject_v6_out_attempts += snap.inject_v6_out_attempts;
		total->inject_v6_out_success += snap.inject_v6_out_success;
		total->decoy_packets_sent += snap.decoy_packets_sent;
		total->skipped_done_packets += snap.skipped_done_packets;
		total->skipped_private_packets += snap.skipped_private_packets;
		total->skipped_oif_packets += snap.skipped_oif_packets;
		total->skipped_unsupported_packets += snap.skipped_unsupported_packets;
		total->alloc_errors += snap.alloc_errors;
		total->tx_errors += snap.tx_errors;
	}
}

static int stats_show(struct seq_file *m, void *v)
{
	struct nf_preface_stats_snapshot total;
	const struct nf_preface_payload *pl;
	unsigned int pl_len = 0;

	collect_stats_snapshot(&total);

	rcu_read_lock();
	pl = rcu_dereference(active_payload);
	if (pl)
		pl_len = pl->len;
	rcu_read_unlock();

	seq_printf(m, "version:                       %s\n",
		   NF_PREFACE_VERSION);
	seq_printf(m, "enabled:                       %u\n",
		   (unsigned int)READ_ONCE(enabled));
	seq_printf(m, "observe_only:                  %u\n",
		   (unsigned int)READ_ONCE(observe_only));
	seq_printf(m, "active_tx_compiled:            %u\n",
		   (unsigned int)active_tx_supported);
	seq_printf(m, "auto_mode:                     %u\n",
		   (unsigned int)READ_ONCE(auto_mode));
	seq_printf(m, "inbound_synack:                %u\n",
		   (unsigned int)READ_ONCE(inbound_synack));
	seq_printf(m, "skip_private:                  %u\n",
		   (unsigned int)READ_ONCE(skip_private));
	seq_printf(m, "enable_ipv4:                   %u\n",
		   (unsigned int)READ_ONCE(enable_ipv4));
	seq_printf(m, "enable_ipv6:                   %u\n",
		   (unsigned int)READ_ONCE(enable_ipv6));
	seq_printf(m, "oif:                           %s\n",
		   oif[0] ? oif : "all-non-lo");
	seq_printf(m, "ttl:                           %u\n",
		   READ_ONCE(ttl));
	seq_printf(m, "bad_csum:                      %u\n",
		   (unsigned int)READ_ONCE(bad_csum));
	seq_printf(m, "repeat:                        %u\n",
		   READ_ONCE(repeat));
	seq_printf(m, "ct_mark_bit:                   %u\n",
		   ct_mark_bit);
	seq_printf(m, "ct_mark_mask:                  0x%08x\n",
		   ct_done_mask);
	seq_printf(m, "fwmark:                        0x%08x\n",
		   READ_ONCE(fwmark));
	seq_printf(m, "payload_bytes:                 %u\n",
		   pl_len);
	seq_printf(m, "observed_v4_out_packets:       %llu\n",
		   total.observed_v4_out_packets);
	seq_printf(m, "observed_v4_in_synack_packets: %llu\n",
		   total.observed_v4_in_synack_packets);
	seq_printf(m, "observed_v6_out_packets:       %llu\n",
		   total.observed_v6_out_packets);
	seq_printf(m, "observed_v6_in_synack_packets: %llu\n",
		   total.observed_v6_in_synack_packets);
	seq_printf(m, "inject_v4_out_attempts:        %llu\n",
		   total.inject_v4_out_attempts);
	seq_printf(m, "inject_v4_out_success:         %llu\n",
		   total.inject_v4_out_success);
	seq_printf(m, "inject_v6_out_attempts:        %llu\n",
		   total.inject_v6_out_attempts);
	seq_printf(m, "inject_v6_out_success:         %llu\n",
		   total.inject_v6_out_success);
	seq_printf(m, "decoy_packets_sent:            %llu\n",
		   total.decoy_packets_sent);
	seq_printf(m, "skipped_done_packets:          %llu\n",
		   total.skipped_done_packets);
	seq_printf(m, "skipped_private_packets:       %llu\n",
		   total.skipped_private_packets);
	seq_printf(m, "skipped_oif_packets:           %llu\n",
		   total.skipped_oif_packets);
	seq_printf(m, "skipped_unsupported_packets:   %llu\n",
		   total.skipped_unsupported_packets);
	seq_printf(m, "alloc_errors:                  %llu\n",
		   total.alloc_errors);
	seq_printf(m, "tx_errors:                     %llu\n",
		   total.tx_errors);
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

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	if (mutex_lock_interruptible(&payload_write_mutex))
		return -ERESTARTSYS;

	pl = rcu_dereference_protected(active_payload,
				       lockdep_is_held(&payload_write_mutex));
	if (!pl || pl->len == 0) {
		mutex_unlock(&payload_write_mutex);
		return 0;
	}
	len = pl->len;
	tmp = kmemdup(pl->data, len, GFP_KERNEL);
	mutex_unlock(&payload_write_mutex);

	if (!tmp)
		return -ENOMEM;

	ret = simple_read_from_buffer(ubuf, count, ppos, tmp, len);
	kfree(tmp);
	return ret;
}

/*
 * Accepts arbitrary opaque bytes (1..NF_PREFACE_MAX_PAYLOAD). No protocol
 * grammar validation is performed in the kernel.
 */
static ssize_t payload_write(struct file *file, const char __user *ubuf,
			     size_t count, loff_t *ppos)
{
	struct nf_preface_payload *new_pl;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	if (!nf_preface_payload_len_valid(count) || *ppos != 0)
		return -EINVAL;

	new_pl = kmalloc(struct_size(new_pl, data, count), GFP_KERNEL);
	if (!new_pl)
		return -ENOMEM;

	if (copy_from_user(new_pl->data, ubuf, count)) {
		kfree(new_pl);
		return -EFAULT;
	}

	new_pl->len = (unsigned int)count;
	install_payload(new_pl);

	*ppos = count;
	pr_info_ratelimited("updated payload (%zu bytes)\n", count);
	return count;
}

static const struct proc_ops payload_proc_ops = {
	.proc_read	= payload_read,
	.proc_write	= payload_write,
	.proc_lseek	= default_llseek,
};
#endif /* IS_ENABLED(CONFIG_PROC_FS) */

/* ---------- Module Init / Exit ---------- */

static void free_active_payload_sync(void)
{
	struct nf_preface_payload *old_pl;

	mutex_lock(&payload_write_mutex);
	old_pl = rcu_dereference_protected(active_payload,
					   lockdep_is_held(&payload_write_mutex));
	RCU_INIT_POINTER(active_payload, NULL);
	mutex_unlock(&payload_write_mutex);

	synchronize_rcu();
	rcu_barrier();
	kfree(old_pl);
}

static int __init nf_preface_init(void)
{
	int cpu, ret;

	if (!nf_preface_ct_mark_bit_valid(ct_mark_bit)) {
		pr_err("invalid ct_mark_bit=%u (must be 0..%u)\n",
		       ct_mark_bit, NF_PREFACE_CT_MARK_BIT_MAX);
		return -EINVAL;
	}

	if (!nf_preface_preset_valid(preset)) {
		pr_err("unknown preset=\"%s\" (supported: \"ssh\", \"h2c\")\n",
		       preset);
		return -EINVAL;
	}

	if (!nf_preface_ttl_valid(ttl)) {
		pr_err("invalid ttl=%u (must be 0..%u)\n",
		       ttl, NF_PREFACE_TTL_MAX);
		return -EINVAL;
	}

	if (!nf_preface_repeat_valid(repeat)) {
		pr_err("invalid repeat=%u (must be %u..%u)\n",
		       repeat, NF_PREFACE_REPEAT_MIN, NF_PREFACE_REPEAT_MAX);
		return -EINVAL;
	}

	if (!observe_only && !active_tx_supported) {
		pr_err("observe_only=0 rejected: active packet generation is disabled in this build\n");
		return -EOPNOTSUPP;
	}

	if (!nf_preface_mode_combination_valid(observe_only, inbound_synack)) {
		pr_err("inbound_synack=1 is unsupported when observe_only=0\n");
		return -EOPNOTSUPP;
	}

	if (enable_ipv6 && !IS_ENABLED(CONFIG_IPV6)) {
		pr_err("enable_ipv6=1 unsupported on kernel without CONFIG_IPV6\n");
		return -EOPNOTSUPP;
	}

	if (oif[0] != '\0') {
		if (!dev_valid_name(oif) || strcmp(oif, "lo") == 0) {
			pr_err("invalid oif=\"%s\"\n", oif);
			return -EINVAL;
		}
	}

	ct_done_mask = BIT(ct_mark_bit);

	for_each_possible_cpu(cpu)
		u64_stats_init(&per_cpu_ptr(&pcpu_stats, cpu)->syncp);

	if (strcmp(preset, "h2c") == 0)
		ret = set_payload_bytes(preset_h2c, sizeof(preset_h2c));
	else
		ret = set_payload_bytes(preset_ssh, sizeof(preset_ssh) - 1);
	if (ret)
		return ret;

	ret = nf_ct_netns_get(&init_net, NFPROTO_IPV4);
	if (ret) {
		pr_err("nf_ct_netns_get(ipv4) failed: %d\n", ret);
		goto err_payload;
	}

	ret = nf_register_net_hook(&init_net, &nf_preface_hook_v4);
	if (ret) {
		pr_err("nf_register_net_hook(ipv4) failed: %d\n", ret);
		goto err_ct_v4;
	}

#if IS_ENABLED(CONFIG_IPV6)
	ret = nf_ct_netns_get(&init_net, NFPROTO_IPV6);
	if (ret) {
		pr_err("nf_ct_netns_get(ipv6) failed: %d\n", ret);
		goto err_v4;
	}

	ret = nf_register_net_hook(&init_net, &nf_preface_hook_v6);
	if (ret) {
		pr_err("nf_register_net_hook(ipv6) failed: %d\n", ret);
		goto err_ct_v6;
	}
#endif

#if IS_ENABLED(CONFIG_PROC_FS)
	proc_dir = proc_mkdir(NF_PREFACE_PROC_DIR, NULL);
	if (!proc_dir) {
		pr_err("proc_mkdir(%s) failed\n", NF_PREFACE_PROC_DIR);
		ret = -ENOMEM;
		goto err_v6;
	}
	if (!proc_create("stats", 0444, proc_dir, &stats_proc_ops) ||
	    !proc_create("payload", 0600, proc_dir, &payload_proc_ops)) {
		pr_err("proc_create failed\n");
		ret = -ENOMEM;
		goto err_proc;
	}
#endif

	pr_info("loaded v%s (enabled=%u observe_only=%u auto_mode=%u inbound_synack=%u skip_private=%u oif=%s ttl=%u bad_csum=%u repeat=%u preset=%s ct_mark=0x%08x ipv4=%u ipv6=%u)\n",
		NF_PREFACE_VERSION, (unsigned int)enabled,
		(unsigned int)observe_only, (unsigned int)auto_mode,
		(unsigned int)inbound_synack, (unsigned int)skip_private,
		oif[0] ? oif : "all-non-lo",
		ttl, (unsigned int)bad_csum, repeat, preset, ct_done_mask,
		(unsigned int)enable_ipv4, (unsigned int)enable_ipv6);
	return 0;

#if IS_ENABLED(CONFIG_PROC_FS)
err_proc:
	proc_remove(proc_dir);
	proc_dir = NULL;
err_v6:
#if IS_ENABLED(CONFIG_IPV6)
	nf_unregister_net_hook(&init_net, &nf_preface_hook_v6);
#endif
#endif
#if IS_ENABLED(CONFIG_IPV6)
err_ct_v6:
	nf_ct_netns_put(&init_net, NFPROTO_IPV6);
err_v4:
#endif
#if IS_ENABLED(CONFIG_PROC_FS) || IS_ENABLED(CONFIG_IPV6)
	nf_unregister_net_hook(&init_net, &nf_preface_hook_v4);
#endif
err_ct_v4:
	nf_ct_netns_put(&init_net, NFPROTO_IPV4);
err_payload:
	free_active_payload_sync();
	return ret;
}

static void __exit nf_preface_exit(void)
{
#if IS_ENABLED(CONFIG_PROC_FS)
	if (proc_dir) {
		proc_remove(proc_dir);
		proc_dir = NULL;
	}
#endif

#if IS_ENABLED(CONFIG_IPV6)
	nf_unregister_net_hook(&init_net, &nf_preface_hook_v6);
	nf_ct_netns_put(&init_net, NFPROTO_IPV6);
#endif
	nf_unregister_net_hook(&init_net, &nf_preface_hook_v4);
	nf_ct_netns_put(&init_net, NFPROTO_IPV4);

	free_active_payload_sync();

	pr_info("unloaded\n");
}

module_init(nf_preface_init);
module_exit(nf_preface_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("SuzukiHonoka");
MODULE_DESCRIPTION("Conservative Netfilter TCP preface observer and optional outbound synthetic-packet module");
MODULE_VERSION(NF_PREFACE_VERSION);
MODULE_SOFTDEP("pre: nf_conntrack");
