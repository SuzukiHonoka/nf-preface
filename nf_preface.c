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
 *   - Active injection (observe_only=0, opt-in) supports established outbound
 *     TCP data packets (immediate) and optional inbound SYN+ACK flows
 *     (inbound_synack=1, deferred via a bounded per-CPU softirq hrtimer so the
 *     real SYN+ACK always returns NF_ACCEPT untouched); synthetic packets are
 *     marked IP_CT_UNTRACKED and transmitted via dst_output() so POST_ROUTING
 *     policies still apply.
 *   - Unrelated flows (non-TCP, private/non-unicast, wrong oif, passive mode)
 *     never mutate conntrack marks.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/cache.h>
#include <linux/jump_label.h>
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
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/ip.h>
#include <net/netfilter/nf_conntrack.h>

#if IS_ENABLED(CONFIG_IPV6)
#include <linux/ipv6.h>
#include <linux/netfilter_ipv6.h>
#include <net/ipv6.h>
#endif

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
#include <linux/spinlock.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/random.h>
#include <net/dst.h>
#include <net/tcp.h>
#include <net/checksum.h>
#include <net/netfilter/nf_conntrack_ecache.h>
#if IS_ENABLED(CONFIG_IPV6)
#include <net/ip6_checksum.h>
#endif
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

#define NF_PREFACE_PROC_DIR		"nf_preface"

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
#define NF_PREFACE_DEFERRED_MAX_PER_CPU	64U
static const bool active_tx_supported = true;
static void drain_deferred_queues(void);
#else
static const bool active_tx_supported;
static inline void drain_deferred_queues(void) {}
#endif

static const u8 preset_ssh[] = "SSH-2.0-OpenSSH_9.6\r\n";
static const u8 preset_h2c[] = {
	'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.', '0',
	'\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
	0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00
};
/* Valid TLS 1.3 ClientHello record carrying whitelisted SNI "speedtest.net". */
static const u8 preset_ftls[] = {
	0x16, 0x03, 0x01, 0x00, 0x70, 0x01, 0x00, 0x00, 0x6c, 0x03, 0x03, 0x00,
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
	0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x1f, 0x1e, 0x1d, 0x1c,
	0x1b, 0x1a, 0x19, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x10,
	0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04,
	0x03, 0x02, 0x01, 0x00, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00,
	0x00, 0x1f, 0x00, 0x00, 0x00, 0x12, 0x00, 0x10, 0x00, 0x00, 0x0d, 0x73,
	0x70, 0x65, 0x65, 0x64, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x6e, 0x65, 0x74,
	0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
};

/*
 * Concurrency & Synchronization Strategy:
 *
 * 1. Mutable runtime parameters (enabled, observe_only, auto_mode,
 *    inbound_synack, skip_private, ttl, bad_csum, repeat, fwmark,
 *    enable_ipv4, enable_ipv6):
 *      - Writers: serialized by config_mutex, published with WRITE_ONCE()
 *        and mirrored into static_key jump labels for hot-path booleans.
 *      - Readers (packet hooks / proc): lockless via static_branch_*() or
 *        READ_ONCE().
 *      - Hook lifecycle: IPv4/IPv6 Netfilter hooks and nf_conntrack netns
 *        references are registered lazily only when enabled=1 and the
 *        corresponding address family is enabled, eliminating hook and
 *        conntrack overhead when disabled.
 *
 * 2. Load-time immutable parameters (oif, preset, ct_mark_bit, ct_done_mask):
 *      - Validated during init and never modified afterwards. When oif is set,
 *        its init_net ifindex is cached via a netdevice notifier so packet
 *        hooks compare an integer instead of calling strncmp().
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
 *      - Claimed atomically via try_cmpxchg() only in active mode on eligible
 *        external flows: confirmed TCP, or UDP from its first packet when
 *        udp_stun=1. Never modified in passive observation.
 */

static DEFINE_MUTEX(config_mutex);
static DEFINE_MUTEX(payload_write_mutex);

/* Protected by config_mutex. */
static bool module_ready;
static bool v4_active;
#if IS_ENABLED(CONFIG_IPV6)
static bool v6_active;
#endif

/* ---------- Validated Module Parameters ---------- */

static bool enabled __read_mostly;
static bool observe_only __read_mostly = true;
static bool auto_mode __read_mostly = true;
static bool inbound_synack __read_mostly;
static bool skip_private __read_mostly = true;
static unsigned int ttl __read_mostly = 3;
static bool bad_csum __read_mostly;
static bool bad_seq __read_mostly;
static bool ts_paws __read_mostly;
static bool udp_stun __read_mostly;
static unsigned int udp_ttl __read_mostly = 3;
static unsigned int udp_port __read_mostly;
static unsigned int repeat __read_mostly = 1;
static unsigned int synack_delay_us __read_mostly = 1000;
static unsigned int fwmark __read_mostly = 0x50520001;
static bool enable_ipv4 __read_mostly = true;
static bool enable_ipv6 __read_mostly = IS_ENABLED(CONFIG_IPV6);

static char oif[IFNAMSIZ] __read_mostly;
static int oif_ifindex __read_mostly;
static bool oif_notifier_reg;
static char preset[16] = "ssh";
static unsigned int ct_mark_bit __read_mostly = 30;
static u32 ct_done_mask __read_mostly;

/* Hot-path static keys, kept in sync with runtime booleans under config_mutex. */
static DEFINE_STATIC_KEY_TRUE(key_observe_only);
static DEFINE_STATIC_KEY_TRUE(key_auto_mode);
static DEFINE_STATIC_KEY_TRUE(key_skip_private);
static DEFINE_STATIC_KEY_FALSE(key_inbound_synack);
static DEFINE_STATIC_KEY_FALSE(key_udp_stun);

static int sync_net_hooks_locked(void);

static void sync_static_key_locked(struct static_key *key, bool val)
{
	if (val)
		static_key_enable(key);
	else
		static_key_disable(key);
}

static void sync_all_static_keys_locked(void)
{
	sync_static_key_locked(&key_observe_only.key, observe_only);
	sync_static_key_locked(&key_auto_mode.key, auto_mode);
	sync_static_key_locked(&key_skip_private.key, skip_private);
	sync_static_key_locked(&key_inbound_synack.key, inbound_synack);
	sync_static_key_locked(&key_udp_stun.key, udp_stun);
}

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

static int param_set_bool_with_key(const char *val, bool *target,
				   struct static_key *key)
{
	bool v, old;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	mutex_lock(&config_mutex);
	old = *target;
	WRITE_ONCE(*target, v);
	if (module_ready && old != v)
		sync_static_key_locked(key, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static int param_set_auto_mode(const char *val, const struct kernel_param *kp)
{
	return param_set_bool_with_key(val, &auto_mode, &key_auto_mode.key);
}

static const struct kernel_param_ops nf_preface_auto_mode_ops = {
	.set = param_set_auto_mode,
	.get = param_get_bool_ro_safe,
};

static int param_set_skip_private(const char *val, const struct kernel_param *kp)
{
	return param_set_bool_with_key(val, &skip_private, &key_skip_private.key);
}

static const struct kernel_param_ops nf_preface_skip_private_ops = {
	.set = param_set_skip_private,
	.get = param_get_bool_ro_safe,
};

static int param_set_udp_stun(const char *val, const struct kernel_param *kp)
{
	return param_set_bool_with_key(val, &udp_stun, &key_udp_stun.key);
}

static const struct kernel_param_ops nf_preface_udp_stun_ops = {
	.set = param_set_udp_stun,
	.get = param_get_bool_ro_safe,
};

static int param_set_enabled(const char *val, const struct kernel_param *kp)
{
	bool v, old;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	mutex_lock(&config_mutex);
	old = enabled;
	WRITE_ONCE(enabled, v);
	if (module_ready) {
		ret = sync_net_hooks_locked();
		if (ret)
			WRITE_ONCE(enabled, old);
	}
	mutex_unlock(&config_mutex);

	if (!ret && !v)
		drain_deferred_queues();
	return ret;
}

static const struct kernel_param_ops nf_preface_enabled_ops = {
	.set = param_set_enabled,
	.get = param_get_bool_ro_safe,
};

static int param_set_enable_ipv4(const char *val, const struct kernel_param *kp)
{
	bool v, old;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	mutex_lock(&config_mutex);
	old = enable_ipv4;
	WRITE_ONCE(enable_ipv4, v);
	if (module_ready) {
		ret = sync_net_hooks_locked();
		if (ret)
			WRITE_ONCE(enable_ipv4, old);
	}
	mutex_unlock(&config_mutex);

	if (!ret && !v)
		drain_deferred_queues();
	return ret;
}

static const struct kernel_param_ops nf_preface_ipv4_ops = {
	.set = param_set_enable_ipv4,
	.get = param_get_bool_ro_safe,
};

static int param_set_observe_only(const char *val, const struct kernel_param *kp)
{
	bool v, old;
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
	old = observe_only;
	WRITE_ONCE(observe_only, v);
	if (module_ready && old != v)
		sync_static_key_locked(&key_observe_only.key, v);
	mutex_unlock(&config_mutex);

	if (v)
		drain_deferred_queues();
	return 0;
}

static const struct kernel_param_ops nf_preface_observe_ops = {
	.set = param_set_observe_only,
	.get = param_get_bool_ro_safe,
};

static int param_set_inbound_synack(const char *val, const struct kernel_param *kp)
{
	bool v, old;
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
	old = inbound_synack;
	WRITE_ONCE(inbound_synack, v);
	if (module_ready && old != v)
		sync_static_key_locked(&key_inbound_synack.key, v);
	mutex_unlock(&config_mutex);

	if (!v)
		drain_deferred_queues();
	return 0;
}

static const struct kernel_param_ops nf_preface_inbound_ops = {
	.set = param_set_inbound_synack,
	.get = param_get_bool_ro_safe,
};

static int param_set_enable_ipv6(const char *val, const struct kernel_param *kp)
{
	bool v, old;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;

	if (v && !IS_ENABLED(CONFIG_IPV6)) {
		pr_warn_ratelimited("enable_ipv6=1 rejected: kernel built without CONFIG_IPV6\n");
		return -EOPNOTSUPP;
	}

	mutex_lock(&config_mutex);
	old = enable_ipv6;
	WRITE_ONCE(enable_ipv6, v);
	if (module_ready) {
		ret = sync_net_hooks_locked();
		if (ret)
			WRITE_ONCE(enable_ipv6, old);
	}
	mutex_unlock(&config_mutex);

	if (!ret && !v)
		drain_deferred_queues();
	return ret;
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

static int param_set_udp_ttl(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!nf_preface_ttl_valid(v)) {
		pr_warn_ratelimited("invalid udp_ttl=%u (must be 0..%u)\n",
				    v, NF_PREFACE_TTL_MAX);
		return -EINVAL;
	}

	mutex_lock(&config_mutex);
	WRITE_ONCE(udp_ttl, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_udp_ttl_ops = {
	.set = param_set_udp_ttl,
	.get = param_get_uint_ro_safe,
};

static int param_set_udp_port(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!nf_preface_udp_port_valid(v)) {
		pr_warn_ratelimited("invalid udp_port=%u (must be 0..%u)\n",
				    v, NF_PREFACE_UDP_PORT_MAX);
		return -EINVAL;
	}

	mutex_lock(&config_mutex);
	WRITE_ONCE(udp_port, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_udp_port_ops = {
	.set = param_set_udp_port,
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

static int param_set_synack_delay_us(const char *val,
				     const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!nf_preface_synack_delay_valid(v)) {
		pr_warn_ratelimited("invalid synack_delay_us=%u (must be 0..%u)\n",
				    v, NF_PREFACE_SYNACK_DELAY_MAX_US);
		return -EINVAL;
	}

	mutex_lock(&config_mutex);
	WRITE_ONCE(synack_delay_us, v);
	mutex_unlock(&config_mutex);
	return 0;
}

static const struct kernel_param_ops nf_preface_synack_delay_ops = {
	.set = param_set_synack_delay_us,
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

module_param_cb(enabled, &nf_preface_enabled_ops, &enabled, 0644);
MODULE_PARM_DESC(enabled, "Master enable switch (default: false)");

module_param_cb(observe_only, &nf_preface_observe_ops, &observe_only, 0644);
MODULE_PARM_DESC(observe_only, "Passive observation only; false enables outbound synthetic packets (default: true)");

module_param_cb(auto_mode, &nf_preface_auto_mode_ops, &auto_mode, 0644);
MODULE_PARM_DESC(auto_mode, "Match established external TCP flows automatically; false requires skb->mark == fwmark (default: true)");

module_param_cb(inbound_synack, &nf_preface_inbound_ops, &inbound_synack, 0644);
MODULE_PARM_DESC(inbound_synack, "Handle inbound TCP SYN+ACK flows (passive observe or deferred active decoy; default: false)");

module_param_cb(synack_delay_us, &nf_preface_synack_delay_ops, &synack_delay_us, 0644);
MODULE_PARM_DESC(synack_delay_us, "Delay in microseconds before sending active inbound SYN+ACK decoy (0..10000, default: 1000)");

module_param_cb(skip_private, &nf_preface_skip_private_ops, &skip_private, 0644);
MODULE_PARM_DESC(skip_private, "Skip RFC1918/CGNAT/link-local/ULA/documentation destinations (default: true)");

module_param_cb(ttl, &nf_preface_ttl_ops, &ttl, 0644);
MODULE_PARM_DESC(ttl, "Synthetic packet IPv4 TTL / IPv6 Hop Limit (0 = inherit, 1..255; default: 3)");

module_param_cb(bad_csum, &nf_preface_bool_ops, &bad_csum, 0644);
MODULE_PARM_DESC(bad_csum, "Flip bits in synthetic packet TCP checksum (default: false)");

module_param_cb(bad_seq, &nf_preface_bool_ops, &bad_seq, 0644);
MODULE_PARM_DESC(bad_seq, "Offset synthetic TCP seq behind RCV.NXT for RFC 793 discard at peer (default: false)");

module_param_cb(ts_paws, &nf_preface_bool_ops, &ts_paws, 0644);
MODULE_PARM_DESC(ts_paws, "Attach stale RFC 7323 TCP Timestamp option for PAWS discard when peer uses timestamps (default: false)");

module_param_cb(udp_stun, &nf_preface_udp_stun_ops, &udp_stun, 0644);
MODULE_PARM_DESC(udp_stun, "Enable UDP flow observation or once-per-flow RFC 5389 STUN Binding Request decoy (default: false)");

module_param_cb(udp_ttl, &nf_preface_udp_ttl_ops, &udp_ttl, 0644);
MODULE_PARM_DESC(udp_ttl, "Synthetic UDP STUN packet IPv4 TTL / IPv6 Hop Limit (0 = inherit, 1..255; default: 3)");

module_param_cb(udp_port, &nf_preface_udp_port_ops, &udp_port, 0644);
MODULE_PARM_DESC(udp_port, "Optional UDP port filter for udp_stun (0 = all UDP ports, 1..65535 = match sport or dport; default: 0)");

module_param_cb(repeat, &nf_preface_repeat_ops, &repeat, 0644);
MODULE_PARM_DESC(repeat, "Synthetic packet copies per flow in active mode (1..4, default: 1)");

module_param_string(oif, oif, sizeof(oif), 0444);
MODULE_PARM_DESC(oif, "Optional egress interface allowlist at load time; empty = all non-loopback interfaces");

module_param_string(preset, preset, sizeof(preset), 0444);
MODULE_PARM_DESC(preset, "Initial payload preset at load time: \"ssh\", \"h2c\", or \"ftls\" (default: \"ssh\")");

module_param(ct_mark_bit, uint, 0444);
MODULE_PARM_DESC(ct_mark_bit, "Bit index (0..31) in ct->mark reserved in active mode (default: 30 -> 0x40000000)");

module_param_cb(fwmark, &nf_preface_fwmark_ops, &fwmark, 0644);
MODULE_PARM_DESC(fwmark, "Required skb->mark when auto_mode=0 (default: 0x50520001)");

module_param_cb(enable_ipv4, &nf_preface_ipv4_ops, &enable_ipv4, 0644);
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
	u64_stats_t observed_v4_udp_packets;
	u64_stats_t observed_v6_out_packets;
	u64_stats_t observed_v6_in_synack_packets;
	u64_stats_t observed_v6_udp_packets;
	u64_stats_t inject_v4_out_attempts;
	u64_stats_t inject_v4_out_success;
	u64_stats_t inject_v4_in_synack_attempts;
	u64_stats_t inject_v4_in_synack_success;
	u64_stats_t inject_v4_udp_attempts;
	u64_stats_t inject_v4_udp_success;
	u64_stats_t inject_v6_out_attempts;
	u64_stats_t inject_v6_out_success;
	u64_stats_t inject_v6_in_synack_attempts;
	u64_stats_t inject_v6_in_synack_success;
	u64_stats_t inject_v6_udp_attempts;
	u64_stats_t inject_v6_udp_success;
	u64_stats_t decoy_packets_sent;
	u64_stats_t deferred_queue_drops;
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
	u64 observed_v4_udp_packets;
	u64 observed_v6_out_packets;
	u64 observed_v6_in_synack_packets;
	u64 observed_v6_udp_packets;
	u64 inject_v4_out_attempts;
	u64 inject_v4_out_success;
	u64 inject_v4_in_synack_attempts;
	u64 inject_v4_in_synack_success;
	u64 inject_v4_udp_attempts;
	u64 inject_v4_udp_success;
	u64 inject_v6_out_attempts;
	u64 inject_v6_out_success;
	u64 inject_v6_in_synack_attempts;
	u64 inject_v6_in_synack_success;
	u64 inject_v6_udp_attempts;
	u64 inject_v6_udp_success;
	u64 decoy_packets_sent;
	u64 deferred_queue_drops;
	u64 skipped_done_packets;
	u64 skipped_private_packets;
	u64 skipped_oif_packets;
	u64 skipped_unsupported_packets;
	u64 alloc_errors;
	u64 tx_errors;
};

static DEFINE_PER_CPU(struct nf_preface_stats, pcpu_stats);

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
/*
 * @armed is protected by @lock and is true from the moment the timer is started
 * until its callback decides, under @lock, not to rearm. hrtimer_active() cannot
 * be used for this: it stays true after the callback has dropped @lock for the
 * last time, so a concurrent enqueue could skip starting the timer and strand
 * its skb.
 */
struct nf_preface_deferred_q {
	spinlock_t lock;
	struct sk_buff_head list;
	struct hrtimer timer;
	bool armed;
};

static DEFINE_PER_CPU(struct nf_preface_deferred_q, pcpu_deferred);
static bool deferred_ready;
#endif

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

static int nf_preface_netdev_event(struct notifier_block *nb,
				   unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (!net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;

	switch (event) {
	case NETDEV_REGISTER:
	case NETDEV_CHANGENAME:
		if (strncmp(dev->name, oif, IFNAMSIZ) == 0)
			WRITE_ONCE(oif_ifindex, dev->ifindex);
		else if (READ_ONCE(oif_ifindex) == dev->ifindex)
			WRITE_ONCE(oif_ifindex, 0);
		break;
	case NETDEV_UNREGISTER:
		if (READ_ONCE(oif_ifindex) == dev->ifindex)
			WRITE_ONCE(oif_ifindex, 0);
		break;
	default:
		break;
	}

	return NOTIFY_DONE;
}

static struct notifier_block nf_preface_netdev_nb = {
	.notifier_call = nf_preface_netdev_event,
};

/*
 * TCP is handled once established. UDP has no handshake, so a flow stays
 * IP_CT_NEW until a reply is seen; accept it to act on the first packet.
 */
static inline bool auto_ct_state_allowed(const struct nf_conn *ct,
					 enum ip_conntrack_info ctinfo)
{
	if (ctinfo == IP_CT_ESTABLISHED || ctinfo == IP_CT_ESTABLISHED_REPLY)
		return true;

	return static_branch_unlikely(&key_udp_stun) &&
	       ctinfo == IP_CT_NEW && nf_ct_protonum(ct) == IPPROTO_UDP;
}

static inline bool oif_allowed(const struct net_device *out)
{
	if (!out)
		return false;
	if (out->flags & IFF_LOOPBACK)
		return false;
	if (oif[0] != '\0') {
		int target = READ_ONCE(oif_ifindex);

		if (target <= 0 || out->ifindex != target)
			return false;
	}
	return true;
}

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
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
				       unsigned int l4_len,
				       unsigned int payload_len,
				       int *errp)
{
	struct dst_entry *odst, *dst;
	struct sk_buff *skb;
	unsigned int total_len = l3_len + l4_len + payload_len;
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

static bool extract_tcp_ts(const struct sk_buff *oskb, unsigned int l4_off,
			   unsigned int tcp_doff, u32 *tsval, u32 *tsecr)
{
	u8 opt_buf[40];
	const u8 *opts;
	unsigned int opts_len;

	if (tcp_doff <= NF_PREFACE_TCP_MIN_DOFF ||
	    tcp_doff > NF_PREFACE_TCP_MAX_DOFF)
		return false;

	opts_len = (tcp_doff - NF_PREFACE_TCP_MIN_DOFF) * 4U;
	if (opts_len > sizeof(opt_buf))
		return false;

	opts = skb_header_pointer(oskb, l4_off + sizeof(struct tcphdr),
				  opts_len, opt_buf);
	if (!opts)
		return false;

	return nf_preface_tcp_parse_ts(opts, opts_len, tsval, tsecr);
}

static void init_decoy_tcp(struct tcphdr *th, const struct tcphdr *oth,
			   u32 seq_offset, bool use_bad_seq,
			   bool use_ts_paws, u32 tsval, u32 tsecr,
			   const u8 *pl, unsigned int pl_len)
{
	unsigned int tcp_hdr_len = sizeof(*th) +
				   (use_ts_paws ? NF_PREFACE_TCP_TS_OPT_LEN : 0U);
	u32 decoy_seq;

	memset(th, 0, sizeof(*th));
	th->source = oth->source;
	th->dest = oth->dest;
	decoy_seq = nf_preface_decoy_tcp_seq(ntohl(oth->seq), seq_offset,
					     use_bad_seq);
	th->seq = htonl(decoy_seq);
	th->ack_seq = oth->ack_seq;
	th->doff = tcp_hdr_len / 4U;
	th->psh = 1;
	th->ack = 1;
	th->window = oth->window ? oth->window : htons(0x0080);
	th->check = 0;
	th->urg_ptr = 0;

	if (use_ts_paws) {
		u8 *opt = (u8 *)th + sizeof(*th);
		__be32 stale_tsval = htonl(tsval - NF_PREFACE_PAWS_TS_DELTA);
		__be32 echo_tsecr = htonl(tsecr);

		opt[0] = 0x01; /* NOP */
		opt[1] = 0x01; /* NOP */
		opt[2] = 0x08; /* TCPOPT_TIMESTAMP */
		opt[3] = 0x0a; /* TCPOLEN_TIMESTAMP */
		memcpy(opt + 4, &stale_tsval, sizeof(stale_tsval));
		memcpy(opt + 8, &echo_tsecr, sizeof(echo_tsecr));
	}

	memcpy((u8 *)th + tcp_hdr_len, pl, pl_len);
}

static void init_stun_payload(u8 *dst)
{
	/* RFC 5389 STUN Binding Request (20 bytes, 0-length body). */
	dst[0] = 0x00;
	dst[1] = 0x01;
	dst[2] = 0x00;
	dst[3] = 0x00;
	dst[4] = 0x21;
	dst[5] = 0x12;
	dst[6] = 0xa4;
	dst[7] = 0x42;
	get_random_bytes(dst + 8, 12);
}

static __sum16 corrupt_tcp_csum(__sum16 csum)
{
	return (__force __sum16)((__force u16)csum ^ 0x1234U);
}

static int send_decoy_skb_net(struct net *net, struct sk_buff *skb,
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
		ret = dst_output(net, NULL, copy);
		if (ret == NET_XMIT_SUCCESS || ret == NET_XMIT_CN)
			(*sent_pkts)++;
		else
			break;
	}

	/* dst_output() always consumes skb regardless of return value. */
	ret = dst_output(net, NULL, skb);
	if (ret == NET_XMIT_SUCCESS || ret == NET_XMIT_CN) {
		(*sent_pkts)++;
		return 0;
	}

	return ret < 0 ? ret : -ENOBUFS;
}

static bool deferred_tx_allowed(bool is_v4)
{
	if (!READ_ONCE(enabled) || READ_ONCE(observe_only) ||
	    !READ_ONCE(inbound_synack))
		return false;
	return is_v4 ? READ_ONCE(enable_ipv4) : READ_ONCE(enable_ipv6);
}

static enum hrtimer_restart nf_preface_deferred_cb(struct hrtimer *timer)
{
	struct nf_preface_deferred_q *q =
		container_of(timer, struct nf_preface_deferred_q, timer);
	struct sk_buff_head ready;
	struct sk_buff *skb, *next;
	unsigned long flags;
	ktime_t now = ktime_get();
	bool global_active = READ_ONCE(enabled) &&
			     !READ_ONCE(observe_only) &&
			     READ_ONCE(inbound_synack);

	__skb_queue_head_init(&ready);

	spin_lock_irqsave(&q->lock, flags);
	if (unlikely(!global_active)) {
		__skb_queue_purge(&q->list);
		q->armed = false;
		spin_unlock_irqrestore(&q->lock, flags);
		return HRTIMER_NORESTART;
	}
	while ((skb = skb_peek(&q->list)) != NULL) {
		if (ktime_after(skb->tstamp, now))
			break;
		__skb_unlink(skb, &q->list);
		__skb_queue_tail(&ready, skb);
	}
	spin_unlock_irqrestore(&q->lock, flags);

	rcu_read_lock();
	while ((skb = __skb_dequeue(&ready)) != NULL) {
		struct dst_entry *dst = skb_dst(skb);
		bool is_v4 = (skb->protocol == htons(ETH_P_IP));
		unsigned int sent_pkts, alloc_errs;
		int err;

		skb->tstamp = 0;
		if (unlikely(!deferred_tx_allowed(is_v4))) {
			kfree_skb(skb);
			continue;
		}
		if (unlikely(!dst || !dst->dev || READ_ONCE(dst->obsolete) > 0 ||
			     !(READ_ONCE(dst->dev->flags) & IFF_UP))) {
			kfree_skb(skb);
			nf_preface_stat_inc(tx_errors);
			continue;
		}

		err = send_decoy_skb_net(&init_net, skb, &sent_pkts, &alloc_errs);
		if (sent_pkts)
			nf_preface_stat_add(decoy_packets_sent, sent_pkts);
		if (alloc_errs)
			nf_preface_stat_add(alloc_errors, alloc_errs);
		if (err)
			nf_preface_stat_inc(tx_errors);
		else if (is_v4)
			nf_preface_stat_inc(inject_v4_in_synack_success);
		else
			nf_preface_stat_inc(inject_v6_in_synack_success);
	}
	rcu_read_unlock();

	spin_lock_irqsave(&q->lock, flags);
	if (unlikely(!READ_ONCE(enabled) || READ_ONCE(observe_only) ||
		     !READ_ONCE(inbound_synack))) {
		__skb_queue_purge(&q->list);
		q->armed = false;
		spin_unlock_irqrestore(&q->lock, flags);
		return HRTIMER_NORESTART;
	}
	next = skb_peek(&q->list);
	if (next) {
		/* Absolute deadline; if already past, the timer refires at once. */
		hrtimer_set_expires(timer, next->tstamp);
		spin_unlock_irqrestore(&q->lock, flags);
		return HRTIMER_RESTART;
	}
	q->armed = false;
	spin_unlock_irqrestore(&q->lock, flags);
	return HRTIMER_NORESTART;
}

static int enqueue_deferred_decoy(struct sk_buff *skb, unsigned int delay_us)
{
	struct nf_preface_deferred_q *q;
	unsigned long flags;

	/*
	 * Do not disable preemption here: on PREEMPT_RT q->lock is a sleeping
	 * lock. The per-CPU queue only spreads load and q->lock protects all of
	 * its state, so migrating to another CPU after this point is harmless.
	 */
	q = raw_cpu_ptr(&pcpu_deferred);
	spin_lock_irqsave(&q->lock, flags);
	if (unlikely(!READ_ONCE(enabled) || READ_ONCE(observe_only) ||
		     !READ_ONCE(inbound_synack))) {
		spin_unlock_irqrestore(&q->lock, flags);
		kfree_skb(skb);
		return 0;
	}
	if (unlikely(skb_queue_len(&q->list) >= NF_PREFACE_DEFERRED_MAX_PER_CPU)) {
		spin_unlock_irqrestore(&q->lock, flags);
		kfree_skb(skb);
		nf_preface_stat_inc(deferred_queue_drops);
		return -ENOSPC;
	}

	skb->tstamp = ktime_add_us(ktime_get(), delay_us);
	__skb_queue_tail(&q->list, skb);
	if (!q->armed) {
		q->armed = true;
		hrtimer_start(&q->timer, skb->tstamp,
			      HRTIMER_MODE_ABS_PINNED_SOFT);
	}
	spin_unlock_irqrestore(&q->lock, flags);
	return 0;
}

static struct sk_buff *build_decoy4(const struct sk_buff *oskb,
				    const struct iphdr *oiph,
				    const struct tcphdr *oth,
				    unsigned int l4_off,
				    u32 seq_offset,
				    int *errp)
{
	const struct nf_preface_payload *pl;
	unsigned int pl_len, tcp_hdr_len, tcp_len, cfg_ttl;
	bool use_ts = false;
	u32 tsval = 0, tsecr = 0;
	struct sk_buff *skb;
	struct iphdr *iph;
	struct tcphdr *th;

	*errp = 0;

	if (READ_ONCE(ts_paws))
		use_ts = extract_tcp_ts(oskb, l4_off, oth->doff, &tsval, &tsecr);
	tcp_hdr_len = sizeof(*th) + (use_ts ? NF_PREFACE_TCP_TS_OPT_LEN : 0U);

	rcu_read_lock();
	pl = rcu_dereference(active_payload);
	if (unlikely(!pl || pl->len == 0)) {
		rcu_read_unlock();
		*errp = -ENOENT;
		return NULL;
	}
	pl_len = pl->len;

	skb = alloc_decoy_skb(oskb, sizeof(*iph), tcp_hdr_len, pl_len, errp);
	if (unlikely(!skb)) {
		rcu_read_unlock();
		return NULL;
	}

	skb->protocol = htons(ETH_P_IP);
	memset(IPCB(skb), 0, sizeof(*IPCB(skb)));

	tcp_len = tcp_hdr_len + pl_len;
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
	init_decoy_tcp(th, oth, seq_offset, READ_ONCE(bad_seq),
		       use_ts, tsval, tsecr, pl->data, pl_len);
	rcu_read_unlock();

	th->check = tcp_v4_check(tcp_len, iph->saddr, iph->daddr,
				 csum_partial(th, tcp_len, 0));
	if (READ_ONCE(bad_csum))
		th->check = corrupt_tcp_csum(th->check);

	return skb;
}

static struct sk_buff *build_udp_stun4(const struct sk_buff *oskb,
				       const struct iphdr *oiph,
				       const struct udphdr *ouh,
				       int *errp)
{
	unsigned int udp_len = sizeof(struct udphdr) + NF_PREFACE_STUN_LEN;
	unsigned int cfg_ttl;
	struct sk_buff *skb;
	struct iphdr *iph;
	struct udphdr *uh;

	*errp = 0;

	skb = alloc_decoy_skb(oskb, sizeof(*iph), sizeof(*uh),
			      NF_PREFACE_STUN_LEN, errp);
	if (unlikely(!skb))
		return NULL;

	skb->protocol = htons(ETH_P_IP);
	memset(IPCB(skb), 0, sizeof(*IPCB(skb)));

	cfg_ttl = READ_ONCE(udp_ttl);

	iph = ip_hdr(skb);
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = 0;
	iph->tot_len = htons(sizeof(*iph) + udp_len);
	iph->id = htons(get_random_u16());
	iph->frag_off = htons(IP_DF);
	iph->ttl = (cfg_ttl > 0 && cfg_ttl <= NF_PREFACE_TTL_MAX) ?
		   (u8)cfg_ttl : oiph->ttl;
	iph->protocol = IPPROTO_UDP;
	iph->check = 0;
	iph->saddr = oiph->saddr;
	iph->daddr = oiph->daddr;
	iph->check = ip_fast_csum((unsigned char *)iph, iph->ihl);

	uh = udp_hdr(skb);
	uh->source = ouh->source;
	uh->dest = ouh->dest;
	uh->len = htons(udp_len);
	uh->check = 0;

	init_stun_payload((u8 *)uh + sizeof(*uh));

	uh->check = csum_tcpudp_magic(iph->saddr, iph->daddr, udp_len,
				      IPPROTO_UDP,
				      csum_partial(uh, udp_len, 0));
	if (uh->check == 0)
		uh->check = CSUM_MANGLED_0;

	return skb;
}

#if IS_ENABLED(CONFIG_IPV6)
static struct sk_buff *build_decoy6(const struct sk_buff *oskb,
				    const struct ipv6hdr *oip6h,
				    const struct tcphdr *oth,
				    unsigned int l4_off,
				    u32 seq_offset,
				    int *errp)
{
	const struct nf_preface_payload *pl;
	unsigned int pl_len, tcp_hdr_len, tcp_len, cfg_ttl;
	bool use_ts = false;
	u32 tsval = 0, tsecr = 0;
	struct sk_buff *skb;
	struct ipv6hdr *ip6h;
	struct tcphdr *th;

	*errp = 0;

	if (READ_ONCE(ts_paws))
		use_ts = extract_tcp_ts(oskb, l4_off, oth->doff, &tsval, &tsecr);
	tcp_hdr_len = sizeof(*th) + (use_ts ? NF_PREFACE_TCP_TS_OPT_LEN : 0U);

	rcu_read_lock();
	pl = rcu_dereference(active_payload);
	if (unlikely(!pl || pl->len == 0)) {
		rcu_read_unlock();
		*errp = -ENOENT;
		return NULL;
	}
	pl_len = pl->len;

	skb = alloc_decoy_skb(oskb, sizeof(*ip6h), tcp_hdr_len, pl_len, errp);
	if (unlikely(!skb)) {
		rcu_read_unlock();
		return NULL;
	}

	skb->protocol = htons(ETH_P_IPV6);
	memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));

	tcp_len = tcp_hdr_len + pl_len;
	cfg_ttl = READ_ONCE(ttl);

	ip6h = ipv6_hdr(skb);
	*ip6h = *oip6h;
	ip6h->payload_len = htons(tcp_len);
	ip6h->nexthdr = IPPROTO_TCP;
	ip6h->hop_limit = (cfg_ttl > 0 && cfg_ttl <= NF_PREFACE_TTL_MAX) ?
			  (u8)cfg_ttl : oip6h->hop_limit;

	th = tcp_hdr(skb);
	init_decoy_tcp(th, oth, seq_offset, READ_ONCE(bad_seq),
		       use_ts, tsval, tsecr, pl->data, pl_len);
	rcu_read_unlock();

	th->check = csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr, tcp_len,
				    IPPROTO_TCP, csum_partial(th, tcp_len, 0));
	if (READ_ONCE(bad_csum))
		th->check = corrupt_tcp_csum(th->check);

	return skb;
}

static struct sk_buff *build_udp_stun6(const struct sk_buff *oskb,
				       const struct ipv6hdr *oip6h,
				       const struct udphdr *ouh,
				       int *errp)
{
	unsigned int udp_len = sizeof(struct udphdr) + NF_PREFACE_STUN_LEN;
	unsigned int cfg_ttl;
	struct sk_buff *skb;
	struct ipv6hdr *ip6h;
	struct udphdr *uh;

	*errp = 0;

	skb = alloc_decoy_skb(oskb, sizeof(*ip6h), sizeof(*uh),
			      NF_PREFACE_STUN_LEN, errp);
	if (unlikely(!skb))
		return NULL;

	skb->protocol = htons(ETH_P_IPV6);
	memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));

	cfg_ttl = READ_ONCE(udp_ttl);

	ip6h = ipv6_hdr(skb);
	*ip6h = *oip6h;
	ip6h->payload_len = htons(udp_len);
	ip6h->nexthdr = IPPROTO_UDP;
	ip6h->hop_limit = (cfg_ttl > 0 && cfg_ttl <= NF_PREFACE_TTL_MAX) ?
			  (u8)cfg_ttl : oip6h->hop_limit;

	uh = udp_hdr(skb);
	uh->source = ouh->source;
	uh->dest = ouh->dest;
	uh->len = htons(udp_len);
	uh->check = 0;

	init_stun_payload((u8 *)uh + sizeof(*uh));

	uh->check = csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr, udp_len,
				    IPPROTO_UDP,
				    csum_partial(uh, udp_len, 0));
	if (uh->check == 0)
		uh->check = CSUM_MANGLED_0;

	return skb;
}
#endif
#endif /* NF_PREFACE_EXPERIMENTAL_ACTIVE_TX */

/* ---------- Netfilter POST_ROUTING Hooks ---------- */

static unsigned int nf_preface_hook4(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct iphdr _iph, *iph;
	struct tcphdr _th, *th;
	struct udphdr _uh, *uh;
	int nh_off;
	unsigned int l4_off;
	bool observe, is_auto, is_synack, is_data;
	u32 daddr_host;
#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	struct sk_buff *decoy;
	int err;
	unsigned int sent_pkts, alloc_errs;
#endif

	if (unlikely(!READ_ONCE(enabled) || !READ_ONCE(enable_ipv4)))
		return NF_ACCEPT;

	ct = nf_ct_get(skb, &ctinfo);
	if (ctinfo == IP_CT_UNTRACKED)
		return NF_ACCEPT;

	observe = static_branch_likely(&key_observe_only);
	is_auto = static_branch_likely(&key_auto_mode);

	if (!is_auto) {
		if (skb->mark != READ_ONCE(fwmark))
			return NF_ACCEPT;
	} else {
		if (!ct)
			return NF_ACCEPT;
		if (!auto_ct_state_allowed(ct, ctinfo))
			return NF_ACCEPT;
	}

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	if (!observe && ct && (READ_ONCE(ct->mark) & ct_done_mask)) {
		nf_preface_stat_inc(skipped_done_packets);
		return NF_ACCEPT;
	}
#endif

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

	if (iph->protocol != IPPROTO_TCP &&
	    !(iph->protocol == IPPROTO_UDP &&
	      static_branch_unlikely(&key_udp_stun)))
		return NF_ACCEPT;

	if (unlikely(ip_is_fragment(iph))) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	daddr_host = ntohl(iph->daddr);
	if (nf_preface_ipv4_is_non_unicast(daddr_host) ||
	    (static_branch_likely(&key_skip_private) &&
	     nf_preface_ipv4_is_private(daddr_host))) {
		nf_preface_stat_inc(skipped_private_packets);
		return NF_ACCEPT;
	}

	l4_off = (unsigned int)nh_off + (unsigned int)iph->ihl * 4U;

	if (iph->protocol == IPPROTO_UDP) {
		uh = skb_header_pointer(skb, l4_off, sizeof(_uh), &_uh);
		if (unlikely(!uh || !nf_preface_udp_hdr_valid(skb->len, l4_off,
							      ntohs(uh->len)))) {
			nf_preface_stat_inc(skipped_unsupported_packets);
			return NF_ACCEPT;
		}
		if (!nf_preface_udp_port_matches(READ_ONCE(udp_port),
						 ntohs(uh->source),
						 ntohs(uh->dest)))
			return NF_ACCEPT;

		if (observe) {
			nf_preface_stat_inc(observed_v4_udp_packets);
			return NF_ACCEPT;
		}

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
		/*
		 * The first packet's conntrack entry is not confirmed yet: this
		 * hook runs before NF_IP_PRI_CONNTRACK_CONFIRM. The mark is kept
		 * when the entry is confirmed, so the flow is claimed only once.
		 */
		if (ct && !claim_ct_flow(ct))
			return NF_ACCEPT;

		nf_preface_stat_inc(inject_v4_udp_attempts);

		decoy = build_udp_stun4(skb, iph, uh, &err);
		if (!decoy) {
			if (err == -EMSGSIZE || err == -EOPNOTSUPP)
				nf_preface_stat_inc(skipped_unsupported_packets);
			else if (err == -ENOMEM)
				nf_preface_stat_inc(alloc_errors);
			return NF_ACCEPT;
		}

		err = send_decoy_skb_net(state->net, decoy, &sent_pkts,
					 &alloc_errs);
		if (sent_pkts)
			nf_preface_stat_add(decoy_packets_sent, sent_pkts);
		if (alloc_errs)
			nf_preface_stat_add(alloc_errors, alloc_errs);
		if (err)
			nf_preface_stat_inc(tx_errors);
		else
			nf_preface_stat_inc(inject_v4_udp_success);
#endif
		return NF_ACCEPT;
	}

	th = skb_header_pointer(skb, l4_off, sizeof(_th), &_th);
	if (unlikely(!th || !nf_preface_tcp_hdr_valid(skb->len, l4_off, th->doff))) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	is_synack = nf_preface_tcp_flags_is_synack(th->syn, th->ack,
						   th->fin, th->rst);
	if (is_synack) {
		if (!static_branch_unlikely(&key_inbound_synack) ||
		    (is_auto && ctinfo != IP_CT_ESTABLISHED_REPLY))
			return NF_ACCEPT;

		if (observe) {
			nf_preface_stat_inc(observed_v4_in_synack_packets);
			return NF_ACCEPT;
		}

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
		{
			unsigned int delay_us;

			if (ct) {
				if (unlikely(!nf_ct_is_confirmed(ct))) {
					nf_preface_stat_inc(skipped_unsupported_packets);
					return NF_ACCEPT;
				}
				if (!claim_ct_flow(ct))
					return NF_ACCEPT;
			}

			nf_preface_stat_inc(inject_v4_in_synack_attempts);

			decoy = build_decoy4(skb, iph, th, l4_off, 1U, &err);
			if (!decoy) {
				if (err == -EMSGSIZE || err == -EOPNOTSUPP)
					nf_preface_stat_inc(skipped_unsupported_packets);
				else if (err == -ENOMEM)
					nf_preface_stat_inc(alloc_errors);
				return NF_ACCEPT;
			}

			delay_us = READ_ONCE(synack_delay_us);
			if (delay_us == 0) {
				err = send_decoy_skb_net(state->net, decoy,
							 &sent_pkts, &alloc_errs);
				if (sent_pkts)
					nf_preface_stat_add(decoy_packets_sent, sent_pkts);
				if (alloc_errs)
					nf_preface_stat_add(alloc_errors, alloc_errs);
				if (err)
					nf_preface_stat_inc(tx_errors);
				else
					nf_preface_stat_inc(inject_v4_in_synack_success);
			} else {
				if (enqueue_deferred_decoy(decoy, delay_us))
					nf_preface_stat_inc(tx_errors);
			}
		}
#endif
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

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	if (ct) {
		if (unlikely(!nf_ct_is_confirmed(ct))) {
			nf_preface_stat_inc(skipped_unsupported_packets);
			return NF_ACCEPT;
		}
		if (!claim_ct_flow(ct))
			return NF_ACCEPT;
	}

	nf_preface_stat_inc(inject_v4_out_attempts);

	decoy = build_decoy4(skb, iph, th, l4_off, 0U, &err);
	if (!decoy) {
		if (err == -EMSGSIZE || err == -EOPNOTSUPP)
			nf_preface_stat_inc(skipped_unsupported_packets);
		else if (err == -ENOMEM)
			nf_preface_stat_inc(alloc_errors);
		return NF_ACCEPT;
	}

	err = send_decoy_skb_net(state->net, decoy, &sent_pkts, &alloc_errs);
	if (sent_pkts)
		nf_preface_stat_add(decoy_packets_sent, sent_pkts);
	if (alloc_errs)
		nf_preface_stat_add(alloc_errors, alloc_errs);
	if (err)
		nf_preface_stat_inc(tx_errors);
	else
		nf_preface_stat_inc(inject_v4_out_success);
#endif

	return NF_ACCEPT;
}

#if IS_ENABLED(CONFIG_IPV6)
static unsigned int nf_preface_hook6(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct ipv6hdr _ip6h, *ip6h;
	struct tcphdr _th, *th;
	struct udphdr _uh, *uh;
	int nh_off;
	unsigned int l4_off;
	bool observe, is_auto, is_synack, is_data;
	u32 w0, w1, w2, w3;
#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	struct sk_buff *decoy;
	int err;
	unsigned int sent_pkts, alloc_errs;
#endif

	if (unlikely(!READ_ONCE(enabled) || !READ_ONCE(enable_ipv6)))
		return NF_ACCEPT;

	ct = nf_ct_get(skb, &ctinfo);
	if (ctinfo == IP_CT_UNTRACKED)
		return NF_ACCEPT;

	observe = static_branch_likely(&key_observe_only);
	is_auto = static_branch_likely(&key_auto_mode);

	if (!is_auto) {
		if (skb->mark != READ_ONCE(fwmark))
			return NF_ACCEPT;
	} else {
		if (!ct)
			return NF_ACCEPT;
		if (!auto_ct_state_allowed(ct, ctinfo))
			return NF_ACCEPT;
	}

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	if (!observe && ct && (READ_ONCE(ct->mark) & ct_done_mask)) {
		nf_preface_stat_inc(skipped_done_packets);
		return NF_ACCEPT;
	}
#endif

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

	/* Only direct TCP (or UDP when udp_stun=1) without IPv6 extension headers is supported. */
	if (ip6h->nexthdr != IPPROTO_TCP &&
	    !(ip6h->nexthdr == IPPROTO_UDP &&
	      static_branch_unlikely(&key_udp_stun))) {
		if (ct && (nf_ct_protonum(ct) == IPPROTO_TCP ||
			   (nf_ct_protonum(ct) == IPPROTO_UDP &&
			    static_branch_unlikely(&key_udp_stun))))
			nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	w0 = ntohl(ip6h->daddr.s6_addr32[0]);
	w1 = ntohl(ip6h->daddr.s6_addr32[1]);
	w2 = ntohl(ip6h->daddr.s6_addr32[2]);
	w3 = ntohl(ip6h->daddr.s6_addr32[3]);

	if (nf_preface_ipv6_is_non_unicast(w0, w1, w2, w3) ||
	    (static_branch_likely(&key_skip_private) &&
	     nf_preface_ipv6_is_private(w0, w1, w2, w3))) {
		nf_preface_stat_inc(skipped_private_packets);
		return NF_ACCEPT;
	}

	l4_off = (unsigned int)nh_off + sizeof(*ip6h);

	if (ip6h->nexthdr == IPPROTO_UDP) {
		uh = skb_header_pointer(skb, l4_off, sizeof(_uh), &_uh);
		if (unlikely(!uh || !nf_preface_udp_hdr_valid(skb->len, l4_off,
							      ntohs(uh->len)))) {
			nf_preface_stat_inc(skipped_unsupported_packets);
			return NF_ACCEPT;
		}
		if (!nf_preface_udp_port_matches(READ_ONCE(udp_port),
						 ntohs(uh->source),
						 ntohs(uh->dest)))
			return NF_ACCEPT;

		if (observe) {
			nf_preface_stat_inc(observed_v6_udp_packets);
			return NF_ACCEPT;
		}

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
		/* May be unconfirmed on the first packet; see nf_preface_hook4(). */
		if (ct && !claim_ct_flow(ct))
			return NF_ACCEPT;

		nf_preface_stat_inc(inject_v6_udp_attempts);

		decoy = build_udp_stun6(skb, ip6h, uh, &err);
		if (!decoy) {
			if (err == -EMSGSIZE || err == -EOPNOTSUPP)
				nf_preface_stat_inc(skipped_unsupported_packets);
			else if (err == -ENOMEM)
				nf_preface_stat_inc(alloc_errors);
			return NF_ACCEPT;
		}

		err = send_decoy_skb_net(state->net, decoy, &sent_pkts,
					 &alloc_errs);
		if (sent_pkts)
			nf_preface_stat_add(decoy_packets_sent, sent_pkts);
		if (alloc_errs)
			nf_preface_stat_add(alloc_errors, alloc_errs);
		if (err)
			nf_preface_stat_inc(tx_errors);
		else
			nf_preface_stat_inc(inject_v6_udp_success);
#endif
		return NF_ACCEPT;
	}

	th = skb_header_pointer(skb, l4_off, sizeof(_th), &_th);
	if (unlikely(!th || !nf_preface_tcp_hdr_valid(skb->len, l4_off, th->doff))) {
		nf_preface_stat_inc(skipped_unsupported_packets);
		return NF_ACCEPT;
	}

	is_synack = nf_preface_tcp_flags_is_synack(th->syn, th->ack,
						   th->fin, th->rst);
	if (is_synack) {
		if (!static_branch_unlikely(&key_inbound_synack) ||
		    (is_auto && ctinfo != IP_CT_ESTABLISHED_REPLY))
			return NF_ACCEPT;

		if (observe) {
			nf_preface_stat_inc(observed_v6_in_synack_packets);
			return NF_ACCEPT;
		}

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
		{
			unsigned int delay_us;

			if (ct) {
				if (unlikely(!nf_ct_is_confirmed(ct))) {
					nf_preface_stat_inc(skipped_unsupported_packets);
					return NF_ACCEPT;
				}
				if (!claim_ct_flow(ct))
					return NF_ACCEPT;
			}

			nf_preface_stat_inc(inject_v6_in_synack_attempts);

			decoy = build_decoy6(skb, ip6h, th, l4_off, 1U, &err);
			if (!decoy) {
				if (err == -EMSGSIZE || err == -EOPNOTSUPP)
					nf_preface_stat_inc(skipped_unsupported_packets);
				else if (err == -ENOMEM)
					nf_preface_stat_inc(alloc_errors);
				return NF_ACCEPT;
			}

			delay_us = READ_ONCE(synack_delay_us);
			if (delay_us == 0) {
				err = send_decoy_skb_net(state->net, decoy,
							 &sent_pkts, &alloc_errs);
				if (sent_pkts)
					nf_preface_stat_add(decoy_packets_sent, sent_pkts);
				if (alloc_errs)
					nf_preface_stat_add(alloc_errors, alloc_errs);
				if (err)
					nf_preface_stat_inc(tx_errors);
				else
					nf_preface_stat_inc(inject_v6_in_synack_success);
			} else {
				if (enqueue_deferred_decoy(decoy, delay_us))
					nf_preface_stat_inc(tx_errors);
			}
		}
#endif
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

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	if (ct) {
		if (unlikely(!nf_ct_is_confirmed(ct))) {
			nf_preface_stat_inc(skipped_unsupported_packets);
			return NF_ACCEPT;
		}
		if (!claim_ct_flow(ct))
			return NF_ACCEPT;
	}

	nf_preface_stat_inc(inject_v6_out_attempts);

	decoy = build_decoy6(skb, ip6h, th, l4_off, 0U, &err);
	if (!decoy) {
		if (err == -EMSGSIZE || err == -EOPNOTSUPP)
			nf_preface_stat_inc(skipped_unsupported_packets);
		else if (err == -ENOMEM)
			nf_preface_stat_inc(alloc_errors);
		return NF_ACCEPT;
	}

	err = send_decoy_skb_net(state->net, decoy, &sent_pkts, &alloc_errs);
	if (sent_pkts)
		nf_preface_stat_add(decoy_packets_sent, sent_pkts);
	if (alloc_errs)
		nf_preface_stat_add(alloc_errors, alloc_errs);
	if (err)
		nf_preface_stat_inc(tx_errors);
	else
		nf_preface_stat_inc(inject_v6_out_success);
#endif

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
			snap.observed_v4_udp_packets =
				u64_stats_read(&s->observed_v4_udp_packets);
			snap.observed_v6_out_packets =
				u64_stats_read(&s->observed_v6_out_packets);
			snap.observed_v6_in_synack_packets =
				u64_stats_read(&s->observed_v6_in_synack_packets);
			snap.observed_v6_udp_packets =
				u64_stats_read(&s->observed_v6_udp_packets);
			snap.inject_v4_out_attempts =
				u64_stats_read(&s->inject_v4_out_attempts);
			snap.inject_v4_out_success =
				u64_stats_read(&s->inject_v4_out_success);
			snap.inject_v4_in_synack_attempts =
				u64_stats_read(&s->inject_v4_in_synack_attempts);
			snap.inject_v4_in_synack_success =
				u64_stats_read(&s->inject_v4_in_synack_success);
			snap.inject_v4_udp_attempts =
				u64_stats_read(&s->inject_v4_udp_attempts);
			snap.inject_v4_udp_success =
				u64_stats_read(&s->inject_v4_udp_success);
			snap.inject_v6_out_attempts =
				u64_stats_read(&s->inject_v6_out_attempts);
			snap.inject_v6_out_success =
				u64_stats_read(&s->inject_v6_out_success);
			snap.inject_v6_in_synack_attempts =
				u64_stats_read(&s->inject_v6_in_synack_attempts);
			snap.inject_v6_in_synack_success =
				u64_stats_read(&s->inject_v6_in_synack_success);
			snap.inject_v6_udp_attempts =
				u64_stats_read(&s->inject_v6_udp_attempts);
			snap.inject_v6_udp_success =
				u64_stats_read(&s->inject_v6_udp_success);
			snap.decoy_packets_sent =
				u64_stats_read(&s->decoy_packets_sent);
			snap.deferred_queue_drops =
				u64_stats_read(&s->deferred_queue_drops);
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
		total->observed_v4_udp_packets += snap.observed_v4_udp_packets;
		total->observed_v6_out_packets += snap.observed_v6_out_packets;
		total->observed_v6_in_synack_packets += snap.observed_v6_in_synack_packets;
		total->observed_v6_udp_packets += snap.observed_v6_udp_packets;
		total->inject_v4_out_attempts += snap.inject_v4_out_attempts;
		total->inject_v4_out_success += snap.inject_v4_out_success;
		total->inject_v4_in_synack_attempts += snap.inject_v4_in_synack_attempts;
		total->inject_v4_in_synack_success += snap.inject_v4_in_synack_success;
		total->inject_v4_udp_attempts += snap.inject_v4_udp_attempts;
		total->inject_v4_udp_success += snap.inject_v4_udp_success;
		total->inject_v6_out_attempts += snap.inject_v6_out_attempts;
		total->inject_v6_out_success += snap.inject_v6_out_success;
		total->inject_v6_in_synack_attempts += snap.inject_v6_in_synack_attempts;
		total->inject_v6_in_synack_success += snap.inject_v6_in_synack_success;
		total->inject_v6_udp_attempts += snap.inject_v6_udp_attempts;
		total->inject_v6_udp_success += snap.inject_v6_udp_success;
		total->decoy_packets_sent += snap.decoy_packets_sent;
		total->deferred_queue_drops += snap.deferred_queue_drops;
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
	seq_printf(m, "synack_delay_us:               %u\n",
		   READ_ONCE(synack_delay_us));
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
	seq_printf(m, "bad_seq:                       %u\n",
		   (unsigned int)READ_ONCE(bad_seq));
	seq_printf(m, "ts_paws:                       %u\n",
		   (unsigned int)READ_ONCE(ts_paws));
	seq_printf(m, "udp_stun:                      %u\n",
		   (unsigned int)READ_ONCE(udp_stun));
	seq_printf(m, "udp_ttl:                       %u\n",
		   READ_ONCE(udp_ttl));
	seq_printf(m, "udp_port:                      %u\n",
		   READ_ONCE(udp_port));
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
	seq_printf(m, "observed_v4_udp_packets:       %llu\n",
		   total.observed_v4_udp_packets);
	seq_printf(m, "observed_v6_out_packets:       %llu\n",
		   total.observed_v6_out_packets);
	seq_printf(m, "observed_v6_in_synack_packets: %llu\n",
		   total.observed_v6_in_synack_packets);
	seq_printf(m, "observed_v6_udp_packets:       %llu\n",
		   total.observed_v6_udp_packets);
	seq_printf(m, "inject_v4_out_attempts:        %llu\n",
		   total.inject_v4_out_attempts);
	seq_printf(m, "inject_v4_out_success:         %llu\n",
		   total.inject_v4_out_success);
	seq_printf(m, "inject_v4_in_synack_attempts:  %llu\n",
		   total.inject_v4_in_synack_attempts);
	seq_printf(m, "inject_v4_in_synack_success:   %llu\n",
		   total.inject_v4_in_synack_success);
	seq_printf(m, "inject_v4_udp_attempts:        %llu\n",
		   total.inject_v4_udp_attempts);
	seq_printf(m, "inject_v4_udp_success:         %llu\n",
		   total.inject_v4_udp_success);
	seq_printf(m, "inject_v6_out_attempts:        %llu\n",
		   total.inject_v6_out_attempts);
	seq_printf(m, "inject_v6_out_success:         %llu\n",
		   total.inject_v6_out_success);
	seq_printf(m, "inject_v6_in_synack_attempts:  %llu\n",
		   total.inject_v6_in_synack_attempts);
	seq_printf(m, "inject_v6_in_synack_success:   %llu\n",
		   total.inject_v6_in_synack_success);
	seq_printf(m, "inject_v6_udp_attempts:        %llu\n",
		   total.inject_v6_udp_attempts);
	seq_printf(m, "inject_v6_udp_success:         %llu\n",
		   total.inject_v6_udp_success);
	seq_printf(m, "decoy_packets_sent:            %llu\n",
		   total.decoy_packets_sent);
	seq_printf(m, "deferred_queue_drops:          %llu\n",
		   total.deferred_queue_drops);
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

#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
static void drain_deferred_queues(void)
{
	int cpu;

	if (!READ_ONCE(deferred_ready))
		return;

	/* Ensure disabling stores are visible before purging queues on all CPUs. */
	smp_mb();

	for_each_possible_cpu(cpu) {
		struct nf_preface_deferred_q *q = per_cpu_ptr(&pcpu_deferred, cpu);
		unsigned long flags;

		spin_lock_irqsave(&q->lock, flags);
		__skb_queue_purge(&q->list);
		spin_unlock_irqrestore(&q->lock, flags);

		hrtimer_cancel(&q->timer);

		spin_lock_irqsave(&q->lock, flags);
		__skb_queue_purge(&q->list);
		/*
		 * A cancelled timer never runs its callback, so clear @armed here.
		 * If a racing enqueue restarted the timer, leave it to the callback.
		 */
		if (!hrtimer_active(&q->timer))
			q->armed = false;
		spin_unlock_irqrestore(&q->lock, flags);
	}
}
#endif

static int sync_net_hooks_locked(void)
{
	bool want_v4 = enabled && enable_ipv4;
	bool unreg_v4 = false;
	bool need_sync = false;
#if IS_ENABLED(CONFIG_IPV6)
	bool want_v6 = enabled && enable_ipv6;
	bool unreg_v6 = false;
	bool added_v4 = false;
#endif
	int ret = 0;

	lockdep_assert_held(&config_mutex);

	if (!want_v4 && v4_active) {
		nf_unregister_net_hook(&init_net, &nf_preface_hook_v4);
		v4_active = false;
		unreg_v4 = true;
		need_sync = true;
	}
#if IS_ENABLED(CONFIG_IPV6)
	if (!want_v6 && v6_active) {
		nf_unregister_net_hook(&init_net, &nf_preface_hook_v6);
		v6_active = false;
		unreg_v6 = true;
		need_sync = true;
	}
#endif

	if (need_sync) {
		/*
		 * nf_unregister_net_hook() does not wait for hooks already
		 * running on other CPUs. Wait before draining deferred timers
		 * and releasing conntrack references.
		 */
		synchronize_net();
		drain_deferred_queues();
		if (unreg_v4)
			nf_ct_netns_put(&init_net, NFPROTO_IPV4);
#if IS_ENABLED(CONFIG_IPV6)
		if (unreg_v6)
			nf_ct_netns_put(&init_net, NFPROTO_IPV6);
#endif
	}

	if (want_v4 && !v4_active) {
		ret = nf_ct_netns_get(&init_net, NFPROTO_IPV4);
		if (ret) {
			pr_err("nf_ct_netns_get(ipv4) failed: %d\n", ret);
			return ret;
		}
		ret = nf_register_net_hook(&init_net, &nf_preface_hook_v4);
		if (ret) {
			pr_err("nf_register_net_hook(ipv4) failed: %d\n", ret);
			nf_ct_netns_put(&init_net, NFPROTO_IPV4);
			return ret;
		}
		v4_active = true;
#if IS_ENABLED(CONFIG_IPV6)
		added_v4 = true;
#endif
	}

#if IS_ENABLED(CONFIG_IPV6)
	if (want_v6 && !v6_active) {
		ret = nf_ct_netns_get(&init_net, NFPROTO_IPV6);
		if (ret) {
			pr_err("nf_ct_netns_get(ipv6) failed: %d\n", ret);
			goto err_v6;
		}
		ret = nf_register_net_hook(&init_net, &nf_preface_hook_v6);
		if (ret) {
			pr_err("nf_register_net_hook(ipv6) failed: %d\n", ret);
			nf_ct_netns_put(&init_net, NFPROTO_IPV6);
			goto err_v6;
		}
		v6_active = true;
	}
	return 0;

err_v6:
	if (added_v4) {
		nf_unregister_net_hook(&init_net, &nf_preface_hook_v4);
		v4_active = false;
		synchronize_net();
		drain_deferred_queues();
		nf_ct_netns_put(&init_net, NFPROTO_IPV4);
	}
	return ret;
#else
	return 0;
#endif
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
		pr_err("unknown preset=\"%s\" (supported: \"ssh\", \"h2c\", \"ftls\")\n",
		       preset);
		return -EINVAL;
	}

	if (!nf_preface_ttl_valid(ttl)) {
		pr_err("invalid ttl=%u (must be 0..%u)\n",
		       ttl, NF_PREFACE_TTL_MAX);
		return -EINVAL;
	}

	if (!nf_preface_ttl_valid(udp_ttl)) {
		pr_err("invalid udp_ttl=%u (must be 0..%u)\n",
		       udp_ttl, NF_PREFACE_TTL_MAX);
		return -EINVAL;
	}

	if (!nf_preface_udp_port_valid(udp_port)) {
		pr_err("invalid udp_port=%u (must be 0..%u)\n",
		       udp_port, NF_PREFACE_UDP_PORT_MAX);
		return -EINVAL;
	}

	if (!nf_preface_repeat_valid(repeat)) {
		pr_err("invalid repeat=%u (must be %u..%u)\n",
		       repeat, NF_PREFACE_REPEAT_MIN, NF_PREFACE_REPEAT_MAX);
		return -EINVAL;
	}

	if (!nf_preface_synack_delay_valid(synack_delay_us)) {
		pr_err("invalid synack_delay_us=%u (must be 0..%u)\n",
		       synack_delay_us, NF_PREFACE_SYNACK_DELAY_MAX_US);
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

	for_each_possible_cpu(cpu) {
		u64_stats_init(&per_cpu_ptr(&pcpu_stats, cpu)->syncp);
#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
		{
			struct nf_preface_deferred_q *q =
				per_cpu_ptr(&pcpu_deferred, cpu);

			spin_lock_init(&q->lock);
			__skb_queue_head_init(&q->list);
			q->armed = false;
#ifdef NF_PREFACE_HAVE_HRTIMER_SETUP
			hrtimer_setup(&q->timer, nf_preface_deferred_cb,
				      CLOCK_MONOTONIC, HRTIMER_MODE_ABS_PINNED_SOFT);
#else
			hrtimer_init(&q->timer, CLOCK_MONOTONIC,
				     HRTIMER_MODE_ABS_PINNED_SOFT);
			q->timer.function = nf_preface_deferred_cb;
#endif
		}
#endif
	}
#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	WRITE_ONCE(deferred_ready, true);
#endif

	if (strcmp(preset, "h2c") == 0)
		ret = set_payload_bytes(preset_h2c, sizeof(preset_h2c));
	else if (strcmp(preset, "ftls") == 0)
		ret = set_payload_bytes(preset_ftls, sizeof(preset_ftls));
	else
		ret = set_payload_bytes(preset_ssh, sizeof(preset_ssh) - 1);
	if (ret)
		goto err_cleanup;

	if (oif[0] != '\0') {
		ret = register_netdevice_notifier(&nf_preface_netdev_nb);
		if (ret) {
			pr_err("register_netdevice_notifier failed: %d\n", ret);
			goto err_cleanup;
		}
		oif_notifier_reg = true;
	}

#if IS_ENABLED(CONFIG_PROC_FS)
	proc_dir = proc_mkdir(NF_PREFACE_PROC_DIR, NULL);
	if (!proc_dir) {
		pr_err("proc_mkdir(%s) failed\n", NF_PREFACE_PROC_DIR);
		ret = -ENOMEM;
		goto err_cleanup;
	}
	if (!proc_create("stats", 0444, proc_dir, &stats_proc_ops) ||
	    !proc_create("payload", 0600, proc_dir, &payload_proc_ops)) {
		pr_err("proc_create failed\n");
		ret = -ENOMEM;
		goto err_cleanup;
	}
#endif

	mutex_lock(&config_mutex);
	sync_all_static_keys_locked();
	ret = sync_net_hooks_locked();
	if (!ret)
		module_ready = true;
	mutex_unlock(&config_mutex);
	if (ret)
		goto err_cleanup;

	pr_info("loaded v%s (enabled=%u observe_only=%u auto_mode=%u inbound_synack=%u synack_delay_us=%u skip_private=%u oif=%s ttl=%u bad_csum=%u bad_seq=%u ts_paws=%u udp_stun=%u udp_ttl=%u udp_port=%u repeat=%u preset=%s ct_mark=0x%08x ipv4=%u ipv6=%u)\n",
		NF_PREFACE_VERSION, (unsigned int)enabled,
		(unsigned int)observe_only, (unsigned int)auto_mode,
		(unsigned int)inbound_synack, synack_delay_us,
		(unsigned int)skip_private,
		oif[0] ? oif : "all-non-lo",
		ttl, (unsigned int)bad_csum, (unsigned int)bad_seq,
		(unsigned int)ts_paws, (unsigned int)udp_stun,
		udp_ttl, udp_port, repeat, preset, ct_done_mask,
		(unsigned int)enable_ipv4, (unsigned int)enable_ipv6);
	return 0;

err_cleanup:
#if IS_ENABLED(CONFIG_PROC_FS)
	if (proc_dir) {
		proc_remove(proc_dir);
		proc_dir = NULL;
	}
#endif
	mutex_lock(&config_mutex);
	module_ready = false;
	WRITE_ONCE(enabled, false);
	sync_net_hooks_locked();
	mutex_unlock(&config_mutex);
	drain_deferred_queues();
#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	WRITE_ONCE(deferred_ready, false);
#endif
	if (oif_notifier_reg) {
		unregister_netdevice_notifier(&nf_preface_netdev_nb);
		oif_notifier_reg = false;
	}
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

	mutex_lock(&config_mutex);
	module_ready = false;
	WRITE_ONCE(enabled, false);
	sync_net_hooks_locked();
	mutex_unlock(&config_mutex);

	/* Ensure any remaining deferred timers/queues are drained. */
	drain_deferred_queues();
#ifdef NF_PREFACE_EXPERIMENTAL_ACTIVE_TX
	WRITE_ONCE(deferred_ready, false);
#endif

	if (oif_notifier_reg) {
		unregister_netdevice_notifier(&nf_preface_netdev_nb);
		oif_notifier_reg = false;
	}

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
