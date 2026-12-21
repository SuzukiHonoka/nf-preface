/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pure, testable classification and validation helpers for nf_preface
 *
 * Shared between the kernel module (nf_preface.c), KUnit tests, and
 * standalone host unit tests. Contains no packet-mutation or hook state.
 */

#ifndef _NF_PREFACE_LOGIC_H
#define _NF_PREFACE_LOGIC_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#endif

#define NF_PREFACE_VERSION		"0.3.0"
#define NF_PREFACE_MAX_PAYLOAD		1400U
#define NF_PREFACE_TTL_MAX		255U
#define NF_PREFACE_REPEAT_MIN		1U
#define NF_PREFACE_REPEAT_MAX		4U
#define NF_PREFACE_CT_MARK_BIT_MAX	31U
#define NF_PREFACE_SYNACK_DELAY_MAX_US	10000U
#define NF_PREFACE_IP4_MIN_IHL		5U
#define NF_PREFACE_TCP_MIN_DOFF		5U
#define NF_PREFACE_TCP_MAX_DOFF		15U
#define NF_PREFACE_TCP_TS_OPT_LEN	12U
#define NF_PREFACE_BAD_SEQ_DELTA	10000U
#define NF_PREFACE_PAWS_TS_DELTA	600000U
#define NF_PREFACE_UDP_HDR_LEN		8U
#define NF_PREFACE_UDP_PORT_MAX		65535U
#define NF_PREFACE_STUN_LEN		20U

/* ---------- Parameter Validation Helpers ---------- */

static inline bool nf_preface_ttl_valid(unsigned int val)
{
	return val <= NF_PREFACE_TTL_MAX;
}

static inline bool nf_preface_repeat_valid(unsigned int val)
{
	return val >= NF_PREFACE_REPEAT_MIN && val <= NF_PREFACE_REPEAT_MAX;
}

static inline bool nf_preface_ct_mark_bit_valid(unsigned int val)
{
	return val <= NF_PREFACE_CT_MARK_BIT_MAX;
}

static inline bool nf_preface_payload_len_valid(size_t len)
{
	return len > 0 && len <= NF_PREFACE_MAX_PAYLOAD;
}

static inline bool nf_preface_preset_valid(const char *name)
{
	if (!name)
		return false;
	return strcmp(name, "ssh") == 0 ||
	       strcmp(name, "h2c") == 0 ||
	       strcmp(name, "ftls") == 0;
}

static inline bool nf_preface_udp_port_valid(unsigned int val)
{
	return val <= NF_PREFACE_UDP_PORT_MAX;
}

static inline bool nf_preface_udp_port_matches(unsigned int filter,
					       u16 sport_host,
					       u16 dport_host)
{
	if (filter == 0)
		return true;
	return sport_host == filter || dport_host == filter;
}

static inline bool nf_preface_synack_delay_valid(unsigned int val)
{
	return val <= NF_PREFACE_SYNACK_DELAY_MAX_US;
}

/*
 * Active inbound SYN+ACK injection defers the synthetic packet via a bounded
 * per-CPU softirq hrtimer so the real SYN+ACK always returns NF_ACCEPT
 * untouched and traverses all downstream Netfilter hooks normally.
 */
static inline bool nf_preface_mode_combination_valid(bool observe_only,
						     bool inbound_synack)
{
	(void)observe_only;
	(void)inbound_synack;
	return true;
}

/* ---------- IPv4 Address Classification (host byte order) ---------- */

static inline bool nf_preface_ipv4_is_non_unicast(u32 a)
{
	/* 0.0.0.0/8 (RFC 1122 "this network") */
	if ((a & 0xff000000U) == 0x00000000U)
		return true;
	/* 127.0.0.0/8 (RFC 1122 loopback) */
	if ((a & 0xff000000U) == 0x7f000000U)
		return true;
	/* 224.0.0.0/3 (multicast, reserved, limited broadcast) */
	if (a >= 0xe0000000U)
		return true;

	return false;
}

static inline bool nf_preface_ipv4_is_private(u32 a)
{
	/* 10.0.0.0/8 (RFC 1918 private) */
	if ((a & 0xff000000U) == 0x0a000000U)
		return true;
	/* 100.64.0.0/10 (RFC 6598 CGNAT / shared address space) */
	if ((a & 0xffc00000U) == 0x64400000U)
		return true;
	/* 169.254.0.0/16 (RFC 3927 link-local) */
	if ((a & 0xffff0000U) == 0xa9fe0000U)
		return true;
	/* 172.16.0.0/12 (RFC 1918 private) */
	if ((a & 0xfff00000U) == 0xac100000U)
		return true;
	/* 192.0.0.0/24 (RFC 6890 IETF protocol assignments) */
	if ((a & 0xffffff00U) == 0xc0000000U)
		return true;
	/* 192.0.2.0/24 (RFC 5737 TEST-NET-1) */
	if ((a & 0xffffff00U) == 0xc0000200U)
		return true;
	/* 192.168.0.0/16 (RFC 1918 private) */
	if ((a & 0xffff0000U) == 0xc0a80000U)
		return true;
	/* 198.18.0.0/15 (RFC 2544 benchmarking) */
	if ((a & 0xfffe0000U) == 0xc6120000U)
		return true;
	/* 198.51.100.0/24 (RFC 5737 TEST-NET-2) */
	if ((a & 0xffffff00U) == 0xc6336400U)
		return true;
	/* 203.0.113.0/24 (RFC 5737 TEST-NET-3) */
	if ((a & 0xffffff00U) == 0xcb007100U)
		return true;

	return false;
}

static inline bool nf_preface_ipv4_is_internal(u32 a)
{
	return nf_preface_ipv4_is_non_unicast(a) ||
	       nf_preface_ipv4_is_private(a);
}

/* ---------- IPv6 Address Classification (host byte order words) ---------- */

static inline bool nf_preface_ipv6_is_non_unicast(u32 w0, u32 w1, u32 w2, u32 w3)
{
	/* ::/128 (unspecified) and ::1/128 (loopback) */
	if (w0 == 0 && w1 == 0 && w2 == 0 && (w3 == 0 || w3 == 1))
		return true;
	/* ff00::/8 (multicast) */
	if ((w0 & 0xff000000U) == 0xff000000U)
		return true;

	return false;
}

static inline bool nf_preface_ipv6_is_private(u32 w0, u32 w1, u32 w2, u32 w3)
{
	(void)w2;
	(void)w3;

	/* 0000::/32 (covers ::/128, ::1/128, ::ffff:0:0/96, reserved) */
	if (w0 == 0)
		return true;
	/* 64:ff9b:1::/48 (RFC 8215 local-use NAT64) */
	if (w0 == 0x0064ff9bU && (w1 & 0xffff0000U) == 0x00010000U)
		return true;
	/* 100::/64 (RFC 6666 discard-only) */
	if (w0 == 0x01000000U && w1 == 0)
		return true;
	/* 2001:db8::/32 (RFC 3849 documentation) */
	if (w0 == 0x20010db8U)
		return true;
	/* 3fff::/20 (RFC 9637 documentation) */
	if ((w0 & 0xfffff000U) == 0x3fff0000U)
		return true;
	/* fc00::/7 (RFC 4193 Unique Local Addresses) */
	if ((w0 & 0xfe000000U) == 0xfc000000U)
		return true;
	/* fe80::/10 (RFC 4291 link-local) and fec0::/10 (deprecated site-local) */
	if ((w0 & 0xffc00000U) == 0xfe800000U ||
	    (w0 & 0xffc00000U) == 0xfec00000U)
		return true;

	return false;
}

static inline bool nf_preface_ipv6_is_internal(u32 w0, u32 w1, u32 w2, u32 w3)
{
	return nf_preface_ipv6_is_non_unicast(w0, w1, w2, w3) ||
	       nf_preface_ipv6_is_private(w0, w1, w2, w3);
}

/* ---------- TCP Header & Segment Validation ---------- */

static inline bool nf_preface_tcp_hdr_valid(unsigned int skb_len,
					    unsigned int l4_off,
					    unsigned int tcp_doff)
{
	unsigned int tcp_hdr_len;

	if (tcp_doff < NF_PREFACE_TCP_MIN_DOFF ||
	    tcp_doff > NF_PREFACE_TCP_MAX_DOFF)
		return false;

	tcp_hdr_len = tcp_doff * 4U;
	if (l4_off > skb_len)
		return false;

	return tcp_hdr_len <= skb_len - l4_off;
}

static inline bool nf_preface_tcp_has_payload(unsigned int skb_len,
					      unsigned int l4_off,
					      unsigned int tcp_doff)
{
	if (!nf_preface_tcp_hdr_valid(skb_len, l4_off, tcp_doff))
		return false;

	return (skb_len - l4_off) > (tcp_doff * 4U);
}

static inline bool nf_preface_tcp_flags_is_data(bool syn, bool ack,
						bool fin, bool rst)
{
	return ack && !syn && !fin && !rst;
}

static inline bool nf_preface_tcp_flags_is_synack(bool syn, bool ack,
						  bool fin, bool rst)
{
	return syn && ack && !fin && !rst;
}

static inline u32 nf_preface_decoy_tcp_seq(u32 base_seq, u32 seq_offset,
					   bool use_bad_seq)
{
	u32 seq = base_seq + seq_offset;

	if (use_bad_seq)
		seq -= NF_PREFACE_BAD_SEQ_DELTA;

	return seq;
}

static inline bool nf_preface_tcp_parse_ts(const u8 *opts,
					   unsigned int opts_len,
					   u32 *tsval_out,
					   u32 *tsecr_out)
{
	unsigned int i = 0;

	if (!opts || !tsval_out || !tsecr_out)
		return false;

	while (i < opts_len) {
		u8 kind = opts[i];
		u8 olen;

		if (kind == 0)
			break;
		if (kind == 1) {
			i++;
			continue;
		}
		if (i + 1U >= opts_len)
			break;
		olen = opts[i + 1U];
		if (olen < 2U || olen > opts_len - i)
			break;
		if (kind == 8U && olen == 10U) {
			*tsval_out = ((u32)opts[i + 2U] << 24) |
				     ((u32)opts[i + 3U] << 16) |
				     ((u32)opts[i + 4U] << 8) |
				     (u32)opts[i + 5U];
			*tsecr_out = ((u32)opts[i + 6U] << 24) |
				     ((u32)opts[i + 7U] << 16) |
				     ((u32)opts[i + 8U] << 8) |
				     (u32)opts[i + 9U];
			return true;
		}
		i += olen;
	}

	return false;
}

/* ---------- UDP Header Validation ---------- */

static inline bool nf_preface_udp_hdr_valid(unsigned int skb_len,
					    unsigned int l4_off,
					    unsigned int udp_len)
{
	if (l4_off > skb_len)
		return false;
	if (skb_len - l4_off < NF_PREFACE_UDP_HDR_LEN)
		return false;
	if (udp_len < NF_PREFACE_UDP_HDR_LEN)
		return false;

	return udp_len <= skb_len - l4_off;
}

#endif /* _NF_PREFACE_LOGIC_H */
