// SPDX-License-Identifier: GPL-2.0
/*
 * nf_preface_test.c - KUnit tests for nf_preface pure logic helpers
 */

#include <kunit/test.h>
#include <linux/limits.h>
#include "nf_preface_logic.h"

static u32 ipv4_u32(u8 a, u8 b, u8 c, u8 d)
{
	return ((u32)a << 24) | ((u32)b << 16) | ((u32)c << 8) | (u32)d;
}

static void test_ipv4_address_boundaries(struct kunit *test)
{
	/* Non-unicast (always skipped regardless of skip_private) */
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(0, 0, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(0, 255, 255, 255)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(1, 0, 0, 1)));

	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(126, 255, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(127, 0, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(127, 0, 0, 1)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(127, 255, 255, 255)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(128, 0, 0, 1)));

	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(223, 255, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(224, 0, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(239, 255, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(240, 0, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_non_unicast(ipv4_u32(255, 255, 255, 255)));

	/* RFC 1918 & special-purpose private/internal ranges */
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(9, 255, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(10, 0, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(10, 255, 255, 255)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(11, 0, 0, 0)));

	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(100, 63, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(100, 64, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(100, 127, 255, 255)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(100, 128, 0, 0)));

	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(169, 253, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(169, 254, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(169, 254, 255, 255)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(169, 255, 0, 0)));

	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(172, 15, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(172, 16, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(172, 31, 255, 255)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(172, 32, 0, 0)));

	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 0, 1)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 1, 1)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 2, 1)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 3, 1)));

	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(192, 168, 0, 1)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(192, 169, 0, 1)));

	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(198, 17, 255, 255)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(198, 18, 0, 0)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(198, 19, 255, 255)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(198, 20, 0, 0)));

	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(198, 51, 100, 1)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(198, 51, 101, 1)));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv4_is_internal(ipv4_u32(203, 0, 113, 1)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(203, 0, 114, 1)));

	/* Global unicast */
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(1, 1, 1, 1)));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv4_is_internal(ipv4_u32(8, 8, 8, 8)));
}

static void test_ipv6_address_boundaries(struct kunit *test)
{
	/* Unspecified, loopback, multicast */
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_non_unicast(0, 0, 0, 0));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_non_unicast(0, 0, 0, 1));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_non_unicast(0, 0, 0, 2));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_non_unicast(0xff020000U, 0, 0, 1));

	/* IPv4-mapped, NAT64, discard, documentation, ULA, link-local */
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0, 0, 0x0000ffffU, 0x01010101U));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_internal(0x0064ff9bU, 0, 0, 0x01010101U));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0x0064ff9bU, 0x00010000U, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0x01000000U, 0, 0, 1));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_internal(0x01000000U, 1, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0x20010db8U, 0, 0, 1));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_internal(0x20010db9U, 0, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0x3fff0000U, 0, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0x3fff0fffU, 0, 0, 1));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_internal(0x3fff1000U, 0, 0, 1));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_internal(0xfbffffffU, 0, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0xfc000000U, 0, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0xfd000000U, 0, 0, 1));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_internal(0xfe000000U, 0, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0xfe800000U, 0, 0, 1));
	KUNIT_EXPECT_TRUE(test, nf_preface_ipv6_is_internal(0xfec00000U, 0, 0, 1));
	KUNIT_EXPECT_FALSE(test, nf_preface_ipv6_is_internal(0x26064700U, 0x47000000U, 0, 0x1111));
}

static void test_config_validation(struct kunit *test)
{
	KUNIT_EXPECT_TRUE(test, nf_preface_ttl_valid(0));
	KUNIT_EXPECT_TRUE(test, nf_preface_ttl_valid(3));
	KUNIT_EXPECT_TRUE(test, nf_preface_ttl_valid(255));
	KUNIT_EXPECT_FALSE(test, nf_preface_ttl_valid(256));
	KUNIT_EXPECT_FALSE(test, nf_preface_ttl_valid(UINT_MAX));

	KUNIT_EXPECT_FALSE(test, nf_preface_repeat_valid(0));
	KUNIT_EXPECT_TRUE(test, nf_preface_repeat_valid(1));
	KUNIT_EXPECT_TRUE(test, nf_preface_repeat_valid(4));
	KUNIT_EXPECT_FALSE(test, nf_preface_repeat_valid(5));

	KUNIT_EXPECT_TRUE(test, nf_preface_ct_mark_bit_valid(0));
	KUNIT_EXPECT_TRUE(test, nf_preface_ct_mark_bit_valid(31));
	KUNIT_EXPECT_FALSE(test, nf_preface_ct_mark_bit_valid(32));

	KUNIT_EXPECT_FALSE(test, nf_preface_payload_len_valid(0));
	KUNIT_EXPECT_TRUE(test, nf_preface_payload_len_valid(1));
	KUNIT_EXPECT_TRUE(test, nf_preface_payload_len_valid(1400));
	KUNIT_EXPECT_FALSE(test, nf_preface_payload_len_valid(1401));

	KUNIT_EXPECT_TRUE(test, nf_preface_preset_valid("ssh"));
	KUNIT_EXPECT_TRUE(test, nf_preface_preset_valid("h2c"));
	KUNIT_EXPECT_FALSE(test, nf_preface_preset_valid(""));
	KUNIT_EXPECT_FALSE(test, nf_preface_preset_valid("tls"));
	KUNIT_EXPECT_FALSE(test, nf_preface_preset_valid(NULL));

	KUNIT_EXPECT_TRUE(test, nf_preface_synack_delay_valid(0));
	KUNIT_EXPECT_TRUE(test, nf_preface_synack_delay_valid(1000));
	KUNIT_EXPECT_TRUE(test, nf_preface_synack_delay_valid(10000));
	KUNIT_EXPECT_FALSE(test, nf_preface_synack_delay_valid(10001));

	KUNIT_EXPECT_TRUE(test, nf_preface_mode_combination_valid(true, false));
	KUNIT_EXPECT_TRUE(test, nf_preface_mode_combination_valid(true, true));
	KUNIT_EXPECT_TRUE(test, nf_preface_mode_combination_valid(false, false));
	KUNIT_EXPECT_TRUE(test, nf_preface_mode_combination_valid(false, true));
}

static void test_tcp_validation(struct kunit *test)
{
	/* Invalid doff / truncated buffers */
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_hdr_valid(60, 20, 0));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_hdr_valid(60, 20, 4));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_hdr_valid(60, 20, 16));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_hdr_valid(39, 20, 5));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_hdr_valid(20, 24, 5));

	/* Exact header (no payload) vs payload present */
	KUNIT_EXPECT_TRUE(test, nf_preface_tcp_hdr_valid(40, 20, 5));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_has_payload(40, 20, 5));
	KUNIT_EXPECT_TRUE(test, nf_preface_tcp_has_payload(41, 20, 5));
	KUNIT_EXPECT_TRUE(test, nf_preface_tcp_hdr_valid(80, 20, 15));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_has_payload(80, 20, 15));
	KUNIT_EXPECT_TRUE(test, nf_preface_tcp_has_payload(81, 20, 15));

	/* Flag classification */
	KUNIT_EXPECT_TRUE(test, nf_preface_tcp_flags_is_data(false, true, false, false));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_flags_is_data(true, true, false, false));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_flags_is_data(false, true, true, false));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_flags_is_data(false, true, false, true));
	KUNIT_EXPECT_TRUE(test, nf_preface_tcp_flags_is_synack(true, true, false, false));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_flags_is_synack(true, false, false, false));
	KUNIT_EXPECT_FALSE(test, nf_preface_tcp_flags_is_synack(true, true, false, true));
}

static struct kunit_case nf_preface_test_cases[] = {
	KUNIT_CASE(test_ipv4_address_boundaries),
	KUNIT_CASE(test_ipv6_address_boundaries),
	KUNIT_CASE(test_config_validation),
	KUNIT_CASE(test_tcp_validation),
	{}
};

static struct kunit_suite nf_preface_test_suite = {
	.name = "nf_preface",
	.test_cases = nf_preface_test_cases,
};

kunit_test_suite(nf_preface_test_suite);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("KUnit tests for nf_preface classification and validation logic");
