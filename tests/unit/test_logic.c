/* SPDX-License-Identifier: GPL-2.0 */
/*
 * test_logic.c - Host userspace unit test suite for nf_preface_logic.h
 *
 * Build & run with:
 *   make test-unit
 * or with sanitizers:
 *   cc -std=c11 -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined \
 *      -I. tests/unit/test_logic.c -o tests/unit/test_logic && ./tests/unit/test_logic
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#include "nf_preface_logic.h"

static unsigned int tests_run;
static unsigned int tests_failed;

#define EXPECT_TRUE(expr) do {						\
	tests_run++;							\
	if (!(expr)) {							\
		fprintf(stderr, "FAIL %s:%d: expected true: %s\n",	\
			__FILE__, __LINE__, #expr);			\
		tests_failed++;						\
	}								\
} while (0)

#define EXPECT_FALSE(expr) EXPECT_TRUE(!(expr))

static u32 ipv4_u32(unsigned int a, unsigned int b,
		    unsigned int c, unsigned int d)
{
	return ((u32)a << 24) | ((u32)b << 16) | ((u32)c << 8) | (u32)d;
}

static void test_ipv4_boundaries(void)
{
	/* Non-unicast ranges */
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(0, 0, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(0, 255, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_non_unicast(ipv4_u32(1, 0, 0, 0)));

	EXPECT_FALSE(nf_preface_ipv4_is_non_unicast(ipv4_u32(126, 255, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(127, 0, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(127, 0, 0, 1)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(127, 255, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_non_unicast(ipv4_u32(128, 0, 0, 0)));

	EXPECT_FALSE(nf_preface_ipv4_is_non_unicast(ipv4_u32(223, 255, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(224, 0, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(239, 255, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(240, 0, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_non_unicast(ipv4_u32(255, 255, 255, 255)));

	/* Private / RFC 6890 special ranges */
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(9, 255, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(10, 0, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(10, 255, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(11, 0, 0, 0)));

	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(100, 63, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(100, 64, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(100, 127, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(100, 128, 0, 0)));

	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(169, 253, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(169, 254, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(169, 254, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(169, 255, 0, 0)));

	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(172, 15, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(172, 16, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(172, 31, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(172, 32, 0, 0)));

	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 0, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 1, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 2, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 2, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(192, 0, 3, 0)));

	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(192, 167, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(192, 168, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(192, 168, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(192, 169, 0, 0)));

	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(198, 17, 255, 255)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(198, 18, 0, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(198, 19, 255, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(198, 20, 0, 0)));

	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(198, 51, 100, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(198, 51, 100, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(198, 51, 101, 0)));

	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(203, 0, 113, 0)));
	EXPECT_TRUE(nf_preface_ipv4_is_internal(ipv4_u32(203, 0, 113, 255)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(203, 0, 114, 0)));

	/* Global unicast */
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(1, 1, 1, 1)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(8, 8, 8, 8)));
	EXPECT_FALSE(nf_preface_ipv4_is_internal(ipv4_u32(93, 184, 216, 34)));
}

static void test_ipv6_boundaries(void)
{
	/* Non-unicast */
	EXPECT_TRUE(nf_preface_ipv6_is_non_unicast(0, 0, 0, 0));
	EXPECT_TRUE(nf_preface_ipv6_is_non_unicast(0, 0, 0, 1));
	EXPECT_FALSE(nf_preface_ipv6_is_non_unicast(0, 0, 0, 2));
	EXPECT_TRUE(nf_preface_ipv6_is_non_unicast(0xff000000U, 0, 0, 0));
	EXPECT_TRUE(nf_preface_ipv6_is_non_unicast(0xffffffffU, 0, 0, 1));
	EXPECT_FALSE(nf_preface_ipv6_is_non_unicast(0xfeffffffU, 0, 0, 1));

	/* Internal / special-purpose IPv6 */
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0, 0, 0x0000ffffU, 0x08080808U));
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0x0064ff9bU, 0, 0, 0x08080808U));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0x0064ff9bU, 0x00010000U, 0, 1));
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0x0064ff9bU, 0x00020000U, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0x01000000U, 0, 0, 0));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0x01000000U, 0, 0xffffffffU, 0xffffffffU));
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0x01000000U, 1, 0, 0));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0x20010db8U, 0, 0, 1));
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0x20010db9U, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0x3fff0000U, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0x3fff0fffU, 0xffffffffU, 0, 1));
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0x3fff1000U, 0, 0, 1));

	EXPECT_FALSE(nf_preface_ipv6_is_internal(0xfbffffffU, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0xfc000000U, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0xfdffffffU, 0, 0, 1));
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0xfe000000U, 0, 0, 1));

	EXPECT_FALSE(nf_preface_ipv6_is_internal(0xfe7fffffU, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0xfe800000U, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0xfebfffffU, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0xfec00000U, 0, 0, 1));
	EXPECT_TRUE(nf_preface_ipv6_is_internal(0xfeffffffU, 0, 0, 1));

	/* Global unicast */
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0x20014860U, 0x48600000U, 0, 0x8888));
	EXPECT_FALSE(nf_preface_ipv6_is_internal(0x26064700U, 0x47000000U, 0, 0x1111));
}

static void test_parameter_validation(void)
{
	/* TTL */
	EXPECT_TRUE(nf_preface_ttl_valid(0));
	EXPECT_TRUE(nf_preface_ttl_valid(1));
	EXPECT_TRUE(nf_preface_ttl_valid(64));
	EXPECT_TRUE(nf_preface_ttl_valid(255));
	EXPECT_FALSE(nf_preface_ttl_valid(256));
	EXPECT_FALSE(nf_preface_ttl_valid(UINT_MAX));

	/* Repeat */
	EXPECT_FALSE(nf_preface_repeat_valid(0));
	EXPECT_TRUE(nf_preface_repeat_valid(1));
	EXPECT_TRUE(nf_preface_repeat_valid(4));
	EXPECT_FALSE(nf_preface_repeat_valid(5));
	EXPECT_FALSE(nf_preface_repeat_valid(UINT_MAX));

	/* ct_mark_bit */
	EXPECT_TRUE(nf_preface_ct_mark_bit_valid(0));
	EXPECT_TRUE(nf_preface_ct_mark_bit_valid(30));
	EXPECT_TRUE(nf_preface_ct_mark_bit_valid(31));
	EXPECT_FALSE(nf_preface_ct_mark_bit_valid(32));
	EXPECT_FALSE(nf_preface_ct_mark_bit_valid(UINT_MAX));

	/* Payload length */
	EXPECT_FALSE(nf_preface_payload_len_valid(0));
	EXPECT_TRUE(nf_preface_payload_len_valid(1));
	EXPECT_TRUE(nf_preface_payload_len_valid(1400));
	EXPECT_FALSE(nf_preface_payload_len_valid(1401));
	EXPECT_FALSE(nf_preface_payload_len_valid((size_t)-1));

	/* Presets */
	EXPECT_TRUE(nf_preface_preset_valid("ssh"));
	EXPECT_TRUE(nf_preface_preset_valid("h2c"));
	EXPECT_FALSE(nf_preface_preset_valid(""));
	EXPECT_FALSE(nf_preface_preset_valid("SSH"));
	EXPECT_FALSE(nf_preface_preset_valid("http"));
	EXPECT_FALSE(nf_preface_preset_valid(NULL));

	/* synack_delay_us */
	EXPECT_TRUE(nf_preface_synack_delay_valid(0));
	EXPECT_TRUE(nf_preface_synack_delay_valid(1000));
	EXPECT_TRUE(nf_preface_synack_delay_valid(10000));
	EXPECT_FALSE(nf_preface_synack_delay_valid(10001));
	EXPECT_FALSE(nf_preface_synack_delay_valid(UINT_MAX));

	/* Mode combinations */
	EXPECT_TRUE(nf_preface_mode_combination_valid(true, false));
	EXPECT_TRUE(nf_preface_mode_combination_valid(true, true));
	EXPECT_TRUE(nf_preface_mode_combination_valid(false, false));
	EXPECT_TRUE(nf_preface_mode_combination_valid(false, true));
}

static void test_tcp_validation(void)
{
	/* Malformed doff and truncated headers */
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(100, 20, 0));
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(100, 20, 4));
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(100, 20, 16));
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(39, 20, 5));
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(20, 21, 5));
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(0, 0, 5));
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(59, 40, 5));

	/* Valid headers with and without payload (IPv4 & IPv6 offsets) */
	EXPECT_TRUE(nf_preface_tcp_hdr_valid(40, 20, 5));
	EXPECT_FALSE(nf_preface_tcp_has_payload(40, 20, 5));
	EXPECT_TRUE(nf_preface_tcp_has_payload(41, 20, 5));

	EXPECT_TRUE(nf_preface_tcp_hdr_valid(60, 40, 5));
	EXPECT_FALSE(nf_preface_tcp_has_payload(60, 40, 5));
	EXPECT_TRUE(nf_preface_tcp_has_payload(61, 40, 5));

	/* IPv4 with IP options (ihl=15 -> 60 bytes) and max TCP options (doff=15 -> 60 bytes) */
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(119, 60, 15));
	EXPECT_TRUE(nf_preface_tcp_hdr_valid(120, 60, 15));
	EXPECT_FALSE(nf_preface_tcp_has_payload(120, 60, 15));
	EXPECT_TRUE(nf_preface_tcp_has_payload(121, 60, 15));

	/* Overflow safety */
	EXPECT_FALSE(nf_preface_tcp_hdr_valid(100, UINT_MAX, 5));
	EXPECT_FALSE(nf_preface_tcp_has_payload(100, UINT_MAX, 5));

	/* TCP flags */
	EXPECT_TRUE(nf_preface_tcp_flags_is_data(false, true, false, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_data(false, false, false, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_data(true, true, false, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_data(false, true, true, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_data(false, true, false, true));

	EXPECT_TRUE(nf_preface_tcp_flags_is_synack(true, true, false, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_synack(true, false, false, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_synack(false, true, false, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_synack(true, true, true, false));
	EXPECT_FALSE(nf_preface_tcp_flags_is_synack(true, true, false, true));
}

int main(void)
{
	test_ipv4_boundaries();
	test_ipv6_boundaries();
	test_parameter_validation();
	test_tcp_validation();

	printf("nf_preface host unit tests: %u assertions, %u failures\n",
	       tests_run, tests_failed);
	return tests_failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
