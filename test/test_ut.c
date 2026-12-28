/*
 * Copyright (C) 2021 OpenSIPS Solutions
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301,USA
 */

#include <tap.h>
#include <limits.h>
#include <string.h>

#include "../ut.h"
#include "../str.h"
#include "../strcommon.h"
#include "../mod_fix.h"
#include "../hash_func.h"

#include "../parser/test/test_oob.h"

static void test_unescape_user_oob(const str *tstr, enum oob_position where,
		void *farg)
{
	char obuf[256];
	str out = {obuf, sizeof(obuf)};
	str_const in = {tstr->s, tstr->len};

	_unescape_user(&in, &out);
	ok(1, OOB_CHECK_OK_MSG("_unescape_user", tstr, where));
}

struct decode_test {
	const char *name;
	int (*decode)(unsigned char *, unsigned char *, int);
	str in;
};

static int _word32decode(unsigned char *out, unsigned char *in, int len)
{
	return word32decode(out, in, len);
}

static void test_decode_oob(const str *tstr, enum oob_position where,
		void *farg)
{
	struct decode_test *t = (struct decode_test *)farg;
	unsigned char obuf[64];

	t->decode(obuf, (unsigned char *)tstr->s, tstr->len);
	ok(1, OOB_CHECK_OK_MSG(t->name, tstr, where));
}

/* keys base + i * stride, as an allocator hands out objects of one size:
 * every bucket within half and 1.5 times the average over 64 keys per
 * bucket, and every run of 8 keys per bucket reaching half the buckets */
static int ulong_hash_spread(unsigned long base, unsigned long stride,
		unsigned int size)
{
	unsigned int cnt[64], win[64], i, w, used;
	unsigned long n = 64UL * size, k;

	memset(cnt, 0, sizeof cnt);
	for (k = 0; k < n; k += 8UL * size) {
		memset(win, 0, sizeof win);
		for (i = 0; i < 8 * size; i++) {
			w = core_ulong_hash(base + (k + i) * stride, size);
			if (w >= size)
				return 0;
			win[w]++;
			cnt[w]++;
		}
		for (i = 0, used = 0; i < size; i++)
			used += win[i] != 0;
		if (used * 2 < size)
			return 0;
	}
	for (i = 0; i < size; i++)
		if (cnt[i] * 2 < 64 || cnt[i] * 2 > 3 * 64)
			return 0;
	return 1;
}

static void test_core_ulong_hash(void)
{
	static const unsigned long base[] = { 0x40001000UL, 0xb6c01040UL,
#if ULONG_MAX > 0xffffffffUL
		0x7f3a12345000UL, 0x55aa00201a40UL,
#endif
	};
	static const unsigned long stride[] = { 8, 64, 128, 192, 1088, 4096 };
	static const unsigned int size[] = { 4, 8, 16, 64 };
	unsigned int b, st, sz, bad = 0, runs = 0;

	for (b = 0; b < sizeof base / sizeof base[0]; b++)
		for (st = 0; st < sizeof stride / sizeof stride[0]; st++)
			for (sz = 0; sz < sizeof size / sizeof size[0]; sz++) {
				runs++;
				if (!ulong_hash_spread(base[b], stride[st], size[sz])) {
					bad++;
					diag("core_ulong_hash: base %lx stride %lu size %u "
						"is uneven", base[b], stride[st], size[sz]);
				}
			}
	ok(bad == 0, "core_ulong_hash spreads keys at a fixed stride over all "
		"buckets (%u of %u layouts uneven)", bad, runs);
}

void test_ut(void)
{
	test_core_ulong_hash();

	ok(is_e164(_str("")) == -1, "test-e164-0");
	ok(is_e164(_str("+")) == -1, "test-e164-1");
	ok(is_e164(_str("+1")) == -1, "test-e164-2");
	ok(is_e164(_str("12")) == -1, "test-e164-3");
	ok(is_e164(_str("+12")) == 1, "test-e164-4");
	ok(is_e164(_str("123")) == -1, "test-e164-5");
	ok(is_e164(_str("+123456789012345")) == 1, "test-e164-6");
	ok(is_e164(_str("+1234567890123456")) == -1, "test-e164-7");
	ok(is_e164(_str("+123456789x12345")) == -1, "test-e164-8");

	ok(_is_e164(_str(""), 0, 15) == -1, "test-e164-9");
	ok(_is_e164(_str("+"), 0, 15) == -1, "test-e164-10");
	ok(_is_e164(_str("+1"), 0, 15) == -1, "test-e164-11");
	ok(_is_e164(_str("12"), 0, 15) == 1, "test-e164-12");
	ok(_is_e164(_str("+12"), 0, 15) == 1, "test-e164-13");
	ok(_is_e164(_str("123"), 0, 15) == 1, "test-e164-14");
	ok(_is_e164(_str("123456789012345"), 0, 15) == 1, "test-e164-15");
	ok(_is_e164(_str("1234567890123456"), 0, 15) == -1, "test-e164-16");
	ok(_is_e164(_str("+123456789012345"), 0, 15) == 1, "test-e164-17");
	ok(_is_e164(_str("+1234567890123456"), 0, 15) == -1, "test-e164-18");
	ok(_is_e164(_str("123456789x12345"), 0, 15) == -1, "test-e164-19");

	/* named flags -> output bitmask */
	{
		str f_names[] = {
			str_init("A"),
			str_init("B"),
			str_init("C"),
			str_init("D"),
			str_init("E"),
			STR_NULL
			};
		void *out = &str_init("B,D,E");

		ok(!fixup_named_flags(&out, f_names, NULL, NULL), "test-fixup-flags-0");
		ok((unsigned int)(unsigned long)out == (2|8|16), "test-fixup-flags-1");
	}

	/* named K/V flags -> output a list of values */
	{
		str kvf_names[] = {
			str_init("A"),
			str_init("B"),
			str_init("C"),
			str_init("D"),
			str_init("E"),
			STR_NULL
			};
		str kvf_values[sizeof(kvf_names)/sizeof(kvf_names[0])] = {};

		void *out = &str_init("A=X,C=YYY,E=ZZZZZZZZZ");
		ok(!fixup_named_flags(&out, NULL, kvf_names, kvf_values), "test-fixup-flags-2");

		/* Note: the @out no longer gets changed now */

		ok(str_match(&kvf_values[0], &str_init("X")), "test-fixup-flags-3.1");
		ok(str_match(&kvf_values[1], &STR_NULL), "test-fixup-flags-3.2");
		ok(str_match(&kvf_values[2], &str_init("YYY")), "test-fixup-flags-3.3");
		ok(str_match(&kvf_values[3], &STR_NULL), "test-fixup-flags-3.4");
		ok(str_match(&kvf_values[4], &str_init("ZZZZZZZZZ")), "test-fixup-flags-3.5");
		ok(str_match(&kvf_values[5], &STR_NULL), "test-fixup-flags-3.6");
	}

	/* combined flags test:
	 *  - named flags -> output bitmask
	 *  - named K/V flags -> output a list of values */
	{
		str f_names[] = {
			str_init("A"),
			str_init("B"),
			str_init("C"),
			str_init("D"),
			str_init("E"),
			STR_NULL
			};
		str kvf_names[] = {
			str_init("KA"),
			str_init("KB"),
			str_init("KC"),
			str_init("KD"),
			str_init("KE"),
			STR_NULL
			};
		str kvf_values[sizeof(kvf_names)/sizeof(kvf_names[0])] = {};

		void *out = &str_init("E,KB=X,D,A,KC=YYY,B,KE=ZZZZZZZZZ");
		ok(!fixup_named_flags(&out, f_names, kvf_names, kvf_values), "test-fixup-flags-4");
		ok((unsigned int)(unsigned long)out == (1|2|8|16), "test-fixup-flags-5");

		ok(str_match(&kvf_values[0], &STR_NULL), "test-fixup-flags-3.1");
		ok(str_match(&kvf_values[1], &str_init("X")), "test-fixup-flags-3.2");
		ok(str_match(&kvf_values[2], &str_init("YYY")), "test-fixup-flags-3.3");
		ok(str_match(&kvf_values[3], &STR_NULL), "test-fixup-flags-3.4");
		ok(str_match(&kvf_values[4], &str_init("ZZZZZZZZZ")), "test-fixup-flags-3.5");
		ok(str_match(&kvf_values[5], &STR_NULL), "test-fixup-flags-3.6");
	}

	/* str_strstr() tests */
	{
		struct {
			str a;
			str b;
			int ok_offset;
		} tests[] = {
			{str_init(""), str_init(""), -1},
			{str_init(""), str_init("x"), -1},
			{str_init("x"), str_init(""), -1},
			{str_init("x"), str_init("x"), 0},
			{str_init("xy"), str_init("x"), 0},
			{str_init("yx"), str_init("x"), 1},
			{str_init("yxy"), str_init("x"), 1},
			{str_init("foo"), str_init("bar"), -1},
			{str_init("foobar"), str_init("bar"), 3},
			{str_init("foobarx"), str_init("bar"), 3},
			{str_init("fbarx"), str_init("bar"), 1},
			{str_init("barx"), str_init("bar"), 0},
			{str_init("bar"), str_init("bar"), 0},
			{str_init("foo"), str_init("foobar"), -1},
		};
		int i;

		for (i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
			char *p = str_strstr(&tests[i].a, &tests[i].b);
			if (tests[i].ok_offset < 0)
				ok(!p, "test-str_strstr-%d", i);
			else
				ok(p == (tests[i].a.s + tests[i].ok_offset), "test-str_strstr-%d", i);
		}
	}

	/* str_strcasestr() tests */
	{
		struct {
			str a;
			str b;
			int ok_offset;
		} tests[] = {
			{str_init(""), str_init(""), -1},
			{str_init(""), str_init("x"), -1},
			{str_init("x"), str_init(""), -1},
			{str_init("x"), str_init("x"), 0},
			{str_init("xy"), str_init("x"), 0},
			{str_init("yx"), str_init("x"), 1},
			{str_init("yxy"), str_init("x"), 1},
			{str_init("foo"), str_init("bar"), -1},
			{str_init("foobar"), str_init("BAR"), 3},
			{str_init("fooBaRx"), str_init("bAr"), 3},
			{str_init("fbaRx"), str_init("bar"), 1},
			{str_init("barx"), str_init("Bar"), 0},
			{str_init("Bar"), str_init("baR"), 0},
			{str_init("foo"), str_init("foobar"), -1},
		};
		int i;

		for (i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
			char *p = str_strcasestr(&tests[i].a, &tests[i].b);
			if (tests[i].ok_offset < 0)
				ok(!p, "test-str_strcasestr-%d", i);
			else
				ok(p == (tests[i].a.s + tests[i].ok_offset), "test-str_strcasestr-%d", i);
		}
	}

	/* _unescape_user() read-past-end regression: a '%' near the end of
	 * the input must not read the hex digits beyond it. Driving each
	 * input through the guard-page harness faults on any OOB read. */
	{
		str escaped[] = {
			str_init("%"),
			str_init("%4"),
			str_init("ab%"),
			str_init("ab%4"),
			str_init("%41%"),
			str_init("abc%41"),
			STR_NULL
			};
		int i;

		for (i = 0; escaped[i].s != NULL; i++)
			test_oob(&escaped[i], test_unescape_user_oob, NULL);
	}

	/* base64/word64/base32 decoders read-past-end regression: an input
	 * that ends inside a group must not have the rest of the group read
	 * from beyond len, nor decoded into more than calc_max_*_decode_len()
	 * bytes. The '!' (invalid in every alphabet) shifts the groups. */
	{
		struct decode_test dtests[] = {
			{"base64decode", base64decode, str_init("QUJD!REVGRw")},
			{"base64urldecode", base64urldecode, str_init("QUJD!REVGRw")},
			{"word64decode", word64decode, str_init("QUJD!REVGRw")},
			{"word32decode", _word32decode, str_init("IFBEG!RCFI5DS")},
		};
		unsigned char obuf[16];
		int i;

		for (i = 0; i < sizeof(dtests)/sizeof(dtests[0]); i++)
			test_oob(&dtests[i].in, test_decode_oob, &dtests[i]);

		ok(base64decode(obuf, (unsigned char *)"QUJD", 2) == 1,
			"test-base64decode-len-0");
		ok(base64urldecode(obuf, (unsigned char *)"QUJD", 3) == 2,
			"test-base64urldecode-len-0");
		ok(word64decode(obuf, (unsigned char *)"QUJD", 1) == 0,
			"test-word64decode-len-0");
		ok(word32decode(obuf, (unsigned char *)"IFBEGRCF", 7) == 4,
			"test-word32decode-len-0");
	}
}
