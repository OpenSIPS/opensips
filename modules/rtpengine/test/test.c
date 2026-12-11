/*
 * Copyright (C) 2025 OpenSIPS Solutions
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include <tap.h>
#include <string.h>

#include "../bencode.h"

/* a byte string whose declared length does not fit in the remaining input
 * must be refused, including when the length is large enough to wrap around
 * when added to the cursor */
static void test_bencode_str_len(void)
{
	static const char *refused[] = {
		/* plain overrun: 5 bytes announced, 3 left */
		"5:abc",
		/* ULONG_MAX */
		"18446744073709551615:x",
		/* 2^64 - 0xfffff000, so the low 32 bits of the length are 0x1000 */
		"18446744069414588416:x",
		/* the same length inside a reply, as the proxy would send it */
		"d6:result2:ok3:sdp18446744069414588416:v=0e",
	};
	bencode_buffer_t buf;
	bencode_item_t *it;
	str val;
	unsigned int i;
	int t = 1;

	for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
		ok(bencode_buffer_init(&buf) == 0, "test-bencode-str-len-%d", t++);
		ok(bencode_decode(&buf, refused[i],
				(int)strlen(refused[i])) == NULL,
				"test-bencode-str-len-%d", t++);
		bencode_buffer_free(&buf);
	}

	/* a string that does fit still decodes, with its full value */
	ok(bencode_buffer_init(&buf) == 0, "test-bencode-str-len-%d", t++);
	it = bencode_decode(&buf, "3:abc", 5);
	ok(it != NULL && bencode_get_str(it, &val) != NULL && val.len == 3 &&
			memcmp(val.s, "abc", 3) == 0, "test-bencode-str-len-%d", t++);
	bencode_buffer_free(&buf);
}

void mod_tests(void)
{
	test_bencode_str_len();
}
