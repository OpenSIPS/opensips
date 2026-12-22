/*
 * Copyright (C) 2026 OpenSIPS Project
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

#include "../str.h"
#include "../pvar.h"
#include "../transformations.h"

#include "test_trans.h"

/* past TR_BUFFER_SIZE, the private size of the chaining buffers that
 * tr_eval_string() leaves its result in */
#define OVERLONG (128 * 1024)

static char tbuf[OVERLONG];

/* run one string transformation over a value of @len bytes that starts with
 * @head and is padded with 'A', the way the script engine would */
static int run_str_trans(int subtype, const char *head, int len)
{
	pv_value_t val;
	int hlen = strlen(head);

	memset(tbuf, 'A', sizeof tbuf);
	memcpy(tbuf, head, hlen < len ? hlen : len);

	memset(&val, 0, sizeof val);
	val.flags = PV_VAL_STR;
	val.rs.s = tbuf;
	val.rs.len = len;

	return tr_eval_string(NULL, NULL, subtype, &val);
}

#define DATE_HDR "Mon, 01 Jan 2024 00:00:00 GMT"

void test_trans(void)
{
	/* a Date value the transformation understands converts to a timestamp */
	ok(run_str_trans(TR_S_DATE2UNIX, DATE_HDR, sizeof DATE_HDR - 1) == 0,
		"tr-date2unix-1");

	/* the same value padded past the result buffer is refused instead of
	 * copied into it.  The padding sits behind a Date strptime() accepts, so
	 * nothing else turns the value back on its way to that buffer */
	ok(run_str_trans(TR_S_DATE2UNIX, DATE_HDR, OVERLONG) == -1,
		"tr-date2unix-2");

	/* a value carrying no PV reference evaluates to itself, so {s.eval}
	 * passes the whole of it to the result buffer */
	ok(run_str_trans(TR_S_EVAL, "abc", 3) == 0, "tr-eval-1");
	ok(run_str_trans(TR_S_EVAL, "abc", OVERLONG) == -1, "tr-eval-2");
}
