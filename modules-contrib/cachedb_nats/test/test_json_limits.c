/*
 * Copyright (C) 2026 OpenSIPS Solutions
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 *
 * The read-path guard's limits (json_parse_guard, before cJSON) are the
 * json_max_depth / json_max_bytes modparams: defaults 64 and 1 MiB, the
 * setters refuse what cannot work as the config is read (so "opensips
 * -C" reports it), the guard applies whatever is set, the depth ceiling
 * parses, and the README documents both with their real defaults.
 */

#include <tap.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../sr_module.h"
#include "../../../cachedb/cachedb_dict.h"
#include "../cachedb_nats_json_internal.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

#define CHECK(cond, ...) ok((cond), "json_limits: " __VA_ARGS__)
#define GUARD_LOG "failed depth/size/NUL guard"

/* {"a":{"a":...{}...}} -- @n objects deep */
static char *nested(int n)
{
	char *b = malloc((size_t)n * 6 + 1);
	int i, w = 0;

	if (!b)
		return NULL;
	for (i = 0; i < n - 1; i++) {
		memcpy(b + w, "{\"a\":", 5);
		w += 5;
	}
	b[w++] = '{';
	for (i = 0; i < n; i++)
		b[w++] = '}';
	b[w] = '\0';
	return b;
}

/* 0 parsed, -1 refused; *guarded: the guard (not the parser) refused */
static int parse(const char *data, int len, int *guarded)
{
	cdb_dict_t d;
	int rc;

	cn_ut_fake_log_clear();
	INIT_LIST_HEAD(&d);
	rc = cdbn_safe_json_to_dict(data, len, &d);
	if (rc == 0)
		cdb_free_entries(&d, NULL);
	*guarded = strstr(cn_ut_fake_log(), GUARD_LOG) != NULL;
	return rc;
}

static int parse_nested(int n, int *guarded)
{
	char *doc = nested(n);
	int rc;

	if (!doc)
		return -2;
	rc = parse(doc, (int)strlen(doc), guarded);
	free(doc);
	return rc;
}

static void defaults(void)
{
	CHECK(cdbn_json_max_depth == 64 && cdbn_json_max_bytes == 1024 * 1024,
		"default limits: depth 64, 1 MiB (%d, %d)",
		cdbn_json_max_depth, cdbn_json_max_bytes);
	CHECK(cdbn_json_check_limits() == 0, "the default limits are valid");
}

static void applied(void)
{
	int depth = cdbn_json_max_depth, bytes = cdbn_json_max_bytes, g;
	/* exactly 20 bytes, then 21 */
	static const char b20[] = "{\"a\":\"x\",\"b\":\"1234\"}";
	static const char b21[] = "{\"a\":\"x\",\"b\":\"12345\"}";

	cdbn_json_max_depth = 3;
	CHECK(parse_nested(3, &g) == 0, "json_max_depth 3: 3 levels parse");
	CHECK(parse_nested(4, &g) == -1 && g,
		"json_max_depth 3: 4 levels are refused by the guard");
	cdbn_json_max_depth = depth;
	CHECK(parse_nested(4, &g) == 0, "back at the default, 4 levels parse");

	CHECK(sizeof b20 - 1 == 20 && sizeof b21 - 1 == 21, "probe sizes");
	cdbn_json_max_bytes = 20;
	CHECK(parse(b20, 20, &g) == 0, "json_max_bytes 20: 20 bytes parse");
	CHECK(parse(b21, 21, &g) == -1 && g,
		"json_max_bytes 20: 21 bytes are refused by the guard");
	cdbn_json_max_bytes = bytes;
	CHECK(parse(b21, 21, &g) == 0, "back at the default, 21 bytes parse");

	/* the ceiling is safe: a document that deep parses */
	cdbn_json_max_depth = CDBN_JSON_DEPTH_CEILING;
	CHECK(parse_nested(CDBN_JSON_DEPTH_CEILING, &g) == 0,
		"json_max_depth %d: a document that deep parses",
		CDBN_JSON_DEPTH_CEILING);
	CHECK(parse_nested(CDBN_JSON_DEPTH_CEILING + 1, &g) == -1 && g,
		"... and one level more is refused by the guard");
	cdbn_json_max_depth = depth;
}

static void setters(void)
{
	static const struct { int v; int ok; } dc[] = {
		{ 0, 0 }, { -3, 0 }, { 1025, 0 }, { INT_MIN, 0 }, { INT_MAX, 0 },
		{ 1, 1 }, { 16, 1 }, { 1024, 1 },
	};
	static const struct { int v; int ok; } bc[] = {
		{ 0, 0 }, { 1, 0 }, { -1, 0 }, { INT_MIN, 0 },
		{ 2, 1 }, { 4096, 1 }, { INT_MAX, 1 },
	};
	int depth = cdbn_json_max_depth, bytes = cdbn_json_max_bytes;
	unsigned i;
	int prev, rc;

	for (i = 0; i < sizeof dc / sizeof dc[0]; i++) {
		prev = cdbn_json_max_depth;
		rc = cdbn_json_set_max_depth(INT_PARAM, (void *)(long)dc[i].v);
		CHECK(dc[i].ok ? (rc == 0 && cdbn_json_max_depth == dc[i].v)
				: (rc < 0 && cdbn_json_max_depth == prev),
			"modparam json_max_depth %d is %s", dc[i].v,
			dc[i].ok ? "set" : "refused, the value kept");
	}
	for (i = 0; i < sizeof bc / sizeof bc[0]; i++) {
		prev = cdbn_json_max_bytes;
		rc = cdbn_json_set_max_bytes(INT_PARAM, (void *)(long)bc[i].v);
		CHECK(bc[i].ok ? (rc == 0 && cdbn_json_max_bytes == bc[i].v)
				: (rc < 0 && cdbn_json_max_bytes == prev),
			"modparam json_max_bytes %d is %s", bc[i].v,
			bc[i].ok ? "set" : "refused, the value kept");
	}

	/* mod_init's check, on values that bypassed the setters */
	cdbn_json_max_depth = 0;
	CHECK(cdbn_json_check_limits() < 0, "mod_init refuses json_max_depth 0");
	cdbn_json_max_depth = depth;
	cdbn_json_max_bytes = 1;
	CHECK(cdbn_json_check_limits() < 0, "mod_init refuses json_max_bytes 1");
	cdbn_json_max_depth = depth;
	cdbn_json_max_bytes = bytes;
}

/* a usrloc row may be written up to max_value_size bytes: a smaller
 * json_max_bytes would refuse it on every read, so startup warns */
static void vs_max_value_size(void)
{
	int bytes = cdbn_json_max_bytes;

	cn_ut_fake_log_clear();
	CHECK(cdbn_json_check_row_size(1048576) == 0
			&& !strstr(cn_ut_fake_log(), "json_max_bytes"),
		"defaults: json_max_bytes covers max_value_size, no warning");
	cdbn_json_max_bytes = 65536;
	cn_ut_fake_log_clear();
	CHECK(cdbn_json_check_row_size(1048576) == 1
			&& strstr(cn_ut_fake_log(), "json_max_bytes"),
		"json_max_bytes 65536 < max_value_size 1048576: warned");
	cn_ut_fake_log_clear();
	CHECK(cdbn_json_check_row_size(65536) == 0,
		"json_max_bytes equal to max_value_size: no warning");
	CHECK(cdbn_json_check_row_size(0) == 0
			&& cdbn_json_check_row_size(-1) == 0,
		"max_value_size <= 0 (no write cap): no warning");
	cdbn_json_max_bytes = bytes;
}

/* "#### <name> (integer)" with "*Default value is "N"" in that section */
static void readme(void)
{
	static const struct { const char *name; const int *var; } p[] = {
		{ "json_max_depth", &cdbn_json_max_depth },
		{ "json_max_bytes", &cdbn_json_max_bytes },
	};
	static char doc[256 * 1024];
	FILE *f;
	size_t n;
	unsigned i;

	f = fopen("modules-contrib/cachedb_nats/README.md", "r");
	CHECK(f != NULL, "README.md readable from the source tree");
	if (!f)
		return;
	n = fread(doc, 1, sizeof doc - 1, f);
	fclose(f);
	doc[n] = '\0';
	CHECK(n > 0 && n < sizeof doc - 1, "README.md read whole (%zu bytes)", n);

	for (i = 0; i < sizeof p / sizeof p[0]; i++) {
		char head[128], want[64];
		const char *h, *d, *next;

		snprintf(head, sizeof head, "\n#### %s (integer)\n", p[i].name);
		h = strstr(doc, head);
		CHECK(h != NULL, "README documents %s", p[i].name);
		if (!h)
			continue;
		next = strstr(h + strlen(head), "\n#### ");
		snprintf(want, sizeof want, "*Default value is \"%d\"", *p[i].var);
		d = strstr(h, want);
		CHECK(d != NULL && (!next || d < next),
			"README gives %s's default as %d", p[i].name, *p[i].var);
	}
}

void cn_ut_json_limits(void)
{
	cn_ut_fake_begin();
	defaults();
	applied();
	setters();
	vs_max_value_size();
	cn_ut_fake_end();
	readme();
}
