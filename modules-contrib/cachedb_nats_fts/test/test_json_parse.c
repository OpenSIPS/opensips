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
 * Documents are parsed with the core's cJSON (lib/cJSON.h), so this
 * module needs nothing of cachedb_nats's JSON code (GitHub #4501:
 * cachedb_nats was opened RTLD_GLOBAL only to share it, and that put its
 * "exports" in place of rtpengine's).  Through nats_json_index_add() and
 * the query, on a private index: every top-level string field is indexed
 * with its value decoded; any other value is skipped; a document that is
 * malformed, too deep, too large or carries a NUL is refused whole and
 * leaves the index as it was.
 */

#include <tap.h>
#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../sr_module.h"
#include "../../../cachedb/cachedb_types.h"
#include "../fts_index.h"
#include "../fts_intern.h"

#include "fts_ut.h"

#define CHECK(cond, ...) ok((cond), "json_parse: " __VA_ARGS__)

/* number of documents the query field=value matches; -1 on error */
static int matches(const char *field, int flen, const char *value, int vlen)
{
	cdb_filter_t f;
	char **out = NULL;
	int n = -1;

	memset(&f, 0, sizeof f);
	f.key.name.s = (char *)field;
	f.key.name.len = flen;
	f.op = CDB_OP_EQ;
	f.val.is_str = 1;
	f.val.s.s = (char *)value;
	f.val.s.len = vlen;
	if (fts_query_match_keys(&f, &out, &n) < 0)
		return -1;
	fts_release_keyset(out, n);
	return n;
}

#define M(field, value) matches(field, (int)strlen(field), \
		value, (int)strlen(value))

static int add(const char *key, const char *doc, int len)
{
	return nats_json_index_add(key, (int)strlen(key), doc, len);
}

#define ADD(key, doc) add(key, doc, (int)sizeof(doc) - 1)

static void indexed(void)
{
	/* the buffer is not NUL-terminated past json_len: "zz" follows */
	static const char unterminated[] = "{\"t\":\"u\"}zz";

	CHECK(ADD("p.plain", " \n{ \"f\" : \"x\", \"n\": 12, \"b\": true, "
			"\"z\": null, \"a\": [\"x\"], \"o\": {\"inner\": \"y\"} }\t") == 0,
		"a plain document is indexed");
	CHECK(M("f", "x") == 1, "its top-level string field is found");
	CHECK(M("n", "12") == 0 && M("b", "true") == 0 && M("z", "null") == 0,
		"number, bool and null values are not indexed");
	CHECK(M("a", "x") == 0, "an array value is not indexed");
	CHECK(M("o", "{\"inner\": \"y\"}") == 0 && M("inner", "y") == 0,
		"a nested object is not indexed, nor its own fields");

	CHECK(ADD("p.esc", "{\"q\":\"a\\\"b\",\"bs\":\"c:\\\\dir\","
			"\"nl\":\"l1\\nl2\",\"sl\":\"a\\/b\"}") == 0,
		"a document with escaped values is indexed");
	CHECK(M("q", "a\"b") == 1, "an escaped quote is decoded");
	CHECK(M("q", "a\\\"b") == 0, "... and the raw escape is not indexed");
	CHECK(M("bs", "c:\\dir") == 1, "an escaped backslash is decoded");
	CHECK(M("nl", "l1\nl2") == 1, "an escaped newline is decoded");
	CHECK(M("sl", "a/b") == 1, "an escaped slash is decoded");

	CHECK(ADD("p.uni", "{\"u\":\"caf\\u00e9\",\"k\\\"ey\":\"v\"}") == 0,
		"a document with a \\u escape and an escaped field name is indexed");
	CHECK(M("u", "caf\xc3\xa9") == 1, "a \\u escape is decoded to UTF-8");
	CHECK(M("k\"ey", "v") == 1, "an escaped field name is decoded");

	CHECK(ADD("p.special", "{\"uri\":\"sip:alice@example.com;tag=a:b=c\","
			"\"e\":\"\",\"sp\":\"  two  words \"}") == 0,
		"a document with ':', '=', ';', empty and spaced values is indexed");
	CHECK(M("uri", "sip:alice@example.com;tag=a:b=c") == 1,
		"a value with ':' '=' ';' '@' is found whole");
	CHECK(M("sp", "  two  words ") == 1, "inner and edge spaces are kept");

	CHECK(add("p.unterm", unterminated, (int)sizeof unterminated - 3) == 0,
		"a document is parsed up to json_len, not up to a NUL");
	CHECK(M("t", "u") == 1, "... and indexed");

	CHECK(ADD("p.empty", "{}") == 0, "an empty object is a valid document");
}

/* nats_json_index_add() refuses @doc[0..len) and the index is unchanged */
static void refused(const char *what, const char *doc, int len)
{
	int before;

	/* independent cases: drop what an earlier case may have let in */
	nats_json_index_remove("r.doc", 5);
	before = nats_json_index_count();
	CHECK(add("r.doc", doc, len) == -1, "refused: %s", what);
	CHECK(nats_json_index_count() == before && M("r", "x") == 0,
		"... and nothing of it is indexed");
}

#define REFUSED(what, doc) refused(what, doc, (int)sizeof(doc) - 1)

static void rejected(void)
{
	static const char raw_nul[] = "{\"r\":\"x\",\"n\":\"a\0b\"}";
	char deep[300], *p;
	char *big;
	int i;

	REFUSED("a \\u0000 escape (would truncate the value)",
		"{\"r\":\"x\",\"n\":\"a\\u0000b\"}");
	refused("a raw NUL byte", raw_nul, (int)sizeof raw_nul - 1);
	REFUSED("a missing value", "{\"r\":\"x\",\"a\":");
	REFUSED("a missing colon", "{\"r\":\"x\",\"a\" \"b\"}");
	REFUSED("an unterminated string", "{\"r\":\"x\",\"a\":\"b}");
	REFUSED("an unterminated object", "{\"r\":\"x\"");
	REFUSED("a bad escape", "{\"r\":\"x\",\"a\":\"\\q\"}");
	REFUSED("text after the object", "{\"r\":\"x\"} trailing");
	REFUSED("a second object", "{\"r\":\"x\"}{\"r\":\"x\"}");
	REFUSED("a top-level array", "[{\"r\":\"x\"}]");
	REFUSED("a top-level string", "\"r\"");
	REFUSED("only whitespace", " \t\n");
	refused("an empty buffer", "", 0);
	CHECK(nats_json_index_add("r.doc", 5, NULL, 4) == -1,
		"refused: a NULL buffer");

	/* nesting: 64 levels pass, 65 are refused before cJSON recurses */
	p = deep;
	p += sprintf(p, "{\"r\":\"y\",\"d\":");
	for (i = 0; i < 63; i++)
		*p++ = '[';
	for (i = 0; i < 63; i++)
		*p++ = ']';
	*p++ = '}';
	CHECK(add("r.deep64", deep, (int)(p - deep)) == 0 && M("r", "y") == 1,
		"64 levels of nesting are indexed");

	p = deep;
	p += sprintf(p, "{\"r\":\"x\",\"d\":");
	for (i = 0; i < 64; i++)
		*p++ = '[';
	for (i = 0; i < 64; i++)
		*p++ = ']';
	*p++ = '}';
	refused("65 levels of nesting", deep, (int)(p - deep));

	/* brackets inside strings do not count as nesting */
	p = deep;
	p += sprintf(p, "{\"r\":\"z\",\"s\":\"");
	for (i = 0; i < 100; i++)
		*p++ = '[';
	p += sprintf(p, "\"}");
	CHECK(add("r.strbr", deep, (int)(p - deep)) == 0 && M("r", "z") == 1,
		"brackets inside a string are not nesting");

	/* larger than NATS's default max_payload (1 MiB) */
	big = malloc((1 << 20) + 32);
	if (big) {
		p = big;
		p += sprintf(p, "{\"r\":\"x\",\"v\":\"");
		memset(p, 'a', (1 << 20));
		p += (1 << 20);
		p += sprintf(p, "\"}");
		refused("a document over 1 MiB", big, (int)(p - big));
		free(big);
	}
}

static struct { const char *doc; int len; } ceil_ctx;

static void *ceil_thread(void *arg)
{
	*(int *)arg = add("l.ceil", ceil_ctx.doc, ceil_ctx.len);
	return NULL;
}

/* json_max_depth / json_max_bytes: the guard's limits are the modparams */
static void limits(void)
{
	int depth = fts_json_max_depth, bytes = fts_json_max_bytes;
	/* 3 levels: {"r":"l","d":[[]]} ; 4 levels: {"r":"l","d":[[[]]]} */
	static const char d3[] = "{\"r\":\"l\",\"d\":[[]]}";
	static const char d4[] = "{\"r\":\"l\",\"d\":[[[]]]}";
	/* exactly 20 bytes, then 21 */
	static const char b20[] = "{\"r\":\"m\",\"x\":\"1234\"}";
	static const char b21[] = "{\"r\":\"m\",\"x\":\"12345\"}";

	CHECK(depth == 64 && bytes == 1024 * 1024,
		"default limits: depth 64, 1 MiB (%d, %d)", depth, bytes);
	CHECK(fts_json_check_limits() == 0, "the default limits are valid");

	fts_json_max_depth = 3;
	CHECK(ADD("l.d3", d3) == 0 && M("r", "l") == 1,
		"json_max_depth 3: 3 levels are indexed");
	nats_json_index_remove("l.d3", 4);
	CHECK(ADD("l.d4", d4) == -1 && M("r", "l") == 0,
		"json_max_depth 3: 4 levels are refused");
	fts_json_max_depth = depth;
	CHECK(ADD("l.d4", d4) == 0, "back at the default, 4 levels pass");
	nats_json_index_remove("l.d4", 4);

	CHECK(sizeof b20 - 1 == 20 && sizeof b21 - 1 == 21, "probe sizes");
	fts_json_max_bytes = 20;
	CHECK(ADD("l.b20", b20) == 0 && M("r", "m") == 1,
		"json_max_bytes 20: a 20-byte document is indexed");
	nats_json_index_remove("l.b20", 5);
	CHECK(ADD("l.b21", b21) == -1 && M("r", "m") == 0,
		"json_max_bytes 20: a 21-byte document is refused");
	fts_json_max_bytes = bytes;
	CHECK(ADD("l.b21", b21) == 0, "back at the default, 21 bytes pass");
	nats_json_index_remove("l.b21", 5);

	/* the ceiling is safe: a document exactly 1024 deep parses, on this
	 * process's stack and on a thread's */
	{
		static char ceil_doc[16 + 2 * FTS_JSON_DEPTH_CEILING];
		pthread_t th;
		int i, n = 0, rc = -1;

		n += sprintf(ceil_doc, "{\"r\":\"c\",\"d\":");
		for (i = 1; i < FTS_JSON_DEPTH_CEILING; i++)
			ceil_doc[n++] = '[';
		for (i = 1; i < FTS_JSON_DEPTH_CEILING; i++)
			ceil_doc[n++] = ']';
		ceil_doc[n++] = '}';
		ceil_ctx.doc = ceil_doc;
		ceil_ctx.len = n;

		fts_json_max_depth = FTS_JSON_DEPTH_CEILING;
		CHECK(add("l.ceil", ceil_doc, n) == 0 && M("r", "c") == 1,
			"json_max_depth %d: a document that deep is indexed",
			FTS_JSON_DEPTH_CEILING);
		nats_json_index_remove("l.ceil", 6);
		if (pthread_create(&th, NULL, ceil_thread, &rc) == 0)
			pthread_join(th, NULL);
		CHECK(rc == 0 && M("r", "c") == 1,
			"... and from a thread");
		nats_json_index_remove("l.ceil", 6);
		fts_json_max_depth = depth;
	}

	/* mod_init refuses what cannot work: a depth below the top-level
	 * object, a size below "{}", a depth deep enough to exhaust the
	 * stack in cJSON's recursion */
	{
		static const struct { int depth, bytes, valid; const char *what; }
		cases[] = {
			{ 0,    1024, 0, "json_max_depth 0" },
			{ -1,   1024, 0, "a negative json_max_depth" },
			{ 1,    1024, 1, "json_max_depth 1 (the top-level object)" },
			{ 1024, 1024, 1, "json_max_depth 1024 (the ceiling)" },
			{ 1025, 1024, 0, "json_max_depth 1025 (over the ceiling)" },
			{ 64,   0,    0, "json_max_bytes 0" },
			{ 64,   -5,   0, "a negative json_max_bytes" },
			{ 64,   1,    0, "json_max_bytes 1 (smaller than \"{}\")" },
			{ 64,   2,    1, "json_max_bytes 2" },
			{ 64, INT_MAX, 1, "json_max_bytes INT_MAX" },
		};
		unsigned i;

		for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
			fts_json_max_depth = cases[i].depth;
			fts_json_max_bytes = cases[i].bytes;
			CHECK((fts_json_check_limits() == 0) == cases[i].valid,
				"%s is %s", cases[i].what,
				cases[i].valid ? "accepted" : "refused at startup");
		}
		fts_json_max_depth = depth;
		fts_json_max_bytes = bytes;
	}

	/* the modparam setters refuse a bad value as the config is read
	 * (so "opensips -C" reports it), keeping the previous value */
	{
		static const struct { int depth; int ok; } dc[] = {
			{ 0, 0 }, { -3, 0 }, { 1025, 0 }, { INT_MIN, 0 },
			{ 1, 1 }, { 16, 1 }, { 1024, 1 },
		};
		static const struct { int bytes; int ok; } bc[] = {
			{ 0, 0 }, { 1, 0 }, { -1, 0 }, { INT_MIN, 0 },
			{ 2, 1 }, { 4096, 1 }, { INT_MAX, 1 },
		};
		unsigned i;
		int prev, rc;

		for (i = 0; i < sizeof dc / sizeof dc[0]; i++) {
			prev = fts_json_max_depth;
			rc = fts_json_set_max_depth(INT_PARAM, (void *)(long)dc[i].depth);
			CHECK(dc[i].ok ? (rc == 0 && fts_json_max_depth == dc[i].depth)
					: (rc < 0 && fts_json_max_depth == prev),
				"modparam json_max_depth %d is %s", dc[i].depth,
				dc[i].ok ? "set" : "refused, the value kept");
		}
		for (i = 0; i < sizeof bc / sizeof bc[0]; i++) {
			prev = fts_json_max_bytes;
			rc = fts_json_set_max_bytes(INT_PARAM, (void *)(long)bc[i].bytes);
			CHECK(bc[i].ok ? (rc == 0 && fts_json_max_bytes == bc[i].bytes)
					: (rc < 0 && fts_json_max_bytes == prev),
				"modparam json_max_bytes %d is %s", bc[i].bytes,
				bc[i].ok ? "set" : "refused, the value kept");
		}
		fts_json_max_depth = depth;
		fts_json_max_bytes = bytes;
	}
}

/* The index is used from threads (its lists use malloc, its locks are
 * shards): parsing must not touch the process's pkg memory.  Each thread
 * adds and removes its own documents, over 1 KiB (the heap copy) and
 * with escapes (the decoding), while the others do the same. */
#define THREADS 4
#define PER_THREAD 100

static int thread_failures;

static void *churn(void *arg)
{
	long t = (long)arg;
	char key[32], doc[2048], *p;
	int i, bad = 0;

	for (i = 0; i < PER_THREAD; i++) {
		snprintf(key, sizeof key, "th.%ld.%d", t, i);
		p = doc;
		p += sprintf(p, "{\"th\":\"t%ld \\\"q\\\"\",\"pad\":\"", t);
		memset(p, 'p', 1500);
		p += 1500;
		p += sprintf(p, "\"}");
		if (add(key, doc, (int)(p - doc)) != 0)
			bad++;
		if (nats_json_index_remove_by_revmap(key, (int)strlen(key)) != 0)
			bad++;
	}
	__atomic_add_fetch(&thread_failures, bad, __ATOMIC_RELAXED);
	return NULL;
}

static void threads(void)
{
	pthread_t th[THREADS];
	int i, n = 0, before = nats_json_index_count();
	char doc[2048], *p;

	for (i = 0; i < THREADS; i++)
		if (pthread_create(&th[i], NULL, churn, (void *)(long)i) == 0)
			n++;
	for (i = 0; i < n; i++)
		pthread_join(th[i], NULL);
	CHECK(n == THREADS && thread_failures == 0,
		"%d threads index and remove documents over 1 KiB (%d failures)",
		THREADS, thread_failures);
	CHECK(nats_json_index_count() == before && M("th", "t0 \"q\"") == 0,
		"... and leave the index as it was");

	/* the same document from this thread: decoded and found */
	p = doc;
	p += sprintf(p, "{\"th\":\"t9 \\\"q\\\"\",\"pad\":\"");
	memset(p, 'p', 1500);
	p += 1500;
	p += sprintf(p, "\"}");
	CHECK(add("th.main", doc, (int)(p - doc)) == 0
			&& M("th", "t9 \"q\"") == 1,
		"a document over 1 KiB is indexed with its value decoded");
}

static const struct sr_module *module(const char *name)
{
	const struct sr_module *m;

	for (m = modules; m; m = m->next)
		if (m->exports && m->exports->name
				&& !strcmp(m->exports->name, name))
			return m;
	return NULL;
}

/* this module takes nothing from cachedb_nats's JSON code, and nothing of
 * cachedb_nats resolves in the global scope */
static void scope(void)
{
	const struct sr_module *cdb = module("cachedb_nats");
	const struct sr_module *fts = module("cachedb_nats_fts");
	/* the main program's handle searches the global scope only */
	void *main_h = dlopen(NULL, RTLD_NOW);

	CHECK(find_export("cdbn_json_bind", 0) == NULL,
		"no cdbn_json_bind command: the walkers are not shared");
	CHECK(cdb && fts && main_h, "cachedb_nats and cachedb_nats_fts loaded");
	if (!cdb || !fts || !main_h)
		return;
	CHECK(dlsym(main_h, "exports") != (void *)cdb->exports,
		"the global-scope exports is not cachedb_nats's");
	CHECK(dlsym(main_h, "cdbn_skip_ws") == NULL,
		"cdbn_skip_ws does not resolve in the global scope");
	/* the module's own scope: itself and its dependencies (the handle
	 * form is POSIX; RTLD_DEFAULT is a GNU extension) */
	CHECK(dlsym(fts->handle, "cdbn_skip_ws") == NULL,
		"nor in cachedb_nats_fts.so and its dependencies");
	dlclose(main_h);
}

/* The README documents every exported parameter with its real default:
 * a "#### <name> (integer)" section whose "*Default value is "N"" line
 * holds the value the module starts with (the test config sets none). */
static void readme_params(void)
{
	const struct sr_module *fts = module("cachedb_nats_fts");
	const param_export_t *pe;
	FILE *f;
	static char doc[64 * 1024];
	size_t n;

	f = fopen("modules-contrib/cachedb_nats_fts/README.md", "r");
	CHECK(f != NULL, "README.md readable from the source tree");
	if (!f || !fts)
		return;
	n = fread(doc, 1, sizeof doc - 1, f);
	fclose(f);
	doc[n] = '\0';
	CHECK(n > 0 && n < sizeof doc - 1, "README.md read whole (%zu bytes)", n);

	for (pe = fts->exports->params; pe && pe->name; pe++) {
		char head[128], want[64];
		const char *h, *d, *next;
		const int *var = pe->param_pointer;

		/* a setter-backed parameter: its variable */
		if (pe->type & USE_FUNC_PARAM)
			var = !strcmp(pe->name, "json_max_depth") ? &fts_json_max_depth
				: !strcmp(pe->name, "json_max_bytes") ? &fts_json_max_bytes
				: NULL;
		CHECK(var != NULL, "%s: its value can be read", pe->name);
		if (!var)
			continue;

		snprintf(head, sizeof head, "\n#### %s (integer)\n", pe->name);
		h = strstr(doc, head);
		CHECK(h != NULL, "README documents %s", pe->name);
		if (!h)
			continue;
		/* the default must be stated inside this section */
		next = strstr(h + strlen(head), "\n#### ");
		snprintf(want, sizeof want, "*Default value is \"%d\"", *var);
		d = strstr(h, want);
		CHECK(d != NULL && (!next || d < next),
			"README gives %s's default as %d", pe->name, *var);
	}
}

void fts_ut_json_parse(void)
{
	nats_search_idx *live_idx = NULL;
	void *live_rev = NULL;
	void *live_intern;
	int okay;

	fts_ut_index_swap(&live_idx, &live_rev);
	live_intern = fts_ut_intern_swap(NULL);
	okay = nats_intern_init(64) == 0 && nats_json_index_init() == 0;
	CHECK(okay, "a private index");
	if (okay) {
		indexed();
		rejected();
		limits();
		threads();
	}
	nats_json_index_destroy();
	nats_intern_destroy();
	fts_ut_index_swap(&live_idx, &live_rev);
	fts_ut_intern_swap(live_intern);

	scope();
	readme_params();
}
