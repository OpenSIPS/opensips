/*
 * Copyright (C) 2026 OpenSIPS Solutions
 * Copyright (C) 2026 Norm Brandinger <n.brandinger@gmail.com>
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
 * the KV bucket a cachedb_url names.
 *
 * It is read from the URL text with the boundaries of the server list
 * (last '@' before '?', first '/' after the hosts), not from the core
 * parser's "database", which takes the tail of a userinfo holding a raw
 * '/' (nats://svc:pa/ss@h:4222/ -> "ss@h:4222/").  Every URL is followed
 * in its buffer by a longer path, so a read past url_len shows.
 */

#include <tap.h>
#include <string.h>
#include <stdio.h>

#include "../../../mem/mem.h"
#include "../cachedb_nats.h"
#include "../cachedb_nats_dbase.h"
#include "../cachedb_nats_url.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

void *cn_ut_new_connection(struct cachedb_id *id, const char *raw_url);

#define TAIL "/after_the_url?tls_domain=nats"

/* @want: the bucket, "" for none (kv_bucket applies), NULL for @want_rc */
static void expect(const char *url, const char *want, int want_rc)
{
	int n = (int)strlen(url), rc, bl = -1;
	char u[512];
	const char *b = NULL;

	memcpy(u, url, n);
	memcpy(u + n, TAIL, sizeof TAIL);
	rc = cdbn_url_bucket(u, n, &b, &bl);
	if (want)
		ok(rc == 0 && bl == (int)strlen(want) && !memcmp(b ? b : "", want, bl),
			"cdb_url_bucket: %s -> [%s] (rc=%d len=%d)", url, want, rc, bl);
	else
		ok(rc == want_rc, "cdb_url_bucket: %s -> rc %d (got %d)",
			url, want_rc, rc);
}

/* the bucket the module connects with for @url, and what it logged */
static const char *connect_bucket(const char *url, char *buf, int size,
		nats_cachedb_con **out)
{
	struct cachedb_id id;
	nats_cachedb_con *c;

	memset(&id, 0, sizeof id);
	/* the core percent-decodes initial_url ("pa%3Fx" -> "pa?x"): what it
	 * holds is not the URL and must not decide the bucket */
	id.initial_url = "nats:g://svc:pa?x@h:4222/";
	id.group_name = "g";
	/* what the core parser makes of a raw '/' in the userinfo: junk */
	id.database = "ss+w0rd@host:4222/";
	c = cn_ut_new_connection(&id, url);
	if (out)
		*out = c;
	if (!c)
		return NULL;
	snprintf(buf, size, "%s", c->bucket_name);
	return buf;
}

void cn_ut_cdb_url_bucket(void)
{
	char url[400], name[200], got[200];
	nats_cachedb_con *c;
	char *saved_bucket = kv_bucket;
	const char *log;

	diag("no path: kv_bucket applies:");
	expect("nats:g://h:4222", "", 0);
	expect("nats:g://h:4222/", "", 0);           /* trailing slash */
	expect("nats://h:4222/", "", 0);
	expect("nats:g://h:4222?tls_domain=nats", "", 0);
	expect("nats:g://h:4222/?tls_domain=nats", "", 0);

	diag("a path names the bucket:");
	expect("nats:g://h:4222/kv", "kv", 0);
	expect("nats:g://h:4222/My_bucket-2?tls_domain=nats", "My_bucket-2", 0);
	expect("nats:g://h1:4222,h2:4223,h3:4224/kv", "kv", 0);
	expect("nats:g://[::1]:4222,[fe80::1]:4223/kv?x=y", "kv", 0);
	expect("nats:g://[::1]:4222/", "", 0);

	diag("a '/' or '@' in the userinfo is not the path:");
	expect("nats:g://svc:pa/ss+w0rd@h:4222/", "", 0);
	expect("nats:g://svc:pa/ss+w0rd@h:4222", "", 0);
	expect("nats:g://svc:pa/ss+w0rd@h:4222/kv", "kv", 0);
	expect("nats:g://svc:pa/ss/w0rd@h1:4222,h2:4222/kv?tls_domain=nats",
		"kv", 0);
	expect("nats:g://s3cr/et-token@h:4222/", "", 0);   /* token only */
	expect("nats:g://s3cr/et-token@[::1]:4222/kv", "kv", 0);
	expect("nats:g://svc:p@ss/w@rd@h:4222/kv", "kv", 0);   /* '@' in it */
	expect("nats:g://svc:pa%2Fss@h:4222/kv", "kv", 0);     /* %2F form */
	expect("nats:g://svc:pa%2Fss@h:4222/", "", 0);
	expect("nats:g://u:p,w@h1:4222,h2:4222/kv", "kv", 0);

	diag("escapes in the userinfo are not decoded before the split:");
	expect("nats:g://svc:pa%3Fx@h:4222/kvpath", "kvpath", 0);
	expect("nats:g://svc:pa%3Fx@h:4222/", "", 0);
	expect("nats:g://svc:pa%3Fx@h:4222", "", 0);
	expect("nats:g://svc:pa%23x@h:4222/kvpath", "kvpath", 0);
	expect("nats:g://svc:pa%23x@h:4222/", "", 0);
	expect("nats:g://svc:pa%40x@h:4222/kvpath", "kvpath", 0);
	expect("nats:g://svc:pa%40x@h:4222/", "", 0);
	expect("nats:g://svc:pa%3Fx@h:4222/kv?tls_domain=nats", "kv", 0);

	diag("invalid names are refused:");
	expect("nats:g://h:4222/a.b", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222/a/b", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222/kv/", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222/a%20b", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222/%2F", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222/a b", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222/a>", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222/a*", NULL, CDBN_URL_BUCKET);
	expect("nats:g://h:4222//", NULL, CDBN_URL_BUCKET);
	expect("nats:g://svc:pa/ss@h:4222/a.b", NULL, CDBN_URL_BUCKET);

	diag("127 bytes yes, 128 no:");
	memset(name, 'b', 127);
	name[127] = '\0';
	snprintf(url, sizeof url, "nats:g://h:4222/%s", name);
	expect(url, name, 0);
	name[127] = 'b';
	name[128] = '\0';
	snprintf(url, sizeof url, "nats:g://h:4222/%s", name);
	expect(url, NULL, CDBN_URL_BUCKET);

	diag("unusable URLs:");
	expect("", NULL, CDBN_URL_BAD);
	expect("nats:g:/h:4222/kv", NULL, CDBN_URL_BAD);
	expect("nats:g://", NULL, CDBN_URL_BAD);
	expect("nats:g:///kv", NULL, CDBN_URL_BAD);
	expect("nats:g://@h:4222/kv", NULL, CDBN_URL_BAD);

	diag("url_len is honoured:");
	{
		const char *b = NULL;
		int bl = -1;
		ok(cdbn_url_bucket("nats:g://h:4222/kvx", 18, &b, &bl) == 0 &&
			bl == 2 && !memcmp(b, "kv", 2),
			"cdb_url_bucket: the name ends at url_len");
	}

	diag("the connection:");
	cn_ut_fake_begin();
	kv_bucket = "defbkt";

	ok(connect_bucket("nats:g://svc:pa/ss+w0rd@h:4222/", got, sizeof got, &c)
		&& !strcmp(got, "defbkt"),
		"raw '/' in the password, no path: kv_bucket, not the core's database");
	if (c) pkg_free(c);
	ok(connect_bucket("nats:g://svc:pa/ss+w0rd@h:4222", got, sizeof got, &c)
		&& !strcmp(got, "defbkt"), "raw '/' in the password, no slash: kv_bucket");
	if (c) pkg_free(c);
	ok(connect_bucket("nats:g://s3cr/et@h:4222/kv_2", got, sizeof got, &c)
		&& !strcmp(got, "kv_2"), "raw '/' in a token and a path: the path");
	if (c) pkg_free(c);
	ok(connect_bucket("nats:g://h:4222/", got, sizeof got, &c)
		&& !strcmp(got, "defbkt") && c->bucket_name == kv_bucket,
		"no path: the kv_bucket parameter itself");
	if (c) pkg_free(c);

	{
		static const char *esc[] = { "%3F", "%23", "%40" };
		int i;

		for (i = 0; i < 3; i++) {
			snprintf(url, sizeof url, "nats:g://svc:pa%sx@h:4222/kvpath", esc[i]);
			ok(connect_bucket(url, got, sizeof got, &c) &&
				!strcmp(got, "kvpath"), "%s in the password, a path: that bucket",
				esc[i]);
			if (c) pkg_free(c);
			snprintf(url, sizeof url, "nats:g://svc:pa%sx@h:4222/", esc[i]);
			ok(connect_bucket(url, got, sizeof got, &c) &&
				!strcmp(got, "defbkt"), "%s in the password, no path: kv_bucket",
				esc[i]);
			if (c) pkg_free(c);
		}
	}

	cn_ut_fake_log_clear();
	ok(connect_bucket("nats:g://svc:pa/ss+w0rd@h:4222/kv", got, sizeof got, &c)
		&& !strcmp(got, "kv"), "a path: that bucket");
	if (c) pkg_free(c);
	log = cn_ut_fake_log();
	ok(strstr(log, "group 'g'") && strstr(log, "KV bucket 'kv'"),
		"the group and bucket are logged");
	ok(!strstr(log, "ss+w0rd") && !strstr(log, "svc"),
		"... without the userinfo");

	cn_ut_fake_log_clear();
	c = (void *)1;
	ok(connect_bucket("nats:g://svc:pa/ss+w0rd@h:4222/bad.name", got,
			sizeof got, &c) == NULL && c == NULL,
		"an invalid bucket: no connection");
	log = cn_ut_fake_log();
	ok(*log && !strstr(log, "ss+w0rd") && !strstr(log, "svc") &&
		!strstr(log, "bad.name") && !strstr(log, "h:4222"),
		"... and an error that echoes no part of the URL");

	kv_bucket = saved_bucket;
	cn_ut_fake_end();
}
