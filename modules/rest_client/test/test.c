/*
 * rest_client module unit tests
 *
 * Copyright (C) 2026 OpenSIPS Project
 *
 * This file is part of opensips, a free SIP server.
 * See the project's COPYING file for licensing details.
 */

#include <tap.h>
#include <string.h>
#include <curl/curl.h>

#include "../../../str.h"
#include "../../../ut.h"
#include "../rest_cache.h"

#define TTL_MAX 0x7fffffffL

/* the headers of one response, the lines ending as libcurl gives them */
static void feed(struct rest_cache_hdrs *h, const char *hdrs)
{
	const char *nl;

	memset(h, 0, sizeof *h);
	for (; *hdrs; hdrs = nl + 1) {
		nl = strchr(hdrs, '\n');
		rest_cache_hdr(h, hdrs, nl - hdrs + 1);
	}
}

static void test_cache_hdrs(void)
{
	static const struct {
		const char *hdrs;
		unsigned int flags;
		long max_age;
		const char *what;
	} cc[] = {
		{"Cache-Control: no-store\r\n", REST_CH_NO_STORE, 0, "no-store"},
		{"cache-control: Private , No-Cache\r\n",
			REST_CH_PRIVATE|REST_CH_NO_CACHE, 0, "names in any case"},
		{"Cache-Control: x-no-store-hint, no-storex, public\r\n", 0, 0,
			"a directive inside another token"},
		{"Cache-Control: max-age=60\r\n", REST_CH_MAX_AGE, 60, "max-age"},
		{"Cache-Control: max-age=\"60\"\r\n", REST_CH_MAX_AGE, 60,
			"a quoted max-age"},
		{"Cache-Control: max-age=60, s-maxage=10\r\n",
			REST_CH_MAX_AGE|REST_CH_S_MAXAGE, 10, "s-maxage after max-age"},
		{"Cache-Control: s-maxage=10, max-age=60\r\n", REST_CH_S_MAXAGE, 10,
			"s-maxage before max-age"},
		{"Cache-Control: s-maxage=10\r\nCache-Control: max-age=1000\r\n",
			REST_CH_S_MAXAGE, 10, "max-age on a later line"},
		{"Cache-Control: max-age=abc\r\n", REST_CH_STALE, 0,
			"a max-age that is no number"},
		{"Cache-Control: max-age\r\n", REST_CH_STALE, 0,
			"a max-age without a value"},
		{"Cache-Control: s-maxage=x, max-age=60\r\n",
			REST_CH_STALE|REST_CH_MAX_AGE, 60, "an s-maxage that is no number"},
		{"Cache-Control: max-age=99999999999999999999\r\n", REST_CH_MAX_AGE,
			TTL_MAX, "a max-age too large for a long"},
		{"Set-Cookie: a=b\r\n", REST_CH_SET_COOKIE, 0, "Set-Cookie"},
		{"Vary: Accept-Encoding\r\n", 0, 0, "Vary on a header"},
		{"Vary: accept, *\r\n", REST_CH_VARY_ANY, 0, "Vary: *"},
		{"Cache-Control: max-age=31536000\r\nSet-Cookie: a=b\r\n"
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n", 0, 0,
			"the headers of a redirect before the last response"},
		{"Cache-Control: no-store\r\nHTTP/2 200 \r\n"
			"Cache-Control: max-age=5\r\n", REST_CH_MAX_AGE, 5,
			"the headers of the last response"},
	};
	static const struct {
		const char *hdrs;
		time_t expires;
		const char *what;
	} ex[] = {
		{"Expires: Thu, 01 Jan 1970 00:01:00 GMT\r\n", 60, "the first minute"},
		{"Expires: Sun, 06 Nov 1994 08:49:37 GMT\r\n", 784111777,
			"the date of RFC 9110"},
		{"Expires: Tue, 29 Feb 2000 12:00:00 GMT\r\n", 951825600,
			"a leap day"},
		{"Expires: 0\r\n", 0, "0"},
		{"Expires: -1\r\n", 0, "-1"},
		{"Expires: Sunday, 06-Nov-94 08:49:37 GMT\r\n", 0, "an obsolete form"},
		{"Expires: Sun, 06 Nov 1994 08:49:37 UTC\r\n", 0, "another zone"},
	};
	struct rest_cache_hdrs h;
	unsigned int i;

	for (i = 0; i < sizeof cc / sizeof cc[0]; i++) {
		feed(&h, cc[i].hdrs);
		ok(h.flags == cc[i].flags && h.max_age == cc[i].max_age,
			"cache headers: %s", cc[i].what);
	}

	for (i = 0; i < sizeof ex / sizeof ex[0]; i++) {
		feed(&h, ex[i].hdrs);
		ok(h.flags == REST_CH_EXPIRES && h.expires == ex[i].expires,
			"cache headers: Expires, %s", ex[i].what);
	}

	feed(&h, "Age: 30\r\n");
	ok(h.flags == 0 && h.age == 30, "cache headers: Age");
	feed(&h, "Age: soon\r\n");
	ok(h.flags == 0 && h.age == 0, "cache headers: an Age that is no number");

	memset(&h, 0, sizeof h);
	rest_cache_hdr(&h, "Cache-Control: max-age=6099", 25);
	ok(h.flags == REST_CH_MAX_AGE && h.max_age == 60,
		"cache headers: a line is read up to its length only");
	rest_cache_hdr(&h, "no colon here\r\n", 15);
	rest_cache_hdr(&h, ":\r\n", 3);
	rest_cache_hdr(&h, "", 0);
	ok(h.flags == REST_CH_MAX_AGE && h.max_age == 60,
		"cache headers: lines that are no header change nothing");
}

static int lifetime_is(unsigned int flags, long max_age, long age,
		time_t expires, int code, int call_ttl, int ttl, const char *why)
{
	struct rest_cache_hdrs h = {flags, max_age, age, expires};
	const str *got = NULL;

	return rest_cache_lifetime(&h, code, call_ttl, 1000, &got) == ttl && got &&
		got->len == (int)strlen(why) && !memcmp(got->s, why, got->len);
}

static void test_cache_lifetime(void)
{
	int ttl = rest_cache_ttl, max_ttl = rest_cache_max_ttl;

	rest_cache_ttl = 0;
	rest_cache_max_ttl = 86400;

	ok(lifetime_is(REST_CH_MAX_AGE, 600, 0, 0, 500, -1, 0, "miss:status") &&
		lifetime_is(REST_CH_MAX_AGE, 600, 0, 0, 206, 300, 0, "miss:status"),
		"cache lifetime: a status that is not cacheable");
	ok(lifetime_is(REST_CH_VARY_ANY, 0, 0, 0, 200, 300, 0, "miss:vary"),
		"cache lifetime: Vary: * is refused whatever the script asks");
	ok(lifetime_is(REST_CH_NO_STORE|REST_CH_SET_COOKIE, 0, 0, 0, 200, 300,
		300, "miss"), "cache lifetime: the lifetime given by the script");
	ok(lifetime_is(REST_CH_SET_COOKIE|REST_CH_MAX_AGE, 600, 0, 0, 200, -1, 0,
			"miss:set-cookie") &&
		lifetime_is(REST_CH_NO_STORE|REST_CH_MAX_AGE, 600, 0, 0, 200, -1, 0,
			"miss:no-store") &&
		lifetime_is(REST_CH_NO_CACHE|REST_CH_MAX_AGE, 600, 0, 0, 200, -1, 0,
			"miss:no-cache") &&
		lifetime_is(REST_CH_PRIVATE|REST_CH_MAX_AGE, 600, 0, 0, 200, -1, 0,
			"miss:private"),
		"cache lifetime: what the origin forbids");
	ok(lifetime_is(REST_CH_MAX_AGE, 600, 100, 0, 200, -1, 500, "miss") &&
		lifetime_is(REST_CH_S_MAXAGE, 600, 0, 0, 404, -1, 600, "miss"),
		"cache lifetime: max-age less Age");
	ok(lifetime_is(REST_CH_MAX_AGE, 600, 700, 0, 200, -1, 0, "miss:expired") &&
		lifetime_is(REST_CH_MAX_AGE, 0, 0, 0, 200, -1, 0, "miss:expired") &&
		lifetime_is(REST_CH_STALE|REST_CH_MAX_AGE, 60, 0, 0, 200, -1, 0,
			"miss:expired"),
		"cache lifetime: a lifetime that is over or cannot be read");
	ok(lifetime_is(REST_CH_EXPIRES, 0, 0, 1050, 200, -1, 50, "miss") &&
		lifetime_is(REST_CH_EXPIRES, 0, 0, 1000, 200, -1, 0, "miss:expired") &&
		lifetime_is(REST_CH_EXPIRES, 0, 0, 0, 200, -1, 0, "miss:expired"),
		"cache lifetime: Expires");
	ok(lifetime_is(REST_CH_MAX_AGE|REST_CH_EXPIRES, 600, 0, 0, 200, -1, 600,
		"miss"), "cache lifetime: max-age goes before Expires");
	ok(lifetime_is(0, 0, 0, 0, 200, -1, 0, "miss:silent"),
		"cache lifetime: an origin that says nothing, cache_ttl 0");
	ok(lifetime_is(REST_CH_MAX_AGE, TTL_MAX, 0, 0, 200, -1, 86400, "miss"),
		"cache lifetime: cache_max_ttl bounds the origin");

	rest_cache_ttl = 60;
	rest_cache_max_ttl = 0;
	ok(lifetime_is(0, 0, 0, 0, 200, -1, 60, "miss"),
		"cache lifetime: an origin that says nothing, cache_ttl 60");
	ok(lifetime_is(REST_CH_MAX_AGE, 0, 0, 0, 200, -1, 0, "miss:expired") &&
		lifetime_is(REST_CH_EXPIRES, 0, 0, 0, 200, -1, 0, "miss:expired"),
		"cache lifetime: cache_ttl does not revive what the origin expired");
	ok(lifetime_is(REST_CH_MAX_AGE, TTL_MAX, 0, 0, 200, -1, TTL_MAX, "miss"),
		"cache lifetime: cache_max_ttl 0 bounds nothing");

	rest_cache_ttl = ttl;
	rest_cache_max_ttl = max_ttl;
}

static int decodes(const char *entry, int len)
{
	str val = {(char *)entry, len}, body, ctype;
	int code;

	return rest_cache_decode(&val, 1000, &body, &ctype, &code);
}

#define DECODES(_s) decodes(_s, sizeof(_s) - 1)

static void test_cache_value(void)
{
	char buf[512], long_ctype[300];
	str body = str_init("{\"rate\": 5}\n\n1 200 9 x"), val = {buf, 0};
	str ctype = str_init("application/json"), none = str_init("");
	str b, ct;
	int code = 0;

	val.len = rest_cache_encode(buf, sizeof buf, 200, 1010, &ctype, &body);
	ok(val.len > 0 && rest_cache_decode(&val, 1000, &b, &ct, &code) == 0 &&
		code == 200 && str_match(&b, &body) && str_match(&ct, &ctype),
		"cache value: a response comes back as it was stored");
	ok(rest_cache_decode(&val, 1010, &b, &ct, &code) == 1 &&
		rest_cache_decode(&val, 1009, &b, &ct, &code) == 0,
		"cache value: an entry is over at its expiry second");

	val.len = rest_cache_encode(buf, sizeof buf, 204, 1010, &none, &none);
	ok(val.len > 0 && rest_cache_decode(&val, 1000, &b, &ct, &code) == 0 &&
		code == 204 && b.len == 0 && ct.len == 0,
		"cache value: no body and no content type");

	ok(rest_cache_encode(buf, 20, 200, 1010, &ctype, &body) == -1 &&
		rest_cache_encode(buf, 8, 200, 1010, &none, &none) == -1,
		"cache value: a buffer that is too small is refused");

	memset(long_ctype, 'a', sizeof long_ctype);
	memcpy(long_ctype, "1 200 2000 ", 11);
	long_ctype[11 + REST_CACHE_MAX_CTYPE] = '\n';
	ok(decodes(long_ctype, 11 + REST_CACHE_MAX_CTYPE + 1) == 0,
		"cache value: the longest content type");
	long_ctype[11 + REST_CACHE_MAX_CTYPE] = 'a';
	long_ctype[11 + REST_CACHE_MAX_CTYPE + 1] = '\n';
	ok(decodes(long_ctype, 11 + REST_CACHE_MAX_CTYPE + 2) == -1,
		"cache value: a content type that is too long is no entry");

	ok(DECODES("") == -1 && DECODES("1") == -1 && DECODES("1 ") == -1 &&
		DECODES("2 200 2000 a\nb") == -1 && DECODES("1 20 2000 a\nb") == -1 &&
		DECODES("1 2000 2000 a\nb") == -1 && DECODES("1 200 a\nb") == -1 &&
		DECODES("1 200 2000") == -1 && DECODES("1 200 2000 ") == -1 &&
		DECODES("1 200 2000 a") == -1 && DECODES("1 200  2000 a\nb") == -1 &&
		DECODES("1 200 99999999999999999999 a\nb") == -1 &&
		DECODES("\xc8\x00\x10\x00\xff\xff\xff\xff\xff\xff\xff\xff") == -1,
		"cache value: what is not an entry of this format is refused");
	ok(DECODES("1 200 2000 \n") == 0 && decodes("1 200 2000 a\nbXX", 13) == 0,
		"cache value: the shortest entry, and an entry is read up to its length");
}

static void key_of(char *key, const char *url, const struct curl_slist *hdrs,
		const char *tls_dom, int follow)
{
	struct rest_cache_ctx ctx;
	str u = {(char *)url, strlen(url)}, d = {(char *)tls_dom, 0};

	if (tls_dom)
		d.len = strlen(tls_dom);
	rest_cache_key(&ctx, &u, hdrs, tls_dom ? &d : NULL, follow);
	memcpy(key, ctx.key, REST_CACHE_KEY_LEN);
}

#define SAME_KEY(_a, _b) (!memcmp(_a, _b, REST_CACHE_KEY_LEN))

static void test_cache_key(void)
{
	struct curl_slist b = {"b: 2", NULL}, a = {"a: 1", &b};
	struct curl_slist a2 = {"a: 1", NULL}, b2 = {"b: 2", &a2};
	struct curl_slist tok = {"tok:abc", NULL};
	char k1[REST_CACHE_KEY_LEN], k2[REST_CACHE_KEY_LEN];
	int i;

	key_of(k1, "http://h/p?x=1", &a, "dom", 1);
	key_of(k2, "http://h/p?x=1", &a, "dom", 1);
	for (i = 4; i < REST_CACHE_KEY_LEN && strchr("0123456789abcdef", k1[i]) &&
	k1[i]; i++);
	ok(SAME_KEY(k1, k2) && !memcmp(k1, REST_CACHE_KEY_PREFIX, 4) &&
		i == REST_CACHE_KEY_LEN,
		"cache key: one request, one key, the prefix and 32 hex digits");

	key_of(k2, "http://h/p?x=2", &a, "dom", 1);
	ok(!SAME_KEY(k1, k2), "cache key: another URL");
	key_of(k2, "http://h/p?x=1", &b, "dom", 1);
	ok(!SAME_KEY(k1, k2), "cache key: other headers");
	key_of(k2, "http://h/p?x=1", &b2, "dom", 1);
	ok(!SAME_KEY(k1, k2), "cache key: the headers in another order");
	key_of(k2, "http://h/p?x=1", &a, "other", 1);
	ok(!SAME_KEY(k1, k2), "cache key: another TLS client domain");
	key_of(k2, "http://h/p?x=1", &a, NULL, 1);
	ok(!SAME_KEY(k1, k2), "cache key: no TLS client domain");
	key_of(k2, "http://h/p?x=1", &a, "dom", 0);
	ok(!SAME_KEY(k1, k2), "cache key: redirects not followed");

	key_of(k1, "http://h/p?x=", &tok, NULL, 0);
	key_of(k2, "http://h/p?x=tok:abc", NULL, NULL, 0);
	ok(!SAME_KEY(k1, k2),
		"cache key: a header is not mistaken for the end of the URL");
	key_of(k1, "http://h/p", &tok, NULL, 0);
	key_of(k2, "http://h/p", NULL, "tok:abc", 0);
	ok(!SAME_KEY(k1, k2),
		"cache key: a header is not mistaken for the TLS client domain");
}

void mod_tests(void)
{
	test_cache_hdrs();
	test_cache_lifetime();
	test_cache_value();
	test_cache_key();
}
