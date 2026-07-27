/*
 * Copyright (C) 2026 OpenSIPS Project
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <curl/curl.h>

#include "../../dprint.h"
#include "../../mem/mem.h"
#include "../../md5.h"
#include "../../ut.h"
#include "../../trim.h"
#include "../../db/db_id.h"
#include "../../cachedb/cachedb.h"

#include "rest_cache.h"

/* seconds the cache is left out of the calls after the backend failed */
#define REST_CACHE_BACKOFF  10
#define REST_CACHE_TTL_MAX  0x7fffffffL
/* "1 <code> <expires> " ahead of the content type */
#define REST_CACHE_HEAD_MAX 32

char *rest_cache_url;
int rest_cache_ttl;
int rest_cache_max_ttl = 86400;
int rest_cache_max_body = 65536;

stat_var *rest_cache_hits;
stat_var *rest_cache_misses;
stat_var *rest_cache_stores;
stat_var *rest_cache_skipped;

static str cdb_url;
static cachedb_funcs cdbf;
static cachedb_con *cdbc;
static time_t retry_at;

static const str src_hit        = str_init("hit");
static const str src_miss       = str_init("miss");
static const str src_bypass     = str_init("bypass");
static const str src_incomplete = str_init("miss:incomplete");
static const str src_status     = str_init("miss:status");
static const str src_vary       = str_init("miss:vary");
static const str src_set_cookie = str_init("miss:set-cookie");
static const str src_no_store   = str_init("miss:no-store");
static const str src_no_cache   = str_init("miss:no-cache");
static const str src_private    = str_init("miss:private");
static const str src_expired    = str_init("miss:expired");
static const str src_silent     = str_init("miss:silent");
static const str src_oversize   = str_init("miss:oversize");

int rest_cache_init(unsigned int max_transfer_kb)
{
	if (!rest_cache_url)
		return 0;

	if (rest_cache_ttl < 0 || rest_cache_max_ttl < 0) {
		LM_ERR("cache_ttl and cache_max_ttl may not be negative\n");
		return -1;
	}
	if (rest_cache_max_body <= 0 || (max_transfer_kb &&
	(unsigned long)rest_cache_max_body > max_transfer_kb * 1024UL)) {
		LM_ERR("cache_max_body must be 1 to max_transfer_size (%u KB)\n",
			max_transfer_kb);
		return -1;
	}

	init_str(&cdb_url, rest_cache_url);
	if (cachedb_bind_mod(&cdb_url, &cdbf) < 0) {
		LM_ERR("cannot bind functions for cachedb_url %s\n",
			db_url_escape(&cdb_url));
		return -1;
	}
	if (!CACHEDB_CAPABILITY(&cdbf, CACHEDB_CAP_GET|CACHEDB_CAP_SET)) {
		LM_ERR("the backend of cachedb_url %s has no get or no set\n",
			db_url_escape(&cdb_url));
		return -1;
	}

	return 0;
}

int rest_cache_connect(void)
{
	if (!rest_cache_url)
		return 0;

	cdbc = cdbf.init(&cdb_url);
	if (!cdbc) {
		LM_ERR("cannot connect to cachedb_url %s\n", db_url_escape(&cdb_url));
		return -1;
	}

	return 0;
}

void rest_cache_destroy(void)
{
	if (cdbc)
		cdbf.destroy(cdbc);
	cdbc = NULL;
}

static void backend_failed(const char *op)
{
	retry_at = time(NULL) + REST_CACHE_BACKOFF;
	LMR_ERR("cachedb %s failed, no response cache for %d s\n", op,
		REST_CACHE_BACKOFF);
}

int rest_cache_begin(struct rest_cache_ctx *ctx, int call_ttl)
{
	ctx->ttl = call_ttl;
	ctx->on = cdbc && call_ttl != REST_CACHE_TTL_BYPASS &&
		(!retry_at || time(NULL) >= retry_at);
	ctx->src = ctx->on ? &src_miss : &src_bypass;
	memset(&ctx->hdrs, 0, sizeof ctx->hdrs);

	return ctx->on;
}

void rest_cache_key(struct rest_cache_ctx *ctx, const str *url,
		const struct curl_slist *hdrs, const str *tls_dom, int follow)
{
	MD5_CTX md5;
	char digest[16];

	/* a NUL after each part: none of them can hold one, so no two requests
	 * give the same input */
	MD5Init(&md5);
	MD5Update(&md5, url->s, url->len);
	MD5Update(&md5, "", 1);
	for (; hdrs; hdrs = hdrs->next)
		MD5Update(&md5, hdrs->data, strlen(hdrs->data) + 1);
	MD5Update(&md5, "", 1);
	if (tls_dom)
		MD5Update(&md5, tls_dom->s, tls_dom->len);
	MD5Update(&md5, follow ? "\0f" : "\0n", 2);
	MD5Final(digest, &md5);

	memcpy(ctx->key, REST_CACHE_KEY_PREFIX, 4);
	string2hex(digest, 16, ctx->key + 4);
}

int rest_cache_encode(char *dst, int dst_len, int code, time_t expires,
		const str *ctype, const str *body)
{
	int n;

	n = snprintf(dst, dst_len, "1 %d %llu ", code, (unsigned long long)expires);
	if (n < 0 || n >= dst_len || dst_len - n < ctype->len + 1 + body->len)
		return -1;

	memcpy(dst + n, ctype->s, ctype->len);
	n += ctype->len;
	dst[n++] = '\n';
	memcpy(dst + n, body->s, body->len);

	return n + body->len;
}

int rest_cache_decode(const str *val, time_t now, str *body, str *ctype,
		int *code)
{
	const char *p = val->s, *end = val->s + val->len, *nl;
	unsigned long long expires = 0;
	int c = 0, n;

	if (val->len < 2 || p[0] != '1' || p[1] != ' ')
		return -1;

	for (p += 2, n = 0; p < end && *p >= '0' && *p <= '9' && n < 3; p++, n++)
		c = c * 10 + (*p - '0');
	if (n != 3 || p == end || *p != ' ')
		return -1;

	for (p++, n = 0; p < end && *p >= '0' && *p <= '9' && n < 19; p++, n++)
		expires = expires * 10 + (*p - '0');
	if (!n || p == end || *p != ' ')
		return -1;

	p++;
	nl = memchr(p, '\n', end - p);
	if (!nl || nl - p > REST_CACHE_MAX_CTYPE)
		return -1;

	/* the backend was given this lifetime too, but not each one enforces it */
	if ((unsigned long long)now >= expires)
		return 1;

	*code = c;
	ctype->s = (char *)p;
	ctype->len = nl - p;
	body->s = (char *)nl + 1;
	body->len = end - nl - 1;

	return 0;
}

int rest_cache_get(struct rest_cache_ctx *ctx, str *val, str *body,
		str *ctype, int *code)
{
	str key = {ctx->key, REST_CACHE_KEY_LEN};
	int rc;

	val->s = NULL;
	val->len = 0;

	rc = cdbf.get(cdbc, &key, val);
	if (rc < 0 && rc != -2) {
		backend_failed("get");
		ctx->on = 0;
		ctx->src = &src_bypass;
		return 0;
	}

	if (rc >= 0 && val->s) {
		if (rest_cache_decode(val, time(NULL), body, ctype, code) == 0) {
			ctx->src = &src_hit;
			update_stat(rest_cache_hits, 1);
			return 1;
		}
		pkg_free(val->s);
		val->s = NULL;
	}

	update_stat(rest_cache_misses, 1);
	return 0;
}

static void hdr_trim(const char **s, int *len)
{
	while (*len > 0 && ((*s)[0] == ' ' || (*s)[0] == '\t')) {
		(*s)++;
		(*len)--;
	}
	while (*len > 0 && ((*s)[*len - 1] == ' ' || (*s)[*len - 1] == '\t' ||
	(*s)[*len - 1] == '\r' || (*s)[*len - 1] == '\n'))
		(*len)--;
}

#define HDR_IS(_s, _len, _name) \
	((_len) == sizeof(_name) - 1 && !strncasecmp(_s, _name, sizeof(_name) - 1))

/* decimal seconds, in quotes or not; a huge value saturates */
static int hdr_seconds(const char *s, int len, long *out)
{
	long v = 0;
	int i;

	if (len >= 2 && s[0] == '"' && s[len - 1] == '"') {
		s++;
		len -= 2;
	}
	if (len <= 0)
		return -1;

	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		if (v > (REST_CACHE_TTL_MAX - 9) / 10)
			v = REST_CACHE_TTL_MAX;
		else
			v = v * 10 + (s[i] - '0');
	}

	*out = v;
	return 0;
}

static void hdr_cache_control(struct rest_cache_hdrs *h, const char *v, int len)
{
	const char *tok, *sep;
	int tok_len, name_len, s_maxage;
	long secs;

	while (len > 0) {
		tok = v;
		sep = memchr(v, ',', len);
		tok_len = sep ? sep - v : len;
		v += tok_len + 1;
		len -= tok_len + 1;

		hdr_trim(&tok, &tok_len);
		sep = tok_len > 0 ? memchr(tok, '=', tok_len) : NULL;
		name_len = sep ? sep - tok : tok_len;

		if (HDR_IS(tok, name_len, "no-store")) {
			h->flags |= REST_CH_NO_STORE;
		} else if (HDR_IS(tok, name_len, "no-cache")) {
			h->flags |= REST_CH_NO_CACHE;
		} else if (HDR_IS(tok, name_len, "private")) {
			h->flags |= REST_CH_PRIVATE;
		} else if ((s_maxage = HDR_IS(tok, name_len, "s-maxage")) ||
		HDR_IS(tok, name_len, "max-age")) {
			if (!sep || hdr_seconds(sep + 1, tok_len - name_len - 1, &secs) < 0) {
				h->flags |= REST_CH_STALE;
			} else if (s_maxage) {
				h->flags |= REST_CH_S_MAXAGE;
				h->max_age = secs;
			} else if (!(h->flags & REST_CH_S_MAXAGE)) {
				h->flags |= REST_CH_MAX_AGE;
				h->max_age = secs;
			}
		}
	}
}

#define DIG(_i)  (s[_i] >= '0' && s[_i] <= '9')
#define NUM2(_i) ((s[_i] - '0') * 10 + (s[(_i) + 1] - '0'))

/* "Sun, 06 Nov 1994 08:49:37 GMT" to seconds; 0 if it is anything else */
static time_t hdr_date(const char *s, int len)
{
	static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
	int y, m, d, hh, mm, ss, era, yoe, doy;

	if (len != 29 || s[3] != ',' || s[4] != ' ' || s[7] != ' ' ||
	s[11] != ' ' || s[16] != ' ' || s[19] != ':' || s[22] != ':' ||
	memcmp(s + 25, " GMT", 4) || !DIG(5) || !DIG(6) || !DIG(12) ||
	!DIG(13) || !DIG(14) || !DIG(15) || !DIG(17) || !DIG(18) || !DIG(20) ||
	!DIG(21) || !DIG(23) || !DIG(24))
		return 0;

	for (m = 0; m < 12 && memcmp(s + 8, months + 3 * m, 3); m++);
	y = NUM2(12) * 100 + NUM2(14);
	d = NUM2(5);
	hh = NUM2(17);
	mm = NUM2(20);
	ss = NUM2(23);
	if (m == 12 || y < 1970 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 60)
		return 0;

	/* days since 1970-01-01, with the year starting in March */
	y -= m < 2;
	era = y / 400;
	yoe = y - era * 400;
	doy = (153 * (m < 2 ? m + 10 : m - 2) + 2) / 5 + d - 1;

	return ((time_t)era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy -
		719468) * 86400 + hh * 3600 + mm * 60 + ss;
}

void rest_cache_hdr(struct rest_cache_hdrs *h, const char *line, int len)
{
	const char *v;
	int name_len, v_len;
	long secs;

	/* redirects and 100 Continue put several responses in one transfer:
	 * only the headers of the last one count */
	if (len >= 5 && !memcmp(line, "HTTP/", 5)) {
		memset(h, 0, sizeof *h);
		return;
	}

	v = memchr(line, ':', len);
	if (!v)
		return;
	name_len = v++ - line;
	v_len = len - name_len - 1;
	hdr_trim(&v, &v_len);

	if (HDR_IS(line, name_len, "Cache-Control")) {
		hdr_cache_control(h, v, v_len);
	} else if (HDR_IS(line, name_len, "Expires")) {
		/* a date that cannot be read is a date in the past (RFC 9111, 5.3) */
		h->flags |= REST_CH_EXPIRES;
		h->expires = hdr_date(v, v_len);
	} else if (HDR_IS(line, name_len, "Age")) {
		if (hdr_seconds(v, v_len, &secs) == 0)
			h->age = secs;
	} else if (HDR_IS(line, name_len, "Vary")) {
		/* the request headers that can differ are all in the key */
		if (v_len > 0 && memchr(v, '*', v_len))
			h->flags |= REST_CH_VARY_ANY;
	} else if (HDR_IS(line, name_len, "Set-Cookie")) {
		h->flags |= REST_CH_SET_COOKIE;
	}
}

/* the status codes a cache may keep without being told so (RFC 9110, 15.1),
 * less 206: partial content is never requested */
static int cacheable_status(int code)
{
	switch (code) {
	case 200: case 203: case 204: case 300: case 301: case 308:
	case 404: case 405: case 410: case 414: case 501:
		return 1;
	default:
		return 0;
	}
}

int rest_cache_lifetime(const struct rest_cache_hdrs *h, int code,
		int call_ttl, time_t now, const str **why)
{
	long ttl;

	*why = &src_miss;

	if (!cacheable_status(code))
		*why = &src_status;
	else if (h->flags & REST_CH_VARY_ANY)
		*why = &src_vary;
	/* the lifetime given by the script stands in for the origin's word */
	else if (call_ttl > 0)
		return call_ttl;
	else if (h->flags & REST_CH_SET_COOKIE)
		*why = &src_set_cookie;
	else if (h->flags & REST_CH_NO_STORE)
		*why = &src_no_store;
	else if (h->flags & REST_CH_NO_CACHE)
		*why = &src_no_cache;
	else if (h->flags & REST_CH_PRIVATE)
		*why = &src_private;
	else if (h->flags & REST_CH_STALE)
		*why = &src_expired;
	if (*why != &src_miss)
		return 0;

	if (h->flags & (REST_CH_S_MAXAGE|REST_CH_MAX_AGE)) {
		ttl = h->max_age - h->age;
	} else if (h->flags & REST_CH_EXPIRES) {
		if (h->expires <= now)
			ttl = 0;
		else if (h->expires - now > REST_CACHE_TTL_MAX)
			ttl = REST_CACHE_TTL_MAX;
		else
			ttl = h->expires - now;
	} else if (rest_cache_ttl > 0) {
		ttl = rest_cache_ttl;
	} else {
		*why = &src_silent;
		return 0;
	}

	if (ttl <= 0) {
		*why = &src_expired;
		return 0;
	}
	if (rest_cache_max_ttl && ttl > rest_cache_max_ttl)
		ttl = rest_cache_max_ttl;

	return ttl;
}

void rest_cache_put(struct rest_cache_ctx *ctx, int complete, int code,
		const str *body, const str *ctype)
{
	str key = {ctx->key, REST_CACHE_KEY_LEN}, val, b = *body, ct = *ctype;
	const str *why = &src_incomplete;
	int ttl = 0;

	if (!ctx->on)
		return;

	/* a transfer that broke off has a body that is not the response */
	if (complete)
		ttl = rest_cache_lifetime(&ctx->hdrs, code, ctx->ttl, time(NULL), &why);

	trim(&b);
	trim(&ct);
	if (ttl && (b.len > rest_cache_max_body || ct.len > REST_CACHE_MAX_CTYPE)) {
		ttl = 0;
		why = &src_oversize;
	}
	if (!ttl) {
		ctx->src = why;
		update_stat(rest_cache_skipped, 1);
		return;
	}

	val.len = REST_CACHE_HEAD_MAX + ct.len + 1 + b.len;
	val.s = pkg_malloc(val.len);
	if (!val.s) {
		LMR_ERR("no more pkg memory\n");
		return;
	}

	val.len = rest_cache_encode(val.s, val.len, code, time(NULL) + ttl, &ct, &b);
	if (val.len < 0 || cdbf.set(cdbc, &key, &val, ttl) < 0)
		backend_failed("set");
	else
		update_stat(rest_cache_stores, 1);

	pkg_free(val.s);
}
