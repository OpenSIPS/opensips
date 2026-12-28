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

#ifndef _REST_CACHE_H_
#define _REST_CACHE_H_

#include <time.h>

#include "../../str.h"
#include "../../statistics.h"

struct curl_slist;

/* "rc1:" and the MD5 of the request in hex; the digit is the value format */
#define REST_CACHE_KEY_PREFIX  "rc1:"
#define REST_CACHE_KEY_LEN     (4 + 32)
#define REST_CACHE_MAX_CTYPE   255

/* per-call lifetime: none given, or 0 to leave the cache out of the call */
#define REST_CACHE_TTL_UNSET   (-1)
#define REST_CACHE_TTL_BYPASS  0

/* what the response headers said about caching */
#define REST_CH_NO_STORE    (1<<0)
#define REST_CH_NO_CACHE    (1<<1)
#define REST_CH_PRIVATE     (1<<2)
#define REST_CH_SET_COOKIE  (1<<3)
#define REST_CH_VARY_ANY    (1<<4)
#define REST_CH_MAX_AGE     (1<<5)
#define REST_CH_S_MAXAGE    (1<<6)
#define REST_CH_EXPIRES     (1<<7)
/* a lifetime was given but cannot be read: the response counts as expired */
#define REST_CH_STALE       (1<<8)

struct rest_cache_hdrs {
	unsigned int flags;
	long max_age;
	long age;
	time_t expires;
};

/* one GET through the cache; holds no pointer into itself, so it can be copied */
struct rest_cache_ctx {
	int on;            /* the cache takes part in this call */
	int ttl;           /* per-call lifetime, REST_CACHE_TTL_UNSET if none */
	const str *src;    /* "hit", "miss", "bypass" or "miss:<reason>" */
	char key[REST_CACHE_KEY_LEN];
	struct rest_cache_hdrs hdrs;
};

extern char *rest_cache_url;
extern int rest_cache_ttl;
extern int rest_cache_max_ttl;
extern int rest_cache_max_body;

extern stat_var *rest_cache_hits;
extern stat_var *rest_cache_misses;
extern stat_var *rest_cache_stores;
extern stat_var *rest_cache_skipped;

/* mod_init: checks the settings and binds the backend */
int rest_cache_init(unsigned int max_transfer_kb);
/* child_init: each process needs a backend connection of its own */
int rest_cache_connect(void);
void rest_cache_destroy(void);

/* returns 1 if the cache takes part in a call with this per-call lifetime */
int rest_cache_begin(struct rest_cache_ctx *ctx, int call_ttl);

/* @tls_dom and @follow change what the origin answers, so they are in the key */
void rest_cache_key(struct rest_cache_ctx *ctx, const str *url,
		const struct curl_slist *hdrs, const str *tls_dom, int follow);

/* 1 on a hit: @body and @ctype point into @val, which the caller pkg_free()s */
int rest_cache_get(struct rest_cache_ctx *ctx, str *val, str *body,
		str *ctype, int *code);

/* one response header line, as libcurl hands it over (not NUL-terminated) */
void rest_cache_hdr(struct rest_cache_hdrs *h, const char *line, int len);

/* stores the response if it may be stored; @complete: the transfer went through */
void rest_cache_put(struct rest_cache_ctx *ctx, int complete, int code,
		const str *body, const str *ctype);

/* the pieces below are exported for the unit tests only */

/* seconds to keep the response for, or 0 with the reason in @why */
int rest_cache_lifetime(const struct rest_cache_hdrs *h, int code,
		int call_ttl, time_t now, const str **why);
/* returns the length written, or -1 if @dst is too small */
int rest_cache_encode(char *dst, int dst_len, int code, time_t expires,
		const str *ctype, const str *body);
/* 0 if usable, 1 if expired, -1 if not an entry of this format */
int rest_cache_decode(const str *val, time_t now, str *body, str *ctype,
		int *code);

#endif /* _REST_CACHE_H_ */
