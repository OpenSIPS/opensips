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
 * The KV handles of the shared pool: one per bucket, bound once and
 * handed out again from a per-process cache of 16; the handles are the
 * pool's to destroy, so a bucket that does not fit the cache is refused
 * instead of handed out uncached (the callers never destroy a handle:
 * each call would bind and leak another one).  After a reconnect the
 * cached handles are destroyed and bound again.  A request the broker does
 * not answer blocks the caller for its whole timeout, so it is not made
 * while disconnected, nor again right after one that was not answered.
 *
 * The real pool (nats_pool.c) against the fake libnats of nats_ut_fake.c.
 */

#include <tap.h>
#include <stdio.h>
#include <string.h>

#include "../nats_pool.h"

#include "nats_ut.h"
#include "nats_ut_fake.h"

static int open_js(void)
{
	return nats_pool_register("nats://127.0.0.1:4222", "test", 2000, 3) == 0
		&& nats_pool_get_js() != NULL;
}

static kvStore *bucket(int i)
{
	char name[32];

	snprintf(name, sizeof name, "bucket_%d", i);
	return nats_pool_get_kv(name, 1, 1, 0);
}

static int s_bound_once(void)
{
	kvStore *a, *b;

	if (!open_js())
		return 0;
	a = nats_pool_get_kv("users", 1, 1, 0);
	b = nats_pool_get_kv("users", 1, 1, 0);
	return a != NULL && a == b && nf.n_kv_bind == 1 && nf.n_kv_create == 0;
}

static int s_missing_bucket_created(void)
{
	nf.kv_bind_status = NATS_NOT_FOUND;
	return open_js() && nats_pool_get_kv("users", 3, 5, 60) != NULL
		&& nf.n_kv_create == 1
		/* and cached like a bound one */
		&& nats_pool_get_kv("users", 3, 5, 60) != NULL
		&& nf.n_kv_create == 1;
}

/* what js_CreateKeyValue() of libnats makes of a bucket, and per-message
 * TTL allowed: a delete marker can only expire in a bucket created so */
static int s_created_as_a_bucket(void)
{
	nf.kv_bind_status = NATS_NOT_FOUND;
	return open_js() && nats_pool_get_kv("users", 3, 5, 60) != NULL
		&& strcmp(nf.mk_name, "KV_users") == 0
		&& strcmp(nf.mk_subject, "$KV.users.>") == 0
		&& nf.mk.MaxMsgsPerSubject == 5 && nf.mk.Replicas == 3
		&& nf.mk.MaxAge == 60 * 1000000000LL
		&& nf.mk.MaxBytes == -1 && nf.mk.MaxMsgSize == -1
		&& nf.mk.MaxMsgs == -1 && nf.mk.MaxConsumers == -1
		&& nf.mk.Storage == js_FileStorage
		&& nf.mk.Discard == js_DiscardNew
		&& nf.mk.AllowRollup && nf.mk.DenyDelete && nf.mk.AllowDirect;
}
static int s_created_with_msg_ttl(void)
{
	nf.kv_bind_status = NATS_NOT_FOUND;
	/* no markers of the server's own: an expired delete marker would be
	 * followed by one, a second delete event */
	return open_js() && nats_pool_get_kv("users", 1, 1, 0) != NULL
		&& nf.mk.AllowMsgTTL && nf.mk.SubjectDeleteMarkerTTL == 0;
}

/* two processes find the bucket missing; the other one creates it, with
 * other settings (another version, another configuration) */
static int s_created_by_another(void)
{
	nf.kv_bind_status = NATS_NOT_FOUND;
	nf.kv_create_status = NATS_ERR;
	nf.kv_create_jerr = JSStreamNameExistErr;
	return open_js() && nats_pool_get_kv("users", 1, 1, 0) != NULL
		&& nf.n_kv_create_calls == 1;
}

/* a name libnats refuses must not become a stream */
static int s_refused_name_not_created(void)
{
	nf.kv_bind_status = NATS_INVALID_ARG;
	return open_js() && nats_pool_get_kv("a.b", 1, 1, 0) == NULL
		&& nf.n_kv_create_calls == 0;
}
static int s_history_over_64_refused(void)
{
	nf.kv_bind_status = NATS_NOT_FOUND;
	return open_js() && nats_pool_get_kv("users", 1, 65, 0) == NULL
		&& nf.n_kv_create_calls == 0;
}

static int s_flags(void)
{
	const int all = NATS_KV_MSG_TTL | NATS_KV_ONE_REV;

	/* a bucket this process has not opened: not asked for */
	if (!open_js() || nats_pool_bucket_flags("bucket_1", 0) != 0
	    || nats_pool_bucket_flags(NULL, 0) != 0 || nf.n_si_calls != 0)
		return 0;
	if (!bucket(1) || nats_pool_bucket_flags("bucket_1", 0) != all
	    || nats_pool_bucket_flags("bucket_1", 0) != all || nf.n_si_calls != 1)
		return 0;
	nf.si_history = 5;
	if (nats_pool_bucket_flags("bucket_1", 1) != NATS_KV_MSG_TTL
	    || nf.n_si_calls != 2)
		return 0;
	nf.si_history = 1;
	nf.si_msg_ttl = 0;       /* nats-server < 2.11, or an old bucket */
	if (nats_pool_bucket_flags("bucket_1", 1) != NATS_KV_ONE_REV)
		return 0;
	nf.si_msg_ttl = 1;
	nf.si_rollup = 0;
	if (nats_pool_bucket_flags("bucket_1", 1) != NATS_KV_ONE_REV)
		return 0;
	nf.si_rollup = 1;
	nf.si_mirror = 1;        /* written to through its origin */
	return nats_pool_bucket_flags("bucket_1", 1) == NATS_KV_ONE_REV
		&& nf.n_si_live == 0;
}

static int s_flags_no_answer(void)
{
	/* a delete must not wait for this again and again */
	nf.info_status = NATS_TIMEOUT;
	if (!open_js() || !bucket(1) || nats_pool_bucket_flags("bucket_1", 0) != 0
	    || nats_pool_bucket_flags("bucket_1", 0) != 0 || nf.n_si_calls != 1)
		return 0;
	/* until a reconnect */
	nf.info_status = NATS_OK;
	nf.reconnected_cb(nats_pool_get(), NULL);
	return nats_pool_bucket_flags("bucket_1", 0) == 0 && nf.n_si_calls == 1
		&& bucket(1) != NULL
		&& nats_pool_bucket_flags("bucket_1", 0) != 0
		&& nf.n_si_calls == 2;
}

static int s_cache_full_refused_not_leaked(void)
{
	int i;

	if (!open_js())
		return 0;
	for (i = 0; i < NATS_POOL_MAX_KV_BUCKETS; i++)
		if (!bucket(i))
			return 0;
	if (nf.n_kv_bind != NATS_POOL_MAX_KV_BUCKETS || nf.n_kv_destroy != 0)
		return 0;
	/* the 17th: refused before the broker is asked for it -- and before
	 * a bucket that is not there is created */
	nf.kv_bind_status = NATS_NOT_FOUND;
	for (i = 1; i <= 3; i++)
		if (bucket(100) != NULL
		    || nf.n_kv_bind_calls != NATS_POOL_MAX_KV_BUCKETS
		    || nf.n_kv_create_calls != 0)
			return 0;
	/* the cached ones are still handed out, without a bind */
	return bucket(0) != NULL && bucket(NATS_POOL_MAX_KV_BUCKETS - 1) != NULL
		&& nf.n_kv_bind_calls == NATS_POOL_MAX_KV_BUCKETS
		&& nf.n_kv_destroy == 0
		&& strstr(nats_ut_log(), "KV bucket cache full") != NULL;
}

/* connected, but JetStream does not answer (no leader): each request
 * holds the caller for kv_op_timeout_ms */
static int s_no_answer_not_created(void)
{
	/* nothing says that the bucket is missing */
	nf.kv_bind_status = NATS_TIMEOUT;
	return open_js() && bucket(1) == NULL
		&& nf.n_kv_bind_calls == 1 && nf.n_kv_create_calls == 0;
}

static int s_no_answer_not_repeated(void)
{
	int i;

	nf.kv_bind_status = NATS_TIMEOUT;
	if (!open_js())
		return 0;
	/* one caller waits; the next ones do not */
	for (i = 0; i < 10; i++)
		if (bucket(1) != NULL)
			return 0;
	if (nf.n_kv_bind_calls + nf.n_kv_create_calls != 1)
		return 0;
	/* asked again after nats_pool_kv_retry_ms */
	nats_pool_kv_retry_ms = 0;
	nf.kv_bind_status = NATS_OK;
	return bucket(1) != NULL && nf.n_kv_bind_calls == 2;
}

/* It is the leader of the bucket's own stream that did not answer: other
 * buckets are not held back by it. */
static int s_no_answer_other_bucket_opened(void)
{
	nf.kv_silent = "bucket_1";
	return open_js()
		&& bucket(1) == NULL && nf.n_kv_bind_calls == 1
		&& bucket(2) != NULL && nf.n_kv_bind_calls == 2
		/* and the silent one is still paused */
		&& bucket(1) == NULL && bucket(2) != NULL
		&& nf.n_kv_bind_calls == 2;
}

static int s_no_answer_many_buckets(void)
{
	int i, n;

	/* each has its own pause, as far as the pool can keep track; a
	 * bucket beyond that is asked for at each call */
	nf.kv_bind_status = NATS_TIMEOUT;
	if (!open_js())
		return 0;
	for (i = 0; i < NATS_POOL_MAX_KV_BUCKETS + 1; i++)
		if (bucket(i) != NULL)
			return 0;
	n = nf.n_kv_bind_calls;
	for (i = 0; i < NATS_POOL_MAX_KV_BUCKETS; i++)
		if (bucket(i) != NULL)
			return 0;
	if (n != NATS_POOL_MAX_KV_BUCKETS + 1 || nf.n_kv_bind_calls != n)
		return 0;
	if (bucket(NATS_POOL_MAX_KV_BUCKETS) != NULL
	    || nf.n_kv_bind_calls != n + 1)
		return 0;
	/* pauses that are over make room */
	nats_pool_kv_retry_ms = 0;
	if (bucket(100) != NULL)
		return 0;
	nats_pool_kv_retry_ms = 2000;
	n = nf.n_kv_bind_calls;
	return bucket(100) == NULL && nf.n_kv_bind_calls == n;
}

static int s_no_answer_to_create_not_repeated(void)
{
	nf.kv_bind_status = NATS_NOT_FOUND;
	nf.kv_create_status = NATS_TIMEOUT;
	return open_js() && bucket(1) == NULL && bucket(1) == NULL
		&& nf.n_kv_bind_calls == 1 && nf.n_kv_create_calls == 1;
}

static int s_no_answer_cached_still_served(void)
{
	kvStore *kv;

	if (!open_js() || !(kv = bucket(1)))
		return 0;
	nf.kv_bind_status = NATS_TIMEOUT;
	return bucket(2) == NULL && bucket(1) == kv && nf.n_kv_bind_calls == 2;
}

static int s_no_answer_forgotten_by_reconnect(void)
{
	nf.kv_bind_status = NATS_TIMEOUT;
	if (!open_js() || bucket(1) != NULL)
		return 0;
	/* another server may answer */
	nf.disconnected_cb(nats_pool_get(), NULL);
	nf.reconnected_cb(nats_pool_get(), NULL);
	nf.kv_bind_status = NATS_OK;
	return bucket(1) != NULL && nf.n_kv_bind_calls == 2;
}

static int s_refusal_asked_again(void)
{
	/* an answer costs a round trip, not a timeout: no pause */
	nf.kv_bind_status = NATS_NOT_FOUND;
	nf.kv_create_status = NATS_ERR;
	return open_js() && bucket(1) == NULL && bucket(1) == NULL
		&& nf.n_kv_create_calls == 2;
}

static int s_reconnect_rebinds(void)
{
	if (!open_js() || !bucket(1) || !bucket(2) || nf.n_kv_bind != 2)
		return 0;
	nf.reconnected_cb(nats_pool_get(), NULL);
	/* the old handles are destroyed, not dropped */
	return bucket(1) != NULL && nf.n_kv_destroy == 2 && nf.n_kv_bind == 3
		&& bucket(1) != NULL && nf.n_kv_bind == 3;
}

/* A handle is good while the reconnect epoch its holder tagged it with is
 * the current one (nats_epoch.h).  A disconnect does not move the epoch, so
 * no handle may be destroyed for it: a holder that finds its tag current
 * would use a freed handle. */
static int s_disconnect_keeps_handles(void)
{
	nats_epoch_t tag;

	if (!open_js())
		return 0;
	tag.seen = nats_epoch_snapshot();
	if (!bucket(1))
		return 0;
	nf.disconnected_cb(nats_pool_get(), NULL);
	(void)bucket(2);           /* another user of the pool */
	if (!nats_epoch_current(&tag) || nf.n_kv_destroy != 0)
		return 0;
	/* the epoch moved: now they go, and are bound again */
	nf.reconnected_cb(nats_pool_get(), NULL);
	return !nats_epoch_current(&tag) && bucket(1) != NULL
		&& nf.n_kv_destroy == 1 && nf.n_kv_bind == 2;
}

/* Each broker call made here would hold the caller for kv_op_timeout_ms:
 * nobody answers. */
static int s_disconnected_no_broker_call(void)
{
	int i;

	if (!open_js() || !bucket(1))
		return 0;
	nf.disconnected_cb(nats_pool_get(), NULL);
	nf.n_kv_bind_calls = nf.n_kv_create_calls = 0;
	nf.kv_bind_status = NATS_TIMEOUT;
	for (i = 0; i < 5; i++)
		if (bucket(1) != NULL || bucket(2) != NULL)
			return 0;
	return nf.n_kv_bind_calls == 0 && nf.n_kv_create_calls == 0;
}

static int s_broker_down_at_start_no_broker_call(void)
{
	nf.connect_status = NATS_NOT_YET_CONNECTED;
	if (!open_js() || bucket(1) != NULL || nf.n_kv_bind_calls != 0)
		return 0;
	nf.retry_cb(nats_pool_get(), NULL);
	return bucket(1) != NULL && nf.n_kv_bind_calls == 1;
}

static int s_bad_names(void)
{
	char longest[128], too_long[129];

	memset(longest, 'b', sizeof longest - 1);
	longest[sizeof longest - 1] = '\0';
	memset(too_long, 'b', sizeof too_long - 1);
	too_long[sizeof too_long - 1] = '\0';
	/* a name cut to fit the cache key would collide with another one */
	return open_js()
		&& nats_pool_get_kv(NULL, 1, 1, 0) == NULL
		&& nats_pool_get_kv("", 1, 1, 0) == NULL
		&& nats_pool_get_kv(too_long, 1, 1, 0) == NULL
		&& nf.n_kv_bind == 0
		&& nats_pool_get_kv(longest, 1, 1, 0) != NULL;
}

static int s_no_connection_no_handle(void)
{
	/* not registered: no JetStream context, no bind */
	return nats_pool_get_kv("users", 1, 1, 0) == NULL && nf.n_kv_bind == 0;
}

static int s_reconnect_log_without_url(void)
{
	/* libnats could not tell the URL and left the buffer alone: the
	 * line ends after "to", nothing of the stack is logged */
	char raw[512];
	size_t n;

	if (!open_js())
		return 0;
	nats_ut_log_clear();
	nf.connurl_status = NATS_CONNECTION_CLOSED;
	nf.reconnected_cb(nats_pool_get(), NULL);
	n = nats_ut_log_raw(raw, sizeof raw);
	return n == strlen("NATS pool: reconnected to \n")
		&& memcmp(raw, "NATS pool: reconnected to \n", n) == 0;
}

static int s_reconnect_log_redacted(void)
{
	if (!open_js())
		return 0;
	nats_ut_log_clear();
	nf.connurl = "nats://bob:s3cr3t@n1.example.test:4222";
	nf.reconnected_cb(nats_pool_get(), NULL);
	return strstr(nats_ut_log(), "[redacted]@n1.example.test:4222") != NULL
		&& strstr(nats_ut_log(), "s3cr3t") == NULL;
}

void nats_ut_pool_kv_cache(void)
{
	nats_ut_run("a bucket is bound once and then served from the cache",
		s_bound_once);
	nats_ut_run("a bucket that does not exist is created, then cached",
		s_missing_bucket_created);
	nats_ut_run("a created bucket has the settings libnats gives one",
		s_created_as_a_bucket);
	nats_ut_run("a created bucket lets a delete marker expire",
		s_created_with_msg_ttl);
	nats_ut_run("a bucket another process has just created is bound",
		s_created_by_another);
	nats_ut_run("a name libnats refuses does not become a stream",
		s_refused_name_not_created);
	nats_ut_run("history over 64: refused, as by libnats",
		s_history_over_64_refused);
	nats_ut_run("bucket flags: asked once, again on request",
		s_flags);
	nats_ut_run("bucket flags: no answer means none, until a reconnect",
		s_flags_no_answer);
	nats_ut_run("17th bucket: refused without a broker call",
		s_cache_full_refused_not_leaked);
	nats_ut_run("no answer to the bind: the bucket is not created",
		s_no_answer_not_created);
	nats_ut_run("no answer to the bind: the next calls do not wait again",
		s_no_answer_not_repeated);
	nats_ut_run("no answer for one bucket: another one is opened meanwhile",
		s_no_answer_other_bucket_opened);
	nats_ut_run("no answer for many buckets: a pause for each",
		s_no_answer_many_buckets);
	nats_ut_run("no answer to the create: the next call does not wait again",
		s_no_answer_to_create_not_repeated);
	nats_ut_run("no answer: a cached handle is still served",
		s_no_answer_cached_still_served);
	nats_ut_run("no answer: asked again at once after a reconnect",
		s_no_answer_forgotten_by_reconnect);
	nats_ut_run("bucket refused by the broker: asked again at each call",
		s_refusal_asked_again);
	nats_ut_run("after a reconnect the handles are destroyed and bound again",
		s_reconnect_rebinds);
	nats_ut_run("a disconnect destroys no handle: the epoch has not moved",
		s_disconnect_keeps_handles);
	nats_ut_run("disconnected: no handle and no broker call",
		s_disconnected_no_broker_call);
	nats_ut_run("broker down at startup: no broker call until it connects",
		s_broker_down_at_start_no_broker_call);
	nats_ut_run("NULL, empty and over-long bucket names are refused",
		s_bad_names);
	nats_ut_run("no handle without a registered pool", s_no_connection_no_handle);
	nats_ut_run("reconnect log line when libnats gives no URL",
		s_reconnect_log_without_url);
	nats_ut_run("reconnect log line: credentials of the URL redacted",
		s_reconnect_log_redacted);
}
