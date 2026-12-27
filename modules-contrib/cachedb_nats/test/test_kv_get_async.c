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
 */

/*
 * async(nats_kv_get(bucket, key, $value, [$revision])): the read is a
 * JetStream direct get sent through nats_consumer's async nats_request()
 * (here a fake of its API).  The key travels in the request body, so the
 * subject stays short whatever the key; the reply maps to the return codes
 * of the blocking nats_kv_get().
 */

#include <tap.h>
#include <string.h>
#include <stdio.h>

#include "../../../async.h"
#include "../../../pvar.h"
#include "../../../mem/mem.h"
#include "../cachedb_nats_native.h"
#include "../cachedb_nats_dbase.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

extern int (*cn_ut_pv_set_value)(struct sip_msg *msg, pv_spec_p sp, int op,
	pv_value_t *value);

#define VAL_PV ((pv_spec_t *)0x5001)
#define REV_PV ((pv_spec_t *)0x5002)
#define FAKE_FD 77
#define FAKE_PARAM ((void *)0xABC)

static struct {
	int n_req, n_resume, sync_rc, resume_rc, pending;
	char subj[300], body[1200];
	int tmo;
	const char *data;
	int data_len;
	const char *hdr_name[4], *hdr_val[4];
	/* what the pvars received */
	char val[64];
	int val_len, n_val, rev, n_rev;
} f;

static int f_resume(int fd, struct sip_msg *msg, void *param)
{
	(void)msg;
	f.n_resume++;
	if (fd != FAKE_FD || param != FAKE_PARAM)
		return -100;
	if (f.pending > 0) {
		f.pending--;
		async_status = ASYNC_CONTINUE;
		return 0;
	}
	async_status = ASYNC_DONE_CLOSE_FD;
	return f.resume_rc;
}

static int f_request(struct sip_msg *msg, async_ctx *ctx, str *subject,
	str *payload, int *timeout_ms)
{
	(void)msg;
	f.n_req++;
	snprintf(f.subj, sizeof f.subj, "%.*s", subject->len, subject->s);
	snprintf(f.body, sizeof f.body, "%.*s", payload->len, payload->s);
	f.tmo = timeout_ms ? *timeout_ms : -1;
	if (f.sync_rc) {
		async_status = ASYNC_NO_IO;
		return f.sync_rc;
	}
	async_status = FAKE_FD;
	ctx->resume_f = (void *)f_resume;
	ctx->resume_param = FAKE_PARAM;
	return 1;
}

static int f_data(str *data)
{
	data->s = (char *)f.data;
	data->len = f.data_len;
	return 0;
}

static int f_hdr(const str *name, str *value)
{
	int i;
	for (i = 0; i < 4 && f.hdr_name[i]; i++)
		if ((int)strlen(f.hdr_name[i]) == name->len &&
				!strncasecmp(f.hdr_name[i], name->s, name->len)) {
			value->s = (char *)f.hdr_val[i];
			value->len = (int)strlen(f.hdr_val[i]);
			return 1;
		}
	return 0;
}

static int f_pv(struct sip_msg *msg, pv_spec_p sp, int op, pv_value_t *v)
{
	(void)msg; (void)op;
	if (sp == VAL_PV) {
		f.n_val++;
		f.val_len = v->rs.len;
		memcpy(f.val, v->rs.s, v->rs.len < (int)sizeof f.val ? v->rs.len : (int)sizeof f.val);
	} else if (sp == REV_PV) {
		f.n_rev++;
		f.rev = (v->flags & PV_VAL_INT) ? v->ri : -1;
	}
	return 0;
}

/* start the read, then resume it until done; returns the resume's rc
 * (or the start's when nothing was left pending) */
static int get(const char *bucket, const char *key, int key_len, int *start_rc)
{
	str b = { (char *)bucket, (int)strlen(bucket) }, k = { (char *)key, key_len };
	async_ctx ctx;
	int rc, guard = 0;
	int (*resume)(int, struct sip_msg *, void *);

	memset(&ctx, 0, sizeof ctx);
	f.n_val = f.n_rev = 0;
	f.val_len = -1;
	rc = w_nats_kv_get_async(NULL, &ctx, &b, &k, VAL_PV, REV_PV);
	if (start_rc)
		*start_rc = rc;
	if (async_status < 0 || !ctx.resume_f)
		return rc;    /* finished at once: rc is the script's result */
	resume = (int (*)(int, struct sip_msg *, void *))ctx.resume_f;
	do {
		rc = resume(FAKE_FD, NULL, ctx.resume_param);
	} while (async_status == ASYNC_CONTINUE && ++guard < 10);
	return rc;
}

static void reply(int rc, const char *data, int len, const char *h0,
	const char *v0, const char *h1, const char *v1)
{
	memset(f.hdr_name, 0, sizeof f.hdr_name);
	f.resume_rc = rc;
	f.data = data;
	f.data_len = len;
	f.hdr_name[0] = h0; f.hdr_val[0] = v0;
	f.hdr_name[1] = h1; f.hdr_val[1] = v1;
}

void cn_ut_kv_get_async(void)
{
	int (*real_pv)(struct sip_msg *, pv_spec_p, int, pv_value_t *) = cn_ut_pv_set_value;
	nats_consumer_api_t saved = cdbn_nc;
	int saved_bound = cdbn_nc_bound, rc, start, n;
	long pkg0;
	char want[1100], longkey[600];

	memset(&f, 0, sizeof f);
	cdbn_nc.request_async = f_request;
	cdbn_nc.reply_data = f_data;
	cdbn_nc.reply_hdr = f_hdr;
	cdbn_nc_bound = 1;
	cn_ut_pv_set_value = f_pv;
	pkg0 = PKG_GET_USED();

	diag("found:");
	reply(1, "v1", 2, "Nats-Sequence", "42", NULL, NULL);
	rc = get("b1", "k.1", 3, &start);
	ok(start == 1 && f.n_req == 1, "kv_get_async: the read is sent once (start rc %d)", start);
	ok(!strcmp(f.subj, "$JS.API.DIRECT.GET.KV_b1"),
		"kv_get_async: to the bucket's direct-get subject (%s)", f.subj);
	ok(!strcmp(f.body, "{\"last_by_subj\":\"$KV.b1.k.1\"}"),
		"kv_get_async: the key in the body (%s)", f.body);
	ok(f.tmo == nats_pool_kv_op_timeout_ms, "kv_get_async: with kv_op_timeout_ms");
	ok(rc == 1 && f.n_val == 1 && f.val_len == 2 && !memcmp(f.val, "v1", 2),
		"kv_get_async: a found key sets the value (rc %d)", rc);
	ok(f.n_rev == 1 && f.rev == 42, "kv_get_async: and the revision from Nats-Sequence");

	reply(1, "a\0b", 3, "Nats-Sequence", "7", NULL, NULL);
	rc = get("b1", "k", 1, NULL);
	ok(rc == 1 && f.val_len == 3 && !memcmp(f.val, "a\0b", 3),
		"kv_get_async: a value with an embedded NUL keeps all its bytes");

	snprintf(want, sizeof want, "$JS.API.DIRECT.GET.KV_%s", kv_bucket);
	reply(1, "x", 1, "Nats-Sequence", "1", NULL, NULL);
	rc = get("", "k", 1, NULL);
	ok(rc == 1 && !strcmp(f.subj, want), "kv_get_async: an empty bucket is kv_bucket (%s)", f.subj);

	diag("not found / deleted / expired:");
	reply(1, "", 0, "Status", "404", "Description", "Message Not Found");
	rc = get("b1", "k", 1, NULL);
	ok(rc == -2 && f.n_val == 0, "kv_get_async: Status 404 is not found, no value set (rc %d)", rc);
	reply(1, "", 0, "KV-Operation", "DEL", "Nats-Sequence", "9");
	ok(get("b1", "k", 1, NULL) == -2 && f.n_val == 0, "kv_get_async: a delete marker is not found");
	reply(1, "", 0, "KV-Operation", "PURGE", "Nats-Sequence", "9");
	ok(get("b1", "k", 1, NULL) == -2, "kv_get_async: a purge marker is not found");
	reply(1, "", 0, "Nats-Marker-Reason", "MaxAge", "Nats-Sequence", "9");
	ok(get("b1", "k", 1, NULL) == -2, "kv_get_async: an expiry marker is not found");

	diag("errors:");
	reply(1, "", 0, "Status", "503", NULL, NULL);
	ok(get("b1", "k", 1, NULL) == -1 && f.n_val == 0,
		"kv_get_async: another status (503: no direct get) is an error");
	reply(-1, NULL, 0, NULL, NULL, NULL, NULL);
	ok(get("b1", "k", 1, NULL) == -1, "kv_get_async: a timeout is an error");
	reply(-2, NULL, 0, NULL, NULL, NULL, NULL);
	ok(get("b1", "k", 1, NULL) == -1,
		"kv_get_async: a lost connection (-2 from nats_request) is an error, not 'not found'");
	f.sync_rc = -2;
	rc = get("b1", "k", 1, &start);
	ok(rc == -1 && async_status == ASYNC_NO_IO,
		"kv_get_async: a request refused at once (broker down) is an error too (rc %d)", rc);
	f.sync_rc = -5;
	ok(get("b1", "k", 1, NULL) == -1, "kv_get_async: as is a full request pool");
	f.sync_rc = 0;

	diag("pending:");
	f.pending = 2;
	n = f.n_resume;
	reply(1, "late", 4, "Nats-Sequence", "3", NULL, NULL);
	rc = get("b1", "k", 1, NULL);
	ok(rc == 1 && f.n_resume - n == 3 && f.val_len == 4,
		"kv_get_async: a resume before the reply waits for the next one");

	diag("refused before any request:");
	n = f.n_req;
	ok(get("b1", "", 0, NULL) == -1, "kv_get_async: an empty key is refused");
	ok(get("b1", "a b", 3, NULL) == -1, "kv_get_async: a key with a space is refused");
	ok(get("b1", "a\0b", 3, NULL) == -1, "kv_get_async: a key with an embedded NUL is refused");
	ok(get("b1", "a.*", 3, NULL) == -1 && get("b1", "a.>", 3, NULL) == -1,
		"kv_get_async: wildcard keys are refused");
	memset(longkey, 'k', sizeof longkey);
	ok(get("b1", longkey, 512, NULL) == -1, "kv_get_async: a key over 511 bytes is refused");
	ok(f.n_req == n, "kv_get_async: none of them sent a request");
	cdbn_nc_bound = 0;
	ok(get("b1", "k", 1, NULL) == -1 && f.n_req == n,
		"kv_get_async: without nats_consumer it fails without a request");
	cdbn_nc_bound = 1;

	diag("adversarial keys:");
	reply(1, "x", 1, "Nats-Sequence", "1", NULL, NULL);
	ok(get("b1", "a\\b", 3, NULL) == 1 &&
		!strcmp(f.body, "{\"last_by_subj\":\"$KV.b1.a\\\\b\"}"),
		"kv_get_async: a backslash in the key is escaped in the JSON body (%s)", f.body);
	ok(get("b1", longkey, 511, NULL) == 1 && strlen(f.subj) < 64,
		"kv_get_async: a 511-byte key is sent; the subject stays short");

	ok(PKG_GET_USED() == pkg0, "kv_get_async: pkg balance back to its start");

	cn_ut_pv_set_value = real_pv;
	cdbn_nc = saved;
	cdbn_nc_bound = saved_bound;
}
