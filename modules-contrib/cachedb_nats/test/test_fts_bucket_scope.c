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
 * The search index (cachedb_nats_fts) describes kv_bucket only.  A group
 * whose cachedb_url names another bucket must not query, feed, evict or
 * resolve keys through it: its non-PK queries scan its own bucket, its
 * writes leave the index alone, and its non-PK updates are refused.  A
 * group on kv_bucket keeps using the index.  On fakes (index binds on,
 * cn_ut_fake.h); the suite's kv_bucket is "unit_tests".
 */

#include <tap.h>
#include <string.h>
#include <nats/nats.h>

#include "../../../cachedb/cachedb.h"
#include "../../../cachedb/cachedb_dict.h"
#include "../cachedb_nats.h"
#include "../cachedb_nats_json.h"

#include "cn_ut.h"
#include "cn_ut_fake.h"

void cn_ut_fts_bucket_scope(void)
{
	static char *other_keys[] = { "json_bob" };
	cachedb_con con;
	nats_cachedb_con ncon;
	cdb_filter_t f, pk;
	cdb_dict_t pairs;
	cdb_res_t res;
	int rc;

	cn_ut_fake_begin();
	memset(&con, 0, sizeof con);
	memset(&ncon, 0, sizeof ncon);
	ncon.kv = (kvStore *)cn_ut_fake_kv();
	ncon.bucket_name = "other";
	con.data = &ncon;
	memset(&f, 0, sizeof f);
	f.key.name.s = "domain";
	f.key.name.len = 6;
	f.op = CDB_OP_EQ;
	f.val.is_str = 1;
	f.val.s.s = "example.com";
	f.val.s.len = 11;
	memset(&pk, 0, sizeof pk);
	pk.key.name.s = "aor";
	pk.key.name.len = 3;
	pk.key.is_pk = 1;
	pk.op = CDB_OP_EQ;
	pk.val.is_str = 1;
	pk.val.s.s = "alice";
	pk.val.s.len = 5;
	INIT_LIST_HEAD(&pairs);
	cdb_dict_add_int32(&pairs, "x", 1, 5);

	/* the index would answer json_bob (a kv_bucket row); bucket "other"
	 * holds json_alice */
	cf.match[0] = other_keys[0];
	cf.n_match = 1;
	cf.get.status = NATS_NOT_FOUND;
	cf.next[0].status = NATS_OK;
	cf.next[0].key = "json_alice";
	cf.next[0].op = kvOp_Put;
	cf.next[0].val = "{\"domain\":\"example.com\"}";
	cf.next[0].val_len = (int)strlen(cf.next[0].val);
	cf.next[1].status = NATS_OK;            /* end of the initial data */
	cf.n_next = 2;
	rc = nats_cache_query(&con, &f, &res);
	ok(rc == 0 && res.count == 1 && strstr(cf.seq, "query,") == NULL &&
		strstr(cf.seq, "watch") != NULL,
		"fts_bucket_scope: non-PK query on another bucket scans it, the index "
		"is not asked (rc %d, rows %d, %s)", rc, res.count, cf.seq);
	ok(strstr(cf.seq, "remove") == NULL && strstr(cf.seq, "json_bob") == NULL,
		"fts_bucket_scope: ... nothing of kv_bucket's is fetched or evicted");
	cdb_free_rows(&res);

	cf.seq[0] = '\0';
	rc = nats_cache_update(&con, &pk, &pairs);
	ok(rc == 0 && strstr(cf.seq, "create:json_alice,") != NULL &&
		strstr(cf.seq, "add:") == NULL && strstr(cf.seq, "remove_fields:") == NULL,
		"fts_bucket_scope: PK update on another bucket leaves the index alone "
		"(rc %d, %s)", rc, cf.seq);

	cf.seq[0] = '\0';
	rc = nats_cache_update(&con, &f, &pairs);
	ok(rc == -1 && cf.seq[0] == '\0' &&
		strstr(cn_ut_fake_log(), "covers kv_bucket 'unit_tests' only") != NULL,
		"fts_bucket_scope: non-PK update on another bucket is refused before "
		"any index or KV call (rc %d, %s)", rc, cf.seq);

	diag("a group on kv_bucket keeps the index:");
	ncon.bucket_name = "unit_tests";
	cf.seq[0] = '\0';
	rc = nats_cache_update(&con, &pk, &pairs);
	ok(rc == 0 && strstr(cf.seq, "add:json_alice,") != NULL,
		"fts_bucket_scope: PK update on kv_bucket feeds the index (rc %d, %s)",
		rc, cf.seq);

	cf.seq[0] = '\0';
	cf.get.status = NATS_OK;
	cf.get.val = "{\"domain\":\"example.com\"}";
	cf.get.val_len = (int)strlen(cf.get.val);
	rc = nats_cache_query(&con, &f, &res);
	ok(rc == 0 && res.count == 1 && strstr(cf.seq, "query,get:json_bob,") != NULL,
		"fts_bucket_scope: non-PK query on kv_bucket uses the index (rc %d, %s)",
		rc, cf.seq);
	cdb_free_rows(&res);
	cdb_free_entries(&pairs, NULL);
	cn_ut_fake_end();
}
