/*
 * Copyright (C) 2026 OpenSIPS Solutions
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

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>
#include <math.h>

#include "../../dprint.h"
#include "../../mem/mem.h"
#include "../../ut.h"
#include "../../sha1.h"
#include "../../globals.h"
#include "../../config.h"
#include "../../db/db.h"
#include "../../db/db_ut.h"
#include "../../db/db_pool.h"
#include "db_redis.h"
#include "redis_con.h"
#include "schema.h"
#include "dbase.h"

#define RDB_KEY_MAX    320   /* longer row keys are allocated */
#define RDB_CAS_TRIES  4     /* writes of a row that changes under the filter */
#define RDB_IDX_RAW    64    /* longer indexed values are keyed by their SHA1 */
#define RDB_BAD_SEEN   64    /* bad stored values a process remembers */
#define RDB_IBATCH     16    /* index entry changes run in one pipeline */

/* the column has an equality or a range index */
#define RDB_HAS_IDX(_col) ((_col)->indexed || (_col)->ranged)

enum rdb_opc {
	RDB_OP_EQ, RDB_OP_LT, RDB_OP_GT, RDB_OP_LEQ, RDB_OP_GEQ, RDB_OP_NEQ
};

struct rdb_filter {
	int col;                /* schema column index */
	enum rdb_opc op;
	int null;               /* the caller's value is SQL NULL */
	struct rdb_cell cell;
	char buf[RDB_NUM_MAX];
};

/* the rows a query, update or delete addresses */
struct rdb_op {
	struct rdb_schema *sch;
	struct rdb_filter *flt;
	int nf;
	int is_or;
	int nguard;             /* filters on a column other than the pk */
};

struct rdb_key {
	str k;
	char buf[RDB_KEY_MAX];
};

struct rdb_row {
	const struct rdb_schema *sch;
	const str *key;
	redisReply *hg;         /* HGETALL reply, NULL if the row was not read */
};

typedef int (*rdb_row_cb)(struct redis_con *con, const struct rdb_op *op,
		struct rdb_row *row, void *arg);

struct rdb_script {
	const char *src;
	char sha[41];
};

/* every script: ARGV = ni, ni field names, then its own arguments; the
 * reply is {status, the ni fields as they were before the write} */
#define RDB_LUA_OLD \
	"local k,ni=KEYS[1],tonumber(ARGV[1]) local o={} " \
	"if ni>0 then o=redis.call('HMGET',k,unpack(ARGV,2,ni+1)) end " \
	"local p=ni+2 "

/* insert: field, value, ...; status 0 when the row exists */
static struct rdb_script rdb_lua_insert = {
	RDB_LUA_OLD
	"if redis.call('EXISTS',k)==1 then return {0,o} end "
	"redis.call('HSET',k,unpack(ARGV,p)) return {1,o}", ""};

/* replace: field, value, ... */
static struct rdb_script rdb_lua_replace = {
	RDB_LUA_OLD
	"redis.call('DEL',k) "
	"redis.call('HSET',k,unpack(ARGV,p)) return {1,o}", ""};

/* insert_update: nset, ndel, set pairs, fields to delete, then the pairs
 * (column defaults) written only when the row is new: status 2 */
static struct rdb_script rdb_lua_upsert = {
	RDB_LUA_OLD
	"local ns,nd=tonumber(ARGV[p]),tonumber(ARGV[p+1]) p=p+2 "
	"local new=redis.call('EXISTS',k)==0 "
	"redis.call('HSET',k,unpack(ARGV,p,p+2*ns-1)) p=p+2*ns "
	"if nd>0 then redis.call('HDEL',k,unpack(ARGV,p,p+nd-1)) p=p+nd end "
	"if new and p<=#ARGV then redis.call('HSET',k,unpack(ARGV,p)) end "
	"return {new and 2 or 1,o}", ""};

/* a guard is (field, "1"|"0" = present|absent, value as it was read) */
#define RDB_LUA_GUARDS \
	"if redis.call('EXISTS',k)==0 then return {0,o} end " \
	"for i=1,ng do local v=redis.call('HGET',k,ARGV[p]) " \
	"if ARGV[p+1]=='0' then if v then return {-1,o} end " \
	"elseif v~=ARGV[p+2] then return {-1,o} end p=p+3 end "

/* update: nguard, nset, guards, set pairs, fields to delete;
 * status 1 = written, 0 = no such row, -1 = a guarded field changed */
static struct rdb_script rdb_lua_update = {
	RDB_LUA_OLD
	"local ng,ns=tonumber(ARGV[p]),tonumber(ARGV[p+1]) p=p+2 "
	RDB_LUA_GUARDS
	"if ns>0 then redis.call('HSET',k,unpack(ARGV,p,p+2*ns-1)) p=p+2*ns end "
	"if p<=#ARGV then redis.call('HDEL',k,unpack(ARGV,p)) end "
	"return {1,o}", ""};

/* delete: nguard, guards; status as the update script */
static struct rdb_script rdb_lua_delete = {
	RDB_LUA_OLD
	"local ng=tonumber(ARGV[p]) p=p+1 "
	RDB_LUA_GUARDS
	"redis.call('DEL',k) return {1,o}", ""};


db_con_t* db_redis_init(const str* _url)
{
	return db_do_init(_url, (void *)db_redis_new_connection);
}

void db_redis_close(db_con_t* _h)
{
	db_do_close(_h, db_redis_free_connection);
}

int db_redis_use_table(db_con_t* _h, const str* _t)
{
	if (db_use_table(_h, _t) < 0)
		return -1;
	/* the name stays set: a later call fails in rdb_get_schema() */
	if (!rdb_table_name_ok(_t)) {
		LM_ERR("table name <%.*s> cannot be used with db_redis\n",
			_t->len, _t->s);
		return -1;
	}
	return 0;
}

int db_redis_free_result(db_con_t* _h, db_res_t* _r)
{
	if (!_r)
		return -1;
	return db_free_result(_r);
}


static int rdb_parse_opc(const db_op_t op, enum rdb_opc *out)
{
	if (!op || strcmp(op, OP_EQ) == 0)
		*out = RDB_OP_EQ;
	else if (strcmp(op, OP_LT) == 0)
		*out = RDB_OP_LT;
	else if (strcmp(op, OP_GT) == 0)
		*out = RDB_OP_GT;
	else if (strcmp(op, OP_LEQ) == 0)
		*out = RDB_OP_LEQ;
	else if (strcmp(op, OP_GEQ) == 0)
		*out = RDB_OP_GEQ;
	else if (strcmp(op, OP_NEQ) == 0)
		*out = RDB_OP_NEQ;
	else {
		LM_ERR("unsupported operator <%s>\n", op);
		return -1;
	}
	return 0;
}


/* a caller's non-NULL value as a value of the column; text for a number
 * column is parsed, numbers for a text column are printed into buf */
static int rdb_val2cell(const struct rdb_col *col, const db_val_t *v,
		struct rdb_cell *c, char *buf)
{
	long long n = 0;
	double d;
	str t;

	switch (VAL_TYPE(v)) {
	case DB_INT:
		/* an int for an unsigned column carries the unsigned bits */
		n = col->is_unsigned ? (long long)(unsigned int)VAL_INT(v) :
			(long long)VAL_INT(v);
		break;
	case DB_BITMAP:
		n = (col->type == DB_INT && !col->is_unsigned) ?
			(long long)(int)VAL_BITMAP(v) : (long long)VAL_BITMAP(v);
		break;
	case DB_BIGINT:
		n = VAL_BIGINT(v);
		break;
	case DB_DATETIME:
		n = (long long)VAL_TIME(v);
		break;
	case DB_DOUBLE:
		d = VAL_DOUBLE(v);
		if (!isfinite(d))
			goto bad;
		if (col->type == DB_DOUBLE) {
			c->d = d;
			return 0;
		}
		if (col->type == DB_STRING || col->type == DB_BLOB) {
			c->s.s = buf;
			c->s.len = rdb_double2str(d, buf);
			return 0;
		}
		if (d < -9.2e18 || d > 9.2e18 || d != (double)(long long)d)
			goto bad;
		n = (long long)d;
		break;
	case DB_STRING:
		t.s = (char *)VAL_STRING(v);
		t.len = t.s ? strlen(t.s) : 0;
		goto text;
	case DB_STR:
		t = VAL_STR(v);
		goto text;
	case DB_BLOB:
		t = VAL_BLOB(v);
		goto text;
	default:
		LM_ERR("unsupported value type %d\n", VAL_TYPE(v));
		return -1;
	}

	switch (col->type) {
	case DB_INT:
		if (col->is_unsigned ? (n < 0 || n > UINT_MAX) :
		(n < INT_MIN || n > INT_MAX))
			goto bad;
		/* fall through */
	case DB_BIGINT:
	case DB_DATETIME:
		c->ll = n;
		return 0;
	case DB_DOUBLE:
		c->d = (double)n;
		return 0;
	default:
		c->s.s = buf;
		c->s.len = snprintf(buf, RDB_NUM_MAX, "%lld", n);
		return 0;
	}

text:
	if (!t.s || t.len <= 0) {
		t.s = "";
		t.len = 0;
	}
	if (rdb_str2cell(col, t.s, t.len, c) == 0)
		return 0;
bad:
	LM_ERR("value for column <%s> is not a value of its type\n",
		col->name.s);
	return -1;
}

/* same, as the stored text; numbers are printed into buf */
static int rdb_val2stored(const struct rdb_col *col, const db_val_t *v,
		char *buf, str *out)
{
	struct rdb_cell cell;

	if (rdb_val2cell(col, v, &cell, buf) < 0)
		return -1;
	rdb_cell2str(col, &cell, buf, out);
	return 0;
}


/* "<table>:<pk value>"; release with rdb_key_free() */
static int rdb_row_key(const str *table, const str *pkval,
		struct rdb_key *key)
{
	key->k.len = table->len + 1 + pkval->len;
	key->k.s = key->buf;
	if (key->k.len > RDB_KEY_MAX) {
		key->k.s = pkg_malloc(key->k.len);
		if (!key->k.s) {
			LM_ERR("no more pkg memory for a row key\n");
			return -1;
		}
	}
	memcpy(key->k.s, table->s, table->len);
	key->k.s[table->len] = ':';
	if (pkval->len)
		memcpy(key->k.s + table->len + 1, pkval->s, pkval->len);
	return 0;
}

static inline void rdb_key_free(struct rdb_key *key)
{
	if (key->k.s != key->buf)
		pkg_free(key->k.s);
}


/* 0 and the value of a field of a HGETALL reply, -1 if it has none */
static int rdb_reply_field(redisReply *hg, const str *name, str *out)
{
	size_t i;

	for (i = 0; i+1 < hg->elements; i += 2) {
		if (hg->element[i]->type != REDIS_REPLY_STRING)
			continue;
		if ((int)hg->element[i]->len == name->len &&
		memcmp(hg->element[i]->str, name->s, name->len) == 0) {
			if (hg->element[i+1]->type != REDIS_REPLY_STRING)
				return -1;
			out->s = hg->element[i+1]->str;
			out->len = hg->element[i+1]->len;
			return 0;
		}
	}
	return -1;
}


/* stored text of a column: 1, or 0 for SQL NULL. The pk is the key suffix;
 * a NOT NULL column without a field reads as its default */
static int rdb_row_field(const struct rdb_row *row, int c, str *out)
{
	const struct rdb_col *col = &row->sch->cols[c];

	if (c == row->sch->pk) {
		out->s = row->key->s + row->sch->table.len + 1;
		out->len = row->key->len - row->sch->table.len - 1;
		return 1;
	}
	if (rdb_reply_field(row->hg, &col->name, out) == 0)
		return 1;
	if (!col->nullable && col->def.s) {
		*out = col->def;
		return 1;
	}
	return 0;
}

/* same as a typed value; a stored text that does not fit the column type
 * is read as NULL and logged, as an error once per process and value */
static int rdb_row_cell(const struct rdb_row *row, int c,
		struct rdb_cell *cell)
{
	static unsigned int seen[RDB_BAD_SEEN];
	unsigned int h = 2166136261u;
	char text[65];
	str f;
	int i;

	if (!rdb_row_field(row, c, &f))
		return 0;
	if (rdb_str2cell(&row->sch->cols[c], f.s, f.len, cell) == 0)
		return 1;

	for (i = 0; i < row->key->len; i++)
		h = (h ^ (unsigned char)row->key->s[i]) * 16777619u;
	for (i = 0; i < f.len; i++)
		h = (h ^ (unsigned char)f.s[i]) * 16777619u;
	h = ((h ^ (unsigned int)c) * 16777619u) | 1;

	if (seen[h % RDB_BAD_SEEN] == h) {
		LM_DBG("row <%.*s>: bad stored value of column <%s>, reported "
			"before\n", row->key->len, row->key->s,
			row->sch->cols[c].name.s);
		return 0;
	}
	seen[h % RDB_BAD_SEEN] = h;

	for (i = 0; i < f.len && i < (int)sizeof(text) - 1; i++)
		text[i] = (f.s[i] >= 32 && f.s[i] < 127) ? f.s[i] : '?';
	text[i] = 0;
	LM_ERR("table <%.*s>, row <%.*s>: stored value <%s>%s of column <%s> "
		"does not fit the column type, read as NULL (logged once per "
		"process)\n",
		row->sch->table.len, row->sch->table.s, row->key->len,
		row->key->s, text, i < f.len ? "..." : "",
		row->sch->cols[c].name.s);
	return 0;
}


/* 1 match, 0 no match. NULL matches nothing but "= NULL" (IS NULL);
 * "!= NULL" is IS NOT NULL */
static int rdb_eval_one(const struct rdb_row *row, const struct rdb_filter *f)
{
	struct rdb_cell cell;
	int c, have;

	have = rdb_row_cell(row, f->col, &cell);
	if (f->null)
		return f->op == RDB_OP_EQ ? !have :
			f->op == RDB_OP_NEQ ? have : 0;
	if (!have)
		return 0;

	c = rdb_cell_cmp(&row->sch->cols[f->col], &cell, &f->cell);
	switch (f->op) {
	case RDB_OP_EQ:  return c == 0;
	case RDB_OP_NEQ: return c != 0;
	case RDB_OP_LT:  return c < 0;
	case RDB_OP_GT:  return c > 0;
	case RDB_OP_LEQ: return c <= 0;
	case RDB_OP_GEQ: return c >= 0;
	}
	return 0;
}

static int rdb_eval(const struct rdb_row *row, const struct rdb_op *op)
{
	int i, m;

	for (i = 0; i < op->nf; i++) {
		m = rdb_eval_one(row, &op->flt[i]);
		if (op->is_or && m)
			return 1;
		if (!op->is_or && !m)
			return 0;
	}
	return (op->is_or && op->nf) ? 0 : 1;
}


static int rdb_op_init(struct rdb_op *op, struct rdb_schema *sch,
		const db_key_t* _k, const db_op_t* _op, const db_val_t* _v,
		int _n, int is_or)
{
	struct rdb_filter *f;
	int i;

	memset(op, 0, sizeof *op);
	op->sch = sch;
	op->is_or = is_or;
	if (_n <= 0)
		return 0;
	if (!_k || !_v) {
		LM_ERR("filter columns without names or values\n");
		return -1;
	}

	op->flt = pkg_malloc(_n * sizeof *op->flt);
	if (!op->flt) {
		LM_ERR("no more pkg memory for the filters\n");
		return -1;
	}
	for (i = 0; i < _n; i++) {
		f = &op->flt[i];
		f->col = rdb_schema_col(sch, _k[i]);
		if (f->col < 0) {
			LM_ERR("unknown column <%.*s> in table <%.*s>\n",
				_k[i]->len, _k[i]->s, sch->table.len, sch->table.s);
			goto error;
		}
		if (rdb_parse_opc(_op ? _op[i] : NULL, &f->op) < 0)
			goto error;
		f->null = VAL_NULL(&_v[i]);
		if (!f->null &&
		rdb_val2cell(&sch->cols[f->col], &_v[i], &f->cell, f->buf) < 0)
			goto error;
		if (f->col != sch->pk)
			op->nguard++;
	}
	op->nf = _n;
	return 0;

error:
	pkg_free(op->flt);
	op->flt = NULL;
	return -1;
}

static inline void rdb_op_free(struct rdb_op *op)
{
	if (op->flt)
		pkg_free(op->flt);
}


/* number of filters that name a row by key, the first in *first: one
 * "pk = v" under AND, or an OR list of nothing but "pk = v"; 0 = scan */
static int rdb_pk_direct(const struct rdb_op *op, int *first)
{
	const struct rdb_filter *f;
	int i;

	for (i = 0; i < op->nf; i++) {
		f = &op->flt[i];
		if (f->col == op->sch->pk && f->op == RDB_OP_EQ && !f->null) {
			if (!op->is_or || op->nf == 1) {
				*first = i;
				return 1;
			}
		} else if (op->is_or && op->nf > 1) {
			return 0;
		}
	}
	if (!op->is_or || op->nf <= 1)
		return 0;
	*first = 0;
	return op->nf;
}


/* HGETALL of a row: an array reply (empty: no such row), NULL on failure */
static redisReply *rdb_fetch_row(struct redis_con *con, const str *rowkey)
{
	const char *argv[2];
	size_t argvlen[2];
	redisReply *reply;

	argv[0] = "HGETALL"; argvlen[0] = 7;
	argv[1] = rowkey->s; argvlen[1] = rowkey->len;

	reply = rdb_cmd_key(con, rowkey, 2, argv, argvlen);
	if (reply && reply->type != REDIS_REPLY_ARRAY) {
		LM_ERR("HGETALL <%.*s> failed: %s\n", rowkey->len, rowkey->s,
			reply->type == REDIS_REPLY_ERROR ? reply->str :
			"unexpected reply type");
		freeReplyObject(reply);
		return NULL;
	}
	return reply;
}


/* read one row unless noread, check it against the filters, call cb */
static int rdb_visit(struct redis_con *con, const struct rdb_op *op,
		const str *key, int noread, rdb_row_cb cb, void *arg)
{
	struct rdb_row row;
	int rc;

	row.sch = op->sch;
	row.key = key;
	row.hg = NULL;
	if (noread)
		return cb(con, op, &row, arg);

	row.hg = rdb_fetch_row(con, key);
	if (!row.hg)
		return -1;
	rc = row.hg->elements ? rdb_eval(&row, op) : 0;
	if (rc > 0)
		rc = cb(con, op, &row, arg);
	freeReplyObject(row.hg);
	return rc;
}


/* HGETALL of n <= RDB_PIPE_MAX rows, one round trip per node: hg[i] is an
 * array reply to free (empty: no such row); -1 and nothing to free if not */
static int rdb_fetch_rows(struct redis_con *con, int n, const str *keys,
		redisReply **hg)
{
	static const char *argv[2] = {"HGETALL", NULL};
	static const size_t argvlen[2] = {7, 0};
	struct rdb_pcmd cmd[RDB_PIPE_MAX];
	int i, rc;

	for (i = 0; i < n; i++) {
		cmd[i].key = keys[i];
		cmd[i].argc = 2;
		cmd[i].argv = argv;
		cmd[i].argvlen = argvlen;
	}
	rc = rdb_cmd_pipe(con, cmd, n);
	for (i = 0; i < n; i++) {
		hg[i] = cmd[i].reply;
		if (!hg[i] || hg[i]->type == REDIS_REPLY_ARRAY)
			continue;
		LM_ERR("HGETALL <%.*s> failed: %s\n", keys[i].len, keys[i].s,
			hg[i]->type == REDIS_REPLY_ERROR ? hg[i]->str :
			"unexpected reply type");
		rc = -1;
	}
	for (i = 0; rc < 0 && i < n; i++)
		if (hg[i])
			freeReplyObject(hg[i]);
	return rc;
}

/* the row keys "<table>:<pk>" of n pks, in one buffer to pkg_free() */
static char *rdb_row_keys(const str *table, int n, const str *pk, str *keys)
{
	char *buf, *p;
	int i, len = 0;

	for (i = 0; i < n; i++)
		len += table->len + 1 + pk[i].len;
	p = buf = pkg_malloc(len + 1);
	if (!buf) {
		LM_ERR("no more pkg memory for row keys\n");
		return NULL;
	}
	for (i = 0; i < n; i++) {
		keys[i].s = p;
		keys[i].len = table->len + 1 + pk[i].len;
		memcpy(p, table->s, table->len);
		p[table->len] = ':';
		memcpy(p + table->len + 1, pk[i].s, pk[i].len);
		p += keys[i].len;
	}
	return buf;
}


typedef int (*rdb_keys_cb)(struct redis_con *con, int n, const str *keys,
		void *arg);

/* call cb for the keys "<prefix><table>:*" on all masters, up to
 * RDB_PIPE_MAX at a time; SCAN can return a key twice: cb must cope */
static int rdb_scan_keys(struct redis_con *con, const char *prefix,
		const str *table, rdb_keys_cb cb, void *arg)
{
	redis_node *node;
	redisReply *reply, *e;
	char pattern[8 + 2*RDB_TABLE_MAX + 2], cursor[24];
	const char *argv[6];
	size_t argvlen[6], k;
	char countbuf[16];
	str keys[RDB_PIPE_MAX];
	int i, n, plen, minlen;

	if (rdb_check_coverage(con) < 0)
		return -1;

	plen = strlen(prefix);
	minlen = plen + table->len + 1;
	memcpy(pattern, prefix, plen);
	for (i = 0; i < table->len; i++) {
		if (strchr("*?[]\\", table->s[i]))
			pattern[plen++] = '\\';
		pattern[plen++] = table->s[i];
	}
	pattern[plen++] = ':';
	pattern[plen++] = '*';

	snprintf(countbuf, sizeof countbuf, "%d", rdb_scan_count);

	for (node = con->nodes; node; node = node->next) {
		strcpy(cursor, "0");
		do {
			argv[0] = "SCAN";    argvlen[0] = 4;
			argv[1] = cursor;    argvlen[1] = strlen(cursor);
			argv[2] = "MATCH";   argvlen[2] = 5;
			argv[3] = pattern;   argvlen[3] = plen;
			argv[4] = "COUNT";   argvlen[4] = 5;
			argv[5] = countbuf;  argvlen[5] = strlen(countbuf);

			reply = rdb_cmd_node(con, node, 6, argv, argvlen);
			if (!reply || reply->type != REDIS_REPLY_ARRAY ||
			reply->elements < 2 ||
			reply->element[0]->type != REDIS_REPLY_STRING ||
			reply->element[1]->type != REDIS_REPLY_ARRAY) {
				LM_ERR("SCAN failed on %s:%u\n", node->host, node->port);
				if (reply)
					freeReplyObject(reply);
				return -1;
			}

			strncpy(cursor, reply->element[0]->str, sizeof(cursor)-1);
			cursor[sizeof(cursor)-1] = 0;

			for (k = 0, n = 0; k <= reply->element[1]->elements; k++) {
				if (k < reply->element[1]->elements) {
					e = reply->element[1]->element[k];
					if (e->type != REDIS_REPLY_STRING ||
					(int)e->len < minlen)
						continue;
					keys[n].s = e->str;
					keys[n++].len = e->len;
					if (n < RDB_PIPE_MAX)
						continue;
				}
				if (n && cb(con, n, keys, arg) < 0) {
					freeReplyObject(reply);
					return -1;
				}
				n = 0;
			}
			freeReplyObject(reply);
		} while (strcmp(cursor, "0") != 0);
	}

	return 0;
}

struct rdb_scan_ctx {
	const struct rdb_op *op;
	int noread;
	rdb_row_cb cb;
	void *arg;
};

/* a batch of scanned row keys: read the rows unless noread, check each
 * against the filters, call cb */
static int rdb_scan_rows(struct redis_con *con, int n, const str *keys,
		void *arg)
{
	struct rdb_scan_ctx *sc = (struct rdb_scan_ctx *)arg;
	redisReply *hg[RDB_PIPE_MAX];
	struct rdb_row row;
	int i, rc = 0;

	row.sch = sc->op->sch;
	if (!sc->noread && rdb_fetch_rows(con, n, keys, hg) < 0)
		return -1;
	for (i = 0; i < n; i++) {
		row.key = &keys[i];
		row.hg = sc->noread ? NULL : hg[i];
		if (rc >= 0) {
			rc = (row.hg && !row.hg->elements) ? 0 :
				row.hg ? rdb_eval(&row, sc->op) : 1;
			if (rc > 0)
				rc = sc->cb(con, sc->op, &row, sc->arg);
		}
		if (row.hg)
			freeReplyObject(row.hg);
	}
	return rc < 0 ? -1 : 0;
}

/* visit all rows of the table on all masters */
static int rdb_scan_table(struct redis_con *con, const struct rdb_op *op,
		int noread, rdb_row_cb cb, void *arg)
{
	struct rdb_scan_ctx sc = {op, noread, cb, arg};

	return rdb_scan_keys(con, "", &op->sch->table, rdb_scan_rows, &sc);
}


static inline int rdb_push(const char **argv, size_t *argvlen, int argc,
		const char *s, size_t len)
{
	argv[argc] = s;
	argvlen[argc] = len;
	return argc + 1;
}


static void rdb_sha1_hex(const char *s, size_t len, char *out)
{
	static const char hex[] = "0123456789abcdef";
	unsigned char md[20];
	int i;

	sha1((const unsigned char *)s, len, md);
	for (i = 0; i < 20; i++) {
		out[2*i] = hex[md[i] >> 4];
		out[2*i+1] = hex[md[i] & 0xf];
	}
}

static inline int rdb_str_eq(const str *a, const str *b)
{
	return a && b && a->len == b->len &&
		(a->len == 0 || memcmp(a->s, b->s, a->len) == 0);
}

/* "idx:<table>:<column>:<stored value>", for a long value
 * "idx:<table>:<column>#<its SHA1>"; release with rdb_key_free() */
static int rdb_idx_key(const struct rdb_schema *sch, int c, const str *v,
		struct rdb_key *key)
{
	const str *col = &sch->cols[c].name;
	int raw = v->len <= RDB_IDX_RAW;
	char *p;

	key->k.len = 4 + sch->table.len + 1 + col->len + 1 + (raw ? v->len : 40);
	key->k.s = key->buf;
	if (key->k.len > RDB_KEY_MAX) {
		p = pkg_malloc(key->k.len);
		if (!p) {
			LM_ERR("no more pkg memory for an index key\n");
			return -1;
		}
		key->k.s = p;
	}
	p = key->k.s;
	memcpy(p, "idx:", 4);
	p += 4;
	memcpy(p, sch->table.s, sch->table.len);
	p += sch->table.len;
	*p++ = ':';
	memcpy(p, col->s, col->len);
	p += col->len;
	if (!raw) {
		*p++ = '#';
		rdb_sha1_hex(v->s, v->len, p);
	} else {
		*p++ = ':';
		if (v->len)
			memcpy(p, v->s, v->len);
	}
	return 0;
}

/* one index entry of a row: a SET "idx:..." holding the pk, or (range
 * index) the ZSET "zidx:<table>:<column>" holding "<value>:<pk>" */
struct rdb_ient {
	struct rdb_key key;
	struct rdb_key mem;
	str score;              /* the value in stored form; s NULL: equality */
	char num[RDB_NUM_MAX];
};

static inline void rdb_ient_free(struct rdb_ient *e)
{
	rdb_key_free(&e->key);
	rdb_key_free(&e->mem);
}

/* the entry of stored value v of column c for row pk. 1: a range index
 * has none (v is not a number), -1: no memory; then rdb_ient_free() */
static int rdb_ient_init(const struct rdb_schema *sch, int c, int range,
		const str *v, const str *pk, struct rdb_ient *e)
{
	const struct rdb_col *col = &sch->cols[c];
	struct rdb_cell cell;
	char tb[5 + RDB_TABLE_MAX];
	str zt;

	e->key.k.s = e->key.buf;
	e->mem.k.s = e->mem.buf;
	e->score.s = NULL;
	if (!range)
		return rdb_idx_key(sch, c, v, &e->key);

	if (rdb_str2cell(col, v->s, v->len, &cell) < 0)
		return 1;
	memcpy(tb, "zidx:", 5);
	memcpy(tb + 5, sch->table.s, sch->table.len);
	zt.s = tb;
	zt.len = 5 + sch->table.len;
	if (rdb_row_key(&zt, &col->name, &e->key) < 0)
		return -1;
	rdb_cell2str(col, &cell, e->num, &e->score);
	return rdb_row_key(&e->score, pk, &e->mem);
}

static inline int rdb_ient_same(const struct rdb_ient *a,
		const struct rdb_ient *b)
{
	return rdb_str_eq(&a->key.k, &b->key.k) &&
		(!a->score.s || rdb_str_eq(&a->mem.k, &b->mem.k));
}

/* one change of the index entries of a row */
struct rdb_iwork {
	struct rdb_ient e;
	int col;
	int add;                /* 1: add the entry, 0: remove it, re-checked */
	int chk;
};

/* the changes of one row write that are run together */
struct rdb_ibatch {
	const struct rdb_schema *sch;
	const str *pk;
	int n;
	int err;                /* an entry could not be added */
	struct rdb_iwork w[RDB_IBATCH];
};

/* SADD / ZADD (add) or SREM / ZREM of an entry as a pipeline command */
static void rdb_iw_cmd(const struct rdb_ient *e, const str *pk, int add,
		struct rdb_pcmd *cmd, const char **argv, size_t *argvlen)
{
	int argc = 2;

	argv[0] = e->score.s ? (add ? "ZADD" : "ZREM") : (add ? "SADD" : "SREM");
	argvlen[0] = 4;
	if (e->score.s && add)
		argc = rdb_push(argv, argvlen, argc, e->score.s, e->score.len);
	if (e->score.s)
		argc = rdb_push(argv, argvlen, argc, e->mem.k.s, e->mem.k.len);
	else
		argc = rdb_push(argv, argvlen, argc, pk->s, pk->len);
	cmd->key = e->key.k;
	cmd->argc = argc;
	cmd->argv = argv;
	cmd->argvlen = argvlen;
}

/* run w[0..n) for row pk: adds and removals, then a look at the row for
 * each removed entry, then put-backs; -1 if an add of the first step failed */
static int rdb_iw_run(struct redis_con *con, const struct rdb_schema *sch,
		const str *pk, struct rdb_iwork *w, int n)
{
	struct rdb_pcmd cmd[RDB_IBATCH];
	const char *argv[RDB_IBATCH][4];
	size_t argvlen[RDB_IBATCH][4];
	struct rdb_ient cur;
	struct rdb_key rk;
	redisReply *r;
	str v;
	int i, j, m = 0, ok, rc = 0, have_key;

	for (i = 0; i < n; i++)
		rdb_iw_cmd(&w[i].e, pk, w[i].add, &cmd[i], argv[i], argvlen[i]);
	rdb_cmd_pipe(con, cmd, n);
	for (i = 0; i < n; i++) {
		r = cmd[i].reply;
		ok = r && r->type == REDIS_REPLY_INTEGER;
		if (!ok) {
			LM_ERR("%s <%.*s> for row <%.*s> failed%s%s\n", argv[i][0],
				w[i].e.key.k.len, w[i].e.key.k.s, pk->len, pk->s,
				r && r->type == REDIS_REPLY_ERROR ? ": " : "",
				r && r->type == REDIS_REPLY_ERROR ? r->str : "");
			if (w[i].add)
				rc = -1;
		}
		/* also when nothing was removed: a repeated ZREM/SREM says so */
		w[i].chk = !w[i].add && ok;
		m += w[i].chk;
		if (r)
			freeReplyObject(r);
	}
	if (!m)
		return rc;

	have_key = rdb_row_key(&sch->table, pk, &rk) == 0;
	for (i = 0, j = 0; have_key && i < n; i++) {
		if (!w[i].chk)
			continue;
		argv[j][0] = "HGET";
		argvlen[j][0] = 4;
		rdb_push(argv[j], argvlen[j], 2, sch->cols[w[i].col].name.s,
			sch->cols[w[i].col].name.len);
		cmd[j].key = rk.k;
		cmd[j].argc = 3;
		cmd[j].argv = argv[j];
		cmd[j].argvlen = argvlen[j];
		j++;
	}
	if (have_key)
		rdb_cmd_pipe(con, cmd, j);
	/* a writer may be giving the row that value again: then, or if the
	 * row cannot be read, the entry goes back (chk stays set) */
	for (i = 0, j = 0; i < n; i++) {
		if (!w[i].chk)
			continue;
		r = have_key ? cmd[j++].reply : NULL;
		if (r && r->type == REDIS_REPLY_NIL) {
			w[i].chk = 0;
		} else if (r && r->type == REDIS_REPLY_STRING) {
			v.s = r->str;
			v.len = r->len;
			ok = rdb_ient_init(sch, w[i].col, w[i].e.score.s != NULL, &v,
				pk, &cur);
			if (ok >= 0)
				w[i].chk = ok == 0 && rdb_ient_same(&cur, &w[i].e);
			rdb_ient_free(&cur);
		}
		if (r)
			freeReplyObject(r);
	}
	if (have_key)
		rdb_key_free(&rk);

	for (i = 0, j = 0; i < n; i++)
		if (w[i].chk) {
			rdb_iw_cmd(&w[i].e, pk, 1, &cmd[j], argv[j], argvlen[j]);
			j++;
		}
	rdb_cmd_pipe(con, cmd, j);
	for (i = 0, j = 0; i < n; i++) {
		if (!w[i].chk)
			continue;
		r = cmd[j++].reply;
		if (!r || r->type != REDIS_REPLY_INTEGER)
			LM_ERR("index entry <%.*s> of row <%.*s> may be missing: "
				"rebuild the index\n", w[i].e.key.k.len, w[i].e.key.k.s,
				pk->len, pk->s);
		if (r)
			freeReplyObject(r);
	}
	return rc;
}

static void rdb_ib_init(struct rdb_ibatch *b, const struct rdb_schema *sch,
		const str *pk)
{
	b->sch = sch;
	b->pk = pk;
	b->n = b->err = 0;
}

static void rdb_ib_flush(struct redis_con *con, struct rdb_ibatch *b)
{
	if (b->n && rdb_iw_run(con, b->sch, b->pk, b->w, b->n) < 0)
		b->err = 1;
	while (b->n > 0)
		rdb_ient_free(&b->w[--b->n].e);
}

/* drop the members "<value>:<pk>" of a row from the range index of column
 * c when no stored value says which they are: walks the whole sorted set */
static void rdb_zidx_purge(struct redis_con *con,
		const struct rdb_schema *sch, int c, const str *pk)
{
	struct rdb_ient ke;
	struct rdb_iwork w;
	redisReply *reply, *e;
	const char *argv[7];
	size_t argvlen[7], k;
	char cursor[24] = "0", *pat, *p;
	str zero = str_init("0"), v;
	int i;

	if (rdb_ient_init(sch, c, 1, &zero, &zero, &ke) != 0)
		goto out;
	pat = pkg_malloc(2 * pk->len + 2);
	if (!pat) {
		LM_ERR("no more pkg memory to clean a range index\n");
		goto out;
	}
	p = pat;
	*p++ = '*';
	*p++ = ':';
	for (i = 0; i < pk->len; i++) {
		if (strchr("*?[]\\", pk->s[i]))
			*p++ = '\\';
		*p++ = pk->s[i];
	}

	argv[0] = "ZSCAN";      argvlen[0] = 5;
	argv[1] = ke.key.k.s;   argvlen[1] = ke.key.k.len;
	argv[2] = cursor;
	argv[3] = "MATCH";      argvlen[3] = 5;
	argv[4] = pat;          argvlen[4] = p - pat;
	argv[5] = "COUNT";      argvlen[5] = 5;
	argv[6] = "1000";       argvlen[6] = 4;
	do {
		argvlen[2] = strlen(cursor);
		reply = rdb_cmd_key(con, &ke.key.k, 7, argv, argvlen);
		if (!reply || reply->type != REDIS_REPLY_ARRAY ||
		reply->elements != 2 ||
		reply->element[0]->type != REDIS_REPLY_STRING ||
		reply->element[0]->len >= sizeof cursor ||
		reply->element[1]->type != REDIS_REPLY_ARRAY) {
			LM_ERR("ZSCAN <%.*s> failed\n", ke.key.k.len, ke.key.k.s);
			if (reply)
				freeReplyObject(reply);
			break;
		}
		strcpy(cursor, reply->element[0]->str);
		for (k = 0; k + 1 < reply->element[1]->elements; k += 2) {
			e = reply->element[1]->element[k];
			if (e->type != REDIS_REPLY_STRING ||
			!(p = memchr(e->str, ':', e->len)))
				continue;
			v.s = e->str;
			v.len = p - e->str;
			if ((int)e->len - v.len - 1 != pk->len ||
			memcmp(p + 1, pk->s, pk->len) != 0)
				continue;
			if (rdb_ient_init(sch, c, 1, &v, pk, &w.e) == 0) {
				w.col = c;
				w.add = 0;
				rdb_iw_run(con, sch, pk, &w, 1);
			}
			rdb_ient_free(&w.e);
		}
		freeReplyObject(reply);
	} while (strcmp(cursor, "0") != 0);
	pkg_free(pat);
out:
	rdb_ient_free(&ke);
}

/* queue the entries, of both kinds, of value v of column c of the row */
static void rdb_ib_push(struct redis_con *con, struct rdb_ibatch *b, int c,
		const str *v, int add)
{
	const struct rdb_col *col = &b->sch->cols[c];
	struct rdb_iwork *w;
	int range, rc;

	for (range = 0; range < 2; range++) {
		if (!(range ? col->ranged : col->indexed))
			continue;
		if (b->n == RDB_IBATCH)
			rdb_ib_flush(con, b);
		w = &b->w[b->n];
		rc = rdb_ient_init(b->sch, c, range, v, b->pk, &w->e);
		if (rc == 0) {
			w->col = c;
			w->add = add;
			b->n++;
			continue;
		}
		rdb_ient_free(&w->e);
		if (rc < 0)
			b->err = 1;
		else if (!add)
			/* the old value is no number: its member is not known */
			rdb_zidx_purge(con, b->sch, c, b->pk);
	}
}

/* after a row write: add the entry of the value the row got once more (a
 * reader may have dropped it as stale meanwhile), drop the other ones */
static void rdb_ib_settle(struct redis_con *con, struct rdb_ibatch *b, int c,
		const str *old, const str *new, const str *added)
{
	if (new && !rdb_str_eq(old, new))
		rdb_ib_push(con, b, c, new, 1);
	if (old && !rdb_str_eq(old, new))
		rdb_ib_push(con, b, c, old, 0);
	if (added && !rdb_str_eq(added, new) && !rdb_str_eq(added, old))
		rdb_ib_push(con, b, c, added, 0);
}

/* field j of the "before" list of a script reply, NULL if it was unset */
static const str *rdb_idx_old(const redisReply *reply, int j, str *buf)
{
	const redisReply *e;

	if ((size_t)j >= reply->element[1]->elements)
		return NULL;
	e = reply->element[1]->element[j];
	if (e->type != REDIS_REPLY_STRING)
		return NULL;
	buf->s = e->str;
	buf->len = e->len;
	return buf;
}

/* the AND filter an index serves: the first "=" on a usable equality index,
 * else the first range one on a range index; -1 none, -2 state unknown */
static int rdb_idx_pick(struct redis_con *con, const struct rdb_op *op,
		int *range)
{
	const struct rdb_filter *f;
	int i, u;

	if (!op->sch->nr_idx || (op->is_or && op->nf > 1))
		return -1;
	for (*range = 0; *range < 2; (*range)++)
		for (i = 0; i < op->nf; i++) {
			f = &op->flt[i];
			if (f->null || f->op == RDB_OP_NEQ ||
			(f->op == RDB_OP_EQ) != !*range)
				continue;
			u = rdb_idx_usable(con, op->sch, f->col, *range);
			if (u > 0)
				return i;
			if (u < 0) {
				LM_ERR("table <%.*s>: cannot tell whether its indexes "
					"are usable, operation refused\n",
					op->sch->table.len, op->sch->table.s);
				return -2;
			}
		}
	return -1;
}

/* visit the rows of one index set, RDB_PIPE_MAX rows per read. Each is
 * checked against all filters; a stale entry is dropped */
static int rdb_idx_walk(struct redis_con *con, const struct rdb_op *op,
		int fi, rdb_row_cb cb, void *arg)
{
	const struct rdb_schema *sch = op->sch;
	const struct rdb_filter *f = &op->flt[fi];
	const struct rdb_col *col = &sch->cols[f->col];
	struct rdb_iwork w;
	struct rdb_row row;
	struct rdb_cell cell;
	char numbuf[RDB_NUM_MAX], *buf;
	const char *argv[2];
	size_t argvlen[2], i = 0;
	redisReply *set = NULL, *hg[RDB_PIPE_MAX];
	str v, pk[RDB_PIPE_MAX], keys[RDB_PIPE_MAX];
	int rc = -1, m = 0, n, k;

	rdb_cell2str(col, &f->cell, numbuf, &v);
	if (rdb_ient_init(sch, f->col, 0, &v, NULL, &w.e) < 0)
		goto out;
	w.col = f->col;
	w.add = 0;

	argv[0] = "SMEMBERS";    argvlen[0] = 8;
	argv[1] = w.e.key.k.s;   argvlen[1] = w.e.key.k.len;
	set = rdb_cmd_key(con, &w.e.key.k, 2, argv, argvlen);
	if (!set || set->type != REDIS_REPLY_ARRAY) {
		LM_ERR("SMEMBERS <%.*s> failed%s%s\n", w.e.key.k.len, w.e.key.k.s,
			set && set->type == REDIS_REPLY_ERROR ? ": " : "",
			set && set->type == REDIS_REPLY_ERROR ? set->str : "");
		goto out;
	}

	row.sch = sch;
	while (i < set->elements) {
		for (n = 0; i < set->elements && n < RDB_PIPE_MAX; i++)
			if (set->element[i]->type == REDIS_REPLY_STRING) {
				pk[n].s = set->element[i]->str;
				pk[n++].len = set->element[i]->len;
			}
		buf = rdb_row_keys(&sch->table, n, pk, keys);
		if (!buf)
			goto out;
		if (rdb_fetch_rows(con, n, keys, hg) < 0) {
			pkg_free(buf);
			goto out;
		}
		for (k = 0; k < n; k++) {
			row.key = &keys[k];
			row.hg = hg[k];
			if (m >= 0) {
				m = row.hg->elements ? rdb_eval(&row, op) : 0;
				if (m > 0)
					m = cb(con, op, &row, arg);
				else if (!row.hg->elements ||
				!rdb_row_cell(&row, f->col, &cell) ||
				rdb_cell_cmp(col, &cell, &f->cell) != 0)
					rdb_iw_run(con, sch, &pk[k], &w, 1);
			}
			freeReplyObject(row.hg);
		}
		pkg_free(buf);
		if (m < 0)
			goto out;
	}
	rc = 0;
out:
	if (set)
		freeReplyObject(set);
	rdb_ient_free(&w.e);
	return rc;
}

/* "<value>:<pk>" of a range index: the pk, 0 if it is no such member */
static int rdb_zidx_pk(const str *mem, str *pk)
{
	char *p = memchr(mem->s, ':', mem->len);

	if (!p)
		return 0;
	pk->s = p + 1;
	pk->len = mem->len - (p + 1 - mem->s);
	return 1;
}

/* a range index member and its row hg (read) at key: cb if the row matches
 * op, the entry dropped if stale. op NULL: only drop the entry, re-checked */
static int rdb_zidx_visit(struct redis_con *con,
		const struct rdb_schema *sch, const struct rdb_op *op, int c,
		const str *mem, const str *key, redisReply *hg, rdb_row_cb cb,
		void *arg)
{
	const struct rdb_col *col = &sch->cols[c];
	struct rdb_iwork w;
	struct rdb_row row;
	struct rdb_cell cell;
	char numbuf[RDB_NUM_MAX];
	str v, pk, f, cur;
	int m, canon, stale = 1;

	rdb_zidx_pk(mem, &pk);
	v.s = mem->s;
	v.len = mem->len - pk.len - 1;
	m = rdb_ient_init(sch, c, 1, &v, &pk, &w.e);
	if (m) {
		rdb_ient_free(&w.e);
		return m < 0 ? -1 : 0;
	}
	w.col = c;
	w.add = 0;
	/* a member that is not in the form the module writes is never dropped */
	canon = rdb_str_eq(&w.e.mem.k, mem);

	if (op) {
		row.sch = sch;
		row.key = key;
		row.hg = hg;
		if (hg->elements) {
			if (rdb_reply_field(hg, &col->name, &f) == 0 &&
			rdb_str2cell(col, f.s, f.len, &cell) == 0) {
				rdb_cell2str(col, &cell, numbuf, &cur);
				stale = !rdb_str_eq(&cur, &w.e.score);
			}
			m = rdb_eval(&row, op);
			if (m > 0)
				m = cb(con, op, &row, arg);
		}
	}
	if (stale && canon)
		rdb_iw_run(con, sch, &pk, &w, 1);
	rdb_ient_free(&w.e);
	return m < 0 ? -1 : 0;
}

/* members [0, n) of a ZRANGEBYSCORE ... WITHSCORES reply: read their rows
 * (unless op is NULL), RDB_PIPE_MAX per read, and visit each */
static int rdb_zidx_page(struct redis_con *con, const struct rdb_schema *sch,
		const struct rdb_op *op, int c, redisReply **el, size_t n,
		rdb_row_cb cb, void *arg)
{
	redisReply *hg[RDB_PIPE_MAX];
	str mem[RDB_PIPE_MAX], pk[RDB_PIPE_MAX], keys[RDB_PIPE_MAX];
	char *buf;
	size_t i = 0;
	int k, m, rc = 0;

	while (i < n) {
		for (m = 0; i < n && m < RDB_PIPE_MAX; i++) {
			mem[m].s = el[2*i]->str;
			mem[m].len = el[2*i]->len;
			if (rdb_zidx_pk(&mem[m], &pk[m]))
				m++;
		}
		buf = rdb_row_keys(&sch->table, m, pk, keys);
		if (!buf)
			return -1;
		if (op && rdb_fetch_rows(con, m, keys, hg) < 0) {
			pkg_free(buf);
			return -1;
		}
		for (k = 0; k < m; k++) {
			if (rc >= 0)
				rc = rdb_zidx_visit(con, sch, op, c, &mem[k], &keys[k],
					op ? hg[k] : NULL, cb, arg);
			if (op)
				freeReplyObject(hg[k]);
		}
		pkg_free(buf);
		if (rc < 0)
			return -1;
	}
	return 0;
}

/* visit the members of the range index on column c with a score in
 * [lo, hi], rdb_scan_count at a time; all members of one score in one go */
static int rdb_zidx_walk(struct redis_con *con, const struct rdb_schema *sch,
		const struct rdb_op *op, int c, const char *lo, const char *hi,
		rdb_row_cb cb, void *arg)
{
	struct rdb_ient e;
	redisReply *reply, **el;
	const char *argv[8];
	size_t argvlen[8], i, n, upto;
	char from[50], run[48], countbuf[16];
	str zero = str_init("0");
	int whole = 0, more, rc = -1;

	/* the key is the one of any entry of the column */
	if (rdb_ient_init(sch, c, 1, &zero, &zero, &e) != 0)
		goto out;
	snprintf(countbuf, sizeof countbuf, "%d", rdb_scan_count);

	argv[0] = "ZRANGEBYSCORE";  argvlen[0] = 13;
	argv[1] = e.key.k.s;        argvlen[1] = e.key.k.len;
	argv[4] = "WITHSCORES";     argvlen[4] = 10;
	argv[5] = "LIMIT";          argvlen[5] = 5;
	argv[6] = "0";              argvlen[6] = 1;
	argv[7] = countbuf;         argvlen[7] = strlen(countbuf);

	do {
		argv[2] = whole ? run : lo;  argvlen[2] = strlen(argv[2]);
		argv[3] = whole ? run : hi;  argvlen[3] = strlen(argv[3]);
		reply = rdb_cmd_key(con, &e.key.k, whole ? 5 : 8, argv, argvlen);
		if (!reply || reply->type != REDIS_REPLY_ARRAY ||
		(reply->elements & 1)) {
			LM_ERR("ZRANGEBYSCORE <%.*s> failed%s%s\n", e.key.k.len,
				e.key.k.s,
				reply && reply->type == REDIS_REPLY_ERROR ? ": " : "",
				reply && reply->type == REDIS_REPLY_ERROR ? reply->str : "");
			goto out_reply;
		}
		el = reply->element;
		n = upto = reply->elements / 2;
		for (i = 0; i < reply->elements; i++)
			if (el[i]->type != REDIS_REPLY_STRING ||
			((i & 1) && el[i]->len >= sizeof(run) - 1)) {
				LM_ERR("unexpected ZRANGEBYSCORE reply for <%.*s>\n",
					e.key.k.len, e.key.k.s);
				goto out_reply;
			}

		/* a full page: the members of its last score come with the next
		 * one, which starts there; a page of one score: read that score */
		more = !whole && n == (size_t)rdb_scan_count;
		if (more) {
			strcpy(run, el[2*n-1]->str);
			while (upto > 0 && strcmp(el[2*upto-1]->str, run) == 0)
				upto--;
			strcpy(from, run);
			lo = from;
			whole = upto == 0;
		} else if (whole) {
			snprintf(from, sizeof from, "(%s", run);
			lo = from;
			whole = 0;
			more = 1;
		}

		if (rdb_zidx_page(con, sch, op, c, el, upto, cb, arg) < 0)
			goto out_reply;
		freeReplyObject(reply);
	} while (more);
	rc = 0;
out:
	rdb_ient_free(&e);
	return rc;
out_reply:
	if (reply)
		freeReplyObject(reply);
	goto out;
}

/* the rows a range condition on a range-indexed column can match; the
 * bounds are inclusive, the condition itself is checked on each row */
static int rdb_zidx_filter(struct redis_con *con, const struct rdb_op *op,
		int fi, rdb_row_cb cb, void *arg)
{
	const struct rdb_filter *f = &op->flt[fi];
	char numbuf[RDB_NUM_MAX];
	int below = f->op == RDB_OP_LT || f->op == RDB_OP_LEQ;
	str v;

	rdb_cell2str(&op->sch->cols[f->col], &f->cell, numbuf, &v);
	return rdb_zidx_walk(con, op->sch, op, f->col, below ? "-inf" : v.s,
		below ? v.s : "+inf", cb, arg);
}

/* one "idx:<table>:..." key: drop the entries whose row is gone */
static int rdb_idx_sweep_key(struct redis_con *con,
		const struct rdb_schema *sch, const str *key)
{
	struct rdb_iwork w;
	const char *argv[2];
	size_t argvlen[2], i;
	redisReply *set;
	str name, pk;

	name.s = key->s + 4 + sch->table.len + 1;
	name.len = 0;
	while (name.s + name.len < key->s + key->len &&
	name.s[name.len] != ':' && name.s[name.len] != '#')
		name.len++;
	w.col = rdb_schema_col(sch, &name);
	if (w.col < 0 || !sch->cols[w.col].indexed)
		return 0;

	argv[0] = "SMEMBERS";  argvlen[0] = 8;
	argv[1] = key->s;      argvlen[1] = key->len;
	set = rdb_cmd_key(con, key, 2, argv, argvlen);
	if (!set || set->type != REDIS_REPLY_ARRAY) {
		LM_ERR("SMEMBERS <%.*s> failed\n", key->len, key->s);
		if (set)
			freeReplyObject(set);
		return -1;
	}
	/* the entry borrows the scanned key: no rdb_ient_free() */
	w.e.key.k = *key;
	w.e.score.s = NULL;
	w.add = 0;
	for (i = 0; i < set->elements; i++) {
		if (set->element[i]->type != REDIS_REPLY_STRING)
			continue;
		pk.s = set->element[i]->str;
		pk.len = set->element[i]->len;
		rdb_iw_run(con, sch, &pk, &w, 1);
	}
	freeReplyObject(set);
	return 0;
}

static int rdb_idx_sweep_keys(struct redis_con *con, int n, const str *keys,
		void *arg)
{
	int i;

	for (i = 0; i < n; i++)
		if (rdb_idx_sweep_key(con, (const struct rdb_schema *)arg,
		&keys[i]) < 0)
			return -1;
	return 0;
}


/* call cb for every row the filters match: by key when rdb_pk_direct()
 * allows, else by an index or a scan. noread: cb needs the key only */
static int rdb_walk(struct redis_con *con, const struct rdb_op *op,
		int noread, rdb_row_cb cb, void *arg)
{
	const struct rdb_col *pk = &op->sch->cols[op->sch->pk];
	struct rdb_key key;
	char numbuf[RDB_NUM_MAX];
	str pkval;
	int i, n, first = 0, range = 0, rc;

	n = rdb_pk_direct(op, &first);
	if (n == 0) {
		i = rdb_idx_pick(con, op, &range);
		if (i >= 0)
			return range ? rdb_zidx_filter(con, op, i, cb, arg) :
				rdb_idx_walk(con, op, i, cb, arg);
		if (i == -2)
			return -1;
		return rdb_scan_table(con, op, noread && op->nf == 0, cb, arg);
	}

	/* further AND conditions have to be checked on the row */
	noread = noread && (op->nf == 1 || op->is_or);
	for (i = first; i < first + n; i++) {
		rdb_cell2str(pk, &op->flt[i].cell, numbuf, &pkval);
		if (rdb_row_key(&op->sch->table, &pkval, &key) < 0)
			return -1;
		rc = rdb_visit(con, op, &key.k, noread, cb, arg);
		rdb_key_free(&key);
		if (rc < 0)
			return -1;
	}
	return 0;
}


/* run a script on a row key (EVALSHA, on NOSCRIPT EVAL); argv[0..3] are
 * filled here. Returns its reply to free, the status in *st; or NULL */
static redisReply *rdb_run_script(struct redis_con *con, const str *key,
		struct rdb_script *sc, int argc, const char **argv,
		size_t *argvlen, int once, long long *st)
{
	redisReply *reply;
	int pass;

	if (!sc->sha[0])
		rdb_sha1_hex(sc->src, strlen(sc->src), sc->sha);

	argv[0] = "EVALSHA";  argvlen[0] = 7;
	argv[1] = sc->sha;    argvlen[1] = 40;
	argv[2] = "1";        argvlen[2] = 1;
	argv[3] = key->s;     argvlen[3] = key->len;

	for (pass = 0; ; pass++) {
		reply = once ? rdb_cmd_key_once(con, key, argc, argv, argvlen) :
			rdb_cmd_key(con, key, argc, argv, argvlen);
		if (!reply) {
			LM_ERR("no reply to the write of row <%.*s>\n",
				key->len, key->s);
			return NULL;
		}
		if (reply->type == REDIS_REPLY_ARRAY && reply->elements == 2 &&
		reply->element[0]->type == REDIS_REPLY_INTEGER &&
		reply->element[1]->type == REDIS_REPLY_ARRAY) {
			*st = reply->element[0]->integer;
			return reply;
		}
		if (pass == 0 && reply->type == REDIS_REPLY_ERROR &&
		strncmp(reply->str, "NOSCRIPT", 8) == 0) {
			freeReplyObject(reply);
			argv[0] = "EVAL";   argvlen[0] = 4;
			argv[1] = sc->src;  argvlen[1] = strlen(sc->src);
			continue;
		}
		LM_ERR("write of row <%.*s> failed: %s\n", key->len, key->s,
			reply->type == REDIS_REPLY_ERROR ? reply->str :
			"unexpected reply type");
		freeReplyObject(reply);
		return NULL;
	}
}


/* the guards of a row: each filter column other than the pk, with the
 * field exactly as the row was read */
static void rdb_fill_guards(const struct rdb_op *op,
		const struct rdb_row *row, const char **argv, size_t *argvlen)
{
	const struct rdb_col *col;
	str f;
	int i;

	for (i = 0; i < op->nf; i++) {
		if (op->flt[i].col == op->sch->pk)
			continue;
		col = &op->sch->cols[op->flt[i].col];
		argv[0] = col->name.s;
		argvlen[0] = col->name.len;
		if (rdb_reply_field(row->hg, &col->name, &f) == 0) {
			argv[1] = "1";
			argv[2] = f.s;
			argvlen[2] = f.len;
		} else {
			argv[1] = "0";
			argv[2] = "";
			argvlen[2] = 0;
		}
		argvlen[1] = 1;
		argv += 3;
		argvlen += 3;
	}
}

/* guarded write of one matched row, retried while a guarded field is
 * found changed and the row still matches. *rep: script reply or NULL */
static int rdb_cas_row(struct redis_con *con, const struct rdb_op *op,
		const struct rdb_row *row, struct rdb_script *sc, int argc,
		const char **argv, size_t *argvlen, int gbase, long long *st,
		redisReply **rep)
{
	struct rdb_row cur = *row;
	redisReply *hg = NULL;
	int tries, rc = -1;

	*st = 0;
	*rep = NULL;
	for (tries = 0; tries < RDB_CAS_TRIES; tries++) {
		if (op->nguard)
			rdb_fill_guards(op, &cur, argv + gbase, argvlen + gbase);
		*rep = rdb_run_script(con, cur.key, sc, argc, argv, argvlen, 0, st);
		if (!*rep)
			break;
		if (*st >= 0) {
			rc = 0;
			break;
		}
		freeReplyObject(*rep);
		*rep = NULL;
		*st = 0;

		if (hg)
			freeReplyObject(hg);
		cur.hg = hg = rdb_fetch_row(con, cur.key);
		if (!hg)
			break;
		rc = hg->elements ? rdb_eval(&cur, op) : 0;
		if (rc <= 0)
			break;
		rc = -1;
	}
	if (tries == RDB_CAS_TRIES)
		LM_ERR("row <%.*s> kept changing, not written\n",
			cur.key->len, cur.key->s);
	if (hg)
		freeReplyObject(hg);
	return rc;
}


struct rdb_irow {
	struct rdb_irow *next;   /* result order */
	struct rdb_irow *hnext;  /* same bucket of the seen-keys table */
	unsigned int hash;
	int seq;
	str key;
	db_val_t vals[];
};

struct rdb_order {
	int idx;                 /* into rdb_irow.vals */
	int desc;
	const struct rdb_col *col;
};

struct rdb_query_ctx {
	int *cols;               /* schema column per value: the result */
	int ncols;               /* columns, then the ORDER BY-only ones */
	struct rdb_irow *head, *tail;
	int count;
	struct rdb_irow **seen;  /* rows by key hash: SCAN may repeat a key */
	unsigned int nbuckets;
};

static void rdb_free_val(db_val_t *val)
{
	if (VAL_NULL(val) || !VAL_FREE(val))
		return;
	if (VAL_TYPE(val) == DB_STRING)
		pkg_free((char *)VAL_STRING(val));
	else if (VAL_TYPE(val) == DB_BLOB)
		pkg_free(VAL_BLOB(val).s);
}

static void rdb_free_irows(struct rdb_irow *head, int ncols)
{
	struct rdb_irow *next;
	int i;

	while (head) {
		next = head->next;
		for (i = 0; i < ncols; i++)
			rdb_free_val(&head->vals[i]);
		pkg_free(head);
		head = next;
	}
}

static int rdb_fill_val(const struct rdb_row *row, int c, db_val_t *val)
{
	const struct rdb_col *col = &row->sch->cols[c];
	struct rdb_cell cell;
	char *copy;
	int have;

	memset(val, 0, sizeof *val);
	VAL_TYPE(val) = col->type;

	have = rdb_row_cell(row, c, &cell);
	if (!have) {
		VAL_NULL(val) = 1;
		return 0;
	}

	switch (col->type) {
	case DB_INT:
		/* an unsigned value above INT_MAX keeps its bits */
		VAL_INT(val) = (int)(unsigned int)cell.ll;
		break;
	case DB_BIGINT:
		VAL_BIGINT(val) = cell.ll;
		break;
	case DB_DOUBLE:
		VAL_DOUBLE(val) = cell.d;
		break;
	case DB_DATETIME:
		VAL_TIME(val) = (time_t)cell.ll;
		break;
	default:
		copy = pkg_malloc(cell.s.len + 1);
		if (!copy) {
			LM_ERR("no more pkg memory for column value\n");
			return -1;
		}
		memcpy(copy, cell.s.s, cell.s.len);
		copy[cell.s.len] = 0;
		if (col->type == DB_BLOB) {
			VAL_BLOB(val).s = copy;
			VAL_BLOB(val).len = cell.s.len;
		} else {
			VAL_STRING(val) = copy;
		}
		VAL_FREE(val) = 1;
	}
	return 0;
}

/* double the seen-keys table and file every row of the list again */
static int rdb_seen_grow(struct rdb_query_ctx *ctx)
{
	struct rdb_irow **tab, *r;
	unsigned int n = ctx->nbuckets ? 2 * ctx->nbuckets : 64;

	tab = pkg_malloc(n * sizeof *tab);
	if (!tab)
		return -1;
	memset(tab, 0, n * sizeof *tab);
	for (r = ctx->head; r; r = r->next) {
		r->hnext = tab[r->hash & (n-1)];
		tab[r->hash & (n-1)] = r;
	}
	if (ctx->seen)
		pkg_free(ctx->seen);
	ctx->seen = tab;
	ctx->nbuckets = n;
	return 0;
}

static int rdb_query_cb(struct redis_con *con, const struct rdb_op *op,
		struct rdb_row *row, void *arg)
{
	struct rdb_query_ctx *ctx = (struct rdb_query_ctx *)arg;
	struct rdb_irow *r;
	unsigned int h = 2166136261u;
	int i;

	for (i = 0; i < row->key->len; i++)
		h = (h ^ (unsigned char)row->key->s[i]) * 16777619u;

	if (ctx->nbuckets)
		for (r = ctx->seen[h & (ctx->nbuckets-1)]; r; r = r->hnext)
			if (r->hash == h && r->key.len == row->key->len &&
			memcmp(r->key.s, row->key->s, r->key.len) == 0)
				return 0;

	r = pkg_malloc(sizeof *r + ctx->ncols * sizeof(db_val_t) +
		row->key->len);
	if (!r) {
		LM_ERR("no more pkg memory for result row\n");
		return -1;
	}
	memset(r, 0, sizeof *r);
	for (i = 0; i < ctx->ncols; i++)
		if (rdb_fill_val(row, ctx->cols[i], &r->vals[i]) < 0) {
			while (i-- > 0)
				rdb_free_val(&r->vals[i]);
			pkg_free(r);
			return -1;
		}
	r->key.s = (char *)&r->vals[ctx->ncols];
	r->key.len = row->key->len;
	memcpy(r->key.s, row->key->s, r->key.len);
	r->hash = h;
	r->seq = ctx->count;

	if (ctx->tail)
		ctx->tail->next = r;
	else
		ctx->head = r;
	ctx->tail = r;

	if ((unsigned int)ctx->count++ >= ctx->nbuckets &&
	rdb_seen_grow(ctx) == 0)
		return 0;
	if (!ctx->nbuckets) {
		LM_ERR("no more pkg memory for the result keys\n");
		return -1;
	}
	/* the table could not grow: longer chains, same result */
	r->hnext = ctx->seen[h & (ctx->nbuckets-1)];
	ctx->seen[h & (ctx->nbuckets-1)] = r;
	return 0;
}


/* "col [ASC|DESC][, ...]" into ord[]; columns that are not selected are
 * appended to cols. Returns the number of ORDER BY columns or -1 */
static int rdb_parse_order(const struct rdb_schema *sch, const str *o,
		int *cols, int *ncols, struct rdb_order *ord)
{
	const char *p = o->s, *end = o->s + o->len, *dir;
	str name;
	int c, i, l, n = 0;

	for (;;) {
		while (p < end && (*p == ' ' || *p == '\t')) p++;
		name.s = (char *)p;
		while (p < end && *p != ' ' && *p != '\t' && *p != ',') p++;
		name.len = p - name.s;
		while (p < end && (*p == ' ' || *p == '\t')) p++;
		dir = p;
		while (p < end && *p != ',') p++;
		l = p - dir;
		while (l > 0 && (dir[l-1] == ' ' || dir[l-1] == '\t')) l--;

		ord[n].desc = (l == 4 && strncasecmp(dir, "DESC", 4) == 0);
		c = rdb_schema_col(sch, &name);
		if (c < 0 || (l && !ord[n].desc &&
		!(l == 3 && strncasecmp(dir, "ASC", 3) == 0))) {
			LM_ERR("unsupported ORDER BY <%.*s> on table <%.*s>\n",
				o->len, o->s, sch->table.len, sch->table.s);
			return -1;
		}
		for (i = 0; i < *ncols && cols[i] != c; i++) ;
		if (i == *ncols)
			cols[(*ncols)++] = c;
		ord[n].idx = i;
		ord[n].col = &sch->cols[c];
		n++;

		if (p == end)
			return n;
		p++;
	}
}

/* qsort context (a process is single-threaded) */
static const struct rdb_order *rdb_sort_ord;
static int rdb_sort_n;

static int rdb_val_cmp(const struct rdb_col *col, const db_val_t *a,
		const db_val_t *b)
{
	int c, min;

	/* NULL sorts first */
	if (VAL_NULL(a) || VAL_NULL(b))
		return VAL_NULL(b) - VAL_NULL(a);

	switch (col->type) {
	case DB_INT:
		if (col->is_unsigned)
			return ((unsigned int)VAL_INT(a) > (unsigned int)VAL_INT(b)) -
				((unsigned int)VAL_INT(a) < (unsigned int)VAL_INT(b));
		return (VAL_INT(a) > VAL_INT(b)) - (VAL_INT(a) < VAL_INT(b));
	case DB_BIGINT:
		if (col->is_unsigned)
			return ((unsigned long long)VAL_BIGINT(a) >
				(unsigned long long)VAL_BIGINT(b)) -
				((unsigned long long)VAL_BIGINT(a) <
				(unsigned long long)VAL_BIGINT(b));
		return (VAL_BIGINT(a) > VAL_BIGINT(b)) -
			(VAL_BIGINT(a) < VAL_BIGINT(b));
	case DB_DATETIME:
		return (VAL_TIME(a) > VAL_TIME(b)) - (VAL_TIME(a) < VAL_TIME(b));
	case DB_DOUBLE:
		return (VAL_DOUBLE(a) > VAL_DOUBLE(b)) -
			(VAL_DOUBLE(a) < VAL_DOUBLE(b));
	case DB_BLOB:
		min = VAL_BLOB(a).len < VAL_BLOB(b).len ?
			VAL_BLOB(a).len : VAL_BLOB(b).len;
		c = min ? memcmp(VAL_BLOB(a).s, VAL_BLOB(b).s, min) : 0;
		return c ? c : (VAL_BLOB(a).len > VAL_BLOB(b).len) -
			(VAL_BLOB(a).len < VAL_BLOB(b).len);
	default:
		return strcmp(VAL_STRING(a), VAL_STRING(b));
	}
}

static int rdb_sort_cmp(const void *pa, const void *pb)
{
	const struct rdb_irow *a = *(struct rdb_irow * const *)pa;
	const struct rdb_irow *b = *(struct rdb_irow * const *)pb;
	int i, c;

	for (i = 0; i < rdb_sort_n; i++) {
		c = rdb_val_cmp(rdb_sort_ord[i].col, &a->vals[rdb_sort_ord[i].idx],
			&b->vals[rdb_sort_ord[i].idx]);
		if (c)
			return rdb_sort_ord[i].desc ? -c : c;
	}
	return (a->seq > b->seq) - (a->seq < b->seq);
}

static int rdb_sort_rows(struct rdb_query_ctx *ctx,
		const struct rdb_order *ord, int nord)
{
	struct rdb_irow **sorted, *r;
	int i;

	sorted = pkg_malloc(ctx->count * sizeof *sorted);
	if (!sorted) {
		LM_ERR("no more pkg memory to sort the result\n");
		return -1;
	}
	for (r = ctx->head, i = 0; r; r = r->next)
		sorted[i++] = r;
	rdb_sort_ord = ord;
	rdb_sort_n = nord;
	qsort(sorted, ctx->count, sizeof *sorted, rdb_sort_cmp);
	for (i = 0; i < ctx->count-1; i++)
		sorted[i]->next = sorted[i+1];
	sorted[ctx->count-1]->next = NULL;
	ctx->head = sorted[0];
	pkg_free(sorted);
	return 0;
}


/* the version check of a module (db_check_table_version()) names the
 * table it is going to use: a missing or bad schema of it fails here */
static int rdb_version_check(struct redis_con *con, const db_con_t* _h,
		const db_key_t* _k, const db_op_t* _op, const db_val_t* _v, int _n)
{
	const str *vt = CON_TABLE(_h);
	str t;

	if (_n != 1 || !_k || !_v || VAL_NULL(_v) || (_op && _op[0] &&
	strcmp(_op[0], OP_EQ) != 0) || vt->len != (int)strlen(db_version_table)
	|| memcmp(vt->s, db_version_table, vt->len) != 0 ||
	_k[0]->len != sizeof(TABLENAME_COLUMN) - 1 ||
	memcmp(_k[0]->s, TABLENAME_COLUMN, _k[0]->len) != 0)
		return 0;
	if (VAL_TYPE(_v) == DB_STR) {
		t = VAL_STR(_v);
	} else if (VAL_TYPE(_v) == DB_STRING) {
		t.s = (char *)VAL_STRING(_v);
		t.len = t.s ? strlen(t.s) : 0;
	} else {
		return 0;
	}
	if (!t.s || t.len <= 0 || rdb_get_schema(con, &t))
		return 0;
	LM_ERR("table <%.*s> cannot be used: its schema (hash <schema:%.*s>) "
		"is missing, invalid or unreadable\n", t.len, t.s, t.len, t.s);
	return -1;
}

int db_redis_query(const db_con_t* _h, const db_key_t* _k, const db_op_t* _op,
	const db_val_t* _v, const db_key_t* _c, const int _n, const int _nc,
	const db_key_t _o, db_res_t** _r)
{
	struct redis_con *con;
	struct rdb_schema *sch;
	struct rdb_op op;
	struct rdb_query_ctx ctx;
	struct rdb_order *ord = NULL;
	struct rdb_irow *irow;
	db_res_t *res = NULL;
	int i, r, is_or, nres, nord = 0;

	if (!_h || !CON_TABLE(_h) || !_r) {
		LM_ERR("invalid query parameters\n");
		return -1;
	}
	*_r = NULL;
	memset(&ctx, 0, sizeof ctx);
	memset(&op, 0, sizeof op);

	con = CON_REDIS(_h);
	is_or = (_h->flags & CON_OR_OPERATOR) ? 1 : 0;
	CON_OR_RESET(_h);

	rdb_maybe_refresh(con);

	sch = rdb_get_schema(con, CON_TABLE(_h));
	if (!sch)
		return -1;
	if (rdb_version_check(con, _h, _k, _op, _v, _n) < 0)
		return -1;

	if (_o && _o->s && _o->len > 0) {
		nord = 1;
		for (i = 0; i < _o->len; i++)
			if (_o->s[i] == ',')
				nord++;
		ord = pkg_malloc(nord * sizeof *ord);
		if (!ord)
			goto oom;
	}

	nres = (_c && _nc > 0) ? _nc : sch->nr_cols;
	ctx.cols = pkg_malloc((nres + nord) * sizeof(int));
	if (!ctx.cols)
		goto oom;
	for (i = 0; i < nres; i++) {
		ctx.cols[i] = (_c && _nc > 0) ? rdb_schema_col(sch, _c[i]) : i;
		if (ctx.cols[i] < 0) {
			LM_ERR("unknown column <%.*s> in table <%.*s>\n",
				_c[i]->len, _c[i]->s, sch->table.len, sch->table.s);
			goto error;
		}
	}
	ctx.ncols = nres;

	if (ord) {
		nord = rdb_parse_order(sch, _o, ctx.cols, &ctx.ncols, ord);
		if (nord < 0)
			goto error;
	}

	if (rdb_op_init(&op, sch, _k, _op, _v, _n, is_or) < 0)
		goto error;

	if (rdb_walk(con, &op, 0, rdb_query_cb, &ctx) < 0)
		goto error;

	if (nord && ctx.count > 1 && rdb_sort_rows(&ctx, ord, nord) < 0)
		goto error;

	res = db_new_result();
	if (!res)
		goto oom;
	RES_COL_N(res) = nres;
	if (db_allocate_columns(res, nres) < 0)
		goto oom;
	for (i = 0; i < nres; i++) {
		RES_NAMES(res)[i] = &sch->cols[ctx.cols[i]].name;
		RES_TYPES(res)[i] = sch->cols[ctx.cols[i]].type;
	}

	if (ctx.count > 0) {
		if (db_allocate_rows(res, ctx.count) < 0)
			goto oom;
		/* the values move into the result, the ORDER BY-only ones go */
		for (r = 0; (irow = ctx.head); r++) {
			ctx.head = irow->next;
			ROW_N(&RES_ROWS(res)[r]) = nres;
			memcpy(ROW_VALUES(&RES_ROWS(res)[r]), irow->vals,
				nres * sizeof(db_val_t));
			for (i = nres; i < ctx.ncols; i++)
				rdb_free_val(&irow->vals[i]);
			pkg_free(irow);
		}
	}
	RES_ROW_N(res) = ctx.count;
	RES_NUM_ROWS(res) = ctx.count;
	RES_LAST_ROW(res) = ctx.count;

	if (ctx.seen)
		pkg_free(ctx.seen);
	rdb_op_free(&op);
	pkg_free(ctx.cols);
	if (ord)
		pkg_free(ord);

	*_r = res;
	return 0;

oom:
	LM_ERR("no more pkg memory while running query\n");
error:
	if (res)
		db_free_result(res);
	rdb_free_irows(ctx.head, ctx.ncols);
	if (ctx.seen)
		pkg_free(ctx.seen);
	rdb_op_free(&op);
	if (ctx.cols)
		pkg_free(ctx.cols);
	if (ord)
		pkg_free(ord);
	return -1;
}


/* next value of seq:<table>; an id is lost if the insert then fails */
static int rdb_next_id(struct redis_con *con, const str *table,
		long long *id)
{
	char keybuf[4 + RDB_TABLE_MAX];
	str key;
	const char *argv[2];
	size_t argvlen[2];
	redisReply *reply;

	memcpy(keybuf, "seq:", 4);
	memcpy(keybuf + 4, table->s, table->len);
	key.s = keybuf;
	key.len = 4 + table->len;

	argv[0] = "INCR";  argvlen[0] = 4;
	argv[1] = key.s;   argvlen[1] = key.len;

	reply = rdb_cmd_key_once(con, &key, 2, argv, argvlen);
	if (!reply || reply->type != REDIS_REPLY_INTEGER) {
		LM_ERR("INCR on <%.*s> failed%s%s\n", key.len, key.s,
			reply && reply->type == REDIS_REPLY_ERROR ? ": " : "",
			reply && reply->type == REDIS_REPLY_ERROR ? reply->str : "");
		if (reply)
			freeReplyObject(reply);
		return -1;
	}
	*id = reply->integer;
	freeReplyObject(reply);
	return 0;
}


#define RDB_STORE_INSERT  0
#define RDB_STORE_REPLACE 1
#define RDB_STORE_MERGE   2

/* what a row write does with one schema column */
enum rdb_wcl { RDB_W_NONE, RDB_W_SET, RDB_W_DEL, RDB_W_NEW };

struct rdb_wcol {
	str v;
	enum rdb_wcl cl;
	int given;              /* 1 = value, 2 = NULL */
	char buf[RDB_NUM_MAX];
};

static int rdb_store_row(const db_con_t* _h, const db_key_t* _k,
		const db_val_t* _v, const int _n, int store_mode)
{
	struct redis_con *con;
	struct rdb_schema *sch;
	struct rdb_script *sc;
	const struct rdb_col *col;
	struct rdb_wcol *w = NULL, *pk;
	const char **argv = NULL;
	size_t *argvlen = NULL;
	struct rdb_key key;
	struct rdb_cell cell;
	redisReply *reply = NULL;
	const str *old, *new, *added;
	struct rdb_ibatch ib;
	str ov;
	char nibuf[16], nsbuf[16], ndbuf[16];
	long long id = 0, st;
	int i, c, argc, base, ni, ns, nd, cl, generated = 0, rc = -1;

	if (!_h || !CON_TABLE(_h) || !_k || !_v || _n <= 0) {
		LM_ERR("invalid insert parameters\n");
		return -1;
	}

	con = CON_REDIS(_h);
	rdb_maybe_refresh(con);

	sch = rdb_get_schema(con, CON_TABLE(_h));
	if (!sch)
		return -1;

	key.k.s = key.buf;
	w = pkg_malloc(sch->nr_cols * sizeof *w);
	argv = pkg_malloc((7 + 3*sch->nr_cols) * sizeof *argv);
	argvlen = pkg_malloc((7 + 3*sch->nr_cols) * sizeof *argvlen);
	if (!w || !argv || !argvlen) {
		LM_ERR("no more pkg memory for insert\n");
		goto out;
	}
	memset(w, 0, sch->nr_cols * sizeof *w);

	for (i = 0; i < _n; i++) {
		c = rdb_schema_col(sch, _k[i]);
		if (c < 0 || w[c].given) {
			LM_ERR("column <%.*s> is %s table <%.*s>\n", _k[i]->len,
				_k[i]->s, c < 0 ? "not in" : "given twice for",
				sch->table.len, sch->table.s);
			goto out;
		}
		w[c].given = 2;
		if (VAL_NULL(&_v[i]))
			continue;
		if (rdb_val2stored(&sch->cols[c], &_v[i], w[c].buf, &w[c].v) < 0)
			goto out;
		w[c].given = 1;
		w[c].cl = RDB_W_SET;
	}

	/* columns without a value: the default, NULL, or an error */
	for (c = 0; c < sch->nr_cols; c++) {
		col = &sch->cols[c];
		if (w[c].given == 1 || c == sch->pk)
			continue;
		if (col->def.s && (!w[c].given || !col->nullable)) {
			w[c].v = col->def;
			w[c].cl = w[c].given ? RDB_W_SET : RDB_W_NEW;
		} else if (!col->nullable && !sch->legacy) {
			LM_ERR("no value for NOT NULL column <%s> of table <%.*s>\n",
				col->name.s, sch->table.len, sch->table.s);
			goto out;
		} else if (w[c].given) {
			w[c].cl = RDB_W_DEL;
		}
	}

	pk = &w[sch->pk];
	col = &sch->cols[sch->pk];
	if (pk->given != 1) {
		if (!col->is_auto) {
			LM_ERR("no value for primary key <%s> of table <%.*s>\n",
				col->name.s, sch->table.len, sch->table.s);
			goto out;
		}
		if (rdb_next_id(con, CON_TABLE(_h), &id) < 0)
			goto out;
		pk->v.s = pk->buf;
		pk->v.len = snprintf(pk->buf, RDB_NUM_MAX, "%lld", id);
		generated = 1;
	}
	if (col->is_auto) {
		if (rdb_str2cell(col, pk->v.s, pk->v.len, &cell) < 0) {
			LM_ERR("sequence value %lld does not fit primary key <%s> "
				"of table <%.*s>\n", id, col->name.s,
				sch->table.len, sch->table.s);
			goto out;
		}
		id = cell.ll;
	}
	pk->cl = RDB_W_SET;

	if (rdb_row_key(CON_TABLE(_h), &pk->v, &key) < 0)
		goto out;

	/* a generated id must name a new row, also for insert_update */
	if (store_mode == RDB_STORE_INSERT || generated)
		sc = &rdb_lua_insert;
	else if (store_mode == RDB_STORE_REPLACE)
		sc = &rdb_lua_replace;
	else
		sc = &rdb_lua_upsert;

	/* the indexed fields the script reports as they were: all for a
	 * replace, the written ones for insert_update, none for an insert */
	argc = 5;
	ni = 0;
	for (c = 0; c < sch->nr_cols && sc != &rdb_lua_insert; c++)
		if (RDB_HAS_IDX(&sch->cols[c]) &&
		(sc == &rdb_lua_replace || w[c].cl != RDB_W_NONE)) {
			argc = rdb_push(argv, argvlen, argc, sch->cols[c].name.s,
				sch->cols[c].name.len);
			ni++;
		}
	rdb_push(argv, argvlen, 4, nibuf, snprintf(nibuf, sizeof nibuf, "%d", ni));
	base = argc;
	if (sc == &rdb_lua_upsert)
		argc += 2;
	ns = nd = 0;
	for (cl = RDB_W_SET; cl <= RDB_W_NEW; cl++) {
		if (cl == RDB_W_DEL && sc != &rdb_lua_upsert)
			continue;
		for (c = 0; c < sch->nr_cols; c++) {
			if (w[c].cl != cl)
				continue;
			argc = rdb_push(argv, argvlen, argc, sch->cols[c].name.s,
				sch->cols[c].name.len);
			if (cl == RDB_W_DEL) {
				nd++;
				continue;
			}
			argc = rdb_push(argv, argvlen, argc,
				w[c].v.s ? w[c].v.s : "", w[c].v.len);
			if (cl == RDB_W_SET)
				ns++;
		}
	}
	if (sc == &rdb_lua_upsert) {
		rdb_push(argv, argvlen, base, nsbuf,
			snprintf(nsbuf, sizeof nsbuf, "%d", ns));
		rdb_push(argv, argvlen, base + 1, ndbuf,
			snprintf(ndbuf, sizeof ndbuf, "%d", nd));
	}

	/* index entries first: a failure from here on leaves an entry
	 * without a row, never a row without its entry */
	rdb_ib_init(&ib, sch, &pk->v);
	for (c = 0; c < sch->nr_cols; c++)
		if (w[c].cl == RDB_W_SET || w[c].cl == RDB_W_NEW)
			rdb_ib_push(con, &ib, c, &w[c].v, 1);
	rdb_ib_flush(con, &ib);
	if (ib.err)
		goto out;

	reply = rdb_run_script(con, &key.k, sc, argc, argv, argvlen,
		sc == &rdb_lua_insert, &st);
	if (!reply)
		goto out;
	if (st == 0) {
		LM_ERR("duplicate primary key <%.*s> in table <%.*s>%s\n",
			pk->v.len, pk->v.s, sch->table.len, sch->table.s, generated ?
			" (seq:<table> is behind the stored ids)" : "");
		/* nothing was written: the entries added above go, re-checked */
		for (c = 0; c < sch->nr_cols; c++)
			if (w[c].cl == RDB_W_SET || w[c].cl == RDB_W_NEW)
				rdb_ib_push(con, &ib, c, &w[c].v, 0);
		rdb_ib_flush(con, &ib);
		goto out;
	}

	for (c = 0, i = 0; c < sch->nr_cols; c++) {
		cl = w[c].cl;
		if (!RDB_HAS_IDX(&sch->cols[c]) ||
		(cl == RDB_W_NONE && sc != &rdb_lua_replace))
			continue;
		old = sc == &rdb_lua_insert ? NULL : rdb_idx_old(reply, i++, &ov);
		new = added = NULL;
		if (cl == RDB_W_SET || (cl == RDB_W_NEW &&
		(sc != &rdb_lua_upsert || st == 2)))
			new = &w[c].v;
		else if (cl == RDB_W_NEW)
			/* the row existed: the default was not written */
			new = old, added = &w[c].v;
		rdb_ib_settle(con, &ib, c, old, new, added);
	}
	rdb_ib_flush(con, &ib);

	con->last_insert_id = col->is_auto ? id : 0;
	rc = 0;
out:
	if (reply)
		freeReplyObject(reply);
	rdb_key_free(&key);
	if (w) pkg_free(w);
	if (argv) pkg_free(argv);
	if (argvlen) pkg_free(argvlen);
	return rc;
}


int db_redis_insert(const db_con_t* _h, const db_key_t* _k,
		const db_val_t* _v, const int _n)
{
	return rdb_store_row(_h, _k, _v, _n, RDB_STORE_INSERT);
}

int db_redis_replace(const db_con_t* _h, const db_key_t* _k,
		const db_val_t* _v, const int _n)
{
	return rdb_store_row(_h, _k, _v, _n, RDB_STORE_REPLACE);
}

int db_redis_insert_update(const db_con_t* _h, const db_key_t* _k,
		const db_val_t* _v, const int _n)
{
	return rdb_store_row(_h, _k, _v, _n, RDB_STORE_MERGE);
}

int db_redis_last_inserted_id(const db_con_t* _h)
{
	long long id;

	if (!_h || !CON_REDIS(_h))
		return -1;
	id = CON_REDIS(_h)->last_insert_id;
	if (id < 0 || id > INT_MAX) {
		LM_ERR("last inserted id %lld does not fit the int of the "
			"DB API\n", id);
		return -1;
	}
	return (int)id;
}


/* an indexed column a write touches; v.s NULL: it becomes NULL */
struct rdb_icol {
	int col;
	str v;
};

struct rdb_write_ctx {
	const char **argv;
	size_t *argvlen;
	int argc;
	int gbase;              /* argv index of the first guard */
	str setpk;              /* update: pk value of the SET list, if any */
	struct rdb_icol *icol;  /* in the order of the script's field list */
	int ni;
};

static int rdb_del_key(struct redis_con *con, const str *rowkey)
{
	const char *argv[2];
	size_t argvlen[2];
	redisReply *reply;

	argv[0] = "DEL";     argvlen[0] = 3;
	argv[1] = rowkey->s; argvlen[1] = rowkey->len;

	reply = rdb_cmd_key(con, rowkey, 2, argv, argvlen);
	if (!reply || reply->type != REDIS_REPLY_INTEGER) {
		LM_ERR("DEL <%.*s> failed%s%s\n", rowkey->len, rowkey->s,
			reply && reply->type == REDIS_REPLY_ERROR ? ": " : "",
			reply && reply->type == REDIS_REPLY_ERROR ? reply->str : "");
		if (reply)
			freeReplyObject(reply);
		return -1;
	}
	freeReplyObject(reply);
	return 0;
}

static int rdb_delete_cb(struct redis_con *con, const struct rdb_op *op,
		struct rdb_row *row, void *arg)
{
	struct rdb_write_ctx *ctx = (struct rdb_write_ctx *)arg;
	const str *old;
	struct rdb_ibatch ib;
	redisReply *reply;
	long long st;
	str pk, ov;
	int i;

	/* the pk never changes: no guard, a plain DEL is enough */
	if (op->nguard == 0 && ctx->ni == 0)
		return rdb_del_key(con, row->key);
	if (rdb_cas_row(con, op, row, &rdb_lua_delete, ctx->argc,
	ctx->argv, ctx->argvlen, ctx->gbase, &st, &reply) < 0)
		return -1;

	pk.s = row->key->s + op->sch->table.len + 1;
	pk.len = row->key->len - op->sch->table.len - 1;
	rdb_ib_init(&ib, op->sch, &pk);
	for (i = 0; st == 1 && i < ctx->ni; i++)
		if ((old = rdb_idx_old(reply, i, &ov)))
			rdb_ib_push(con, &ib, ctx->icol[i].col, old, 0);
	rdb_ib_flush(con, &ib);
	if (reply)
		freeReplyObject(reply);
	return 0;
}

int db_redis_delete(const db_con_t* _h, const db_key_t* _k,
		const db_op_t* _o, const db_val_t* _v, const int _n)
{
	struct redis_con *con;
	struct rdb_schema *sch;
	struct rdb_op op;
	struct rdb_write_ctx ctx;
	char nibuf[16], ngbuf[16];
	int c, eq, is_or, rc = -1;

	if (!_h || !CON_TABLE(_h)) {
		LM_ERR("invalid delete parameters\n");
		return -1;
	}

	con = CON_REDIS(_h);
	is_or = (_h->flags & CON_OR_OPERATOR) ? 1 : 0;
	CON_OR_RESET(_h);

	rdb_maybe_refresh(con);

	sch = rdb_get_schema(con, CON_TABLE(_h));
	if (!sch)
		return -1;

	if (rdb_op_init(&op, sch, _k, _o, _v, _n, is_or) < 0)
		return -1;

	/* a delete of all rows empties the index sets afterwards; any other
	 * one has the script report the indexed fields of each row */
	memset(&ctx, 0, sizeof ctx);
	ctx.ni = op.nf ? sch->nr_idx : 0;
	ctx.gbase = 6 + ctx.ni;
	ctx.argc = ctx.gbase + 3*op.nguard;
	ctx.argv = pkg_malloc(ctx.argc * sizeof *ctx.argv);
	ctx.argvlen = pkg_malloc(ctx.argc * sizeof *ctx.argvlen);
	ctx.icol = pkg_malloc((ctx.ni + 1) * sizeof *ctx.icol);
	if (!ctx.argv || !ctx.argvlen || !ctx.icol) {
		LM_ERR("no more pkg memory for delete\n");
		goto out;
	}
	rdb_push(ctx.argv, ctx.argvlen, 4, nibuf,
		snprintf(nibuf, sizeof nibuf, "%d", ctx.ni));
	for (c = 0, ctx.ni = 0; op.nf && c < sch->nr_cols; c++)
		if (RDB_HAS_IDX(&sch->cols[c])) {
			rdb_push(ctx.argv, ctx.argvlen, 5 + ctx.ni,
				sch->cols[c].name.s, sch->cols[c].name.len);
			ctx.icol[ctx.ni++].col = c;
		}
	rdb_push(ctx.argv, ctx.argvlen, ctx.gbase - 1, ngbuf,
		snprintf(ngbuf, sizeof ngbuf, "%d", op.nguard));

	rc = rdb_walk(con, &op, 1, rdb_delete_cb, &ctx);
	for (c = 0, eq = 0; rc == 0 && op.nf == 0 && c < sch->nr_cols; c++) {
		if (sch->cols[c].indexed && !eq++)
			rc = rdb_scan_keys(con, "idx:", &sch->table,
				rdb_idx_sweep_keys, sch);
		if (rc == 0 && sch->cols[c].ranged)
			rc = rdb_zidx_walk(con, sch, NULL, c, "-inf", "+inf", NULL,
				NULL);
	}
out:
	if (ctx.argv)
		pkg_free(ctx.argv);
	if (ctx.argvlen)
		pkg_free(ctx.argvlen);
	if (ctx.icol)
		pkg_free(ctx.icol);
	rdb_op_free(&op);
	return rc;
}


static int rdb_update_cb(struct redis_con *con, const struct rdb_op *op,
		struct rdb_row *row, void *arg)
{
	struct rdb_write_ctx *ctx = (struct rdb_write_ctx *)arg;
	const struct rdb_icol *ic;
	struct rdb_ibatch ib;
	redisReply *reply;
	long long st;
	str pk, ov;
	int i;

	pk.s = row->key->s + op->sch->table.len + 1;
	pk.len = row->key->len - op->sch->table.len - 1;
	if (ctx->setpk.s && !rdb_str_eq(&ctx->setpk, &pk)) {
		LM_ERR("row <%.*s>: changing the primary key is not supported\n",
			row->key->len, row->key->s);
		return -1;
	}

	/* index entries before the row, as for an insert */
	rdb_ib_init(&ib, op->sch, &pk);
	for (i = 0; i < ctx->ni; i++) {
		ic = &ctx->icol[i];
		if (ic->v.s)
			rdb_ib_push(con, &ib, ic->col, &ic->v, 1);
	}
	rdb_ib_flush(con, &ib);
	if (ib.err)
		return -1;
	if (rdb_cas_row(con, op, row, &rdb_lua_update, ctx->argc,
	ctx->argv, ctx->argvlen, ctx->gbase, &st, &reply) < 0)
		return -1;
	/* written: settle; row gone: the entries added above go, re-checked */
	for (i = 0; i < ctx->ni; i++) {
		ic = &ctx->icol[i];
		if (st == 1)
			rdb_ib_settle(con, &ib, ic->col, rdb_idx_old(reply, i, &ov),
				ic->v.s ? &ic->v : NULL, NULL);
		else if (ic->v.s)
			rdb_ib_push(con, &ib, ic->col, &ic->v, 0);
	}
	rdb_ib_flush(con, &ib);
	if (reply)
		freeReplyObject(reply);
	return 0;
}

int db_redis_update(const db_con_t* _h, const db_key_t* _k,
		const db_op_t* _o, const db_val_t* _v, const db_key_t* _uk,
		const db_val_t* _uv, const int _n, const int _un)
{
	struct redis_con *con;
	struct rdb_schema *sch;
	const struct rdb_col *col;
	struct rdb_op op;
	struct rdb_write_ctx ctx;
	char (*numbufs)[RDB_NUM_MAX] = NULL;
	char nibuf[16], ngbuf[16], nsbuf[16];
	str v;
	int i, j, c, pass, cap, ns = 0, is_or, rc = -1;

	if (!_h || !CON_TABLE(_h) || !_uk || !_uv || _un <= 0) {
		LM_ERR("invalid update parameters\n");
		return -1;
	}

	con = CON_REDIS(_h);
	is_or = (_h->flags & CON_OR_OPERATOR) ? 1 : 0;
	CON_OR_RESET(_h);

	rdb_maybe_refresh(con);

	sch = rdb_get_schema(con, CON_TABLE(_h));
	if (!sch)
		return -1;

	if (rdb_op_init(&op, sch, _k, _o, _v, _n, is_or) < 0)
		return -1;

	memset(&ctx, 0, sizeof ctx);
	cap = 7 + 3*op.nguard + 3*_un;
	numbufs = pkg_malloc(_un * sizeof *numbufs);
	ctx.argv = pkg_malloc(cap * sizeof *ctx.argv);
	ctx.argvlen = pkg_malloc(cap * sizeof *ctx.argvlen);
	ctx.icol = pkg_malloc(_un * sizeof *ctx.icol);
	if (!numbufs || !ctx.argv || !ctx.argvlen || !ctx.icol) {
		LM_ERR("no more pkg memory for update\n");
		goto out;
	}

	/* the script reports the indexed columns of the SET list */
	for (i = 0; i < _un; i++) {
		c = rdb_schema_col(sch, _uk[i]);
		if (c < 0 || !RDB_HAS_IDX(&sch->cols[c]))
			continue;
		rdb_push(ctx.argv, ctx.argvlen, 5 + ctx.ni, sch->cols[c].name.s,
			sch->cols[c].name.len);
		ctx.icol[ctx.ni].col = c;
		ctx.icol[ctx.ni++].v.s = NULL;
	}
	rdb_push(ctx.argv, ctx.argvlen, 4, nibuf,
		snprintf(nibuf, sizeof nibuf, "%d", ctx.ni));
	ctx.gbase = 7 + ctx.ni;
	ctx.argc = ctx.gbase + 3*op.nguard;

	/* pass 0: the values to set, pass 1: the columns set to NULL */
	for (pass = 0; pass < 2; pass++) {
		for (i = 0; i < _un; i++) {
			c = rdb_schema_col(sch, _uk[i]);
			if (c < 0) {
				LM_ERR("unknown column <%.*s> in table <%.*s>\n",
					_uk[i]->len, _uk[i]->s,
					sch->table.len, sch->table.s);
				goto out;
			}
			col = &sch->cols[c];
			if (!VAL_NULL(&_uv[i])) {
				if (pass)
					continue;
				if (rdb_val2stored(col, &_uv[i], numbufs[i], &v) < 0)
					goto out;
				/* the pk may be "set" to the value the row has */
				if (c == sch->pk) {
					if (ctx.setpk.s && (ctx.setpk.len != v.len ||
					memcmp(ctx.setpk.s, v.s, v.len) != 0)) {
						LM_ERR("two values for the primary key\n");
						goto out;
					}
					ctx.setpk.s = v.s ? v.s : "";
					ctx.setpk.len = v.len;
					continue;
				}
			} else if (col->nullable || (sch->legacy && c != sch->pk)) {
				if (pass)
					ctx.argc = rdb_push(ctx.argv, ctx.argvlen, ctx.argc,
						col->name.s, col->name.len);
				continue;
			} else if (col->def.s && c != sch->pk) {
				if (pass)
					continue;
				v = col->def;
			} else {
				LM_ERR("column <%s> of table <%.*s> cannot be NULL\n",
					col->name.s, sch->table.len, sch->table.s);
				goto out;
			}
			ctx.argc = rdb_push(ctx.argv, ctx.argvlen, ctx.argc,
				col->name.s, col->name.len);
			ctx.argc = rdb_push(ctx.argv, ctx.argvlen, ctx.argc,
				v.s ? v.s : "", v.len);
			ns++;
			for (j = 0; j < ctx.ni; j++)
				if (ctx.icol[j].col == c) {
					ctx.icol[j].v.s = v.s ? v.s : "";
					ctx.icol[j].v.len = v.len;
				}
		}
	}
	rdb_push(ctx.argv, ctx.argvlen, ctx.gbase - 2, ngbuf,
		snprintf(ngbuf, sizeof ngbuf, "%d", op.nguard));
	rdb_push(ctx.argv, ctx.argvlen, ctx.gbase - 1, nsbuf,
		snprintf(nsbuf, sizeof nsbuf, "%d", ns));

	rc = rdb_walk(con, &op, 1, rdb_update_cb, &ctx);
out:
	if (numbufs)
		pkg_free(numbufs);
	if (ctx.argv)
		pkg_free(ctx.argv);
	if (ctx.argvlen)
		pkg_free(ctx.argvlen);
	if (ctx.icol)
		pkg_free(ctx.icol);
	rdb_op_free(&op);
	return rc;
}
