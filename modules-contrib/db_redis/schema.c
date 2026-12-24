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

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <math.h>
#include <ctype.h>

#include "../../dprint.h"
#include "../../mem/mem.h"
#include "../../ut.h"
#include "../../db/db_ut.h"
#include "schema.h"

#define SCHEMA_KEY_PREFIX     "schema:"
#define SCHEMA_KEY_PREFIX_LEN (sizeof(SCHEMA_KEY_PREFIX)-1)
#define SCHEMA_DEF_PREFIX     "__default:"
#define SCHEMA_DEF_PREFIX_LEN (sizeof(SCHEMA_DEF_PREFIX)-1)

#define RDB_MAX_COLS      1024
#define RDB_SCHEMA_RETRY  5    /* s between two reads of a missing schema */
#define RDB_IDXOK_TTL     5    /* s between two reads of the "ok" fields */

#define RDB_TYPE_UNSET    ((db_type_t)-1)


/* decimal digits only, the whole string, value <= max */
static int rdb_digits(const char *s, int len, unsigned long long max,
		unsigned long long *v)
{
	unsigned long long n = 0;
	int i;

	if (len <= 0)
		return -1;
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		if (n > (max - (s[i] - '0')) / 10)
			return -1;
		n = n * 10 + (s[i] - '0');
	}
	*v = n;
	return 0;
}

static int rdb_str2ll(const char *s, int len, long long *v)
{
	unsigned long long n;

	if (len > 0 && s[0] == '-') {
		if (rdb_digits(s + 1, len - 1, (unsigned long long)LLONG_MAX + 1,
		&n) < 0)
			return -1;
		*v = n > (unsigned long long)LLONG_MAX ? LLONG_MIN : -(long long)n;
		return 0;
	}
	if (rdb_digits(s, len, LLONG_MAX, &n) < 0)
		return -1;
	*v = (long long)n;
	return 0;
}

static int rdb_str2double(const char *s, int len, double *v)
{
	char buf[RDB_NUM_MAX], *end;

	/* values written before the %g format were padded with blanks */
	while (len > 0 && s[len-1] == ' ')
		len--;
	if (len <= 0 || len >= RDB_NUM_MAX)
		return -1;
	memcpy(buf, s, len);
	buf[len] = 0;
	if (strspn(buf, "0123456789+-.eE") != (size_t)len)
		return -1;
	*v = strtod(buf, &end);
	return (end == buf + len && isfinite(*v)) ? 0 : -1;
}

int rdb_str2cell(const struct rdb_col *col, const char *s, int len,
		struct rdb_cell *c)
{
	unsigned long long u;
	char buf[RDB_NUM_MAX];
	time_t t;

	switch (col->type) {
	case DB_INT:
		if (col->is_unsigned) {
			if (rdb_digits(s, len, UINT_MAX, &u) == 0)
				c->ll = (long long)u;
			/* a negative int was the stored form of the high values */
			else if (rdb_str2ll(s, len, &c->ll) == 0 && c->ll >= INT_MIN &&
			c->ll < 0)
				c->ll = (long long)(unsigned int)c->ll;
			else
				return -1;
			return 0;
		}
		if (rdb_str2ll(s, len, &c->ll) < 0 || c->ll < INT_MIN ||
		c->ll > INT_MAX)
			return -1;
		return 0;
	case DB_BIGINT:
		if (!col->is_unsigned)
			return rdb_str2ll(s, len, &c->ll);
		if (rdb_digits(s, len, ULLONG_MAX, &u) == 0)
			c->ll = (long long)u;
		else if (rdb_str2ll(s, len, &c->ll) < 0)
			return -1;
		return 0;
	case DB_DATETIME:
		if (rdb_str2ll(s, len, &c->ll) == 0)
			return 0;
		/* the SQL text form, as the generated schema defaults have it */
		if (len < 10 || len >= RDB_NUM_MAX || s[4] != '-')
			return -1;
		memcpy(buf, s, len);
		buf[len] = 0;
		if (db_str2time(buf, &t) < 0)
			return -1;
		c->ll = (long long)t;
		return 0;
	case DB_DOUBLE:
		return rdb_str2double(s, len, &c->d);
	default:
		c->s.s = (char *)s;
		c->s.len = len;
		return 0;
	}
}

int rdb_double2str(double d, char *buf)
{
	int prec, len = 0;

	for (prec = 15; prec <= 17; prec++) {
		len = snprintf(buf, RDB_NUM_MAX, "%.*g", prec, d);
		if (strtod(buf, NULL) == d)
			break;
	}
	return len;
}

void rdb_cell2str(const struct rdb_col *col, const struct rdb_cell *c,
		char *buf, str *out)
{
	switch (col->type) {
	case DB_BIGINT:
		if (col->is_unsigned) {
			out->len = snprintf(buf, RDB_NUM_MAX, "%llu",
				(unsigned long long)c->ll);
			break;
		}
		/* fall through */
	case DB_INT:
	case DB_DATETIME:
		out->len = snprintf(buf, RDB_NUM_MAX, "%lld", c->ll);
		break;
	case DB_DOUBLE:
		out->len = rdb_double2str(c->d, buf);
		break;
	default:
		*out = c->s;
		return;
	}
	out->s = buf;
}

int rdb_cell_cmp(const struct rdb_col *col, const struct rdb_cell *a,
		const struct rdb_cell *b)
{
	unsigned long long ua, ub;
	int c, min;

	switch (col->type) {
	case DB_BIGINT:
		if (col->is_unsigned) {
			ua = (unsigned long long)a->ll;
			ub = (unsigned long long)b->ll;
			return (ua > ub) - (ua < ub);
		}
		/* fall through */
	case DB_INT:
	case DB_DATETIME:
		return (a->ll > b->ll) - (a->ll < b->ll);
	case DB_DOUBLE:
		return (a->d > b->d) - (a->d < b->d);
	default:
		min = a->s.len < b->s.len ? a->s.len : b->s.len;
		c = min ? memcmp(a->s.s, b->s.s, min) : 0;
		if (c == 0)
			c = (a->s.len > b->s.len) - (a->s.len < b->s.len);
		return c;
	}
}


/* type[,null][,auto][,unsigned]: exact words, each attribute once */
static int rdb_parse_type(const char *s, size_t len, struct rdb_col *col)
{
	static const struct { const char *word; db_type_t type; } types[] = {
		{"int", DB_INT}, {"bigint", DB_BIGINT}, {"double", DB_DOUBLE},
		{"string", DB_STRING}, {"blob", DB_BLOB}, {"datetime", DB_DATETIME}
	};
	const char *p = s, *q, *end = s + len;
	size_t l, i;
	int *attr;

	q = memchr(p, ',', end - p);
	if (!q)
		q = end;
	l = q - p;
	for (i = 0; i < sizeof(types)/sizeof(types[0]); i++)
		if (strlen(types[i].word) == l && memcmp(p, types[i].word, l) == 0)
			break;
	if (i == sizeof(types)/sizeof(types[0]))
		return -1;
	col->type = types[i].type;

	while (q < end) {
		p = q + 1;
		q = memchr(p, ',', end - p);
		if (!q)
			q = end;
		l = q - p;
		if (l == 4 && memcmp(p, "null", 4) == 0)
			attr = &col->nullable;
		else if (l == 4 && memcmp(p, "auto", 4) == 0)
			attr = &col->is_auto;
		else if (l == 8 && memcmp(p, "unsigned", 8) == 0)
			attr = &col->is_unsigned;
		else
			return -1;
		if (*attr)
			return -1;
		*attr = 1;
	}

	if ((col->is_auto || col->is_unsigned) && col->type != DB_INT &&
	col->type != DB_BIGINT)
		return -1;
	return 0;
}


int rdb_table_name_ok(const str *table)
{
	static const str reserved[] = {str_init("seq"), str_init("schema"),
		str_init("idx"), str_init("zidx")};
	unsigned int i;

	if (table->len <= 0 || table->len > RDB_TABLE_MAX ||
	memchr(table->s, ':', table->len))
		return 0;
	for (i = 0; i < sizeof(reserved)/sizeof(reserved[0]); i++)
		if (table->len == reserved[i].len &&
		memcmp(table->s, reserved[i].s, table->len) == 0)
			return 0;
	return 1;
}


static void rdb_free_schema(struct rdb_schema *sch)
{
	int c;

	if (sch->cols) {
		for (c = 0; c < sch->nr_cols; c++) {
			if (sch->cols[c].name.s)
				pkg_free(sch->cols[c].name.s);
			if (sch->cols[c].def.s)
				pkg_free(sch->cols[c].def.s);
		}
		pkg_free(sch->cols);
	}
	pkg_free(sch);
}


/* keep the "__default:<column>" value in the stored form of the column */
static int rdb_set_default(struct rdb_col *col, const char *s, int len)
{
	struct rdb_cell cell;
	char buf[RDB_NUM_MAX];
	str v;

	if (rdb_str2cell(col, s, len, &cell) < 0)
		return -1;
	rdb_cell2str(col, &cell, buf, &v);
	col->def.s = pkg_malloc(v.len + 1);
	if (!col->def.s)
		return -1;
	memcpy(col->def.s, v.s, v.len);
	col->def.s[v.len] = 0;
	col->def.len = v.len;
	return 0;
}


/* next blank-separated word of [*p, end), 0 at the end */
static int rdb_next_word(const char **p, const char *end, str *w)
{
	while (*p < end && **p == ' ') (*p)++;
	w->s = (char *)*p;
	while (*p < end && **p != ' ') (*p)++;
	w->len = *p - w->s;
	return w->len > 0;
}

/* "__index" (equality) or "__rindex" (range): never the pk; no blob or
 * double, a range index on int, bigint and datetime columns only */
static int rdb_set_indexes(struct rdb_schema *sch, const char *s, int len,
		int range)
{
	const char *p = s, *end = s + len;
	struct rdb_col *col;
	str w;
	int c, i;

	while (rdb_next_word(&p, end, &w)) {
		c = rdb_schema_col(sch, &w);
		if (c < 0 || c == sch->pk)
			goto bad;
		col = &sch->cols[c];
		if (col->type == DB_BLOB || col->type == DB_DOUBLE ||
		(range && col->type != DB_INT && col->type != DB_BIGINT &&
		col->type != DB_DATETIME))
			goto bad;
		for (i = 0; i < w.len; i++)
			if (!isalnum((unsigned char)w.s[i]) && w.s[i] != '_')
				goto bad;
		if (!col->indexed && !col->ranged)
			sch->nr_idx++;
		if (range)
			col->ranged = 1;
		else
			col->indexed = 1;
	}
	return 0;
bad:
	LM_ERR("%s of table <%.*s>: <%.*s> cannot be indexed (unknown column, "
		"primary key, %s, or a name outside [A-Za-z0-9_])\n",
		range ? "__rindex" : "__index", sch->table.len, sch->table.s,
		w.len, w.s, range ? "not int, bigint or datetime" : "blob, double");
	return -1;
}


/* *missing is set when Redis answered and the table has no usable schema */
static struct rdb_schema *rdb_load_schema(struct redis_con *con,
		const str *table, int *missing)
{
	struct rdb_schema *sch = NULL;
	redisReply *reply = NULL, *k, *v;
	char keybuf[SCHEMA_KEY_PREFIX_LEN + RDB_TABLE_MAX];
	str key;
	const char *argv[2];
	size_t argvlen[2];
	str cols_spec = STR_NULL, pk_name = STR_NULL, index = STR_NULL;
	str rindex = STR_NULL;
	str name;
	char *p, *end;
	size_t i;
	int c, n, format = 0;

	*missing = 0;
	if (!rdb_table_name_ok(table)) {
		LM_ERR("table name <%.*s> cannot be used: 1..%d bytes, no ':', "
			"not seq, schema, idx or zidx\n", table->len, table->s,
			RDB_TABLE_MAX);
		return NULL;
	}

	memcpy(keybuf, SCHEMA_KEY_PREFIX, SCHEMA_KEY_PREFIX_LEN);
	memcpy(keybuf + SCHEMA_KEY_PREFIX_LEN, table->s, table->len);
	key.s = keybuf;
	key.len = SCHEMA_KEY_PREFIX_LEN + table->len;

	argv[0] = "HGETALL";      argvlen[0] = 7;
	argv[1] = key.s;          argvlen[1] = key.len;

	reply = rdb_cmd_key(con, &key, 2, argv, argvlen);
	if (!reply) {
		LM_ERR("failed to fetch schema for table <%.*s>\n",
			table->len, table->s);
		return NULL;
	}
	if (reply->type != REDIS_REPLY_ARRAY) {
		LM_ERR("reading <%.*s> failed: %s\n", key.len, key.s,
			reply->type == REDIS_REPLY_ERROR ? reply->str :
			"unexpected reply type");
		goto error;
	}

	*missing = 1;
	if (reply->elements == 0) {
		LM_ERR("no schema provisioned for table <%.*s> "
			"(missing hash <%.*s>)\n",
			table->len, table->s, key.len, key.s);
		goto error;
	}

	for (i = 0; i+1 < reply->elements; i += 2) {
		k = reply->element[i];
		v = reply->element[i+1];
		if (k->type != REDIS_REPLY_STRING || v->type != REDIS_REPLY_STRING) {
			LM_ERR("schema of table <%.*s> has a non-string field\n",
				table->len, table->s);
			goto error;
		}
		if (k->len == 6 && memcmp(k->str, "__cols", 6) == 0) {
			cols_spec.s = v->str;
			cols_spec.len = v->len;
		} else if (k->len == 4 && memcmp(k->str, "__pk", 4) == 0) {
			pk_name.s = v->str;
			pk_name.len = v->len;
		} else if (k->len == 7 && memcmp(k->str, "__index", 7) == 0) {
			index.s = v->str;
			index.len = v->len;
		} else if (k->len == 8 && memcmp(k->str, "__rindex", 8) == 0) {
			rindex.s = v->str;
			rindex.len = v->len;
		} else if (k->len == 8 && memcmp(k->str, "__format", 8) == 0) {
			if (v->len != 1 || v->str[0] != '2') {
				LM_ERR("schema of table <%.*s> has the unknown __format "
					"<%.*s>\n", table->len, table->s, (int)v->len, v->str);
				goto error;
			}
			format = 2;
		}
	}
	if (!cols_spec.s || !pk_name.s) {
		LM_ERR("schema of table <%.*s> lacks __cols or __pk\n",
			table->len, table->s);
		goto error;
	}

	sch = pkg_malloc(sizeof *sch + table->len);
	if (!sch)
		goto oom;
	memset(sch, 0, sizeof *sch);
	sch->table.s = (char *)(sch + 1);
	sch->table.len = table->len;
	memcpy(sch->table.s, table->s, table->len);
	sch->pk = -1;

	n = 0;
	p = cols_spec.s;
	end = cols_spec.s + cols_spec.len;
	while (p < end) {
		while (p < end && *p == ' ') p++;
		if (p == end) break;
		n++;
		while (p < end && *p != ' ') p++;
	}
	if (n == 0 || n > RDB_MAX_COLS) {
		LM_ERR("%d columns in __cols of table <%.*s> (1..%d)\n",
			n, table->len, table->s, RDB_MAX_COLS);
		goto error;
	}

	sch->cols = pkg_malloc(n * sizeof *sch->cols);
	if (!sch->cols)
		goto oom;
	memset(sch->cols, 0, n * sizeof *sch->cols);
	sch->nr_cols = n;

	p = cols_spec.s;
	for (c = 0; c < n; c++) {
		while (p < end && *p == ' ') p++;
		name.s = p;
		while (p < end && *p != ' ') p++;
		name.len = p - name.s;

		if (rdb_schema_col(sch, &name) >= 0) {
			LM_ERR("column <%.*s> is twice in __cols of table <%.*s>\n",
				name.len, name.s, table->len, table->s);
			goto error;
		}
		sch->cols[c].name.s = pkg_malloc(name.len + 1);
		if (!sch->cols[c].name.s)
			goto oom;
		memcpy(sch->cols[c].name.s, name.s, name.len);
		sch->cols[c].name.s[name.len] = 0;
		sch->cols[c].name.len = name.len;
		sch->cols[c].type = RDB_TYPE_UNSET;

		if (name.len == pk_name.len &&
		memcmp(name.s, pk_name.s, name.len) == 0)
			sch->pk = c;
	}

	/* column types; other "__" fields are left for later extensions */
	for (i = 0; i+1 < reply->elements; i += 2) {
		k = reply->element[i];
		v = reply->element[i+1];
		if (k->len >= 2 && k->str[0] == '_' && k->str[1] == '_')
			continue;
		name.s = k->str;
		name.len = k->len;
		c = rdb_schema_col(sch, &name);
		if (c < 0) {
			LM_ERR("field <%.*s> in the schema of table <%.*s> is not "
				"a column of __cols\n", name.len, name.s,
				table->len, table->s);
			goto error;
		}
		if (rdb_parse_type(v->str, v->len, &sch->cols[c]) < 0) {
			LM_ERR("bad type <%.*s> for column <%.*s> in "
				"table <%.*s>\n", (int)v->len, v->str,
				name.len, name.s, table->len, table->s);
			goto error;
		}
	}

	for (c = 0; c < n; c++) {
		if (sch->cols[c].type == RDB_TYPE_UNSET) {
			LM_ERR("column <%s> in __cols has no type field in "
				"schema of table <%.*s>\n", sch->cols[c].name.s,
				table->len, table->s);
			goto error;
		}
		if (sch->cols[c].is_auto && c != sch->pk) {
			LM_ERR("column <%s> of table <%.*s>: only the primary key "
				"can be auto\n", sch->cols[c].name.s,
				table->len, table->s);
			goto error;
		}
	}

	if (sch->pk < 0 || sch->cols[sch->pk].nullable) {
		LM_ERR("__pk column <%.*s> of table <%.*s> is not in __cols "
			"or is nullable\n", pk_name.len, pk_name.s,
			table->len, table->s);
		goto error;
	}

	for (i = 0; i+1 < reply->elements; i += 2) {
		k = reply->element[i];
		v = reply->element[i+1];
		if (k->len <= SCHEMA_DEF_PREFIX_LEN ||
		memcmp(k->str, SCHEMA_DEF_PREFIX, SCHEMA_DEF_PREFIX_LEN) != 0)
			continue;
		name.s = k->str + SCHEMA_DEF_PREFIX_LEN;
		name.len = k->len - SCHEMA_DEF_PREFIX_LEN;
		c = rdb_schema_col(sch, &name);
		if (c < 0 || rdb_set_default(&sch->cols[c], v->str, v->len) < 0) {
			LM_ERR("bad default <%.*s> for column <%.*s> of table "
				"<%.*s>\n", (int)v->len, v->str, name.len, name.s,
				table->len, table->s);
			goto error;
		}
	}

	if (index.s && rdb_set_indexes(sch, index.s, index.len, 0) < 0)
		goto error;
	if (rindex.s && rdb_set_indexes(sch, rindex.s, rindex.len, 1) < 0)
		goto error;

	if (!format) {
		sch->legacy = 1;
		LM_INFO("schema of table <%.*s> has no __format field (old "
			"format): NOT NULL is not checked on insert\n",
			table->len, table->s);
	}

	freeReplyObject(reply);
	*missing = 0;

	LM_DBG("loaded schema for table <%.*s>: %d columns, pk <%.*s>\n",
		table->len, table->s, sch->nr_cols,
		sch->cols[sch->pk].name.len, sch->cols[sch->pk].name.s);
	return sch;

oom:
	*missing = 0;
	LM_ERR("no more pkg memory while loading schema for <%.*s>\n",
		table->len, table->s);
error:
	if (reply)
		freeReplyObject(reply);
	if (sch)
		rdb_free_schema(sch);
	return NULL;
}


struct rdb_schema *rdb_get_schema(struct redis_con *con, const str *table)
{
	struct rdb_schema *sch, **prev;
	int missing;

	for (prev = &con->schemas; (sch = *prev); prev = &sch->next) {
		if (sch->table.len != table->len ||
		memcmp(sch->table.s, table->s, table->len) != 0)
			continue;
		if (!sch->retry)
			return sch;
		if (time(NULL) < sch->retry) {
			LM_DBG("no usable schema for table <%.*s>\n",
				table->len, table->s);
			return NULL;
		}
		*prev = sch->next;
		rdb_free_schema(sch);
		break;
	}

	sch = rdb_load_schema(con, table, &missing);
	if (!sch && missing) {
		/* remember the miss: no HGETALL and error line per DB call */
		sch = pkg_malloc(sizeof *sch + table->len);
		if (!sch)
			return NULL;
		memset(sch, 0, sizeof *sch);
		sch->table.s = (char *)(sch + 1);
		sch->table.len = table->len;
		memcpy(sch->table.s, table->s, table->len);
		sch->retry = time(NULL) + RDB_SCHEMA_RETRY;
		sch->next = con->schemas;
		con->schemas = sch;
		return NULL;
	}
	if (sch) {
		sch->next = con->schemas;
		con->schemas = sch;
	}
	return sch;
}


int rdb_schema_col(const struct rdb_schema *sch, const str *name)
{
	int i;

	for (i = 0; i < sch->nr_cols; i++)
		if (sch->cols[i].name.len == name->len &&
		sch->cols[i].name.s &&
		memcmp(sch->cols[i].name.s, name->s, name->len) == 0)
			return i;
	return -1;
}


/* the columns named in an "__idxok" (range: "__ridxok") reply */
static void rdb_set_idx_ok(struct rdb_schema *sch, const redisReply *r,
		int range)
{
	const char *p, *end;
	struct rdb_col *col;
	str w;
	int i, *ok;

	/* 1 usable, 0 not usable, -1 not usable and logged */
	for (i = 0; i < sch->nr_cols; i++) {
		ok = range ? &sch->cols[i].ridx_ok : &sch->cols[i].idx_ok;
		if (*ok > 0)
			*ok = 0;
	}
	if (r->type != REDIS_REPLY_STRING)
		return;
	p = r->str;
	end = p + r->len;
	while (rdb_next_word(&p, end, &w)) {
		if ((i = rdb_schema_col(sch, &w)) < 0)
			continue;
		col = &sch->cols[i];
		if (range ? col->ranged : col->indexed)
			*(range ? &col->ridx_ok : &col->idx_ok) = 1;
	}
}

int rdb_idx_usable(struct redis_con *con, struct rdb_schema *sch, int c,
		int range)
{
	char keybuf[SCHEMA_KEY_PREFIX_LEN + RDB_TABLE_MAX];
	const char *argv[4];
	size_t argvlen[4];
	redisReply *reply;
	struct rdb_col *col = &sch->cols[c];
	str key;
	int i, *ok = range ? &col->ridx_ok : &col->idx_ok;

	if (!(range ? col->ranged : col->indexed))
		return 0;
	if (sch->idx_read && time(NULL) - sch->idx_read < RDB_IDXOK_TTL)
		goto done;

	memcpy(keybuf, SCHEMA_KEY_PREFIX, SCHEMA_KEY_PREFIX_LEN);
	memcpy(keybuf + SCHEMA_KEY_PREFIX_LEN, sch->table.s, sch->table.len);
	key.s = keybuf;
	key.len = SCHEMA_KEY_PREFIX_LEN + sch->table.len;

	argv[0] = "HMGET";     argvlen[0] = 5;
	argv[1] = key.s;       argvlen[1] = key.len;
	argv[2] = "__idxok";   argvlen[2] = 7;
	argv[3] = "__ridxok";  argvlen[3] = 8;

	reply = rdb_cmd_key(con, &key, 4, argv, argvlen);
	sch->idx_read = time(NULL);
	for (i = 0; reply && reply->type == REDIS_REPLY_ARRAY &&
	reply->elements == 2 && i < 2; i++)
		if (reply->element[i]->type != REDIS_REPLY_STRING &&
		reply->element[i]->type != REDIS_REPLY_NIL)
			break;
	if (i < 2) {
		if (!sch->idx_fail)
			LM_WARN("cannot read __idxok and __ridxok of <%.*s>: %s\n",
				key.len, key.s, sch->idx_known ? "keeping the last known "
				"state of its indexes" : "the state of its indexes is "
				"unknown");
		sch->idx_fail = 1;
		if (reply)
			freeReplyObject(reply);
		goto done;
	}
	sch->idx_fail = 0;
	sch->idx_known = 1;
	rdb_set_idx_ok(sch, reply->element[0], 0);
	rdb_set_idx_ok(sch, reply->element[1], 1);
	freeReplyObject(reply);

done:
	if (!sch->idx_known)
		return -1;
	if (*ok == 0) {
		LM_WARN("the %s index on column <%s> of table <%.*s> is not named "
			"in %s of its schema: scanning the table\n",
			range ? "range" : "equality", col->name.s, sch->table.len,
			sch->table.s, range ? "__ridxok" : "__idxok");
		*ok = -1;
	}
	return *ok > 0;
}


void rdb_free_schemas(struct redis_con *con)
{
	struct rdb_schema *sch, *next;

	for (sch = con->schemas; sch; sch = next) {
		next = sch->next;
		rdb_free_schema(sch);
	}
	con->schemas = NULL;
}
