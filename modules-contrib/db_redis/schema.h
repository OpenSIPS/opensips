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

#ifndef DB_REDIS_SCHEMA_H
#define DB_REDIS_SCHEMA_H

#include <time.h>

#include "../../str.h"
#include "../../db/db_val.h"
#include "redis_con.h"

#define RDB_NUM_MAX   32   /* fits any printed number */
#define RDB_TABLE_MAX 64   /* table name length */

/* "schema:<table>" hash layout: README.md, Data Model */
struct rdb_col {
	str name;
	db_type_t type;
	int nullable;
	int is_auto;      /* INCR seq:<table> when the caller gives no value */
	int is_unsigned;  /* int: 0..UINT_MAX, bigint: 0..ULLONG_MAX */
	int indexed;      /* named in "__index": equality index */
	int idx_ok;       /* 1: named in "__idxok", lookups may use the index */
	int ranged;       /* named in "__rindex": range index */
	int ridx_ok;      /* 1: named in "__ridxok" */
	str def;          /* default in stored form (NUL-terminated), s=NULL: none */
};

struct rdb_schema {
	str table;
	int nr_cols;
	struct rdb_col *cols;
	int pk;           /* index into cols[] */
	int legacy;       /* no "__format" field: NOT NULL not enforced */
	int nr_idx;       /* columns with an index of either kind */
	time_t idx_read;  /* when "__idxok", "__ridxok" were last asked for */
	int idx_known;    /* they were read at least once */
	int idx_fail;     /* the last read failed (logged once) */
	time_t retry;     /* not 0: no usable schema, not read again before */
	struct rdb_schema *next;
};

/* a value in column terms: ll for int, bigint (unsigned: the bit pattern)
 * and datetime (Unix time), d for double, s for string and blob */
struct rdb_cell {
	long long ll;
	double d;
	str s;
};

/* cached; reads "schema:<table>" on first use, NULL if there is none */
struct rdb_schema *rdb_get_schema(struct redis_con *con, const str *table);

/* column index, -1 if the table has no such column */
int rdb_schema_col(const struct rdb_schema *sch, const str *name);

void rdb_free_schemas(struct redis_con *con);

/* 1 if lookups may use the equality (range: the range) index on column
 * c, 0 if not, -1 if never read; a failed re-read keeps the state */
int rdb_idx_usable(struct redis_con *con, struct rdb_schema *sch, int c,
		int range);

/* 0 for a name that is too long, has a ':' or is a reserved key prefix */
int rdb_table_name_ok(const str *table);

/* strict parse of a stored (or caller) text for a column; -1 if it is
 * not a value of the column type; c->s points into s */
int rdb_str2cell(const struct rdb_col *col, const char *s, int len,
		struct rdb_cell *c);

/* stored form of a value; numbers are printed into buf[RDB_NUM_MAX] */
void rdb_cell2str(const struct rdb_col *col, const struct rdb_cell *c,
		char *buf, str *out);

int rdb_cell_cmp(const struct rdb_col *col, const struct rdb_cell *a,
		const struct rdb_cell *b);

/* shortest text that reads back as the same double; returns its length */
int rdb_double2str(double d, char *buf);

#endif /* DB_REDIS_SCHEMA_H */
