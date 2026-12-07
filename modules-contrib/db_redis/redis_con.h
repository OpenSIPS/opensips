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

#ifndef REDIS_CON_H
#define REDIS_CON_H

#include <hiredis/hiredis.h>

/* hiredis < 1.0 has no RESP3 map type; RESP2 never sends one, the
 * constant only has to exist for the comparisons */
#ifndef REDIS_REPLY_MAP
#define REDIS_REPLY_MAP 9
#endif

#include "../../db/db_pool.h"
#include "../../db/db_id.h"
#include "../../str.h"

#define RDB_NR_SLOTS 16384

#define RDB_HOST_MAX 256

/* one TCP connection to one Redis server (a cluster master, or the
 * single endpoint in non-cluster mode) */
typedef struct redis_node {
	char host[RDB_HOST_MAX];
	unsigned short port;
	redisContext *ctx;
	unsigned long long down_until;   /* ms; no reconnect attempt before */
	struct redis_node *next;
} redis_node;

struct rdb_schema;

struct redis_con {
	struct db_id* id;            /**< Connection identifier */
	unsigned int ref;            /**< Reference count */
	struct pool_con *async_pool; /**< Subpool of identical database handles */
	int no_transfers;            /**< Number of async queries to this backend */
	struct db_transfer *transfers; /**< Array of ongoing async operations */
	struct pool_con *next;       /**< Next element in the pool (different id) */

	int mode;
	int dbno;                    /* database of the db URL (single mode) */
	redis_node *nodes;           /* master pool */
	redis_node **slot_map;       /* cluster: slot owner (NULL=unknown) */
	int need_refresh;            /* topology refresh requested (cluster) */
	int need_prune;              /* nodes without slots may be pooled */
	unsigned long long next_refresh; /* ms; no refresh attempt before */

	struct rdb_schema *schemas;  /* cached table schemas */
	long long last_insert_id;    /* per-connection last auto-generated id */
};

#define CON_REDIS(db_con) ((struct redis_con *)((db_con)->tail))

struct redis_con* db_redis_new_connection(const struct db_id* id);
void db_redis_free_connection(struct pool_con* con);

/* run a command routed by 'key' (row key), following cluster redirects;
 * returns a reply that the caller must freeReplyObject(), or NULL */
redisReply *rdb_cmd_key(struct redis_con *con, const str *key,
		int argc, const char **argv, const size_t *argvlen);

/* run a command on an explicit node */
redisReply *rdb_cmd_node(struct redis_con *con, redis_node *node,
		int argc, const char **argv, const size_t *argvlen);

/* same, for commands that must not be executed twice (HSETNX, INCR):
 * never sent again once a full copy was written to a connection */
redisReply *rdb_cmd_key_once(struct redis_con *con, const str *key,
		int argc, const char **argv, const size_t *argvlen);
redisReply *rdb_cmd_node_once(struct redis_con *con, redis_node *node,
		int argc, const char **argv, const size_t *argvlen);

#define RDB_PIPE_MAX  128  /* commands of one rdb_cmd_pipe() call */
#define RDB_PIPE_ARGS 8    /* arguments of one of them, at most */

/* one command of a pipeline: the key routes it and is sent as argv[1] */
struct rdb_pcmd {
	str key;
	int argc;                /* 2..RDB_PIPE_ARGS */
	const char **argv;       /* argv[1] is not read */
	const size_t *argvlen;
	redisReply *reply;       /* out, to free; NULL: the command failed */
};

/* run n <= RDB_PIPE_MAX commands that may reach the server twice (reads,
 * SADD, ZREM, ...), one round trip per node; -1 if one has no reply */
int rdb_cmd_pipe(struct redis_con *con, struct rdb_pcmd *cmd, int n);

/* cluster: refresh the topology if requested, drop nodes without slots;
 * may free nodes, call it before taking node pointers */
void rdb_maybe_refresh(struct redis_con *con);

/* 0 if a walk over con->nodes reaches the whole keyspace, else -1 after
 * one refresh attempt; may free nodes, call it before taking node pointers */
int rdb_check_coverage(struct redis_con *con);

unsigned int rdb_key_slot(const char *key, int len);

#endif /* REDIS_CON_H */
