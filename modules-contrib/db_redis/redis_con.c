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
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>

#include "../../dprint.h"
#include "../../mem/mem.h"
#include "../../ut.h"
#include "../../resolve.h"
#include "../../ip_addr.h"
#include "../../db/db.h"
#include "db_redis.h"
#include "redis_con.h"
#include "schema.h"

#define RDB_MAX_REDIRECTS 3
/* cap on pooled nodes, so redirects cannot grow the pool without limit */
#define RDB_MAX_NODES 1024
/* minimum time between two topology refresh attempts, ms */
#define RDB_REFRESH_MIN_MS 1000
/* how long a node that failed is left alone, ms */
#define RDB_NODE_BACKOFF_MS 1000

/* CRC16 (CCITT) as used by Redis Cluster for key hash slots,
 * reference implementation from the Redis Cluster specification */
static const uint16_t crc16tab[256] = {
	0x0000,0x1021,0x2042,0x3063,0x4084,0x50a5,0x60c6,0x70e7,
	0x8108,0x9129,0xa14a,0xb16b,0xc18c,0xd1ad,0xe1ce,0xf1ef,
	0x1231,0x0210,0x3273,0x2252,0x52b5,0x4294,0x72f7,0x62d6,
	0x9339,0x8318,0xb37b,0xa35a,0xd3bd,0xc39c,0xf3ff,0xe3de,
	0x2462,0x3443,0x0420,0x1401,0x64e6,0x74c7,0x44a4,0x5485,
	0xa56a,0xb54b,0x8528,0x9509,0xe5ee,0xf5cf,0xc5ac,0xd58d,
	0x3653,0x2672,0x1611,0x0630,0x76d7,0x66f6,0x5695,0x46b4,
	0xb75b,0xa77a,0x9719,0x8738,0xf7df,0xe7fe,0xd79d,0xc7bc,
	0x48c4,0x58e5,0x6886,0x78a7,0x0840,0x1861,0x2802,0x3823,
	0xc9cc,0xd9ed,0xe98e,0xf9af,0x8948,0x9969,0xa90a,0xb92b,
	0x5af5,0x4ad4,0x7ab7,0x6a96,0x1a71,0x0a50,0x3a33,0x2a12,
	0xdbfd,0xcbdc,0xfbbf,0xeb9e,0x9b79,0x8b58,0xbb3b,0xab1a,
	0x6ca6,0x7c87,0x4ce4,0x5cc5,0x2c22,0x3c03,0x0c60,0x1c41,
	0xedae,0xfd8f,0xcdec,0xddcd,0xad2a,0xbd0b,0x8d68,0x9d49,
	0x7e97,0x6eb6,0x5ed5,0x4ef4,0x3e13,0x2e32,0x1e51,0x0e70,
	0xff9f,0xefbe,0xdfdd,0xcffc,0xbf1b,0xaf3a,0x9f59,0x8f78,
	0x9188,0x81a9,0xb1ca,0xa1eb,0xd10c,0xc12d,0xf14e,0xe16f,
	0x1080,0x00a1,0x30c2,0x20e3,0x5004,0x4025,0x7046,0x6067,
	0x83b9,0x9398,0xa3fb,0xb3da,0xc33d,0xd31c,0xe37f,0xf35e,
	0x02b1,0x1290,0x22f3,0x32d2,0x4235,0x5214,0x6277,0x7256,
	0xb5ea,0xa5cb,0x95a8,0x8589,0xf56e,0xe54f,0xd52c,0xc50d,
	0x34e2,0x24c3,0x14a0,0x0481,0x7466,0x6447,0x5424,0x4405,
	0xa7db,0xb7fa,0x8799,0x97b8,0xe75f,0xf77e,0xc71d,0xd73c,
	0x26d3,0x36f2,0x0691,0x16b0,0x6657,0x7676,0x4615,0x5634,
	0xd94c,0xc96d,0xf90e,0xe92f,0x99c8,0x89e9,0xb98a,0xa9ab,
	0x5844,0x4865,0x7806,0x6827,0x18c0,0x08e1,0x3882,0x28a3,
	0xcb7d,0xdb5c,0xeb3f,0xfb1e,0x8bf9,0x9bd8,0xabbb,0xbb9a,
	0x4a75,0x5a54,0x6a37,0x7a16,0x0af1,0x1ad0,0x2ab3,0x3a92,
	0xfd2e,0xed0f,0xdd6c,0xcd4d,0xbdaa,0xad8b,0x9de8,0x8dc9,
	0x7c26,0x6c07,0x5c64,0x4c45,0x3ca2,0x2c83,0x1ce0,0x0cc1,
	0xef1f,0xff3e,0xcf5d,0xdf7c,0xaf9b,0xbfba,0x8fd9,0x9ff8,
	0x6e17,0x7e36,0x4e55,0x5e74,0x2e93,0x3eb2,0x0ed1,0x1ef0
};

static uint16_t rdb_crc16(const char *buf, int len)
{
	int i;
	uint16_t crc = 0;

	for (i = 0; i < len; i++)
		crc = (crc << 8) ^ crc16tab[((crc >> 8) ^ *buf++) & 0x00FF];
	return crc;
}

/* hash slot of a key, honoring {hash tags} as per the cluster spec */
unsigned int rdb_key_slot(const char *key, int len)
{
	int s, e;

	for (s = 0; s < len; s++)
		if (key[s] == '{')
			break;

	if (s < len) {
		for (e = s+1; e < len; e++)
			if (key[e] == '}')
				break;
		if (e < len && e != s+1)
			return rdb_crc16(key+s+1, e-s-1) % RDB_NR_SLOTS;
	}

	return rdb_crc16(key, len) % RDB_NR_SLOTS;
}


static unsigned long long rdb_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}


static redisContext *rdb_connect_ctx(const char *host, unsigned short port)
{
	struct timeval tv;
	redisContext *ctx;
	struct hostent *he;
	struct ip_addr ip;

	/* the core resolver: its DNS settings and the dns_cache module apply */
	he = resolvehost((char *)host, 0);
	if (!he || !he->h_addr_list[0]) {
		LM_ERR("failed to resolve redis host %s\n", host);
		return NULL;
	}
	hostent2ip_addr(&ip, he, 0);

	tv.tv_sec = rdb_connect_timeout / 1000;
	tv.tv_usec = (rdb_connect_timeout % 1000) * 1000;

	ctx = redisConnectWithTimeout(ip_addr2a(&ip), port, tv);
	if (!ctx) {
		LM_ERR("failed to allocate redis context for %s:%u\n", host, port);
		return NULL;
	}
	if (ctx->err) {
		LM_ERR("failed to connect to redis %s:%u (%s)\n",
			host, port, ctx->errstr);
		redisFree(ctx);
		return NULL;
	}

	tv.tv_sec = rdb_query_timeout / 1000;
	tv.tv_usec = (rdb_query_timeout % 1000) * 1000;
	if (redisSetTimeout(ctx, tv) != REDIS_OK) {
		LM_ERR("failed to set the query timeout on redis %s:%u\n",
			host, port);
		redisFree(ctx);
		return NULL;
	}
	if (redisEnableKeepAlive(ctx) != REDIS_OK)
		LM_WARN("failed to enable TCP keepalive on redis %s:%u\n",
			host, port);

	return ctx;
}


/* single mode only: select the database of the db URL */
static int rdb_select_db(struct redis_con *con, redisContext *ctx)
{
	redisReply *reply;

	if (con->mode != RDB_MODE_SINGLE || con->dbno == 0)
		return 0;

	reply = redisCommand(ctx, "SELECT %d", con->dbno);
	if (!reply || reply->type == REDIS_REPLY_ERROR) {
		LM_ERR("redis SELECT %d failed (%s)\n", con->dbno,
			reply ? reply->str : ctx->errstr);
		if (reply) freeReplyObject(reply);
		return -1;
	}
	freeReplyObject(reply);
	return 0;
}


/* authenticate, then select the database */
static int rdb_setup_ctx(struct redis_con *con, redisContext *ctx)
{
	redisReply *reply;

	if (con->id->password) {
		if (con->id->username && con->id->username[0])
			reply = redisCommand(ctx, "AUTH %s %s",
					con->id->username, con->id->password);
		else
			reply = redisCommand(ctx, "AUTH %s", con->id->password);
		if (!reply || reply->type == REDIS_REPLY_ERROR) {
			LM_ERR("redis AUTH failed (%s)\n",
				reply ? reply->str : ctx->errstr);
			if (reply) freeReplyObject(reply);
			return -1;
		}
		freeReplyObject(reply);
	}

	return rdb_select_db(con, ctx);
}


static redis_node *rdb_find_node(struct redis_con *con,
		const char *host, unsigned short port)
{
	redis_node *n;

	for (n = con->nodes; n; n = n->next)
		if (n->port == port && strcmp(n->host, host) == 0)
			return n;
	return NULL;
}


static void rdb_disconnect_node(redis_node *n)
{
	if (n->ctx) {
		redisFree(n->ctx);
		n->ctx = NULL;
	}
}


/* drop the connection and leave the node alone for the back-off time */
static void rdb_node_down(struct redis_con *con, redis_node *n)
{
	rdb_disconnect_node(n);
	n->down_until = rdb_now_ms() + RDB_NODE_BACKOFF_MS;
	if (con->mode == RDB_MODE_CLUSTER)
		con->need_refresh = 1;
}


/* fails at once, without a connect attempt, while the node is backed off */
static int rdb_reconnect_node(struct redis_con *con, redis_node *n)
{
	rdb_disconnect_node(n);
	if (n->down_until && rdb_now_ms() < n->down_until) {
		if (con->mode == RDB_MODE_CLUSTER)
			con->need_refresh = 1;
		return -1;
	}
	n->ctx = rdb_connect_ctx(n->host, n->port);
	if (n->ctx && rdb_setup_ctx(con, n->ctx) < 0)
		rdb_disconnect_node(n);
	if (!n->ctx) {
		rdb_node_down(con, n);
		return -1;
	}
	n->down_until = 0;
	return 0;
}


/* add a node to the pool and (eagerly) connect it */
static redis_node *rdb_add_node(struct redis_con *con,
		const char *host, unsigned short port)
{
	redis_node *n, **tail;
	size_t hlen = strlen(host);
	int nr = 0;

	/* appended, so a walk over the pool also meets nodes added meanwhile */
	for (tail = &con->nodes; *tail; tail = &(*tail)->next)
		nr++;
	if (nr >= RDB_MAX_NODES) {
		LM_ERR("redis node pool is full (%d), not adding %s:%u\n",
			nr, host, port);
		return NULL;
	}

	if (hlen == 0 || hlen >= RDB_HOST_MAX) {
		LM_ERR("bad redis host name (%zu bytes, max %d)\n",
			hlen, RDB_HOST_MAX-1);
		return NULL;
	}

	n = pkg_malloc(sizeof *n);
	if (!n) {
		LM_ERR("no more pkg memory for redis node\n");
		return NULL;
	}
	memset(n, 0, sizeof *n);
	memcpy(n->host, host, hlen);
	n->port = port;

	if (rdb_reconnect_node(con, n) < 0)
		LM_WARN("redis node %s:%u added disconnected, "
			"will retry on first use\n", n->host, n->port);

	*tail = n;
	return n;
}


static int rdb_map_slots(redis_node **map, redis_node *n, int start, int end)
{
	int i;

	if (start < 0 || end >= RDB_NR_SLOTS || start > end)
		return 0;
	for (i = start; i <= end; i++)
		map[i] = n;
	return 1;
}


/* endpoint, role and health of one CLUSTER SHARDS node; the preferred
 * endpoint (what MOVED carries) wins over ip, src_host is the last resort */
static int rdb_shards_node_endpoint(redisReply *node_map,
		const char *src_host, char *host, size_t host_len,
		unsigned short *port, int *is_master, int *is_online)
{
	size_t i;
	redisReply *k, *v;
	const char *ip = NULL, *endpoint = NULL, *h;

	*port = 0;
	*is_master = 0;
	*is_online = 1;

	if (node_map->type != REDIS_REPLY_ARRAY &&
	    node_map->type != REDIS_REPLY_MAP)
		return -1;

	for (i = 0; i+1 < node_map->elements; i += 2) {
		k = node_map->element[i];
		v = node_map->element[i+1];
		if (k->type != REDIS_REPLY_STRING)
			continue;
		if (strcmp(k->str, "ip") == 0) {
			if (v->type == REDIS_REPLY_STRING && v->str[0])
				ip = v->str;
		} else if (strcmp(k->str, "endpoint") == 0) {
			if (v->type == REDIS_REPLY_STRING && v->str[0] &&
			    strcmp(v->str, "?") != 0)
				endpoint = v->str;
		} else if (strcmp(k->str, "port") == 0) {
			if (v->type == REDIS_REPLY_INTEGER &&
			    v->integer > 0 && v->integer <= 65535)
				*port = (unsigned short)v->integer;
		} else if (strcmp(k->str, "role") == 0) {
			if (v->type == REDIS_REPLY_STRING &&
			    strcmp(v->str, "master") == 0)
				*is_master = 1;
		} else if (strcmp(k->str, "health") == 0) {
			if (v->type == REDIS_REPLY_STRING &&
			    strcmp(v->str, "online") != 0)
				*is_online = 0;
		}
	}

	h = endpoint ? endpoint : ip ? ip : src_host;
	if (!*port || strlen(h) >= host_len)
		return -1;
	strcpy(host, h);
	return 0;
}


static int rdb_parse_shards(struct redis_con *con, redisReply *reply,
		const char *src_host, redis_node **map)
{
	size_t i, j, r;
	redisReply *shard, *k, *v, *slots = NULL, *rnodes = NULL;
	redis_node *n;
	char host[RDB_HOST_MAX];
	unsigned short port;
	int is_master, is_online, mapped = 0;

	if (reply->type != REDIS_REPLY_ARRAY || reply->elements == 0)
		return -1;

	for (i = 0; i < reply->elements; i++) {
		shard = reply->element[i];
		if (shard->type != REDIS_REPLY_ARRAY &&
		    shard->type != REDIS_REPLY_MAP)
			continue;

		slots = NULL;
		rnodes = NULL;
		for (j = 0; j+1 < shard->elements; j += 2) {
			k = shard->element[j];
			v = shard->element[j+1];
			if (k->type != REDIS_REPLY_STRING)
				continue;
			if (strcmp(k->str, "slots") == 0)
				slots = v;
			else if (strcmp(k->str, "nodes") == 0)
				rnodes = v;
		}
		if (!slots || !rnodes || rnodes->type != REDIS_REPLY_ARRAY)
			continue;

		/* find the online master of this shard */
		n = NULL;
		for (r = 0; r < rnodes->elements; r++) {
			if (rdb_shards_node_endpoint(rnodes->element[r], src_host,
			host, sizeof host, &port, &is_master, &is_online) < 0)
				continue;
			if (!is_master || !is_online)
				continue;
			n = rdb_find_node(con, host, port);
			if (!n)
				n = rdb_add_node(con, host, port);
			break;
		}
		if (!n)
			continue;

		if (slots->type == REDIS_REPLY_ARRAY) {
			for (r = 0; r+1 < slots->elements; r += 2) {
				if (slots->element[r]->type != REDIS_REPLY_INTEGER ||
				    slots->element[r+1]->type != REDIS_REPLY_INTEGER)
					continue;
				if (rdb_map_slots(map, n,
				(int)slots->element[r]->integer,
				(int)slots->element[r+1]->integer))
					mapped = 1;
			}
		}
	}

	return mapped ? 0 : -1;
}


static int rdb_parse_slots(struct redis_con *con, redisReply *reply,
		const char *src_host, redis_node **map)
{
	size_t i;
	redisReply *range, *master;
	redis_node *n;
	const char *host;
	long long port;
	int start, end, mapped = 0;

	if (reply->type != REDIS_REPLY_ARRAY || reply->elements == 0)
		return -1;

	for (i = 0; i < reply->elements; i++) {
		range = reply->element[i];
		if (range->type != REDIS_REPLY_ARRAY || range->elements < 3)
			continue;
		if (range->element[0]->type != REDIS_REPLY_INTEGER ||
		    range->element[1]->type != REDIS_REPLY_INTEGER)
			continue;
		start = (int)range->element[0]->integer;
		end = (int)range->element[1]->integer;

		/* element[2] is the master: [host, port, id...]; an empty or
		 * NIL host means "the host this reply came from" */
		master = range->element[2];
		if (master->type != REDIS_REPLY_ARRAY || master->elements < 2 ||
		    master->element[1]->type != REDIS_REPLY_INTEGER)
			continue;
		port = master->element[1]->integer;
		if (port <= 0 || port > 65535)
			continue;
		if (master->element[0]->type == REDIS_REPLY_STRING &&
		    master->element[0]->str[0])
			host = master->element[0]->str;
		else if (master->element[0]->type == REDIS_REPLY_STRING ||
		    master->element[0]->type == REDIS_REPLY_NIL)
			host = src_host;
		else
			continue;

		n = rdb_find_node(con, host, (unsigned short)port);
		if (!n)
			n = rdb_add_node(con, host, (unsigned short)port);
		if (!n)
			continue;

		if (rdb_map_slots(map, n, start, end))
			mapped = 1;
	}

	return mapped ? 0 : -1;
}


/* build the topology one node reports into 'map'; CLUSTER SHARDS (7.0+)
 * first, CLUSTER SLOTS as fallback */
static int rdb_load_topology(struct redis_con *con, redis_node *src,
		redis_node **map)
{
	redisReply *reply;
	int rc = -1;

	reply = redisCommand(src->ctx, "CLUSTER SHARDS");
	if (!reply)
		goto io_error;
	if (reply->type == REDIS_REPLY_ARRAY && reply->elements) {
		memset(map, 0, RDB_NR_SLOTS * sizeof *map);
		rc = rdb_parse_shards(con, reply, src->host, map);
	}
	freeReplyObject(reply);
	if (rc == 0) {
		LM_DBG("cluster topology loaded via CLUSTER SHARDS\n");
		return 0;
	}

	reply = redisCommand(src->ctx, "CLUSTER SLOTS");
	if (!reply)
		goto io_error;
	if (reply->type == REDIS_REPLY_ARRAY && reply->elements) {
		memset(map, 0, RDB_NR_SLOTS * sizeof *map);
		rc = rdb_parse_slots(con, reply, src->host, map);
	}
	freeReplyObject(reply);
	if (rc == 0)
		LM_DBG("cluster topology loaded via CLUSTER SLOTS\n");
	return rc;

io_error:
	LM_ERR("no topology reply from redis %s:%u (%s)\n",
		src->host, src->port, src->ctx->errstr);
	rdb_node_down(con, src);
	return -1;
}


/* rebuild the slot map from any pooled node, else from the db URL host;
 * the current map stays in use when none of them answers */
static int rdb_refresh_topology(struct redis_con *con)
{
	redis_node *n, **map;
	unsigned short port = con->id->port ? con->id->port : 6379;
	unsigned long long now = rdb_now_ms();
	int i, covered = 0, rc = -1;

	if (now < con->next_refresh)
		return -1;
	con->next_refresh = now + RDB_REFRESH_MIN_MS;

	map = pkg_malloc(RDB_NR_SLOTS * sizeof *map);
	if (!map) {
		LM_ERR("no more pkg memory for the redis slot map\n");
		return -1;
	}

	for (n = con->nodes; n && rc < 0; n = n->next) {
		if (!n->ctx && rdb_reconnect_node(con, n) < 0)
			continue;
		rc = rdb_load_topology(con, n, map);
	}
	if (rc < 0 && !rdb_find_node(con, con->id->host, port)) {
		n = rdb_add_node(con, con->id->host, port);
		if (n && n->ctx)
			rc = rdb_load_topology(con, n, map);
	}
	if (rc < 0) {
		LM_ERR("failed to refresh cluster topology from any known node\n");
		pkg_free(map);
		return -1;
	}

	if (con->slot_map)
		pkg_free(con->slot_map);
	con->slot_map = map;
	con->need_prune = 1;

	for (i = 0; i < RDB_NR_SLOTS; i++)
		if (map[i])
			covered++;
	con->need_refresh = (covered != RDB_NR_SLOTS);
	if (con->need_refresh)
		LM_WARN("redis cluster topology covers only %d of %d slots\n",
			covered, RDB_NR_SLOTS);
	return 0;
}


/* drop the nodes that own no slot (demoted/removed); only between
 * operations, as a running one may hold node pointers */
static void rdb_prune_nodes(struct redis_con *con)
{
	redis_node *n, **prev;
	int i;

	prev = &con->nodes;
	while ((n = *prev) != NULL) {
		for (i = 0; i < RDB_NR_SLOTS; i++)
			if (con->slot_map[i] == n)
				break;
		if (i == RDB_NR_SLOTS) {
			LM_INFO("dropping redis node %s:%u (owns no slots)\n",
				n->host, n->port);
			*prev = n->next;
			rdb_disconnect_node(n);
			pkg_free(n);
		} else {
			prev = &n->next;
		}
	}
	con->need_prune = 0;
}


void rdb_maybe_refresh(struct redis_con *con)
{
	if (con->mode != RDB_MODE_CLUSTER)
		return;
	if (con->need_refresh)
		rdb_refresh_topology(con);
	if (con->need_prune)
		rdb_prune_nodes(con);
}


/* every slot has an owner with a live connection (reconnects as needed) */
static int rdb_covered(struct redis_con *con)
{
	redis_node *n;
	int i;

	for (n = con->nodes; n; n = n->next)
		if (!n->ctx)
			rdb_reconnect_node(con, n);
	for (i = 0; i < RDB_NR_SLOTS; i++)
		if (!con->slot_map[i] || !con->slot_map[i]->ctx)
			return 0;
	return 1;
}


int rdb_check_coverage(struct redis_con *con)
{
	if (!con->nodes)
		return -1;
	if (con->mode != RDB_MODE_CLUSTER)
		return 0;

	rdb_maybe_refresh(con);
	if (rdb_covered(con))
		return 0;
	con->need_refresh = 1;
	rdb_maybe_refresh(con);
	if (rdb_covered(con))
		return 0;

	LM_ERR("not every redis cluster slot has a connected master\n");
	return -1;
}


/* log the discovered master pool and how many slots each owns; also
 * reports whether the warm TCP connection to each master is up */
static void rdb_log_pool(struct redis_con *con)
{
	redis_node *n;
	int i, slots, total_masters = 0, up = 0;

	for (n = con->nodes; n; n = n->next) {
		slots = 0;
		for (i = 0; i < RDB_NR_SLOTS; i++)
			if (con->slot_map[i] == n)
				slots++;
		total_masters++;
		if (n->ctx)
			up++;
		LM_DBG("redis cluster master %s:%u - %d slots, connection %s\n",
			n->host, n->port, slots, n->ctx ? "up" : "down");
	}
	LM_INFO("redis cluster pool ready: %d masters discovered, "
		"%d warm connections\n", total_masters, up);
}


/* 1 = cluster node, 0 = standalone, -1 = INFO CLUSTER gave no answer */
static int rdb_probe_cluster(redisContext *ctx)
{
	redisReply *reply;
	int enabled = -1;

	reply = redisCommand(ctx, "INFO CLUSTER");
	if (!reply) {
		LM_ERR("redis INFO CLUSTER failed (%s)\n", ctx->errstr);
		return -1;
	}
	if ((reply->type == REDIS_REPLY_STRING ||
	reply->type == REDIS_REPLY_STATUS) && reply->str) {
		if (strstr(reply->str, "cluster_enabled:1"))
			enabled = 1;
		else if (strstr(reply->str, "cluster_enabled:0"))
			enabled = 0;
	}
	if (enabled < 0)
		LM_ERR("redis INFO CLUSTER failed (%s)\n",
			reply->type == REDIS_REPLY_ERROR && reply->str ?
			reply->str : "no cluster_enabled field");
	freeReplyObject(reply);
	return enabled;
}


struct redis_con* db_redis_new_connection(const struct db_id* id)
{
	struct redis_con *con;
	redis_node *seed;
	unsigned short port;
	unsigned int dbno = 0;
	int is_cluster, probe;
	str s;

	if (!id || !id->host) {
		LM_ERR("invalid db URL for redis connection\n");
		return NULL;
	}

	con = pkg_malloc(sizeof *con);
	if (!con) {
		LM_ERR("no more pkg memory for redis connection\n");
		return NULL;
	}
	memset(con, 0, sizeof *con);
	con->id = (struct db_id *)id;
	con->ref = 1;
	con->mode = RDB_MODE_AUTO;

	port = id->port ? id->port : 6379;

	if (id->database && id->database[0]) {
		s.s = id->database;
		s.len = strlen(s.s);
		if (s.len > 9 || str2int(&s, &dbno) < 0) {
			LM_ERR("bad database <%s> in the redis URL, "
				"a database number is expected\n", id->database);
			goto error;
		}
		con->dbno = dbno;
	}

	/* the mode is not known yet: this connects and authenticates only */
	seed = rdb_add_node(con, id->host, port);
	if (!seed)
		goto error;
	if (!seed->ctx) {
		LM_ERR("failed to connect to redis %s:%u\n", id->host, port);
		goto error;
	}

	probe = rdb_probe_cluster(seed->ctx);
	if (rdb_mode == RDB_MODE_AUTO) {
		if (probe < 0) {
			LM_ERR("cannot tell whether %s:%u is a cluster node, "
				"set the 'mode' parameter\n", id->host, port);
			goto error;
		}
		is_cluster = probe;
	} else {
		is_cluster = (rdb_mode == RDB_MODE_CLUSTER);
		if (probe >= 0 && probe != is_cluster) {
			LM_ERR("mode pinned to %s but %s:%u %s\n",
				is_cluster ? "cluster" : "single", id->host, port,
				probe ? "is a redis cluster node" :
				"has cluster support disabled");
			goto error;
		}
		/* a probe that got no reply leaves the context unusable */
		if (seed->ctx->err && rdb_reconnect_node(con, seed) < 0)
			goto error;
	}

	if (is_cluster) {
		con->mode = RDB_MODE_CLUSTER;
		if (con->dbno)
			LM_INFO("database %d of the redis URL is ignored in "
				"cluster mode\n", con->dbno);
		/* connects every master; the seed stays only if it is one */
		if (rdb_refresh_topology(con) < 0) {
			LM_ERR("failed to load cluster topology from %s:%u\n",
				id->host, port);
			goto error;
		}
		rdb_prune_nodes(con);
		LM_INFO("connected to redis cluster via seed %s:%u\n",
			id->host, port);
		rdb_log_pool(con);
	} else {
		con->mode = RDB_MODE_SINGLE;
		if (rdb_select_db(con, seed->ctx) < 0)
			goto error;
		LM_INFO("connected to redis server %s:%u\n", id->host, port);
	}

	return con;

error:
	/* the core still owns (and frees) the id when we fail */
	con->id = NULL;
	db_redis_free_connection((struct pool_con *)con);
	return NULL;
}


void db_redis_free_connection(struct pool_con* pcon)
{
	struct redis_con *con = (struct redis_con *)pcon;
	redis_node *n, *next;

	if (!con)
		return;

	for (n = con->nodes; n; n = next) {
		next = n->next;
		rdb_disconnect_node(n);
		pkg_free(n);
	}
	if (con->slot_map)
		pkg_free(con->slot_map);
	rdb_free_schemas(con);
	if (con->id)
		free_db_id(con->id);
	pkg_free(con);
}


static redis_node *rdb_route(struct redis_con *con, const str *key)
{
	redis_node *n;

	if (con->mode != RDB_MODE_CLUSTER)
		return con->nodes;

	n = con->slot_map[rdb_key_slot(key->s, key->len)];
	if (!n) {
		/* unknown slot owner - any live node will answer or redirect us */
		con->need_refresh = 1;
		for (n = con->nodes; n; n = n->next)
			if (n->ctx)
				break;
		if (!n)
			n = con->nodes;
	}
	return n;
}


/* parse "MOVED <slot> <host>:<port>" / "ASK <slot> <host>:<port>"; an
 * empty host (the node does not know its address) is left empty */
static int rdb_parse_redirect(const char *err, int *slot,
		char *host, size_t host_len, unsigned short *port)
{
	const char *p, *colon;
	size_t hlen;

	p = strchr(err, ' ');
	if (!p)
		return -1;
	*slot = atoi(p+1);
	p = strchr(p+1, ' ');
	if (!p)
		return -1;
	p++;
	colon = strrchr(p, ':');
	if (!colon)
		return -1;
	hlen = colon - p;
	if (hlen >= host_len)
		return -1;
	memcpy(host, p, hlen);
	host[hlen] = 0;
	*port = (unsigned short)atoi(colon+1);
	return (*port != 0) ? 0 : -1;
}


/* a read timeout, as opposed to a connection found closed or reset */
static int rdb_ctx_timedout(redisContext *ctx)
{
#ifdef REDIS_ERR_TIMEOUT
	if (ctx->err == REDIS_ERR_TIMEOUT)
		return 1;
#endif
	return ctx->err == REDIS_ERR_IO &&
		(errno == EAGAIN || errno == EWOULDBLOCK);
}


/* the peer closed or reset the connection, or left unread bytes on it */
static int rdb_ctx_stale(redisContext *ctx)
{
	char c;

	return recv(ctx->fd, &c, 1, MSG_PEEK|MSG_DONTWAIT) >= 0 ||
		(errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR);
}


/* run one command; *sent is set once all of it was written to the socket */
static redisReply *rdb_send(redisContext *ctx, int argc, const char **argv,
		const size_t *argvlen, int *sent)
{
	void *reply = NULL;
	int done = 0;

	*sent = 0;
	if (redisAppendCommandArgv(ctx, argc, argv, argvlen) != REDIS_OK)
		return NULL;
	while (!done)
		if (redisBufferWrite(ctx, &done) != REDIS_OK)
			return NULL;
	*sent = 1;
	if (redisGetReply(ctx, &reply) != REDIS_OK)
		return NULL;
	return reply;
}


/* once: the command must not reach the server twice, so it is sent again
 * only if the first copy was never fully written */
static redisReply *rdb_node_exec(struct redis_con *con, redis_node *node,
		int argc, const char **argv, const size_t *argvlen, int once)
{
	redisReply *reply;
	int fresh, timedout, sent, retried = 0;

again:
	fresh = 0;
	if (once && node->ctx && rdb_ctx_stale(node->ctx))
		rdb_disconnect_node(node);
	if (!node->ctx) {
		if (rdb_reconnect_node(con, node) < 0)
			return NULL;
		fresh = 1;
	}

	reply = rdb_send(node->ctx, argc, argv, argvlen, &sent);
	if (!reply) {
		timedout = rdb_ctx_timedout(node->ctx);
		/* an old connection found closed (idle reaped, endpoint failed
		 * over) is reopened once; a node that timed out is not asked again */
		if (!fresh && !timedout && !(once && sent)) {
			LM_DBG("redis I/O error on %s:%u (%s), reconnecting\n",
				node->host, node->port, node->ctx->errstr);
			rdb_disconnect_node(node);
			goto again;
		}
		LM_ERR("redis command failed on %s:%u (%s)%s\n",
			node->host, node->port, node->ctx->errstr,
			sent ? ", it may have been executed" : "");
		if (fresh) {
			rdb_node_down(con, node);
		} else {
			rdb_disconnect_node(node);
			if (con->mode == RDB_MODE_CLUSTER)
				con->need_refresh = 1;
		}
		return NULL;
	}

	if (reply->type == REDIS_REPLY_ERROR && reply->str &&
	strncmp(reply->str, "READONLY", 8) == 0) {
		/* cluster: the caller re-routes; single: the LB has not cut
		 * over from the demoted master yet, reconnect through it once */
		if (con->mode == RDB_MODE_CLUSTER) {
			con->need_refresh = 1;
		} else if (!retried) {
			LM_INFO("redis node %s:%u went read-only, reconnecting\n",
				node->host, node->port);
			freeReplyObject(reply);
			rdb_disconnect_node(node);
			retried = 1;
			goto again;
		}
	}

	return reply;
}


redisReply *rdb_cmd_node(struct redis_con *con, redis_node *node,
		int argc, const char **argv, const size_t *argvlen)
{
	return rdb_node_exec(con, node, argc, argv, argvlen, 0);
}


redisReply *rdb_cmd_node_once(struct redis_con *con, redis_node *node,
		int argc, const char **argv, const size_t *argvlen)
{
	return rdb_node_exec(con, node, argc, argv, argvlen, 1);
}


static redisReply *rdb_key_exec(struct redis_con *con, const str *key,
		int argc, const char **argv, const size_t *argvlen, int once)
{
	redisReply *reply;
	redis_node *node, *target;
	char host[RDB_HOST_MAX];
	unsigned short port;
	int slot, redirects;
	const char *asking = "ASKING";
	size_t asking_len = 6;
	redisReply *ask_reply;

	node = rdb_route(con, key);
	if (!node) {
		LM_ERR("no redis node available\n");
		return NULL;
	}

	for (redirects = 0; redirects <= RDB_MAX_REDIRECTS; redirects++) {

		reply = rdb_node_exec(con, node, argc, argv, argvlen, once);
		if (!reply)
			return NULL;

		if (reply->type != REDIS_REPLY_ERROR || !reply->str)
			return reply;

		if (strncmp(reply->str, "MOVED ", 6) == 0 &&
		con->mode == RDB_MODE_CLUSTER) {
			if (rdb_parse_redirect(reply->str, &slot, host,
			sizeof host, &port) < 0) {
				LM_ERR("unparsable MOVED reply <%s>\n", reply->str);
				return reply;
			}
			freeReplyObject(reply);
			if (!host[0])
				strcpy(host, node->host);

			/* serve the redirect from the warm pool when possible */
			target = rdb_find_node(con, host, port);
			if (!target)
				target = rdb_add_node(con, host, port);
			if (!target)
				return NULL;
			if (slot >= 0 && slot < RDB_NR_SLOTS)
				con->slot_map[slot] = target;
			/* the map is stale beyond this slot - refresh before
			 * the next operation, not in the hot path */
			con->need_refresh = 1;
			node = target;
			continue;
		}

		if (strncmp(reply->str, "ASK ", 4) == 0 &&
		con->mode == RDB_MODE_CLUSTER) {
			if (rdb_parse_redirect(reply->str, &slot, host,
			sizeof host, &port) < 0) {
				LM_ERR("unparsable ASK reply <%s>\n", reply->str);
				return reply;
			}
			freeReplyObject(reply);
			if (!host[0])
				strcpy(host, node->host);

			/* one-shot redirect: ASKING + command, no map change */
			target = rdb_find_node(con, host, port);
			if (!target)
				target = rdb_add_node(con, host, port);
			if (!target)
				return NULL;
			ask_reply = rdb_cmd_node(con, target, 1, &asking, &asking_len);
			if (ask_reply)
				freeReplyObject(ask_reply);
			node = target;
			continue;
		}

		if (strncmp(reply->str, "READONLY", 8) == 0 &&
		con->mode == RDB_MODE_CLUSTER) {
			/* demoted master: reload the map, go to the new owner */
			if (rdb_refresh_topology(con) < 0)
				return reply;
			target = rdb_route(con, key);
			if (!target || target == node)
				return reply;
			LM_INFO("redis node %s:%u went read-only, using %s:%u\n",
				node->host, node->port, target->host, target->port);
			freeReplyObject(reply);
			node = target;
			continue;
		}

		if (strncmp(reply->str, "TRYAGAIN", 8) == 0 &&
		con->mode == RDB_MODE_CLUSTER) {
			/* slot migration in progress; brief backoff and retry */
			if (redirects == RDB_MAX_REDIRECTS) {
				LM_ERR("key <%.*s> is still being migrated "
					"(TRYAGAIN) after %d tries\n",
					key->len, key->s, redirects + 1);
				return reply;
			}
			freeReplyObject(reply);
			usleep(20000);
			continue;
		}

		return reply;
	}

	LM_ERR("redis redirect limit exceeded for key <%.*s>\n",
		key->len, key->s);
	return NULL;
}


redisReply *rdb_cmd_key(struct redis_con *con, const str *key,
		int argc, const char **argv, const size_t *argvlen)
{
	return rdb_key_exec(con, key, argc, argv, argvlen, 0);
}


redisReply *rdb_cmd_key_once(struct redis_con *con, const str *key,
		int argc, const char **argv, const size_t *argvlen)
{
	return rdb_key_exec(con, key, argc, argv, argvlen, 1);
}


static inline void rdb_pipe_argv(const struct rdb_pcmd *cmd,
		const char **argv, size_t *argvlen)
{
	memcpy(argv, cmd->argv, cmd->argc * sizeof *argv);
	memcpy(argvlen, cmd->argvlen, cmd->argc * sizeof *argvlen);
	argv[1] = cmd->key.s;
	argvlen[1] = cmd->key.len;
}

/* the commands of each node go out in one write and their replies are read
 * in order; what got no usable reply is run again alone, by rdb_cmd_key() */
int rdb_cmd_pipe(struct redis_con *con, struct rdb_pcmd *cmd, int n)
{
	redis_node *node[RDB_PIPE_MAX], *nd;
	const char *argv[RDB_PIPE_ARGS];
	size_t argvlen[RDB_PIPE_ARGS];
	void *reply;
	int i, j, ok, timedout, rc = 0;

	if (n <= 0)
		return 0;
	if (n > RDB_PIPE_MAX) {
		LM_BUG("%d commands in one redis pipeline\n", n);
		return -1;
	}
	for (i = 0; i < n; i++) {
		cmd[i].reply = NULL;
		if (cmd[i].argc < 2 || cmd[i].argc > RDB_PIPE_ARGS) {
			LM_BUG("%d arguments in a redis pipeline\n", cmd[i].argc);
			return -1;
		}
	}
	for (i = 0; i < n; i++)
		node[i] = rdb_route(con, &cmd[i].key);

	for (i = 0; i < n; i++) {
		nd = node[i];
		if (!nd)
			continue;
		ok = nd->ctx != NULL;
		timedout = 0;
		for (j = i; ok && j < n; j++) {
			if (node[j] != nd)
				continue;
			rdb_pipe_argv(&cmd[j], argv, argvlen);
			ok = redisAppendCommandArgv(nd->ctx, cmd[j].argc, argv,
				argvlen) == REDIS_OK;
		}
		for (j = i; j < n; j++) {
			if (node[j] != nd)
				continue;
			node[j] = NULL;
			if (!ok)
				continue;
			reply = NULL;
			if (redisGetReply(nd->ctx, &reply) != REDIS_OK || !reply) {
				timedout = rdb_ctx_timedout(nd->ctx);
				LM_DBG("redis pipeline failed on %s:%u (%s)\n",
					nd->host, nd->port, nd->ctx->errstr);
				ok = 0;
			} else if (((redisReply *)reply)->type == REDIS_REPLY_ERROR) {
				/* a redirect or a real error: the single path decides */
				freeReplyObject(reply);
			} else {
				cmd[j].reply = reply;
			}
		}
		/* replies are missing: the connection cannot be used again; a
		 * node that timed out is not asked again for the back-off time */
		if (!ok && nd->ctx) {
			if (timedout)
				rdb_node_down(con, nd);
			else
				rdb_disconnect_node(nd);
			if (con->mode == RDB_MODE_CLUSTER)
				con->need_refresh = 1;
		}
	}

	for (i = 0; i < n; i++) {
		if (cmd[i].reply)
			continue;
		rdb_pipe_argv(&cmd[i], argv, argvlen);
		cmd[i].reply = rdb_cmd_key(con, &cmd[i].key, cmd[i].argc, argv,
			argvlen);
		if (!cmd[i].reply)
			rc = -1;
	}
	return rc;
}
