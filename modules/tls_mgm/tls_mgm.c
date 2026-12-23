 /*
 * Copyright (C) 2001-2003 FhG Fokus
 * Copyright (C) 2015 OpenSIPS Foundation
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library under certain conditions as described in each
 * individual source file, and distribute linked combinations
 * including the two.
 * You must obey the GNU General Public License in all respects
 * for all of the code used other than OpenSSL.  If you modify
 * file(s) with this exception, you may extend this exception to your
 * version of the file(s), but you are not obligated to do so.  If you
 * do not wish to do so, delete this exception statement from your
 * version.  If you delete this exception statement from all source
 * files in the program, then also delete it here.
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 *
 *
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/tcp.h>
#include <netinet/ip.h>
#include <unistd.h>
#include <time.h>

#include "../../dprint.h"
#include "../../mem/shm_mem.h"
#include "../../sr_module.h"
#include "../../statistics.h"
#include "../../locking.h"
#include "../../net/api_proto.h"
#include "../../net/api_proto_net.h"
#include "../../net/net_tcp.h"
#include "../../socket_info.h"
#include "../../tsend.h"
#include "../../timer.h"
#include "../../receive.h"
#include "../../pt.h"
#include "../../ipc.h"
#include "../../parser/msg_parser.h"
#include "../../pvar.h"
#include "../../db/db.h"
#include "../../str_list.h"

#include "../tls_openssl/openssl_api.h"
#include "../tls_wolfssl/wolfssl_api.h"

#include "../../net/proto_tcp/tcp_common_defs.h"
#include "tls_config.h"
#include "tls_domain.h"
#include "tls_params.h"
#include "tls_select.h"
#include "api.h"

#define DB_CAP DB_CAP_QUERY | DB_CAP_UPDATE
#define len(s)	s == NULL?0:strlen(s)

#define check_val( _col, _val, _type, _not_null, _is_empty_str) \
	do{\
		if ((_val)->type!=_type) { \
			LM_ERR("column %.*s has a bad type\n", _col.len, _col.s); \
			continue;\
		} \
		if (_not_null && (_val)->nul) { \
			LM_ERR("column %.*s is null\n", _col.len, _col.s); \
			continue;\
		} \
		if (_is_empty_str && VAL_STRING(_val)==0) { \
			LM_ERR("column %.*s (str) is empty\n", _col.len, _col.s); \
			continue;\
		} \
		if ((_val)->type == DB_INT && (_val)->nul) { \
			(_val)->val.int_val = -1;\
		} \
	}while(0)

struct openssl_binds openssl_api;
struct wolfssl_binds wolfssl_api;

enum os_tls_library tls_library;

static char *tls_domain_avp = NULL;
static char *sip_domain_avp = NULL;

static int  mod_init(void);
static int  child_init(int rank);
extern int is_tcp_main;
static void mod_destroy(void);
static int load_tls_mgm(struct tls_mgm_binds *binds);
static mi_response_t *tls_reload(const mi_params_t *params,
								struct mi_handler *async_hdl);
static mi_response_t *tls_list(const mi_params_t *params,
								struct mi_handler *async_hdl);
static int list_domain(mi_item_t *domains_arr, struct tls_domain *d);
static int tls_apply_dom_defaults(struct tls_domain *d, int *init_flags,
		int *from_file, int apply_pkey);

enum tls_stat_filter {
	TLS_STAT_CONNECTIONS,
	TLS_STAT_V10,
	TLS_STAT_V11,
	TLS_STAT_V12,
	TLS_STAT_V13,
	TLS_STAT_PEER_VERIFIED,
	TLS_STAT_PEER_UNVERIFIED,
	TLS_STAT_AES_GCM,
	TLS_STAT_CHACHA20,
	TLS_STAT_OTHER_CIPHER
};

struct tls_stat_ctx {
	enum tls_stat_filter filter;
	unsigned long count;
};

static int count_tls_connection(struct tcp_connection *conn, void *arg)
{
	struct tls_stat_ctx *ctx = arg;
	struct tcp_tls_info *info;
	const char *v, *c;

	if (!conn ||
			(conn->type != PROTO_TLS && conn->type != PROTO_WSS) ||
			!conn->shared_data)
		return 0;

	info = conn->shared_data;
	v = info->version;
	c = info->cipher_name;

	switch (ctx->filter) {
	case TLS_STAT_CONNECTIONS:
		ctx->count++;
		break;
	case TLS_STAT_V10:
		if (v && (!strcmp(v, "TLSv1") || !strcmp(v, "TLSv1.0")))
			ctx->count++;
		break;
	case TLS_STAT_V11:
		if (v && !strcmp(v, "TLSv1.1"))
			ctx->count++;
		break;
	case TLS_STAT_V12:
		if (v && !strcmp(v, "TLSv1.2"))
			ctx->count++;
		break;
	case TLS_STAT_V13:
		if (v && !strcmp(v, "TLSv1.3"))
			ctx->count++;
		break;
	case TLS_STAT_PEER_VERIFIED:
		if (info->peer_verified)
			ctx->count++;
		break;
	case TLS_STAT_PEER_UNVERIFIED:
		if (!info->peer_verified)
			ctx->count++;
		break;
	case TLS_STAT_AES_GCM:
		if (c && (strstr(c, "GCM") || strstr(c, "AESGCM")))
			ctx->count++;
		break;
	case TLS_STAT_CHACHA20:
		if (c && strstr(c, "CHACHA20"))
			ctx->count++;
		break;
	case TLS_STAT_OTHER_CIPHER:
		if (c && !strstr(c, "GCM") && !strstr(c, "AESGCM") &&
				!strstr(c, "CHACHA20"))
			ctx->count++;
		break;
	}

	return 0;
}

static unsigned long get_tls_stat(void *arg)
{
	struct tls_stat_ctx ctx = {(enum tls_stat_filter)(long)arg, 0};

	if (tcp_conn_traverse(count_tls_connection, &ctx) < 0)
		return 0;

	return ctx.count;
}

struct tls_stat_export {
	const char *name;
	enum tls_stat_filter filter;
};

static const struct tls_stat_export tls_stats_desc[] = {
	{"connections", TLS_STAT_CONNECTIONS},
	{"tls_v1_0_connections", TLS_STAT_V10},
	{"tls_v1_1_connections", TLS_STAT_V11},
	{"tls_v1_2_connections", TLS_STAT_V12},
	{"tls_v1_3_connections", TLS_STAT_V13},
	{"peer_verified_connections", TLS_STAT_PEER_VERIFIED},
	{"peer_unverified_connections", TLS_STAT_PEER_UNVERIFIED},
	{"aes_gcm_connections", TLS_STAT_AES_GCM},
	{"chacha20_connections", TLS_STAT_CHACHA20},
	{"other_cipher_connections", TLS_STAT_OTHER_CIPHER},
	{0, 0}
};

/*
 * Handshake outcome tracking.
 *
 * TLS handshakes may span multiple non-blocking read/write callbacks and may
 * resume in a different worker.  Keep the timing state in shared memory,
 * keyed by the globally unique TCP connection id, instead of treating each
 * callback as a separate handshake attempt.
 */
#define TLS_HS_BUCKET_COUNT 64U

struct tls_hs_tracker {
	unsigned long long cid;
	utime_t started_us;
	unsigned char server_side;
	struct tls_hs_tracker *next;
};

static gen_lock_set_t *tls_hs_locks;
static struct tls_hs_tracker **tls_hs_buckets;

static stat_var *st_hs_attempts;
static stat_var *st_hs_successes;
static stat_var *st_hs_failures;
static stat_var *st_hs_aborted;
static stat_var *st_hs_client_attempts;
static stat_var *st_hs_server_attempts;
static stat_var *st_hs_peer_verified;
static stat_var *st_hs_peer_unverified;
static stat_var *st_hs_in_progress;
static stat_var *st_hs_duration_us_total;

static const stat_export_t handshake_stats[] = {
	{"handshake_attempts", STAT_NO_RESET, &st_hs_attempts},
	{"handshake_successes", STAT_NO_RESET, &st_hs_successes},
	{"handshake_failures", STAT_NO_RESET, &st_hs_failures},
	{"handshake_aborted", STAT_NO_RESET, &st_hs_aborted},
	{"client_handshake_attempts", STAT_NO_RESET, &st_hs_client_attempts},
	{"server_handshake_attempts", STAT_NO_RESET, &st_hs_server_attempts},
	{"peer_verified_handshakes", STAT_NO_RESET, &st_hs_peer_verified},
	{"peer_unverified_handshakes", STAT_NO_RESET, &st_hs_peer_unverified},
	{"handshakes_in_progress", STAT_NO_RESET, &st_hs_in_progress},
	{"handshake_duration_us_total", STAT_NO_RESET, &st_hs_duration_us_total},
	{0, 0, 0}
};

static inline int tls_hs_active(const struct tcp_connection *c)
{
	return c && (c->proto_flags & (F_TLS_DO_ACCEPT | F_TLS_DO_CONNECT));
}

/*
 * get_uticks() only advances with the utimer (UTIMER_TICK, 100ms), which is
 * far too coarse for handshake latency.  Use the system-wide monotonic clock,
 * which is comparable across processes and threads.
 */
static utime_t tls_hs_now_us(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
		return 0;

	return (utime_t)ts.tv_sec * 1000000ULL + (utime_t)ts.tv_nsec / 1000ULL;
}

static inline unsigned int tls_hs_bucket(unsigned long long cid)
{
	/* cids are already well distributed monotonically assigned identifiers. */
	return (unsigned int)(cid % TLS_HS_BUCKET_COUNT);
}

static struct tls_hs_tracker *tls_hs_find_locked(unsigned int bucket,
	unsigned long long cid, struct tls_hs_tracker **prev)
{
	struct tls_hs_tracker *p, *last = NULL;

	if (prev)
		*prev = NULL;
	if (!tls_hs_buckets || bucket >= TLS_HS_BUCKET_COUNT)
		return NULL;

	for (p = tls_hs_buckets[bucket]; p; p = p->next) {
		if (p->cid == cid) {
			if (prev)
				*prev = last;
			return p;
		}
		last = p;
	}

	return NULL;
}

static void tls_hs_start(struct tcp_connection *c)
{
	struct tls_hs_tracker *p;
	unsigned int bucket;

	if (!tls_hs_locks || !tls_hs_buckets || !tls_hs_active(c))
		return;

	bucket = tls_hs_bucket(c->cid);
	lock_set_get(tls_hs_locks, bucket);
	if (tls_hs_find_locked(bucket, c->cid, NULL)) {
		lock_set_release(tls_hs_locks, bucket);
		return;
	}

	p = shm_malloc(sizeof(*p));
	if (!p) {
		lock_set_release(tls_hs_locks, bucket);
		LM_ERR("no shared memory for TLS handshake tracker\n");
		return;
	}

	p->cid = c->cid;
	p->started_us = tls_hs_now_us();
	p->server_side = !!(c->flags & F_CONN_ACCEPTED);
	p->next = tls_hs_buckets[bucket];
	tls_hs_buckets[bucket] = p;

	update_stat(st_hs_attempts, 1);
	update_stat(st_hs_in_progress, 1);
	if (p->server_side)
		update_stat(st_hs_server_attempts, 1);
	else
		update_stat(st_hs_client_attempts, 1);

	lock_set_release(tls_hs_locks, bucket);
}

static void tls_hs_finish(struct tcp_connection *c, int success, int aborted)
{
	struct tls_hs_tracker *p, *prev;
	struct tcp_tls_info *info;
	utime_t now, elapsed;
	unsigned int bucket;

	if (!c || !tls_hs_locks || !tls_hs_buckets)
		return;

	now = tls_hs_now_us();
	bucket = tls_hs_bucket(c->cid);
	lock_set_get(tls_hs_locks, bucket);
	p = tls_hs_find_locked(bucket, c->cid, &prev);
	if (!p) {
		lock_set_release(tls_hs_locks, bucket);
		return;
	}

	if (prev)
		prev->next = p->next;
	else
		tls_hs_buckets[bucket] = p->next;

	elapsed = (now && p->started_us && now >= p->started_us) ?
		now - p->started_us : 0;
	update_stat(st_hs_in_progress, -1);
	update_stat(st_hs_duration_us_total, (long)elapsed);

	if (success) {
		update_stat(st_hs_successes, 1);
		info = c->shared_data;
		if (info && info->peer_verified)
			update_stat(st_hs_peer_verified, 1);
		else
			update_stat(st_hs_peer_unverified, 1);
	} else {
		update_stat(st_hs_failures, 1);
		if (aborted)
			update_stat(st_hs_aborted, 1);
	}

	shm_free(p);
	lock_set_release(tls_hs_locks, bucket);
}

enum tls_hs_result {
	TLS_HS_PENDING = 0,
	TLS_HS_SUCCESS = 1,
	TLS_HS_FAILURE = -1
};

static int tls_hs_classify_result(const struct tcp_connection *c, int ret)
{
	if (!c)
		return TLS_HS_PENDING;

	/*
	 * The TLS backends clear F_TLS_DO_ACCEPT/F_TLS_DO_CONNECT at the exact
	 * point the cryptographic handshake succeeds. Prefer that state over
	 * the wrapper return value: wolfSSL can still report a later
	 * post-handshake setup error after the handshake flag was cleared.
	 */
	if (!tls_hs_active(c))
		return TLS_HS_SUCCESS;
	if (ret < 0)
		return TLS_HS_FAILURE;
	return TLS_HS_PENDING;
}

/*
 * @was_active must be sampled before calling into the TLS backend: the
 * read/write wrappers run for every I/O on established connections, and
 * only the call which drives the handshake needs to touch the tracker.
 */
static void tls_hs_observe_result(struct tcp_connection *c, int was_active,
	int ret)
{
	int outcome;

	if (!c || !was_active)
		return;

	outcome = tls_hs_classify_result(c, ret);
	if (outcome == TLS_HS_SUCCESS)
		tls_hs_finish(c, 1, 0);
	else if (outcome == TLS_HS_FAILURE)
		tls_hs_finish(c, 0, 0);
}

#ifdef UNIT_TESTS
int tls_mgm_test_hs_result(unsigned int proto_flags, int ret)
{
	struct tcp_connection c;

	memset(&c, 0, sizeof(c));
	c.proto_flags = proto_flags;
	return tls_hs_classify_result(&c, ret);
}
#endif

static int tls_hs_tracker_init(void)
{
	tls_hs_locks = lock_set_alloc(TLS_HS_BUCKET_COUNT);
	if (!tls_hs_locks) {
		LM_ERR("failed to allocate TLS handshake tracker locks\n");
		return -1;
	}
	if (!lock_set_init(tls_hs_locks)) {
		LM_ERR("failed to initialize TLS handshake tracker locks\n");
		lock_set_dealloc(tls_hs_locks);
		tls_hs_locks = NULL;
		return -1;
	}

	tls_hs_buckets = shm_malloc(sizeof(*tls_hs_buckets) * TLS_HS_BUCKET_COUNT);
	if (!tls_hs_buckets) {
		LM_ERR("no shared memory for TLS handshake tracker buckets\n");
		lock_set_destroy(tls_hs_locks);
		lock_set_dealloc(tls_hs_locks);
		tls_hs_locks = NULL;
		return -1;
	}
	memset(tls_hs_buckets, 0,
		sizeof(*tls_hs_buckets) * TLS_HS_BUCKET_COUNT);

	return 0;
}

static void tls_hs_tracker_destroy(void)
{
	struct tls_hs_tracker *p, *next;
	unsigned int bucket;

	if (!tls_hs_locks)
		return;

	if (tls_hs_buckets) {
		for (bucket = 0; bucket < TLS_HS_BUCKET_COUNT; bucket++) {
			lock_set_get(tls_hs_locks, bucket);
			for (p = tls_hs_buckets[bucket]; p; p = next) {
				next = p->next;
				shm_free(p);
			}
			tls_hs_buckets[bucket] = NULL;
			lock_set_release(tls_hs_locks, bucket);
		}
		shm_free(tls_hs_buckets);
		tls_hs_buckets = NULL;
	}

	lock_set_destroy(tls_hs_locks);
	lock_set_dealloc(tls_hs_locks);
	tls_hs_locks = NULL;
}

/* DB handler */
static db_con_t *db_hdl = 0;
/* DB functions */
static db_func_t dr_dbf;

static const param_export_t params[] = {
	{ "tls_library",	STR_PARAM,  &tls_library_param.s },
	{ "client_tls_domain_avp",     STR_PARAM,         &tls_domain_avp        },
	{ "client_sip_domain_avp",     STR_PARAM,         &sip_domain_avp        },
	{ "server_domain", STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_add_srv_domain },
	{ "client_domain", STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_add_cli_domain },
	{ "match_ip_address", STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_match_addr },
	{ "match_sip_domain",  STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_match_dom  },
	{ "tls_method",    STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_method     },
	{ "verify_cert",   STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_verify     },
	{ "require_cert",  STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_require    },
	{ "certificate",   STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_certificate},
	{ "private_key",   STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_pk         },
	{ "crl_check_all", STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_crl_check  },
	{ "crl_dir",       STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_crldir     },
	{ "ca_list",       STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_calist     },
	{ "ca_dir",        STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_cadir      },
	{ "ciphers_list",  STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_cplist     },
	{ "dh_params",     STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_dhparams   },
	{ "ec_curve",      STR_PARAM|USE_FUNC_PARAM,  (void*)tlsp_set_eccurve    },
	{ "db_url",		STR_PARAM,  &tls_db_url.s	},
	{ "db_table",		STR_PARAM,  &tls_db_table.s	},
	{ "domain_col",		STR_PARAM,  &domain_col.s		},
	{ "match_ip_address_col",	STR_PARAM,  &match_address_col.s	},
	{ "match_sip_domain_col",	STR_PARAM,  &match_domain_col.s	},
	{ "tls_method_col",	STR_PARAM,  &method_col.s	},
	{ "verify_cert_col",	STR_PARAM,  &verify_cert_col.s	},
	{ "require_cert_col",	STR_PARAM,  &require_cert_col.s	},
	{ "certificate_col",	STR_PARAM,  &certificate_col.s	},
	{ "private_key_col",	STR_PARAM,  &pk_col.s		},
	{ "crl_check_all_col",	STR_PARAM,  &crl_check_col.s	},
	{ "crl_dir_col",	STR_PARAM,  &crl_dir_col.s	},
	{ "ca_list_col",	STR_PARAM,  &calist_col.s	},
	{ "ca_dir_col",		STR_PARAM,  &cadir_col.s	},
	{ "ciphers_list_col",	STR_PARAM,  &cplist_col.s	},
	{ "dh_params_col",	STR_PARAM,  &dhparams_col.s	},
	{ "ec_curve_col",	STR_PARAM,  &eccurve_col.s	},
	{0, 0, 0}
};

static const cmd_export_t cmds[] = {
	{"is_peer_verified", (cmd_function)tls_is_peer_verified, {{0,0,0}},
		REQUEST_ROUTE},
	{"load_tls_mgm", (cmd_function)load_tls_mgm,
		{{0,0,0}}, ALL_ROUTES},
	{0,0,{{0,0,0}},0}
};

/*
 * Exported MI functions
 */
static const mi_export_t mi_cmds[] = {
	{ "reload", "reloads stored data from the database", 0, 0, {
		{tls_reload, {0}},
		{EMPTY_MI_RECIPE}}, {"tls_reload", 0}
	},
	{ "list", "lists all domains", 0, 0, {
		{tls_list, {0}},
		{EMPTY_MI_RECIPE}}, {"tls_list", 0}
	},
	{EMPTY_MI_EXPORT}
};

/*
 *  pseudo variables
 */
static const pv_export_t mod_items[] = {
	/* TLS session parameters */
	{str_const_init("tls_version"),
		850, tlsops_version, 0,
		0, 0, 0, 0 },
	{str_const_init("tls_description"),
		850, tlsops_desc, 0,
		0, 0, 0, 0 },
	{str_const_init("tls_cipher_info"),
		850, tlsops_cipher, 0,
		0, 0, 0, 0 },
	{str_const_init("tls_cipher_bits"),
		850,  tlsops_bits, 0,
		0, 0, 0, 0 },
	/* general certificate parameters for peer and local */
	{str_const_init("tls_peer_version"),
		850, tlsops_cert_version, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  },
	{str_const_init("tls_my_version"),
		850, tlsops_cert_version, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL },
	{str_const_init("tls_peer_serial"),
		850, tlsops_sn, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  },
	{str_const_init("tls_my_serial"),
		850, tlsops_sn,0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL },
	/* certificate parameters for peer and local, for subject and issuer*/
	{str_const_init("tls_peer_subject"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_SUBJECT },
	{str_const_init("tls_peer_issuer"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_ISSUER  },
	{str_const_init("tls_my_subject"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT },
	{str_const_init("tls_my_issuer"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_ISSUER  },
	{str_const_init("tls_peer_subject_cn"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_SUBJECT | VAR_COMP_CN },
	{str_const_init("tls_peer_issuer_cn"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_ISSUER  | VAR_COMP_CN },
	{str_const_init("tls_my_subject_cn"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT | VAR_COMP_CN },
	{str_const_init("tls_my_issuer_cn"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_ISSUER  | VAR_COMP_CN },
	{str_const_init("tls_peer_subject_locality"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_SUBJECT | VAR_COMP_L },
	{str_const_init("tls_peer_issuer_locality"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_ISSUER  | VAR_COMP_L },
	{str_const_init("tls_my_subject_locality"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT | VAR_COMP_L },
	{str_const_init("tls_my_issuer_locality"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_ISSUER  | VAR_COMP_L },
	{str_const_init("tls_peer_subject_country"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_SUBJECT | VAR_COMP_C },
	{str_const_init("tls_peer_issuer_country"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_ISSUER  | VAR_COMP_C },
	{str_const_init("tls_my_subject_country"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT | VAR_COMP_C },
	{str_const_init("tls_my_issuer_country"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_ISSUER  | VAR_COMP_C },
	{str_const_init("tls_peer_subject_state"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_SUBJECT | VAR_COMP_ST },
	{str_const_init("tls_peer_issuer_state"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_ISSUER  | VAR_COMP_ST },
	{str_const_init("tls_my_subject_state"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT | VAR_COMP_ST },
	{str_const_init("tls_my_issuer_state"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_ISSUER  | VAR_COMP_ST },
	{str_const_init("tls_peer_subject_organization"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_SUBJECT | VAR_COMP_O },
	{str_const_init("tls_peer_issuer_organization"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_ISSUER  | VAR_COMP_O },
	{str_const_init("tls_my_subject_organization"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT | VAR_COMP_O },
	{str_const_init("tls_my_issuer_organization"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_ISSUER  | VAR_COMP_O },
	{str_const_init("tls_peer_subject_unit"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_SUBJECT | VAR_COMP_OU },
	{str_const_init("tls_peer_issuer_unit"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_CERT_ISSUER  | VAR_COMP_OU },
	{str_const_init("tls_my_subject_unit"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT | VAR_COMP_OU },
	{str_const_init("tls_my_subject_serial"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_SUBJECT | VAR_COMP_SUBJECT_SERIAL },
	{str_const_init("tls_peer_subject_serial"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER | VAR_CERT_SUBJECT | VAR_COMP_SUBJECT_SERIAL },
	{str_const_init("tls_my_issuer_unit"),
		850, tlsops_comp, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_CERT_ISSUER  | VAR_COMP_OU },
	/* subject alternative name parameters for peer and local */
	{str_const_init("tls_peer_san_email"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_COMP_E },
	{str_const_init("tls_my_san_email"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_COMP_E },
	{str_const_init("tls_peer_san_hostname"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_COMP_HOST },
	{str_const_init("tls_my_san_hostname"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_COMP_HOST },
	{str_const_init("tls_peer_san_uri"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_COMP_URI },
	{str_const_init("tls_my_san_uri"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_COMP_URI },
	{str_const_init("tls_peer_san_ip"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_PEER  | VAR_COMP_IP },
	{str_const_init("tls_my_san_ip"),
		850, tlsops_alt, 0,
		0, 0, pv_init_iname, VAR_CERT_LOCAL | VAR_COMP_IP },
	/* peer certificate validation parameters */
	{str_const_init("tls_peer_verified"),
		850, tlsops_check_cert, 0,
		0, 0, pv_init_iname, VAR_CERT_VERIFIED },
	{str_const_init("tls_peer_revoked"),
		850, tlsops_check_cert, 0,
		0, 0, pv_init_iname, VAR_CERT_REVOKED },
	{str_const_init("tls_peer_expired"),
		850, tlsops_check_cert, 0,
		0, 0, pv_init_iname, VAR_CERT_EXPIRED },
	{str_const_init("tls_peer_selfsigned"),
		850, tlsops_check_cert, 0,
		0, 0, pv_init_iname, VAR_CERT_SELFSIGNED },
	{str_const_init("tls_peer_notBefore"),
		850, tlsops_validity, 0,
		0, 0, pv_init_iname, VAR_CERT_NOTBEFORE },
	{str_const_init("tls_peer_notAfter"),
		850, tlsops_validity, 0,
		0, 0, pv_init_iname, VAR_CERT_NOTAFTER },

	{ {0, 0}, 0, 0, 0, 0, 0, 0, 0 }

};

static const dep_export_t deps = {
	{ /* OpenSIPS module dependencies */
		{ MOD_TYPE_DEFAULT, "tls_openssl", DEP_SILENT },
		{ MOD_TYPE_DEFAULT, "tls_wolfssl", DEP_SILENT },
		{ MOD_TYPE_NULL, NULL, 0 },
	},
	{ /* modparam dependencies */
		{ NULL, NULL },
	},
};

struct module_exports exports = {
	"tls_mgm",  /* module name*/
	MOD_TYPE_DEFAULT,    /* class of this module */
	MODULE_VERSION,
	DEFAULT_DLFLAGS, /* dlopen flags */
	0,          /* load function */
	&deps,       /* OpenSIPS module dependencies */
	cmds,       /* exported functions */
	0,          /* exported async functions */
	params,     /* module parameters */
	handshake_stats, /* exported statistics */
	mi_cmds,          /* exported MI functions */
	mod_items,          /* exported pseudo-variables */
	0,			/* exported transformations */
	0,          /* extra processes */
	0,          /* module pre-initialization function */
	mod_init,   /* module initialization function */
	0,          /* response function */
	mod_destroy,/* destroy function */
	child_init, /* per-child init function */
	0           /* reload confirm function */
};

/* loads data from the db */
int load_info(struct tls_domain **serv_dom, struct tls_domain **cli_dom,
				struct tls_domain *script_srv_doms, struct tls_domain *script_cli_doms)
{
	int int_vals[NO_INT_VALS];
	char *str_vals[NO_STR_VALS];
	str blob_vals[NO_BLOB_VALS];
	int i, n;
	int no_rows = 5;
	int db_cols = NO_DB_COLS;

	/* the columns from the db table */
	db_key_t columns[NO_DB_COLS];
	/* result from a db query */
	db_res_t* res;
	/* a row from the db table */
	db_row_t* row;

	res = 0;

	columns[0] = &id_col;
	columns[1] = &domain_col;
	columns[2] = &match_address_col;
	columns[3] = &match_domain_col;
	columns[4] = &type_col;
	columns[5] = &method_col;
	columns[6] = &verify_cert_col;
	columns[7] = &require_cert_col;
	columns[8] = &certificate_col;
	columns[9] = &pk_col;
	columns[10] = &crl_check_col;
	columns[11] = &crl_dir_col;
	columns[12] = &calist_col;
	columns[13] = &cadir_col;
	columns[14] = &cplist_col;
	columns[15] = &dhparams_col;
	columns[16] = &eccurve_col;

	/* checking if the table version is up to date*/
	if (db_check_table_version(&dr_dbf, db_hdl, &tls_db_table, TLS_TABLE_VERSION) != 0)
		goto error;

	/* table to use*/
	if (dr_dbf.use_table(db_hdl, &tls_db_table) < 0) {
		LM_ERR("cannot select table \"%.*s\"\n", tls_db_table.len, tls_db_table.s);
		goto error;
	}

	if (DB_CAPABILITY(dr_dbf, DB_CAP_FETCH)) {

		if (dr_dbf.query(db_hdl, 0, 0, 0, columns, 0, db_cols, 0, 0) < 0) {
			LM_ERR("DB query failed - retrieve valid connections \n");
			goto error;
		}
		no_rows = estimate_available_rows(4 + 45 + 4 + 45 + 4 + 4 + 45 +
			45 + 4 + 45 + 45 + 4 * 4096, db_cols);
		if (no_rows == 0) no_rows = 5;
		if (dr_dbf.fetch_result(db_hdl, &res, no_rows) < 0) {
			LM_ERR("Error fetching rows\n");
			goto error;
		}
	} else {
		if (dr_dbf.query(db_hdl, 0, 0, 0, columns, 0, db_cols, 0, &res) < 0) {
			LM_ERR("DB query failed - retrieve valid connections\n");
			goto error;
		}
	}

	LM_DBG("%d rows found in %.*s\n",
		RES_ROW_N(res), tls_db_table.len, tls_db_table.s);

	n = 0;
	do {
		for (i = 0; i < RES_ROW_N(res); i++) {
			row = RES_ROWS(res) + i;
			n++;

			check_val(id_col, ROW_VALUES(row), DB_INT, 1, 0);
			int_vals[INT_VALS_ID_COL] = VAL_INT(ROW_VALUES(row));

			check_val(domain_col, ROW_VALUES(row) + 1, DB_STRING, 0, 0);
			if (VAL_NULL(ROW_VALUES(row) + 1))
				str_vals[STR_VALS_DOMAIN_COL] = 0;
			else
				str_vals[STR_VALS_DOMAIN_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 1);

			check_val(match_address_col, ROW_VALUES(row) + 2, DB_STRING, 0, 1);
			if (VAL_NULL(ROW_VALUES(row) + 2))
				str_vals[STR_VALS_MATCH_ADDRESS_COL] = 0;
			else
				str_vals[STR_VALS_MATCH_ADDRESS_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 2);

			check_val(match_domain_col, ROW_VALUES(row) + 3, DB_STRING, 0, 1);
			if (VAL_NULL(ROW_VALUES(row) + 3))
				str_vals[STR_VALS_MATCH_DOMAIN_COL] = 0;
			else
				str_vals[STR_VALS_MATCH_DOMAIN_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 3);

			check_val(type_col, ROW_VALUES(row) + 4, DB_INT, 1, 0);
			int_vals[INT_VALS_TYPE_COL] = VAL_INT(ROW_VALUES(row) + 4);

			check_val(method_col, ROW_VALUES(row) + 5, DB_STRING, 0, 0);
			str_vals[STR_VALS_METHOD_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 5);

			check_val(verify_cert_col, ROW_VALUES(row) + 6, DB_INT, 0, 0);
			int_vals[INT_VALS_VERIFY_CERT_COL] = VAL_INT(ROW_VALUES(row) + 6);

			check_val(require_cert_col, ROW_VALUES(row) + 7, DB_INT, 0, 0);
			int_vals[INT_VALS_REQUIRE_CERT_COL] = VAL_INT(ROW_VALUES(row) + 7);

			check_val(certificate_col, ROW_VALUES(row) + 8, DB_BLOB, 0, 0);
			blob_vals[BLOB_VALS_CERTIFICATE_COL] = VAL_BLOB(ROW_VALUES(row) + 8);

			check_val(pk_col, ROW_VALUES(row) + 9, DB_BLOB, 0, 0);
			blob_vals[BLOB_VALS_PK_COL] = VAL_BLOB(ROW_VALUES(row) + 9);

			check_val(crl_check_col, ROW_VALUES(row) + 10, DB_INT, 0, 0);
			int_vals[INT_VALS_CRL_CHECK_COL] = VAL_INT(ROW_VALUES(row) + 10);

			check_val(crl_dir_col, ROW_VALUES(row) + 11, DB_STRING, 0, 0);
			str_vals[STR_VALS_CRL_DIR_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 11);

			check_val(calist_col, ROW_VALUES(row) + 12, DB_BLOB, 0, 0);
			blob_vals[BLOB_VALS_CALIST_COL] = VAL_BLOB(ROW_VALUES(row) + 12);

			check_val(cadir_col, ROW_VALUES(row) + 13, DB_STRING, 0, 0);
			str_vals[STR_VALS_CADIR_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 13);

			check_val(cplist_col, ROW_VALUES(row) + 14, DB_STRING, 0, 0);
			str_vals[STR_VALS_CPLIST_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 14);

			check_val(dhparams_col, ROW_VALUES(row) + 15, DB_BLOB, 0, 0);
			blob_vals[BLOB_VALS_DHPARAMS_COL] = VAL_BLOB(ROW_VALUES(row) + 15);

			check_val(eccurve_col, ROW_VALUES(row) + 16, DB_STRING, 0, 0);
			str_vals[STR_VALS_ECCURVE_COL] = (char *) VAL_STRING(ROW_VALUES(row) + 16);

			if (db_add_domain(str_vals, int_vals, blob_vals, serv_dom, cli_dom,
								script_srv_doms, script_cli_doms) < 0) {
				if (str_vals[STR_VALS_DOMAIN_COL])
					LM_ERR("failed to add TLS domain '%s' id: %d, skipping... \n",
						str_vals[STR_VALS_DOMAIN_COL], int_vals[INT_VALS_ID_COL]);
				else
					LM_ERR("failed to add TLS domain id: %d, skipping... \n",
						int_vals[INT_VALS_ID_COL]);
			}
		}

		if (DB_CAPABILITY(dr_dbf, DB_CAP_FETCH)) {
			if (dr_dbf.fetch_result(db_hdl, &res, no_rows) < 0) {
				LM_ERR("fetching rows\n");
				goto error;
			}
		} else {
			break;
		}

	} while (RES_ROW_N(res) > 0);

	LM_DBG("%d records found in %.*s\n",
		n, tls_db_table.len, tls_db_table.s);

	dr_dbf.free_result(db_hdl, res);
	res = 0;

	return 0;
error:
	LM_ERR("Unable to load domains info from DB\n");
	return -1;
}

static int tls_parse_method(str *method_str, enum tls_method *method,
		enum tls_method *method_max)
{
	static const struct {
		const char *name;
		enum tls_method method;
	} methods[] = {
		{ "SSLv23", TLS_USE_SSLv23 }, { "TLSany", TLS_USE_SSLv23 },
		{ "TLSv1", TLS_USE_TLSv1 }, { "TLSv1_2", TLS_USE_TLSv1_2 },
		{ "TLSv1_3", TLS_USE_TLSv1_3 }
	};
	str val = *method_str, val_max = { 0, 0 };
	char *sep;
	int i, m = -1;

	sep = q_memchr(val.s, '-', val.len);
	if (sep) {
		val_max.s = sep + 1;
		val_max.len = val.len - (sep - val.s) - 1;
		val.len = sep - val.s;
		trim(&val_max);
	}
	trim(&val);

	if (!val.len) {
		m = TLS_USE_TLSv1;
	} else {
		for (i = 0; i < (int)(sizeof(methods) / sizeof(methods[0])); i++) {
			if (val.len == (int)strlen(methods[i].name) &&
					!strncasecmp(val.s, methods[i].name, val.len)) {
				m = methods[i].method;
				break;
			}
		}
	}
	if (m < 0) {
		LM_ERR("unsupported method [%.*s]\n", val.len, val.s);
		return -1;
	}
	*method = m;

	if (!sep) {
		*method_max = m;
		return 0;
	}

	if (m == TLS_USE_SSLv23)
		LM_WARN("Using SSLv23/TLSany as the lower value for the method range "
				"makes no sense\n");

	if (!val_max.len) {
		m = TLS_USE_TLSv1_3;
	} else {
		m = -1;
		for (i = 0; i < (int)(sizeof(methods) / sizeof(methods[0])); i++) {
			if (val_max.len == (int)strlen(methods[i].name) &&
					!strncasecmp(val_max.s, methods[i].name, val_max.len)) {
				m = methods[i].method;
				break;
			}
		}
	}
	if (m < 0) {
		LM_ERR("unsupported method [%.*s]\n", val_max.len, val_max.s);
		return -1;
	}
	if (m == TLS_USE_SSLv23)
		LM_WARN("Using SSLv23/TLSany as the higher value for the method range "
				"makes no sense\n");
	*method_max = m;

	return 0;
}

static int tls_apply_dom_defaults(struct tls_domain *d, int *init_flags,
		int *from_file, int apply_pkey)
{
	if (!d->dh_param.s && (!(d->flags & DOM_FLAG_DB) || init_flags)) {
		if (init_flags)
			*init_flags |= TLS_DOM_DH_FILE_FL;
		LM_DBG("no DH params file for tls domain '%.*s' defined, using default '%s'\n",
				d->name.len, ZSW(d->name.s), tls_tmp_dh_file);
		d->dh_param.s = tls_tmp_dh_file;
		d->dh_param.len = len(tls_tmp_dh_file);
	}

	if (!d->method_str.s) {
		LM_DBG("no method for tls domain '%.*s', using default\n",
				d->name.len, ZSW(d->name.s));
		d->method = tls_default_method;
		d->method_max = tls_default_method;
	} else if (tls_parse_method(&d->method_str, &d->method,
			&d->method_max) < 0) {
		return -1;
	}

	if (!d->cert.s && (!(d->flags & DOM_FLAG_DB) || init_flags)) {
		/* Client domains may legitimately omit a certificate. */
		if (d->flags & DOM_FLAG_CLI) {
			LM_INFO("no certificate for tls client domain '%.*s', "
					"will not send client certificate\n",
					d->name.len, ZSW(d->name.s));
		} else {
			if (init_flags)
				*init_flags |= TLS_DOM_CERT_FILE_FL;
			LM_NOTICE("no certificate for tls domain '%.*s' defined, using default '%s'\n",
					d->name.len, ZSW(d->name.s), tls_cert_file);
			d->cert.s = tls_cert_file;
			d->cert.len = len(tls_cert_file);
		}
	}

	if (!d->ca.s && (!(d->flags & DOM_FLAG_DB) || init_flags)) {
		if (init_flags)
			*init_flags |= TLS_DOM_CA_FILE_FL;
		LM_NOTICE("no CA list for tls domain '%.*s' defined, using default '%s'\n",
				d->name.len, ZSW(d->name.s), tls_ca_file);
		d->ca.s = tls_ca_file;
		d->ca.len = len(tls_ca_file);
	}

	if (!d->ca_directory && (!(d->flags & DOM_FLAG_DB) || init_flags)) {
		LM_NOTICE("no CA dir for tls '%.*s' defined, using default '%s'\n",
				d->name.len, ZSW(d->name.s), tls_ca_dir);
		d->ca_directory = tls_ca_dir;
	}

	if (apply_pkey && !(d->flags & DOM_FLAG_DB) && !d->pkey.s) {
		if (!d->cert.s && (d->flags & DOM_FLAG_CLI)) {
			LM_DBG("no private key needed for tls client domain '%.*s'\n",
					d->name.len, ZSW(d->name.s));
		} else {
			if (from_file)
				*from_file = 1;
			LM_NOTICE("no private key for tls domain '%.*s' defined, using default '%s'\n",
					d->name.len, ZSW(d->name.s), tls_pkey_file);
			d->pkey.s = tls_pkey_file;
			d->pkey.len = len(tls_pkey_file);
		}
	}

	return 0;
}

int tls_sni_cb(struct tls_domain *dom, struct tcp_connection *c,
	void *ssl_ctx, char *servername)
{
	str srvname = {NULL, 0};
	struct tls_domain *new_dom;
	str match_no_sni = str_init(MATCH_NO_SNI_VAL);
	str *match_val;
	int rc;

	srvname.s = servername;
	if (!srvname.s)
		match_val = &match_no_sni;
	else {
		srvname.len = strlen(servername);
		match_val = &srvname;
	}

	new_dom = tls_find_domain_by_filters(&c->rcv.dst_ip, c->rcv.dst_port,
										match_val, DOM_FLAG_SRV);
	if (!new_dom) {
		LM_INFO("No domain found matching host: %.*s in servername extension\n",
			srvname.len, srvname.s);
		return -2;
	} else if (new_dom && new_dom != dom) {
		/* switch SSL context to the one with the proper certificate
		 * for the indicated hostname */
		if (tls_library == TLS_LIB_OPENSSL) {
			rc = openssl_api.switch_ssl_ctx(new_dom, ssl_ctx);
		} else if (tls_library == TLS_LIB_WOLFSSL) {
			rc = wolfssl_api.switch_ssl_ctx(new_dom, ssl_ctx);
		} else {
			LM_CRIT("No TLS library module loaded\n");
			tls_release_domain(new_dom);
			return -1;
		}
		if (rc < 0) {
			/* The connection still owns its original domain. */
			tls_release_domain(new_dom);
			return -1;
		}

		tls_release_domain(dom);

		LM_DBG("Switched to TLS server domain: %.*s due to SNI\n",
			new_dom->name.len, new_dom->name.s);
		return 0;
	} else {
		/* the originally matched domain is the correct one */
		tls_release_domain(new_dom);
		return 0;
	}
}

void destroy_tls_dom(struct tls_domain *d)
{
	if (tls_library == TLS_LIB_OPENSSL)
		openssl_api.destroy_tls_dom(d);
	else if (tls_library == TLS_LIB_WOLFSSL)
		wolfssl_api.destroy_tls_dom(d);
}

static int init_tls_dom(struct tls_domain *d)
{
	int init_flags = 0;

	LM_INFO("Processing TLS domain '%.*s'\n",
			d->name.len, ZSW(d->name.s));

	if (tls_apply_dom_defaults(d, &init_flags, NULL, 0) < 0)
		return -1;

	if( d->ciphers_list != 0 )
		LM_NOTICE("setting cipher list to %s\n", d->ciphers_list);
	else
		LM_DBG( "cipher list null ... setting default\n");

	if (!d->crl_directory)
		LM_NOTICE("no crl for tls, using none\n");

	if (tls_library == TLS_LIB_OPENSSL)
		return openssl_api.init_tls_dom(d, init_flags);
	else if (tls_library == TLS_LIB_WOLFSSL)
		return wolfssl_api.init_tls_dom(d, init_flags);
	else
		return 0;
}

/*
 * initialize tls virtual domains
 */
static int init_tls_domains(struct tls_domain **dom)
{
	struct tls_domain *d, *tmp, *prev = NULL;
	int from_file = 0;
	int db = 0;
	int rc;

	d = *dom;
	while (d) {
		if (init_tls_dom(d) < 0) {
			db = d->flags & DOM_FLAG_DB;
			if (!db)
				LM_ERR("Failed to init TLS domain '%.*s'\n", d->name.len, ZSW(d->name.s));
			else
				LM_WARN("Failed to init TLS domain '%.*s', skipping...\n",
					d->name.len, ZSW(d->name.s));

			if (d == *dom)
				*dom = d->next;

			if (prev)
				prev->next = d->next;

			tmp = d;
			d = d->next;
			tls_free_domain(tmp);

			if (!db)
				return -1;
		} else {
			prev = d;
			d = d->next;
		}
	}

	/*
	 * load all private keys as the last step (may prompt for password)
	 */
	d = *dom;
	prev = NULL;
	while (d) {
		if (!d->pkey.s) {
			/* Client domains without a certificate don't need a private key */
			if (!d->cert.s && (d->flags & DOM_FLAG_CLI)) {
				LM_DBG("no private key needed for tls client domain '%.*s' "
						"(no certificate configured)\n",
						d->name.len, ZSW(d->name.s));
				prev = d;
				d = d->next;
				continue;
			}
			LM_NOTICE("no private key for tls domain '%.*s' defined, using default '%s'\n",
					d->name.len, ZSW(d->name.s), tls_pkey_file);
			d->pkey.s = tls_pkey_file;
			d->pkey.len = len(tls_pkey_file);
			from_file = 1;
		}

		if (tls_library == TLS_LIB_OPENSSL)
			rc = openssl_api.load_priv_key(d, from_file);
		else if (tls_library == TLS_LIB_WOLFSSL)
			rc = wolfssl_api.load_priv_key(d, from_file);
		else {
			prev = d;
			d = d->next;
			continue;
		}

		if (rc < 0) {
			db = d->flags & DOM_FLAG_DB;
			if (!db)
				LM_ERR("Failed to init TLS domain '%.*s'\n", d->name.len, ZSW(d->name.s));
			else
				LM_WARN("Failed to init TLS domain '%.*s', skipping...\n",
					d->name.len, ZSW(d->name.s));

			if (d == *dom)
				*dom = d->next;

			if (prev)
				prev->next = d->next;

			tmp = d;
			d = d->next;
			tls_free_domain(tmp);

			if (!db)
				return -1;
		} else {
			prev = d;
			d = d->next;
		}
	}

	return 0;
}

static struct {
	char *name;
	enum tls_method method;
} ssl_versions_struct[] = {
	{ "SSLv23",  TLS_USE_SSLv23  },
	{ "TLSv1",   TLS_USE_TLSv1   },
	{ "TLSv1_2", TLS_USE_TLSv1_2 },
	{ "TLSv1_3", TLS_USE_TLSv1_3 },
};

#define SSL_VERSIONS_SIZE (sizeof(ssl_versions_struct)/sizeof(ssl_versions_struct[0]))

static inline char *get_ssl_method_name(enum tls_method method)
{
	if (method < 1 || method > SSL_VERSIONS_SIZE)
		return "UNKNOWN";
	return ssl_versions_struct[method-1].name;
}

struct tls_reload_job {
	struct tls_domain *srv_doms;
	struct tls_domain *cli_doms;
	struct tls_domain *script_srv_doms;
	struct tls_domain *script_cli_doms;
	int rc;
};

/* initializes the freshly loaded DB domains and swaps them in; the SSL_CTX
 * objects are private (non-shm) OpenSSL/wolfSSL allocations, so this must run
 * in the process that uses them for connections - TCP main */
static int reload_apply(struct tls_reload_job *job)
{
	struct tls_domain *tls_client_domains_tmp = job->cli_doms;
	struct tls_domain *tls_server_domains_tmp = job->srv_doms;
	struct tls_domain *script_cli_doms = job->script_cli_doms;
	struct tls_domain *script_srv_doms = job->script_srv_doms;
	struct tls_domain *dom;

	/* With no TCP main there is no owner or user for the process-private TLS
	 * contexts.  This is also consistent with startup, where domains are only
	 * initialized from child_init(PROC_TCP_MAIN). */
	if (is_tcp_main) {
		init_tls_domains(&tls_server_domains_tmp);
		init_tls_domains(&tls_client_domains_tmp);
	}

	lock_start_write(dom_lock);

	tls_free_db_domains(*tls_server_domains);

	/* link the new DB domains with the existing script domains */
	if (script_srv_doms) {
		for (dom = tls_server_domains_tmp; dom; dom = dom->next)
			if (!dom->next)
				break;
		if (dom)
			dom->next = script_srv_doms;
	}

	if (tls_server_domains_tmp)
		*tls_server_domains = tls_server_domains_tmp;
	else
		*tls_server_domains = script_srv_doms;

	tls_free_db_domains(*tls_client_domains);

	if (script_cli_doms) {
		for (dom = tls_client_domains_tmp; dom; dom = dom->next)
			if (!dom->next)
				break;
		if (dom)
			dom->next = script_cli_doms;
	}

	if (tls_client_domains_tmp)
		*tls_client_domains = tls_client_domains_tmp;
	else
		*tls_client_domains = script_cli_doms;

	for (dom = *tls_server_domains; dom; dom = dom->next)
		if (update_matching_map(dom) < 0) {
			LM_ERR("Unable to update domain matching map\n");
			goto error;
		}
	for (dom = *tls_client_domains; dom; dom = dom->next)
		if (update_matching_map(dom) < 0) {
			LM_ERR("Unable to update domain matching map\n");
			goto error;
		}

	/* sort arrays of domain filters in order to be able to select the
	 * most specific domain first in case of definitions with wildcard patterns */
	if (*tls_server_domains)
		sort_map_dom_arrays(server_dom_matching);
	if (*tls_client_domains)
		sort_map_dom_arrays(client_dom_matching);

	lock_stop_write(dom_lock);

	return 0;

error:
	lock_stop_write(dom_lock);
	return -1;
}

static void tls_reload_rpc(int sender, void *param)
{
	struct tls_reload_job *job = (struct tls_reload_job *)param;

	job->rc = reload_apply(job);
	if (ipc_send_sync_reply(sender, job) < 0)
		LM_ERR("failed to reply to TLS reload request\n");
}

/* reloads data from the db */
static int reload_data(void)
{
	struct tls_reload_job *job;
	void *reply;
	int tcp_main_proc, rc;

	job = shm_malloc(sizeof *job);
	if (!job) {
		LM_ERR("oom while allocating TLS reload job\n");
		return -1;
	}
	memset(job, 0, sizeof *job);

	job->script_srv_doms = find_first_script_dom(*tls_server_domains);
	job->script_cli_doms = find_first_script_dom(*tls_client_domains);

	/* load new domains from db */
	if (load_info(&job->srv_doms, &job->cli_doms,
					job->script_srv_doms, job->script_cli_doms) < 0) {
		shm_free(job);
		return -1;
	}

	tcp_main_proc = tcp_get_main_proc_no();
	if (is_tcp_main || tcp_main_proc < 0) {
		rc = reload_apply(job);
		shm_free(job);
		return rc;
	}

	/* the SSL contexts are owned by TCP main: build (and free) them there */
	if (ipc_send_rpc(tcp_main_proc, tls_reload_rpc, job) < 0) {
		LM_ERR("failed to send TLS reload request to TCP main\n");
		tls_free_db_domains(job->srv_doms);
		tls_free_db_domains(job->cli_doms);
		shm_free(job);
		return -1;
	}

	if (ipc_recv_sync_reply(&reply) < 0 || reply != job) {
		/* do not touch the job, TCP main may still be using it */
		LM_ERR("failed to receive TLS reload reply from TCP main\n");
		return -1;
	}

	rc = job->rc;
	shm_free(job);
	return rc;
}

/* reloads data from the db */
static mi_response_t *tls_reload(const mi_params_t *params,
								struct mi_handler *async_hdl)
{
	LM_INFO("reload data MI command received!\n");

	if (!tls_db_url.s)
		return init_mi_error(500, MI_SSTR("DB url not set"));

	if (reload_data() < 0) {
		LM_ERR("failed to load tls data\n");
		return init_mi_error(500, MI_SSTR("Failed to reload"));
	}

	return init_mi_result_ok();
}

static int load_tls_library(void)
{
	int wolfssl_loaded, openssl_loaded;

	tls_library = TLS_LIB_NONE;

	openssl_loaded = module_loaded("tls_openssl");
	wolfssl_loaded = module_loaded("tls_wolfssl");

	tls_library_param.len = strlen(tls_library_param.s);

	if (!str_strcmp(&tls_library_param, _str(TLS_LIB_AUTO_STR))) {
		if (openssl_loaded)
			tls_library = TLS_LIB_OPENSSL;

		if (wolfssl_loaded) {
			if (openssl_loaded) {
				LM_ERR("Multiple TLS library modules loaded\n");
				return -1;
			}

			tls_library = TLS_LIB_WOLFSSL;
		}

		if (tls_library == TLS_LIB_NONE) {
			LM_ERR("No TLS library module loaded\n");
			return -1;
		}
	} else if (!str_strcmp(&tls_library_param, _str(TLS_LIB_NONE_STR))) {
		LM_INFO("No TLS library configured\n");
	} else if (!str_strcmp(&tls_library_param, _str(TLS_LIB_OPENSSL_STR))) {
		if (!openssl_loaded) {
			LM_ERR("Configured to use openssl library but 'tls_openssl' "
				"module not loaded!\n");
			return -1;
		}

		tls_library = TLS_LIB_OPENSSL;
	} else if (!str_strcmp(&tls_library_param, _str(TLS_LIB_WOLFSSL_STR))) {
		if (!wolfssl_loaded) {
			LM_ERR("Configured to use wolfSSL library but 'tls_wolfssl' "
				"module not loaded!\n");
			return -1;
		}

		tls_library = TLS_LIB_WOLFSSL;
	} else {
		LM_ERR("Bad value for tls_library module parameter\n");
		return -1;
	}

	if (tls_library == TLS_LIB_OPENSSL) {
		if (load_tls_openssl_api(&openssl_api)) {
			LM_DBG("Failed to load openssl API\n");
			return -1;
		}

		if (openssl_api.reg_tls_sni_cb(tls_sni_cb) < 0) {
			LM_ERR("failed to register OpenSSL SNI callback\n");
			return -1;
		}
	} else if (tls_library == TLS_LIB_WOLFSSL) {
		if (load_tls_wolfssl_api(&wolfssl_api)) {
			LM_DBG("Failed to load wolfSSL API\n");
			return -1;
		}

		wolfssl_api.reg_tls_sni_cb(tls_sni_cb);
	}

	return 0;
}

static int mod_init(void) {
	str s;
	int i;
	str tls_db_param = str_init(DB_TLS_DOMAIN_PARAM_EQ);
	struct tls_domain *tls_client_domains_tmp = NULL;
	struct tls_domain *tls_server_domains_tmp = NULL;
	struct tls_domain *dom;

	LM_INFO("initializing TLS management\n");

	if (load_tls_library() < 0)
		return -1;

	for (i = 0; tls_stats_desc[i].name; i++) {
		if (register_stat2("tls_mgm", (char *)tls_stats_desc[i].name,
				(stat_var **)(void *)get_tls_stat, STAT_IS_FUNC,
				(void *)(long)tls_stats_desc[i].filter, 0) != 0) {
			LM_ERR("failed to register TLS statistic %s\n",
				tls_stats_desc[i].name);
			return -1;
		}
	}

	if (tls_db_url.s) {

		/* create & init lock */
		if ((dom_lock = lock_init_rw()) == NULL) {
			LM_CRIT("failed to init lock\n");
			return -1;
		}

		init_db_url(tls_db_url, 0 /*cannot be null*/);

		if (str_strstr(&tls_db_url, &tls_db_param)) {
			/* this would cause a circular dependency between the DB module and tls_mgm */
			LM_CRIT("Cannot use a TLS connection to DB for the tls_mgm module itself\n");
			return -1;
		}

		tls_db_table.len = strlen(tls_db_table.s);

		if (tls_db_table.len == 0) {
			LM_ERR("db table not specified\n");
			return -1;
		}

		id_col.len = strlen(id_col.s);
		domain_col.len = strlen(domain_col.s);
		match_address_col.len = strlen(match_address_col.s);
		match_domain_col.len = strlen(match_domain_col.s);
		type_col.len = strlen(type_col.s);
		method_col.len = strlen(method_col.s);
		verify_cert_col.len = strlen(verify_cert_col.s);
		require_cert_col.len = strlen(require_cert_col.s);
		certificate_col.len = strlen(certificate_col.s);
		pk_col.len = strlen(pk_col.s);
		crl_check_col.len = strlen(crl_check_col.s);
		calist_col.len = strlen(calist_col.s);
		cadir_col.len = strlen(cadir_col.s);
		cplist_col.len = strlen(cplist_col.s);
		dhparams_col.len = strlen(dhparams_col.s);
		eccurve_col.len = strlen(eccurve_col.s);

		if (db_bind_mod(&tls_db_url, &dr_dbf)) {
			LM_CRIT("cannot bind to database module! "
				"Did you forget to load a database module ?\n");
			return -1;
		}
		/* init DB connection */
		if ((db_hdl = dr_dbf.init(&tls_db_url)) == 0) {
			LM_CRIT("cannot initialize database connection\n");
			return -1;
		}

		if (dr_dbf.use_table(db_hdl, &tls_db_table) < 0) {
			LM_ERR("cannot select table \"%.*s\"\n",
				tls_db_table.len, tls_db_table.s);
			return -1;
		}
	}

	if (tls_server_domains == NULL) {
		tls_server_domains = shm_malloc(sizeof *tls_server_domains);
		if (!tls_server_domains) {
			LM_ERR("No more shm mem\n");
			return -1;
		}
		*tls_server_domains = NULL;
	}

	if (tls_client_domains == NULL) {
		tls_client_domains = shm_malloc(sizeof *tls_client_domains);
		if (!tls_client_domains) {
			LM_ERR("No more shm mem\n");
			return -1;
		}
		*tls_client_domains = NULL;
	}

	server_dom_matching = map_create(AVLMAP_SHARED);
	if (!server_dom_matching) {
		LM_ERR("No more shm memory!\n");
		return -1;
	}
	client_dom_matching = map_create(AVLMAP_SHARED);
	if (!client_dom_matching) {
		LM_ERR("No more shm memory!\n");
		return -1;
	}

	if (tls_domain_avp) {
		s.s = tls_domain_avp;
		s.len = strlen(s.s);
		if (parse_avp_spec( &s, &tls_client_domain_avp)) {
			LM_ERR("cannot parse client_tls_domain_avp\n");
			return -1;
		}
	}

	if (sip_domain_avp) {
		s.s = sip_domain_avp;
		s.len = strlen(s.s);
		if (parse_avp_spec(&s, &sip_client_domain_avp)) {
			LM_ERR("cannot parse client_sip_domain_avp\n");
			return -1;
		}
	}

	if (tls_db_url.s) {
		if (load_info(&tls_server_domains_tmp, &tls_client_domains_tmp,
						*tls_server_domains, *tls_client_domains))
			return -1;

		dr_dbf.close(db_hdl);
		db_hdl = NULL;

		/* link the DB domains with the existing script domains */

		if (*tls_server_domains && tls_server_domains_tmp) {
			for (dom = tls_server_domains_tmp; dom; dom = dom->next)
				if (!dom->next)
					break;
			dom->next = *tls_server_domains;
		}
		if (tls_server_domains_tmp)
			*tls_server_domains = tls_server_domains_tmp;

		if (*tls_client_domains && tls_client_domains_tmp) {
			for (dom = tls_client_domains_tmp; dom; dom = dom->next)
				if (!dom->next)
					break;
			dom->next = *tls_client_domains;
		}
		if (tls_client_domains_tmp)
			*tls_client_domains = tls_client_domains_tmp;
	}

	for (dom = *tls_server_domains; dom; dom = dom->next) {
		if (tls_apply_dom_defaults(dom, NULL, NULL, 1) < 0)
			return -1;
		/* for script defined domains, if match_address/domain parameters
		 * are not defined, match any value */
		s.s = NULL;
		if (!dom->match_domains && parse_match_domains(dom, &s) < 0) {
			LM_ERR("Failed to parse domain matching filters for domain [%.*s]\n",
				dom->name.len, dom->name.s);
			return -1;
		}
		if (!dom->match_addresses && parse_match_addresses(dom, &s) < 0) {
			LM_ERR("Failed to parse address matching filters for domain [%.*s]\n",
				dom->name.len, dom->name.s);
			return -1;
		}

		if (update_matching_map(dom) < 0) {
			LM_ERR("Unable to update domain matching map\n");
			return -1;
		}
	}

	for (dom = *tls_client_domains; dom; dom = dom->next) {
		if (tls_apply_dom_defaults(dom, NULL, NULL, 1) < 0)
			return -1;
		/* for script defined domains, if match_address/domain parameters
		 * are not defined, match any value */
		s.s = NULL;
		if (!dom->match_domains && parse_match_domains(dom, &s) < 0) {
			LM_ERR("Failed to parse domain matching filters for domain [%.*s]\n",
				dom->name.len, dom->name.s);
			return -1;
		}
		if (!dom->match_addresses && parse_match_addresses(dom, &s) < 0) {
			LM_ERR("Failed to parse address matching filters for domain [%.*s]\n",
				dom->name.len, dom->name.s);
			return -1;
		}

		if (update_matching_map(dom) < 0) {
			LM_ERR("Unable to update domain matching map\n");
			return -1;
		}
	}

	/* sort arrays of domain filters in order to be able to select the
	 * most specific domain first in case of definitions with wildcard patterns */
	if (*tls_server_domains)
		sort_map_dom_arrays(server_dom_matching);
	if (*tls_client_domains)
		sort_map_dom_arrays(client_dom_matching);

	/*
	 * Initialize handshake tracking only after all configuration, DB and
	 * domain setup has succeeded.  This avoids leaking the tracker lock/SHM
	 * through any of the many earlier mod_init() failure paths.
	 */
	if (tls_hs_tracker_init() < 0)
		return -1;

	return 0;
}

static int child_init(int rank)
{
	if (rank == PROC_TCP_MAIN) {
		/* initialize tls virtual domains */
		if (init_tls_domains(tls_server_domains) < 0)
			return -1;
		if (init_tls_domains(tls_client_domains) < 0)
			return -1;
	}

	if (!tls_db_url.s || !(rank >= 1 || rank == PROC_MODULE))
		return 0;

	/* init DB connection */
	if (!(db_hdl = dr_dbf.init(&tls_db_url))) {
		LM_CRIT("failed to initialize database connection\n");
		return -1;
	}

	return 0;
}

static void mod_destroy(void)
{
	struct tls_domain *d, *d_tmp;

	tls_hs_tracker_destroy();

	if (dom_lock)
		lock_destroy_rw(dom_lock);

	d = *tls_server_domains;
	while (d) {
		d_tmp = d;
		d = d->next;
		/* we cannot free .ctx in attendant */
		d_tmp->ctx = NULL;
		tls_free_domain(d_tmp);
	}
	d = *tls_client_domains;
	while (d) {
		d_tmp = d;
		d = d->next;
		/* we cannot free .ctx in attendant */
		d_tmp->ctx = NULL;
		tls_free_domain(d_tmp);
	}

	shm_free(tls_server_domains);
	shm_free(tls_client_domains);

	map_destroy(server_dom_matching, map_free_node);
	map_destroy(client_dom_matching, map_free_node);
}

static int list_domain(mi_item_t *domains_arr, struct tls_domain *d)
{
	mi_item_t *domain_item, *addrf_arr, *domf_arr;
	str_list *filt;
	char *method;

	while (d) {
		domain_item = add_mi_object(domains_arr, NULL, 0);
		if (!domain_item)
			goto error;

		if (add_mi_string(domain_item, MI_SSTR("name"),
			d->name.s, d->name.len) < 0)
			goto error;

		if (d->flags & DOM_FLAG_SRV) {
			if (add_mi_string(domain_item, MI_SSTR("type"),
				MI_SSTR("TLS_DOMAIN_SRV")) < 0)
				goto error;
		} else
			if (add_mi_string(domain_item, MI_SSTR("type"),
				MI_SSTR("TLS_DOMAIN_CLI")) < 0)
				goto error;

		addrf_arr = add_mi_array(domain_item, MI_SSTR("IP ADDRESS FILTERS"));
		if (!addrf_arr)
			goto error;

		for (filt = d->match_addresses; filt; filt = filt->next)
			if (add_mi_string(addrf_arr, 0, 0, filt->s.s, filt->s.len) < 0)
				goto error;

		domf_arr = add_mi_array(domain_item, MI_SSTR("SIP DOMAIN FILTERS"));
		if (!domf_arr)
			goto error;

		for (filt = d->match_domains; filt; filt = filt->next)
			if (add_mi_string(domf_arr, 0, 0, filt->s.s, filt->s.len) < 0)
				goto error;

		if (d->method == d->method_max) {
			method = get_ssl_method_name(d->method);
			if (add_mi_string(domain_item, MI_SSTR("METHOD"),
					method, strlen(method)) < 0)
						goto error;
		} else {
			if (add_mi_string_fmt(domain_item, MI_SSTR("METHOD"),
					"%s-%s", get_ssl_method_name(d->method), get_ssl_method_name(d->method_max)) < 0)
						goto error;
		}

		if (add_mi_bool(domain_item, MI_SSTR("VERIFY_CERT"), d->verify_cert) < 0)
			goto error;

		if (add_mi_bool(domain_item, MI_SSTR("REQ_CLI_CERT"), d->require_client_cert) < 0)
			goto error;

		if (add_mi_bool(domain_item, MI_SSTR("CRL_CHECKALL"), d->crl_check_all) < 0)
			goto error;

		if (!(d->flags & DOM_FLAG_DB))
			if (add_mi_string(domain_item, MI_SSTR("CERT_FILE"),
				d->cert.s, d->cert.len) < 0)
				goto error;

		if (add_mi_string(domain_item, MI_SSTR("CRL_DIR"),
			d->crl_directory, len(d->crl_directory)) < 0)
			goto error;

		if (!(d->flags & DOM_FLAG_DB))
			if (add_mi_string(domain_item, MI_SSTR("CA_FILE"),
				d->ca.s, d->ca.len) < 0)
				goto error;

		if (add_mi_string(domain_item, MI_SSTR("CA_DIR"),
			d->ca_directory, len(d->ca_directory)) < 0)
			goto error;

		if (!(d->flags & DOM_FLAG_DB))
			if (add_mi_string(domain_item, MI_SSTR("PKEY_FILE"),
				d->pkey.s, d->pkey.len) < 0)
				goto error;

		if (add_mi_string(domain_item, MI_SSTR("CIPHER_LIST"),
			d->ciphers_list, len(d->ciphers_list)) < 0)
			goto error;

		if (!(d->flags & DOM_FLAG_DB))
			if (add_mi_string(domain_item, MI_SSTR("DH_PARAMS_FILE"),
				d->dh_param.s, d->dh_param.len) < 0)
				goto error;

		if (add_mi_string(domain_item, MI_SSTR("EC_CURVE"),
			d->tls_ec_curve, len(d->tls_ec_curve)) < 0)
			goto error;

		d = d->next;
	}

	return 0;

error:
	LM_ERR("Failed to add mi item\n");
	return -1;
}

/* lists all domains */
static mi_response_t *tls_list(const mi_params_t *params,
								struct mi_handler *async_hdl)
{
	mi_response_t *resp;
	mi_item_t *resp_obj, *domains_arr;

	resp = init_mi_result_object(&resp_obj);
	if (!resp)
		return 0;

	if (dom_lock)
		lock_start_read(dom_lock);

	domains_arr = add_mi_array(resp_obj, MI_SSTR("Domains"));
	if (!domains_arr)
		goto error;

	if (list_domain(domains_arr, *tls_client_domains) < 0)
		goto error;

	if (list_domain(domains_arr, *tls_server_domains) < 0)
		goto error;

	if (dom_lock)
		lock_stop_read(dom_lock);

	return resp;

error:
	if (dom_lock)
		lock_stop_read(dom_lock);
	free_mi_response(resp);
	return NULL;
}

int tls_conn_init(struct tcp_connection *c, struct tls_domain *tls_dom)
{
	int ret;

	c->proto_extra_id = tls_dom;

	if (tls_library == TLS_LIB_OPENSSL)
		ret = openssl_api.tls_conn_init(c, tls_dom);
	else if (tls_library == TLS_LIB_WOLFSSL)
		ret = wolfssl_api.tls_conn_init(c, tls_dom);
	else {
		LM_CRIT("No TLS library module loaded\n");
		ret = -1;
	}
	if (ret < 0)
		c->proto_extra_id = NULL;
	else
		tls_hs_start(c);

	return ret;
}

void tls_conn_clean(struct tcp_connection* c, struct tls_domain **tls_dom)
{
	/* If the connection disappears while its TLS state machine is still
	 * active, account it as an aborted handshake exactly once.  A completed
	 * handshake whose outcome was not observed yet must not leak its
	 * tracker entry nor the in-progress gauge either. */
	if (tls_hs_active(c))
		tls_hs_finish(c, 0, 1);
	else
		tls_hs_finish(c, 1, 0);
	if (tls_library == TLS_LIB_OPENSSL)
		openssl_api.tls_conn_clean(c, tls_dom);
	else if (tls_library == TLS_LIB_WOLFSSL)
		wolfssl_api.tls_conn_clean(c, tls_dom);
	else
		LM_CRIT("No TLS library module loaded\n");

	c->proto_extra_id = NULL;
}

int tls_update_fd(struct tcp_connection* c, int fd)
{
	if (tls_library == TLS_LIB_OPENSSL)
		return openssl_api.tls_update_fd(c, fd);
	else if (tls_library == TLS_LIB_WOLFSSL)
		return wolfssl_api.tls_update_fd(c, fd);
	else {
		LM_CRIT("No TLS library module loaded\n");
		return -1;
	}
}

int tls_async_connect(struct tcp_connection *con, int fd,
    int timeout, trace_dest t_dst)
{
	int ret, hs_active = tls_hs_active(con);

	if (tls_library == TLS_LIB_OPENSSL)
		ret = openssl_api.tls_async_connect(con, fd, timeout, t_dst);
	else if (tls_library == TLS_LIB_WOLFSSL)
		ret = wolfssl_api.tls_async_connect(con, fd, timeout, t_dst);
	else {
		LM_CRIT("No TLS library module loaded\n");
		ret = -1;
	}

	tls_hs_observe_result(con, hs_active, ret);
	return ret;
}

int tls_write(struct tcp_connection *c, int fd, const void *buf,
    size_t len, short *poll_events)
{
	if (tls_library == TLS_LIB_OPENSSL)
		return openssl_api.tls_write(c, fd, buf, len, poll_events);
	else if (tls_library == TLS_LIB_WOLFSSL)
		return wolfssl_api.tls_write(c, fd, buf, len, poll_events);
	else {
		LM_CRIT("No TLS library module loaded\n");
		return -1;
	}
}

int tls_blocking_write(struct tcp_connection *c, int fd,
    const char *buf, size_t len, int handshake_timeout, int send_timeout,
    trace_dest t_dst)
{
	int ret, hs_active = tls_hs_active(c);

	if (tls_library == TLS_LIB_OPENSSL)
		ret = openssl_api.tls_blocking_write(c, fd, buf, len,
			handshake_timeout, send_timeout, t_dst);
	else if (tls_library == TLS_LIB_WOLFSSL)
		ret = wolfssl_api.tls_blocking_write(c, fd, buf, len,
			handshake_timeout, send_timeout, t_dst);
	else {
		LM_CRIT("No TLS library module loaded\n");
		ret = -1;
	}

	tls_hs_observe_result(c, hs_active, ret);
	return ret;
}

int tls_fix_read_conn(struct tcp_connection *c, int fd,
    int async_timeout, trace_dest t_dst, int lock)
{
	int ret, hs_active = tls_hs_active(c);

	if (tls_library == TLS_LIB_OPENSSL)
		ret = openssl_api.tls_fix_read_conn(c, fd, async_timeout, t_dst, lock);
	else if (tls_library == TLS_LIB_WOLFSSL)
		ret = wolfssl_api.tls_fix_read_conn(c, fd, async_timeout, t_dst, lock);
	else {
		LM_CRIT("No TLS library module loaded\n");
		ret = -1;
	}

	tls_hs_observe_result(c, hs_active, ret);
	return ret;
}

int tls_read(struct tcp_connection * c,struct tcp_req *r)
{
	if (tls_library == TLS_LIB_OPENSSL)
		return openssl_api.tls_read(c, r);
	else if (tls_library == TLS_LIB_WOLFSSL)
		return wolfssl_api.tls_read(c, r);
	else {
		LM_CRIT("No TLS library module loaded\n");
		return -1;
	}
}

int tls_conn_extra_match(struct tcp_connection *c, void *id)
{
	if (c->flags & F_CONN_ACCEPTED)
		return 1;

	if (c->proto_extra_id)
		return c->proto_extra_id == id;

	if (tls_library == TLS_LIB_OPENSSL)
		return openssl_api.tls_conn_extra_match(c, id);
	else if (tls_library == TLS_LIB_WOLFSSL)
		return wolfssl_api.tls_conn_extra_match(c, id);
	else {
		LM_CRIT("No TLS library module loaded\n");
		return -1;
	}
}

int tls_tko_export(struct tcp_connection *c, int what, struct tcp_tko_proto *p)
{
	/* handshake still in progress */
	if (tls_hs_active(c))
		return 0;

	if (tls_library == TLS_LIB_WOLFSSL && wolfssl_api.tls_tko_export)
		return wolfssl_api.tls_tko_export(c, what, p);

	LM_DBG("TLS library without support for connection takeover\n");
	return -1;
}

int tls_tko_import(struct tcp_connection *c, const struct tcp_tko_proto *p)
{
	if (tls_library != TLS_LIB_WOLFSSL || !wolfssl_api.tls_tko_import) {
		LM_ERR("TLS library without support for connection takeover\n");
		return -1;
	}
	return wolfssl_api.tls_tko_import(c, p);
}

int get_tls_library_used(void)
{
	return tls_library;
}

static int load_tls_mgm(struct tls_mgm_binds *binds)
{
	binds->find_server_domain = tls_find_server_domain;
	binds->find_client_domain = tls_find_client_domain;
	binds->find_client_domain_name = tls_find_client_domain_name;
	binds->release_domain = tls_release_domain;

	binds->tls_conn_init = tls_conn_init;
	binds->tls_conn_clean = tls_conn_clean;
	binds->tls_update_fd = tls_update_fd;
	binds->tls_async_connect = tls_async_connect;
	binds->tls_write = tls_write;
	binds->tls_blocking_write = tls_blocking_write;
	binds->tls_fix_read_conn = tls_fix_read_conn;
	binds->tls_read = tls_read;
	binds->tls_conn_extra_match = tls_conn_extra_match;
	binds->tls_tko_export = tls_tko_export;
	binds->tls_tko_import = tls_tko_import;

	binds->get_tls_library_used = get_tls_library_used;

	return 1;
}
