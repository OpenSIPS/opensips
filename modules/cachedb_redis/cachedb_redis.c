/*
 * Copyright (C) 2011 OpenSIPS Solutions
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
 *
 * history:
 * ---------
 *  2011-09-xx  created (vlad-paiu)
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/ipc.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>

#include "../../sr_module.h"
#include "../../dprint.h"
#include "../../error.h"
#include "../../pt.h"
#include "../../cachedb/cachedb.h"

#include "cachedb_redis_dbase.h"
#include "cachedb_redis_mi.h"
#include "../../statistics.h"

static int mod_init(void);
static int child_init(int);
static void destroy(void);

int lazy_connect = 0;

str cache_mod_name = str_init("redis");
struct cachedb_url *redis_script_urls = NULL;
#ifdef HAVE_REDIS_SSL
struct openssl_binds openssl_api;
#endif

int set_connection(unsigned int type, void *val)
{
	return cachedb_store_url(&redis_script_urls,(char *)val);
}

static const param_export_t params[]={
	{ "connect_timeout",             INT_PARAM,                &redis_connnection_tout},
	{ "query_timeout",               INT_PARAM,                &redis_query_tout      },
	{ "sentinel_timeout",            INT_PARAM,                &redis_sentinel_tout   },
	{ "shutdown_on_error",           INT_PARAM,                &shutdown_on_error     },
	{ "lazy_connect",                INT_PARAM,                &lazy_connect          },
	{ "cachedb_url",                 STR_PARAM|USE_FUNC_PARAM, (void *)&set_connection},
	{ "use_tls",                     INT_PARAM,                &use_tls},
	{ "ftsearch_index_name",         STR_PARAM,                &fts_index_name.s},
	{ "ftsearch_json_prefix",        STR_PARAM,                &fts_json_prefix.s},
	{ "ftsearch_max_results",        INT_PARAM,                &fts_max_results},
	{ "ftsearch_json_mset_expire",   INT_PARAM,                &fts_json_mset_expire},
	{ "redis_keepalive",             INT_PARAM,                &redis_keepalive},
	{0,0,0}
};

static module_dependency_t *get_deps_use_tls(const param_export_t *param)
{
	if (*(int *)param->param_pointer == 0)
		return NULL;

	return alloc_module_dep(MOD_TYPE_DEFAULT, "tls_mgm", DEP_ABORT);
}

static module_dependency_t *get_deps_use_tls_openssl(const param_export_t *param)
{
	if (*(int *)param->param_pointer == 0)
		return NULL;

	return alloc_module_dep(MOD_TYPE_DEFAULT, "tls_openssl", DEP_ABORT);
}

static const dep_export_t deps = {
	{
		{ MOD_TYPE_NULL, NULL, 0 },
	},
	{
		{ "use_tls", get_deps_use_tls },
		{ "use_tls", get_deps_use_tls_openssl },
		{ NULL, NULL },
	},
};

static const stat_export_t mod_stats[] = {
	{"redis_queries",            0, &redis_stat_queries          },
	{"redis_queries_failed",     0, &redis_stat_queries_failed   },
	{"redis_moved",              0, &redis_stat_moved            },
	{"redis_topology_refreshes", 0, &redis_stat_topology_refreshes},
	{0, 0, 0}
};

static const mi_export_t mi_cmds[] = {
	{ MI_REDIS_CLUSTER_INFO, 0, MI_NAMED_PARAMS_ONLY, 0, {
		{mi_redis_cluster_info, {0}},
		{mi_redis_cluster_info_1, {"group", 0}},
		{EMPTY_MI_RECIPE}}, {0}
	},
	{ MI_REDIS_CLUSTER_REFRESH, 0, MI_NAMED_PARAMS_ONLY, 0, {
		{mi_redis_cluster_refresh, {0}},
		{mi_redis_cluster_refresh_1, {"group", 0}},
		{EMPTY_MI_RECIPE}}, {0}
	},
	{ MI_REDIS_PING_NODES, 0, MI_NAMED_PARAMS_ONLY, 0, {
		{mi_redis_ping_nodes, {0}},
		{mi_redis_ping_nodes_1, {"group", 0}},
		{EMPTY_MI_RECIPE}}, {0}
	},
	{EMPTY_MI_EXPORT}
};

/** module exports */
struct module_exports exports= {
	"cachedb_redis",					/* module name */
	MOD_TYPE_CACHEDB,/* class of this module */
	MODULE_VERSION,
	DEFAULT_DLFLAGS,			/* dlopen flags */
	0,							/* load function */
	&deps,                      /* OpenSIPS module dependencies */
	0,						/* exported functions */
	0,						/* exported async functions */
	params,						/* exported parameters */
	mod_stats,					/* exported statistics */
	mi_cmds,					/* exported MI functions */
	0,							/* exported pseudo-variables */
	0,							/* exported transformations */
	0,							/* extra processes */
	0,							/* module pre-initialization function */
	mod_init,					/* module initialization function */
	(response_function) 0,      /* response handling function */
	(destroy_function)destroy,	/* destroy function */
	child_init,			        /* per-child init function */
	0                           /* reload confirm function */
};


/**
 * init module function
 */
static int mod_init(void)
{
	cachedb_engine cde;

	LM_NOTICE("initializing module cachedb_redis ...\n");

	/* quick validations */
	if (redis_connnection_tout < 0 || redis_query_tout < 0 ||
			redis_sentinel_tout < 0) {
		LM_ERR("Redis timeouts must be greater than or equal to zero\n");
		return -1;
	}

	if (fts_max_results > 10000) {
		LM_INFO("lowering 'fts_max_results' to 10000 (max value allowed)\n");
		fts_max_results = 10000;
	}

	fts_index_name.len = strlen(fts_index_name.s);
	fts_json_prefix.len = strlen(fts_json_prefix.s);

	memset(&cde,0,sizeof(cachedb_engine));

	cde.name = cache_mod_name;

	cde.cdb_func.init = redis_init;
	cde.cdb_func.destroy = redis_destroy;
	cde.cdb_func.get = redis_get;
	cde.cdb_func.get_counter = redis_get_counter;
	cde.cdb_func.set = redis_set;
	cde.cdb_func.remove = redis_remove;
	cde.cdb_func._remove = _redis_remove;
	cde.cdb_func.add = redis_add;
	cde.cdb_func.sub = redis_sub;
	cde.cdb_func.query = redis_query;
	cde.cdb_func.update = redis_update;
	cde.cdb_func.raw_query = redis_raw_query;
	cde.cdb_func.map_get = redis_map_get;
	cde.cdb_func.map_set = redis_map_set;
	cde.cdb_func.map_remove = redis_map_remove;

	cde.cdb_func.capability = 0;

	if (register_cachedb(&cde) < 0) {
		LM_ERR("failed to initialize cachedb_redis\n");
		return -1;
	}

	/* check if we have TLS support, as it is not built by defult in libhiredis */
#ifndef HAVE_REDIS_SSL
	if (use_tls) {
		LM_NOTICE("Unable to use TLS connections as libhiredis was not "
			"compiled with TLS support!\n");
		use_tls = 0;
	}
#endif
#ifdef HAVE_REDIS_SSL
	if (use_tls && load_tls_openssl_api(&openssl_api) != 0) {
		LM_ERR("failed to load tls_openssl API!\n");
		return -1;
	}
#endif
	if (use_tls && load_tls_mgm_api(&tls_api) != 0) {
		LM_ERR("failed to load tls_mgm API!\n");
		return -1;
	}

	/* check if openssl is the configured library in order to have properly
	 * initialised SSL_CTXes */
	if (use_tls && tls_api.get_tls_library_used() != TLS_LIB_OPENSSL) {
		LM_ERR("tls_mgm has to use the openssl library\n");
		return -1;
	}

	return 0;
}

static int child_init(int rank)
{
	struct cachedb_url *it;
	cachedb_con *con;

	for (it = redis_script_urls;it;it=it->next) {
		LM_DBG("iterating through conns - [%s]\n", db_url_escape(&it->url));
		con = redis_init(&it->url);
		if (con == NULL) {
			LM_ERR("failed to open connection\n");
			return -1;
		}
		if (cachedb_put_connection(&cache_mod_name,con) < 0) {
			LM_ERR("failed to insert connection\n");
			return -1;
		}
	}

	cachedb_free_url(redis_script_urls);
	return 0;
}

/*
 * destroy function
 */
static void destroy(void)
{
	LM_NOTICE("destroy module cachedb_redis ...\n");
	cachedb_end_connections(&cache_mod_name);
	return;
}
