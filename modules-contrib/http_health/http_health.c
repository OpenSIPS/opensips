/*
 * HTTP health and readiness probes for OpenSIPS
 *
 * Copyright (C) 2026 OpenSIPS Project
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301  USA
 */

#include <string.h>

#include "../../sr_module.h"
#include "../../status_report.h"
#include "../../modules/httpd/httpd_load.h"

static int mod_init(void);
static str health_root = str_init("healthz");
static str ready_root = str_init("readyz");
static str readiness_group = str_init("");

static const param_export_t params[] = {
	{"readiness_group", STR_PARAM, &readiness_group.s},
	{0, 0, 0}
};

static const dep_export_t deps = {
	{
		{MOD_TYPE_DEFAULT, "httpd", DEP_ABORT},
		{MOD_TYPE_NULL, NULL, 0},
	},
	{
		{NULL, NULL},
	},
};

struct module_exports exports = {
	"http_health",
	MOD_TYPE_DEFAULT,
	MODULE_VERSION,
	DEFAULT_DLFLAGS,
	0,                          /* load function */
	&deps,
	NULL,                       /* exported functions */
	NULL,                       /* exported async functions */
	params,
	NULL,                       /* exported statistics */
	NULL,                       /* exported MI functions */
	NULL,                       /* exported PV */
	NULL,                       /* exported transformations */
	0,                          /* extra processes */
	NULL,                       /* pre-initialization */
	mod_init,
	NULL,                       /* response handling */
	NULL,                       /* destroy */
	NULL,                       /* per-child initialization */
	NULL                        /* reload confirmation */
};

static int probe_response(const char *url, const char *method, str *page,
		int readiness)
{
	void *group;

	if (*url != '\0') {
		*page = str_init("not found\n");
		return 404;
	}
	if (strcmp(method, "GET") != 0) {
		*page = str_init("method not allowed\n");
		return 405;
	}

	if (readiness) {
		if (sr_get_core_status() != STATE_RUNNING)
			goto not_ready;

		if (readiness_group.len) {
			group = sr_get_group_by_name(readiness_group.s,
				readiness_group.len);
			if (!group || w_sr_check_status(NULL, group, NULL) <= 0)
				goto not_ready;
		}
		*page = str_init("ready\n");
	} else {
		*page = str_init("ok\n");
	}
	return 200;

not_ready:
	*page = str_init("not ready\n");
	return 503;
}

static int health_response(void *cls, void *connection,
		const char *url, const char *method, const char *version,
		const char *upload_data, size_t upload_data_size, void **con_cls,
		str *buffer, str *page, union sockaddr_union *cl_socket)
{
	return probe_response(url, method, page, 0);
}

static int ready_response(void *cls, void *connection,
		const char *url, const char *method, const char *version,
		const char *upload_data, size_t upload_data_size, void **con_cls,
		str *buffer, str *page, union sockaddr_union *cl_socket)
{
	return probe_response(url, method, page, 1);
}

static ssize_t flush_response(void *cls, uint64_t pos, char *buf, size_t max)
{
	return -1;
}

static int mod_init(void)
{
	httpd_api_t httpd;

	readiness_group.len = strlen(readiness_group.s);
	if (load_httpd_api(&httpd) < 0) {
		LM_ERR("cannot load httpd API\n");
		return -1;
	}

	if (httpd.register_httpdcb(exports.name, &health_root,
			health_response, flush_response, HTTPD_TEXT_PLAIN_TYPE, NULL) < 0
		|| httpd.register_httpdcb(exports.name, &ready_root,
			ready_response, flush_response, HTTPD_TEXT_PLAIN_TYPE, NULL) < 0) {
		LM_ERR("cannot register HTTP probes\n");
		return -1;
	}
	return 0;
}
