/*
 * Copyright (C) 2026 OpenSIPS Solutions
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
 * No symbol of cachedb_nats reaches the global scope (GitHub #4501): with
 * RTLD_GLOBAL, its "exports" took the place of the "exports" of every
 * module loaded after it (rtpengine's notification_sock setter wrote
 * cachedb_nats's exports.procs, so its process was never forked).
 * cachedb_nats_fts parses its documents with the core's cJSON, so this
 * module shares no JSON code with it: no symbol, and no bind command.
 */

#include <tap.h>
#include <dlfcn.h>
#include <string.h>

#include "../../../sr_module.h"

#include "cn_ut.h"

static struct sr_module *own_module(void)
{
	struct sr_module *m;

	for (m = modules; m; m = m->next)
		if (m->exports && m->exports->name
				&& !strcmp(m->exports->name, "cachedb_nats"))
			return m;
	return NULL;
}

/* The symbols of cachedb_nats.so that a global scope would hand out. */
static const char *const own_symbols[] = {
	"exports",
	"cdbn_skip_ws",
	"cdbn_parse_json_string",
	"cdbn_skip_json_value",
	"cdbn_safe_json_to_dict",
	"cdbn_fts",
	"cdbn_fts_on",
	"kv_bucket",
	"nats_api",
	NULL
};

static void global_scope(const struct sr_module *m)
{
	const char *const *n;
	void *own, *glob, *main_h;

	ok(!(m->exports->dlflags & RTLD_GLOBAL),
		"global_scope: dlopen flags carry no RTLD_GLOBAL (0x%x)",
		m->exports->dlflags);

	/* The main program's handle searches the global scope only: the
	 * program, its startup libraries and RTLD_GLOBAL objects.
	 * RTLD_DEFAULT cannot be used here: it is a GNU extension, and
	 * glibc searches it from the scope of the caller, which always
	 * holds cachedb_nats.so itself. */
	main_h = dlopen(NULL, RTLD_NOW);
	ok(main_h != NULL, "global_scope: dlopen(NULL) gives the global scope");
	if (!main_h)
		return;

	for (n = own_symbols; *n; n++) {
		own = dlsym(m->handle, *n);
		glob = dlsym(main_h, *n);
		ok(own != NULL && glob != own,
			"global_scope: %s of cachedb_nats.so (%p) is not the "
			"global-scope %s (%p)", *n, own, *n, glob);
	}
	dlclose(main_h);
}

void cn_ut_global_scope(void)
{
	struct sr_module *m = own_module();

	ok(m != NULL && m->handle != NULL,
		"global_scope: cachedb_nats is in the core's module list");
	if (!m || !m->handle)
		return;

	global_scope(m);
	ok(find_export("cdbn_json_bind", 0) == NULL,
		"global_scope: no cdbn_json_bind command (nothing to share)");
}
