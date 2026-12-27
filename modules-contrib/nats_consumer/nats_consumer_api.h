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
 */

/*
 * The API other modules bind to send a request with the asynchronous
 * nats_request() machinery (cachedb_nats' async nats_kv_get()).
 *
 *   nats_consumer_api_t nc;
 *   load_nats_consumer_f load = (load_nats_consumer_f)
 *       find_export("load_nats_consumer", 0);
 *   if (load && load(&nc) == 0) ...
 */

#ifndef NATS_CONSUMER_API_H
#define NATS_CONSUMER_API_H

#include "../../str.h"
#include "../../async.h"
#include "../../parser/msg_parser.h"

typedef struct nats_consumer_api {
	/* async(nats_request(subject, payload, timeout_ms)): the same return
	 * codes, async_status and ctx->resume_f as the script function */
	int (*request_async)(struct sip_msg *msg, async_ctx *ctx,
		str *subject, str *payload, int *timeout_ms);
	/* after a resume that returned 1, the reply: its payload, and a
	 * header by name (1 found, 0 not).  Valid until the next request. */
	int (*reply_data)(str *data);
	int (*reply_hdr)(const str *name, str *value);
} nats_consumer_api_t;

typedef int (*load_nats_consumer_f)(nats_consumer_api_t *api);

#endif /* NATS_CONSUMER_API_H */
