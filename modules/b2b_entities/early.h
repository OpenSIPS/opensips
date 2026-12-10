/*
 * back-to-back entities module: early client entities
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301  USA
 */

#ifndef _B2BE_EARLY_H_
#define _B2BE_EARLY_H_

#include "dlg.h"

/* keep, in @dlg, the CANCEL of the INVITE sent in transaction @t and its
 * destination (shm); returns 0 on success */
int b2b_early_store(b2b_dlg_t *dlg, struct cell *t);

/* store a CANCEL and a destination received from another cluster node */
int b2b_early_set(b2b_dlg_t *dlg, int etype, const str *cancel,
		const str *dst);

void b2b_early_free(b2b_dlg_t *dlg);

/* send the ACK of a final non-2xx reply to the INVITE the stored CANCEL was
 * built from: same request line, top Via, Call-ID, From and Route, the To of
 * the reply */
int b2b_early_send_ack(b2b_dlg_t *dlg, struct sip_msg *rpl);

/* a message to send once the bucket lock is released: built with
 * b2b_early_prepare_*() under the lock, sent and freed by
 * b2b_early_send_pending() */
struct early_pending {
	str buf;
	str dst;
	const struct socket_info *sock;
};

int b2b_early_prepare_cancel(b2b_dlg_t *dlg, struct early_pending *p);
int b2b_early_prepare_ack(b2b_dlg_t *dlg, struct sip_msg *rpl,
		struct early_pending *p);
int b2b_early_send_pending(struct early_pending *p);
void b2b_early_drop_pending(struct early_pending *p);

/* the server side: keep what a reply to the INVITE @req needs (headers with
 * the to-tag @to_tag, the address it came from) */
int b2b_early_store_reply(b2b_dlg_t *dlg, struct sip_msg *req,
		const str *to_tag);

/* send a reply from the stored headers, without a transaction */
int b2b_early_send_reply(b2b_dlg_t *dlg, int code, const str *text,
		const str *body, const str *ehdr);

/* the ACK cache for the 487 that follows a stateless CANCEL */
int b2b_early_init(void);
int b2b_early_remember(b2b_dlg_t *dlg);
int b2b_early_ack_remembered(struct sip_msg *rpl);

#endif
