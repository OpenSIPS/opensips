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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../dprint.h"
#include "../../mem/shm_mem.h"
#include "../../mem/mem.h"
#include "../../ip_addr.h"
#include "../../forward.h"
#include "../../parser/msg_parser.h"
#include "../../parser/parse_to.h"
#include "../../parser/hf.h"
#include "../../timer.h"
#include "../../locking.h"
#include "../../lock_ops.h"
#include "../../ut.h"
#include "../tm/h_table.h"
#include "early.h"

/* The replicated CANCEL is built from the exact bytes of the INVITE that tm
 * sent: RFC 3261 9.1 asks for the same Request-URI, Call-ID, To, From, the
 * CSeq number, the Route headers and the one Via of the INVITE, branch
 * included. Nothing but that transaction keeps the branch. */
static int build_from_invite(const str *inv, const char *method,
		str *to_hdr_override, str *out)
{
	struct sip_msg msg;
	struct hdr_field *h;
	str uri;
	char *p;
	int via_done = 0, ret = -1, n;
	str cs_num;

	memset(&msg, 0, sizeof msg);
	msg.buf = inv->s;
	msg.len = inv->len;
	if (parse_msg(inv->s, inv->len, &msg) != 0) {
		LM_ERR("cannot parse the INVITE of the transaction\n");
		goto out;
	}
	if (parse_headers(&msg, HDR_EOH_F, 0) < 0 || !msg.cseq) {
		LM_ERR("cannot parse the headers of the INVITE\n");
		goto out;
	}
	uri = msg.first_line.u.request.uri;

	/* the CSeq number: the digits at the start of the header body */
	cs_num = msg.cseq->body;
	for (n = 0; n < cs_num.len && cs_num.s[n] >= '0' && cs_num.s[n] <= '9'; n++) ;
	cs_num.len = n;
	if (!n) {
		LM_ERR("no CSeq number in the INVITE\n");
		goto out;
	}

	out->s = shm_malloc(inv->len + 64 +
		(to_hdr_override ? to_hdr_override->len : 0));
	if (!out->s) {
		LM_ERR("no more shm\n");
		goto out;
	}
	p = out->s;

	n = strlen(method);
	memcpy(p, method, n); p += n;
	*p++ = ' ';
	memcpy(p, uri.s, uri.len); p += uri.len;
	memcpy(p, " SIP/2.0\r\n", 10); p += 10;

	for (h = msg.headers; h; h = h->next) {
		switch (h->type) {
		case HDR_VIA_T:
			if (via_done)
				break;
			via_done = 1;
			memcpy(p, h->name.s, h->len); p += h->len;
			break;
		case HDR_FROM_T:
		case HDR_CALLID_T:
		case HDR_MAXFORWARDS_T:
		case HDR_ROUTE_T:
			memcpy(p, h->name.s, h->len); p += h->len;
			break;
		case HDR_TO_T:
			if (to_hdr_override) {
				memcpy(p, to_hdr_override->s, to_hdr_override->len);
				p += to_hdr_override->len;
			} else {
				memcpy(p, h->name.s, h->len); p += h->len;
			}
			break;
		case HDR_CSEQ_T:
			memcpy(p, "CSeq: ", 6); p += 6;
			memcpy(p, cs_num.s, cs_num.len); p += cs_num.len;
			*p++ = ' ';
			n = strlen(method);
			memcpy(p, method, n); p += n;
			memcpy(p, "\r\n", 2); p += 2;
			break;
		default:
			break;
		}
	}
	memcpy(p, "Content-Length: 0\r\n\r\n", 21); p += 21;
	out->len = p - out->s;
	ret = 0;
out:
	free_sip_msg(&msg);
	return ret;
}

static int fmt_dst(const struct dest_info *dst, str *out)
{
	struct ip_addr ip;
	char *p;

	su2ip_addr(&ip, (union sockaddr_union *)&dst->to);
	out->s = shm_malloc(64);
	if (!out->s)
		return -1;
	p = ip_addr2a(&ip);
	out->len = snprintf(out->s, 64, "%d:%s:%d", dst->proto, p,
		su_getport((union sockaddr_union *)&dst->to));
	if (out->len <= 0 || out->len >= 64) {
		shm_free(out->s);
		out->s = NULL;
		return -1;
	}
	return 0;
}

static void clear_str(str *s)
{
	if (s->s)
		shm_free(s->s);
	s->s = NULL;
	s->len = 0;
}

void b2b_early_free(b2b_dlg_t *dlg)
{
	clear_str(&dlg->early_cancel);
	clear_str(&dlg->early_dst);
}

int b2b_early_store(b2b_dlg_t *dlg, struct cell *t)
{
	str cancel = {NULL, 0}, dst = {NULL, 0};

	if (!t || !TM_BRANCH(t,0).request.buffer.s)
		return -1;

	if (build_from_invite(&TM_BRANCH(t,0).request.buffer, "CANCEL", NULL,
			&cancel) < 0)
		return -1;
	if (fmt_dst(&TM_BRANCH(t,0).request.dst, &dst) < 0) {
		shm_free(cancel.s);
		return -1;
	}
	b2b_early_free(dlg);
	dlg->early_cancel = cancel;
	dlg->early_dst = dst;
	if (!dlg->send_sock)
		dlg->send_sock = TM_BRANCH(t,0).request.dst.send_sock;
	return 0;
}

int b2b_early_set(b2b_dlg_t *dlg, const str *cancel, const str *dst)
{
	str c, d;

	if (!cancel || !cancel->s || !dst || !dst->s)
		return 0;
	if (shm_str_dup(&c, cancel) < 0)
		return -1;
	if (shm_str_dup(&d, dst) < 0) {
		shm_free(c.s);
		return -1;
	}
	b2b_early_free(dlg);
	dlg->early_cancel = c;
	dlg->early_dst = d;
	return 0;
}

static int parse_dst(const str *dst, int *proto, union sockaddr_union *to)
{
	char *c1, *c2, *end = dst->s + dst->len;
	struct ip_addr *ip;
	str host;
	int port;

	c1 = memchr(dst->s, ':', dst->len);
	if (!c1)
		return -1;
	for (c2 = end - 1; c2 > c1 && *c2 != ':'; c2--) ;
	if (c2 <= c1)
		return -1;
	*proto = atoi(dst->s);
	port = atoi(c2 + 1);
	host.s = c1 + 1;
	host.len = c2 - host.s;
	ip = str2ip(&host);
	if (!ip)
		ip = str2ip6(&host);
	if (!ip)
		return -1;
	return init_su(to, ip, port);
}

static int send_buf(b2b_dlg_t *dlg, const str *buf)
{
	union sockaddr_union to;
	const struct socket_info *sock;
	int proto;

	if (!dlg->early_dst.s || parse_dst(&dlg->early_dst, &proto, &to) < 0) {
		LM_ERR("no usable destination for the early entity\n");
		return -1;
	}
	sock = dlg->send_sock ? dlg->send_sock : get_send_socket(NULL, &to, proto);
	if (!sock) {
		LM_ERR("no send socket for the early entity\n");
		return -1;
	}
	return msg_send(sock, proto, &to, 0, buf->s, buf->len, NULL);
}

/* The server side: what a reply to the caller's INVITE needs (RFC 3261
 * 8.2.6.2: the Via headers, From, To with the to-tag, Call-ID, CSeq; the
 * Record-Route headers for a dialog-creating reply), and where to send it:
 * the address the INVITE came from. */
int b2b_early_store_reply(b2b_dlg_t *dlg, struct sip_msg *req,
		const str *to_tag)
{
	struct hdr_field *h;
	str out, d;
	char *p;
	int to_done = 0;

	if (!req || parse_headers(req, HDR_EOH_F, 0) < 0 || !req->to)
		return -1;

	out.s = shm_malloc(req->len + to_tag->len + 16);
	if (!out.s)
		return -1;
	p = out.s;

	for (h = req->headers; h; h = h->next) {
		switch (h->type) {
		case HDR_VIA_T:
		case HDR_RECORDROUTE_T:
		case HDR_FROM_T:
		case HDR_CALLID_T:
		case HDR_CSEQ_T:
			memcpy(p, h->name.s, h->len); p += h->len;
			break;
		case HDR_TO_T:
			if (to_done)
				break;
			to_done = 1;
			/* the header without its CRLF, then the tag */
			memcpy(p, h->name.s, h->len - 2);
			p += h->len - 2;
			memcpy(p, ";tag=", 5); p += 5;
			memcpy(p, to_tag->s, to_tag->len); p += to_tag->len;
			memcpy(p, "\r\n", 2); p += 2;
			break;
		default:
			break;
		}
	}
	out.len = p - out.s;

	{
		struct ip_addr ip = req->rcv.src_ip;
		d.s = shm_malloc(64);
		if (!d.s) {
			shm_free(out.s);
			return -1;
		}
		d.len = snprintf(d.s, 64, "%d:%s:%d", req->rcv.proto,
			ip_addr2a(&ip), req->rcv.src_port);
	}
	b2b_early_free(dlg);
	dlg->early_cancel = out;
	dlg->early_dst = d;
	return 0;
}

/* send a reply for the replicated early server entity, without a
 * transaction: nothing retransmits it */
int b2b_early_send_reply(b2b_dlg_t *dlg, int code, const str *text,
		const str *body, const str *ehdr)
{
	str buf;
	char *p;
	int need_ct = 0, i, ret;
	static const char ct[] = "content-type:";

	if (!dlg->early_cancel.s)
		return -1;
	if (body && body->len) {
		need_ct = 1;
		for (i = 0; ehdr && i + (int)sizeof(ct) - 1 <= ehdr->len; i++)
			if (!strncasecmp(ehdr->s + i, ct, sizeof(ct) - 1) &&
				(i == 0 || ehdr->s[i - 1] == '\n')) {
				need_ct = 0;
				break;
			}
	}
	buf.len = 16 + text->len + dlg->early_cancel.len +
		(ehdr ? ehdr->len : 0) + 64 + (body ? body->len : 0);
	buf.s = pkg_malloc(buf.len);
	if (!buf.s)
		return -1;
	p = buf.s;
	p += sprintf(p, "SIP/2.0 %d ", code);
	memcpy(p, text->s, text->len); p += text->len;
	memcpy(p, "\r\n", 2); p += 2;
	memcpy(p, dlg->early_cancel.s, dlg->early_cancel.len);
	p += dlg->early_cancel.len;
	if (ehdr && ehdr->len) {
		memcpy(p, ehdr->s, ehdr->len); p += ehdr->len;
	}
	if (need_ct)
		p += sprintf(p, "Content-Type: application/sdp\r\n");
	p += sprintf(p, "Content-Length: %d\r\n\r\n", body ? body->len : 0);
	if (body && body->len) {
		memcpy(p, body->s, body->len); p += body->len;
	}
	buf.len = p - buf.s;
	ret = send_buf(dlg, &buf);
	pkg_free(buf.s);
	return ret;
}

int b2b_early_send_cancel(b2b_dlg_t *dlg)
{
	if (!dlg->early_cancel.s)
		return -1;
	return send_buf(dlg, &dlg->early_cancel);
}

int b2b_early_send_ack(b2b_dlg_t *dlg, struct sip_msg *rpl)
{
	str ack = {NULL, 0}, to_hdr = {NULL, 0};
	int ret;

	if (!dlg->early_cancel.s || !rpl->to)
		return -1;
	to_hdr.s = rpl->to->name.s;
	to_hdr.len = rpl->to->len;
	if (build_from_invite(&dlg->early_cancel, "ACK", &to_hdr, &ack) < 0)
		return -1;
	ret = send_buf(dlg, &ack);
	shm_free(ack.s);
	return ret;
}

/* A CANCEL sent for an entity that has no transaction: the destination
 * answers the INVITE with a 487 that tm would have ACKed. The entity is
 * usually gone by then (the logic deletes it), so what the ACK needs is kept
 * here for a while, keyed by Call-ID. */
#define EARLY_ACK_LIFETIME 40

struct early_ack {
	str callid;
	str tmpl;
	str dst;
	const struct socket_info *sock;
	unsigned int exp;
	int ended; /* an entry that only says: the 2xx with this to-tag was ended */
	struct early_ack *next;
};

static struct early_ack **early_acks;
static gen_lock_t *early_lock;

static void early_ack_free(struct early_ack *a)
{
	shm_free(a->callid.s);
	if (a->tmpl.s)
		shm_free(a->tmpl.s);
	if (a->dst.s)
		shm_free(a->dst.s);
	shm_free(a);
}

static void early_ack_timer(unsigned int ticks, void *param)
{
	struct early_ack *a, **pp;
	unsigned int now = get_ticks();

	lock_get(early_lock);
	for (pp = early_acks; *pp; ) {
		a = *pp;
		if ((int)(now - a->exp) >= 0) {
			*pp = a->next;
			early_ack_free(a);
		} else {
			pp = &a->next;
		}
	}
	lock_release(early_lock);
}

int b2b_early_init(void)
{
	early_acks = shm_malloc(sizeof *early_acks);
	early_lock = lock_alloc();
	if (!early_acks || !early_lock || !lock_init(early_lock)) {
		LM_ERR("no more shm\n");
		return -1;
	}
	*early_acks = NULL;
	return register_timer("b2be-early-acks", early_ack_timer, NULL, 5,
		TIMER_FLAG_SKIP_ON_DELAY);
}

int b2b_early_remember(b2b_dlg_t *dlg)
{
	struct early_ack *a;

	if (!dlg->early_cancel.s || !early_acks)
		return -1;
	a = shm_malloc(sizeof *a);
	if (!a)
		return -1;
	memset(a, 0, sizeof *a);
	if (shm_str_dup(&a->callid, &dlg->callid) < 0 ||
		shm_str_dup(&a->tmpl, &dlg->early_cancel) < 0 ||
		shm_str_dup(&a->dst, &dlg->early_dst) < 0) {
		if (a->callid.s) shm_free(a->callid.s);
		if (a->tmpl.s) shm_free(a->tmpl.s);
		shm_free(a);
		return -1;
	}
	a->sock = dlg->send_sock;
	a->exp = get_ticks() + EARLY_ACK_LIFETIME;
	lock_get(early_lock);
	a->next = *early_acks;
	*early_acks = a;
	lock_release(early_lock);
	return 0;
}

int b2b_early_ack_remembered(struct sip_msg *rpl)
{
	struct early_ack *a, **pp;
	b2b_dlg_t tmp;
	int ret = -1;

	if (!early_acks || !rpl->callid)
		return -1;
	lock_get(early_lock);
	for (pp = early_acks; *pp; pp = &(*pp)->next) {
		a = *pp;
		if (!a->ended && a->callid.len == rpl->callid->body.len &&
			!memcmp(a->callid.s, rpl->callid->body.s, a->callid.len)) {
			memset(&tmp, 0, sizeof tmp);
			tmp.early_cancel = a->tmpl;
			tmp.early_dst = a->dst;
			tmp.send_sock = a->sock;
			ret = b2b_early_send_ack(&tmp, rpl);
			*pp = a->next;
			early_ack_free(a);
			break;
		}
	}
	lock_release(early_lock);
	return ret;
}

/* a 2xx that was ACKed and BYEd for lack of an entity is retransmitted by
 * the other side until it sees the ACK: do not end it twice */
int b2b_early_ended(struct sip_msg *rpl)
{
	struct early_ack *a;
	struct to_body *pto = get_to(rpl);
	int ret = 0;

	if (!early_acks || !rpl->callid || !pto)
		return 0;
	lock_get(early_lock);
	for (a = *early_acks; a; a = a->next)
		if (a->ended && a->callid.len == rpl->callid->body.len &&
			!memcmp(a->callid.s, rpl->callid->body.s, a->callid.len) &&
			a->dst.len == pto->tag_value.len &&
			!memcmp(a->dst.s, pto->tag_value.s, a->dst.len)) {
			ret = 1;
			break;
		}
	lock_release(early_lock);
	return ret;
}

void b2b_early_mark_ended(struct sip_msg *rpl)
{
	struct early_ack *a;
	struct to_body *pto = get_to(rpl);

	if (!early_acks || !rpl->callid || !pto)
		return;
	a = shm_malloc(sizeof *a);
	if (!a)
		return;
	memset(a, 0, sizeof *a);
	if (shm_str_dup(&a->callid, &rpl->callid->body) < 0 ||
		shm_str_dup(&a->dst, &pto->tag_value) < 0) {
		if (a->callid.s) shm_free(a->callid.s);
		shm_free(a);
		return;
	}
	a->ended = 1;
	a->exp = get_ticks() + EARLY_ACK_LIFETIME;
	lock_get(early_lock);
	a->next = *early_acks;
	*early_acks = a;
	lock_release(early_lock);
}
