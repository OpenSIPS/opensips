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
#include "../../parser/parse_from.h"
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

/* the longest template or reply blob a peer may hand over */
#define EARLY_BLOB_MAX 8192

/* a NUL-terminated shm copy: the parsers read the stored templates as
 * strings, so the byte after the length must be a NUL */
static int dup_z(str *dst, const str *src)
{
	dst->s = shm_malloc(src->len + 1);
	if (!dst->s)
		return -1;
	memcpy(dst->s, src->s, src->len);
	dst->s[src->len] = 0;
	dst->len = src->len;
	return 0;
}

struct wbuf {
	char *p;
	char *end;
};

static inline int wput(struct wbuf *w, const char *s, int n)
{
	if (n < 0 || n > w->end - w->p)
		return -1;
	memcpy(w->p, s, n);
	w->p += n;
	return 0;
}

/* the CANCEL (or ACK) of an INVITE: the request line, the first Via, the
 * To, the first CSeq and the From, Call-ID, Max-Forwards and Route headers
 * as they are; every write is checked against the buffer. @out->s is
 * NUL-terminated (the NUL is not in the length). */
static int build_from_invite(const str *inv, const char *method,
		str *to_hdr_override, str *out)
{
	struct sip_msg msg;
	struct hdr_field *h;
	struct wbuf w;
	str uri;
	int via_done = 0, to_done = 0, cseq_done = 0, ret = -1, n, mlen, size;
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

	mlen = strlen(method);
	size = inv->len + 64 + (to_hdr_override ? to_hdr_override->len : 0);
	out->s = shm_malloc(size + 1);
	if (!out->s) {
		LM_ERR("no more shm\n");
		goto out;
	}
	w.p = out->s;
	w.end = out->s + size;

	if (wput(&w, method, mlen) || wput(&w, " ", 1) ||
		wput(&w, uri.s, uri.len) || wput(&w, " SIP/2.0\r\n", 10))
		goto overflow;

	for (h = msg.headers; h; h = h->next) {
		switch (h->type) {
		case HDR_VIA_T:
			if (via_done)
				break;
			via_done = 1;
			if (wput(&w, h->name.s, h->len))
				goto overflow;
			break;
		case HDR_FROM_T:
		case HDR_CALLID_T:
		case HDR_MAXFORWARDS_T:
		case HDR_ROUTE_T:
			if (wput(&w, h->name.s, h->len))
				goto overflow;
			break;
		case HDR_TO_T:
			if (to_done)
				break;
			to_done = 1;
			if (to_hdr_override) {
				if (wput(&w, to_hdr_override->s, to_hdr_override->len))
					goto overflow;
			} else if (wput(&w, h->name.s, h->len))
				goto overflow;
			break;
		case HDR_CSEQ_T:
			/* only the first one: a second would be a second CSeq */
			if (cseq_done)
				break;
			cseq_done = 1;
			if (wput(&w, "CSeq: ", 6) || wput(&w, cs_num.s, cs_num.len) ||
				wput(&w, " ", 1) || wput(&w, method, mlen) ||
				wput(&w, "\r\n", 2))
				goto overflow;
			break;
		default:
			break;
		}
	}
	if (wput(&w, "Content-Length: 0\r\n\r\n", 21))
		goto overflow;
	out->len = w.p - out->s;
	*w.p = 0;
	ret = 0;
	goto out;
overflow:
	LM_ERR("the %s does not fit its buffer\n", method);
	shm_free(out->s);
	out->s = NULL;
	out->len = 0;
out:
	free_sip_msg(&msg);
	return ret;
}

/* what a peer sends as the CANCEL of a client entity must be one request
 * we could have built ourselves: a CANCEL with a Request-URI and exactly
 * one Via, To, From, Call-ID and CSeq header. @t is NUL-terminated. */
static int check_cancel_template(const str *t)
{
	struct sip_msg msg;
	struct hdr_field *h;
	int via = 0, to = 0, from = 0, callid = 0, cseq = 0, ret = -1;

	memset(&msg, 0, sizeof msg);
	msg.buf = t->s;
	msg.len = t->len;
	if (parse_msg(t->s, t->len, &msg) != 0 ||
		msg.first_line.type != SIP_REQUEST ||
		msg.first_line.u.request.method_value != METHOD_CANCEL ||
		!msg.first_line.u.request.uri.len)
		goto out;
	if (parse_headers(&msg, HDR_EOH_F, 0) < 0 || msg.eoh == NULL)
		goto out;
	for (h = msg.headers; h; h = h->next) {
		switch (h->type) {
		case HDR_VIA_T: via++; break;
		case HDR_TO_T: to++; break;
		case HDR_FROM_T: from++; break;
		case HDR_CALLID_T: callid++; break;
		case HDR_CSEQ_T: cseq++; break;
		default: break;
		}
	}
	if (via == 1 && to == 1 && from == 1 && callid == 1 && cseq == 1 &&
		msg.cseq && msg.cseq->body.len && msg.cseq->body.s[0] >= '0' &&
		msg.cseq->body.s[0] <= '9')
		ret = 0;
out:
	free_sip_msg(&msg);
	return ret;
}

/* the reply headers of a server entity: header lines only, none of them
 * empty (an empty line would end the headers, and start a body) */
static int check_reply_blob(const str *t)
{
	int i;

	if (t->len < 2 || t->s[t->len - 1] != '\n')
		return -1;
	for (i = 0; i + 1 < t->len; i++) {
		if (t->s[i] != '\n')
			continue;
		if (t->s[i + 1] == '\n' ||
			(t->s[i + 1] == '\r' && i + 2 < t->len && t->s[i + 2] == '\n'))
			return -1;
	}
	return 0;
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
	dlg->early_replica = 0;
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

static int parse_dst(const str *dst, int *proto, union sockaddr_union *to);

/* the early data of an entity replicated from another node: the
 * destination and the template are checked here, as nothing else will */
int b2b_early_set(b2b_dlg_t *dlg, int etype, const str *cancel, const str *dst)
{
	union sockaddr_union su;
	str c, d;
	int proto;

	if (!cancel || !cancel->s || !dst || !dst->s)
		return 0;
	if (cancel->len <= 0 || cancel->len > EARLY_BLOB_MAX) {
		LM_ERR("bad size %d for the early data of an entity\n", cancel->len);
		return -1;
	}
	if (parse_dst(dst, &proto, &su) < 0) {
		LM_ERR("bad destination for the early entity [%.*s]\n",
			dst->len, dst->s);
		return -1;
	}
	if (dup_z(&c, cancel) < 0)
		return -1;
	if (etype == B2B_CLIENT ? check_cancel_template(&c) < 0 :
			check_reply_blob(&c) < 0) {
		LM_ERR("bad early data for the entity\n");
		shm_free(c.s);
		return -1;
	}
	if (shm_str_dup(&d, dst) < 0) {
		shm_free(c.s);
		return -1;
	}
	b2b_early_free(dlg);
	dlg->early_cancel = c;
	dlg->early_dst = d;
	/* the entity is a copy of one another node owns */
	dlg->early_replica = 1;
	return 0;
}

/* "proto:host:port", not NUL-terminated */
static int parse_dst(const str *dst, int *proto, union sockaddr_union *to)
{
	char *c1, *c2, *end = dst->s + dst->len;
	struct ip_addr *ip;
	unsigned int pr, port;
	str host, s;

	c1 = memchr(dst->s, ':', dst->len);
	if (!c1)
		return -1;
	for (c2 = end - 1; c2 > c1 && *c2 != ':'; c2--) ;
	if (c2 <= c1)
		return -1;
	s.s = dst->s;
	s.len = c1 - dst->s;
	if (str2int(&s, &pr) < 0 || pr == PROTO_NONE || pr >= PROTO_LAST)
		return -1;
	s.s = c2 + 1;
	s.len = end - s.s;
	if (str2int(&s, &port) < 0 || port == 0 || port > 65535)
		return -1;
	host.s = c1 + 1;
	host.len = c2 - host.s;
	ip = str2ip(&host);
	if (!ip)
		ip = str2ip6(&host);
	if (!ip)
		return -1;
	*proto = pr;
	return init_su(to, ip, port);
}

static int send_to(const str *dst_str, const struct socket_info *sock,
		const str *buf)
{
	union sockaddr_union to;
	int proto;

	if (!dst_str->s || parse_dst(dst_str, &proto, &to) < 0) {
		LM_ERR("no usable destination for the early entity\n");
		return -1;
	}
	if (!sock)
		sock = get_send_socket(NULL, &to, proto);
	if (!sock) {
		LM_ERR("no send socket for the early entity\n");
		return -1;
	}
	return msg_send(sock, proto, &to, 0, buf->s, buf->len, NULL);
}

static int send_buf(b2b_dlg_t *dlg, const str *buf)
{
	return send_to(&dlg->early_dst, dlg->send_sock, buf);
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
	int to_done = 0, n;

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
			/* the header without its line end, then the tag */
			n = h->len;
			if (n && h->name.s[n - 1] == '\n')
				n--;
			if (n && h->name.s[n - 1] == '\r')
				n--;
			memcpy(p, h->name.s, n);
			p += n;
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

void b2b_early_drop_pending(struct early_pending *p)
{
	if (p->buf.s)
		shm_free(p->buf.s);
	if (p->dst.s)
		shm_free(p->dst.s);
	memset(p, 0, sizeof *p);
}

static int pending_dst(b2b_dlg_t *dlg, struct early_pending *p)
{
	if (shm_str_dup(&p->dst, &dlg->early_dst) < 0)
		return -1;
	p->sock = dlg->send_sock;
	return 0;
}

int b2b_early_prepare_cancel(b2b_dlg_t *dlg, struct early_pending *p)
{
	memset(p, 0, sizeof *p);
	if (!dlg->early_cancel.s || !dlg->early_dst.s)
		return -1;
	if (dup_z(&p->buf, &dlg->early_cancel) < 0)
		return -1;
	if (pending_dst(dlg, p) < 0) {
		b2b_early_drop_pending(p);
		return -1;
	}
	return 0;
}

int b2b_early_prepare_ack(b2b_dlg_t *dlg, struct sip_msg *rpl,
		struct early_pending *p)
{
	str to_hdr;

	memset(p, 0, sizeof *p);
	if (!dlg->early_cancel.s || !dlg->early_dst.s || !rpl->to)
		return -1;
	to_hdr.s = rpl->to->name.s;
	to_hdr.len = rpl->to->len;
	if (build_from_invite(&dlg->early_cancel, "ACK", &to_hdr, &p->buf) < 0)
		return -1;
	if (pending_dst(dlg, p) < 0) {
		b2b_early_drop_pending(p);
		return -1;
	}
	return 0;
}

int b2b_early_send_pending(struct early_pending *p)
{
	int ret = -1;

	if (p->buf.s)
		ret = send_to(&p->dst, p->sock, &p->buf);
	b2b_early_drop_pending(p);
	return ret;
}

int b2b_early_send_ack(b2b_dlg_t *dlg, struct sip_msg *rpl)
{
	struct early_pending p;

	if (b2b_early_prepare_ack(dlg, rpl, &p) < 0)
		return -1;
	return b2b_early_send_pending(&p);
}

/* A CANCEL sent for an entity that has no transaction: the destination
 * answers the INVITE with a 487 that tm would have ACKed. The entity is
 * usually gone by then (the logic deletes it), so what the ACK needs is kept
 * here for a while, keyed by Call-ID and From tag. */
#define EARLY_ACK_LIFETIME 40

struct early_ack {
	str callid;
	str ftag;
	str tmpl;
	str dst;
	const struct socket_info *sock;
	unsigned int exp;
	struct early_ack *next;
};

static struct early_ack **early_acks;
static gen_lock_t *early_lock;

static void early_ack_free(struct early_ack *a)
{
	if (a->callid.s)
		shm_free(a->callid.s);
	if (a->ftag.s)
		shm_free(a->ftag.s);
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
		shm_str_dup(&a->ftag, &dlg->tag[CALLER_LEG]) < 0 ||
		dup_z(&a->tmpl, &dlg->early_cancel) < 0 ||
		shm_str_dup(&a->dst, &dlg->early_dst) < 0) {
		early_ack_free(a);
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

/* the reply must answer an INVITE this node cancelled: its Call-ID and its
 * From tag are both that INVITE's */
int b2b_early_ack_remembered(struct sip_msg *rpl)
{
	struct early_ack *a = NULL, **pp;
	struct to_body *pfrom;
	b2b_dlg_t tmp;
	int ret;

	if (!early_acks || !rpl->callid || !rpl->from ||
		parse_from_header(rpl) < 0)
		return -1;
	pfrom = get_from(rpl);

	lock_get(early_lock);
	for (pp = early_acks; *pp; pp = &(*pp)->next)
		if (str_match(&(*pp)->callid, &rpl->callid->body) &&
			str_match(&(*pp)->ftag, &pfrom->tag_value)) {
			a = *pp;
			*pp = a->next;
			break;
		}
	lock_release(early_lock);
	if (!a)
		return -1;

	/* sent out of the lock: the entry is ours alone now */
	memset(&tmp, 0, sizeof tmp);
	tmp.early_cancel = a->tmpl;
	tmp.early_dst = a->dst;
	tmp.send_sock = a->sock;
	ret = b2b_early_send_ack(&tmp, rpl);
	early_ack_free(a);
	return ret;
}
