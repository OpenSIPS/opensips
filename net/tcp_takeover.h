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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA
 */

/*!
 * \file
 * \brief TCP connection takeover: capture an established connection and
 * rebuild it, without any packet exchange, on another node.
 *
 * The core only knows how to capture/rebuild a connection and when to report
 * that something changed on it; which connections are protected and how their
 * state gets to the other node is up to the module registering the hooks.
 */

#ifndef _NET_TCP_TAKEOVER_H_
#define _NET_TCP_TAKEOVER_H_

#include <stdint.h>
#include "../str.h"
#include "../ip_addr.h"
#include "tcp_conn_defs.h"

/* kernel side of a connection, captured once (needs CAP_NET_ADMIN) */
struct tcp_tko_sock {
	uint32_t rx_seq;	/* sequence of the next byte OpenSIPS has to read */
	uint32_t tx_seq;	/* sequence of the next byte OpenSIPS will write */
	uint32_t ts;		/* value of our TCP timestamp clock ... */
	uint64_t ts_ms;		/* ... at this moment of the local monotonic clock */
	uint32_t snd_wl1, snd_wnd, max_window, rcv_wnd, rcv_wup;
	uint16_t mss;
	uint8_t  opts;		/* TCPI_OPT_* */
	uint8_t  snd_wscale;
	uint8_t  rcv_wscale;
	/* TCP_INFO counters matching rx_seq/tx_seq; only meaningful locally */
	uint64_t rx_cnt, tx_cnt;
};

/* what to export from a protocol */
#define TCP_TKO_RX		(1<<0)	/* receiving side - only from a read job */
#define TCP_TKO_TX		(1<<1)	/* sending side - under the write lock */
#define TCP_TKO_SESSION	(1<<2)	/* the constant part (e.g. TLS keys) */

/* protocol side of a connection */
struct tcp_tko_proto {
	uint64_t rx_rec;	/* TLS records received ... */
	uint64_t tx_rec;	/* ... and sent, with the current keys */
	str session;		/* opaque, constant data of the protocol */
	str raw;			/* bytes read from the socket, but still incomplete;
						 * they are given again to the rebuilt socket */
	str plain;			/* incomplete message, already decrypted */
};

/*
 * Protocol callbacks, see struct api_proto_net. The pointers returned by the
 * export are only valid until the connection is used again.
 *
 * export returns 1 if the connection may be taken over, 0 if it is not yet
 * established, or -1 if it cannot be taken over at all.
 */
typedef int (*proto_net_stream_tko_export_f)(struct tcp_connection *c,
		int what, struct tcp_tko_proto *p);
typedef int (*proto_net_stream_tko_import_f)(struct tcp_connection *c,
		const struct tcp_tko_proto *p);

struct tcp_tko_hooks {
	/* TCP main is starting, no IO thread was created yet */
	int (*main_init)(void);
	/* a read (what=TCP_TKO_RX) or write (what=TCP_TKO_TX) job has just
	 * finished; runs in the TCP main IO threads, no lock is held */
	void (*progress)(struct tcp_connection *c, int what);
	/* a write job is about to run, no lock is held; if it returns 1, the
	 * write is suspended until tcp_tko_resume() is called */
	int (*hold)(struct tcp_connection *c);
	/* lifetime or aliases changed; runs in any process, under conn lock */
	void (*attrs)(struct tcp_connection *c);
	/* the connection is about to be closed, its fd is still valid */
	void (*closing)(struct tcp_connection *c);
};

extern struct tcp_tko_hooks *tcp_tko;

#define tcp_tko_enabled() (tcp_tko != NULL)

/* before forking */
int tcp_tko_register(struct tcp_tko_hooks *hooks);

/* returns -1 if this kernel lacks something we need; needs CAP_NET_ADMIN */
int tcp_tko_check(void);

/* kernel helpers */
uint64_t tcp_tko_now_ms(void);
int tcp_tko_snapshot(int fd, struct tcp_tko_sock *s);
int tcp_tko_rx_seq(int fd, const struct tcp_tko_sock *s, uint32_t *seq);
int tcp_tko_tx_seq(int fd, const struct tcp_tko_sock *s, uint32_t *seq);
/* makes the counters of @fd match the rx_seq and tx_seq from @s */
int tcp_tko_rebase(int fd, struct tcp_tko_sock *s);

/* a silenced socket ignores all the packets it gets, without any reply; for
 * listeners, this includes the packets of the connections nobody knows */
int tcp_tko_silence(int fd, int on);

/* stops the socket and copies the unread and the unacknowledged data, one after the
 * other, to @buf; it fails if they do not fit. Nothing is received or sent from now
 * on, not even when closed; returns 1 (and does nothing) if the peer has already
 * closed the connection */
int tcp_tko_freeze(int fd, struct tcp_tko_sock *s, char *buf, int size,
		str *unread, str *unacked);
int tcp_tko_unfreeze(int fd);
/* same, but without looking at the data; may be used while others still read or
 * write, they get an error */
void tcp_tko_disable(int fd);

/* rebuilds a socket; @unread and @unacked are the bytes right after s->rx_seq
 * and right before s->tx_seq; returns the fd or -1 */
int tcp_tko_build(const union sockaddr_union *local,
		const union sockaddr_union *remote, struct tcp_tko_sock *s,
		const str *unread, const str *unacked, int mark);
int tcp_tko_set_mark(int fd, int mark);
/* closes the socket by sending a RST, so that the peer finds out right away;
 * the RST carries @mark */
void tcp_tko_reset(int fd, int mark);
/* how much was received in order, how many packets arrived out of order and how
 * many packets with data arrived at all, including the ones which were dropped;
 * if only the last ones grow and nothing is sent, not even an acknowledgement,
 * the two sides do not agree on the sequences */
int tcp_tko_get_gaps(int fd, uint64_t *received, uint32_t *out_of_order,
		uint32_t *data_packets, uint32_t *sent);

/* what was read so far from a still incomplete SIP message */
static inline void tcp_tko_partial(struct tcp_connection *c, str *out)
{
	out->s = NULL;
	out->len = 0;
	if (c->con_req && c->msg_attempts) {
		out->s = c->con_req->buf;
		out->len = c->con_req->pos - c->con_req->buf;
	}
}

/* connection helpers, implemented in net_tcp.c; TCP main process only */

/* runs @run in one of the IO threads and then @done in the main one */
int tcp_tko_run(int (*run)(void *data), void (*done)(void *data), void *data);
int tcp_tko_threads(void);

int tcp_tko_set_partial(struct tcp_connection *c, const str *data);

/* keeps @no empty connections ready to be used by tcp_tko_adopt(); may run in one of
 * the IO threads; gives up as soon as @stop is set; returns -1 if out of memory */
int tcp_tko_reserve(int proto, int no, volatile int *stop);

/* wraps a rebuilt socket into a regular connection; the fd is not closed in
 * case of error. May run in the IO threads, as nobody else knows about the
 * connection before calling tcp_tko_start(), in the main thread */
struct tcp_connection *tcp_tko_adopt(int fd, const union sockaddr_union *remote,
		const struct socket_info *si, const struct tcp_tko_proto *p,
		unsigned int lifetime);
int tcp_tko_start(struct tcp_connection *c, const unsigned short *aliases,
		int aliases_no);

/* returns 0 if nothing runs on this connection and it was taken out of
 * the reactor and of the hashes, or -1 if it is still in use; main thread only. The
 * detached connection may be used, and dropped, by any thread */
int tcp_tko_detach(struct tcp_connection *c);
/* already failed, only waiting to be closed */
int tcp_tko_broken(struct tcp_connection *c);
/* resets a connection which cannot be detached, using @mark; it goes away as soon
 * as nobody uses it */
void tcp_tko_abandon(struct tcp_connection *c, int mark);
/* closes and frees a detached connection, without any notification */
void tcp_tko_drop(struct tcp_connection *c);

/* any process: writes the queued chunks of a connection; the write lock must not
 * be held. Everything sent on a protected connection has to be queued, as the
 * hold() hook is not aware of the direct writes. */
int tcp_tko_queue_write(struct tcp_connection *c);

/* any process: run a write suspended by the hold() hook */
void tcp_tko_resume(struct tcp_connection *c);

#endif /* _NET_TCP_TAKEOVER_H_ */
