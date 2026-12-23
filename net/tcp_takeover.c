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

#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>

#ifdef __OS_linux
/* the libc header may be too old for some of these and it conflicts with the
 * kernel one, so go only with the latter */
#include <linux/tcp.h>
#endif

#include "../dprint.h"
#include "tcp_takeover.h"

struct tcp_tko_hooks *tcp_tko = NULL;

int tcp_tko_register(struct tcp_tko_hooks *hooks)
{
#ifndef TCP_REPAIR_WINDOW
	LM_ERR("not supported on this system, or OpenSIPS was built with too old "
		"kernel headers\n");
	return -1;
#endif
	if (tcp_tko) {
		LM_ERR("TCP takeover hooks already registered\n");
		return -1;
	}
	tcp_tko = hooks;
	return 0;
}

uint64_t tcp_tko_now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}


#ifdef TCP_REPAIR_WINDOW	/* headers of Linux 4.8 or newer */

#include <linux/sockios.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>

/* not all the headers know about this one (Linux 5.4) */
#define TKO_INFO_OOOPACK	224
union tko_tcp_info {
	struct tcp_info ti;
	char raw[512];
};

#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT 75
#endif

/* leaves the repair mode without sending a window probe (Linux 4.18) */
#define TKO_REPAIR_OFF_QUIET	-1

/* TCP option codes, as expected by TCP_REPAIR_OPTIONS */
#define TKO_OPT_MSS		2
#define TKO_OPT_WINDOW	3
#define TKO_OPT_SACK	4
#define TKO_OPT_TS		8

/* how much to push our timestamp clock forward, to be sure that the peer does
 * not see it going backwards */
#define TKO_TS_MARGIN	10000

#define TKO_STABLE_TRIES	100

/* states of a socket, from netinet/tcp.h */
#define TKO_ESTABLISHED	1
#define TKO_LISTEN		10

static inline int tko_set(int fd, int opt, int val)
{
	return setsockopt(fd, IPPROTO_TCP, opt, &val, sizeof val);
}

/* Leaving the repair mode also turns off SO_REUSEADDR. If it stays like that,
 * the listener cannot be created again as long as there are any connections, or
 * remains of them, left by a previous run. */
static int tko_repair_off(int fd, int mode)
{
	int on = 1;

	if (tko_set(fd, TCP_REPAIR, mode) < 0)
		return -1;
	return setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
}

static inline int tko_get(int fd, int opt, uint32_t *val)
{
	socklen_t len = sizeof *val;

	return getsockopt(fd, IPPROTO_TCP, opt, val, &len);
}

#define TKO_CHECK(_op) \
	do { \
		if ((_op) < 0) { \
			LM_ERR("%s failed: %s (%d)\n", #_op, strerror(errno), errno); \
			goto error; \
		} \
	} while (0)

static int tko_info(int fd, struct tcp_info *ti)
{
	socklen_t len = sizeof *ti;

	memset(ti, 0, sizeof *ti);
	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, ti, &len) < 0)
		return -1;
	if (len < offsetof(struct tcp_info, tcpi_bytes_received) +
			sizeof ti->tcpi_bytes_received) {
		errno = ENOSYS;
		return -1;
	}
	return 0;
}

/* total number of bytes read by us, i.e. received minus still unread; the
 * kernel may receive data in the meantime, so retry until we get a match */
static int tko_rx_count(int fd, uint64_t *cnt)
{
	struct tcp_info ti;
	uint64_t before;
	int unread, i;

	if (tko_info(fd, &ti) < 0)
		return -1;
	for (i = 0; i < TKO_STABLE_TRIES; i++) {
		before = ti.tcpi_bytes_received;
		if (ioctl(fd, FIONREAD, &unread) < 0 || tko_info(fd, &ti) < 0)
			return -1;
		if (before == ti.tcpi_bytes_received) {
			*cnt = before - unread;
			return 0;
		}
	}
	errno = EAGAIN;
	return -1;
}

/* total number of bytes written by us, i.e. acknowledged plus still queued */
static int tko_tx_count(int fd, uint64_t *cnt)
{
	struct tcp_info ti;
	uint64_t before;
	int queued, i;

	if (tko_info(fd, &ti) < 0)
		return -1;
	for (i = 0; i < TKO_STABLE_TRIES; i++) {
		before = ti.tcpi_bytes_acked;
		if (ioctl(fd, SIOCOUTQ, &queued) < 0 || tko_info(fd, &ti) < 0)
			return -1;
		if (before == ti.tcpi_bytes_acked) {
			*cnt = before + queued;
			return 0;
		}
	}
	errno = EAGAIN;
	return -1;
}

int tcp_tko_rx_seq(int fd, const struct tcp_tko_sock *s, uint32_t *seq)
{
	uint64_t cnt;

	if (tko_rx_count(fd, &cnt) < 0)
		return -1;
	*seq = s->rx_seq + (uint32_t)(cnt - s->rx_cnt);
	return 0;
}

int tcp_tko_tx_seq(int fd, const struct tcp_tko_sock *s, uint32_t *seq)
{
	uint64_t cnt;

	if (tko_tx_count(fd, &cnt) < 0)
		return -1;
	*seq = s->tx_seq + (uint32_t)(cnt - s->tx_cnt);
	return 0;
}

int tcp_tko_rebase(int fd, struct tcp_tko_sock *s)
{
	return (tko_rx_count(fd, &s->rx_cnt) < 0 ||
		tko_tx_count(fd, &s->tx_cnt) < 0) ? -1 : 0;
}

/* the socket must be in repair mode */
static int tko_capture(int fd, struct tcp_tko_sock *s)
{
	struct tcp_repair_window w;
	struct tcp_info ti;
	socklen_t len;
	uint32_t seq, val;
	int unread, i;

	memset(s, 0, sizeof *s);

	/* the sequence of the receive queue is the one of the next byte to be
	 * received, so the unread data must be subtracted from it */
	TKO_CHECK(tko_set(fd, TCP_REPAIR_QUEUE, TCP_RECV_QUEUE));
	TKO_CHECK(tko_get(fd, TCP_QUEUE_SEQ, &val));
	for (i = 0; ; i++) {
		seq = val;
		TKO_CHECK(ioctl(fd, FIONREAD, &unread));
		TKO_CHECK(tko_get(fd, TCP_QUEUE_SEQ, &val));
		if (seq == val)
			break;
		if (i == TKO_STABLE_TRIES) {
			LM_ERR("too much incoming traffic\n");
			goto error;
		}
	}
	s->rx_seq = seq - unread;

	TKO_CHECK(tko_set(fd, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE));
	TKO_CHECK(tko_get(fd, TCP_QUEUE_SEQ, &s->tx_seq));
	TKO_CHECK(tko_set(fd, TCP_REPAIR_QUEUE, TCP_NO_QUEUE));
	TKO_CHECK(tko_get(fd, TCP_TIMESTAMP, &s->ts));
	s->ts_ms = tcp_tko_now_ms();
	TKO_CHECK(tko_get(fd, TCP_MAXSEG, &val));
	s->mss = val;

	len = sizeof w;
	TKO_CHECK(getsockopt(fd, IPPROTO_TCP, TCP_REPAIR_WINDOW, &w, &len));
	s->snd_wl1 = w.snd_wl1;
	s->snd_wnd = w.snd_wnd;
	s->max_window = w.max_window;
	s->rcv_wnd = w.rcv_wnd;
	s->rcv_wup = w.rcv_wup;

	TKO_CHECK(tko_info(fd, &ti));
	/* the FIN of the peer is not part of the data, but it has a sequence */
	if (ti.tcpi_state != TKO_ESTABLISHED)
		return 1;
	s->opts = ti.tcpi_options;
	s->snd_wscale = ti.tcpi_snd_wscale;
	s->rcv_wscale = ti.tcpi_rcv_wscale;

	/* nothing is read or written by us in the meantime, so the counters of
	 * the consumed bytes are still the ones from above */
	TKO_CHECK(tcp_tko_rebase(fd, s));
	return 0;
error:
	return -1;
}

/* Try what we need, instead of looking at the version of the kernel, as many
 * distributions add newer features to older kernels. The peers must never find out
 * about a missing one, as it would leave their connections frozen. */
int tcp_tko_check(void)
{
	struct tcp_repair_window w;
	struct tcp_info ti;
	socklen_t len = sizeof w;
	const char *what;
	int fd, ret = -1;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		LM_ERR("cannot create socket: %s (%d)\n", strerror(errno), errno);
		return -1;
	}

	if (tko_set(fd, TCP_REPAIR, 1) < 0) {
		if (errno == EPERM) {
			LM_ERR("connection takeover needs CAP_NET_ADMIN\n");
			goto end;
		}
		what = "TCP_REPAIR";
	} else if (tko_set(fd, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE) < 0 ||
	tko_set(fd, TCP_QUEUE_SEQ, 1) < 0) {
		what = "TCP_QUEUE_SEQ";
	} else if (tko_set(fd, TCP_TIMESTAMP, 2) < 0) {
		what = "TCP_TIMESTAMP";
	} else if (getsockopt(fd, IPPROTO_TCP, TCP_REPAIR_WINDOW, &w, &len) < 0) {
		what = "TCP_REPAIR_WINDOW";
	} else if (tko_info(fd, &ti) < 0) {
		what = "TCP_INFO counters";
	} else if (tko_set(fd, TCP_REPAIR, TKO_REPAIR_OFF_QUIET) < 0) {
		what = "TCP_REPAIR_OFF_NO_WP";
	} else {
		ret = 0;
		goto end;
	}
	LM_ERR("connection takeover needs Linux 4.18 or newer: %s is not supported "
		"by this kernel: %s (%d)\n", what, strerror(errno), errno);
end:
	close(fd);
	return ret;
}

int tcp_tko_snapshot(int fd, struct tcp_tko_sock *s)
{
	int ret;

	if (tko_set(fd, TCP_REPAIR, 1) < 0) {
		LM_ERR("cannot inspect the connection: %s (%d)%s\n", strerror(errno),
			errno, errno == EPERM ? " - CAP_NET_ADMIN is needed" : "");
		return -1;
	}

	ret = tko_capture(fd, s);

	if (tko_repair_off(fd, TKO_REPAIR_OFF_QUIET) < 0) {
		LM_ERR("failed to resume the connection: %s (%d)\n",
			strerror(errno), errno);
		return -1;
	}
	return ret;
}

/* copies what is waiting in a queue to *buf and moves *buf after it */
static int tko_peek_queue(int fd, int queue, int len, char **buf, int *size,
		str *out)
{
	int n;

	out->s = *buf;
	out->len = 0;
	if (len <= 0)
		return 0;
	if (len > *size) {
		LM_ERR("too much queued data (%d bytes)\n", len);
		errno = ENOBUFS;
		return -1;
	}
	if (tko_set(fd, TCP_REPAIR_QUEUE, queue) < 0)
		return -1;
	/* outside of the send queue, this is a regular read */
	n = recv(fd, out->s, len, MSG_PEEK|MSG_DONTWAIT);
	if (n != len) {
		LM_ERR("got %d out of %d queued bytes: %s\n", n, len, strerror(errno));
		return -1;
	}
	out->len = len;
	*buf += len;
	*size -= len;
	return tko_set(fd, TCP_REPAIR_QUEUE, TCP_NO_QUEUE);
}

int tcp_tko_silence(int fd, int on)
{
	struct sock_filter drop[] = { BPF_STMT(BPF_RET | BPF_K, 0) };
	struct sock_fprog prog = {.len = 1, .filter = drop};
	int zero = 0;

	if (on)
		return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog);
	if (setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, &zero, sizeof zero) < 0 &&
	errno != ENOENT)
		return -1;
	return 0;
}

int tcp_tko_freeze(int fd, struct tcp_tko_sock *s, char *buf, int size,
		str *unread, str *unacked)
{
	int in, out, ret;

	unread->s = unacked->s = NULL;
	unread->len = unacked->len = 0;

	/* whatever the peer sends from now on is not acknowledged by us, so it
	 * will be sent again to the new owner; without a socket, the kernel would
	 * reset the connection instead */
	if (tcp_tko_silence(fd, 1) < 0) {
		LM_ERR("cannot silence the connection: %s (%d)\n",
			strerror(errno), errno);
		return -1;
	}

	if (tko_set(fd, TCP_REPAIR, 1) < 0) {
		LM_ERR("cannot freeze the connection: %s (%d)\n", strerror(errno), errno);
		tcp_tko_silence(fd, 0);
		return -1;
	}
	TKO_CHECK(ret = tko_capture(fd, s));
	if (ret == 1) {
		tcp_tko_unfreeze(fd);
		return 1;
	}
	TKO_CHECK(ioctl(fd, FIONREAD, &in));
	TKO_CHECK(ioctl(fd, SIOCOUTQ, &out));
	TKO_CHECK(tko_peek_queue(fd, TCP_RECV_QUEUE, in, &buf, &size, unread));
	TKO_CHECK(tko_peek_queue(fd, TCP_SEND_QUEUE, out, &buf, &size, unacked));
	return 0;
error:
	unread->s = unacked->s = NULL;
	unread->len = unacked->len = 0;
	tcp_tko_unfreeze(fd);
	return -1;
}

void tcp_tko_disable(int fd)
{
	if (tcp_tko_silence(fd, 1) < 0 || tko_set(fd, TCP_REPAIR, 1) < 0)
		LM_ERR("cannot disable the connection: %s (%d)\n", strerror(errno), errno);
}

int tcp_tko_unfreeze(int fd)
{
	tcp_tko_silence(fd, 0);
	return tko_repair_off(fd, 0);
}

/* the kernel does not accept more than a segment worth of data at once in the
 * queues of a socket under repair */
static int tko_fill_queue(int fd, int queue, const str *data)
{
	int off, n, chunk = 1024;

	if (!data || data->len == 0)
		return 0;
	if (tko_set(fd, TCP_REPAIR_QUEUE, queue) < 0)
		return -1;
	for (off = 0; off < data->len; off += n) {
		n = send(fd, data->s + off, data->len - off > chunk ?
			chunk : data->len - off, MSG_DONTWAIT|MSG_NOSIGNAL);
		if (n <= 0)
			return -1;
	}
	return tko_set(fd, TCP_REPAIR_QUEUE, TCP_NO_QUEUE);
}

int tcp_tko_set_mark(int fd, int mark)
{
	return setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark);
}

/* When a process is killed, the kernel still tries for a while to close its
 * connections, so their addresses are not available. This only looks for the ones
 * which do not belong to any process anymore. */
static int tko_destroy_orphan(const union sockaddr_union *local,
		const union sockaddr_union *remote)
{
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
	} req;
	struct sockaddr_nl to = {.nl_family = AF_NETLINK};
	union {
		struct nlmsghdr h;
		char buf[2048];
	} rpl;
	struct nlmsgerr *e;
	struct inet_diag_msg *d;
	int fd, n, ret = -1;

	fd = socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	if (fd < 0)
		return -1;

	memset(&req, 0, sizeof req);
	req.h.nlmsg_len = sizeof req;
	req.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
	req.h.nlmsg_flags = NLM_F_REQUEST;
	req.r.sdiag_family = local->s.sa_family;
	req.r.sdiag_protocol = IPPROTO_TCP;
	req.r.idiag_states = ~0U;
	req.r.id.idiag_cookie[0] = req.r.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
	if (local->s.sa_family == AF_INET6) {
		req.r.id.idiag_sport = local->sin6.sin6_port;
		req.r.id.idiag_dport = remote->sin6.sin6_port;
		memcpy(req.r.id.idiag_src, &local->sin6.sin6_addr, 16);
		memcpy(req.r.id.idiag_dst, &remote->sin6.sin6_addr, 16);
	} else {
		req.r.id.idiag_sport = local->sin.sin_port;
		req.r.id.idiag_dport = remote->sin.sin_port;
		memcpy(req.r.id.idiag_src, &local->sin.sin_addr, 4);
		memcpy(req.r.id.idiag_dst, &remote->sin.sin_addr, 4);
	}
	if (sendto(fd, &req, sizeof req, 0, (struct sockaddr *)&to, sizeof to) < 0)
		goto end;
	n = recv(fd, &rpl, sizeof rpl, 0);
	if (n < (int)NLMSG_LENGTH(sizeof *d) ||
	rpl.h.nlmsg_type != SOCK_DIAG_BY_FAMILY)
		goto end;
	d = NLMSG_DATA(&rpl.h);
	if (d->idiag_state == TKO_LISTEN || d->idiag_inode != 0)
		goto end;

	/* exactly that one */
	req.r.id = d->id;
	req.h.nlmsg_type = SOCK_DESTROY;
	req.h.nlmsg_flags = NLM_F_REQUEST|NLM_F_ACK;
	if (sendto(fd, &req, sizeof req, 0, (struct sockaddr *)&to, sizeof to) < 0)
		goto end;
	n = recv(fd, &rpl, sizeof rpl, 0);
	if (n < (int)NLMSG_LENGTH(sizeof *e) || rpl.h.nlmsg_type != NLMSG_ERROR)
		goto end;
	e = NLMSG_DATA(&rpl.h);
	if (e->error == 0)
		ret = 0;
	else
		LM_ERR("cannot remove an old connection: %s (%d)\n",
			strerror(-e->error), -e->error);
end:
	close(fd);
	return ret;
}

int tcp_tko_build(const union sockaddr_union *local,
		const union sockaddr_union *remote, struct tcp_tko_sock *s,
		const str *unread, const str *unacked, int mark)
{
	struct tcp_repair_window w;
	struct tcp_repair_opt opt[4];
	int fd, n = 0, on = 1, sndbuf = 256*1024;
	uint32_t rcv_nxt;
	uint64_t now;

	fd = socket(local->s.sa_family, SOCK_STREAM, 0);
	if (fd < 0) {
		LM_ERR("cannot create socket: %s (%d)\n", strerror(errno), errno);
		return -1;
	}

	/* let us build the connection before having the floating IP */
	if (local->s.sa_family == AF_INET6)
		TKO_CHECK(setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &on, sizeof on));
	else
		TKO_CHECK(setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, &on, sizeof on));
	if (mark)
		TKO_CHECK(tcp_tko_set_mark(fd, mark));

	TKO_CHECK(tko_set(fd, TCP_REPAIR, 1));
	TKO_CHECK(tko_set(fd, TCP_REPAIR_QUEUE, TCP_RECV_QUEUE));
	TKO_CHECK(tko_set(fd, TCP_QUEUE_SEQ, s->rx_seq));
	TKO_CHECK(tko_set(fd, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE));
	TKO_CHECK(tko_set(fd, TCP_QUEUE_SEQ,
		s->tx_seq - (unacked ? unacked->len : 0)));
	TKO_CHECK(tko_set(fd, TCP_REPAIR_QUEUE, TCP_NO_QUEUE));

	TKO_CHECK(bind(fd, &local->s, sockaddru_len(*local)));
	/* no packet is sent in repair mode */
	if (connect(fd, &remote->s, sockaddru_len(*remote)) < 0) {
		/* the remains of a previous run, which was killed? */
		if (errno != EADDRNOTAVAIL || tko_destroy_orphan(local, remote) < 0)
			errno = EADDRNOTAVAIL;
		else
			errno = 0;
		if (errno || connect(fd, &remote->s, sockaddru_len(*remote)) < 0) {
			LM_ERR("cannot recreate the connection: %s (%d)\n",
				strerror(errno), errno);
			goto error;
		}
	}

	opt[n].opt_code = TKO_OPT_MSS;
	opt[n++].opt_val = s->mss;
	/* always, as otherwise the kernel scales our window even if the peer does not
	 * know about it, and it sees a much smaller one */
	opt[n].opt_code = TKO_OPT_WINDOW;
	opt[n++].opt_val = s->opts & TCPI_OPT_WSCALE ?
		s->snd_wscale | (s->rcv_wscale << 16) : 0;
	if (s->opts & TCPI_OPT_SACK) {
		opt[n].opt_code = TKO_OPT_SACK;
		opt[n++].opt_val = 0;
	}
	if (s->opts & TCPI_OPT_TIMESTAMPS) {
		opt[n].opt_code = TKO_OPT_TS;
		opt[n++].opt_val = 0;
	}
	TKO_CHECK(setsockopt(fd, IPPROTO_TCP, TCP_REPAIR_OPTIONS, opt,
		n * sizeof *opt));

	TKO_CHECK(tko_fill_queue(fd, TCP_RECV_QUEUE, unread));

	rcv_nxt = s->rx_seq + (unread ? unread->len : 0);
	w.snd_wl1 = rcv_nxt;
	w.snd_wnd = s->snd_wnd;
	w.max_window = s->max_window < s->snd_wnd ? s->snd_wnd : s->max_window;
	w.rcv_wnd = s->rcv_wnd;
	w.rcv_wup = rcv_nxt;
	TKO_CHECK(setsockopt(fd, IPPROTO_TCP, TCP_REPAIR_WINDOW, &w, sizeof w));

	if (s->opts & TCPI_OPT_TIMESTAMPS) {
		now = tcp_tko_now_ms();
		/* the lowest bit has a special meaning for the kernel */
		s->ts = (s->ts + (uint32_t)(now - s->ts_ms) + TKO_TS_MARGIN) & ~1U;
		s->ts_ms = now;
		TKO_CHECK(tko_set(fd, TCP_TIMESTAMP, s->ts));
	}

	/* the default buffer may be too small, as each packet has its overhead; it
	 * also stops the kernel from tuning it, so do this only if needed */
	if (unacked && unacked->len > 8192)
		TKO_CHECK(setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &sndbuf,
			sizeof sndbuf));
	/* after the timestamp, as these are going to be retransmitted */
	TKO_CHECK(tko_fill_queue(fd, TCP_SEND_QUEUE, unacked));

	TKO_CHECK(tko_repair_off(fd, 0));
	TKO_CHECK(tcp_tko_rebase(fd, s));
	return fd;
error:
	/* do not disturb the peer */
	tko_set(fd, TCP_REPAIR, 1);
	close(fd);
	return -1;
}

void tcp_tko_reset(int fd, int mark)
{
	struct linger l = {.l_onoff = 1, .l_linger = 0};

	tcp_tko_set_mark(fd, mark);
	if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l) < 0)
		LM_ERR("failed to set linger: %s (%d)\n", strerror(errno), errno);
	close(fd);
}

int tcp_tko_get_gaps(int fd, uint64_t *received, uint32_t *out_of_order,
		uint32_t *data_packets, uint32_t *sent)
{
	union tko_tcp_info i;
	socklen_t len = sizeof i;

	memset(&i, 0, sizeof i);
	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &i, &len) < 0)
		return -1;
	*received = i.ti.tcpi_bytes_received;
	*data_packets = i.ti.tcpi_data_segs_in;
	*sent = i.ti.tcpi_segs_out;
	/* zero for the older kernels, then only the other counters are used */
	memcpy(out_of_order, i.raw + TKO_INFO_OOOPACK, sizeof *out_of_order);
	return 0;
}

#else /* __OS_linux */

int tcp_tko_check(void)
{
	LM_ERR("connection takeover is only supported on Linux\n");
	return -1;
}
int tcp_tko_snapshot(int fd, struct tcp_tko_sock *s)
{
	LM_ERR("connection takeover is only supported on Linux\n");
	return -1;
}
int tcp_tko_rx_seq(int fd, const struct tcp_tko_sock *s, uint32_t *seq)
{ return -1; }
int tcp_tko_tx_seq(int fd, const struct tcp_tko_sock *s, uint32_t *seq)
{ return -1; }
int tcp_tko_rebase(int fd, struct tcp_tko_sock *s) { return -1; }
int tcp_tko_freeze(int fd, struct tcp_tko_sock *s, char *buf, int size,
		str *unread, str *unacked)
{ return -1; }
int tcp_tko_unfreeze(int fd) { return -1; }
int tcp_tko_silence(int fd, int on) { return -1; }
int tcp_tko_build(const union sockaddr_union *local,
		const union sockaddr_union *remote, struct tcp_tko_sock *s,
		const str *unread, const str *unacked, int mark)
{ return -1; }
int tcp_tko_set_mark(int fd, int mark) { return -1; }
void tcp_tko_reset(int fd, int mark) { close(fd); }
void tcp_tko_disable(int fd) {}
int tcp_tko_get_gaps(int fd, uint64_t *received, uint32_t *out_of_order,
		uint32_t *data_packets, uint32_t *sent)
{ return -1; }

#endif /* TCP_REPAIR_WINDOW */
