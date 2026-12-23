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


/*
 * Keeps the TCP based connections (TCP, TLS, WS, WSS) of the phones alive
 * when a floating IP is moved to another node.
 *
 * The node owning a connection replicates its state to the cluster; the state
 * is always sent as absolute values, so a newer one simply replaces an older
 * one, no matter if some of them got lost or arrived in another order. The
 * node becoming active rebuilds the sockets out of this state.
 *
 * Who does what:
 *   - TCP main (its IO threads) keeps the records of its connections up to
 *     date in shm, right after each read or write, and queues them;
 *   - the "TCP takeover" process sends the queued records to the cluster and
 *     coordinates the takeover;
 *   - the workers receiving the BIN packets store the records of the others;
 *   - TCP main freezes / rebuilds the sockets, when asked by the process.
 *
 * Locking order: tcp conn lock or write_lock, then a bucket, then the queue.
 * The records are only freed by the "TCP takeover" process.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/capability.h>

#include "../../sr_module.h"
#include "../../dprint.h"
#include "../../ut.h"
#include "../../ipc.h"
#include "../../locking.h"
#include "../../hash_func.h"
#include "../../socket_info.h"
#include "../../bin_interface.h"
#include "../../mem/mem.h"
#include "../../mem/shm_mem.h"
#include "../../net/api_proto.h"
#include "../../net/net_tcp.h"
#include "../../net/tcp_common.h"
#include "../../net/tcp_takeover.h"
#include "../../status_report.h"
#include "../clusterer/api.h"
#include "../tls_mgm/api.h"

extern int is_tcp_main;

#define TKO_BIN_VERSION		1
#define TKO_PKT_RECORDS		1	/* records, until the end of the packet */
#define TKO_PKT_STORED		2	/* a record we asked confirmation for */
#define TKO_PKT_RESYNC_END	3	/* all the records were just sent again */
#define TKO_PKT_HANDOVER	4	/* all the connections were let go */
#define TKO_PKT_RESYNC		5	/* asking for all the records */
#define TKO_PKT_SYNC		6	/* asking how far the other node is ... */
#define TKO_PKT_SYNCED		7	/* ... and its answer */

#define TKO_HASH_SIZE		4096
#define TKO_MAX_SOCKETS		32
#define TKO_MAX_BLOB		(48*1024)	/* must fit in a BIN packet */
#define TKO_MAX_PENDING		(24*1024)
#define TKO_CHUNK_CTL		0x80000000U	/* see struct tcp_async_chunk */
#define TKO_PKT_FLUSH		(16*1024)
#define TKO_PKT_RELEASING	8	/* about to let the connections go */

#define TKO_SYNC_BYTES		(256*1024)	/* a TKO_PKT_SYNC is sent after this much */
#define TKO_SYNC_PKTS		64			/* ... or after this many packets */
#define TKO_PACE_WAIT		500		/* ms, for an answer */
#define TKO_SYNC_WINDOW		4			/* how many of them may wait for an answer */
#define TKO_BATCH			16		/* connections frozen or rebuilt by a job */
#define TKO_MAX_JOBS		32		/* jobs at once, at most one per IO thread */

#define TKO_RELEASE_STEP	5		/* ms between the attempts to freeze ... */
#define TKO_RELEASE_TRIES	40		/* ... the connections still in use */
#define TKO_RELEASE_TURN	10		/* ms, for freezing without any break */
#define TKO_RELEASE_QUICK	5		/* attempts before waiting between them */
#define TKO_HANDOVER_IDLE	500		/* ms, max pause of a handover in progress */
#define TKO_HANDOVER_MAX	2000	/* ms, for a whole handover */
#define TKO_DEAD_WAIT		50		/* ms, for the last packets of a dead node */
#define TKO_DEAD_VALID		10000	/* ms, how long a peer_down command counts */
#define TKO_CONFIRM_PAUSE	1000	/* ms, after nobody confirmed in time */
#define TKO_FROZEN_TIME		30000	/* ms, for the floating IP to be moved */
#define TKO_KEEP_DEAD		30000	/* ms, for the late packets */
#define TKO_RESYNC_GRACE	5000	/* ms, same */
#define TKO_CHECK_PERIOD	2000	/* ms, look for stalled connections ... */
#define TKO_CHECK_TIME		120000	/* ... this long after a takeover */
#define TKO_CHECK_WINDOW	15000	/* ms, between two useless retransmissions */

struct tko_key {
	uint8_t  proto;
	uint8_t  af;
	uint16_t lport;
	uint16_t rport;
	uint8_t  lip[16];
	uint8_t  rip[16];
} __attribute__((packed));

/* everything which changes during the life of a connection */
struct tko_state {
	uint32_t rx;		/* next byte to be received, without the raw ones */
	uint32_t tx;		/* next byte to be sent, including the unacked ones */
	uint64_t rx_rec;
	uint64_t tx_rec;
	uint16_t aliases[TCP_CON_MAX_ALIASES-1];
	uint8_t  aliases_no;
	uint8_t  unsafe;	/* cannot be rebuilt */
} __attribute__((packed));

enum tko_blob {
	TKO_B_SESSION,		/* constant protocol data */
	TKO_B_RAW,			/* received, but not consumed */
	TKO_B_PLAIN,		/* received and decrypted, but not consumed */
	TKO_B_UNACKED,		/* sent, but not acknowledged */
	TKO_B_PENDING,		/* messages about to be sent */
	TKO_BLOBS
};

#define TKO_W_DEL		(1<<0)
#define TKO_W_FINAL		(1<<1)	/* the owner let it go */
#define TKO_W_CONFIRM	(1<<2)	/* the owner waits for a STORED */

/* a record, as sent to the others; followed by the blobs */
struct tko_wire {
	uint8_t  flags;
	struct tko_key key;
	uint64_t inst;
	uint32_t ver;
	uint32_t ttl;
	struct tcp_tko_sock sock;
	struct tko_state st;
	uint32_t len[TKO_BLOBS];
} __attribute__((packed));

struct tko_stored {
	struct tko_key key;
	uint64_t inst;
	uint32_t ver;
} __attribute__((packed));

struct tko_rec {
	struct tko_rec *next;		/* bucket */
	struct tko_rec *qnext;		/* sending queue */
	struct tko_rec *bnext;		/* rebuilding queue */
	struct tko_key key;
	unsigned int hash;
	/* inst identifies the connection (and its current owner), ver its state;
	 * the largest ones always win */
	uint64_t inst;
	uint32_t ver;

	unsigned int local:1;		/* owned by this node */
	unsigned int dead:1;
	unsigned int final:1;		/* frozen, waiting for the new owner */
	unsigned int queued:1;
	unsigned int unhashed:1;	/* replaced by another record */
	unsigned int session_sent:1;
	unsigned int held:1;		/* write suspended, waiting for a STORED */
	unsigned int granted:1;		/* got it */
	unsigned int writing:1;		/* the pending messages are being written */
	unsigned int building:1;	/* local, but the connection is not ready yet */
	unsigned int abandoned:1;	/* could not be frozen; reset, but still in use */
	unsigned int no_session:1;	/* seen without the TLS session */
	unsigned int freezing:1;	/* its connection belongs to a job */

	int src_node;				/* who sent it, if not local */
	uint64_t seen;				/* last time it was changed, ms */
	uint64_t adopted;			/* when we took it over, ms */
	uint32_t held_ver;
	unsigned int expires;		/* ticks */
	struct tcp_tko_sock sock;
	struct tko_state st;
	str blob[TKO_BLOBS];		/* shm */
	struct tcp_connection *c;	/* only for the local ones */
	/* only for TCP main */
	unsigned char skip;			/* still in use, freeze it later */
	unsigned char suspect;		/* seems to miss some data */
	uint64_t check_rx;
	uint32_t check_ooo;
	uint32_t check_segs;
	uint32_t check_sent;
	unsigned int check_hits;
	uint64_t check_since;
};

struct tko_bucket {
	gen_lock_t lock;
	struct tko_rec *first;
};

/* a write which must be resumed if nobody confirms it in time */
struct tko_held {
	struct tko_held *next;
	struct tko_stored id;
	uint64_t deadline;
};

struct tko_shared {
	gen_lock_t lock;			/* for the lists below */
	struct tko_rec *qhead, *qtail;
	struct tko_held *hhead, *htail;
	struct tko_rec *bhead, *btail;

	/* requests for the takeover process */
	volatile int activate;
	volatile int release;
	volatile int resync;
	volatile int ask_resync;
	volatile int check_peers;

	/* cluster state */
	volatile int peer_up;
	volatile int synced;			/* the last TKO_PKT_SYNCED */
	volatile uint64_t no_confirm;	/* do not wait for anybody until then */
	int purge_node;
	uint64_t purge_before, purge_at;

	/* takeover in progress */
	volatile int finals;			/* received so far */
	volatile int finals_total;		/* announced, or -1 */
	volatile uint64_t sign_at;		/* last sign of the old owner, ms */
	volatile uint64_t dead_until;	/* we were told that it is dead */
	volatile int taking;			/* rebuild whatever is handed over */
	volatile int building;			/* not ready yet */
	volatile int build_rpc;			/* already asked TCP main to do it */
	volatile int close_frozen;
	volatile int release_tries;
	volatile int release_busy;		/* -1 while the freezing is running */
	volatile int release_more;		/* it took a break and has to be asked again */
	int release_next, release_cnt;	/* where to continue from, busy so far */
	volatile int released;
	uint64_t started;

	/* how many connections of the others we may have to take over */
	volatile int standby[PROTO_LAST];
	volatile int reserve_busy;		/* TCP main is already preparing for them */
	int reserve_again;

	/* statistics */
	unsigned int taken, failed, handed, stalled, unconfirmed;
	unsigned int last_ms, last_no;
};

static struct tko_bucket *tko_table;
static struct tko_shared *tko;
static int tko_efd = -1;

static struct clusterer_binds c_api;
static str tko_cap = str_init("tcp-takeover");

/* parameters */
static int tko_cluster_id = 0;
static str tko_shtag = {NULL, 0};
static int tko_write_confirm = 0;
static int tko_write_confirm_timeout = 50;
static int tko_handover_timeout = 500;
static int tko_mark = 0;
/* The mark of whatever is closed on purpose. The listeners have it as well, and
 * the kernel uses the mark of the listener when resetting a connection it does
 * not know: this way, the phones still find out about their dead connections
 * as long as we are running. If we are not, there is no listener, so the resets
 * have no mark and the firewall drops them, as somebody else may take over. */
#define TKO_MARK_CLOSE	(tko_mark ? tko_mark + 1 : 0)

/* the protected listeners */
static struct tko_socket {
	char *host;
	int host_len;
	int port;
	int proto;
	const struct socket_info *si;	/* only in TCP main */
} tko_sockets[TKO_MAX_SOCKETS];
static int tko_sockets_no;

static int add_socket_param(modparam_t type, void *val);
static int mod_init(void);
static void tko_process(int rank);
static mi_response_t *mi_status(const mi_params_t *params,
		struct mi_handler *async_hdl);
static mi_response_t *mi_list(const mi_params_t *params,
		struct mi_handler *async_hdl);
static mi_response_t *mi_peer_down(const mi_params_t *params,
		struct mi_handler *async_hdl);

static int tko_main_rpc(ipc_rpc_f *f);
static void tko_build_rpc(int sender, void *param);
static int tko_main_init(void);
static void tko_progress(struct tcp_connection *c, int what);
static int tko_hold(struct tcp_connection *c);
static void tko_attrs(struct tcp_connection *c);
static void tko_closing(struct tcp_connection *c);

static struct tcp_tko_hooks tko_hooks = {
	.main_init = tko_main_init,
	.progress = tko_progress,
	.hold = tko_hold,
	.attrs = tko_attrs,
	.closing = tko_closing,
};

static const param_export_t params[] = {
	{"cluster_id",			INT_PARAM, &tko_cluster_id},
	{"sharing_tag",			STR_PARAM, &tko_shtag.s},
	{"socket",				STR_PARAM|USE_FUNC_PARAM, (void *)add_socket_param},
	{"write_confirm",		INT_PARAM, &tko_write_confirm},
	{"write_confirm_timeout",INT_PARAM, &tko_write_confirm_timeout},
	{"handover_timeout",	INT_PARAM, &tko_handover_timeout},
	{"mark",				INT_PARAM, &tko_mark},
	{0, 0, 0}
};

static const mi_export_t mi_cmds[] = {
	{ "status", 0, 0, 0, {
		{mi_status, {0}},
		{EMPTY_MI_RECIPE}}, {"tcp_takeover_status", 0}},
	{ "list", 0, 0, 0, {
		{mi_list, {0}},
		{EMPTY_MI_RECIPE}}, {"tcp_takeover_list", 0}},
	{ "peer_down", 0, 0, 0, {
		{mi_peer_down, {0}},
		{EMPTY_MI_RECIPE}}, {"tcp_takeover_peer_down", 0}},
	{EMPTY_MI_EXPORT}
};

static const proc_export_t procs[] = {
	{"TCP takeover", 0, 0, tko_process, 1, PROC_FLAG_INITCHILD},
	{0, 0, 0, 0, 0, 0}
};

static const dep_export_t deps = {
	{ /* OpenSIPS module dependencies */
		{ MOD_TYPE_DEFAULT, "clusterer", DEP_ABORT },
		/* only for the TLS and WSS sockets, see tko_check_tls() */
		{ MOD_TYPE_DEFAULT, "tls_mgm", DEP_SILENT },
		{ MOD_TYPE_NULL, NULL, 0 },
	},
	{ /* modparam dependencies */
		{ NULL, NULL },
	},
};

struct module_exports exports = {
	"tcp_takeover",
	MOD_TYPE_DEFAULT,
	MODULE_VERSION,
	DEFAULT_DLFLAGS,
	0,				/* load function */
	&deps,
	0,				/* functions */
	0,				/* async functions */
	params,
	0,				/* statistics */
	mi_cmds,
	0,				/* pseudo-variables */
	0,				/* transformations */
	procs,
	0,				/* pre-init */
	mod_init,
	0,				/* response */
	0,				/* destroy */
	0,				/* child_init */
	0				/* reload confirm */
};


/****************************** helpers *************************************/

#define tko_lock(_h)	lock_get(&tko_table[_h].lock)
#define tko_unlock(_h)	lock_release(&tko_table[_h].lock)

static inline void tko_kick(void)
{
	uint64_t one = 1;

	if (write(tko_efd, &one, sizeof one) < 0 && errno != EAGAIN)
		LM_ERR("failed to wake up the takeover process: %s\n", strerror(errno));
}

static inline uint64_t tko_new_inst(void)
{
	struct timeval tv;

	gettimeofday(&tv, NULL);
	return (uint64_t)tv.tv_sec * 1000000 + tv.tv_usec;
}

static inline unsigned int tko_hash(const struct tko_key *k)
{
	str s = {(char *)k, sizeof *k};

	return core_hash(&s, NULL, TKO_HASH_SIZE);
}

/* the bucket must be locked */
static struct tko_rec *tko_find(const struct tko_key *k, unsigned int h)
{
	struct tko_rec *r;

	for (r = tko_table[h].first; r; r = r->next)
		if (memcmp(&r->key, k, sizeof *k) == 0)
			return r;
	return NULL;
}

static void tko_link(struct tko_rec *r)
{
	r->next = tko_table[r->hash].first;
	tko_table[r->hash].first = r;
}

static void tko_unlink(struct tko_rec *r)
{
	struct tko_rec **p;

	for (p = &tko_table[r->hash].first; *p; p = &(*p)->next)
		if (*p == r) {
			*p = r->next;
			break;
		}
	r->unhashed = 1;
}

static void tko_set_blob(struct tko_rec *r, enum tko_blob b, const str *val)
{
	str *old = &r->blob[b];

	if (old->s) {
		/* these are either keys or messages */
		memset(old->s, 0, old->len);
		shm_free(old->s);
	}
	old->s = NULL;
	old->len = 0;
	if (!val || val->len == 0)
		return;

	old->s = shm_malloc(val->len);
	if (!old->s) {
		LM_ERR("oom for %d bytes\n", val->len);
		/* better reset the connection than continue it from a wrong state */
		r->st.unsafe = 1;
		return;
	}
	memcpy(old->s, val->s, val->len);
	old->len = val->len;
}

static void tko_free_blobs(struct tko_rec *r)
{
	int i;

	for (i = 0; i < TKO_BLOBS; i++)
		tko_set_blob(r, i, NULL);
}

static void tko_free(struct tko_rec *r)
{
	tko_free_blobs(r);
	shm_free(r);
}

/* the bucket must be locked */
static void tko_enqueue(struct tko_rec *r)
{
	int kick;

	if (r->queued)
		return;
	r->queued = 1;
	r->qnext = NULL;

	lock_get(&tko->lock);
	kick = (tko->qhead == NULL);
	if (tko->qtail)
		tko->qtail->qnext = r;
	else
		tko->qhead = r;
	tko->qtail = r;
	lock_release(&tko->lock);

	if (kick)
		tko_kick();
}

static struct tko_rec *tko_dequeue(void)
{
	struct tko_rec *r;

	lock_get(&tko->lock);
	r = tko->qhead;
	if (r) {
		tko->qhead = r->qnext;
		if (!tko->qhead)
			tko->qtail = NULL;
	}
	lock_release(&tko->lock);
	return r;
}

static void tko_conn_key(const struct tcp_connection *c, struct tko_key *k)
{
	memset(k, 0, sizeof *k);
	k->proto = c->type;
	k->af = c->rcv.src_ip.af;
	k->lport = c->rcv.dst_port;
	k->rport = c->rcv.src_port;
	memcpy(k->lip, c->rcv.dst_ip.u.addr, c->rcv.dst_ip.len);
	memcpy(k->rip, c->rcv.src_ip.u.addr, c->rcv.src_ip.len);
}

static void tko_key_ip(const struct tko_key *k, int remote, struct ip_addr *ip)
{
	memset(ip, 0, sizeof *ip);
	ip->af = k->af;
	ip->len = k->af == AF_INET6 ? 16 : 4;
	memcpy(ip->u.addr, remote ? k->rip : k->lip, ip->len);
}

/* only in TCP main */
static const struct tko_socket *tko_get_socket(const struct socket_info *si)
{
	int i;

	for (i = 0; i < tko_sockets_no; i++)
		if (tko_sockets[i].si == si)
			return &tko_sockets[i];
	return NULL;
}

static const struct socket_info *tko_key_socket(const struct tko_key *k)
{
	struct ip_addr ip;
	int i;

	tko_key_ip(k, 0, &ip);
	for (i = 0; i < tko_sockets_no; i++)
		if (tko_sockets[i].si && tko_sockets[i].si->proto == k->proto &&
		tko_sockets[i].si->port_no == k->lport &&
		ip_addr_cmp(&tko_sockets[i].si->address, &ip))
			return tko_sockets[i].si;
	return NULL;
}


/************************* the owner of a connection *************************/

static void tko_fill_attrs(struct tko_rec *r, const struct tcp_connection *c)
{
	int i;

	r->expires = c->lifetime;
	r->st.aliases_no = 0;
	/* the first one is the actual port */
	for (i = 1; i < c->aliases && i < TCP_CON_MAX_ALIASES; i++)
		r->st.aliases[r->st.aliases_no++] = c->con_aliases[i].port;
}

static inline void tko_changed(struct tko_rec *r)
{
	r->ver++;
	r->seen = tcp_tko_now_ms();
	tko_enqueue(r);
}

/* a TLS connection cannot be continued without its keys */
static inline int tko_lacks_session(const struct tko_rec *r)
{
	return (r->key.proto == PROTO_TLS || r->key.proto == PROTO_WSS) &&
		r->blob[TKO_B_SESSION].len == 0;
}

static void tko_set_rx(struct tko_rec *r, uint32_t rx,
		const struct tcp_tko_proto *p)
{
	/* whatever went wrong before, this is a complete state again */
	if (!r->held && !r->writing)
		r->st.unsafe = tko_lacks_session(r);
	r->st.rx = rx - p->raw.len;
	r->st.rx_rec = p->rx_rec;
	tko_set_blob(r, TKO_B_RAW, &p->raw);
	tko_set_blob(r, TKO_B_PLAIN, &p->plain);
	if (p->raw.len + p->plain.len > TKO_MAX_BLOB)
		r->st.unsafe = 1;
}

/* Links the record to the connection, replacing any older one. The previous
 * connection of the same phone may still be waiting to be closed; if it has a
 * suspended write, it is returned, as nobody can confirm that anymore. */
static struct tcp_connection *tko_attach(struct tko_rec *r,
		struct tcp_connection *c)
{
	struct tko_rec *old;
	struct tcp_connection *held = NULL;

	tko_lock(r->hash);
	old = tko_find(&r->key, r->hash);
	if (old) {
		if (old->inst >= r->inst)
			r->inst = old->inst + 1;
		if (old->held) {
			old->held = 0;
			old->granted = 1;
			held = old->c;
		}
		tko_unlink(old);
		tko_enqueue(old); /* to be freed, once its connection is gone */
	}
	r->c = c;
	c->tko = r;
	/* again, as nobody told us about the changes until now */
	tko_fill_attrs(r, c);
	tko_link(r);
	tko_changed(r);
	tko_unlock(r->hash);
	return held;
}

static void tko_new_conn(struct tcp_connection *c)
{
	struct tcp_tko_proto p;
	struct tcp_tko_sock s;
	struct tko_rec *r;
	struct tcp_connection *held;
	int ret;

	memset(&p, 0, sizeof p);

	lock_get(&c->write_lock);
	ret = protos[c->type].net.stream.conn.tko_export ?
		protos[c->type].net.stream.conn.tko_export(c,
			TCP_TKO_RX|TCP_TKO_TX|TCP_TKO_SESSION, &p) : -1;
	if (ret == 1 && tcp_tko_snapshot(c->fd, &s) < 0)
		ret = -1;
	if (ret != 1) {
		lock_release(&c->write_lock);
		LM_DBG("connection %u %s\n", c->id, ret == 0 ?
			"not established yet" : "cannot be protected");
		return;
	}

	r = shm_malloc(sizeof *r);
	if (!r) {
		lock_release(&c->write_lock);
		LM_ERR("oom, connection %u is not protected\n", c->id);
		return;
	}
	memset(r, 0, sizeof *r);
	tko_conn_key(c, &r->key);
	r->hash = tko_hash(&r->key);
	r->inst = tko_new_inst();
	r->local = 1;
	r->sock = s;
	r->st.tx = s.tx_seq;
	r->st.tx_rec = p.tx_rec;
	tko_set_blob(r, TKO_B_SESSION, &p.session);
	tko_set_rx(r, s.rx_seq, &p);
	tko_fill_attrs(r, c);

	if (tko_mark && tcp_tko_set_mark(c->fd, tko_mark) < 0)
		LM_ERR("failed to mark connection %u: %s\n", c->id, strerror(errno));

	held = tko_attach(r, c);
	lock_release(&c->write_lock);
	if (held)
		tcp_tko_resume(held);
	LM_DBG("connection %u is now protected\n", c->id);
}

static void tko_progress(struct tcp_connection *c, int what)
{
	struct tcp_tko_proto p;
	struct tko_rec *r = c->tko;
	uint32_t rx = 0, tx;
	int ret = 1;

	if (!r) {
		/* the snapshot must be done by a reader, as nobody else is allowed
		 * to look at the incoming data */
		if (what == TCP_TKO_RX && (c->flags & F_CONN_ACCEPTED) &&
		tko_get_socket(c->rcv.bind_address))
			tko_new_conn(c);
		return;
	}

	memset(&p, 0, sizeof p);

	lock_get(&c->write_lock);
	if (what == TCP_TKO_RX) {
		ret = protos[c->type].net.stream.conn.tko_export(c, TCP_TKO_RX, &p);
		if (ret == 1 && tcp_tko_rx_seq(c->fd, &r->sock, &rx) < 0)
			ret = -1;
	}
	if (ret == 1) {
		ret = protos[c->type].net.stream.conn.tko_export(c, TCP_TKO_TX, &p);
		if (ret == 1 && tcp_tko_tx_seq(c->fd, &r->sock, &tx) < 0)
			ret = -1;
	}

	tko_lock(r->hash);
	if (ret != 1) {
		if (!r->st.unsafe) {
			LM_ERR("lost track of connection %u\n", c->id);
			r->st.unsafe = 1;
			tko_changed(r);
		}
		goto done;
	}

	if (what == TCP_TKO_TX && c->tko_chunks > 1)
		/* the replicated messages were not completely written, so what we
		 * told the others is still the best place to continue from */
		goto done;

	if (what == TCP_TKO_RX)
		tko_set_rx(r, rx, &p);
	else {
		r->writing = 0;
		tko_set_blob(r, TKO_B_PENDING, NULL);
	}
	if (!r->writing) {
		r->st.tx = tx;
		r->st.tx_rec = p.tx_rec;
	}
	if (c->lifetime > r->expires)
		r->expires = c->lifetime;
	tko_changed(r);
done:
	tko_unlock(r->hash);
	lock_release(&c->write_lock);
}

/* packs the messages waiting to be written; returns how many */
static int tko_pack_pending(struct tcp_connection *c, str *out)
{
	struct tcp_async_chunk *ch;
	uint32_t len;
	int i, n, size = 0;
	char *p;

	for (n = 0; c->async && n < c->async->pending; n++) {
		if (size + sizeof len + c->async->chunks[n]->len > TKO_MAX_PENDING)
			break;
		size += sizeof len + c->async->chunks[n]->len;
	}
	out->s = NULL;
	out->len = 0;
	if (n == 0)
		return 0;

	out->s = shm_malloc(size);
	if (!out->s) {
		LM_ERR("oom for %d pending bytes\n", size);
		return 0;
	}
	out->len = size;
	for (p = out->s, i = 0; i < n; i++) {
		ch = c->async->chunks[i];
		len = ch->len;
		if (ch->ctl)
			len |= TKO_CHUNK_CTL;
		memcpy(p, &len, sizeof len);
		len = ch->len;
		memcpy(p + sizeof len, ch->buf, len);
		p += sizeof len + len;
	}
	return n;
}

/*
 * Before writing anything, make sure that somebody else knows about it. If
 * this node dies, the new owner writes the very same bytes at the very same
 * position: whatever the phone already got is simply ignored by its TCP stack
 * and, as the data is the same, the TLS nonces are not used for anything else.
 */
static int tko_hold(struct tcp_connection *c)
{
	struct tko_rec *r = c->tko;
	struct tko_held *h = NULL;
	struct tcp_tko_proto p;
	uint32_t tx;
	str pending = {NULL, 0};
	int n, kick;

	lock_get(&c->write_lock);

	tko_lock(r->hash);
	if (r->granted) {
		r->granted = 0;
		r->writing = 1;
		tko_unlock(r->hash);
		goto write;
	}
	tko_unlock(r->hash);

	/* continue what was already granted */
	if (c->tko_chunks > 1)
		goto write;

	c->tko_chunks = 0;
	if (!tko_write_confirm || !tko->peer_up || r->st.unsafe || r->unhashed ||
	r->abandoned ||
	tcp_tko_now_ms() < tko->no_confirm)
		goto write;

	n = tko_pack_pending(c, &pending);
	if (n == 0)
		goto write;
	h = shm_malloc(sizeof *h);
	memset(&p, 0, sizeof p);
	if (!h || protos[c->type].net.stream.conn.tko_export(c,
	TCP_TKO_TX, &p) != 1 || tcp_tko_tx_seq(c->fd, &r->sock, &tx) < 0) {
		if (h)
			shm_free(h);
		shm_free(pending.s);
		goto write;
	}
	c->tko_chunks = n + 1;

	tko_lock(r->hash);
	r->st.tx = tx;
	r->st.tx_rec = p.tx_rec;
	tko_set_blob(r, TKO_B_PENDING, NULL);
	r->blob[TKO_B_PENDING] = pending;
	r->held = 1;
	r->held_ver = r->ver + 1;
	h->next = NULL;
	h->id.key = r->key;
	h->id.inst = r->inst;
	h->id.ver = r->held_ver;
	h->deadline = tcp_tko_now_ms() + tko_write_confirm_timeout;

	lock_get(&tko->lock);
	kick = (tko->hhead == NULL);
	if (tko->htail)
		tko->htail->next = h;
	else
		tko->hhead = h;
	tko->htail = h;
	lock_release(&tko->lock);

	tko_changed(r);
	tko_unlock(r->hash);
	lock_release(&c->write_lock);
	if (kick)
		tko_kick();
	return 1;

write:
	lock_release(&c->write_lock);
	return 0;
}

/* somebody has our record, or we are not waiting for it anymore */
static void tko_grant(const struct tko_stored *id, int timeout)
{
	struct tcp_connection *c = NULL;
	struct tko_rec *r;
	unsigned int h = tko_hash(&id->key);

	tko_lock(h);
	r = tko_find(&id->key, h);
	if (r && r->local && r->inst == id->inst && r->held &&
	(int32_t)(id->ver - r->held_ver) >= 0) {
		r->held = 0;
		r->granted = 1;
		/* the suspended write still has a reference to it */
		c = r->c;
		if (timeout) {
			tko->unconfirmed++;
			/* most likely it is dead, but we did not find out yet */
			tko->no_confirm = tcp_tko_now_ms() + TKO_CONFIRM_PAUSE;
		}
	}
	tko_unlock(h);

	if (c)
		tcp_tko_resume(c);
}

static void tko_attrs(struct tcp_connection *c)
{
	struct tko_rec *r = c->tko;

	tko_lock(r->hash);
	tko_fill_attrs(r, c);
	tko_changed(r);
	tko_unlock(r->hash);
}

static void tko_closing(struct tcp_connection *c)
{
	struct tko_rec *r = c->tko;

	if (sr_get_core_status() == STATE_TERMINATING)
		/* it only fails because the other processes are gone; do not say
		 * anything, as somebody else may take over */
		tcp_tko_disable(c->fd);
	else if (tko_mark)
		/* this is on purpose, so let the peer know about it */
		tcp_tko_set_mark(c->fd, TKO_MARK_CLOSE);

	tko_lock(r->hash);
	c->tko = NULL;
	r->c = NULL;
	r->dead = 1;
	tko_free_blobs(r);
	tko_changed(r);
	tko_unlock(r->hash);
}


/**************************** handover (TCP main) ****************************/

/*
 * While this node is not the active one, the protected listeners ignore all
 * the packets. Otherwise, if the floating IP is moved before the connections
 * are rebuilt, the kernel would reset the ones the phones are using.
 */
static void tko_silence_listeners(int on)
{
	int i;

	for (i = 0; i < tko_sockets_no; i++)
		if (tko_sockets[i].si->socket >= 0 &&
		tcp_tko_silence(tko_sockets[i].si->socket, on) < 0)
			LM_ERR("failed to %s listener %.*s: %s\n",
				on ? "silence" : "enable", tko_sockets[i].si->sock_str.len,
				tko_sockets[i].si->sock_str.s, strerror(errno));
}

/* the sockets which were handed over; they are kept for a while, as they
 * ignore everything, while the kernel resets the unknown connections */
static struct tko_frozen {
	struct tko_frozen *next;
	int fd;
	uint64_t since;
} *tko_frozen;

static void tko_close_frozen(uint64_t before)
{
	struct tko_frozen **p = &tko_frozen, *f;

	while ((f = *p) != NULL) {
		if (f->since > before) {
			p = &f->next;
			continue;
		}
		*p = f->next;
		/* no packet is sent, as it is still in repair mode */
		close(f->fd);
		pkg_free(f);
	}
}

/* Freezing a connection is done by the IO threads of TCP main, a few at once. */
struct tko_freeze_job {
	int n;
	struct tko_rec *r[TKO_BATCH];
	struct tcp_connection *c[TKO_BATCH];
	int fd[TKO_BATCH];			/* of the frozen ones, or -1 */
};
static struct tko_freeze_job *tko_fjob;	/* being filled */
static int tko_fjobs;			/* still running */
static int tko_scanning;		/* there may be more of them */
static int tko_scan_paused;		/* enough jobs for now */
static int tko_quick_tries;
static struct tcp_connection *tko_dropped;	/* frozen, but not released */

/* nobody else has access to the connection anymore; returns the frozen socket */
static int tko_freeze_conn(struct tko_rec *r, struct tcp_connection *c)
{
	struct tcp_tko_proto p;
	struct tcp_tko_sock s;
	str unread = {NULL, 0}, unacked = {NULL, 0}, raw;
	char buf[TKO_MAX_BLOB];
	int ok = 0, gone = 0, fd = -1;

	memset(&p, 0, sizeof p);
	memset(&s, 0, sizeof s);
	raw.s = buf;
	raw.len = 0;
	if (protos[c->type].net.stream.conn.tko_export(c,
	TCP_TKO_RX|TCP_TKO_TX, &p) == 1 &&
	p.raw.len + p.plain.len <= TKO_MAX_BLOB) {
		/* the unread data comes right after the one we already have */
		if (p.raw.len)
			memcpy(buf, p.raw.s, p.raw.len);
		gone = tcp_tko_freeze(c->fd, &s, buf + p.raw.len,
			TKO_MAX_BLOB - p.raw.len - p.plain.len, &unread, &unacked);
		if (gone == 0) {
			raw.len = p.raw.len + unread.len;
			ok = !tko_lacks_session(r);
		}
	}

	tko_lock(r->hash);
	r->c = NULL;
	r->freezing = 0;
	c->tko = NULL;
	if (ok) {
		r->st.unsafe = 0;
		r->sock = s;
		r->st.rx = s.rx_seq - p.raw.len;
		r->st.rx_rec = p.rx_rec;
		r->st.tx = s.tx_seq;
		r->st.tx_rec = p.tx_rec;
		tko_set_blob(r, TKO_B_RAW, &raw);
		tko_set_blob(r, TKO_B_PLAIN, &p.plain);
		tko_set_blob(r, TKO_B_UNACKED, &unacked);
		tko_set_blob(r, TKO_B_PENDING, NULL);
		tko_fill_attrs(r, c);
		r->final = 1;
		ok = !r->st.unsafe; /* out of memory */
	}
	if (!ok) {
		r->final = 0;
		r->dead = 1;
		tko_free_blobs(r);
	}
	tko_changed(r);
	tko_unlock(r->hash);

	if (ok) {
		fd = c->fd;
	} else {
		if (gone > 0)
			LM_DBG("connection %u was closed by the peer\n", c->id);
		else
			LM_ERR("cannot hand over connection %u, resetting it\n", c->id);
		tcp_tko_unfreeze(c->fd);
		tcp_tko_reset(c->fd, TKO_MARK_CLOSE);
	}
	c->fd = -1;
	return fd;
}

static int tko_freeze_run(void *param)
{
	struct tko_freeze_job *j = param;
	int i;

	for (i = 0; i < j->n; i++)
		j->fd[i] = tko_freeze_conn(j->r[i], j->c[i]);
	return 0;
}

static void tko_release_rpc(int sender, void *param);

static int tko_drop_run(void *param)
{
	struct tcp_connection *c = param, *next;

	for (; c; c = next) {
		next = c->id_next;
		c->id_next = NULL;
		tcp_tko_drop(c);
	}
	return 0;
}

static void tko_release_end(void)
{
	struct tcp_connection *c;

	if (tko_scanning || tko_fjobs)
		return;

	/* most of the busy ones only had a message in progress */
	if (tko->release_cnt && tko_quick_tries < TKO_RELEASE_QUICK &&
	tko->release_tries < TKO_RELEASE_TRIES &&
	tko_main_rpc(tko_release_rpc) == 0) {
		tko_quick_tries++;
		return;
	}
	tko_quick_tries = 0;
	tko->release_busy = tko->release_cnt;
	tko_kick();

	/* releasing the memory is as slow as freezing the sockets, but nobody is
	 * waiting for it */
	c = tko_dropped;
	tko_dropped = NULL;
	if (c && tcp_tko_run(tko_drop_run, NULL, c) < 0)
		tko_drop_run(c);
}

/* continue after everything else which is waiting for us, like sending the records */
static void tko_release_later(void)
{
	if (tko_main_rpc(tko_release_rpc) < 0) {
		__sync_synchronize();
		tko->release_more = 1;
		tko_kick();
	}
}

static void tko_freeze_done(void *param)
{
	struct tko_freeze_job *j = param;
	struct tko_frozen *f;
	int i;

	for (i = 0; i < j->n; i++) {
		j->c[i]->id_next = tko_dropped;
		tko_dropped = j->c[i];
		if (j->fd[i] < 0)
			continue;
		tko->handed++;
		tko->released++;
		f = pkg_malloc(sizeof *f);
		if (!f) {
			LM_ERR("oom\n");
			close(j->fd[i]);
			continue;
		}
		f->fd = j->fd[i];
		f->since = tcp_tko_now_ms();
		f->next = tko_frozen;
		tko_frozen = f;
	}
	pkg_free(j);
	tko_fjobs--;
	if (tko_scan_paused) {
		tko_scan_paused = 0;
		tko_release_later();
	} else
		tko_release_end();
}

static void tko_freeze_start(void)
{
	struct tko_freeze_job *j = tko_fjob;

	if (!j)
		return;
	tko_fjob = NULL;
	tko_fjobs++;
	if (tcp_tko_run(tko_freeze_run, tko_freeze_done, j) < 0) {
		tko_freeze_run(j);
		tko_freeze_done(j);
	}
}

/* returns -1 if the connection is in use and it has to be retried */
static int tko_release_conn(struct tko_rec *r, struct tcp_connection *c)
{
	if (!tko_fjob) {
		tko_fjob = pkg_malloc(sizeof *tko_fjob);
		if (!tko_fjob) {
			LM_ERR("oom\n");
			return -1;
		}
		tko_fjob->n = 0;
	}
	if (tcp_tko_detach(c) < 0)
		return -1;

	tko_lock(r->hash);
	r->freezing = 1;
	tko_unlock(r->hash);
	tko_fjob->r[tko_fjob->n] = r;
	tko_fjob->c[tko_fjob->n] = c;
	if (++tko_fjob->n == TKO_BATCH)
		tko_freeze_start();
	return 0;
}

/* TCP main also sends the records to the new owner, which believes that we are
 * dead if it gets nothing for a while, so do not keep it busy for too long */
static void tko_release_rpc(int sender, void *param)
{
	struct tcp_connection *c;
	struct tko_rec *r;
	unsigned int h;
	uint64_t start = tcp_tko_now_ms();
	int busy = 0, max;

	/* the IO threads also send the records, so do not fill their queue */
	max = tcp_tko_threads() - 2;
	if (max < 1)
		max = 1;

	if (tko->release_next == 0) {
		tko_silence_listeners(1);
		tko->release_cnt = 0;
		tko_scanning = 1;
	}

	for (h = tko->release_next; h < TKO_HASH_SIZE; h++) {
		if (tko_fjobs >= max) {
			/* continued by the first one which ends */
			tko->release_cnt += busy;
			tko->release_next = h;
			tko_scan_paused = 1;
			return;
		}
		if (tcp_tko_now_ms() - start >= TKO_RELEASE_TURN) {
			tko->release_cnt += busy;
			tko->release_next = h;
			tko_freeze_start();
			tko_release_later();
			return;
		}
again:
		tko_lock(h);
		for (r = tko_table[h].first; r; r = r->next) {
			if (!r->local || !r->c || r->skip || r->freezing)
				continue;
			c = r->c;
			if (r->abandoned || tcp_tko_broken(c)) {
				r->skip = 1;
				continue;
			}
			/* the record goes away only after losing its connection and
			 * the connection only goes away by our hand */
			tko_unlock(h);
			if (tko_release_conn(r, c) < 0) {
				busy++;
				r->skip = 1;
				if (tko->release_tries >= TKO_RELEASE_TRIES) {
					/* there is something we cannot hand over, most likely
					 * because the phone stopped reading for a while: make it
					 * connect again, instead of continuing with a hole */
					tcp_tko_abandon(c, TKO_MARK_CLOSE);
					tko_lock(h);
					r->abandoned = 1;
					tko_changed(r);
					tko_unlock(h);
				}
			}
			goto again;
		}
		for (r = tko_table[h].first; r; r = r->next)
			r->skip = 0;
		tko_unlock(h);
	}

	tko->release_next = 0;
	tko->release_cnt += busy;
	tko_freeze_start();
	tko_scanning = 0;
	tko_release_end();
}


/**************************** takeover (TCP main) ****************************/

static int tko_add_pending(struct tcp_connection *c, const str *pending)
{
	uint32_t len, ctl;
	int off;

	for (off = 0; off + (int)sizeof len <= pending->len; off += len) {
		memcpy(&len, pending->s + off, sizeof len);
		off += sizeof len;
		ctl = len & TKO_CHUNK_CTL;
		len &= ~TKO_CHUNK_CTL;
		if (len > pending->len - off)
			return -1;
		/* nobody else has access to the connection yet */
		if (tcp_async_add_chunk(c, pending->s + off, len, 0) < 0)
			return -1;
		if (ctl)
			c->async->chunks[c->async->pending - 1]->ctl = 1;
	}
	return 0;
}

/* the record is already ours, so nobody else is changing it */
/* runs in an IO thread */
static struct tcp_connection *tko_takeover_conn(struct tko_rec *r)
{
	const struct socket_info *si;
	struct tcp_connection *c = NULL;
	struct tcp_tko_sock s;
	struct tcp_tko_proto p;
	union sockaddr_union local, remote;
	struct ip_addr ip;
	unsigned int now;
	int fd = -1, ttl;

	si = tko_key_socket(&r->key);
	if (!si) {
		LM_ERR("no protected socket for the connection\n");
		goto error;
	}

	tko_key_ip(&r->key, 0, &ip);
	init_su(&local, &ip, r->key.lport);
	tko_key_ip(&r->key, 1, &ip);
	init_su(&remote, &ip, r->key.rport);

	s = r->sock;
	s.rx_seq = r->st.rx;
	s.tx_seq = r->st.tx;
	fd = tcp_tko_build(&local, &remote, &s, &r->blob[TKO_B_RAW],
		&r->blob[TKO_B_UNACKED], tko_mark);
	if (fd < 0)
		goto error;

	if (r->st.unsafe) {
		LM_INFO("the state of the connection is not complete\n");
		goto error;
	}

	memset(&p, 0, sizeof p);
	p.rx_rec = r->st.rx_rec;
	p.tx_rec = r->st.tx_rec;
	p.session = r->blob[TKO_B_SESSION];
	p.plain = r->blob[TKO_B_PLAIN];

	now = get_ticks();
	ttl = r->expires > now ? r->expires - now : 0;
	c = tcp_tko_adopt(fd, &remote, si, &p, ttl);
	if (!c)
		goto error;

	tko_lock(r->hash);
	r->sock = s;
	r->c = c;
	c->tko = r;
	r->inst++;
	r->ver = 0;
	r->adopted = tcp_tko_now_ms();
	r->check_rx = 0;
	r->check_ooo = 0;
	r->check_segs = 0;
	r->check_hits = 0;
	r->suspect = 0;
	r->final = 0;
	r->session_sent = 0;
	r->held = r->granted = r->writing = 0;
	r->st.tx = s.tx_seq;
	tko_set_blob(r, TKO_B_UNACKED, NULL);
	tko_changed(r);
	tko_unlock(r->hash);

	if (tko_add_pending(c, &r->blob[TKO_B_PENDING]) < 0)
		LM_ERR("failed to resend the last messages on connection %u\n", c->id);
	return c;

error:
	ip.af = 0;
	tko_key_ip(&r->key, 1, &ip);
	LM_ERR("cannot take over the %s connection of %s:%d%s\n",
		protos[r->key.proto].name, ip_addr2a(&ip), r->key.rport,
		fd >= 0 ? ", resetting it" : "");
	/* the phone will come back sooner this way */
	if (fd >= 0)
		tcp_tko_reset(fd, TKO_MARK_CLOSE);
	tko_lock(r->hash);
	r->building = 0;
	r->dead = 1;
	r->inst++;
	tko_free_blobs(r);
	tko_changed(r);
	tko_unlock(r->hash);
	return NULL;
}

static struct tko_job {
	int busy;
	int n;
	struct tko_rec *r[TKO_BATCH];
	struct tcp_connection *c[TKO_BATCH];
} tko_jobs[TKO_MAX_JOBS];

static int tko_job_run(void *param)
{
	struct tko_job *j = param;
	int i;

	for (i = 0; i < j->n; i++)
		j->c[i] = tko_takeover_conn(j->r[i]);
	return 0;
}

static void tko_job_done(void *param);

/* gives something to do to a job, if there is anything */
static int tko_job_start(struct tko_job *j)
{
	struct tko_rec *r;

	j->n = 0;
	lock_get(&tko->lock);
	while (j->n < TKO_BATCH && (r = tko->bhead) != NULL) {
		tko->bhead = r->bnext;
		if (!tko->bhead)
			tko->btail = NULL;
		j->r[j->n++] = r;
	}
	lock_release(&tko->lock);

	j->busy = j->n > 0;
	if (!j->busy)
		return 0;
	if (tcp_tko_run(tko_job_run, tko_job_done, j) < 0) {
		LM_ERR("cannot use the IO threads, rebuilding %d connections here\n",
			j->n);
		tko_job_run(j);
		tko_job_done(j);
	}
	return 1;
}

static void tko_job_done(void *param)
{
	struct tko_job *j = param;
	struct tko_rec *r;
	unsigned short aliases[TCP_CON_MAX_ALIASES-1];
	int i, k, aliases_no, left;

	for (i = 0; i < j->n; i++) {
		if (!j->c[i]) {
			/* the record was given to the takeover process, which frees it
			 * after telling the others about it */
			tko->failed++;
			continue;
		}
		r = j->r[i];
		tko_lock(r->hash);
		r->building = 0;
		aliases_no = r->st.aliases_no;
		for (k = 0; k < aliases_no; k++)
			aliases[k] = r->st.aliases[k];
		tko_unlock(r->hash);

		tko->taken++;
		tko->last_no++;
		tcp_tko_start(j->c[i], aliases, aliases_no);
	}

	lock_get(&tko->lock);
	left = tko->building -= j->n;
	lock_release(&tko->lock);
	if (left == 0)
		tko_kick();
	else
		tko_job_start(j);
	if (left == 0)
		j->busy = 0;
}

static void tko_build_rpc(int sender, void *param)
{
	int i, max = tcp_tko_threads();

	tko->build_rpc = 0;
	__sync_synchronize();

	/* we may get back the very same connections */
	if (tko->close_frozen) {
		tko->close_frozen = 0;
		tko_close_frozen((uint64_t)-1);
	}

	for (i = 0; i < max && i < TKO_MAX_JOBS; i++)
		if (!tko_jobs[i].busy && !tko_job_start(&tko_jobs[i]))
			break;
}

/* The memory for the connections we may have to take over is allocated in advance,
 * see tcp_tko_reserve(). */
static int tko_reserve_run(void *param)
{
	int i;

	for (i = 0; i < PROTO_LAST; i++)
		if (tcp_tko_reserve(i, tko->standby[i], &tko->taking) < 0) {
			LM_WARN("not enough shared memory for taking over the connections "
				"of the other node\n");
			break;
		}
	tko->reserve_busy = 0;
	return 0;
}

static void tko_reserve_rpc(int sender, void *param)
{
	if (tcp_tko_run(tko_reserve_run, NULL, NULL) < 0)
		tko->reserve_busy = 0;
}

/* everything was rebuilt */
static void tko_takeover_end_rpc(int sender, void *param)
{
	if (c_api.shtag_get(&tko_shtag, tko_cluster_id) == SHTAG_STATE_ACTIVE)
		tko_silence_listeners(0);
	tko->last_ms = tcp_tko_now_ms() - tko->started;
	LM_INFO("took over %u connections in %u ms\n", tko->last_no, tko->last_ms);
}

/*
 * If the previous owner died after acknowledging some data, but before
 * telling us about it, there is a hole in the stream which nobody can fill.
 * The phone cannot see this, so reset these connections.
 *
 * It may also have sent something without telling us (only if nobody confirmed
 * it in time or if the confirmations are disabled). As the phone acknowledges
 * data which we never sent, our kernel drops all its packets, without a word.
 */
static void tko_check_rpc(int sender, void *param)
{
	struct tcp_connection *c;
	struct tko_rec *r;
	uint64_t now = tcp_tko_now_ms(), rx;
	uint32_t ooo, segs, sent;
	unsigned int h;

	tko_close_frozen(now - TKO_FROZEN_TIME);

	for (h = 0; h < TKO_HASH_SIZE; h++) {
		c = NULL;
		tko_lock(h);
		for (r = tko_table[h].first; r; r = r->next) {
			if (!r->local || !r->c || !r->adopted || r->freezing ||
			now - r->adopted > TKO_CHECK_TIME)
				continue;
			if (tcp_tko_get_gaps(r->c->fd, &rx, &ooo, &segs,
			&sent) < 0)
				continue;
			if (r->check_rx != rx) {
				r->check_rx = rx;
				r->check_ooo = ooo;
				r->check_segs = segs;
				r->check_hits = 0;
				r->suspect = 0;
			} else if (r->suspect) {
				/* still not received, after a whole period */
				c = r->c;
				break;
			} else if (ooo > r->check_ooo) {
				r->suspect = 1;
			} else if (sent != r->check_sent) {
				/* the kernel answers to the keepalives and to what it already
				 * has, but not to what it does not understand */
				r->check_segs = segs;
			} else if (segs != r->check_segs) {
				r->check_segs = segs;
				if (r->check_hits && now - r->check_since > TKO_CHECK_WINDOW)
					r->check_hits = 0;
				if (r->check_hits++ == 0)
					r->check_since = now;
				else {
					c = r->c;
					break;
				}
			}
			r->check_sent = sent;
		}
		tko_unlock(h);

		/* one per bucket is enough, the others are left for later */
		if (c && tcp_tko_detach(c) == 0) {
			LM_INFO("connection %u of %s:%d cannot be continued, resetting it\n",
				c->id, ip_addr2a(&c->rcv.src_ip), c->rcv.src_port);
			tko->stalled++;
			tko_closing(c);
			tcp_tko_reset(c->fd, TKO_MARK_CLOSE);
			c->fd = -1;
			tcp_tko_drop(c);
		}
	}
}


/****************************** receiving ***********************************/

/* The connections are rebuilt by the IO threads of TCP main, a few at once. The
 * bucket must be locked; from here on, nobody else touches the record. */
static void tko_build_add(struct tko_rec *r)
{
	r->local = 1;
	r->building = 1;
	r->bnext = NULL;
	lock_get(&tko->lock);
	if (tko->btail)
		tko->btail->bnext = r;
	else
		tko->bhead = r;
	tko->btail = r;
	tko->building++;
	lock_release(&tko->lock);
}

static void tko_build_start(void)
{
	if (tko->bhead && __sync_bool_compare_and_swap(&tko->build_rpc, 0, 1) &&
	tko_main_rpc(tko_build_rpc) < 0)
		tko->build_rpc = 0;
}

/* returns 1 if we have this state (or a newer one) */
static int tko_store(const struct tko_wire *w, char *data, int src_node)
{
	struct tko_rec *r;
	unsigned int h;
	uint64_t now = tcp_tko_now_ms();
	str blob[TKO_BLOBS];
	int i, newer, ret = 0;

	for (i = 0; i < TKO_BLOBS; i++) {
		blob[i].s = data;
		blob[i].len = w->len[i];
		data += w->len[i];
	}

	h = tko_hash(&w->key);
	tko_lock(h);
	r = tko_find(&w->key, h);

	if (r && r->local) {
		if (r->c || r->building || r->inst >= w->inst) {
			LM_DBG("ignoring a record for one of our connections\n");
			goto done;
		}
		/* we are not using it anymore */
		tko_unlink(r);
		tko_enqueue(r);
		r = NULL;
	}

	if (r) {
		newer = w->inst > r->inst ||
			(w->inst == r->inst && (int32_t)(w->ver - r->ver) > 0);
		if (!newer) {
			ret = 1;
			/* the constant part is sent only once and it may be late */
			if (w->inst == r->inst && !r->dead && blob[TKO_B_SESSION].len &&
			!r->blob[TKO_B_SESSION].len)
				tko_set_blob(r, TKO_B_SESSION, &blob[TKO_B_SESSION]);
			goto done;
		}
		if (w->inst != r->inst)
			tko_free_blobs(r);
	} else {
		r = shm_malloc(sizeof *r);
		if (!r) {
			LM_ERR("oom for a connection record\n");
			goto done;
		}
		memset(r, 0, sizeof *r);
		r->key = w->key;
		r->hash = h;
		tko_link(r);
	}

	r->inst = w->inst;
	r->ver = w->ver;
	r->src_node = src_node;
	r->seen = now;
	r->dead = (w->flags & TKO_W_DEL) ? 1 : 0;
	ret = 1;
	if (r->dead) {
		tko_free_blobs(r);
		goto done;
	}
	r->final = (w->flags & TKO_W_FINAL) ? 1 : 0;
	r->expires = get_ticks() + w->ttl;
	r->sock = w->sock;
	r->sock.ts_ms = now; /* the other clock means nothing here */
	r->st = w->st;
	for (i = 0; i < TKO_BLOBS; i++)
		if (i != TKO_B_SESSION || blob[i].len)
			tko_set_blob(r, i, &blob[i]);
	/* we are the new owner and nobody else is using it */
	if (r->final && tko->taking)
		tko_build_add(r);
done:
	tko_unlock(h);

	if (w->flags & TKO_W_FINAL) {
		tko->sign_at = now;
		__sync_fetch_and_add(&tko->finals, 1);
	}
	return ret;
}

static void tko_send_stored(const struct tko_stored *id, int node)
{
	bin_packet_t pkt;
	str s = {(char *)id, sizeof *id};

	if (bin_init(&pkt, &tko_cap, TKO_PKT_STORED, TKO_BIN_VERSION, 0) < 0) {
		LM_ERR("failed to build packet\n");
		return;
	}
	if (bin_push_str(&pkt, &s) < 0 ||
	c_api.send_to(&pkt, tko_cluster_id, node) != CLUSTERER_SEND_SUCCESS)
		LM_ERR("failed to confirm a record to node %d\n", node);
	bin_free_packet(&pkt);
}

static void tko_send_synced(int seq, int node)
{
	bin_packet_t pkt;

	if (bin_init(&pkt, &tko_cap, TKO_PKT_SYNCED, TKO_BIN_VERSION, 0) < 0) {
		LM_ERR("failed to build packet\n");
		return;
	}
	if (bin_push_int(&pkt, seq) < 0 ||
	c_api.send_to(&pkt, tko_cluster_id, node) != CLUSTERER_SEND_SUCCESS)
		LM_ERR("failed to answer node %d\n", node);
	bin_free_packet(&pkt);
}

static void tko_receive(bin_packet_t *pkt)
{
	struct tko_wire w;
	struct tko_stored id;
	uint64_t total;
	str s;
	int i, n;

	ensure_bin_version(pkt, TKO_BIN_VERSION);

	/* it may have been restarted before the cluster noticed it was down */
	tko->peer_up = 1;

	switch (pkt->type) {
	case TKO_PKT_RECORDS:
		if (bin_pop_int(pkt, &n) < 0)
			goto bad;
		while (n-- > 0) {
			if (bin_pop_str(pkt, &s) != 0 || s.len < (int)sizeof w)
				goto bad;
			memcpy(&w, s.s, sizeof w);
			for (total = sizeof w, i = 0; i < TKO_BLOBS; i++)
				total += w.len[i];
			if (total != s.len || w.st.aliases_no > TCP_CON_MAX_ALIASES-1 ||
			(w.key.af != AF_INET && w.key.af != AF_INET6) ||
			(w.key.proto != PROTO_TCP && w.key.proto != PROTO_TLS &&
			w.key.proto != PROTO_WS && w.key.proto != PROTO_WSS))
				goto bad;
			if (tko_store(&w, s.s + sizeof w, pkt->src_id) &&
			(w.flags & TKO_W_CONFIRM)) {
				id.key = w.key;
				id.inst = w.inst;
				id.ver = w.ver;
				tko_send_stored(&id, pkt->src_id);
			}
		}
		/* even if the takeover has just ended */
		tko_build_start();
		/* may be the last one we were waiting for */
		if (tko->finals_total >= 0)
			tko_kick();
		break;
	case TKO_PKT_STORED:
		if (bin_pop_str(pkt, &s) != 0 || s.len != sizeof id)
			goto bad;
		memcpy(&id, s.s, sizeof id);
		tko_grant(&id, 0);
		break;
	case TKO_PKT_RESYNC_END:
		/* whatever was not sent does not exist anymore, but some of the
		 * records may still be on their way through other processes */
		if (bin_pop_int(pkt, &n) < 0)
			goto bad;
		lock_get(&tko->lock);
		tko->purge_node = pkt->src_id;
		tko->purge_before = tcp_tko_now_ms() - n - 1000;
		tko->purge_at = tcp_tko_now_ms() + TKO_RESYNC_GRACE;
		lock_release(&tko->lock);
		break;
	case TKO_PKT_RESYNC:
		tko->resync = 1;
		tko_kick();
		break;
	case TKO_PKT_RELEASING:
		tko->sign_at = tcp_tko_now_ms();
		/* we may have not waited enough for it, or we were active all along */
		if (!tko->taking &&
		c_api.shtag_get(&tko_shtag, tko_cluster_id) == SHTAG_STATE_ACTIVE)
			tko->activate = 1;
		tko_kick();
		break;
	case TKO_PKT_SYNC:
		if (bin_pop_int(pkt, &n) < 0)
			goto bad;
		tko_send_synced(n, pkt->src_id);
		break;
	case TKO_PKT_SYNCED:
		if (bin_pop_int(pkt, &n) < 0)
			goto bad;
		tko->synced = n;
		break;
	case TKO_PKT_HANDOVER:
		if (bin_pop_int(pkt, &n) < 0)
			goto bad;
		tko->sign_at = tcp_tko_now_ms();
		tko->finals_total = n;
		tko_kick();
		break;
	default:
		LM_WARN("unknown packet type %d\n", pkt->type);
	}
	return;
bad:
	LM_ERR("malformed packet from node %d\n", pkt->src_id);
}

static int tko_check_peers(void)
{
	clusterer_node_t *nodes;

	nodes = c_api.get_nodes(tko_cluster_id);
	if (!nodes)
		return 0;
	c_api.free_nodes(nodes);
	return 1;
}

static void tko_cluster_event(enum clusterer_event ev, int node_id)
{
	switch (ev) {
	case CLUSTER_NODE_UP:
		tko->peer_up = 1;
		/* the other side may not even know that we were restarted */
		tko->resync = 1;
		tko->ask_resync = 1;
		tko_kick();
		break;
	case CLUSTER_NODE_DOWN:
		/* the list of nodes may be locked by our caller */
		tko->check_peers = 1;
		tko_kick();
		break;
	default:
		break;
	}
}

static void tko_tag_changed(str *tag, int state, int c_id, void *param)
{
	if (state == SHTAG_STATE_ACTIVE)
		tko->activate = 1;
	else
		tko->release = 1;
	tko_kick();
}


/*************************** the takeover process ****************************/

static bin_packet_t tko_pkt;
static int tko_pkt_no;			/* where the number of records is stored */
static int tko_pkt_recs;
static int tko_pkt_len;
static char *tko_buf;

static void tko_send_int(int type, int val);
static void tko_check_held(uint64_t now);

/* Many connections at once (a handover or a resync) are sent faster than the
 * other node reads them. The link between the nodes is closed if too much
 * waits to be written, so give the other node the time to catch up. */
static void tko_pace(int len)
{
	static int seq, bytes, pkts;
	static uint64_t pause;
	uint64_t now, start;

	bytes += len;
	if (++pkts < TKO_SYNC_PKTS && bytes < TKO_SYNC_BYTES)
		return;
	pkts = bytes = 0;
	tko_send_int(TKO_PKT_SYNC, ++seq);

	start = now = tcp_tko_now_ms();
	if (now < pause)
		return;
	while (tko->peer_up && seq - tko->synced > TKO_SYNC_WINDOW) {
		if (now - start > TKO_PACE_WAIT) {
			LM_WARN("no answer from the other node in %d ms\n",
				TKO_PACE_WAIT);
			pause = now + TKO_CONFIRM_PAUSE;
			break;
		}
		usleep(500);
		now = tcp_tko_now_ms();
		if (tko->hhead)
			tko_check_held(now);
	}
}

static void tko_flush(void)
{
	enum clusterer_send_ret ret;
	int len = tko_pkt_len;

	if (tko_pkt_recs == 0)
		return;
	memcpy(tko_pkt.buffer.s + tko_pkt_no, &tko_pkt_recs,
		sizeof tko_pkt_recs);
	ret = c_api.send_all(&tko_pkt, tko_cluster_id);
	if (ret == CLUSTERER_SEND_ERR)
		LM_ERR("failed to replicate %d connections\n", tko_pkt_recs);
	/* if there is nobody up, everything is sent again later */
	if (ret == CLUSTERER_DEST_DOWN || ret == CLUSTERER_CURR_DISABLED)
		tko->peer_up = 0; /* do not wait for its confirmations */
	bin_free_packet(&tko_pkt);
	tko_pkt_recs = 0;
	tko_pkt_len = 0;
	if (ret == CLUSTERER_SEND_SUCCESS)
		tko_pace(len);
}

static int tko_add_record(str *rec)
{
	if (tko_pkt_recs && tko_pkt_len + rec->len > TKO_PKT_FLUSH)
		tko_flush();
	if (tko_pkt_recs == 0) {
		if (bin_init(&tko_pkt, &tko_cap, TKO_PKT_RECORDS, TKO_BIN_VERSION,
		0) < 0) {
			LM_ERR("failed to build packet\n");
			return -1;
		}
		tko_pkt_no = tko_pkt.buffer.len;
		if (bin_push_int(&tko_pkt, 0) < 0) {
			bin_free_packet(&tko_pkt);
			return -1;
		}
	}
	if (bin_push_str(&tko_pkt, rec) < 0) {
		LM_ERR("failed to add record to packet\n");
		if (tko_pkt_recs == 0)
			bin_free_packet(&tko_pkt);
		return -1;
	}
	tko_pkt_recs++;
	tko_pkt_len += rec->len;
	return 0;
}

/* the bucket must be locked; the result is in a static buffer */
static void tko_pack(struct tko_rec *r, int with_session, str *out)
{
	struct tko_wire w;
	unsigned int now = get_ticks();
	uint64_t now_ms = tcp_tko_now_ms();
	char *p;
	int i;

	memset(&w, 0, sizeof w);
	w.key = r->key;
	w.inst = r->inst;
	w.ver = r->ver;
	if (r->dead || r->abandoned)
		w.flags |= TKO_W_DEL;
	else {
		if (r->final)
			w.flags |= TKO_W_FINAL;
		if (r->held)
			w.flags |= TKO_W_CONFIRM;
		w.ttl = r->expires > now ? r->expires - now : 0;
		w.sock = r->sock;
		w.sock.ts += (uint32_t)(now_ms - r->sock.ts_ms);
		w.st = r->st;
	}

	p = tko_buf + sizeof w;
	for (i = 0; i < TKO_BLOBS && !(w.flags & TKO_W_DEL); i++) {
		if (i == TKO_B_SESSION && !with_session)
			continue;
		/* never happens with the limits from above, but be sure */
		if (p - tko_buf + r->blob[i].len > BIN_MAX_BUF_LEN - 1024) {
			w.st.unsafe = 1;
			continue;
		}
		if (r->blob[i].len) {
			memcpy(p, r->blob[i].s, r->blob[i].len);
			p += r->blob[i].len;
		}
		w.len[i] = r->blob[i].len;
	}
	memcpy(tko_buf, &w, sizeof w);
	out->s = tko_buf;
	out->len = p - tko_buf;
}

static void tko_send_queue(void)
{
	struct tko_rec *r;
	str s;
	int done;

	while ((r = tko_dequeue()) != NULL) {
		tko_lock(r->hash);
		r->queued = 0;
		done = 0;
		if (r->unhashed) {
			/* if still in use, it is queued again when that is over */
			done = !r->c && !r->building;
			tko_unlock(r->hash);
			if (done)
				tko_free(r);
			continue;
		}
		if (!r->local) {
			tko_unlock(r->hash);
			continue;
		}
		tko_pack(r, !r->session_sent || r->final, &s);
		r->session_sent = 1;
		if (r->dead) {
			tko_unlink(r);
			done = 1;
		}
		tko_unlock(r->hash);

		tko_add_record(&s);
		if (done)
			tko_free(r);
	}
	tko_flush();
}

static void tko_send_int(int type, int val)
{
	bin_packet_t pkt;

	if (bin_init(&pkt, &tko_cap, type, TKO_BIN_VERSION, 0) < 0) {
		LM_ERR("failed to build packet\n");
		return;
	}
	if (bin_push_int(&pkt, val) >= 0)
		c_api.send_all(&pkt, tko_cluster_id);
	bin_free_packet(&pkt);
}

/* somebody (re)joined the cluster: send everything */
static void tko_resync(void)
{
	struct tko_rec *r;
	uint64_t start = tcp_tko_now_ms();
	unsigned int h;
	int n = 0;

	for (h = 0; h < TKO_HASH_SIZE; h++) {
		tko_lock(h);
		for (r = tko_table[h].first; r; r = r->next) {
			if (!r->local || r->dead || r->final)
				continue;
			r->session_sent = 0;
			tko_changed(r);
			n++;
		}
		tko_unlock(h);
	}
	tko_send_queue();
	tko_send_int(TKO_PKT_RESYNC_END, tcp_tko_now_ms() - start);
	if (n)
		LM_INFO("sent all the %d connections to the cluster\n", n);
}

static void tko_check_held(uint64_t now)
{
	struct tko_held *h;

	while (1) {
		lock_get(&tko->lock);
		h = tko->hhead;
		if (h && tko->peer_up && h->deadline > now)
			h = NULL;
		if (h) {
			tko->hhead = h->next;
			if (!tko->hhead)
				tko->htail = NULL;
		}
		lock_release(&tko->lock);
		if (!h)
			return;
		/* most of them were already confirmed */
		tko_grant(&h->id, 1);
		shm_free(h);
	}
}

static void tko_cleanup(uint64_t now)
{
	struct tko_rec *r, *next;
	unsigned int h, ticks = get_ticks();
	uint64_t before = 0;
	static uint64_t asked;
	int node = 0, n = 0, lost = 0, i, spare, reserve = 0;
	int standby[PROTO_LAST];

	memset(standby, 0, sizeof standby);

	lock_get(&tko->lock);
	if (tko->purge_at && now >= tko->purge_at) {
		node = tko->purge_node;
		before = tko->purge_before;
		tko->purge_at = 0;
	}
	lock_release(&tko->lock);

	for (h = 0; h < TKO_HASH_SIZE; h++) {
		if (!tko_table[h].first)
			continue;
		tko_lock(h);
		for (r = tko_table[h].first; r; r = next) {
			next = r->next;
			/* the session is sent only once, so ask for it again if it did
			 * not arrive since the previous check */
			if (!r->local && !r->dead && !r->st.unsafe &&
			tko_lacks_session(r)) {
				lost += r->no_session;
				r->no_session = 1;
			} else
				r->no_session = 0;
			if (r->queued || r->building || r->c)
				continue;
			if (r->local ? (r->final && now - r->seen > TKO_KEEP_DEAD) :
			((r->dead && now - r->seen > TKO_KEEP_DEAD) ||
			(!r->dead && ticks > r->expires + 60) ||
			(!r->dead && node && r->src_node == node && r->seen < before))) {
				tko_unlink(r);
				tko_free(r);
				n++;
			} else if (!r->local && !r->dead)
				standby[r->key.proto]++;
		}
		tko_unlock(h);
	}
	if (n)
		LM_DBG("removed %d old records\n", n);

	/* some more for the ones which appear until the next time; do not follow every
	 * little change */
	for (i = 0; i < PROTO_LAST; i++) {
		spare = standby[i] ? standby[i] + standby[i] / 16 + 16 : 0;
		if (standby[i] > tko->standby[i] || spare < tko->standby[i] * 3 / 4) {
			tko->standby[i] = spare;
			reserve = 1;
		}
	}
	/* insist, as the previous one may have been interrupted by a takeover */
	if ((reserve || tko->reserve_again) && !tko->taking &&
	__sync_bool_compare_and_swap(&tko->reserve_busy, 0, 1)) {
		tko->reserve_again = 0;
		if (tko_main_rpc(tko_reserve_rpc) < 0)
			tko->reserve_busy = 0;
	} else if (reserve)
		tko->reserve_again = 1;
	if (lost && tko->peer_up && now - asked > TKO_KEEP_DEAD) {
		LM_INFO("asking again for the lost keys of %d connections\n", lost);
		asked = now;
		tko->ask_resync = 1;
	}
}

static int tko_main_rpc(ipc_rpc_f *f)
{
	int proc = tcp_get_main_proc_no();

	if (proc < 0 || ipc_send_rpc(proc, f, NULL) < 0) {
		LM_ERR("failed to talk to the TCP main process\n");
		return -1;
	}
	return 0;
}

/* rebuild all the connections we know about, or only the ones handed over */
static void tko_build_all(int final)
{
	struct tko_rec *r;
	unsigned int h;

	for (h = 0; h < TKO_HASH_SIZE; h++) {
		tko_lock(h);
		for (r = tko_table[h].first; r; r = r->next)
			if (r->local ?
			/* we let it go, but nobody else took it */
			(!final && r->final && !r->c && !r->dead && !r->building) :
			(!r->dead && (r->final || !final)))
				tko_build_add(r);
		tko_unlock(h);
		if (h % 256 == 255)
			tko_build_start();
	}
	/* close the frozen ones, even if there is nothing to rebuild */
	tko_main_rpc(tko_build_rpc);
}

static void tko_process(int rank)
{
	enum {IDLE, FREEZING, WAIT_HANDOVER, BUILDING} state = IDLE;
	struct pollfd pf = {.fd = tko_efd, .events = POLLIN};
	uint64_t now, val, deadline = 0, last_cleanup = 0, last_check = 0;
	uint64_t last_change = 0, retry_at = 0, progress = 0, last_build = 0;
	int timeout, finals = 0, dead, take;

	tko_buf = pkg_malloc(BIN_MAX_BUF_LEN + sizeof(struct tko_wire));
	if (!tko_buf) {
		LM_ERR("oom\n");
		return;
	}

	while (1) {
		timeout = 100;
		if (tko->hhead || state != IDLE)
			timeout = 5;
		if (poll(&pf, 1, timeout) > 0 && read(tko_efd, &val, sizeof val) < 0 &&
		errno != EAGAIN)
			LM_ERR("read failed: %s\n", strerror(errno));
		now = tcp_tko_now_ms();

		if (tko->check_peers) {
			tko->check_peers = 0;
			tko->peer_up = tko_check_peers();
		}
		if (tko->ask_resync) {
			tko->ask_resync = 0;
			tko_send_int(TKO_PKT_RESYNC, 0);
		}
		if (tko->resync) {
			tko->resync = 0;
			tko_resync();
		}
		tko_send_queue();
		if (tko->hhead)
			tko_check_held(now);

		/* somebody else became active */
		if (tko->release && state == IDLE) {
			tko->release = 0;
			/* it may be late, but it is not a dead node */
			tko_send_int(TKO_PKT_RELEASING, 0);
			tko->finals = 0;
			tko->finals_total = -1;
			tko->sign_at = 0;
			tko->release_tries = 0;
			tko->release_busy = -1;
			tko->released = 0;
			tko->release_next = 0;
			tko->release_more = 0;
			LM_INFO("handing over the connections\n");
			state = tko_main_rpc(tko_release_rpc) < 0 ? IDLE : FREEZING;
			retry_at = 0;
		}
		if (state == FREEZING && tko->release_more) {
			tko->release_more = 0;
			if (tko_main_rpc(tko_release_rpc) < 0)
				tko->release_more = 1; /* try again */
		}
		if (state == FREEZING && tko->release_busy >= 0) {
			if (tko->release_busy && tko->release_tries < TKO_RELEASE_TRIES) {
				if (!retry_at)
					retry_at = now + TKO_RELEASE_STEP;
				else if (now >= retry_at) {
					retry_at = 0;
					tko->release_tries++;
					tko->release_busy = -1;
					if (tko_main_rpc(tko_release_rpc) < 0)
						tko->release_busy = 1; /* try again */
				}
			} else {
				if (tko->release_busy)
					LM_WARN("%d connections were still in use, they were reset\n",
						tko->release_busy);
				tko_send_queue();
				tko_send_int(TKO_PKT_HANDOVER, tko->released);
				LM_INFO("handed over %d connections\n", tko->released);
				last_change = now;
				state = IDLE;
			}
		}

		/* we became active */
		take = 0;
		if (tko->activate && state == IDLE && !tko->release) {
			/* in this order, as both may change right now */
			tko->taking = 1;
			tko->activate = 0;
			__sync_synchronize();
			take = c_api.shtag_get(&tko_shtag, tko_cluster_id) ==
				SHTAG_STATE_ACTIVE;
			if (!take)
				tko->taking = 0; /* not anymore */
		}
		if (take) {
			tko->started = progress = now;
			tko->last_no = 0;
			tko->close_frozen = 1;
			if (tko->sign_at + TKO_HANDOVER_MAX < now) {
				/* these are about some older handover */
				tko->finals = 0;
				tko->finals_total = -1;
				tko->sign_at = 0;
			}
			finals = 0;
			/* the first ones may be faster than us */
			tko_build_all(1);
			state = WAIT_HANDOVER;
		}
		if (state == WAIT_HANDOVER) {
			dead = !tko->peer_up || now < tko->dead_until;
			/* as long as they keep coming, wait for all of them */
			if (tko->finals != finals) {
				finals = tko->finals;
				tko->sign_at = progress = now;
			}
			if (tko->sign_at > progress)
				progress = tko->sign_at;
			deadline = progress + (dead ? TKO_DEAD_WAIT :
				tko->sign_at ? TKO_HANDOVER_IDLE : tko_handover_timeout);
			if (deadline > tko->started + TKO_HANDOVER_MAX)
				deadline = tko->started + TKO_HANDOVER_MAX;
			if ((tko->finals_total >= 0 && finals >= tko->finals_total) ||
			now >= deadline) {
				LM_INFO("taking over the connections (%s), %d were received in "
					"%d ms\n", tko->finals_total >= 0 ? "handed over" :
					"previous owner is gone", finals, (int)(now - tko->started));
				/* do not wait for its confirmations until it gives a sign,
				 * even if the cluster did not find out about it yet */
				if (tko->finals_total < 0)
					tko->peer_up = 0;
				tko->finals_total = -1;
				tko->finals = 0;
				tko->sign_at = 0;
				tko->dead_until = 0;
				tko_build_all(0);
				state = BUILDING;
			}
		}
		if (state == BUILDING && tko->building == 0) {
			tko->taking = 0;
			/* the listeners are still silenced, so insist */
			if (tko_main_rpc(tko_takeover_end_rpc) == 0) {
				last_change = now;
				state = IDLE;
			}
		} else if (state != IDLE && tko->bhead && now - last_build > 100) {
			/* TCP main was too busy when we have asked it */
			last_build = now;
			tko_build_start();
		}

		if (last_change && now - last_check > TKO_CHECK_PERIOD) {
			last_check = now;
			if (now - last_change > TKO_CHECK_TIME + TKO_CHECK_PERIOD)
				last_change = 0;
			else
				tko_main_rpc(tko_check_rpc);
		}
		if (now - last_cleanup > 5000) {
			last_cleanup = now;
			tko_cleanup(now);
		}
	}
}


/***************************** privileges ************************************/

/* keep only CAP_NET_ADMIN out of the privileges we had as root */
static int tko_set_caps(int effective)
{
	struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct d[2];

	memset(d, 0, sizeof d);
	d[CAP_TO_INDEX(CAP_NET_ADMIN)].permitted = CAP_TO_MASK(CAP_NET_ADMIN);
	if (effective)
		d[CAP_TO_INDEX(CAP_NET_ADMIN)].effective = CAP_TO_MASK(CAP_NET_ADMIN);
	return syscall(SYS_capset, &h, d);
}

/* runs in the main process, right after dropping the root privileges and before
 * creating any other process */
static int tko_caps_parent(void)
{
	if (geteuid() != 0 && tko_set_caps(0) < 0)
		LM_DBG("not started as root: %s\n", strerror(errno));
	return 0;
}

static int tko_caps_child(const struct internal_fork_params *p)
{
	struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct d[2];

	/* nobody but TCP main needs it */
	if (strcmp(p->proc_desc, "TCP main") != 0 && geteuid() != 0) {
		memset(d, 0, sizeof d);
		syscall(SYS_capset, &h, d);
	}
	return 0;
}

static struct internal_fork_handler tko_caps_handler = {
	.desc = "TCP takeover privileges",
	.post_fork.in_child = tko_caps_child,
	.post_fork.in_parent = tko_caps_parent,
};

/* TCP main ends before the other processes, which still have the listeners. If
 * nothing is done, the kernel tells the phones that their connections are gone.
 * This also avoids leaving behind connections which are never closed, as the
 * firewall drops the packets doing that. No lock is used, as we may have been
 * interrupted anywhere. */
static void tko_main_exit(void)
{
	struct dirent *e;
	socklen_t len;
	DIR *d;
	int i, fd, mark;

	if (!is_tcp_main)
		return;
	for (i = 0; i < tko_sockets_no; i++)
		if (tko_sockets[i].si && tko_sockets[i].si->socket >= 0)
			tcp_tko_silence(tko_sockets[i].si->socket, 1);
	if (!tko_mark || (d = opendir("/proc/self/fd")) == NULL)
		return;
	while ((e = readdir(d)) != NULL) {
		fd = atoi(e->d_name);
		len = sizeof mark;
		if (fd > 2 && getsockopt(fd, SOL_SOCKET, SO_MARK, &mark, &len) == 0 &&
		mark == tko_mark)
			tcp_tko_disable(fd);
	}
	closedir(d);
}

/*
 * If we are killed, the kernel closes our files starting with the last one, so
 * the listeners would outlive the connections. Meanwhile, they would answer to
 * the phones with a reset which the firewall lets through. A file is closed
 * together with its last descriptor, so give the listeners one which is larger
 * than the ones of all the connections.
 */
static void tko_listeners_first(void)
{
	struct rlimit lim;
	int i, fd;
	rlim_t max;

	if (getrlimit(RLIMIT_NOFILE, &lim) < 0)
		return;
	max = 2 * (rlim_t)tcp_max_connections + 1024;
	if (lim.rlim_cur != RLIM_INFINITY && max > lim.rlim_cur)
		max = lim.rlim_cur;
	if (max <= 2 * TKO_MAX_SOCKETS)
		return;
	for (i = 0; i < tko_sockets_no; i++) {
		if (!tko_sockets[i].si || tko_sockets[i].si->socket < 0)
			continue;
		fd = fcntl(tko_sockets[i].si->socket, F_DUPFD_CLOEXEC,
			(int)max - TKO_MAX_SOCKETS);
		if (fd < 0)
			LM_WARN("cannot duplicate a listener (%s); some phones may be "
				"disconnected if this process is killed\n", strerror(errno));
	}
}

static int tko_main_init(void)
{
	struct ip_addr *ip, any;
	struct tko_socket *s;
	str host;
	int i;

	if (geteuid() != 0 && tko_set_caps(1) < 0) {
		LM_ERR("connection takeover needs CAP_NET_ADMIN: start OpenSIPS as root "
			"or grant it this capability\n");
		return -1;
	}
	if (tcp_tko_check() < 0)
		return -1;

	for (i = 0; i < tko_sockets_no; i++) {
		s = &tko_sockets[i];
		host.s = s->host;
		host.len = s->host_len;
		s->si = grep_sock_info(&host, s->port, s->proto);
		if (!s->si) {
			LM_ERR("protected socket %.*s:%d is not a listener\n",
				host.len, host.s, s->port);
			return -1;
		}
		ip = (struct ip_addr *)&s->si->address;
		memset(&any, 0, sizeof any);
		if (memcmp(ip->u.addr, any.u.addr, ip->len) == 0) {
			LM_ERR("protected sockets must use the floating IP, not any IP\n");
			return -1;
		}
		if (s->si->flags & SI_PROXY) {
			LM_ERR("PROXY protocol listeners cannot be protected\n");
			return -1;
		}
		if (tko_mark && s->si->socket >= 0 &&
		tcp_tko_set_mark(s->si->socket, TKO_MARK_CLOSE) < 0) {
			LM_ERR("failed to mark the listener: %s\n", strerror(errno));
			return -1;
		}
		if (!protos[s->proto].net.stream.conn.tko_export) {
			LM_ERR("%s connections cannot be protected\n",
				protos[s->proto].name);
			return -1;
		}
	}
	if (c_api.shtag_get(&tko_shtag, tko_cluster_id) != SHTAG_STATE_ACTIVE)
		tko_silence_listeners(1);
	if (tko_mark)
		tko_listeners_first();
	if (atexit(tko_main_exit) != 0)
		LM_ERR("cannot register the exit handler\n");
	return 0;
}


/***************************** initialization ********************************/

static int add_socket_param(modparam_t type, void *val)
{
	struct tko_socket *s;

	if (tko_sockets_no == TKO_MAX_SOCKETS) {
		LM_ERR("too many sockets, at most %d are supported\n", TKO_MAX_SOCKETS);
		return -1;
	}
	s = &tko_sockets[tko_sockets_no];
	if (parse_phostport((char *)val, strlen((char *)val), &s->host,
	&s->host_len, &s->port, &s->proto) < 0) {
		LM_ERR("bad socket <%s>, expected proto:ip:port\n", (char *)val);
		return -1;
	}
	if (s->proto != PROTO_TCP && s->proto != PROTO_TLS &&
	s->proto != PROTO_WS && s->proto != PROTO_WSS) {
		LM_ERR("socket <%s> is not TCP, TLS, WS or WSS\n", (char *)val);
		return -1;
	}
	tko_sockets_no++;
	return 0;
}

/* the TLS sessions can only be moved by wolfSSL; do not let anybody find this out
 * at the first switch */
static int tko_check_tls(void)
{
	struct tls_mgm_binds tls;

	if (load_tls_mgm_api(&tls) != 0) {
		LM_ERR("protecting TLS or WSS sockets needs the tls_mgm module\n");
		return -1;
	}
	if (tls.get_tls_library_used() != TLS_LIB_WOLFSSL) {
		LM_ERR("TLS and WSS connections can only be protected with "
			"tls_wolfssl, but another TLS library is used\n");
		return -1;
	}
	return 0;
}

static int mod_init(void)
{
	int i, tls = 0;

	LM_INFO("initializing...\n");

	if (tko_cluster_id <= 0) {
		LM_ERR("cluster_id is not set\n");
		return -1;
	}
	if (!tko_shtag.s || !*tko_shtag.s) {
		LM_ERR("sharing_tag is not set\n");
		return -1;
	}
	tko_shtag.len = strlen(tko_shtag.s);
	if (tko_sockets_no == 0) {
		LM_ERR("no socket to protect\n");
		return -1;
	}
	for (i = 0; i < tko_sockets_no; i++)
		if (tko_sockets[i].port == 0) {
			LM_ERR("the protected sockets must have a port\n");
			return -1;
		} else if (tko_sockets[i].proto == PROTO_TLS ||
		tko_sockets[i].proto == PROTO_WSS)
			tls = 1;
	if (tls && tko_check_tls() < 0)
		return -1;

	tko_table = shm_malloc(TKO_HASH_SIZE * sizeof *tko_table);
	tko = shm_malloc(sizeof *tko);
	if (!tko_table || !tko) {
		LM_ERR("oom\n");
		return -1;
	}
	memset(tko_table, 0, TKO_HASH_SIZE * sizeof *tko_table);
	memset(tko, 0, sizeof *tko);
	tko->finals_total = -1;
	lock_init(&tko->lock);
	for (i = 0; i < TKO_HASH_SIZE; i++)
		lock_init(&tko_table[i].lock);

	tko_efd = eventfd(0, EFD_NONBLOCK|EFD_CLOEXEC);
	if (tko_efd < 0) {
		LM_ERR("eventfd failed: %s\n", strerror(errno));
		return -1;
	}

	if (load_clusterer_api(&c_api) != 0) {
		LM_ERR("failed to load the clusterer API\n");
		return -1;
	}
	if (c_api.register_capability(&tko_cap, tko_receive, tko_cluster_event,
	tko_cluster_id, 0, NODE_CMP_ANY) < 0) {
		LM_ERR("cannot register to the clusterer module\n");
		return -1;
	}
	if (c_api.shtag_get(&tko_shtag, tko_cluster_id) < 0) {
		LM_ERR("cannot use sharing tag <%s>\n", tko_shtag.s);
		return -1;
	}
	if (c_api.shtag_register_callback(&tko_shtag, tko_cluster_id, NULL,
	tko_tag_changed) < 0) {
		LM_ERR("cannot watch sharing tag <%s>\n", tko_shtag.s);
		return -1;
	}

	/* if we are going to give up on being root, keep the capabilities; most
	 * of them are dropped right afterwards, see tko_caps_parent() */
	if (geteuid() == 0 && prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) < 0)
		LM_ERR("failed to keep the capabilities: %s\n", strerror(errno));

	register_fork_handler(&tko_caps_handler);
	return tcp_tko_register(&tko_hooks);
}


/******************************* MI ******************************************/

static mi_response_t *mi_status(const mi_params_t *params,
		struct mi_handler *async_hdl)
{
	mi_response_t *resp;
	mi_item_t *o;
	struct tko_rec *r;
	unsigned int h;
	int local = 0, standby = 0, active;

	for (h = 0; h < TKO_HASH_SIZE; h++) {
		tko_lock(h);
		for (r = tko_table[h].first; r; r = r->next) {
			if (r->dead)
				continue;
			if (r->local)
				local += r->c ? 1 : 0;
			else
				standby++;
		}
		tko_unlock(h);
	}

	resp = init_mi_result_object(&o);
	if (!resp)
		return 0;
	active = c_api.shtag_get(&tko_shtag, tko_cluster_id) == SHTAG_STATE_ACTIVE;
	if (add_mi_string(o, MI_SSTR("state"), active ? "active" : "backup", 6) < 0
	|| add_mi_number(o, MI_SSTR("peer_up"), tko->peer_up) < 0
	|| add_mi_number(o, MI_SSTR("own_connections"), local) < 0
	|| add_mi_number(o, MI_SSTR("standby_connections"), standby) < 0
	|| add_mi_number(o, MI_SSTR("taken_over"), tko->taken) < 0
	|| add_mi_number(o, MI_SSTR("failed"), tko->failed) < 0
	|| add_mi_number(o, MI_SSTR("handed_over"), tko->handed) < 0
	|| add_mi_number(o, MI_SSTR("stalled"), tko->stalled) < 0
	|| add_mi_number(o, MI_SSTR("unconfirmed_writes"), tko->unconfirmed) < 0
	|| add_mi_number(o, MI_SSTR("last_takeover_connections"), tko->last_no) < 0
	|| add_mi_number(o, MI_SSTR("last_takeover_ms"), tko->last_ms) < 0) {
		free_mi_response(resp);
		return 0;
	}
	return resp;
}

/* whoever does the switch knows for sure that the other node is dead */
static mi_response_t *mi_peer_down(const mi_params_t *params,
		struct mi_handler *async_hdl)
{
	tko->dead_until = tcp_tko_now_ms() + TKO_DEAD_VALID;
	tko_kick();
	return init_mi_result_ok();
}

static mi_response_t *mi_list(const mi_params_t *params,
		struct mi_handler *async_hdl)
{
	mi_response_t *resp;
	mi_item_t *arr, *o;
	struct tko_rec *r;
	struct ip_addr ip;
	unsigned int h, now = get_ticks();

	resp = init_mi_result_array(&arr);
	if (!resp)
		return 0;
	for (h = 0; h < TKO_HASH_SIZE; h++) {
		tko_lock(h);
		for (r = tko_table[h].first; r; r = r->next) {
			if (r->dead || (r->local && !r->c))
				continue;
			o = add_mi_object(arr, NULL, 0);
			tko_key_ip(&r->key, 1, &ip);
			if (!o ||
			add_mi_string(o, MI_SSTR("proto"), protos[r->key.proto].name,
				strlen(protos[r->key.proto].name)) < 0 ||
			add_mi_string_fmt(o, MI_SSTR("remote"), "%s:%d",
				ip_addr2a(&ip), r->key.rport) < 0 ||
			add_mi_string_fmt(o, MI_SSTR("owner"), "%s",
				r->local ? "us" : "other") < 0 ||
			add_mi_number(o, MI_SSTR("version"), r->ver) < 0 ||
			add_mi_number(o, MI_SSTR("expires"),
				r->expires > now ? r->expires - now : 0) < 0 ||
			add_mi_number(o, MI_SSTR("safe"),
				!r->st.unsafe && !tko_lacks_session(r)) < 0) {
				tko_unlock(h);
				free_mi_response(resp);
				return 0;
			}
		}
		tko_unlock(h);
	}
	return resp;
}
