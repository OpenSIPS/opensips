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
 * Connection takeover: moving an established TLS session to another node.
 *
 * The session is saved only once, right after the handshake, as wolfSSL can
 * not export it anymore after splitting it into a read and a write half. The
 * only things changing afterwards are the record counters, which are put back
 * into the saved session when importing it.
 */

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfio.h>
#include <wolfssl/error-ssl.h>
#include <string.h>

#include "../../dprint.h"
#include "../../ut.h"
#include "../../mem/mem.h"
#include "../../net/tcp_conn_defs.h"
#include "../tls_mgm/tls_helper.h"
#include "../tls_mgm/tls_shared_data.h"
#include "wolfssl.h"

#ifdef WOLFSSL_SESSION_EXPORT

#define TKO_FORMAT		1
#define TKO_HDR_SIZE	13	/* format, version, peer verified, records sent */

#define TKO_REC_HDR		5
/* a TLS 1.2 record with its largest overhead */
#define TKO_REC_MAX		(TKO_REC_HDR + 16384 + 2048)

/* position of the fields in the key state of a wolfSSL session export */
#define TKO_KEYS_PEER_SEQ	0
#define TKO_KEYS_SEQ		8
#define TKO_KEYS_MAC		27	/* first (size, 2 x size bytes) block */
#define TKO_EXP_IV_SIZE		8
/* the largest implicit IV of an AEAD cipher */
#define TKO_IMP_IV_SIZE		12

void wolfssl_cache_tls_info(struct tcp_connection *c, WOLFSSL *ssl);
int _wolfssl_tls_update_fd(struct tcp_connection *c, int fd);

static inline void tko_put64(unsigned char *p, uint64_t v)
{
	int i;

	for (i = 7; i >= 0; i--, v >>= 8)
		p[i] = v & 0xff;
}

static inline uint64_t tko_get64(const unsigned char *p)
{
	uint64_t v = 0;
	int i;

	for (i = 0; i < 8; i++)
		v = (v << 8) | p[i];
	return v;
}

static inline unsigned int tko_get16(const unsigned char *p)
{
	return (p[0] << 8) | p[1];
}

void _wolfssl_tko_save(struct tcp_connection *c, WOLFSSL *ssl)
{
	struct _WOLFSSL *w = c->extra_data;
	unsigned char *buf;
	unsigned int size = 0;
	word64 tx = 0;

	if (w->tko_session)
		return;

	/* find out the size */
	wolfSSL_tls_export(ssl, NULL, &size);
	if (size == 0) {
		LM_ERR("cannot export the TLS session, the connection will not be "
			"protected\n");
		return;
	}
	buf = thread_malloc(TKO_HDR_SIZE + size);
	if (!buf) {
		LM_ERR("oom for a TLS session\n");
		return;
	}
	if (wolfSSL_tls_export(ssl, buf + TKO_HDR_SIZE, &size) <= 0) {
		LM_ERR("failed to export the TLS session, the connection will not be "
			"protected\n");
		thread_free(buf);
		return;
	}

	wolfSSL_GetSequenceNumber(ssl, &tx);
	buf[0] = TKO_FORMAT;
	buf[1] = wolfSSL_version(ssl) >> 8;
	buf[2] = wolfSSL_version(ssl) & 0xff;
	buf[3] = c->shared_data ?
		((struct tcp_tls_info *)c->shared_data)->peer_verified : 0;
	buf[4] = 0;
	tko_put64(buf + 5, tx);

	w->tko_session = buf;
	w->tko_session_len = TKO_HDR_SIZE + size;
}

/* keeps the bytes of the record being received; needed as wolfSSL may take
 * from the socket only a part of it and wait for the rest */
static int tko_tail_add(struct _WOLFSSL *w, const char *data, int len)
{
	unsigned char *p;
	int need, size;

	need = w->tko_tail_len + len;
	if (need > TKO_REC_MAX)
		return -1;
	if (need > w->tko_tail_size) {
		size = need < 1024 ? 1024 : (need < 4096 ? 4096 : TKO_REC_MAX);
		p = thread_malloc(size);
		if (!p)
			return -1;
		if (w->tko_tail) {
			memcpy(p, w->tko_tail, w->tko_tail_len);
			thread_free(w->tko_tail);
		}
		w->tko_tail = p;
		w->tko_tail_size = size;
	}
	memcpy(w->tko_tail + w->tko_tail_len, data, len);
	w->tko_tail_len = need;

	/* full record? wolfSSL never reads past its end */
	if (need >= TKO_REC_HDR &&
	need >= TKO_REC_HDR + tko_get16(w->tko_tail + 3))
		w->tko_tail_len = 0;
	return 0;
}

static int tko_recv(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
	struct tcp_connection *c;
	struct _WOLFSSL *w;
	int n;

	n = EmbedReceive(ssl, buf, sz, ctx);
	if (n > 0) {
		c = wolfSSL_get_ex_data(ssl, SSL_EX_CONN_IDX);
		w = c ? c->extra_data : NULL;
		if (w && w->tko && tko_tail_add(w, buf, n) < 0) {
			LM_ERR("cannot keep track of the TLS records on connection %u, it "
				"will not be protected anymore\n", c->id);
			w->tko = 0;
		}
	}
	return n;
}

/* 1 if the peer asked for new keys (TLS 1.3 KeyUpdate) or if we already use them,
 * so the saved session is not valid anymore */
static int tko_keys_changed(struct _WOLFSSL *w, int ours)
{
	WOLFSSL *ssl = ours ? _WOLFSSL_WRITE_SSL(w) : _WOLFSSL_READ_SSL(w);
	const unsigned char *k = ours ? wolfSSL_GetServerWriteKey(ssl) :
		wolfSSL_GetClientWriteKey(ssl);
	int len = wolfSSL_GetKeySize(ssl);

	if (!k || len <= 0 || len > (int)sizeof w->tko_keys[0])
		return 1;
	return memcmp(w->tko_keys[ours], k, len) != 0;
}

/* The secrets the next keys are derived from are not part of the saved session, so
 * a moved connection would continue with keys which anybody can guess. wolfSSL
 * changes the keys of the peer before answering with ours, so stop here. */
static int tko_send(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
	struct tcp_connection *c = wolfSSL_get_ex_data(ssl, SSL_EX_CONN_IDX);
	struct _WOLFSSL *w = c ? c->extra_data : NULL;

	if (!w || tko_keys_changed(w, 0)) {
		LM_ERR("the peer asked for new TLS keys, which is not possible on a "
			"connection taken over from another node\n");
		return WOLFSSL_CBIO_ERR_GENERAL;
	}
	return EmbedSend(ssl, buf, sz, ctx);
}

void _wolfssl_tko_track(struct tcp_connection *c)
{
	struct _WOLFSSL *w = c->extra_data;
	WOLFSSL *ssl = _WOLFSSL_READ_SSL(w);
	word64 rx = 0;
	int len;

	if (!w->tko_session)
		return;
	if (w->ktls_tx || w->ktls_rx) {
		LM_WARN("connections using kernel TLS cannot be protected\n");
		return;
	}

	len = wolfSSL_GetKeySize(ssl);
	if (len <= 0 || len > (int)sizeof w->tko_keys[0] ||
	!wolfSSL_GetClientWriteKey(ssl) || !wolfSSL_GetServerWriteKey(ssl)) {
		LM_ERR("unexpected TLS keys, the connection will not be protected\n");
		return;
	}
	memcpy(w->tko_keys[0], wolfSSL_GetClientWriteKey(ssl), len);
	memcpy(w->tko_keys[1], wolfSSL_GetServerWriteKey(ssl), len);

	wolfSSL_GetPeerSequenceNumber(ssl, &rx);
	w->tko_rx_rec = rx;
	w->tko = 1;
	wolfSSL_SSLSetIORecv(ssl, tko_recv);
}

void _wolfssl_tko_free(struct _WOLFSSL *w)
{
	memset(w->tko_keys, 0, sizeof w->tko_keys);
	if (w->tko_session) {
		memset(w->tko_session, 0, w->tko_session_len);
		thread_free(w->tko_session);
		w->tko_session = NULL;
	}
	if (w->tko_tail) {
		thread_free(w->tko_tail);
		w->tko_tail = NULL;
	}
}

int _wolfssl_tko_export(struct tcp_connection *c, int what,
		struct tcp_tko_proto *p)
{
	struct _WOLFSSL *w = c->extra_data;
	word64 seq = 0;

	if (!w || !w->tko)
		return -1;

	if (w->tko_later) {
		/* nothing changed since it was taken over */
		p->rx_rec = w->tko_rx_rec;
		p->tx_rec = w->tko_tx_rec;
		what &= TCP_TKO_SESSION;
	}

	if (what & TCP_TKO_RX) {
		wolfSSL_GetPeerSequenceNumber(_WOLFSSL_READ_SSL(w), &seq);
		/* the counter is reset only when the keys are changed */
		if (seq < w->tko_rx_rec || tko_keys_changed(w, 0)) {
			LM_INFO("TLS keys changed on connection %u, it will not be "
				"protected anymore\n", c->id);
			w->tko = 0;
			return -1;
		}
		w->tko_rx_rec = seq;
		p->rx_rec = seq;
		p->raw.s = (char *)w->tko_tail;
		p->raw.len = w->tko_tail_len;
	}
	if (what & TCP_TKO_TX) {
		if (tko_keys_changed(w, 1)) {
			w->tko = 0;
			return -1;
		}
		wolfSSL_GetSequenceNumber(_WOLFSSL_WRITE_SSL(w), &seq);
		p->tx_rec = seq;
	}
	if (what & TCP_TKO_SESSION) {
		p->session.s = (char *)w->tko_session;
		p->session.len = w->tko_session_len;
	}
	return 1;
}

static inline void tko_put16(unsigned char *p, unsigned int v)
{
	p[0] = v >> 8;
	p[1] = v & 0xff;
}

/* puts the current counters into a saved session; returns its length */
static int tko_update_session(unsigned char *exp, int len, int version,
		uint64_t rx, uint64_t tx, uint64_t old_tx)
{
	unsigned char *keys, *keys_size;
	int i, off, keys_len, extra;

	/* protocol (2), total length (2), options length (2), options */
	if (len < 6)
		return -1;
	off = 6 + tko_get16(exp + 4);
	if (off + 2 > len)
		return -1;
	keys_size = exp + off;
	keys_len = tko_get16(keys_size);
	off += 2;
	if (keys_len < TKO_KEYS_MAC || off + keys_len > len)
		return -1;
	keys = exp + off;

	tko_put64(keys + TKO_KEYS_PEER_SEQ, rx);
	tko_put64(keys + TKO_KEYS_SEQ, tx);

	/* go over the MAC secrets, the keys and the IVs */
	for (i = 0, off = TKO_KEYS_MAC; i < 3; i++) {
		if (off >= keys_len)
			return -1;
		off += 1 + 2 * keys[off];
	}
	if (off + TKO_EXP_IV_SIZE > keys_len)
		return -1;
	/* in TLS 1.2 the nonce sent with each AES-GCM record is incremented
	 * separately; it must never be used twice */
	if (version == TLS1_2_VERSION)
		tko_put64(keys + off, tko_get64(keys + off) + (tx - old_tx));

	/* then the implicit IVs (size, 2 x size bytes); for the CBC ciphers, which do
	 * not have them, wolfSSL exports something larger than it accepts back */
	off += TKO_EXP_IV_SIZE;
	if (off >= keys_len)
		return -1;
	extra = 2 * keys[off];
	if (keys[off] > TKO_IMP_IV_SIZE) {
		if (off + 1 + extra > keys_len)
			return -1;
		keys[off] = 0;
		memmove(keys + off + 1, keys + off + 1 + extra,
			exp + len - (keys + off + 1 + extra));
		tko_put16(keys_size, keys_len - extra);
		/* the total length */
		tko_put16(exp + 2, tko_get16(exp + 2) - extra);
		len -= extra;
	}
	return len;
}

/* only remembers the session, see _wolfssl_tko_ready() */
int _wolfssl_tko_import(struct tcp_connection *c,
		const struct tcp_tko_proto *p)
{
	struct _WOLFSSL *w = c->extra_data;
	const unsigned char *in = (const unsigned char *)p->session.s;
	int version;

	if (p->session.len <= TKO_HDR_SIZE || in[0] != TKO_FORMAT) {
		LM_ERR("bad TLS session\n");
		return -1;
	}
	version = (in[1] << 8) | in[2];
	if (version != TLS1_3_VERSION && version != TLS1_2_VERSION) {
		LM_ERR("unsupported TLS version %x\n", version);
		return -1;
	}

	w->tko_session = thread_malloc(p->session.len);
	if (!w->tko_session) {
		LM_ERR("oom for a TLS session\n");
		return -1;
	}
	memcpy(w->tko_session, in, p->session.len);
	w->tko_session_len = p->session.len;
	w->tko_rx_rec = p->rx_rec;
	w->tko_tx_rec = p->tx_rec;
	w->tko_verified = in[3];
	w->tko_later = 1;
	w->tko = 1;
	return 0;
}

int _wolfssl_tko_import_now(struct tcp_connection *c)
{
	struct _WOLFSSL *w = c->extra_data;
	const unsigned char *in = w->tko_session;
	struct tls_domain *dom = w->tko_dom;
	WOLFSSL *ssl;
	unsigned char *exp;
	char err_buf[_WOLFSSL_ERR_BUFLEN];
	int len, version, ret;

	/* tried before? */
	if (!w->tko)
		return -1;
	/* until it is ready, it cannot be moved again */
	w->tko = 0;

	if (_wolfssl_create_ssl(c, dom) < 0)
		goto error;
	ssl = _WOLFSSL_READ_SSL(w);

	/* keep the original, as the session may have to be moved again */
	len = w->tko_session_len - TKO_HDR_SIZE;
	exp = thread_malloc(len);
	if (!exp) {
		LM_ERR("oom for a TLS session\n");
		goto error;
	}
	memcpy(exp, in + TKO_HDR_SIZE, len);

	version = (in[1] << 8) | in[2];
	ret = tko_update_session(exp, len, version, w->tko_rx_rec, w->tko_tx_rec,
		tko_get64(in + 5));
	if (ret < 0) {
		LM_ERR("unexpected format of the TLS session\n");
	} else if (wolfSSL_SetVersion(ssl, version == TLS1_3_VERSION ?
	WOLFSSL_TLSV1_3 : WOLFSSL_TLSV1_2) != WOLFSSL_SUCCESS) {
		LM_ERR("cannot set TLS version %x\n", version);
		ret = -1;
	} else {
		ret = wolfSSL_tls_import(ssl, exp, ret);
		if (ret <= 0) {
			LM_ERR("failed to import TLS session: %d, %s\n", ret,
				wolfSSL_ERR_error_string(ret, err_buf));
			ret = -1;
		}
	}
	memset(exp, 0, len);
	thread_free(exp);
	if (ret < 0)
		goto error;

	_WOLFSSL_WRITE_SSL(w) = wolfSSL_write_dup(ssl);
	if (!_WOLFSSL_WRITE_SSL(w)) {
		LM_ERR("failed to create the write session\n");
		goto error;
	}
	w->tko_later = 0;
	if (_wolfssl_tls_update_fd(c, c->fd) < 0) {
		w->tko_later = 1;
		goto error;
	}

	wolfssl_cache_tls_info(c, ssl);
	/* the certificate itself is not available here */
	if (c->shared_data)
		((struct tcp_tls_info *)c->shared_data)->peer_verified = in[3];

	_wolfssl_tko_track(c);
	if (!w->tko) {
		w->tko_later = 1;
		goto error;
	}
	wolfSSL_set_ex_data(_WOLFSSL_WRITE_SSL(w), SSL_EX_CONN_IDX, c);
	wolfSSL_SSLSetIOSend(ssl, tko_send);
	wolfSSL_SSLSetIOSend(_WOLFSSL_WRITE_SSL(w), tko_send);
	return 0;

error:
	LM_ERR("cannot continue the TLS session of connection %u\n", c->id);
	return -1;
}

#else /* WOLFSSL_SESSION_EXPORT */

void _wolfssl_tko_save(struct tcp_connection *c, WOLFSSL *ssl)
{
	static int warned;

	if (!warned) {
		warned = 1;
		LM_WARN("wolfSSL was built without session export, so the TLS connections "
			"are not protected; rebuild it from scratch\n");
	}
}
void _wolfssl_tko_track(struct tcp_connection *c) {}
void _wolfssl_tko_free(struct _WOLFSSL *w) {}
int _wolfssl_tko_export(struct tcp_connection *c, int what,
		struct tcp_tko_proto *p)
{
	return -1;
}
int _wolfssl_tko_import(struct tcp_connection *c,
		const struct tcp_tko_proto *p)
{
	LM_ERR("wolfSSL was built without session export\n");
	return -1;
}
int _wolfssl_tko_import_now(struct tcp_connection *c)
{
	return -1;
}

#endif /* WOLFSSL_SESSION_EXPORT */
