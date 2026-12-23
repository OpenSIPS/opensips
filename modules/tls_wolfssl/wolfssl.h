/*
 * Copyright (C) 2021 - OpenSIPS Foundation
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
 *
 *
 */

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>

#include "../../net/tcp_takeover.h"

struct _WOLFSSL {
	WOLFSSL *read_ssl;
	WOLFSSL *write_ssl;
	unsigned char ktls_tx;
	unsigned char ktls_rx;
	unsigned char ktls_ulp;

	/* connection takeover, see wolfssl_takeover.c */
	unsigned char tko;			/* the session was saved */
	unsigned char tko_later;	/* taken over, but not used yet: there is no
								 * WOLFSSL session, see _wolfssl_tko_ready() */
	struct tls_domain *tko_dom;	/* only until then */
	unsigned char *tko_session;	/* session, as it was after the handshake */
	int tko_session_len;
	unsigned long long tko_rx_rec;
	unsigned long long tko_tx_rec;	/* only until the session is imported */
	unsigned char *tko_tail;	/* TLS record not completely received yet */
	int tko_tail_len;
	int tko_tail_size;
	unsigned char tko_keys[2][32];	/* the ones from the client, from us */
	unsigned char tko_verified;	/* taken over, and the previous owner verified the
								 * certificate of the peer; we do not have it */
};

/* to be called after the handshake, before splitting the session */
void _wolfssl_tko_save(struct tcp_connection *c, WOLFSSL *ssl);
/* to be called when the write session is available */
void _wolfssl_tko_track(struct tcp_connection *c);
void _wolfssl_tko_free(struct _WOLFSSL *w);
int _wolfssl_tko_export(struct tcp_connection *c, int what,
		struct tcp_tko_proto *p);
int _wolfssl_tko_import(struct tcp_connection *c,
		const struct tcp_tko_proto *p);
int _wolfssl_tko_import_now(struct tcp_connection *c);

int _wolfssl_create_ssl(struct tcp_connection *c, struct tls_domain *tls_dom);

/* Importing a session is by far the slowest part of taking over a connection, so
 * it is left for the first time when it is needed. To be called with the write
 * lock, before anything using the WOLFSSL sessions of the connection. */
static inline int _wolfssl_tko_ready(struct tcp_connection *c)
{
	struct _WOLFSSL *w = c->extra_data;

	return w && w->tko_later ? _wolfssl_tko_import_now(c) : 0;
}

#define _WOLFSSL_READ_SSL(_ssl) \
	(((struct _WOLFSSL *)(_ssl))->read_ssl)
#define _WOLFSSL_WRITE_SSL(_ssl) \
	(((struct _WOLFSSL *)(_ssl))->write_ssl)

#define _WOLFSSL_ERR_BUFLEN 80

#define SSL_VERSIONS_SIZE 4

extern int ssl_versions[SSL_VERSIONS_SIZE];
extern int wolfssl_try_use_ktls;
