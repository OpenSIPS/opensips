/*
 * Copyright (C) 2019 - OpenSIPS Solutions
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or * (at your option) any later version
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
 */

#ifndef _NET_TCP_COMMON_H_
#define _NET_TCP_COMMON_H_

/* blocking connect on a non-blocking socket */
int tcp_connect_blocking(int s, const struct sockaddr *servaddr,
		socklen_t addrlen);

/* blocking connect on a non-blocking socket with timeout */
int tcp_connect_blocking_timeout(int fd, const struct sockaddr *servaddr,
                        socklen_t addrlen, int timeout_ms);


int tcp_sync_connect_fd(const union sockaddr_union* src, const union sockaddr_union* dst,
                 enum sip_protos proto, const struct tcp_conn_profile *prof, enum si_flags flags, int sock_tos);

struct tcp_connection* tcp_sync_connect(const struct socket_info* send_sock,
               const union sockaddr_union* server, struct tcp_conn_profile *prof,
               int *fd);

/* Creates a shared connection shell and lets TCP main do the real connect.
 * Returns:
 *   0 - connection shell created
 *  -1 - error
 */
int tcp_async_connect(const struct socket_info* send_sock,
           const union sockaddr_union* server, struct tcp_conn_profile *prof,
           struct tcp_connection** c, int *ret_fd);

/* Responsible for writing the TCP send chunks - called under con write lock
 *	* if returns = 1 : the connection will be released for more writting
 *	* if returns = 0 : the connection will be released
 *	* if returns < 0 : the connection will be released as BAD /  broken
 */
int tcp_async_write(struct tcp_connection* con,int fd);

int tcp_write_on_socket(struct tcp_connection* con, int fd,
		char *buf, int len, int write_timeout, int async_write_timeout);

/* adds an async chunk to the connection pending list */
int tcp_async_add_chunk(struct tcp_connection *con, char *buf,
			int len, int lock);

/* appends a list of buffers to the async write queue */
int tcp_async_add_chunks(struct tcp_connection *con, const struct iovec *iov,
			int iovcnt, int lock);

/*
 * Register a failure callback for subsequently queued async chunks. Until
 * cleared, it is copied to every chunk queued on a connection of a SIP
 * protocol (is_sip_proto()), any such connection, not only the one of the
 * send; chunks of other protocols (HEP, BIN, BINS) do not get it.
 */
int tcp_register_fail_cb(tcp_fail_f *f, void *param, tcp_fail_free_f *free);
/* clear the callback registered for subsequently queued chunks */
void tcp_clear_fail_cb(void);

void tcp_async_fail_chunks(struct tcp_connection *con);

/* returns the first chunk to be written */
struct tcp_async_chunk *tcp_async_get_chunk(struct tcp_connection *con);

void tcp_async_update_write(struct tcp_connection *con, int len);

int tcp_read(struct tcp_connection *c,struct tcp_req *r);

int tcp_check_con_data(struct tcp_connection *c,struct tcp_req *r);

#endif /* _NET_TCP_COMMON_H_ */
