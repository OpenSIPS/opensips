/*
 * Copyright (C) 2001-2003 FhG Fokus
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
 * History:
 * --------
 *  2003-01-29  tcp buffer size ++-ed to allow for 0-terminator
 *  2003-06-30  added tcp_connection flags & state (andrei)
 *  2003-10-27  tcp port aliases support added (andrei)
 *  2012-01-19  added TCP keepalive support
 */

/*!
 * \file
 * \brief TCP protocol support
 */



#ifndef _NET_tcp_conn_defs_h
#define _NET_tcp_conn_defs_h

#include "../locking.h"
#include "../ip_addr.h"
#include "../timer.h"
#include "tcp_conn_profile.h"
#include "proto_tcp/tcp_common_defs.h"

/* keepalive */
#ifndef NO_TCP_KEEPALIVE
    #define HAVE_SO_KEEPALIVE
#endif

/* keepintvl */
#ifndef NO_TCP_KEEPINTVL
    #ifdef __OS_linux
        #define HAVE_TCP_KEEPINTVL
    #endif
#endif

/* keepidle */
#ifndef NO_TCP_KEEPIDLE
    #ifdef __OS_linux
        #define HAVE_TCP_KEEPIDLE
    #endif
#endif

/* keepcnt */
#ifndef NO_TCP_KEEPCNT
    #ifdef __OS_linux
        #define HAVE_TCP_KEEPCNT
    #endif
#endif


/*!< Maximum number of port aliases */
#define TCP_CON_MAX_ALIASES  4

/*!< the max number of seconds that a child waits  until the message is
 * read completely - anything above will lead to the connection being closed
 * and considered an attack */
#define TCP_CHILD_MAX_MSG_TIME  4

/* tcp connection flags */
#define F_CONN_NON_BLOCKING		(1<<0)
#define F_CONN_TRACE_DROPPED	(1<<1) /*!< tracing dropped on this connection */
#define F_CONN_ACCEPTED			(1<<2) /*!< created after a connect event */
#define F_CONN_INIT				(1<<5) /*!< the connection was initialized */
#define F_CONN_DATA_READY		(1<<6) /*!< the connection is ready to process data */
#define F_CONN_PROXY_OUT_SENT	(1<<7) /*!< outbound PROXY header already sent */
#define F_CONN_HASHED			(1<<9) /*!< the connection is linked in the shared hashes */
#define F_CONN_FORCE_CLOSED		(1<<10) /*!< closed explicitly by admin/script */
#define F_CONN_TAKEOVER			(1<<11) /*!< continued from another node, see tcp_takeover.h */

/* Reactor state is owned and modified exclusively by TCP main. */
#define F_TCP_MAIN_REMOVED_READ		(1<<0) /*!< no reader in main reactor */
#define F_TCP_MAIN_REMOVED_WRITE	(1<<1) /*!< no writer in main reactor */
#define F_TCP_MAIN_REMOVED \
	(F_TCP_MAIN_REMOVED_READ|F_TCP_MAIN_REMOVED_WRITE)
#define F_TCP_MAIN_READ_QUEUED		(1<<2) /*!< one read job queued/running */

enum tcp_conn_states { S_CONN_ERROR=-2, S_CONN_BAD=-1, S_CONN_OK=0,
		S_CONN_CONNECTING, S_CONN_EOF };

struct tcp_connection;

/*! \brief TCP port alias structure */
struct tcp_conn_alias{
	struct tcp_connection* parent;
	struct tcp_conn_alias* next;
	struct tcp_conn_alias* prev;
	unsigned short port;			/*!< alias port */
	unsigned short hash;			/*!< hash index in the address hash */
};

enum tcp_conn_alias_mode {
	TCP_ALIAS_NEVER,
	TCP_ALIAS_RFC_5923, /*!< only alias a connection if Via ";alias" exists */
	TCP_ALIAS_ALWAYS,
};

/*! \brief Cached TLS metadata stored in shared memory */
struct tcp_tls_info {
	char *version;				/*!< negotiated TLS version */
	char *cipher_name;			/*!< negotiated cipher name */
	char *cipher_desc;			/*!< negotiated cipher description */
	unsigned int bits;				/*!< negotiated cipher bits */
	unsigned char peer_verified;		/*!< normalized peer verification result */
};


typedef void (tcp_fail_f)(void *param);
typedef void (tcp_fail_free_f)(void *param);

struct tcp_fail_cb {
	tcp_fail_f *f;
	void *param;
	tcp_fail_free_f *free;
};

struct tcp_async_chunk {
	struct tcp_fail_cb fail_cb;
	char *buf; /* buffer that needs to be sent out */
	int len;   /* length of the buffer */
	int ticks; /* time at which this chunk was initially
				  attempted to be written */
	int ctl;   /* not a message, but something else specific to the protocol */
};

struct tcp_async_data {
	/* the number of chunks pending to be written */
	int pending;
	/* the number of chunks allocated */
	int allocated;
	/* the oldest chunk in our write list */
	int oldest;
	/* the chunks that need to be written on this
	 * connection when it will become writable */
	struct tcp_async_chunk *chunks[0];
};

struct tcp_conn_profile {
	unsigned int connect_timeout;
	unsigned int con_lifetime;
	unsigned int msg_read_timeout;
	unsigned int send_threshold;
	unsigned char no_new_conn:1;

	enum tcp_conn_alias_mode alias_mode;

	unsigned char keepalive:1;
	unsigned int keepcount;
	unsigned int keepidle;
	unsigned int keepinterval;

	int attrs[TCP_ATTR_COUNT]; /* use (enum tcp_conn_attr) as index */
	unsigned int id; /* unique profile identifier (default profile ID is 0) */
};

/*! \brief TCP connection structure */
struct tcp_connection{
	int fd;					/*!< connection socket descriptor */
	gen_lock_t write_lock;
	unsigned int id;				/*!< id (unique!) used to retrieve a specific connection when reply-ing*/
	unsigned long long cid;					/*!< connection id (unique!) used to uniquely identify connections across space and time */
	struct receive_info rcv;		/*!< src & dst ip, ports, proto a.s.o*/
	volatile int refcnt;
	enum sip_protos type;			/*!< PROTO_TCP or a protocol over it, e.g. TLS */
	enum tcp_conn_states state;		/*!< connection state */
	void* extra_data;			/*!< TCP-main-private extra data associated to the connection, 0 for tcp*/
	/*!< deadline for the current in-progress read, if any */
	unsigned int timeout;
	/*!< the lifetime of the connection - watched by TCP main process
	 * in order to close un-used connections */
	unsigned int lifetime;
	unsigned id_hash;			/*!< hash index in the id_hash */
	struct tcp_connection* id_next;		/*!< next in id hash table */
	struct tcp_connection* id_prev;		/*!< prev in id hash table */
	struct tcp_connection* wq_next;		/*!< next pending write conn in shared queue */
	struct tcp_conn_alias con_aliases[TCP_CON_MAX_ALIASES];	/*!< Aliases for this connection */
	int aliases;				/*!< Number of aliases, at least 1 */
	struct tcp_req *con_req;	/*!< Per-connection TCP request buffer in TCP-main-private memory */
	void *proto_req;			/*!< Optional protocol-specific request state in TCP-main-private memory */
	void *proto_extra_id;		/*!< Optional shared protocol-specific match id */
	void *shared_data;		/*!< Optional shared attachment exported by the active protocol */
	unsigned int msg_attempts;	/*!< how many read attempts we have done for the last request */
	/*!< connection related flags */
	unsigned short flags;
	/*!< reactor state, written only by TCP main */
	volatile unsigned short main_flags;
	/*!< protected by tcp_write_queue->cond */
	unsigned char write_queued;
	struct tcp_conn_profile profile;
	/*!< protocol related & reserved flags */
	unsigned short proto_flags;
	struct struct_hist *hist;
	struct tcp_async_data *async;
	/* endpoints of the message which triggered this (outbound) connection,
	 * to be advertised via Proxy Protocol once the connect completes;
	 * valid only if its flags is PP_OK */
	struct proxy_protocol pp_out;
	/* protocol specific data attached to this connection, in TCP-main-private memory */
	void *proto_data;
	/* connection takeover: data attached by the module which registered the
	 * hooks and, if not 0, one more than how many of the pending chunks may
	 * be written; the latter is protected by the write_lock */
	void *tko;
	unsigned int tko_chunks;
};


/*! \brief add port as an alias for the "id" connection, as long as the conn
 * profile allows aliasing and, optionally, the Via header includes ";alias".
 * Note: pass a NULL @msg in order to unconditionally add the alias
 *
 * \return 0 on success,-1 on failure */
int tcpconn_add_alias(struct sip_msg *msg, unsigned int id, int port, int proto);


#define tcp_conn_set_lifetime( _c, _lt) \
	do { \
		unsigned int _timeout = get_ticks() + _lt;\
		if (_timeout > (_c)->lifetime ) \
			(_c)->lifetime = _timeout;\
	}while(0)

#define tcp_conn_reset_lifetime(_c) \
	tcp_conn_set_lifetime(_c, (_c)->profile.con_lifetime)

#define tcp_conn_set_msg_read_timeout(_c) \
	((_c)->timeout = get_ticks() + (_c)->profile.msg_read_timeout)

#endif
