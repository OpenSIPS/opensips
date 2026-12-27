/*
 * Copyright (C) 2015 OpenSIPS Project
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 *
 *
 * history:
 * ---------
 *  2015-01-xx  created (razvanc)
 */

#ifndef _API_PROTO_TI_H_
#define _API_PROTO_TI_H_

#include "../ip_addr.h"

#define PROTO_PREFIX "proto_"

struct receive_info;

typedef int (*proto_init_f)(struct socket_info *si);
typedef int (*proto_bind_f)(struct socket_info *si);
/* @ri: receive info of the message this one is sent on behalf of (NULL if
 * none), e.g. for advertising its original endpoints via Proxy Protocol */
typedef int (*proto_send_f)(const struct socket_info *si, char* buf,unsigned int len,
		const union sockaddr_union* to, int unsigned id,
		const struct receive_info *ri);
typedef int (*proto_dst_attr_f)(struct receive_info *rcv,
		int attr, void *value);

struct api_proto {
	proto_init_f			init_listener;
	proto_bind_f			bind_listener;
	proto_send_f			send;
	proto_dst_attr_f		dst_attr;
};

#endif /* _API_PROTO_TI_H_ */
