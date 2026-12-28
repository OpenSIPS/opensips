/*
 * Copyright (C) 2014 OpenSIPS Solutions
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
 *  2014-10-16  created (bogdan)
 */


#ifndef _TM_ASYNC_H_
#define _TM_ASYNC_H_

#include "../../async.h"
#include "../../context.h"
#include "../../profiling.h"
#include "h_table.h"


typedef struct _async_tm_ctx {
	/* generic async context - MUST BE FIRST */
	async_ctx  async;
	profiling_ctx_t parent_ctx;
	int parent_ctx_set;
	/* the script route to be used to continue after the resume function;
	 * this is a reference in shm mem, that needs separated free */
	struct script_route_ref *resume_route;
	/* the type of the route where the suspend was done */
	int route_type;
	/* the processing context for the handled message */
	context_p msg_ctx;
	/* the transaction for the handled message */
	struct cell *t;

	enum kill_reason kr;

	/* the transaction that was cancelled by this message */
	struct cell *cancelled_t;
	/* e2e ACK */
	struct cell *e2eack_t;

	/* reply related things */
	struct sip_msg *reply;
	int reply_length;
	int branch;
	/* set if suspended by the per branch onreply route, before running the
	 * global one, which has to be run when resuming */
	int global_onreply;

} async_tm_ctx;

/* The context which suspended the reply processed by this worker, if any. To be
 * reset before running an onreply or resume route, in order to find out if the
 * route suspended the reply; only valid right after running the route */
extern async_tm_ctx *async_suspended_reply;


/*  TM function to handle async I/O ops based on trasactions
 */
int t_handle_async(struct sip_msg *msg, struct action* a,
      struct script_route_ref *resume_route,
      unsigned int timeout, void **params);

int t_resume_async(int fd, void *param, int was_timeout);


#endif

