/*
 * Copyright (C) 2008-2020 OpenSIPS Solutions
 * Copyright (C) 2006 Voice System SRL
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */


#ifndef _DIALOG_DLG_HANDLERS_H_
#define _DIALOG_DLG_HANDLERS_H_

#include "../../parser/msg_parser.h"
#include "../../parser/parse_from.h"
#include "../../trim.h"
#include "../../str.h"
#include "../../pvar.h"
#include "../../ut.h"
#include "../tm/t_hooks.h"
#include "dlg_timer.h"

#define MAX_DLG_RR_PARAM_NAME 32

/* values for the sequential match mode */
#define SEQ_MATCH_DEFAULT   -1
#define SEQ_MATCH_STRICT_ID  0
#define SEQ_MATCH_FALLBACK   1
#define SEQ_MATCH_NO_ID      2
static inline int dlg_match_mode_str_to_int(const str *in)
{
	str did_only = str_init("did_only"),
	    did_fallback = str_init("did_fallback"),
	    did_none = str_init("did_none");

	if (!str_strcasecmp(in, &did_only))
		return SEQ_MATCH_STRICT_ID;

	if (!str_strcasecmp(in, &did_fallback))
		return SEQ_MATCH_FALLBACK;

	if (!str_strcasecmp(in, &did_none))
		return SEQ_MATCH_NO_ID;

	return SEQ_MATCH_DEFAULT;
}

/* [<instance>.]<hash index>.<h_id>: 16 hex digits and two separators */
#define DLG_DID_SIZE       (2*2*sizeof(int)+2)
#define RR_DLG_PARAM_SIZE  (DLG_DID_SIZE+2+MAX_DLG_RR_PARAM_NAME)
#define DLG_SEPARATOR      '.'

struct _dlg_cseq{
	struct dlg_cell *dlg;
	int dst_leg;
	str cseq;
};

typedef struct _dlg_cseq dlg_cseq_wrapper;

typedef int (*create_dlg_f)(struct sip_msg *req,int flags);

typedef void (*set_mod_flag_f)(struct dlg_cell *dlg, unsigned int flags);
typedef int (*is_mod_flag_set_f)(struct dlg_cell *dlg, unsigned int flags);

typedef void (*ref_dlg_f)(struct dlg_cell *dlg, unsigned int cnt);
typedef void (*unref_dlg_f)(struct dlg_cell *dlg, unsigned int cnt);

typedef str* (*get_rr_param_f)(void);

extern int ctx_timeout_idx;

#define ctx_timeout_get() \
	context_get_int(CONTEXT_GLOBAL,current_processing_ctx,ctx_timeout_idx)

#define ctx_timeout_set(_timeout) \
	context_put_int(CONTEXT_GLOBAL,current_processing_ctx, ctx_timeout_idx, _timeout)

extern int ctx_options_ping_interval_idx;

#define ctx_options_ping_interval_get() \
	context_get_int(CONTEXT_GLOBAL,current_processing_ctx,ctx_options_ping_interval_idx)

#define ctx_options_ping_interval_set(_ping_interval) \
	context_put_int(CONTEXT_GLOBAL,current_processing_ctx, ctx_options_ping_interval_idx, _ping_interval)

extern int ctx_reinvite_ping_interval_idx;

#define ctx_reinvite_ping_interval_get() \
	context_get_int(CONTEXT_GLOBAL,current_processing_ctx,ctx_reinvite_ping_interval_idx)

#define ctx_reinvite_ping_interval_set(_ping_interval) \
	context_put_int(CONTEXT_GLOBAL,current_processing_ctx, ctx_reinvite_ping_interval_idx, _ping_interval)

/* IMPORTANT - as the default value for INT in context is 0, we shift the
   last leg idx with +1 to avoid having idx 0; this shifting is hidden by the
   get /  set functions, so transparent for the usage */
extern int ctx_lastdstleg_idx;

#define ctx_lastdstleg_get() \
	(context_get_int(CONTEXT_GLOBAL,current_processing_ctx,ctx_lastdstleg_idx)-1)

#define ctx_lastdstleg_set(_lastleg) \
	context_put_int(CONTEXT_GLOBAL,current_processing_ctx, ctx_lastdstleg_idx, _lastleg+1)

typedef int (*validate_dialog_f) (struct sip_msg* req, struct dlg_cell *dlg);
typedef int (*fix_route_dialog_f) (struct sip_msg *req,struct dlg_cell *dlg);
/* the dialog is identified by callid if provided,
 * otherwise by h_entry and h_id */
typedef int (*terminate_dlg_f)(const str *callid, unsigned int h_entry,
		unsigned int h_id, const str *reason);
typedef int (*indialog_reply_f) (struct sip_msg *msg, int statuscode,
		void *param);
typedef void (*indialog_release_f) (void *param);
typedef int (*send_indialog_req_f)(struct dlg_cell *dlg, str *method,
		int leg, str *body, str *ct, str *hdrs, indialog_reply_f func,
		void *param, indialog_release_f release);


void init_dlg_handlers(int default_timeout,
		int default_options_ping_interval,
		int default_reinvite_ping_interval);

void destroy_dlg_handlers();

int dlg_create_dialog(struct cell* t, struct sip_msg *req,unsigned int flags);

void dlg_onreq(struct cell* t, int type, struct tmcb_params *param);

void dlg_onroute(struct sip_msg* req, str *rr_param, void *param);

void dlg_ontimeout( struct dlg_tl *tl);

void dlg_ondelete(struct dlg_tl *tl);

int dlg_get_did_buf(struct dlg_cell *dlg, str *buf);
str *dlg_get_did(struct dlg_cell *dlg);

int dlg_validate_dialog( struct sip_msg* req, struct dlg_cell *dlg);

int fix_route_dialog(struct sip_msg *req,struct dlg_cell *dlg);

int terminate_dlg(const str *callid, unsigned int h_entry, unsigned int h_id,
		const str *reason);

int send_indialog_request(struct dlg_cell *dlg, str *method,
		int leg, str *body, str *ct, str *hdrs, indialog_reply_f func,
		void *param, indialog_release_f release);
int send_prack_indialog_request(struct dlg_cell *dlg, struct sip_msg *rpl,
		int leg, str *body, str *ct, str *hdrs, indialog_reply_f func,
		void *param, indialog_release_f release);
int dlg_prepare_prack_headers(struct sip_msg *msg, str *headers, str *out,
		int enforce_onreply_route);
int dlg_ensure_reply_leg(struct dlg_cell *dlg, struct sip_msg *rpl);

void unreference_dialog(void *dialog);

int run_dlg_script_route(struct dlg_cell *dlg, int rt_idx);


static inline int parse_dlg_did(str *did, unsigned int *h_entry, unsigned int *h_id)
{
	char *s = did->s, *p, *end = did->s + did->len;
	const int max = 2 * sizeof(int);
	unsigned int part[3], inst, idx;
	int n = 0;

	for ( ; ; s=p+1 ) {
		for ( p=s ; p<end && *p!=DLG_SEPARATOR ; p++ );
		/* each part is 1 to 8 hex digits: more would be shifted out */
		if (n==3 || p==s || p-s>max || reverse_hex2int( s, p-s, &part[n])<0)
			goto error;
		n++;
		if (p==end)
			break;
	}

	/* a did without the instance part is a did of instance 0 */
	if (n==3) {
		inst = part[0];
		idx = part[1];
	} else if (n==2) {
		inst = 0;
		idx = part[0];
	} else
		goto error;
	if (inst>DLG_INSTANCE_MAX || idx>=DLG_HASH_SIZE_MAX)
		goto error;

	*h_entry = dlg_h_entry(idx, inst);
	*h_id = part[n-1];
	return 0;

error:
	LM_DBG("malformed did '%.*s'\n", did->len, did->s);
	return -1;
}

static inline int pre_match_parse( struct sip_msg *req, str *callid,
														str *ftag, str *ttag)
{
	if (parse_headers(req,HDR_CALLID_F|HDR_TO_F|HDR_FROM_F,0)<0 || !req->callid ||
	!req->to || !req->from) {
		LM_ERR("bad request or missing CALLID/TO hdr :-/\n");
		return -1;
	}

	if (get_to(req)->tag_value.len==0) {
		/* out of dialog request with preloaded Route headers; ignore. */
		return -1;
	}

	if (parse_from_header(req)<0 || get_from(req)->tag_value.len==0) {
		LM_ERR("failed to get From header(%.*s) (hdr=%p,parsed=%p,tag_len=%d) "
			"callid=<%.*s>\n",req->from->body.len, req->from->body.s,
			req->from, req->from?req->from->parsed:NULL,
			req->from?(req->from->parsed?get_from(req)->tag_value.len:0):0,
			req->callid->body.len, req->callid->body.s);
		return -1;
	}

	/* callid */
	*callid = req->callid->body;
	trim(callid);
	/* to tag */
	*ttag = get_to(req)->tag_value;
	/* from tag */
	*ftag = get_from(req)->tag_value;
	return 0;
}

static inline void get_totag(struct sip_msg *msg, str *tag)
{
	/* get to tag*/
	if (!msg->to && (parse_headers(msg, HDR_TO_F, 0) < 0 || !msg->to)) {
		LM_ERR("bad %s or missing TO hdr\n",
		       msg->first_line.type == SIP_REQUEST ? "request" : "reply");
		tag->s = NULL;
		tag->len = 0;
	} else {
		*tag = get_to(msg)->tag_value;
	}
}

int test_and_set_dlg_flag(struct dlg_cell *dlg, unsigned int mask,
		unsigned int value);
#endif
