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
 */


#include "../../sr_module.h"
#include "../../action.h"
#include "../../dprint.h"
#include "../../data_lump.h"
#include "../../data_lump_rpl.h"
#include "../../error.h"
#include "../../mem/mem.h"
#include "../../mem/shm_mem.h"
#include "../../str.h"
#include "../../re.h"
#include "../../ut.h"
#include "../../mod_fix.h"
#include "../../parser/parse_uri.h"
#include "../../parser/parse_allow.h"
#include "../../parser/parse_expires.h"
#include "../../parser/parse_event.h"
#include "../../parser/parse_hname2.h"
#include "../../parser/parse_methods.h"
#include "../../parser/parse_content.h"
#include "../../parser/parse_privacy.h"
#include "../../parser/parse_authenticate.h"
#include "../../parser/parse_supported.h"
#include "../../parser/parse_disposition.h"
#include "../../parser/parse_call_info.h"
#include "../../parser/parse_sst.h"
#include "../../parser/parse_from.h"
#include "../../parser/parse_rr.h"
#include "../../parser/sdp/sdp.h"
#include "../../parser/sdp/sdp_helpr_funcs.h"
#include "../../parser/contact/parse_contact.h"
#include "../../parser/digest/digest.h"
#include "../../msg_translator.h"
#include "../../mod_fix.h"
#include "../../trim.h"
#include "../../lib/cJSON.h"

#include "codecs.h"
#include "list_hdr.h"
#include "sdp_ops.h"
#include "uri.h"
#include "media_security.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h> /* for regex */
#include <regex.h>
#include <time.h>
#include <sys/time.h>
#include <fnmatch.h>


/* RFC822-conforming dates format:

   %a -- abbreviated week of day name (locale), %d day of month
   as decimal number, %b abbreviated month name (locale), %Y
   year with century, %T time in 24h notation
   */
#define TIME_FORMAT "Date: %a, %d %b %Y %H:%M:%S GMT"
#define MAX_TIME 64

#define MIME_IS_UNKNOWN(type) \
	(((type) >> 16) == TYPE_UNKNOWN || ((type) & 0xffff) == SUBTYPE_UNKNOWN)

struct mime_param {
	unsigned int type;
	str str;
};

/* Compare a MIME parameter with a decoded type and a str pointer. */
#define COMPARE_MIMES(_mime, _type, _str) \
	((MIME_IS_UNKNOWN((_mime)->type) || MIME_IS_UNKNOWN(_type)) ? \
		str_strcasecmp(&(_mime)->str, (_str)) == 0 : \
		(_mime)->type == (_type))

static int remove_hf(struct sip_msg* msg, int_str_t* hf);
static int remove_hf_re(struct sip_msg* msg, regex_t* re);
static int remove_hf_glob(struct sip_msg* msg, str* pattern);
static int get_glob_headers_values(struct sip_msg* msg, str* pattern,pv_spec_t* names, pv_spec_t *vals);
static int remove_hf_match_f(struct sip_msg* msg, void* pattern, int is_regex);
static int is_present_hf(struct sip_msg* msg, void* _match_hf);
static int append_to_reply_f(struct sip_msg* msg, str* key);
static int append_body_to_reply_f(struct sip_msg* msg, str* key);
static int append_hf(struct sip_msg *msg, str *str1, void *str2);
static int insert_hf(struct sip_msg *msg, str *str1, void *str2);
static int append_urihf(struct sip_msg *msg, str *str1, str *str2);
static int append_time_f(struct sip_msg* msg, char* , char *);
static int is_method_f(struct sip_msg *msg, void *meth);
static int has_body_f(struct sip_msg *msg, struct mime_param *mime);
static int is_privacy_f(struct sip_msg *msg, void *privacy);
static int remove_body_part_f(struct sip_msg *msg, struct mime_param *mime,
	void *revert);
static int add_body_part_f(struct sip_msg *msg, str *body, str *mime,
	str *extra_hdrs);
static int get_updated_body_part_f(struct sip_msg *msg,
	struct mime_param *mime,pv_spec_t* out);
static int w_is_audio_on_hold(struct sip_msg *msg);
static int w_sip_validate(struct sip_msg *msg, void *flags, pv_spec_t* err_txt);
static int w_sip_to_json(struct sip_msg *msg, pv_spec_t* out_json);

static int fixup_parse_hname(void** param);

static int fixup_method(void** param);
static int fixup_mime_type(void** param);
static int fixup_revert(void** param);
static int fixup_privacy(void** param);
static int fixup_validate_fl(void** param);

static int list_hdr_has_option(struct sip_msg *msg, void *hdr, str *option);
static int list_hdr_add_option(struct sip_msg *msg, void *hdr, str *option);
static int list_hdr_remove_option(struct sip_msg *msg, void *hdr, str *option);
static int w_has_totag(struct sip_msg *msg);

static int change_reply_status_f(struct sip_msg* msg, int* code, str* reason);

static int mod_init(void);

static const cmd_export_t cmds[]={
	{"append_to_reply",  (cmd_function)append_to_reply_f, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|ERROR_ROUTE},

	{"append_body_to_reply",  (cmd_function)append_body_to_reply_f, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|ERROR_ROUTE},

	{"append_hf",        (cmd_function)append_hf, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_parse_hname, fixup_free_pkg},
		{0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"insert_hf",        (cmd_function)insert_hf, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_parse_hname, fixup_free_pkg},
		{0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"append_urihf",     (cmd_function)append_urihf, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE},

	{"remove_hf",        (cmd_function)remove_hf, {
		{CMD_PARAM_STR, fixup_parse_hname, fixup_free_pkg}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"remove_hf_re",     (cmd_function)remove_hf_re, {
		{CMD_PARAM_REGEX, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"remove_hf_glob",   (cmd_function)remove_hf_glob, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"is_present_hf",    (cmd_function)is_present_hf, {
		{CMD_PARAM_STR, fixup_parse_hname, fixup_free_pkg}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"append_time",      (cmd_function)append_time_f, {{0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE },

	{"is_method",        (cmd_function)is_method_f, {
		{CMD_PARAM_STR, fixup_method, fixup_free_pkg}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"has_body",         (cmd_function)has_body_f, {
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_mime_type, fixup_free_pkg},
		{0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"has_body_part",    (cmd_function)has_body_f, {
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_mime_type, fixup_free_pkg},
		{0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"is_privacy",       (cmd_function)is_privacy_f, {
		{CMD_PARAM_STR, fixup_privacy, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"remove_body_part", (cmd_function)remove_body_part_f, {
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_mime_type, fixup_free_pkg},
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_revert, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE },

	{"add_body_part",    (cmd_function)add_body_part_f, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"get_updated_body_part",    (cmd_function)get_updated_body_part_f, {
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_mime_type, fixup_free_pkg},
		{CMD_PARAM_VAR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_exists",	(cmd_function)codec_find, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_exists_re",	(cmd_function)codec_find_re, {
		{CMD_PARAM_REGEX, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_delete",	(cmd_function)codec_delete,	{
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_delete_re",	(cmd_function)codec_delete_re, {
		{CMD_PARAM_REGEX, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_delete_except_re",	(cmd_function)codec_delete_except_re, {
		{CMD_PARAM_REGEX, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_move_up",	(cmd_function)codec_move_up, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_move_up_re",	(cmd_function)codec_move_up_re, {
		{CMD_PARAM_REGEX, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_move_down",	(cmd_function)codec_move_down, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"codec_move_down_re",	(cmd_function)codec_move_down_re, {
		{CMD_PARAM_REGEX, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"is_audio_on_hold",    (cmd_function)w_is_audio_on_hold, {{0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"sipmsg_validate",     (cmd_function)w_sip_validate, {
		{CMD_PARAM_STR|CMD_PARAM_OPT, fixup_validate_fl, 0},
		{CMD_PARAM_VAR|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE},

	{"change_reply_status", (cmd_function)change_reply_status_f, {
		{CMD_PARAM_INT, 0, 0},
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		ONREPLY_ROUTE },

	{"stream_exists",	(cmd_function)stream_find, {
		{CMD_PARAM_REGEX, 0, 0},
		{CMD_PARAM_REGEX|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"stream_delete",	(cmd_function)stream_delete, {
		{CMD_PARAM_REGEX, 0, 0},
		{CMD_PARAM_REGEX|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"list_hdr_has_option", (cmd_function)list_hdr_has_option, {
		{CMD_PARAM_STR, fixup_parse_hname, fixup_free_pkg},
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"list_hdr_add_option", (cmd_function)list_hdr_add_option, {
		{CMD_PARAM_STR, fixup_parse_hname, fixup_free_pkg},
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"list_hdr_remove_option", (cmd_function)list_hdr_remove_option, {
		{CMD_PARAM_STR, fixup_parse_hname, fixup_free_pkg},
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"has_totag", (cmd_function)w_has_totag, {{0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"ruri_has_param", (cmd_function)ruri_has_param, {
		{CMD_PARAM_STR, 0, 0},
		{CMD_PARAM_STR|CMD_PARAM_OPT, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"ruri_add_param", (cmd_function)ruri_add_param, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"ruri_del_param", (cmd_function)ruri_del_param, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"ruri_tel2sip", (cmd_function)ruri_tel2sip, {{0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},

	{"is_uri_user_e164", (cmd_function)is_uri_user_e164, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|FAILURE_ROUTE|LOCAL_ROUTE},
	{"get_glob_headers_values",   (cmd_function)get_glob_headers_values, {
		{CMD_PARAM_STR, 0, 0},
	        {CMD_PARAM_VAR, 0, 0},
	        {CMD_PARAM_VAR, 0, 0},
		{0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},
	{"sip_to_json",     (cmd_function)w_sip_to_json, {
		{CMD_PARAM_VAR, 0, 0}, {0, 0, 0}},
		REQUEST_ROUTE|ONREPLY_ROUTE|FAILURE_ROUTE|BRANCH_ROUTE|LOCAL_ROUTE},
	{"media_security_check", (cmd_function)media_security_check,
		{{0, 0, 0}}, ALL_ROUTES},
	{"media_security_profile", (cmd_function)media_security_profile, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}}, ALL_ROUTES},
	{"media_security_has", (cmd_function)media_security_has, {
		{CMD_PARAM_STR, 0, 0}, {0, 0, 0}}, ALL_ROUTES},

	{0,0,{{0,0,0}},0}
};

static const param_export_t params[] = {
	{"require_ice", INT_PARAM, &require_ice},
	{"require_dtls_srtp", INT_PARAM, &require_dtls_srtp},
	{"require_rtcp_mux", INT_PARAM, &require_rtcp_mux},
	{"require_turn_relay", INT_PARAM, &require_turn_relay},
	{"allow_sdes", INT_PARAM, &allow_sdes},
	{"emit_compliant", INT_PARAM, &emit_compliant},
	{0, 0, 0}
};

static const stat_export_t mod_stats[] = {
	{"media_security_checks", 0, &ms_checks},
	{"media_security_violations", 0, &ms_violations},
	{"media_security_ice_sdps", 0, &ms_ice_sdps},
	{"media_security_ice_candidate_sdps", 0, &ms_candidate_sdps},
	{"media_security_stun_srflx_sdps", 0, &ms_srflx_sdps},
	{"media_security_dtls_srtp_sdps", 0, &ms_dtls_sdps},
	{"media_security_turn_relay_sdps", 0, &ms_relay_sdps},
	{"media_security_sdes_sdps", 0, &ms_sdes_sdps},
	{"media_security_rtcp_mux_sdps", 0, &ms_rtcp_mux_sdps},
	{0, 0, 0}
};


struct module_exports exports= {
	"sipmsgops",  /* module name*/
	MOD_TYPE_DEFAULT,/* class of this module */
	MODULE_VERSION,
	DEFAULT_DLFLAGS, /* dlopen flags */
	0,				 /* load function */
	NULL,            /* OpenSIPS module dependencies */
	cmds,       /* exported functions */
	0,          /* exported async functions */
	params,     /* module parameters */
	mod_stats,  /* exported statistics */
	0,          /* exported MI functions */
	0,          /* exported pseudo-variables */
	0,			/* exported transformations */
	0,          /* extra processes */
	0,          /* module pre-initialization function */
	mod_init,   /* module initialization function */
	0,          /* response function */
	0,          /* destroy function */
	0,          /* per-child init function */
	0           /* reload confirm function */
};


static int mod_init(void)
{
	LM_INFO("initializing...\n");
	return media_security_init();
}

static int hf_already_removed(struct sip_msg* msg, unsigned int offset,
		unsigned int len, enum _hdr_types_t type)
{
	struct lump *it;
	/* parse only the msg headers, not the body */
	for (it = msg->add_rm; it; it = it->next) {
		if (it->op == LUMP_DEL && it->type == type &&
				it->u.offset == offset && it->len == len)
			return 1;
	}
	return 0;
}

static int remove_hf_re(struct sip_msg* msg, regex_t* re)
{
	return remove_hf_match_f(msg, re, 1);
}

static int remove_hf_glob(struct sip_msg* msg, str* pattern)
{
	return remove_hf_match_f(msg, pattern, 0);
}

static int remove_hf(struct sip_msg* msg, int_str_t* rhf)
{
	struct hdr_field *hf;
	struct lump* l;
	int cnt;

	cnt=0;

	/* we need to be sure we have seen all HFs */
	if (parse_headers(msg, HDR_EOH_F, 0) < 0) {
		LM_ERR("cannot parse message!\n");
		return -1;
	}

	for (hf=msg->headers; hf; hf=hf->next) {
		/* for well known header names str_hf->s will be set to NULL
		   during parsing of opensips.cfg and str_hf->len contains
		   the header type */
		if (!rhf->is_str)
		{
			if (rhf->i != hf->type)
				continue;
		} else {
			if (hf->type != HDR_OTHER_T)
				continue;
			if (hf->name.len != rhf->s.len)
				continue;
			if (strncasecmp(hf->name.s, rhf->s.s, hf->name.len) != 0)
				continue;
		}
		/* check to see if the header was already removed */
		if (hf_already_removed(msg, hf->name.s-msg->buf, hf->len,
					hf->type))
			continue;
		l=del_lump(msg, hf->name.s-msg->buf, hf->len, hf->type);
		if (l==0) {
			LM_ERR("no memory\n");
			return -1;
		}
		cnt++;
	}
	return cnt==0 ? -1 : 1;
}

static int remove_hf_match_f(struct sip_msg* msg, void* pattern, int is_regex)
{
	struct hdr_field *hf;
	struct lump* l;
	int cnt;
	str* pat = (str*)pattern;
	regex_t* re = (regex_t*)pattern;
	regmatch_t pmatch;
	char tmp;

	cnt=0;

	/* we need to be sure we have seen all HFs */
	if (parse_headers(msg, HDR_EOH_F, 0)!=0) {
		LM_ERR("failed to parse SIP message\n");
		return -1;
	}
	for (hf=msg->headers; hf; hf=hf->next) {
		tmp = *(hf->name.s+hf->name.len);
		*(hf->name.s+hf->name.len) = 0;
		if (!is_regex) { /* GLOB */
			#ifdef FNM_CASEFOLD
			if(fnmatch(pat->s, hf->name.s, FNM_CASEFOLD) !=0 ){
			#else
			if(fnmatch(pat->s, hf->name.s, 0) !=0 ){
			#endif
				*(hf->name.s+hf->name.len) = tmp;
				continue;
			}
		} else { /* REGEX */
			if(regexec(re, hf->name.s, 1, &pmatch, 0)!=0){
				*(hf->name.s+hf->name.len) = tmp;
				continue;
			}
		}

		*(hf->name.s+hf->name.len) = tmp;

		/* check to see if the header was already removed */
		if (hf_already_removed(msg, hf->name.s-msg->buf, hf->len,
					hf->type))
			continue;
		l=del_lump(msg, hf->name.s-msg->buf, hf->len, hf->type);
		if (l==0) {
			LM_ERR("no memory\n");
			return -1;
		}
		cnt++;
	}
	return cnt==0 ? -1 : 1;
}

static int is_present_hf(struct sip_msg* msg, void* _match_hf)
{
	int_str_t *match_hf = (int_str_t *)_match_hf;
	struct hdr_field *hf;
	pv_value_t pval;

	memset(&pval, '\0', sizeof pval);

	if (!match_hf->is_str) {
		pval.flags = PV_VAL_INT;
		pval.ri = match_hf->i;
	} else {
		pval.flags = PV_VAL_STR;
		pval.rs = match_hf->s;
	}

	/* we need to be sure we have seen all HFs */
	if (parse_headers(msg, HDR_EOH_F, 0) < 0) {
		LM_ERR("cannot parse message!\n");
		return -1;
	}

	if (pval.flags & PV_VAL_INT) {
		for (hf=msg->headers; hf; hf=hf->next)
			if (pval.ri == hf->type)
				return 1;
	} else {
		for (hf=msg->headers; hf; hf=hf->next)
			if (hf->type == HDR_OTHER_T &&
				hf->name.len == pval.rs.len &&
				strncasecmp(hf->name.s, pval.rs.s, hf->name.len) == 0)
				return 1;
	}

	LM_DBG("header '%.*s'(%d) not found\n", pval.rs.len, pval.rs.s, pval.ri);

	return -1;
}


static int append_time_f(struct sip_msg* msg, char* p1, char *p2)
{


	size_t len;
	char time_str[MAX_TIME];
	time_t now;
	struct tm *bd_time;
	struct tm bd_time_buff;

	now=time(0);

	bd_time=gmtime_r(&now, &bd_time_buff);
	if (bd_time==NULL) {
		LM_ERR("gmtime failed\n");
		return -1;
	}

	len=strftime(time_str, MAX_TIME, TIME_FORMAT, bd_time);
	if (len>MAX_TIME-2 || len==0) {
		LM_ERR("unexpected time length\n");
		return -1;
	}

	time_str[len]='\r';
	time_str[len+1]='\n';


	if (add_lump_rpl(msg, time_str, len+2, LUMP_RPL_HDR)==0)
	{
		LM_ERR("unable to add lump\n");
		return -1;
	}

	return 1;
}


static int append_to_reply_f(struct sip_msg* msg, str* key)
{
	if ( add_lump_rpl( msg, key->s, key->len, LUMP_RPL_HDR)==0 )
	{
		LM_ERR("unable to add lump_rl\n");
		return -1;
	}

	return 1;
}


static int append_body_to_reply_f(struct sip_msg* msg, str* body)
{
	struct lump_rpl *l;

	l = get_lump_rpl( msg, LUMP_RPL_BODY);
	if (l) {
		if (replace_lump_rpl(l, body->s, body->len, LUMP_RPL_BODY)!=0) {
			LM_ERR("unable to replace existing body lump_rl\n");
			return -1;
		}
	} else {
		if (add_lump_rpl( msg, body->s, body->len, LUMP_RPL_BODY)==NULL) {
			LM_ERR("unable to create new body lump_rl\n");
			return -1;
		}
	}

	return 1;
}


/* add str1 to end of header or str1.r-uri.str2 */

static int add_hf_helper(struct sip_msg* msg, str *str1, str *str2,
		str *hfval, int mode, int_str_t *hfanc)
{
	struct lump* anchor;
	struct hdr_field *hf;
	char *s;
	int len;
	str s0;

	if (parse_headers(msg, HDR_EOH_F, 0) == -1) {
		LM_ERR("error while parsing message\n");
		return -1;
	}

	hf = 0;
	if(hfanc) {
		for (hf=msg->headers; hf; hf=hf->next) {
			if(!hfanc->is_str)
			{
				if (hfanc->i!=hf->type)
					continue;
			} else {
				if (hf->type!=HDR_OTHER_T)
					continue;
				if (hf->name.len!=hfanc->s.len)
					continue;
				if (str_strcmp(&hf->name, &hfanc->s)!=0)
					continue;
			}
			break;
		}
	}

	if(mode == 0) { /* append */
		if(hf==0) { /* after last header */
			anchor = anchor_lump(msg, msg->unparsed - msg->buf, 0);
		} else { /* after hf */
			anchor = anchor_lump(msg, hf->name.s + hf->len - msg->buf, 0);
		}
	} else { /* insert */
		if(hf==0) { /* before first header */
			anchor = anchor_lump(msg, msg->headers->name.s - msg->buf, 0);
		} else { /* before hf */
			anchor = anchor_lump(msg, hf->name.s - msg->buf, 0);
		}
	}

	if(anchor == 0) {
		LM_ERR("can't get anchor\n");
		return -1;
	}

	if(str1) {
		s0 = *str1;
	} else {
		if(hfval) {
			s0 = *hfval;
		} else {
			s0.len = 0;
			s0.s   = 0;
		}
	}

	len=s0.len;
	if (str2) len+= str2->len + REQ_LINE(msg).uri.len;

	s = (char*)pkg_malloc(len);
	if (!s) {
		LM_ERR("no pkg memory left\n");
		return -1;
	}

	memcpy(s, s0.s, s0.len);
	if (str2) {
		memcpy(s+s0.len, REQ_LINE(msg).uri.s, REQ_LINE(msg).uri.len);
		memcpy(s+s0.len+REQ_LINE(msg).uri.len, str2->s, str2->len );
	}

	if (insert_new_lump_before(anchor, s, len, 0) == 0) {
		LM_ERR("can't insert lump\n");
		pkg_free(s);
		return -1;
	}
	return 1;
}

static int append_hf(struct sip_msg *msg, str *str1, void *str2)
{
	return add_hf_helper(msg, 0, 0, str1, 0, (int_str_t *)str2);
}

static int insert_hf(struct sip_msg *msg, str *str1, void *str2)
{
	return add_hf_helper(msg, 0, 0, str1, 1, (int_str_t *)str2);
}

static int append_urihf(struct sip_msg *msg, str *str1, str *str2)
{
	return add_hf_helper(msg, str1, str2, 0, 0, 0);
}

static int is_method_f(struct sip_msg *msg, void *meth)
{
	str *m;

	m = (str *)meth;
	if(msg->first_line.type==SIP_REQUEST)
	{
		if(m->s==0)
			return (msg->first_line.u.request.method_value&m->len)?1:-1;
		else
			return (msg->first_line.u.request.method_value==METHOD_OTHER
					&& msg->first_line.u.request.method.len==m->len
					&& (strncasecmp(msg->first_line.u.request.method.s, m->s,
							m->len)==0))?1:-1;
	}
	if(parse_headers(msg, HDR_CSEQ_F, 0)!=0 || msg->cseq==NULL)
	{
		LM_ERR("cannot parse cseq header\n");
		return -1; /* should it be 0 ?!?! */
	}
	if(m->s==0)
		return (get_cseq(msg)->method_id&m->len)?1:-1;
	else
		return (get_cseq(msg)->method_id==METHOD_OTHER
				&& get_cseq(msg)->method.len==m->len
				&& (strncasecmp(get_cseq(msg)->method.s, m->s,
						m->len)==0))?1:-1;
}


static int fixup_parse_hname(void** param)
{
	char *c;
	int len;
	struct hdr_field hdr;
	int_str_t *outval;
	str *hn = (str *)*param;

	outval = pkg_malloc(sizeof *outval + hn->len + 1);
	if (!outval) {
		LM_ERR("oom\n");
		return -1;
	}
	memset(outval, 0, sizeof *outval);

	/* parse_hname2() accepts a minimum 4 bytes len buffer
	 * for parsing, so whatever is the len of the header name,
	 * fill it up to 4 */
	len = (hn->len < 3) ? (4) : (hn->len + 1);
	c = pkg_malloc( len );
	if (!c)
		return E_OUT_OF_MEM;

	memcpy(c, hn->s, hn->len);
	c[hn->len] = ':';

	if (parse_hname2(c, c + len, &hdr) == 0)
	{
		LM_ERR("error parsing header name\n");
		goto err_free;
	}

	pkg_free(c);

	if (hdr.type != HDR_OTHER_T && hdr.type != HDR_ERROR_T)
	{
		LM_DBG("using hdr type (%d) instead of <%.*s>\n",
				hdr.type, hn->len, hn->s);

		outval->i = hdr.type;
	} else {
		outval->is_str = 1;
		outval->s.s = (char *)(outval + 1);
		memcpy(outval->s.s, hn->s, hn->len);
		outval->s.len = hn->len;
		outval->s.s[outval->s.len] = '\0';
	}

	*param = outval;
	return 0;

err_free:
	pkg_free(outval);
	return E_UNSPEC;
}

/*
 * Convert char* method to str* parameter
 */
static int fixup_method(void** param)
{
	str* s;
	char *p;
	int m;
	unsigned int method;

	s = (str*)pkg_malloc(sizeof(str));
	if (!s) {
		LM_ERR("no pkg memory left\n");
		return E_UNSPEC;
	}

	*s = *(str *)*param;
	if(s->len==0)
	{
		LM_ERR("empty method name\n");
		pkg_free(s);
		return E_UNSPEC;
	}
	m=0;
	p=s->s;
	while(*p)
	{
		if(*p=='|')
		{
			*p = ',';
			m=1;
		}
		p++;
	}
	if(parse_methods(s, &method)!=0)
	{
		LM_ERR("bad method names\n");
		pkg_free(s);
		return E_UNSPEC;
	}

	if(m==1)
	{
		if(method==METHOD_UNDEF || method&METHOD_OTHER)
		{
			LM_ERR("unknown method in list [%.*s/%d] - must be "
				"only defined methods\n", s->len, s->s, method);
			return E_UNSPEC;
		}
		LM_DBG("using id for methods [%.*s/%d]\n",
				s->len, s->s, method);
		s->s = 0;
		s->len = method;
	} else {
		if(method!=METHOD_UNDEF && method!=METHOD_OTHER)
		{
			LM_DBG("using id for method [%.*s/%d]\n",
					s->len, s->s, method);
			s->s = 0;
			s->len = method;
		} else
			LM_DBG("name for method [%.*s/%d]\n",
					s->len, s->s, method);
	}

	*param = (void*)s;
	return 0;
}

/*
 * Convert char* privacy value to corresponding bit value
 */
static int fixup_privacy(void** param)
{
	str *p = (str *)*param;
	unsigned int val;

	if (p->len == 0) {
		LM_ERR("empty privacy value\n");
		return E_UNSPEC;
	}

	if (parse_priv_value(p->s, p->len, &val) != p->len) {
		LM_ERR("invalid privacy value\n");
		return E_UNSPEC;
	}

	*param = (void *)(long)val;
	return 0;
}

static int fixup_mime_type(void** param)
{
	char *p;
	char *r;
	unsigned int type;
	str *s = (str *)*param;
	struct mime_param *mime;

	if (!s)
		return 0;

	trim(s);
	p = s->s;

	if (p==0 || s->len==0 || p[0]==0) {
		type = 0;
	} else {
		r = decode_mime_type( p, p + s->len , &type , NULL);
		if (r==0) {
			LM_ERR("unsupported mime <%s>\n",p);
			return E_CFG;
		}
		if ( r!=p + s->len ) {
			LM_ERR("multiple mimes not supported!\n");
			return E_CFG;
		}
	}

	mime = pkg_malloc(sizeof(*mime));
	if (!mime) {
		LM_ERR("no pkg memory left\n");
		return E_OUT_OF_MEM;
	}
	mime->type = type;
	/* The script parser owns the string for the lifetime of the script. */
	mime->str = *s;

	*param = mime;
	return 0;
}

static int fixup_revert(void** param)
{
	str revert = str_init("revert");

	if (!str_strcmp((str *)*param, &revert))
		*param = (void *)(long)1;
	else
		*param = (void *)(long)0;

	return 0;
}


static int has_body_f(struct sip_msg *msg, struct mime_param *mime)
{
	struct body_part * p;

	if ( msg->content_length==NULL ) {
		if (parse_headers(msg,HDR_CONTENTLENGTH_F, 0)==-1)
			return -1;

		if (msg->rcv.proto!=PROTO_UDP && (
		(msg->content_length==NULL) || get_content_length (msg)==0 ) ) {
			LM_DBG("no content length hdr or zero len\n");
			/* Nothing to see here, please move on. */
			return -1;
		}
	}

	if (mime && (mime->type >> 16) == TYPE_MULTIPART)
	{
		int type = parse_content_type_hdr(msg);

		if (type <= 0)
			return -1;

		return COMPARE_MIMES(mime, type, &msg->content_type->body) ? 1 : -1;
	}

	/* check type also? */
	if (mime==NULL || mime->type==0)
		return 1;

	if (parse_sip_body(msg)<0 || msg->body==NULL) {
		LM_DBG("no body found\n");
		return -1;
	}

	p = &msg->body->first;
	while (p)
	{
		if (COMPARE_MIMES(mime, p->mime, &p->mime_s))
			return 1;
		p = p->next;
	}

	return -1;
}


static int is_privacy_f(struct sip_msg *msg, void *privacy)
{
	if (parse_privacy(msg) == -1)
		return -1;

	return get_privacy_values(msg) & ((unsigned int)(long)privacy) ? 1 : -1;

}


static int remove_body_part_f(struct sip_msg *msg, struct mime_param *mime,
																void *revert)
{
	struct sip_msg_body * b;
	struct body_part * p;
	int deleted = 0;
	int match;

	if (parse_sip_body(msg)<0 || (b=msg->body)==NULL) {
		LM_DBG("no body found\n");
		return -1;
	}

	p = &b->first;
	deleted = -1;

	for ( p=&b->first ; p ; p=p->next) {

		if (mime==NULL || mime->type==0) {
			match = 1;
		} else {
			match = COMPARE_MIMES(mime, p->mime, &p->mime_s);
			if (revert)
				match = !match;
		}

		if (match) {
			delete_body_part( msg, p);
			deleted =  1;
		}

	}

	return deleted;
}

/*
 *	Function to add a new body
 * */
static int add_body_part_f(struct sip_msg *msg, str *body, str *mime,
                           str *extra_hdrs)
{
	if (body->len == 0) {
		LM_ERR("null body parameter\n");
		return -1;
	}

	if (mime->len == 0) {
		LM_ERR("empty mime value\n");
		return -1;
	}

	if (extra_hdrs && extra_hdrs->len == 0)
		extra_hdrs = NULL;

	if (!add_body_part(msg, mime, extra_hdrs, body)) {
		LM_ERR("failed to add new body part <%.*s>\n", mime->len, mime->s);
		return -1;
	}

	return 1;
}


/*
 *	Function to apply all pending changes over a body part and
 *	return the result into a variable
 * */
static int get_updated_body_part_f(struct sip_msg *msg,
									struct mime_param *mime, pv_spec_t* res)
{
	static str out = {NULL, 0};
	struct body_part *p = NULL, *it;
	unsigned int out_offs, orig_offs, parts = 0;
	pv_value_t val;


	if (parse_sip_body(msg)<0 || msg->body==NULL) {
		LM_DBG("no body found\n");
		return -1;
	}


	if (mime && mime->type) {

		p = &msg->body->first;
		while (p) {
			if ( (p->flags&SIP_BODY_PART_FLAG_DELETED) == 0
			&& COMPARE_MIMES(mime, p->mime, &p->mime_s) )
				break;

			p = p->next;
		}

		if (p==NULL)
			return -2;  /* not found */

		/* found */

		/* iterate again and mark all the other as DELETED */
		for (it = &msg->body->first ; it ; it=it->next)
			if (it!=p) {
				if (it->flags&SIP_BODY_PART_FLAG_DELETED)
					it->flags |= SIP_BODY_PART_FLAG_MARKED;
				else
					it->flags |= SIP_BODY_PART_FLAG_DELETED;
			}

		parts = msg->body->updated_part_count;
		msg->body->updated_part_count = 1;

		/* now the body is faked as having only one part,
		 * so the body assembler will generate output only for it */
	}


	/* re-assemble the whole body, with all its existing parts */

	/* calculate the new len; the SIP headers are left as they are, since
	 * the output goes to a variable and the message is not changed */
	out.len = prep_reassemble_body_parts_ex( msg, msg->rcv.bind_address, 0);

	/* get the new buffer */
	if (out.s)
		pkg_free(out.s);
	out.s = (char*)pkg_malloc(out.len+1);
	if (out.s==0){
		LM_ERR("out of pkg mem\n");
		return -1;
	}

	/* generate the out buffer */
	out_offs = 0;
	orig_offs = msg->body->body.s - msg->buf;
	reassemble_body_parts( msg, out.s, &out_offs, &orig_offs,
		msg->rcv.bind_address);

	if (out_offs!=out.len) {
		LM_BUG("len mismatch : calculated %d, written %d\n", out.len, out_offs);
		abort();
	}


	if (mime && mime->type) {

		/* restore the correct DELETED flag */
		for (it = &msg->body->first ; it ; it=it->next)
			if (it!=p) {
				if (it->flags&SIP_BODY_PART_FLAG_MARKED)
					it->flags &= ~SIP_BODY_PART_FLAG_MARKED;
				else
					it->flags &= ~SIP_BODY_PART_FLAG_DELETED;
			}

		msg->body->updated_part_count = parts;

	}

	/* continue setting the output variable with the result */
	val.rs = out;
	val.flags = PV_VAL_STR;
	if (pv_set_value( msg, res, 0, &val)!=0) {
		LM_ERR("failed to set the result to script var\n");
		return -1;
	}

	return 1;
}


#define SIP_PARSE_SDP	0x1
#define SIP_PARSE_HDR	0x2
#define SIP_PARSE_NOMF	0x4
#define SIP_PARSE_RURI	0x8
#define SIP_PARSE_TO 0x10
#define SIP_PARSE_FROM 0x20
#define SIP_PARSE_CONTACT 0x40

static int fixup_validate_fl(void** param)
{
	char *flags_s, *end;
	unsigned long flags = 0;

	if (!*param)
		return 0;

	flags_s = ((str *)*param)->s;
	end = flags_s + ((str *)*param)->len;

	for ( ; flags_s < end; flags_s++) {
		switch (*flags_s) {
			case 's':
			case 'S':
				flags |= SIP_PARSE_SDP;
				break;

			case 'h':
			case 'H':
				flags |= SIP_PARSE_HDR;
				break;

			case 'm':
			case 'M':
				flags |= SIP_PARSE_NOMF;
				break;

			case 'r':
			case 'R':
				flags |= SIP_PARSE_RURI;
				break;

			case 't':
			case 'T':
				flags |= SIP_PARSE_TO;
				break;

			case 'f':
			case 'F':
				flags |= SIP_PARSE_FROM;
				break;

			case 'c':
			case 'C':
				flags |= SIP_PARSE_CONTACT;
				break;

			default:
				LM_DBG("unknown option \'%c\'\n", *flags_s);
				break;
		}
	}

	*param = (void *)(unsigned long)flags;
	return 0;
}

static int sip_validate_hdrs(struct sip_msg *msg)
{
	struct disposition *disp;
	struct hdr_field* hf, *hf2;
	struct to_body *to;
	content_t * cont;
	struct via_body *via_b;
	str str_aux;
	char *s_aux, *e_aux;
	unsigned u_aux;
	int i_aux;
	struct sip_uri uri, uri2;

#define CHECK_HDR_EMPTY() \
	do { \
		str_aux = hf->body; \
		trim_len( str_aux.len , str_aux.s , hf->body ); \
		if (str_aux.len <= 0) { \
			LM_DBG("header '%.*s' has invalid value %d\n", \
					hf->name.len, hf->name.s, str_aux.len); \
			goto failed; \
		} \
	} while (0)

#define CHECK_HDR_FUNC(_f, _o) \
	do { \
		if (_f(_o) < 0) { \
			LM_DBG("cannot parse '%.*s' header\n", \
					hf->name.len, hf->name.s); \
			goto failed; \
		} \
	} while (0)

	/* skip via, cseq, to and content length
	 * = we can be sure that they have been properly parsed =
	 * = because otherwise the code wouldn't reach here =
	 * = but in 'parse_msg'*/

	for (hf = msg->headers; hf; hf = hf->next) {
		/* try to eliminate errors fast */
		if (hf->type == HDR_ERROR_T) {
			LM_DBG("header %.*s could not be properly parsed\n",
					hf->name.len, hf->name.s);
			goto failed;
		}
		/* was successfully parsed previously */
		if (hf->parsed)
			continue;

		/* try to manually parse them */
		switch (hf->type) {
			case HDR_CONTENTTYPE_T:
				if (!(cont = pkg_malloc(sizeof (content_t)))) {
					LM_ERR("Unable to allocate memory\n");
					goto failed;
				}
				memset(cont, 0, sizeof (content_t));

				/* it seams we have to parse it! :-( */
				e_aux = hf->body.s + hf->body.len;
				if ((s_aux = decode_mime_type(hf->body.s, e_aux ,
								&u_aux, cont)) == 0) {
					pkg_free(cont);
					goto failed;
				}
				if (e_aux != s_aux) {
					LM_DBG("the header CONTENT_TYPE contains "
							"more than one mime type :-(!\n");
					pkg_free(cont);
					goto failed;
				}
				if ((u_aux&0x00ff)==SUBTYPE_ALL || (u_aux>>16)==TYPE_ALL) {
					LM_DBG("invalid mime with wildcard '*'"
							" in Content-Type hdr!\n");
					pkg_free(cont);
					goto failed;
				}
				cont->type = u_aux;
				hf->parsed = cont;
				break;

			case HDR_VIA2_T:
				via_b=pkg_malloc(sizeof(struct via_body));
				if (!via_b) {
					LM_ERR("out of pkg memory\n");
					goto failed;
				}
				memset(via_b, 0, sizeof(struct via_body));
				parse_via(hf->body.s,
						hf->body.s + hf->body.len, via_b);
				if (via_b->error==PARSE_ERROR){
					LM_DBG("bad via header\n");
					free_via_list(via_b);
					goto failed;
				}
				via_b->hdr.s = hf->name.s;
				via_b->hdr.len = hf->name.len;
				hf->parsed = via_b;
				break;

			case HDR_CONTENTDISPOSITION_T:
				if (!(disp = (struct disposition*)
							pkg_malloc(sizeof(struct disposition)))) {
					LM_ERR("no more pkg memory\n");
					goto failed;
				}
				memset(disp, 0, sizeof(struct disposition));

				if (parse_disposition(&(hf->body), disp)<0) {
					free_disposition(&disp);
					LM_DBG("cannot parse disposition\n");
					goto failed;
				}
				/* even if success, we need to free the parsed disposition
				   hdr as it is not linked anywhere */
				free_disposition(&disp);
				break;

			/* To style headers */
			case HDR_FROM_T:
			case HDR_RPID_T:
			case HDR_REFER_TO_T:
				/* these are similar */
				if (!(to = pkg_malloc(sizeof(struct to_body)))) {
					LM_ERR("out of pkg_memory\n");
					goto failed;
				}
				parse_to(hf->body.s,  hf->body.s + hf->body.len + 1, to);
				if (to->error == PARSE_ERROR) {
					LM_DBG("bad '%.*s' header\n",
							hf->name.len, hf->name.s);
					pkg_free(to);
					goto failed;
				}
				hf->parsed = to;
				break;

			/* multi-To style headers */
			case HDR_PPI_T:
			case HDR_PAI_T:
			case HDR_DIVERSION_T:
				/* these are similar */
				if (!(to = pkg_malloc(sizeof(struct to_body)))) {
					LM_ERR("out of pkg_memory\n");
					goto failed;
				}
				parse_multi_to(hf->body.s,  hf->body.s + hf->body.len + 1, to);
				if (to->error == PARSE_ERROR) {
					LM_DBG("bad '%.*s' header\n",
							hf->name.len, hf->name.s);
					pkg_free(to);
					goto failed;
				}
				hf->parsed = to;
				if(hf->type==HDR_PPI_T || hf->type==HDR_PAI_T) {
					/* check enforcements as per RFC3325 */
					if (parse_uri( to->uri.s, to->uri.len, &uri)<0) {
						LM_ERR("invalid uri [%.*s] in first [%.*s] value\n",
							to->uri.len, to->uri.s,
							hf->name.len, hf->name.s);
						goto failed;
					}
					/* a second value ? */
					if (to->next || hf->sibling) {
						if (to->next) {
							hf2 = hf;
							to = to->next;
						} else {
							hf2 = hf->sibling;
							if (!(to = pkg_malloc(sizeof(struct to_body)))) {
								LM_ERR("out of pkg_memory\n");
								goto failed;
							}
							parse_multi_to( hf2->body.s,
								hf2->body.s + hf2->body.len +1, to);
							if (to->error == PARSE_ERROR) {
								LM_DBG("bad '%.*s' header\n",
										hf2->name.len, hf2->name.s);
								pkg_free(to);
								goto failed;
							}
							hf2->parsed = to;
						}
						if (parse_uri( to->uri.s, to->uri.len, &uri2)<0) {
							LM_ERR("invalid uri [%.*s] in second [%.*s] "
								"value\n", to->uri.len, to->uri.s,
								hf2->name.len, hf2->name.s);
							goto failed;
						}
						if (!(((uri.type==SIP_URI_T || uri.type==SIPS_URI_T) &&
						(uri2.type==TEL_URI_T || uri2.type==TELS_URI_T))
						||
						((uri2.type==SIP_URI_T || uri2.type==SIPS_URI_T) &&
						(uri.type==TEL_URI_T || uri.type==TELS_URI_T))) ) {
							LM_ERR("invalid uri type combination in "
								"first [%d] and second [%d] hdrs [%.*s]\n",
								uri.type, uri2.type,
								hf2->name.len, hf2->name.s);
							goto failed;
						}
						if (to->next || hf2->sibling) {
							LM_ERR("too many values (max=2) for hdr [%.*s]\n",
								hf2->name.len, hf2->name.s);
							goto failed;
						}
					}
				}
				break;

			case HDR_MAXFORWARDS_T:
				CHECK_HDR_EMPTY();
				/* should be a number */
				u_aux = str2s(str_aux.s, str_aux.len, &i_aux);
				if (i_aux) {
					LM_DBG("invalid body number in '%.*s'\n",
							hf->name.len, hf->name.s);
					goto failed;
				}
				/* do not write back the value, let he MF module do its
				 * own magic on how to store the parsed value */
				//hf->parsed = (void*)(unsigned long)u_aux;
				break;

			case HDR_SUPPORTED_T:
				CHECK_HDR_FUNC(parse_supported, msg);
				break;

			case HDR_ACCEPT_T:
				CHECK_HDR_FUNC(parse_accept_hdr, msg);
				break;

			case HDR_PRIVACY_T:
				CHECK_HDR_FUNC(parse_privacy, msg);
				break;

			case HDR_CONTACT_T:
				CHECK_HDR_FUNC(parse_contact, hf);
				break;

			case HDR_PATH_T:
			case HDR_ROUTE_T:
			case HDR_RECORDROUTE_T:
				CHECK_HDR_FUNC(parse_rr, hf);
				break;

			case HDR_AUTHORIZATION_T:
			case HDR_PROXYAUTH_T:
				CHECK_HDR_FUNC(parse_credentials, hf);
				break;

			case HDR_EXPIRES_T:
				CHECK_HDR_FUNC(parse_expires, hf);
				break;

			case HDR_ALLOW_T:
				CHECK_HDR_FUNC(parse_allow, msg);
				break;

			case HDR_EVENT_T:
				CHECK_HDR_FUNC(parse_event, hf);
				break;

			case HDR_SESSION_EXPIRES_T:
				CHECK_HDR_FUNC(parse_session_expires_body, hf);
				break;

			case HDR_CALL_INFO_T:
				CHECK_HDR_FUNC(parse_call_info_header, msg);
				break;

			case HDR_MIN_SE_T:
			case HDR_MIN_EXPIRES_T:
				CHECK_HDR_FUNC(parse_min_se_body, hf);
				break;

			case HDR_PROXY_AUTHENTICATE_T:
			case HDR_WWW_AUTHENTICATE_T:
				CHECK_HDR_FUNC(_parse_authenticate_header, hf);
				break;

			case HDR_CALLID_T:
			case HDR_PROXYREQUIRE_T:
			case HDR_UNSUPPORTED_T:
			case HDR_ACCEPTLANGUAGE_T:
			case HDR_ORGANIZATION_T:
			case HDR_PRIORITY_T:
			case HDR_SUBJECT_T:
			case HDR_USERAGENT_T:
			case HDR_ACCEPTDISPOSITION_T:
			case HDR_RETRY_AFTER_T:
				/* headers that must have body */
				CHECK_HDR_EMPTY();
				break;

			case HDR_ERROR_T:
				LM_DBG("[BUG] this can't be possible\n");
				goto failed;

			case HDR_VIA1_T:
			case HDR_TO_T:
			case HDR_CSEQ_T:
			case HDR_CONTENTLENGTH_T:
			case HDR_EOH_T:
				LM_DBG("duplicate header \'%.*s\'\n",
						hf->name.len, hf->name.s);
			case HDR_OTHER_T:
			default:
				/* unknown or already parsed */
				break;
		}
	}

	return 0;
failed:
	return -1;
}


static int check_hostname(str *domain)
{
	char *p, *end;

	if (!domain || domain->len < 0) {
		LM_DBG("inexistent domain\n");
		return -1;
	}

	/* always starts with a ALPHANUM */
	if (!_isalnum(domain->s[0]) && (domain->s[0] != '[')) {
		LM_DBG("invalid starting character in domain: %c[%d]\n",
			domain->s[0], domain->s[0]);
		return -1;
	}

	/* check the last character separately, as it cannot contain '-' */
	end = domain->s + domain->len - 1;

	for (p = domain->s + 1; p < end; p++) {
		if (!_isalnum(*p) && (*p != '-') && (*p != ':')) {
			if (*p != '.') {
				LM_DBG("invalid character in hostname: %c[%d]\n", *p, *p);
				return -1;
			} else if (*(p - 1) == '.') {
				LM_DBG("two consecutive '.' are not allowed in hostname\n");
				return -1;
			}
		}
	}

	/* check if the last character is a '-' */
	if (!_isalnum(*end) && (*end != '.') && (*end != ']')) {
		LM_DBG("invalid character at the end of the domain: %c[%d]\n",
			*end, *end);
		return -1;
	}
	return 0;

}


#define CHECK_HEADER(_m, _h) \
	do { \
		if (!msg->_h) { \
			LM_DBG( _m " doesn't have " #_h " header\n"); \
			goto failed; \
		} \
	} while (0)

#define MAX_REASON 256

enum sip_validation_failures {
	SV_NO_ERROR=0,
	SV_NO_MSG=-1,
	SV_HDR_PARSE_ERROR=-2,
	SV_NO_CALLID=-3,
	SV_NO_CONTENT_LENGTH=-4,
	SV_INVALID_CONTENT_LENGTH=-5,
	SV_PARSE_SDP=-6,
	SV_NO_CSEQ=-7,
	SV_NO_FROM=-8,
	SV_NO_TO=-9,
	SV_NO_VIA1=-10,
	SV_RURI_PARSE_ERROR=-11,
	SV_BAD_HOSTNAME=-12,
	SV_NO_MF=-13,
	SV_NO_CONTACT=-14,
	SV_PATH_NONREGISTER=-15,
	SV_NOALLOW_405=-16,
	SV_NOMINEXP_423=-17,
	SV_NO_PROXY_AUTH=-18,
	SV_NO_UNSUPPORTED=-19,
	SV_NO_WWW_AUTH=-20,
	SV_NO_CONTENT_TYPE=-21,
	SV_TO_PARSE_ERROR=-22,
	SV_TO_DOMAIN_ERROR=-23,
	SV_FROM_PARSE_ERROR=-24,
	SV_FROM_DOMAIN_ERROR=-25,
	SV_CONTACT_PARSE_ERROR=-26,
	SV_BAD_USERNAME=-27,
	SV_FROM_USERNAME_ERROR=-28,
	SV_TO_USERNAME_ERROR=-29,
	SV_BAD_STAR_CONTACT=-30,
	SV_GENERIC_FAILURE=-255
};

#define METHOD_WITH_CONTACT_HDR (METHOD_INVITE | METHOD_REGISTER | METHOD_UPDATE | METHOD_SUBSCRIBE | METHOD_REFER)

static enum sip_validation_failures validate_contact_header(struct sip_msg *msg, enum request_method method, char reason[static MAX_REASON])
{
	struct hdr_field *ptr = NULL;
	contact_t * contacts = NULL;
	exp_body_t *expires_body = NULL;
	struct sip_uri test_contacts;

	if (method & METHOD_WITH_CONTACT_HDR) {
		if (!msg->contact) {
			strcpy(reason, "SIP message doesn't have 'Contact' header");
			return SV_NO_CONTACT;
		}

		/* iterate through Contact headers */
		for(ptr = msg->contact; ptr; ptr = ptr->sibling) {
			/* parse Contact header */
			if (!ptr->parsed && (parse_contact(ptr) < 0
						|| !ptr->parsed)) {
				strcpy(reason, "failed to parse 'Contact' header");
				return SV_CONTACT_PARSE_ERROR;
			}
			contacts = ((contact_body_t*)ptr->parsed)->contacts;

			if (contacts != NULL) {
				/* iterate through URIs and check validty */
				for (; contacts; contacts = contacts->next) {
					if(parse_uri(contacts->uri.s, contacts->uri.len,
								&test_contacts) < 0
							|| test_contacts.host.len < 0) {
						strcpy(reason, "failed to parse 'Contact' header");
						return SV_CONTACT_PARSE_ERROR;
					}
				}
			} else {
				/* This is a star Contact header, valid only for REGISTER requests */
				if (method == METHOD_REGISTER) {
					if (msg->first_line.type == SIP_REPLY) {
						strcpy(reason, "'Contact' header for REGISTER reply contains '*' only valid for REGISTER request");
						return SV_BAD_STAR_CONTACT;
					}

					if (!msg->expires || (parse_expires(msg->expires) < 0 || !msg->expires->parsed)) {
						strcpy(reason, "failed to parse 'Expires' header");
						return SV_BAD_STAR_CONTACT;
					}

					expires_body = (exp_body_t*) msg->expires->parsed;

					if (!expires_body || expires_body->val != 0) {
						strcpy(reason, "'Expires' header greater than 0 for REGISTER 'Contact' header with '*' value");
						return SV_BAD_STAR_CONTACT;
					}
				} else {
					strcpy(reason, "'Contact' header for SIP message contains '*' only valid for REGISTER request");
					return SV_BAD_STAR_CONTACT;
				}
			}
		}
	}

	return SV_NO_ERROR;
}

static int w_is_audio_on_hold(struct sip_msg *msg)
{
	return is_audio_on_hold(msg) ? 1 : -1;
}

static int w_sip_validate(struct sip_msg *msg, void *_flags, pv_spec_t* err_txt)
{
	unsigned int hdrs_len, status_code;
	unsigned long flags = (unsigned long)_flags;
	int method;
	str body;
	struct sip_uri *p_uri;
	struct cseq_body * cbody;
	pv_value_t pv_val;
	char reason[MAX_REASON];
	int ret;

	if (!msg) {
		strcpy(reason, "no message object");
		ret = SV_NO_MSG;
		goto failed;
	}

	/* try to check the whole SIP msg */
	if (parse_headers(msg, HDR_EOH_F, 0) < 0) {
		strcpy(reason, "message parsing failed");
		ret = SV_HDR_PARSE_ERROR;
		goto failed;
	}

	/* any message has to have a call-id */
	if (!msg->callid) {
		strcpy(reason, "message doesn't have callid");
		ret = SV_NO_CALLID;
		goto failed;
	}

	/* content length should be present if protocol is not UDP */
	if (msg->rcv.proto != PROTO_UDP && !msg->content_length) {
		snprintf(reason, MAX_REASON-1,
			"message doesn't have Content Length header for proto %d",
			msg->rcv.proto);
		ret = SV_NO_CONTENT_LENGTH;
		goto failed;
	}

	body.s = NULL;
	body.len = 0;

	/* if not CANCEL, check if it has body */
	if (msg->first_line.type!=SIP_REQUEST || msg->REQ_METHOD!=METHOD_CANCEL) {

		if (get_body( msg, &body)!=0) {
			strcpy(reason, "invalid parsing");
			ret = SV_HDR_PARSE_ERROR;
			goto failed;
		}

		if (get_content_length(msg) != body.len) {
			snprintf(reason, MAX_REASON-1, "invalid body - content "
				"length %ld different than actual body %d",
				get_content_length(msg), body.len);
			ret = SV_INVALID_CONTENT_LENGTH;
			goto failed;
		}

		/* if has body, check for SDP */
		if (body.s && body.len && (flags & SIP_PARSE_SDP) &&
				parse_content_type_hdr(msg)==(TYPE_APPLICATION<<16 | SUBTYPE_SDP) ) {
			if (!parse_sdp(msg)) {
				strcpy(reason, "failed to parse SDP message");
				ret = SV_PARSE_SDP;
				goto failed;
			}
		}
	}

	/* set reason to empty (covers cases where we
	 * exit via CHECK_HEADER) */
	reason[0] = 0;

	/* Cseq */
	ret = SV_NO_CSEQ;
	CHECK_HEADER("", cseq);

	/* From */
	ret = SV_NO_FROM;
	CHECK_HEADER("", from);

	/* To */
	ret = SV_NO_TO;
	CHECK_HEADER("", to);

	/* check only if Via1 is present */
	ret = SV_NO_VIA1;
	CHECK_HEADER("", via1);

	/* test to header uri */
	if(flags & SIP_PARSE_TO) {

		if ( (p_uri=parse_to_uri(msg))==NULL ) {
			strcpy(reason, "failed to parse 'To' header");
			ret = SV_TO_PARSE_ERROR;
			goto failed;
		}

		/* check for valid domain format, if SIP/SIPS types */
		if ( (p_uri->type==SIP_URI_T || p_uri->type==SIPS_URI_T) &&
		check_hostname(&p_uri->host) < 0 ) {
			strcpy(reason, "invalid domain for 'To' header");
			ret = SV_TO_DOMAIN_ERROR;
			goto failed;
		}

		if(!is_username_str(&p_uri->user)) {
			strcpy(reason, "invalid username for 'To' header");
			ret = SV_TO_USERNAME_ERROR;
			goto failed;
		}
	}

	/* test from header uri */
	if(flags & SIP_PARSE_FROM) {

		if ( (p_uri=parse_from_uri(msg))==NULL ) {
			strcpy(reason, "failed to parse 'From' header");
			ret = SV_FROM_PARSE_ERROR;
			goto failed;
		}

		/* check for valid domain format, if SIP/SIPS types */
		if ( (p_uri->type==SIP_URI_T || p_uri->type==SIPS_URI_T) &&
		check_hostname(&p_uri->host) < 0 ) {
			strcpy(reason, "invalid domain for 'From' header");
			ret = SV_FROM_DOMAIN_ERROR;
			goto failed;
		}

		if (!is_username_str(&p_uri->user)) {
			strcpy(reason, "invalid username for 'From' header");
			ret = SV_FROM_USERNAME_ERROR;
			goto failed;
		}
	}

	/* request or reply */
	switch (msg->first_line.type) {
		case SIP_REQUEST:

			/* check R-URI */
			if (flags & SIP_PARSE_RURI) {
				if(msg->parsed_uri_ok==0 && parse_sip_msg_uri(msg) < 0) {
					strcpy(reason, "failed to parse R-URI");
					ret = SV_RURI_PARSE_ERROR;
					goto failed;
				}
				if (check_hostname(&msg->parsed_uri.host) < 0) {
					strcpy(reason, "invalid domain for R-URI");
					ret = SV_BAD_HOSTNAME;
					goto failed;
				}

				if (!is_username_str(&msg->parsed_uri.user)) {
					strcpy(reason, "invalid username for R-URI");
					ret = SV_BAD_USERNAME;
					goto failed;
				}
			}
			/* Max-Forwards */
			if (!(flags & SIP_PARSE_NOMF)) {
				ret = SV_NO_MF;
				CHECK_HEADER("", maxforwards);
			}

			if (flags & SIP_PARSE_CONTACT) {
				ret = validate_contact_header(msg, msg->REQ_METHOD, reason);

				if (ret != SV_NO_ERROR) {
					goto failed;
				}
			}

			if (msg->REQ_METHOD != METHOD_REGISTER && msg->path) {
				strcpy(reason, "PATH header supported only for REGISTERs");
				ret = SV_PATH_NONREGISTER;
				goto failed;
			}

			method = msg->REQ_METHOD;

			break;

		case SIP_REPLY:
			/* checking the reply's message type */
			cbody = (struct cseq_body *)msg->cseq->parsed;
			if (!cbody) {
				strcpy(reason, "cseq not parsed properly");
				ret = SV_NO_CSEQ;
				goto failed;
			}
			method = cbody->method_id;
			status_code = msg->first_line.u.reply.statuscode;
			if (method != METHOD_CANCEL) {
				switch (status_code) {
					case 405:
						ret = SV_NOALLOW_405;
						CHECK_HEADER("", allow);
						break;

					case 423:
						if (method == METHOD_REGISTER) {
							ret = SV_NOMINEXP_423;
							CHECK_HEADER("REGISTER", min_expires);
						}
						break;

					case 407:
						ret = SV_NO_PROXY_AUTH;
						CHECK_HEADER("", proxy_authenticate);
						break;

					case 420:
						ret = SV_NO_UNSUPPORTED;
						CHECK_HEADER("", unsupported);
						break;

					case 401:
						ret = SV_NO_WWW_AUTH;
						CHECK_HEADER("", www_authenticate);
						break;
				}
			}

			if (flags & SIP_PARSE_CONTACT && (status_code > 199 && status_code < 400)) {
				ret = validate_contact_header(msg, method, reason);

				if (ret != 0) {
					goto failed;
				}
			}

			break;

		default:
			strcpy(reason, "invalid message type");
			ret = SV_GENERIC_FAILURE;
			goto failed;
	}
	/* check for body */
	if (method != METHOD_CANCEL) {
		if (!msg->unparsed) {
			strcpy(reason, "invalid parsing");
			ret = SV_HDR_PARSE_ERROR;
			goto failed;
		}
		hdrs_len=(unsigned int)(msg->unparsed-msg->buf);

		if ((hdrs_len+2<=msg->len) && (strncmp(CRLF,msg->unparsed,CRLF_LEN)==0) )
			body.s = msg->unparsed + CRLF_LEN;
		else if ( (hdrs_len+1<=msg->len) &&
				(*(msg->unparsed)=='\n' || *(msg->unparsed)=='\r' ) )
			body.s = msg->unparsed + 1;
		else {
			/* no body */
			body.s = NULL;
		}

		/* determine the length of the body */
		body.len = msg->buf + msg->len - body.s;

		if (get_content_length(msg) != body.len) {
			snprintf(reason, MAX_REASON-1, "invalid body - content "
				"length %ld different than "
				"actual body %d\n", get_content_length(msg), body.len);
			ret = SV_INVALID_CONTENT_LENGTH;
			goto failed;
		}

		if (body.len && body.s) {
			/* if it really has body, check for content type */
			ret = SV_NO_CONTENT_TYPE;
			CHECK_HEADER("", content_type);
		}
	}

	if ((flags & SIP_PARSE_HDR) && sip_validate_hdrs(msg) < 0) {
		strcpy(reason, "failed to parse headers");
		ret = SV_HDR_PARSE_ERROR;
		goto failed;
	}

	return 1;
failed:
	LM_DBG("message does not comply with SIP RFC3261 : (%s)\n", reason);

	if (err_txt)
	{
		pv_val.rs.len = strlen(reason);
		pv_val.rs.s = reason;
		pv_val.flags = PV_VAL_STR;
		if (pv_set_value(msg, err_txt, 0, &pv_val) != 0)
		{
			LM_ERR("cannot populate parameter\n");
			return SV_GENERIC_FAILURE;
		}
	}
	return ret;
}

#undef CHECK_HEADER


/* Function to change  the reply status in reply route */
static int change_reply_status_f(struct sip_msg* msg, int* code, str* reason)
{
	int code_i = *code;
	str code_s = *reason;
	struct lump *l;
	char *ch;

	if ((code_i < 100) || (code_i > 699)) {
		LM_ERR("wrong status code: %d\n", code_i);
		return -1;
	}

	if (((code_i < 300) || (msg->REPLY_STATUS < 300))
			&& (code_i/100 != msg->REPLY_STATUS/100)) {
		LM_ERR("the class of provisional or positive final replies"
				" cannot be changed\n");
		return -1;
	}

	/* rewrite the status code directly in the message buffer */
	msg->first_line.u.reply.statuscode = code_i;
	msg->first_line.u.reply.status.s[2] = code_i % 10 + '0'; code_i /= 10;
	msg->first_line.u.reply.status.s[1] = code_i % 10 + '0'; code_i /= 10;
	msg->first_line.u.reply.status.s[0] = code_i + '0';

	l = del_lump(msg,
			msg->first_line.u.reply.reason.s - msg->buf,
			msg->first_line.u.reply.reason.len,
			0);
	if (!l) {
		LM_ERR("Failed to add del lump\n");
		return -1;
	}
	/* clone the reason phrase, the lumps need to be pkg allocated */
	ch = (char *)pkg_malloc(code_s.len);
	if (!ch) {
		LM_ERR("Not enough memory\n");
		return -1;
	}

	memcpy(ch, code_s.s, code_s.len);
	if (insert_new_lump_after(l, ch, code_s.len, 0)==0){
		LM_ERR("failed to add new lump: %.*s\n", code_s.len, ch);
		pkg_free(ch);
		return -1;
	}

	return 1;
}


static int list_hdr_has_option(struct sip_msg *msg, void *hdr, str *option)
{
	return list_hdr_has_val(msg, (int_str_t *)hdr, option);
}


static int list_hdr_add_option(struct sip_msg *msg, void *hdr, str *option)
{
	return list_hdr_add_val(msg, (int_str_t *)hdr, option);
}


static int list_hdr_remove_option(struct sip_msg *msg, void *hdr, str *option)
{
	return list_hdr_remove_val(msg, (int_str_t *)hdr, option);
}

static int get_glob_headers_values(struct sip_msg* msg, str* pattern,pv_spec_t* names, pv_spec_t *vals)
{
	struct hdr_field *hf;
	int cnt=0;
	char tmp;
	pv_value_t val;

	if (names->type != PVT_AVP) {
		LM_ERR("AVP needed for names pvar \n");
		return -1;
	}

	if (vals->type != PVT_AVP) {
		LM_ERR("AVP needed for vals pvar \n");
		return -1;
	}


	/* we need to be sure we have seen all HFs */
	if (parse_headers(msg, HDR_EOH_F, 0)!=0) {
		LM_ERR("failed to parse SIP message\n");
		return -1;
	}
	for (hf=msg->headers; hf; hf=hf->next) {
		tmp = *(hf->name.s+hf->name.len);
		*(hf->name.s+hf->name.len) = 0;
		#ifdef FNM_CASEFOLD
		if(fnmatch(pattern->s, hf->name.s, FNM_CASEFOLD) !=0 ){
		#else
		if(fnmatch(pattern->s, hf->name.s, 0) !=0 ){
		#endif
			*(hf->name.s+hf->name.len) = tmp;
			continue;
		}

		*(hf->name.s+hf->name.len) = tmp;

		val.rs = hf->name;
		val.flags = PV_VAL_STR;
		if (pv_set_value( msg, names, 0, &val)!=0) {
			LM_ERR("failed to set the result to script var\n");
			return -1;
		}

		val.rs = hf->body;
		val.flags = PV_VAL_STR;
		if (pv_set_value( msg, vals, 0, &val)!=0) {
			LM_ERR("failed to set the result to script var\n");
			return -1;
		}

		cnt++;
	}
	return cnt==0 ? -1 : 1;
}

static int w_sip_to_json(struct sip_msg *msg, pv_spec_t* out_json)
{
	cJSON *ret=NULL, *aux, *aux2, *arr;
	struct hdr_field* it;
	char hdr_name_buf[255];
	str json_ret = {0,0};
	pv_value_t pv_val;

	if (!msg) {
		LM_ERR("No SIP msg, can't convert to json\n");
		return -1;
	}	

	if(parse_headers(msg, HDR_EOH_F, 0) < 0) {
		LM_ERR("Failed to parse all SIP msg \n");
		return -1;
	}

	ret = cJSON_CreateObject();

	/* first line */
	aux = cJSON_CreateStr(msg->buf,msg->first_line.len); 
	if (!aux) {
		LM_ERR("Failed to create 1st line json \n");
		goto error;
	}

	cJSON_AddItemToObject(ret,"first_line",aux);

	/* headers */
	aux = cJSON_CreateObject();
	if (!aux) {
		LM_ERR("Failed to create headers json \n");
		goto error;
	}

	for (it=msg->headers;it;it=it->next) {
		if (it->name.len >= sizeof(hdr_name_buf)) {
			LM_WARN("header name too long (%d), skipping\n", it->name.len);
			continue;
		}
		memcpy(hdr_name_buf,it->name.s,it->name.len);
		hdr_name_buf[it->name.len] = 0;

		arr = cJSON_GetObjectItem(aux, hdr_name_buf);
		if (!arr) {
			arr = cJSON_CreateArray();
			cJSON_AddItemToObject(aux,hdr_name_buf,arr);
		}

		aux2 =  cJSON_CreateStr(it->body.s,it->body.len);
		if (!aux2) {
			LM_ERR("Failed to create individual header json\n");
			goto error;
		}

		cJSON_AddItemToArray(arr,aux2);
	}
	cJSON_AddItemToObject(ret,"headers",aux);

	/* body */
	if (msg->body) {
		aux = cJSON_CreateStr(msg->body->body.s,msg->body->body.len); 
		if (!aux) {
			LM_ERR("Failed to create body json\n");
			goto error;
		}
		cJSON_AddItemToObject(ret,"body",aux);
	}

	json_ret.s = cJSON_Print(ret);
	if (!json_ret.s) {
		LM_ERR("Failed to print json to string obj\n");
		goto error;
	}

	cJSON_Minify(json_ret.s);
	json_ret.len = strlen(json_ret.s);

	pv_val.flags = PV_VAL_STR;
	pv_val.rs = json_ret;

	if (pv_set_value(msg,out_json,0,&pv_val) != 0) {
		LM_ERR("Failed to set out json pvar \n");
		goto error;
	} 

	pkg_free(json_ret.s);
	cJSON_Delete(ret);

	return 1;

error:
	if (ret)
		cJSON_Delete(ret);
	if (json_ret.s)
		pkg_free(json_ret.s);

	return -1;
}

static int w_has_totag(struct sip_msg *msg)
{
	return (has_totag(msg) ?1:-1);
}
