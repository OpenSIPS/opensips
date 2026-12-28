/*
 * Copyright (C) 2013 OpenSIPS Solutions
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
 * History:
 * -------
 * 2013-02-28: Created (Liviu)
 */

#ifndef _REST_METHODS_
#define _REST_METHODS_

#include "../../pvar.h"
#include "../../dprint.h"
#include "../../error.h"
#include "../../mem/mem.h"

#include "rest_cb.h"

/* maximum size for the first line */
#define FLINE_MAX 512
#define BODY_MAX 1024
#define TRACE_BUF_MAX_SIZE 1024

extern long connection_timeout;
extern long connect_poll_interval;
extern long connection_timeout_ms;
extern int max_async_transfers;
extern long curl_timeout;

extern char *ssl_capath;
extern int ssl_verifypeer;
extern int ssl_verifyhost;

extern int curl_http_version;
extern int no_concurrent_connects;
extern unsigned int curl_conn_lifetime;

/* handle for use with synchronous reqs */
extern CURL *sync_handle;

/* Currently supported HTTP verbs */
enum rest_client_method {
	REST_CLIENT_GET,
	REST_CLIENT_PUT,
	REST_CLIENT_POST
};
#define rest_client_method_str(_m) ( \
	(_m) == REST_CLIENT_GET ? "GET" : \
	(_m) == REST_CLIENT_POST ? "POST" : "PUT")

/* return codes for rest_client script functions */
#define RCL_OK_LOCKED            2
#define RCL_OK                   1
#define RCL_CONNECT_REFUSED     -1
#define RCL_CONNECT_TIMEOUT     -2
#define RCL_TRANSFER_TIMEOUT    -3
#define RCL_ALREADY_CONNECTING  -4
#define RCL_INTERNAL_ERR       -10

typedef struct _rest_trace_param {
	str callid;

	char req_first_line[FLINE_MAX];
	int  req_fline_len;

	char rpl_first_line[FLINE_MAX];
	int  rpl_fline_len;

	char req_body[BODY_MAX];
	int  req_len;

	char rpl_body[BODY_MAX];
	int  rpl_len;

	long local_port;
	char local_ip[INET6_ADDRSTRLEN + 1];

	long remote_port;
	char remote_ip[INET6_ADDRSTRLEN + 1];

	str correlation;
} rest_trace_param_t;

struct rest_append_param {
	str callid;

	str fline;
	str body;
};

struct _oss_curlm {
	CURLM *multi_handle;
	struct list_head list;
};
typedef struct _oss_curlm OSS_CURLM;

typedef struct rest_async_param_ {
	enum rest_client_method method;
	OSS_CURLM *multi_list;
	CURL *handle;
	struct curl_slist *header_list;
	str body;
	str ctype;
	unsigned long timeout_s; /* max possible duration for the entire cURL op */

	rest_trace_param_t* tparam;

	pv_spec_p body_pv;
	pv_spec_p ctype_pv;
	pv_spec_p code_pv;
	pv_spec_p source_pv;

	struct rest_hdr_sink hdr_sink;
	struct rest_cache_ctx cache;
} rest_async_param;

int init_sync_handle(void);
int rcl_init_internals(void);
int rest_sync_transfer(enum rest_client_method method, struct sip_msg *msg,
                       char *url, str *body, str *ctype, pv_spec_p body_pv,
                       pv_spec_p ctype_pv, pv_spec_p code_pv, int max_redirects,
                       struct rest_cache_ctx *cache, pv_spec_p source_pv);
int rest_cache_try(struct sip_msg *msg, const str *url, int max_redirects,
                   int call_ttl, struct rest_cache_ctx *cache,
                   pv_spec_p body_pv, pv_spec_p ctype_pv, pv_spec_p code_pv,
                   pv_spec_p source_pv);
void rest_cache_done(struct sip_msg *msg, struct rest_cache_ctx *cache,
                     int complete, long http_rc, const str *body,
                     const str *ctype, pv_spec_p source_pv);
int rcl_acquire_url(const char *url, char **url_host);
void rcl_release_url(char *url_host, int update_conn_ts);

int start_async_http_req(struct sip_msg *msg, enum rest_client_method method,
                         char *url, str *req_body, str *req_ctype,
                         rest_async_param *async_parm, str *body, str *ctype,
                         enum async_ret_code *out_fd, int max_redirects);

enum async_ret_code resume_async_http_req(int fd, struct sip_msg *msg, void *_param);
enum async_ret_code time_out_async_http_req(int fd, struct sip_msg *msg, void *_param);


int rest_append_hf_method(struct sip_msg *msg, str *hfv);
int rest_init_client_tls(struct sip_msg *msg, str *tls_client_dom);

#endif /* _REST_METHODS_ */

