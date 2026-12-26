/*
 * back-to-back entities modules
 *
 * Copyright (C) 2009 Free Software Fundation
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
 * --------
 *  2009-08-03  initial version (Anca Vamanu)
 *  2011-06-27  added authentication support (Ovidiu Sas)
 */

#include <stdio.h>
#include <stdlib.h>
#include "../../data_lump_rpl.h"
#include "../../parser/parse_rr.h"
#include "../../parser/contact/parse_contact.h"
#include "../../parser/parse_from.h"
#include "../../parser/parse_methods.h"
#include "../../parser/parse_content.h"
#include "../../parser/parse_authenticate.h"
#include "../../parser/parse_supported.h"

#include "../../parser/sdp/sdp.h"
#include "../../parser/parse_body.h"
#include "../../locking.h"
#include "../../script_cb.h"
#include "../../lib/digest_auth/digest_auth.h"
#include "../presence/hash.h"
#include "../../action.h"
#include "../../trim.h"
#include "../../profiling.h"
#include "dlg.h"
#include "b2b_entities.h"
#include "b2be_db.h"
#include "b2be_clustering.h"
#include "early.h"
#include "ua_api.h"

#define BUF_LEN              65535
#define RACK_HDR_PREFIX      "RAck: "
#define RACK_HDR_PREFIX_LEN  (sizeof(RACK_HDR_PREFIX) - 1)

str ack = str_init(ACK);
str bye = str_init(BYE);

/* used to make WRITE_THROUGH db mode more efficient */
b2b_dlg_t* current_dlg= NULL;

struct b2b_callback *b2b_trig_cbs, *b2b_recv_cbs;

static str storage_cap = str_init("b2b-storage-bin");

static void b2b_free_record(b2b_dlg_t *dlg, b2b_table htable);

/* called with the entity hash lock held */
static void b2b_dlg_unref(b2b_dlg_t *dlg, b2b_table htable,
		unsigned int hash_index)
{
	if (--dlg->ref || !dlg->deleted)
		return;

	b2b_delete_record(dlg, htable, hash_index);
}

#define B2BE_DLG_DELETED (-3)

dlg_leg_t* b2b_add_leg(b2b_dlg_t* dlg, struct sip_msg* msg, str* to_tag);

static int b2b_get_leg_index(b2b_dlg_t *dlg, const str *to_tag)
{
	dlg_leg_t *leg;

	if (!dlg || !to_tag || !to_tag->s)
		return -1;

	for (leg = dlg->legs; leg; leg = leg->next)
		if (leg->tag.len == to_tag->len &&
			strncmp(leg->tag.s, to_tag->s, to_tag->len) == 0)
			return leg->id;

	return -1;
}

void b2b_get_server_entity_key(str *entity_key)
{
	char *p;
	int n = 0;

	if (!entity_key || !entity_key->s)
		return;

	p = entity_key->s;
	do {
		p = q_memchr(p, '.', entity_key->s + entity_key->len - p);
		if (!p)
			return;
		if (++n == 5) {
			entity_key->len = p - entity_key->s;
			return;
		}
		p++;
	} while (p < entity_key->s + entity_key->len);
}

static int b2b_get_server_leg_idx(const str *to_tag)
{
	str leg_idx_s;
	char *p;
	int n = 0;
	unsigned int leg_idx;

	if (!to_tag || !to_tag->s)
		return -1;

	for (p = to_tag->s; p < to_tag->s + to_tag->len; p++) {
		if (*p != '.')
			continue;
		if (++n != 5)
			continue;
		leg_idx_s.s = p + 1;
		leg_idx_s.len = to_tag->s + to_tag->len - leg_idx_s.s;
		if (str2int(&leg_idx_s, &leg_idx) < 0)
			return -1;
		return leg_idx;
	}

	return -1;
}

/* Return the leg matching a 1-based leg index - the index carried by the
 * indexed upstream to-tags - or NULL if the index is unusable or unknown */
static dlg_leg_t *b2b_get_leg_by_idx(b2b_dlg_t *dlg, int leg_idx)
{
	dlg_leg_t *leg;

	if (!dlg || leg_idx <= 0)
		return NULL;

	for (leg = dlg->legs; leg; leg = leg->next)
		if (leg->id == leg_idx - 1)
			return leg;

	return NULL;
}

static int b2b_store_callee_tag(b2b_dlg_t *dlg, const str *to_tag)
{
	str new_tag = {0, 0};

	if (!dlg || !to_tag || !to_tag->s || !to_tag->len)
		return 0;

	if (dlg->tag[CALLEE_LEG].s && dlg->tag[CALLEE_LEG].len == to_tag->len &&
		memcmp(dlg->tag[CALLEE_LEG].s, to_tag->s, to_tag->len) == 0)
		return 0;

	if (shm_str_dup(&new_tag, to_tag) < 0) {
		LM_ERR("No more shared memory\n");
		return -1;
	}

	if (dlg->tag[CALLEE_LEG].s)
		shm_free(dlg->tag[CALLEE_LEG].s);
	dlg->tag[CALLEE_LEG] = new_tag;

	return 0;
}

/* Check whether this entity owns the indexed early dialog. */
int b2b_has_leg_idx(enum b2b_entity_type et, str *b2b_key, int leg_idx)
{
	b2b_table table;
	b2b_dlg_t *dlg;
	unsigned int hash_index, local_index;
	int found = 0;

	if (!b2b_key || !b2b_key->s || leg_idx <= 0)
		return -1;
	if (b2b_parse_key(b2b_key, b2b_et_hsize(et), &hash_index, &local_index) < 0)
		return -1;
	table = (et == B2B_SERVER) ? server_htable : client_htable;
	B2BE_LOCK_GET(table, hash_index);
	for (dlg = table[hash_index].first; dlg; dlg = dlg->next) {
		if (dlg->id == local_index && b2b_get_leg_by_idx(dlg, leg_idx)) {
			found = 1;
			break;
		}
	}
	B2BE_LOCK_RELEASE(table, hash_index);
	return found;
}

int b2b_get_reply_leg(enum b2b_entity_type et, str *b2b_key, str *to_tag)
{
	b2b_table table;
	b2b_dlg_t *dlg;
	str match_to_tag;
	unsigned int hash_index, local_index;
	int leg_id = -1;

	if (!b2b_key || !b2b_key->s || !to_tag || !to_tag->s)
		return -1;

	if (b2b_parse_key(b2b_key, b2b_et_hsize(et),
			&hash_index, &local_index) < 0) {
		LM_ERR("Failed to parse b2b key [%.*s]\n", b2b_key->len, b2b_key->s);
		return -1;
	}

	table = (et == B2B_SERVER) ? server_htable : client_htable;
	if (table == server_htable) {
		match_to_tag = *to_tag;
		b2b_get_server_entity_key(&match_to_tag);
		to_tag = &match_to_tag;
	}

	B2BE_LOCK_GET(table, hash_index);
	for (dlg = table[hash_index].first; dlg; dlg = dlg->next) {
		if (dlg->id != local_index)
			continue;

		leg_id = b2b_get_leg_index(dlg, to_tag);
		if (leg_id >= 0)
			LM_DBG("resolved leg idx [%d] for to-tag [%.*s] on %s dlg[%p]\n",
				leg_id + 1, to_tag->len, to_tag->s,
				et == B2B_SERVER ? "server" : "client", dlg);
		if (leg_id >= 0)
			break;
	}
	B2BE_LOCK_RELEASE(table, hash_index);

	return leg_id;
}


/* This is the "transaction created" callback for the UAC transactions,
 * used for enabling the tracing
 */
void b2b_trace_uac(struct cell* t, void *param)
{
	struct b2b_tracer *tracer = (struct b2b_tracer*)param;

	/* call the tracing function for this transaction */
	tracer->f( NULL /*msg*/, t, tracer->param);
}


void print_b2b_dlg(b2b_dlg_t *dlg)
{
	dlg_leg_t *leg = dlg->legs;

	LM_DBG("dlg[%p][%p][%p]: [%.*s] id=[%d] logic_key=[%.*s] state=[%d] db_flag=[%d]\n",
		dlg, dlg->prev, dlg->next, dlg->ruri.len, dlg->ruri.s,
		dlg->id, dlg->logic_key.len, dlg->logic_key.s, dlg->state, dlg->db_flag);
	LM_DBG("  from=[%.*s] [%.*s]\n",
		dlg->from_dname.len, dlg->from_dname.s, dlg->from_uri.len, dlg->from_uri.s);
	LM_DBG("    to=[%.*s] [%.*s]\n",
		dlg->to_dname.len, dlg->to_dname.s, dlg->to_uri.len, dlg->to_uri.s);
	LM_DBG("callid=[%.*s] tag=[%.*s][%.*s]\n",
		dlg->callid.len, dlg->callid.s,
		dlg->tag[0].len, dlg->tag[0].s, dlg->tag[1].len, dlg->tag[1].s);
	while(leg)
	{
		LM_DBG("leg[%p][%p] id=[%d] tag=[%.*s] cseq=[%d]\n",
			leg, leg->next, leg->id, leg->tag.len, leg->tag.s, leg->cseq);
		leg = leg->next;
	}
	return;
}


b2b_dlg_t* b2b_search_htable_next_dlg(b2b_dlg_t* start_dlg, b2b_table table, unsigned int hash_index,
		unsigned int local_index, str* to_tag, str* from_tag, str* callid)
{
	b2b_dlg_t* dlg;
	str dlg_from_tag={NULL, 0};
	dlg_leg_t* leg;

	LM_DBG("entering with start=%p, table=%p, hash=%d, label=%d \n",
		start_dlg,table,hash_index,local_index);
	if(callid)
		LM_DBG("searching  callid %d[%.*s]\n", callid->len,callid->len, callid->s);
	if(to_tag)
		LM_DBG("searching   totag %d[%.*s]\n", to_tag->len,to_tag->len, to_tag->s);
	if(from_tag)
		LM_DBG("searching fromtag %d[%.*s]\n", from_tag->len,from_tag->len, from_tag->s);
	dlg= start_dlg?start_dlg->next:table[hash_index].first;
	while(dlg)
	{
		if(dlg->id != local_index)
		{
			dlg = dlg->next;
			continue;
		}

		/*check if the dialog information correspond */
		if(table == server_htable)
		{
			if(!from_tag || !callid)
				return NULL;
			dlg_from_tag= dlg->tag[CALLER_LEG];
			/* check from tag and callid */
			 if(dlg_from_tag.len==from_tag->len &&
				strncmp(dlg_from_tag.s, from_tag->s, dlg_from_tag.len)==0
				&& dlg->callid.len==callid->len && strncmp(dlg->callid.s, callid->s, callid->len)==0)
			{
				LM_DBG("Match for server dlg [%p] dlg->uas_tran=[%p]\n",
					dlg, dlg->uas_tran);
				return dlg;
			}

		}
		else
		{
			/*
			LM_DBG("dialog totag [%.*s] with state %d\n",
				dlg->tag[CALLER_LEG].len, dlg->tag[CALLER_LEG].s, dlg->state);
			*/
			/* it is an UAC dialog (callid is the key)*/
			if(to_tag && dlg->tag[CALLER_LEG].len == to_tag->len &&
				strncmp(dlg->tag[CALLER_LEG].s, to_tag->s, to_tag->len)== 0)
			{

				leg = dlg->legs;
				if(dlg->state < B2B_CONFIRMED || dlg->state==B2B_TERMINATED)
				{
					if(from_tag == NULL || from_tag->len==0 || leg==NULL)
					{
						LM_DBG("Match for client dlg [%p] last_method=%d"
							" dlg->uac_tran=[%p]\n",
							dlg, dlg->last_method, dlg->uac_tran);
						return dlg;
					}
				}
				if(from_tag == NULL || from_tag->s==NULL)
				{
					dlg = dlg->next;
					continue;
				}
				/* if it is an already confirmed dialog match the to_tag also*/
				while(leg)
				{
					if(leg->tag.len == from_tag->len &&
						strncmp(leg->tag.s, from_tag->s, from_tag->len)== 0)
						return dlg;
					leg = leg->next;
				}
				if(dlg->state < B2B_CONFIRMED || dlg->state==B2B_TERMINATED) /* state not confirmed yet and a new leg */
					return dlg;
			}
		}
		dlg = dlg->next;
	}
	return NULL;
}

b2b_dlg_t* b2b_search_htable_dlg(b2b_table table, unsigned int hash_index,
		unsigned int local_index, str* to_tag, str* from_tag, str* callid)
{
	return b2b_search_htable_next_dlg(NULL, table, hash_index, local_index,
					to_tag, from_tag, callid);
}

b2b_dlg_t* b2b_search_htable_next(b2b_dlg_t* start_dlg, b2b_table table, unsigned int hash_index,
		unsigned int local_index)
{
	b2b_dlg_t* dlg;

	dlg= start_dlg?start_dlg->next:table[hash_index].first;
	while(dlg && dlg->id != local_index)
		dlg = dlg->next;

	if(dlg == NULL || dlg->id!=local_index)
	{
		LM_DBG("No dialog with hash_index=[%d] and local_index=[%d] found\n",
				hash_index, local_index);
		return NULL;
	}

	return dlg;
}

b2b_dlg_t* b2b_search_htable(b2b_table table, unsigned int hash_index,
		unsigned int local_index)
{
	return b2b_search_htable_next(NULL, table, hash_index, local_index);
}

/* this is only called by server new */
str* b2b_htable_insert(b2b_table table, b2b_dlg_t* dlg, int hash_index,
	str *init_b2b_key, int src, int safe, int db_insert, unsigned int ua_timeout)
{
	b2b_dlg_t * it, *prev_it= NULL;
	str* b2b_key;

	if(!safe)
		B2BE_LOCK_GET(table, hash_index);

	dlg->prev = dlg->next = NULL;
	it = table[hash_index].first;

	if(it == NULL)
	{
		table[hash_index].first = dlg;
	}
	else
	{
		while(it)
		{
			prev_it = it;
			it = it->next;
		}
		prev_it->next = dlg;
		dlg->prev = prev_it;
	}
	if (!init_b2b_key) {
		/* if an insert in server_htable -> copy the b2b_key in the to_tag */
		b2b_key = b2b_generate_key(hash_index, dlg->id);
		if(b2b_key == NULL)
		{
			if(!safe)
				B2BE_LOCK_RELEASE(table, hash_index);
			LM_ERR("Failed to generate b2b key\n");
			return NULL;
		}
	} else {
		b2b_key = init_b2b_key;
	}

	if(src == B2B_SERVER)
	{
		dlg->tag[CALLEE_LEG].s = (char*)shm_malloc(b2b_key->len);
		if(dlg->tag[CALLEE_LEG].s == NULL)
		{
			LM_ERR("No more shared memory\n");
			if(!safe)
				B2BE_LOCK_RELEASE(table, hash_index);
			goto err_free;
		}
		memcpy(dlg->tag[CALLEE_LEG].s, b2b_key->s, b2b_key->len);
		dlg->tag[CALLEE_LEG].len = b2b_key->len;
	}

	if (dlg->ua_flags&UA_FL_IS_UA_ENTITY) {
		if (ua_timeout == 0)
			ua_timeout = ua_default_timeout;
		dlg->ua_timer_list = insert_ua_sess_tl(b2b_key, ua_timeout);
		if (!dlg->ua_timer_list) {
			LM_ERR("Failed to insert into timer list\n");
			if(!safe)
				B2BE_LOCK_RELEASE(table, hash_index);
			goto err_free;
		}
	}

	if(db_insert && b2be_db_mode == WRITE_THROUGH)
		b2be_db_insert(dlg, src);

	if(!safe)
		B2BE_LOCK_RELEASE(table, hash_index);

	return b2b_key;
err_free:
	if (!init_b2b_key)
		pkg_free(b2b_key);
	return NULL;
}

/* size of the hash table holding the entities of type @et;
 * for B2B_NONE (either table), the larger of the two */
unsigned int b2b_et_hsize(enum b2b_entity_type et)
{
	if (et == B2B_SERVER)
		return server_hsize;
	if (et == B2B_NONE)
		return server_hsize > client_hsize ? server_hsize : client_hsize;
	return client_hsize;
}

unsigned int b2b_table_hsize(b2b_table table)
{
	return table == server_htable ? server_hsize : client_hsize;
}

/* key format : B2B.hash_index.local_index.timestamp.random *
 * @hsize: size of the hash table the key will be looked up in; a key with
 * a hash_index outside of it is rejected
 */

int b2b_parse_key(str* key, unsigned int hsize, unsigned int* hash_index,
		unsigned int* local_index)
{
	char* p;
	str s;

	if(!key || !key->s)
		return -1;

	if(strncmp(key->s, b2b_key_prefix.s, b2b_key_prefix.len) != 0 ||
			key->len<(b2b_key_prefix.len +4) || key->s[b2b_key_prefix.len]!='.')
	{
		LM_DBG("Does not have b2b_entities prefix\n");
		return -1;
	}

	s.s = key->s + b2b_key_prefix.len+1;
	p= strchr(s.s, '.');
	if(p == NULL || ((p-s.s) > key->len) )
	{
		LM_DBG("Wrong format for b2b key\n");
		return -1;
	}

	s.len = p - s.s;
	if(str2int(&s, hash_index) < 0)
	{
		LM_DBG("Could not extract hash_index [%.*s]\n", key->len, key->s);
		return -1;
	}
	if(*hash_index >= hsize)
	{
		LM_DBG("hash_index out of range [%.*s]\n", key->len, key->s);
		return -1;
	}

	p++;
	s.s = p;
	p= strchr(s.s, '.');
	if(p == NULL || ((p-s.s) > key->len) )
	{
		LM_DBG("Wrong format for b2b key\n");
		return -1;
	}

	s.len = p - s.s;
	if(str2int(&s, local_index)< 0)
	{
		LM_DBG("Wrong format for b2b key\n");
		return -1;
	}

	/* we do not really care about the last parts of the key */
	LM_DBG("hash_index = [%d]  - local_index= [%d]\n", *hash_index, *local_index);

	return 0;
}

str* b2b_generate_key(unsigned int hash_index, unsigned int local_index)
{
	char buf[B2B_MAX_KEY_SIZE];
	str* b2b_key;
	int len;

	len = sprintf(buf, "%s.%d.%d.%lld.%d", b2b_key_prefix.s, hash_index, local_index,
		(long long)(startup_time+get_ticks()), rand());

	b2b_key = (str*)pkg_malloc(sizeof(str)+ len);
	if(b2b_key== NULL)
	{
		LM_ERR("no more private memory\n");
		return NULL;
	}
	b2b_key->s = (char*)b2b_key + sizeof(str);
	memcpy(b2b_key->s, buf, len);
	b2b_key->len = len;

	return b2b_key;
}

str* b2b_key_copy_shm(str* b2b_key)
{
	str* b2b_key_shm = NULL;

	b2b_key_shm = (str*)shm_malloc(sizeof(str)+ b2b_key->len);
	if(b2b_key_shm== NULL)
	{
		LM_ERR("no more shared memory\n");
		return 0;
	}
	b2b_key_shm->s = (char*)b2b_key_shm + sizeof(str);
	memcpy(b2b_key_shm->s, b2b_key->s, b2b_key->len);
	b2b_key_shm->len = b2b_key->len;

	return b2b_key_shm;
}

b2b_dlg_t* b2b_dlg_copy(b2b_dlg_t* dlg)
{
	str logic_key;
	b2b_dlg_t* new_dlg;
	int size;

	if (dlg->logic_key.s && shm_str_dup(&logic_key, &dlg->logic_key) < 0)
	{
		LM_ERR("No more shared memory\n");
		return 0;
	}

	size = sizeof(b2b_dlg_t) + dlg->callid.len+ dlg->from_uri.len+ dlg->to_uri.len+dlg->proxy.len+
		dlg->tag[0].len + dlg->tag[1].len +
		dlg->route_set[0].len+ dlg->route_set[1].len+
		dlg->contact[0].len+ dlg->contact[1].len+ dlg->ruri.len+
		dlg->from_dname.len + dlg->to_dname.len + dlg->mod_name.len;

	new_dlg = (b2b_dlg_t*)shm_malloc(size);
	if(new_dlg == 0)
	{
		LM_ERR("No more shared memory\n");
		if (dlg->logic_key.s)
			shm_free(logic_key.s);
		return 0;
	}
	memset(new_dlg, 0, size);
	size = sizeof(b2b_dlg_t);

	if(dlg->ruri.s)
		CONT_COPY(new_dlg, new_dlg->ruri, dlg->ruri);
	if(dlg->proxy.s)
		CONT_COPY(new_dlg, new_dlg->proxy, dlg->proxy);
	CONT_COPY(new_dlg, new_dlg->callid, dlg->callid);
	CONT_COPY(new_dlg, new_dlg->from_uri, dlg->from_uri);
	CONT_COPY(new_dlg, new_dlg->to_uri, dlg->to_uri);
	if(dlg->tag[0].len && dlg->tag[0].s)
		CONT_COPY(new_dlg, new_dlg->tag[0], dlg->tag[0]);
	if(dlg->tag[1].len && dlg->tag[1].s)
		CONT_COPY(new_dlg, new_dlg->tag[1], dlg->tag[1]);
	if(dlg->route_set[0].len && dlg->route_set[0].s)
		CONT_COPY(new_dlg, new_dlg->route_set[0], dlg->route_set[0]);
	if(dlg->route_set[1].len && dlg->route_set[1].s)
		CONT_COPY(new_dlg, new_dlg->route_set[1], dlg->route_set[1]);
	if(dlg->contact[0].len && dlg->contact[0].s)
		CONT_COPY(new_dlg, new_dlg->contact[0], dlg->contact[0]);
	if(dlg->contact[1].len && dlg->contact[1].s)
		CONT_COPY(new_dlg, new_dlg->contact[1], dlg->contact[1]);
	if(dlg->logic_key.s)
		new_dlg->logic_key = logic_key;

	CONT_COPY(new_dlg, new_dlg->mod_name, dlg->mod_name);

	if(dlg->from_dname.s)
		CONT_COPY(new_dlg, new_dlg->from_dname, dlg->from_dname);
	if(dlg->to_dname.s)
		CONT_COPY(new_dlg, new_dlg->to_dname, dlg->to_dname);

	new_dlg->cseq[0]          = dlg->cseq[0];
	new_dlg->cseq[1]          = dlg->cseq[1];
	new_dlg->id               = dlg->id;
	new_dlg->state            = dlg->state;
	new_dlg->b2b_cback        = dlg->b2b_cback;
	new_dlg->param            = dlg->param;
	new_dlg->free_param       = dlg->free_param;
	new_dlg->add_dlginfo      = dlg->add_dlginfo;
	new_dlg->last_invite_cseq = dlg->last_invite_cseq;
	new_dlg->db_flag          = dlg->db_flag;
	new_dlg->send_sock        = dlg->send_sock;

	return new_dlg;
}

static void b2b_end_pending_tran(struct cell *tran)
{
	str reply_text = str_init("Request Timeout");
	struct to_body *pto;

	if (tran->uas.status < 200) {
		if (!tran->uas.request) {
			LM_ERR("Cannot send 408 reply on transaction without a request\n");
		} else {
			pto = get_to(tran->uas.request);
			if (pto == NULL || pto->error != PARSE_OK) {
				LM_ERR("'To' header COULD NOT be parsed\n");
			} else if (run_tm_api(&tmb, t_reply_with_body, tran, 408,
				&reply_text, 0, 0, &pto->tag_value) < 0) {
				LM_ERR("Failed to send 408 reply\n");
			}
		}
	}

	tmb.unref_cell(tran);
}

/* RFC 3311 5.2 / RFC 3261 14.2: reply 500 "Overlapping Requests" with a
 * Retry-After between 0 and 10 seconds and release the t_newtran() ref of
 * the rejected transaction */
#define RETRY_AFTER_HDR "Retry-After: "
#define RETRY_AFTER_HDR_LEN (sizeof(RETRY_AFTER_HDR)-1)
static void b2b_reply_overlapping(struct cell *tm_tran, str *to_tag)
{
	char ra_s[RETRY_AFTER_HDR_LEN + 3 + CRLF_LEN];
	str ra = {ra_s, 0};
	str text = str_init("Overlapping Requests");

	LM_DBG("Received another request when the previous one was in process\n");
	memcpy(ra.s + ra.len, RETRY_AFTER_HDR, RETRY_AFTER_HDR_LEN);
	ra.len += RETRY_AFTER_HDR_LEN;
	/* the retry value is between 0 and 10 */
	ra.len += btostr(ra.s + ra.len, (unsigned char)(rand()%10));
	memcpy(ra.s + ra.len, CRLF, CRLF_LEN);
	ra.len += CRLF_LEN;

	if (run_tm_api(&tmb, t_reply_with_body, tm_tran, 500, &text, 0, &ra,
	to_tag) < 0)
		LM_ERR("failed to send reply with tm\n");
	LM_DBG("Sent reply [500] and unreffed the cell %p\n", tm_tran);
	tmb.unref_cell(tm_tran); /* for t_newtran() */
}
#undef RETRY_AFTER_HDR
#undef RETRY_AFTER_HDR_LEN

/* Returns 1 if @tran is an UPDATE that has not been finally replied yet.
 * Otherwise releases it (it is already answered) and returns 0. */
static int b2b_update_pending(struct cell *tran)
{
	if (!tran || tran == T_UNDEFINED)
		return 0;
	if (tran->uas.status < 200)
		return 1;
	b2b_end_pending_tran(tran);
	return 0;
}

void b2b_delete_legs(dlg_leg_t** legs)
{
	dlg_leg_t* leg, *aux_leg;

	leg = *legs;
	while(leg)
	{
		aux_leg = leg->next;
		if (leg->prack_tran)
			b2b_end_pending_tran(leg->prack_tran);
		if (leg->update_tran)
			b2b_end_pending_tran(leg->update_tran);
		if (leg->prack_headers.s)
			shm_free(leg->prack_headers.s);
		shm_free(leg);
		leg = aux_leg;
	}
	*legs = NULL;
}

char* DLG_FLAGS_STR(int type)
{
	switch(type){
		case DLGCB_EARLY: return "DLGCB_EARLY";
		case DLGCB_REQ_WITHIN: return "DLGCB_EARLY";
		case DLGCB_RESPONSE_WITHIN: return "DLGCB_RESPONSE_WITHIN";
	}
	return "Flag not known";
}

void set_dlg_state(b2b_dlg_t* dlg, int meth)
{
	switch(meth)
	{
		case METHOD_INVITE:
			if (dlg->state != B2B_NEW_AUTH)
				dlg->state= B2B_MODIFIED;
			break;
		case METHOD_CANCEL:
		case METHOD_BYE:
			dlg->state= B2B_TERMINATED;
			break;
		case METHOD_ACK:
			if (dlg->state == B2B_CONFIRMED)
				dlg->state= B2B_ESTABLISHED;
			break;
		default:
			break;
	}
}

static b2b_dlg_t* b2bl_search_iteratively(str* callid, str* from_tag,
		struct cell *T, unsigned int hash_index)
{
	b2b_dlg_t* dlg= NULL;

	LM_DBG("Search for record with callid= %.*s, tag= %.*s\n",
			callid->len, callid->s, from_tag->len, from_tag->s);
	/* must search iteratively */

	B2BE_LOCK_GET(server_htable, hash_index);
	dlg = server_htable[hash_index].first;
	while(dlg)
	{
		LM_DBG("Found callid= %.*s, tag= %.*s\n",
			dlg->callid.len, dlg->callid.s,
			dlg->tag[CALLER_LEG].len, dlg->tag[CALLER_LEG].s);
		if(dlg->callid.len == callid->len && strncmp(dlg->callid.s, callid->s, callid->len)== 0 &&
			dlg->tag[CALLER_LEG].len == from_tag->len &&
			strncmp(dlg->tag[CALLER_LEG].s, from_tag->s, from_tag->len)== 0)
		{
			if(!T || !dlg->uas_tran)
				break;
			if(T == dlg->uas_tran)
				break;
		}
		dlg = dlg->next;
	}
	return dlg;
}

int b2b_run_cb(b2b_dlg_t *dlg, unsigned int hash_index, int entity_type,
	int cbs_type, int event_type, bin_packet_t *storage, int backend)
{
	struct b2b_callback *cb;
	str st;
	b2b_dlg_t *aux_dlg;
	b2b_table table = entity_type == B2B_SERVER ? server_htable:client_htable;
	str cb_key = {NULL, 0}, cb_logic_key = {NULL, 0};
	void *cb_param;

	/* search for the callback registered by the module that
	 * this entity belongs to */
	for (cb = cbs_type == B2BCB_TRIGGER_EVENT ? b2b_trig_cbs : b2b_recv_cbs;
		cb; cb = cb->next)
		if (dlg->mod_name.len == cb->mod_name.len &&
			!memcmp(dlg->mod_name.s, cb->mod_name.s, cb->mod_name.len))
			break;

	if (b2be_db_mode == WRITE_THROUGH) {
		dlg->storage.s = NULL;
		dlg->storage.len = 0;
	}

	if (cbs_type == B2BCB_TRIGGER_EVENT) {
		if (!cb) {
			storage->buffer.s = NULL;
			return 0;
		}

		if (bin_init(storage, &storage_cap, B2BE_STORAGE_BIN_TYPE,
			B2BE_STORAGE_BIN_VERS, 0) < 0) {
			LM_ERR("Failed to init entity storage buffer\n");
			return -1;
		}
	} else {  /* B2BCB_RECV_EVENT */
		if (!cb)
			return 0;

		if (bin_get_content_pos(storage, &st) > 0) {
			if (b2be_db_mode != NO_DB && event_type != B2B_EVENT_DELETE) {
				/* prepare the buffer to be written to DB for storage data
				 * received through replication */
				if (b2be_db_mode == WRITE_THROUGH) {
					dlg->storage = st;
				} else {
					if (dlg->storage.s)
						shm_free(dlg->storage.s);
					if (shm_str_dup(&dlg->storage, &st) < 0) {
						LM_ERR("oom!\n");
						return -1;
					}
				}
			}
		} else {
			storage = NULL;
		}
	}

	/* The callback runs with the bucket lock released (it may re-enter b2b
	 * and would otherwise deadlock), during which another process can free
	 * this dialog under the lock. Copy the arguments that point into the
	 * dialog's shm (entity key, logic key) while we still hold the lock, so
	 * the callback never dereferences a freed dlg. param is opaque and owned
	 * by the logic layer, so it is safe to pass by value. */
	if (pkg_str_dup(&cb_key,
			entity_type == B2B_SERVER ? &dlg->tag[1] : &dlg->callid) < 0) {
		LM_ERR("no more pkg memory for callback key\n");
		return -1;
	}
	if (dlg->logic_key.s && pkg_str_dup(&cb_logic_key, &dlg->logic_key) < 0) {
		LM_ERR("no more pkg memory for callback logic key\n");
		pkg_free(cb_key.s);
		return -1;
	}
	cb_param = dlg->param;

	B2BE_LOCK_RELEASE(table, hash_index);

	cb->cbf(entity_type, &cb_key, &cb_logic_key, cb_param, event_type,
		storage, backend);

	pkg_free(cb_key.s);
	if (cb_logic_key.s)
		pkg_free(cb_logic_key.s);

	B2BE_LOCK_GET(table, hash_index);

	/* search the dialog */
	for(aux_dlg = table[hash_index].first; aux_dlg; aux_dlg = aux_dlg->next)
	{
		if(aux_dlg == dlg)
			break;
	}
	if(!aux_dlg)
	{
		LM_DBG("Record not found anymore\n");
		return 1;
	}

	if (cbs_type == B2BCB_TRIGGER_EVENT && event_type != B2B_EVENT_DELETE &&
		b2be_db_mode != NO_DB && bin_get_content_start(storage, &st) > 0) {
		if (b2be_db_mode == WRITE_THROUGH) {
			dlg->storage = st;
		} else {
			if (dlg->storage.s)
				shm_free(dlg->storage.s);
			if (shm_str_dup(&dlg->storage, &st) < 0) {
				LM_ERR("oom!\n");
				return -1;
			}
		}
	}

	return 0;
}

static void run_create_cb_all(struct b2b_callback *cb, int etype)
{
	b2b_dlg_t *dlg;
	int i;
	bin_packet_t storage;
	b2b_table htable;
	unsigned int hsize;

	if (etype == B2B_CLIENT) {
		htable = client_htable;
		hsize = client_hsize;
	} else {
		htable = server_htable;
		hsize = server_hsize;
	}

	for (i = 0; i < hsize; i++)
		for (dlg = htable[i].first; dlg; dlg = dlg->next) {
			if (dlg->mod_name.len != cb->mod_name.len ||
				memcmp(dlg->mod_name.s, cb->mod_name.s, cb->mod_name.len))
				continue;

			if (dlg->storage.len > 0) {
				if (bin_init(&storage, &storage_cap, B2BE_STORAGE_BIN_TYPE,
					B2BE_STORAGE_BIN_VERS, 0) < 0) {
					LM_ERR("Failed to init entity storage buffer\n");
					return;
				}

				if (bin_append_buffer(&storage, &dlg->storage) < 0) {
					LM_ERR("Failed to build entity storage buffer\n");
					bin_free_packet(&storage);
					return;
				}

				/* just prepare the packet for popping data */
				bin_init_buffer(&storage, storage.buffer.s, storage.buffer.len);
			}

			cb->cbf(etype, etype == B2B_CLIENT ? &dlg->callid : &dlg->tag[1],
				&dlg->logic_key, dlg->param, B2B_EVENT_CREATE,
				dlg->storage.len ? &storage : NULL, B2BCB_BACKEND_DB);

			if (dlg->storage.len) {
				bin_free_packet(&storage);
				shm_free(dlg->storage.s);
				dlg->storage.s = NULL;
				dlg->storage.len = 0;
			}
		}
}

int b2b_register_cb(b2b_cb_t cb, int cb_type, str *mod_name)
{
	struct b2b_callback *new_cb;

	new_cb = shm_malloc(sizeof *new_cb);
	if (!new_cb) {
		LM_ERR("oom!\n");
		return -1;
	}
	memset(new_cb, 0, sizeof *new_cb);

	new_cb->cbf = cb;

	if (shm_str_dup(&new_cb->mod_name, mod_name) < 0) {
		LM_ERR("oom!\n");
		return -1;
	}

	if (cb_type == B2BCB_RECV_EVENT) {
		/* for DB-loaded entities */
		run_create_cb_all(new_cb, B2B_CLIENT);
		run_create_cb_all(new_cb, B2B_SERVER);

		new_cb->next = b2b_recv_cbs;
		b2b_recv_cbs = new_cb;
	} else {
		new_cb->next = b2b_trig_cbs;
		b2b_trig_cbs = new_cb;
	}

	return 0;
}


int b2b_prescript_f(struct sip_msg *msg, void *uparam)
{
	str b2b_key;
	b2b_dlg_t* dlg = 0, *aux_dlg;
	unsigned int hash_index, local_index;
	b2b_notify_t b2b_cback;
	str logic_key= {NULL,0};
	b2b_table table = NULL;
	int method_value;
	str from_tag;
	str to_tag;
	str callid;
	struct cell* tm_tran;
	int ret;
	str host;
	int port;
	int etype= B2B_NONE;
	int dlg_state = 0;
	struct sip_uri puri;
	struct hdr_field *route_hdr;
	rr_t *rt;
	int b2b_ev = -1;
	bin_packet_t storage;
	struct b2b_context *ctx;
	int b2b_cb_flags = 0;
	unsigned int ua_flags = 0;
	int ua_ev_type = -1;
	dlg_leg_t *leg = NULL;
	int leg_idx = -1;
	int dlg_ref = 0;

	storage.buffer.s = NULL;

	profiling_proc_enter( LEVEL_SIP, "B2BE_request_prescript", 0 );

	/* check if a b2b request */
	if (parse_headers(msg, HDR_EOH_F, 0) < 0)
	{
		LM_ERR("failed to parse message\n");
		goto scb_run_all;
	}
	LM_DBG("start - method = %.*s\n", msg->first_line.u.request.method.len,
		 msg->first_line.u.request.method.s);

	if(msg->route)
	{
		LM_DBG("Found route headers\n");
		route_hdr = msg->route;
		/* we accept Route hdrs only if preloaded route with out IPs */
		if (parse_rr(route_hdr) < 0) {
			LM_ERR("failed to parse Route HF\n");
			goto scb_run_all;
		}
		rt = (rr_t*)route_hdr->parsed;
		/* check if first route is local*/
		if ( parse_uri(rt->nameaddr.uri.s,rt->nameaddr.uri.len,&puri)!=0 ) {
			LM_ERR("Route uri is not valid <%.*s>\n",
				rt->nameaddr.uri.len,rt->nameaddr.uri.s);
			goto scb_run_all;
		}
		if (check_self_strict( &puri.host, puri.port_no, puri.proto)!= 1 ) {
			LM_DBG("First Route uri is not mine\n");
			goto scb_run_all;  /* not for b2b */

		}
		/* check if second route is local*/
		rt = rt->next;
		if (rt==NULL) {
			if (msg->route->sibling) {
				route_hdr = msg->route->sibling;
				if (parse_rr(route_hdr) < 0) {
					LM_ERR("failed to parse second Route HF\n");
					goto scb_run_all;
				}
				rt = (rr_t*)route_hdr->parsed;
			}
		}
		if (rt) {
			if ( parse_uri(rt->nameaddr.uri.s,rt->nameaddr.uri.len,&puri)!=0 ){
				LM_ERR("Second route uri is not valid <%.*s>\n",
					rt->nameaddr.uri.len,rt->nameaddr.uri.s);
				goto scb_run_all;
			}
			if (check_self_strict( &puri.host, puri.port_no, puri.proto)!= 1 ){
				LM_DBG("Second Route uri is not mine\n");
				goto scb_run_all;  /* not for b2b */
			}
			/* check the presence of the third route */
			if (rt->next || route_hdr->sibling) {
				LM_DBG("More than 2 route hdr -> not for me\n");
				goto scb_run_all;  /* not for b2b */
			}
		}
		/* "route" hdr checking is ok, continue */
	}

	method_value = msg->first_line.u.request.method_value;

	if(method_value == METHOD_ACK)
	{
		goto search_dialog;
	}
	if(parse_sip_msg_uri(msg)< 0)
	{
		LM_ERR("Failed to parse uri\n");
		goto scb_run_all;
	}
	host = msg->parsed_uri.host;
	port = msg->parsed_uri.port_no;

	/* check if RURI points to me */
	if(method_value!= METHOD_CANCEL)
	{
		LM_DBG("<uri> host:port [%.*s][%d]\n", host.len, host.s, port);
		if (check_self_strict( &host, port, msg->parsed_uri.proto)!= 1 )
		{
			LM_DBG("RURI does not point to me\n");
			goto scb_run_all;
		}
	}

search_dialog:
	if( msg->callid==NULL || msg->callid->body.s==NULL)
	{
		LM_ERR("no callid header found\n");
		goto scb_run_all;
	}
	/* examine the from header */
	if (!msg->from || !msg->from->body.s)
	{
		LM_ERR("cannot find 'from' header!\n");
		goto scb_run_all;
	}
	if (msg->from->parsed == NULL)
	{
		if ( parse_from_header( msg )<0 )
		{
			LM_ERR("cannot parse From header\n");
			goto scb_run_all;
		}
	}

	callid = msg->callid->body;
	from_tag = ((struct to_body*)msg->from->parsed)->tag_value;
	if (from_tag.len==0 || from_tag.s==NULL) {
		LM_ERR("From header has no TAG parameter\n");
		goto scb_run_all;
	}

	/* if a CANCEL request - search iteratively in the server_htable*/
	if(method_value == METHOD_CANCEL)
	{
		/*str ruri= msg->first_line.u.request.uri;*/
		str reply_text={"canceling", 9};
		struct cell *T_invite = NULL;
		/* This makes no sense - why not accepting a CANCEL that was
		   generated by other b2b instance ? or ourselves ? - bogdan
		if(b2b_parse_key(&callid, &hash_index, &local_index, NULL) >= 0)
		{
			LM_DBG("received a CANCEL message that I sent\n");
			goto scb_run_all;
		}
		*/

		if ( (T_invite=tmb.t_lookup_original_t(msg))==NULL ) {
			LM_DBG("No INVITE transaction found for cancel\n");
			goto scb_run_all;
		}

		hash_index = core_hash(&callid, &from_tag, server_hsize);
		/* As per RFC3261, the RURI must be used when matching the CANCEL
		   against the INVITE, but we should not do it here as B2B learns
		   a RURI that may have been changed in script (before invoking the
		   B2B module), while the CANCEL has the original RURI (as received)
		*/
		dlg = b2bl_search_iteratively(&callid, &from_tag, T_invite,
			hash_index);
		if(dlg == NULL)
		{
			B2BE_LOCK_RELEASE(server_htable, hash_index);
			LM_DBG("No dialog found for cancel\n");
			goto scb_run_all;
		}
		tmb.unref_cell( T_invite );

		ctx = b2b_get_context();
		if (!ctx) {
			LM_ERR("Failed to get b2b context\n");
			B2BE_LOCK_RELEASE(server_htable, hash_index);
			goto scb_drop_msg;
		}
		if (dlg->logic_key.s && pkg_str_dup(&ctx->b2bl_key, &dlg->logic_key) < 0) {
			LM_ERR("Failed to copy b2b_logic key to b2b context\n");
			B2BE_LOCK_RELEASE(server_htable, hash_index);
			goto scb_drop_msg;
		}

		table = server_htable;
		/* send 200 canceling */
		ret = tmb.t_newtran(msg);
		if(ret < 1)
		{
			if(ret== 0)
			{
				LM_DBG("It is a retransmission, drop\n");
			}
			else
				LM_DBG("Error when creating tm transaction\n");
			B2BE_LOCK_RELEASE(server_htable, hash_index);
			goto scb_drop_msg;
		}

		/* start tracing for the CANCEL transaction */
		b2b_run_tracer( dlg, msg, tmb.t_gett());

		if(run_tm_api(&tmb, t_reply, msg, 200, &reply_text) < 0)
		{
			LM_ERR("failed to send reply for CANCEL\n");
			B2BE_LOCK_RELEASE(server_htable, hash_index);
			goto scb_run_all;
		}
		tmb.unref_cell(tmb.t_gett());

		b2b_key = dlg->tag[CALLEE_LEG];

		goto logic_notify;
	}

	/* we are interested only in request inside dialog */
	/* examine the to header */
	if (msg->to==NULL || msg->to->parsed == NULL ||
	((struct to_body *)msg->to->parsed)->error != PARSE_OK )
	{
		LM_DBG("'To' header COULD NOT parsed\n");
		goto scb_drop_msg;
	}
	to_tag = get_to(msg)->tag_value;
	if(to_tag.s == NULL || to_tag.len == 0)
	{
		LM_DBG("Not an inside dialog request- not interested.\n");
		goto scb_run_all;
	}

	b2b_key = to_tag;
	/* check if the to tag has the b2b key format -> meaning
	 * that it is a server request */
	if(b2b_key.s && b2b_parse_key(&b2b_key, server_hsize,
			&hash_index, &local_index)>=0)
	{
		LM_DBG("Received a b2b server request [%.*s]\n",
					msg->first_line.u.request.method.len,
					msg->first_line.u.request.method.s);
		table = server_htable;
	}
	else
	{
		/* check if the callid is in b2b format -> meaning
		 * that this is a client request */
		b2b_key = msg->callid->body;
		if(b2b_parse_key(&b2b_key, client_hsize,
				&hash_index, &local_index) >= 0)
		{
			LM_DBG("received a b2b client request [%.*s]\n",
				msg->first_line.u.request.method.len,
				msg->first_line.u.request.method.s);
			table = client_htable;
		}
		else /* if also not a client request - not for us */
		{
			if(method_value != METHOD_UPDATE && method_value != METHOD_PRACK)
			{
				LM_DBG("Not a b2b request\n");
				goto scb_run_all;
			}
			else
			{
				/* for server UPDATE sent before dialog confirmed */
				table = server_htable;
				hash_index = core_hash(&callid, &from_tag, server_hsize);
				dlg = b2bl_search_iteratively(&callid, &from_tag, NULL,
					hash_index);
				if(dlg == NULL)
				{
					B2BE_LOCK_RELEASE(server_htable, hash_index);
					LM_DBG("No dialog found for UPDATE/PRACK\n");
					goto scb_run_all;
				}
			}
		}
	}

	if(!dlg)
	{
		B2BE_LOCK_GET(table, hash_index);
		dlg = b2b_search_htable_dlg(table, hash_index, local_index,
			&to_tag, &from_tag, &callid);
		if(dlg== NULL)
		{
			/* this is a requests which is 100% for the B2B engine, but
			 * it is not matching any ongoing/active dialogs ->
			 * -> we should reject with 481 and discard */
			LM_DBG("No dialog found, callid= [%.*s], method=%.*s\n",
				callid.len, callid.s,msg->first_line.u.request.method.len,
				msg->first_line.u.request.method.s);
			if(method_value == METHOD_ACK)
			{
				tmb.t_newtran(msg);
			} else
			if(method_value == METHOD_BYE)
			{
				str ok = str_init("OK");
				run_tm_api(&tmb, t_reply, msg, 200, &ok);
			} else {
				str ko = str_init("Call/Transaction Does Not Exist");
				run_tm_api(&tmb, t_reply, msg, 481, &ko);
			}
			tm_tran = tmb.t_gett();
			if (tm_tran && tm_tran!=T_UNDEFINED)
				tmb.unref_cell(tm_tran);
			B2BE_LOCK_RELEASE(table, hash_index);
			goto scb_drop_msg;
		}
	}

	if (table == server_htable) {
		b2b_key = to_tag;
		b2b_get_server_entity_key(&b2b_key);
	}

	ctx = b2b_get_context();
	if (!ctx) {
		LM_ERR("Failed to get b2b context\n");
		B2BE_LOCK_RELEASE(server_htable, hash_index);
		goto scb_drop_msg;
	}
	if (dlg->logic_key.s && pkg_str_dup(&ctx->b2bl_key, &dlg->logic_key) < 0) {
		LM_ERR("Failed to copy b2b_logic key to b2b context\n");
		B2BE_LOCK_RELEASE(server_htable, hash_index);
		goto scb_drop_msg;
	}

	if (method_value == METHOD_PRACK)
	{
		if (passthru_prack) {
			// If we are asked to passthrough PRACKs, let's make sure the other leg is notified
			goto logic_notify;
		}
		else
		{
			B2BE_LOCK_RELEASE(table, hash_index);
			LM_DBG("Received a PRACK - send 200 reply\n");
			str reason={"OK", 2};
			/* send 200 OK and exit */
			tmb.t_newtran( msg );
			tm_tran = tmb.t_gett();
			if (dlg)
				b2b_run_tracer(dlg, msg, tm_tran);
			run_tm_api(&tmb, t_reply, msg, 200, &reason);
			if(tm_tran && tm_tran!=T_UNDEFINED)
				tmb.unref_cell(tm_tran);

		        /* No need to apply lumps */
		        if(ref_script_route_is_valid(req_route_ref))
			        run_top_route(sroutes->request[req_route_ref->idx], msg);

			goto scb_drop_msg;
		}
	}

	if(dlg->state < B2B_CONFIRMED)
	{
		if(method_value != METHOD_UPDATE)
		{
			LM_DBG("I can not accept requests if the state is not confimed\n");
			B2BE_LOCK_RELEASE(table, hash_index);
			goto scb_drop_msg;
		}
	}

	LM_DBG("Received request method[%.*s] for dialog[%p]\n",
			msg->first_line.u.request.method.len,
			msg->first_line.u.request.method.s,  dlg);

	if(method_value == METHOD_ACK && dlg->state == B2B_ESTABLISHED)
	{
		LM_DBG("It is a ACK retransmission, drop\n");
		B2BE_LOCK_RELEASE(table, hash_index);
		goto scb_drop_msg;
	}

logic_notify:
	etype = (table==server_htable?B2B_SERVER:B2B_CLIENT);

	if(ref_script_route_is_valid(req_route_ref))
	{
		B2BE_LOCK_RELEASE(table, hash_index);
		run_top_route(sroutes->request[req_route_ref->idx], msg);
		ret = b2b_apply_lumps(msg);
		if (ret < 0)
			goto scb_drop_msg;
		if (ret > 0)
		{
			if (parse_from_header(msg) < 0)
			{
				LM_ERR("cannot parse From header\n");
				goto scb_drop_msg;
			}
			callid = msg->callid->body;
			from_tag = ((struct to_body*)msg->from->parsed)->tag_value;
			to_tag = get_to(msg)->tag_value;
			if (table != server_htable)
			{
				b2b_key = msg->callid->body;
			}
		}
		B2BE_LOCK_GET(table, hash_index);

		/* check if the dialog has not be deleted while not holding the lock */
		for(aux_dlg = table[hash_index].first; aux_dlg; aux_dlg = aux_dlg->next)
		{
			if(aux_dlg == dlg)
				break;
		}
		if(!aux_dlg)
		{
			LM_DBG("Record not found anymore\n");
			B2BE_LOCK_RELEASE(table, hash_index);
			goto scb_drop_msg;
		}

		if (table == server_htable) {
			if (method_value != METHOD_CANCEL) {
				b2b_key = to_tag;
				b2b_get_server_entity_key(&b2b_key);
			}
		}
	}

	if(method_value != METHOD_CANCEL)
	{
		if(method_value != METHOD_ACK)
		{
			ret = tmb.t_newtran(msg);
			if (ret < 1)
			{
				if(ret== 0)
				{
					LM_DBG("It is a retransmission, drop\n");
				}
				else
					LM_DBG("Error when creating tm transaction\n");
				B2BE_LOCK_RELEASE(table, hash_index);
				goto scb_drop_msg;
			}
			tm_tran = tmb.t_gett();
			if (tm_tran != T_UNDEFINED)
				b2b_run_tracer(dlg, msg, tm_tran);
			if (method_value == METHOD_PRACK)
			{
				/* Because PRACK transactions are separate from whatever UAS is dealing with now (PRACKs can come before
				   INVITE is answered and will have new CSeq), we need to make sure we store it for when we get response for it. */
				leg_idx = b2b_get_server_leg_idx(&to_tag);
				if (leg_idx > 0)
					leg = b2b_get_leg_by_idx(dlg, leg_idx);
				else
					leg = dlg->legs;
				if (!leg) {
					leg = b2b_add_leg(dlg, msg, &to_tag);
					if (!leg) {
						LM_ERR("No leg found for PRACK [%.*s]\n", to_tag.len, to_tag.s);
						B2BE_LOCK_RELEASE(table, hash_index);
						return SCB_DROP_MSG;
					}
					if (leg_idx > 0)
						leg->id = leg_idx - 1;
				}
				if (leg->prack_tran)
					b2b_end_pending_tran(leg->prack_tran);
				leg->prack_tran = tm_tran;
				dlg->cseq[CALLEE_LEG]++;
			}
			else if(method_value == METHOD_UPDATE)
			{
				/* Just like PRACK, an UPDATE may target any of the early
				 * dialogs we advertised upstream. Keeping a single UAS
				 * transaction per dialog makes the second UPDATE overwrite
				 * the first one, which then can never be replied to. */
				leg_idx = b2b_get_server_leg_idx(&to_tag);
				leg = b2b_get_leg_by_idx(dlg, leg_idx);
				if (!leg && leg_idx > 0) {
					leg = b2b_add_leg(dlg, msg, &to_tag);
					if (leg) {
						leg->id = leg_idx - 1;
					}
				}
				if (leg) {
					if (b2b_update_pending(leg->update_tran)) {
						/* RFC 3311 5.2: the previous UPDATE on this (early)
						 * dialog is still pending -> reject the new one with
						 * 500, keep the pending one untouched */
						b2b_reply_overlapping(tm_tran, &to_tag);
						B2BE_LOCK_RELEASE(table, hash_index);
						goto scb_drop_msg;
					}
					leg->update_tran = tm_tran;
					LM_DBG("UPDATE to-tag [%.*s] -> leg idx [%d], leg [%p], "
						"tran [%p] on dlg[%p]\n", to_tag.len, to_tag.s,
						leg_idx, leg, tm_tran, dlg);
				} else {
					if (b2b_update_pending(dlg->update_tran)) {
						/* RFC 3311 5.2: the previous UPDATE is still
						 * pending -> reject the new one with 500 */
						b2b_reply_overlapping(tm_tran, &to_tag);
						B2BE_LOCK_RELEASE(table, hash_index);
						goto scb_drop_msg;
					}
					dlg->update_tran = tm_tran;
					LM_DBG("UPDATE to-tag [%.*s] carries no leg index - stored "
						"on dlg[%p], tran [%p]\n", to_tag.len, to_tag.s,
						dlg, tm_tran);
				}
			}
			else
			{
				if(method_value == METHOD_INVITE || method_value == METHOD_BYE)
				{
					tmb.t_setkr(REQ_FWDED);
				}

				if(dlg->uac_tran && dlg->uac_tran!=T_UNDEFINED)
				{
					/* We have an UAC ongoing transaction in the dialog
					 * -> reject with 491 Request Pending */
					/* send reply */
					LM_DBG("Received a request while having an ongoing "
						"outbound/UAC one\n");
					str text = str_init("Request Pending");
					if(run_tm_api(&tmb, t_reply_with_body,  tm_tran, 491,
					&text, 0, 0, &to_tag) < 0)
					{
						LM_ERR("failed to send reply with tm\n");
					}
					LM_DBG("Sent reply [491] and unreffed the cell %p\n",
						tm_tran);

					tmb.unref_cell(tm_tran); /* for t_newtran() */
					B2BE_LOCK_RELEASE(table, hash_index);
					goto scb_drop_msg;
				} else
				if(dlg->uas_tran && dlg->uas_tran!=T_UNDEFINED)
				{
					if (method_value != METHOD_BYE) {
						/* We have another UAS ongoing transaction on the dialog
						 * -> reject with 500, "Overlapping Requests" */
						b2b_reply_overlapping(tm_tran, &to_tag);
						B2BE_LOCK_RELEASE(table, hash_index);
						goto scb_drop_msg;
					} else {
						LM_DBG("Received BYE while having an ongoing "
							"inbound/UAS transaction\n");
						str text_ok = str_init("OK");
						if(run_tm_api(&tmb, t_reply_with_body,  tm_tran, 200,
						&text_ok, 0, 0, &to_tag) < 0)
						{
							LM_ERR("failed to send reply with tm\n");
						}
						LM_DBG("Sent reply [200] and unreffed the cell %p\n",
							tm_tran);
						tmb.unref_cell(tm_tran);
						/* if we come across an already finally replied trans,
						 * just release it; otherwise send 487 */
						LM_DBG("ongoing is [%.*s] with %d reply\n",
							dlg->uas_tran->method.len, dlg->uas_tran->method.s,
							dlg->uas_tran->uas.status);
						if ( dlg->uas_tran->uas.status>=200) {
							tmb.t_release_trans(dlg->uas_tran);
						} else {
							str text_term = str_init("Request Terminated");
							if(run_tm_api(&tmb, t_reply_with_body, dlg->uas_tran, 487,
							&text_term, 0, 0, &to_tag) < 0)
							{
								LM_ERR("failed to send reply with tm\n");
							}
							LM_DBG("Sent reply [487] and unreffed the "
								"cell %p\n", dlg->uas_tran);
						}
						tmb.unref_cell(dlg->uas_tran);
						dlg->uas_tran = NULL;

						b2b_cb_flags |= B2B_NOTIFY_FL_TERM_BYE;
						goto run_cb;
					}
				}

				/* the new request is accepted for handling */
				dlg->uas_tran = tm_tran;
				LM_DBG("Saved uas_tran=[%p] for dlg[%p]\n", tm_tran, dlg);
			}
		}
		else
		{
			/* NOTE: a single TM lookup is enough for ACKs - do NOT call
			 * t_newtran() here:
			 * - TM never creates a transaction for ACKs (t_newtran()
			 *   returns 1 with T_UNDEFINED), so the tracing guarded by
			 *   "tm_tran != T_UNDEFINED" could never fire;
			 * - its internal lookup would match the INVITE transaction a
			 *   second time (t_release_trans() only puts the transaction
			 *   on wait, it does not unlink it from the hash table),
			 *   firing TMCB_MSG_MATCHED_IN again and making the tracer
			 *   record the same hop-by-hop ACK twice.
			 */
			ret = tmb.t_check_trans(msg);
			switch (ret) {
				case 1: /* hop-by-hop ACK (for a negative final reply) */
					tm_tran = tmb.t_gett();
					/* just grab the transaction and release it */
					tmb.t_sett(T_UNDEFINED);
					/* this ACK is part of the INVITE transaction and was
					 * already traced by the TMCB_MSG_MATCHED_IN callback
					 * fired during the lookup above; mark it so that
					 * b2b_logic will not run the script route */
					b2b_cb_flags |= B2B_NOTIFY_FL_ACK_NEG;
					break;
				case -2: /* end-to-end ACK */
					tm_tran = tmb.t_get_e2eackt();
					/* the e2e ACK is not part of any transaction and TM
					 * never creates one for it, so transaction-based
					 * tracing never fires for it; the tracer handles a
					 * NULL transaction by tracing the message standalone */
					b2b_run_tracer(dlg, msg, NULL);
					break;
				default:
					/* ACK for an unknown/terminated transaction: treat as
					 * ACK for a negative reply (previous behaviour), unless
					 * this is the first ACK of a 2xx this dialog sent
					 * without a transaction (a replicated early server
					 * entity answered after a takeover) */
					tm_tran = NULL;
					if (dlg->state != B2B_CONFIRMED ||
						dlg->last_reply_code < 200 ||
						dlg->last_reply_code >= 300)
						b2b_cb_flags |= B2B_NOTIFY_FL_ACK_NEG;
					break;
			}
			/* if we managed to find a coresponding hop-by-hop INVITE transaction
			 * or it is a valid end-to-end ACK, unlink from the dialog */
			if (tm_tran && tm_tran != T_UNDEFINED) {
				if (dlg->uas_tran == tm_tran) {
					tmb.t_release_trans(dlg->uas_tran);
					tmb.unref_cell(dlg->uas_tran);
					dlg->uas_tran = NULL;
				}
				/* release the reference taken by the lookup above */
				tmb.unref_cell(tm_tran);
			}
		}
	}

run_cb:

	b2b_cback = dlg->b2b_cback;
	if(dlg->logic_key.s)
	{
		logic_key.s = (char*)pkg_malloc(dlg->logic_key.len);
		if(logic_key.s == NULL)
		{
			LM_ERR("No more private memory\n");
			B2BE_LOCK_RELEASE(table, hash_index);
			goto scb_run_all;
		}
		memcpy(logic_key.s, dlg->logic_key.s, dlg->logic_key.len);
		logic_key.len = dlg->logic_key.len;
	}

	set_dlg_state( dlg, method_value);

	UPDATE_DBFLAG(dlg);
/*
	if(b2be_db_mode == WRITE_THROUGH && dlg->state>B2B_CONFIRMED)
	{
		if(b2be_db_update(dlg, etype) < 0)
			LM_ERR("Failed to update in database\n");
	}
*/
	current_dlg = dlg;
	dlg_state = dlg->state;

	ua_flags = dlg->ua_flags;
	if (!(ua_flags & UA_FL_IS_UA_ENTITY) && b2b_cback) {
		dlg->ref++;
		dlg_ref = 1;
	}

	B2BE_LOCK_RELEASE(table, hash_index);

	if (ua_flags&UA_FL_IS_UA_ENTITY) {
		switch (method_value) {
		case METHOD_ACK:
			if (ua_flags & UA_FL_REPORT_ACK)
				ua_ev_type = UA_SESS_EV_UPDATED;
			break;
		case METHOD_BYE:
		case METHOD_CANCEL:
			ua_ev_type = UA_SESS_EV_TERMINATED;
			break;
		default:
			ua_ev_type = UA_SESS_EV_UPDATED;
		}

		if (ua_ev_type != -1 && raise_ua_sess_event(&b2b_key, etype, ua_ev_type,
			ua_flags, msg, NULL) < 0) {
			LM_ERR("Failed to raise E_UA_SESSION event\n");
			goto scb_drop_msg;
		}
	} else {
		if (!b2b_cback)
			LM_DBG("calback not yet registered for [%.*s]\n",
					(logic_key.s?logic_key.len:0), (logic_key.s?logic_key.s:""));
		else
			b2b_cback(msg, &b2b_key, B2B_REQUEST, logic_key.s?&logic_key:0,
				dlg->param, b2b_cb_flags);

		if(logic_key.s)
			pkg_free(logic_key.s);
	}

	B2BE_LOCK_GET(table, hash_index);
	if (dlg_ref && dlg->deleted) {
		current_dlg = 0;
		b2b_dlg_unref(dlg, table, hash_index);
		B2BE_LOCK_RELEASE(table, hash_index);
		goto scb_drop_msg;
	}

	if(dlg_state>B2B_CONFIRMED)
	{
		/* search the dialog */
		for(aux_dlg = table[hash_index].first; aux_dlg; aux_dlg = aux_dlg->next)
		{
			if(aux_dlg == dlg)
				break;
		}
		if(!aux_dlg)
		{
			LM_DBG("Record not found anymore\n");
			current_dlg = 0;
			if (dlg_ref)
				b2b_dlg_unref(dlg, table, hash_index);
			B2BE_LOCK_RELEASE(table, hash_index);
			goto scb_drop_msg;
		}
	}

	if (B2BE_SERIALIZE_STORAGE()) {
		if (dlg_state == B2B_ESTABLISHED) {
			b2b_ev = B2B_EVENT_ACK;

			if (b2b_run_cb(dlg, hash_index, etype, B2BCB_TRIGGER_EVENT, b2b_ev,
				&storage, serialize_backend) != 0) {
				current_dlg = 0;
				if (dlg_ref)
					b2b_dlg_unref(dlg, table, hash_index);
				goto done;
			}
		} else if (dlg_state == B2B_TERMINATED) {
			b2b_ev = B2B_EVENT_DELETE;

			if (b2b_run_cb(dlg, hash_index, etype, B2BCB_TRIGGER_EVENT, b2b_ev,
				&storage, serialize_backend) != 0) {
				current_dlg = 0;
				if (dlg_ref)
					b2b_dlg_unref(dlg, table, hash_index);
				goto done;
			}
		}
	}

	current_dlg = 0;
	if(b2be_db_mode == WRITE_THROUGH && dlg_state>B2B_CONFIRMED)
	{
		if(b2be_db_update(dlg, etype) < 0)
			LM_ERR("Failed to update in database\n");
	}
	if (dlg_ref)
		b2b_dlg_unref(dlg, table, hash_index);

	B2BE_LOCK_RELEASE(table, hash_index);

	if (b2be_cluster) {
		if (b2b_ev == B2B_EVENT_ACK)
			replicate_entity_update(dlg, etype, hash_index, NULL, B2B_EVENT_ACK,
				&storage);
		else if (b2b_ev == B2B_EVENT_DELETE)
			replicate_entity_delete(dlg, etype, hash_index, &storage);
	}

	if ((ua_flags&UA_FL_IS_UA_ENTITY) && dlg_state == B2B_TERMINATED) {
		if (ua_send_reply(etype, &b2b_key, METHOD_BYE, 200, &str_init("OK"),
			NULL, NULL, NULL) < 0) {
			LM_ERR("Failed to send 200 OK reply\n");
			goto end;
		}

		if (ua_entity_delete(etype, &b2b_key, b2be_db_mode == WRITE_BACK, 1) < 0)
			LM_ERR("Failed to delete UA session\n");
	}
	/* the lock is already released on this path */
	goto end;

done:
	lock_release(&table[hash_index].lock);
end:
	if (b2b_ev != -1 && storage.buffer.s)
		bin_free_packet(&storage);
scb_drop_msg:
	/* the message is dropped, so tm's post-script cleanup never resets the
	 * current transaction; do it here, or a timer job this worker runs
	 * before its next SIP request sees a transaction tm may have freed */
	tmb.t_sett(T_UNDEFINED);
	profiling_proc_exit( LEVEL_SIP, "B2BE_request_prescript", 1 );
	return SCB_DROP_MSG;
scb_run_all:
	profiling_proc_exit( LEVEL_SIP, "B2BE_request_prescript", -1 );
	return SCB_RUN_ALL;
}

int init_b2b_htables(void)
{
	int i;

	server_htable = (b2b_table)shm_malloc(server_hsize* sizeof(b2b_entry_t));
	client_htable = (b2b_table)shm_malloc(client_hsize* sizeof(b2b_entry_t));
	if(!server_htable || !client_htable)
		ERR_MEM(SHARE_MEM);

	memset(server_htable, 0, server_hsize* sizeof(b2b_entry_t));
	memset(client_htable, 0, client_hsize* sizeof(b2b_entry_t));
	for(i= 0; i< server_hsize; i++)
	{
		lock_init(&server_htable[i].lock);
	}

	for(i= 0; i< client_hsize; i++)
	{
		lock_init(&client_htable[i].lock);
	}

	return 0;

error:
	return -1;
}

void destroy_b2b_htables(void)
{
	int i;
	b2b_dlg_t* dlg, *aux;

	if(server_htable)
	{
		for(i= 0; i< server_hsize; i++)
		{
			lock_destroy(&server_htable[i].lock);
			b2be_gone_destroy(&server_htable[i]);
			dlg = server_htable[i].first;
			while(dlg)
			{
				aux = dlg->next;
				if(dlg->tag[CALLEE_LEG].s)
					shm_free(dlg->tag[CALLEE_LEG].s);
				if (b2be_db_mode == WRITE_BACK && dlg->storage.s)
					shm_free(dlg->storage.s);
				if(dlg->ack_sdp.s)
					shm_free(dlg->ack_sdp.s);
				if (dlg->logic_key.s)
					shm_free(dlg->logic_key.s);
				if (dlg->free_param)
					dlg->free_param(dlg->param);
				shm_free(dlg);
				dlg = aux;
			}
		}
		shm_free(server_htable);
	}

	if(client_htable)
	{
		for(i = 0; i< client_hsize; i++)
		{
			lock_destroy(&client_htable[i].lock);
			b2be_gone_destroy(&client_htable[i]);
			dlg = client_htable[i].first;
			while(dlg)
			{
				aux = dlg->next;
				b2b_delete_legs(&dlg->legs);
				if(dlg->ack_sdp.s)
					shm_free(dlg->ack_sdp.s);
				if (dlg->logic_key.s)
					shm_free(dlg->logic_key.s);
				if (dlg->free_param)
					dlg->free_param(dlg->param);
				shm_free(dlg);
				dlg = aux;
			}
		}
		shm_free(client_htable);
	}
}


b2b_dlg_t* b2b_new_dlg(struct sip_msg* msg, str* local_contact,
		b2b_dlg_t* init_dlg, str* logic_key, str *mod_name)
{
	struct to_body *pto, *pfrom = NULL;
	b2b_dlg_t dlg;
	contact_body_t*  b;
	b2b_dlg_t* shm_dlg = NULL;

	memset(&dlg, 0, sizeof(b2b_dlg_t));

	if (parse_headers(msg, HDR_EOH_F, 0) < 0)
	{
		LM_ERR("failed to parse message\n");
		return 0;
	}

	/* reject CANCEL messages */
	if (msg->first_line.type == SIP_REQUEST)
	{
		if(msg->first_line.u.request.method_value != METHOD_INVITE)
		{
			LM_ERR("Called b2b_init on a Cancel message\n");
			return 0;
		}
		dlg.ruri = msg->first_line.u.request.uri;
	}

	pto = get_to(msg);
	if (pto == NULL || pto->error != PARSE_OK)
	{
		LM_DBG("'To' header COULD NOT parsed\n");
		return 0;
	}

	if(pto->tag_value.s!= 0 && pto->tag_value.len != 0)
	{
		LM_DBG("Not an initial request\n");
		dlg.tag[CALLEE_LEG] = pto->tag_value;
	}

	/* examine the from header */
	if (!msg->from || !msg->from->body.s)
	{
		LM_ERR("cannot find 'from' header!\n");
		return 0;
	}
	if (msg->from->parsed == NULL)
	{
		if ( parse_from_header( msg )<0 )
		{
			LM_ERR("cannot parse From header\n");
			return 0;
		}
	}
	pfrom = (struct to_body*)msg->from->parsed;
	if( pfrom->tag_value.s ==NULL || pfrom->tag_value.len == 0)
	{
		LM_ERR("no from tag value present\n");
		return 0;
	}
	dlg.tag[CALLER_LEG] = pfrom->tag_value;

	/* for ACK TO & FROM headers must be the same as in Invite */
	if(init_dlg) {
		dlg.to_uri = init_dlg->to_uri;
		dlg.to_dname = init_dlg->to_dname;
		dlg.from_uri = init_dlg->from_uri;
		dlg.from_dname = init_dlg->from_dname;
		dlg.proxy = init_dlg->proxy;
	}
	else
	{
		dlg.to_uri= pto->uri;
		dlg.to_dname= pto->display;
		dlg.from_uri = pfrom->uri;
		dlg.from_dname = pfrom->display;
	}

	if( msg->callid==NULL || msg->callid->body.s==NULL)
	{
		LM_ERR("failed to parse callid header\n");
		return 0;
	}
	dlg.callid = msg->callid->body;

	if( msg->cseq==NULL || msg->cseq->body.s==NULL)
	{
		LM_ERR("failed to parse cseq header\n");
		return 0;
	}
	if (str2int( &(get_cseq(msg)->number), &dlg.cseq[CALLER_LEG])!=0 )
	{
		LM_ERR("failed to parse cseq number - not an integer\n");
		return 0;
	}
	dlg.last_invite_cseq = dlg.cseq[CALLER_LEG];
	dlg.cseq[CALLEE_LEG] = 1;

	if( msg->contact!=NULL && msg->contact->body.s!=NULL)
	{
		if(parse_contact(msg->contact) <0 )
		{
			LM_ERR("failed to parse contact header\n");
			return 0;
		}
		b= (contact_body_t* )msg->contact->parsed;
		if(b == NULL || b->star || b->contacts == NULL)
		{
			LM_ERR("no usable contact in the message\n");
			return 0;
		}
		if(init_dlg) /* called on reply */
			dlg.contact[CALLEE_LEG] = b->contacts->uri;
		else
			dlg.contact[CALLER_LEG] = b->contacts->uri;
	}

	if(msg->record_route!=NULL && msg->record_route->body.s!= NULL)
	{
		if( print_rr_body(msg->record_route, &dlg.route_set[CALLER_LEG],
		(init_dlg?1:0), 0, NULL)!= 0)
		{
			LM_ERR("failed to process record route\n");
		}
	}

	dlg.send_sock = msg->rcv.bind_address;
	if(init_dlg) /* called on reply */
		dlg.contact[CALLER_LEG]=*local_contact;
	else
		dlg.contact[CALLEE_LEG]=*local_contact;

	if(!init_dlg) /* called from server_new on initial Invite */
	{
		if(msg->via1->branch)
		{
			dlg.id = core_hash(&dlg.ruri, &msg->via1->branch->value, server_hsize);
		} else {
			dlg.id = core_hash(&dlg.ruri, &msg->callid->body, server_hsize);
		}
	}

	if(logic_key)
		dlg.logic_key = *logic_key;
	dlg.db_flag = INSERTDB_FLAG;

	dlg.mod_name = *mod_name;

	shm_dlg = b2b_dlg_copy(&dlg);
	if(shm_dlg == NULL)
	{
		LM_ERR("failed to copy dialog structure in shared memory\n");
		pkg_free(dlg.route_set[CALLER_LEG].s);
		return 0;
	}
	if(dlg.route_set[CALLER_LEG].s)
		pkg_free(dlg.route_set[CALLER_LEG].s);

	return shm_dlg;
}

int _b2b_send_reply(b2b_dlg_t* dlg, b2b_rpl_data_t* rpl_data)
{
	enum b2b_entity_type et = rpl_data->et;
	str* b2b_key = rpl_data->b2b_key;
	int sip_method = rpl_data->method;
	int code = rpl_data->code;
	str* extra_headers = rpl_data->extra_headers;
	b2b_dlginfo_t* dlginfo = rpl_data->dlginfo;

	unsigned int hash_index, local_index;
	str* to_tag = NULL;
	struct cell* tm_tran;
	struct sip_msg* msg;
	char buffer[BUF_LEN];
	int len;
	char* p;
	str ehdr;
	str indexed_to_tag = {0, 0};
	b2b_table table;
	str totag, fromtag;
	struct to_body *pto;
	unsigned int method_value = METHOD_UPDATE;
	str local_contact;
	int prev_state;
	bin_packet_t storage, repl_packet;
	int repl_pkt = 0;
	int b2b_ev = -1;
	char indexed_to_tag_buf[B2B_MAX_KEY_SIZE + 1 + INT2STR_MAX_LEN];
	dlg_leg_t *leg = NULL;
	int contact_hdr_params_len;
	int stateless = 0;
	b2b_dlg_t sdlg;

	memset(&sdlg, 0, sizeof sdlg);

	if(et == B2B_SERVER)
	{
		LM_DBG("For server entity\n");
		table = server_htable;
		if(dlginfo)
		{
			totag = dlginfo->fromtag;
			fromtag = dlginfo->totag;
		}
	}
	else
	{
		LM_DBG("For client entity\n");
		table = client_htable;
		if(dlginfo)
		{
			totag = dlginfo->fromtag;
			fromtag = dlginfo->totag;
		}
	}

	/* parse the key and find the position in hash table */
	if(b2b_parse_key(b2b_key, b2b_et_hsize(et), &hash_index, &local_index) < 0)
	{
		LM_ERR("Wrong format for b2b key\n");
		return -1;
	}

	if (!dlg) {
		B2BE_LOCK_GET(table, hash_index);
		if(dlginfo == NULL)
		{
			dlg = b2b_search_htable(table, hash_index, local_index);
		}
		else
		{
			dlg = b2b_search_htable_dlg(table, hash_index, local_index,
			&fromtag, &totag, &dlginfo->callid);
		}
		if(dlg== NULL)
		{
			LM_ERR("No dialog found\n");
			B2BE_LOCK_RELEASE(table, hash_index);
			return -1;
		}
	}

/*	if(dlg->callid.s == NULL)
	{
		LM_DBG("NULL callid. Dialog Information not completed yet\n");
		B2BE_LOCK_RELEASE(table, hash_index);
		return 0;
	}
*/
	if (rpl_data->contact)
		local_contact = *rpl_data->contact;
	else if(et == B2B_CLIENT)
		local_contact = dlg->contact[CALLER_LEG];
	else
		local_contact = dlg->contact[CALLEE_LEG];

	if (sip_method == METHOD_PRACK) {
		if (rpl_data->leg_idx > 0)
			leg = b2b_get_leg_by_idx(dlg, rpl_data->leg_idx);
		else
			leg = dlg->legs;
		tm_tran = leg ? leg->prack_tran : NULL;
	} else if (sip_method == METHOD_UPDATE) {
		/* reply on the UAS transaction of the early dialog this reply
		 * actually belongs to. If the index does not resolve to a pending
		 * UPDATE (e.g. the reply comes from an entity bridged in later,
		 * carrying a leg index the upstream side never saw), fall back to
		 * the only pending UPDATE - but never guess between several */
		leg = b2b_get_leg_by_idx(dlg, rpl_data->leg_idx);
		if (leg && leg->update_tran) {
			tm_tran = leg->update_tran;
			LM_DBG("reply [%d] for UPDATE leg idx [%d] -> leg [%p], "
				"tran [%p]\n", code, rpl_data->leg_idx, leg, tm_tran);
		} else {
			dlg_leg_t *it, *pending = NULL;
			int n = dlg->update_tran ? 1 : 0;

			for (it = dlg->legs; it; it = it->next)
				if (it->update_tran) {
					pending = it;
					n++;
				}
			if (n == 1) {
				leg = pending;
				tm_tran = pending ? pending->update_tran : dlg->update_tran;
				if (rpl_data->leg_idx > 0)
					LM_WARN("UPDATE reply carries leg idx [%d] with no pending "
						"transaction on that leg - falling back to the only "
						"pending UPDATE (leg [%p]) in dlg[%p]\n",
						rpl_data->leg_idx, pending, dlg);
				else
					LM_DBG("UPDATE reply without a leg index - using the only "
						"pending UPDATE (leg [%p]) in dlg[%p]\n", pending, dlg);
			} else {
				tm_tran = NULL;
				if (n > 1)
					LM_ERR("Reply for UPDATE with leg index [%d] does not match "
						"any of the %d pending UPDATE transactions in dlg[%p]\n",
						rpl_data->leg_idx, n, dlg);
			}
		}
	}
	else
	{
		tm_tran = dlg->uas_tran;
		if(tm_tran)
		{
			if(parse_method(tm_tran->method.s,
					tm_tran->method.s + tm_tran->method.len, &method_value) == 0)
			{
				LM_ERR("Wrong method stored in tm transaction [%.*s]\n",
					tm_tran->method.len, tm_tran->method.s);
				B2BE_LOCK_RELEASE(table, hash_index);
				return -1;
			}
			if(sip_method != method_value)
			{
				LM_ERR("Mismatch between the method in tm[%d] and the method to send reply to[%d]\n",
						sip_method, method_value);
				B2BE_LOCK_RELEASE(table, hash_index);
				return -1;
			}
		}
	}
	if(tm_tran == NULL)
	{
		/* the reply state is kept per leg whenever the request itself was
		 * tracked per leg, otherwise an identical code arriving from a
		 * different early dialog looks like a retransmission and is
		 * silently dropped */
		unsigned int last_code = leg ? leg->last_reply_code :
			dlg->last_reply_code;

		LM_DBG("code = %d, last_method= %d\n", code, dlg->last_method);
		if(last_code == code)
		{
			LM_DBG("it is a retransmission - nothing to do (leg [%p], "
				"leg idx [%d], last_reply_code=%d)\n", leg,
				rpl_data->leg_idx, last_code);
			B2BE_LOCK_RELEASE(table, hash_index);
			return 0;
		}
		if (et == B2B_SERVER && sip_method == METHOD_INVITE &&
			dlg->early_replica) {
			/* an early entity replicated from the node that got the
			 * INVITE: the reply is sent from what it kept */
			stateless = 1;
			method_value = METHOD_INVITE;
		} else {
			LM_ERR("Tm transaction not saved!\n");
			B2BE_LOCK_RELEASE(table, hash_index);
			return -1;
		}
	}

	LM_DBG("Send reply %d %s, for dlg [%p]->[%.*s]\n", code,
			tm_tran ? "" : "(no transaction)", dlg, b2b_key->len, b2b_key->s);

	if(method_value==METHOD_INVITE &&
			(dlg->state==B2B_CONFIRMED || dlg->state==B2B_ESTABLISHED))
	{
		LM_DBG("A retransmission of the reply\n");
		B2BE_LOCK_RELEASE(table, hash_index);
		return 0;
	}

	prev_state = dlg->state;

	if(code >= 200)
	{
		if(method_value==METHOD_INVITE)
		{
			if(code < 300)
				dlg->state = B2B_CONFIRMED;
			else if (!dlg->uac_tran && dlg->state != B2B_MODIFIED)
				dlg->state= B2B_TERMINATED;
			UPDATE_DBFLAG(dlg);
		} else {
			LM_DBG("Reset transaction- send final reply [%p], uas_tran=0\n", dlg);
			if(sip_method == METHOD_UPDATE) {
				if (leg)
					leg->update_tran = NULL;
				else
					dlg->update_tran = NULL;
			} else if (sip_method == METHOD_PRACK)
				leg->prack_tran = NULL;
			else
				dlg->uas_tran = NULL;
		}
	}

	if (stateless) {
		/* the INVITE of the dead node had no to-tag */
		msg = NULL;
		pto = NULL;
	} else {
	msg = tm_tran->uas.request;
	if(msg== NULL)
	{
		LM_DBG("Transaction not valid anymore\n");
		B2BE_LOCK_RELEASE(table, hash_index);
		return 0;
	}

	if(parse_headers(msg, HDR_EOH_F, 0) < 0)
	{
		B2BE_LOCK_RELEASE(table, hash_index);
		LM_ERR("Failed to parse headers\n");
		return 0;
	}

	pto = get_to(msg);
	if (pto == NULL || pto->error != PARSE_OK)
	{
		B2BE_LOCK_RELEASE(table, hash_index);
		LM_ERR("'To' header COULD NOT parsed\n");
		return 0;
	}
	}

	/* only for the server replies to the initial INVITE */
	if(!pto || !pto->tag_value.s || !pto->tag_value.len)
	{
		if (rpl_data->leg_idx > 0 && dlg->state < B2B_ESTABLISHED) {
			len = snprintf(indexed_to_tag_buf, sizeof(indexed_to_tag_buf),
				"%.*s.%d", b2b_key->len, b2b_key->s,
				rpl_data->leg_idx);
			if (len <= 0 || len >= (int)sizeof(indexed_to_tag_buf)) {
				LM_ERR("Failed to build indexed to-tag for [%.*s]\n",
					b2b_key->len, b2b_key->s);
				goto error;
			}
			indexed_to_tag.s = indexed_to_tag_buf;
			indexed_to_tag.len = len;
			to_tag = &indexed_to_tag;
		} else {
			to_tag = b2b_key;
		}
	}
	else
		to_tag = &pto->tag_value;

	/* if sent reply for bye, delete the record */
	if(method_value == METHOD_BYE)
		dlg->state = B2B_TERMINATED;

	dlg->last_reply_code = code;
	if (leg)
		leg->last_reply_code = code;
	UPDATE_DBFLAG(dlg);

	if (stateless) {
		/* what the reply needs is dropped from the dialog once it is
		 * confirmed, and the lock is not held while sending */
		sdlg.send_sock = dlg->send_sock;
		if (pkg_str_dup(&sdlg.early_cancel, &dlg->early_cancel) < 0 ||
			pkg_str_dup(&sdlg.early_dst, &dlg->early_dst) < 0) {
			LM_ERR("oom!\n");
			if (sdlg.early_cancel.s)
				pkg_free(sdlg.early_cancel.s);
			B2BE_LOCK_RELEASE(table, hash_index);
			return -1;
		}
	}

	if (B2BE_SERIALIZE_STORAGE()) {
		if (b2be_cluster && et == B2B_SERVER && !stateless && code < 200 &&
			sip_method == METHOD_INVITE && !dlg->replicated &&
			dlg->state < B2B_CONFIRMED && msg &&
			b2b_early_store_reply(dlg, msg, to_tag) == 0) {
			/* the first provisional reply: replicate the entity while it
			 * rings, with what a reply to the caller needs */
			b2b_ev = B2B_EVENT_CREATE;
			if (b2b_run_cb(dlg, hash_index, et, B2BCB_TRIGGER_EVENT, b2b_ev,
				&storage, serialize_backend) != 0) {
				B2BE_LOCK_RELEASE(table, hash_index);
				goto error;
			}
		} else if (prev_state < B2B_CONFIRMED && dlg->state == B2B_CONFIRMED &&
			/* no DB update happens in this case so calling the serialization
			 * callbacks is not neccesary unless we have replication */
			b2be_cluster) {
			/* an early replica was sent: send the confirmed dialog again */
			dlg->replicated = 0;
			b2b_early_free(dlg);
			b2b_ev = B2B_EVENT_CREATE;
			if (b2b_run_cb(dlg, hash_index, et, B2BCB_TRIGGER_EVENT, b2b_ev,
				&storage, serialize_backend) != 0) {
				B2BE_LOCK_RELEASE(table, hash_index);
				goto error;
			}
		} else if (prev_state == B2B_MODIFIED && dlg->state == B2B_CONFIRMED) {
			b2b_ev = B2B_EVENT_UPDATE;
			if (b2b_run_cb(dlg, hash_index, et, B2BCB_TRIGGER_EVENT, b2b_ev,
				&storage, serialize_backend) != 0) {
				B2BE_LOCK_RELEASE(table, hash_index);
				goto error;
			}
		}
	}

	if(b2be_db_mode==WRITE_THROUGH && current_dlg!=dlg && dlg->state>B2B_CONFIRMED) {
		if(b2be_db_update(dlg, et) < 0)
			LM_ERR("Failed to update in database\n");
	}

	/* the replication packet is built with the entity still locked, and
	 * sent once the lock is released */
	if (b2be_cluster) {
		if (b2b_ev == B2B_EVENT_CREATE)
			repl_pkt = replicate_entity_create_pack(dlg, et, &storage,
				&repl_packet) == 0;
		else if (b2b_ev == B2B_EVENT_UPDATE)
			repl_pkt = replicate_entity_update_pack(dlg, et, NULL,
				B2B_EVENT_UPDATE, &storage, &repl_packet) == 0;
	}
	B2BE_LOCK_RELEASE(table, hash_index);
	if (repl_pkt)
		replicate_send(&repl_packet);

	if (b2b_ev != -1 && storage.buffer.s)
		bin_free_packet(&storage);

	contact_hdr_params_len = rpl_data->contact_hdr_params ?
		rpl_data->contact_hdr_params->len : 0;
	if((extra_headers?extra_headers->len:0) + 14 + local_contact.len
			+ contact_hdr_params_len + 20 + CRLF_LEN > BUF_LEN)
	{
		LM_ERR("Buffer overflow!\n");
		goto error;
	}
	p = buffer;

	if(extra_headers && extra_headers->s && extra_headers->len)
	{
		memcpy(p, extra_headers->s, extra_headers->len);
		p += extra_headers->len;
	}
	len = sprintf(p,"Contact: <%.*s>%.*s", local_contact.len, local_contact.s,
			(rpl_data->contact_hdr_params?rpl_data->contact_hdr_params->len: 0),
			(rpl_data->contact_hdr_params?rpl_data->contact_hdr_params->s: ""));
	p += len;
	memcpy(p, CRLF, CRLF_LEN);
	p += CRLF_LEN;
	ehdr.len = p -buffer;
	ehdr.s = buffer;

	/* send reply */
	if (stateless) {
		if (b2b_early_send_reply(&sdlg, code, rpl_data->text,
				rpl_data->body, &ehdr) < 0) {
			LM_ERR("failed to send the reply of a replicated entity\n");
			goto error;
		}
		pkg_free(sdlg.early_cancel.s);
		pkg_free(sdlg.early_dst.s);
		sdlg.early_cancel.s = sdlg.early_dst.s = NULL;
	} else
	if(run_tm_api(&tmb, t_reply_with_body, tm_tran, code, rpl_data->text, rpl_data->body, &ehdr, to_tag) < 0)
	{
		LM_ERR("failed to send reply with tm\n");
		goto error;
	}
	if (et == B2B_SERVER && b2b_store_callee_tag(dlg, to_tag) < 0)
		LM_ERR("Failed to store callee tag\n");
	if(code >= 200)
	{
		if (sip_method != METHOD_INVITE) {
			LM_DBG("Sent reply [%d] and unreffed the cell %p\n", code, tm_tran);
			tmb.unref_cell(tm_tran);
		} else {
			LM_DBG("Sent reply [%d] without unreffing the cell %p\n", code, tm_tran);
		}
	}
	else
	{
		LM_DBG("code not >= 200\n");
	}
	return 0;

error:
	if (sdlg.early_cancel.s)
		pkg_free(sdlg.early_cancel.s);
	if (sdlg.early_dst.s)
		pkg_free(sdlg.early_dst.s);
	if(code >= 200)
	{
		if (sip_method != METHOD_INVITE) {
			LM_DBG("Sent reply [%d] and unreffed the cell %p\n", code, tm_tran);
			tmb.unref_cell(tm_tran);
		} else {
			LM_DBG("Sent reply [%d] without unreffing the cell %p\n", code, tm_tran);
		}
	}
	return -1;
}

/*
 *	Function to send a reply inside a b2b dialog
 *	et      : entity type - it can be B2B_SEVER or B2B_CLIENT
 *	b2b_key : the key to identify the dialog
 *	code  : the status code for the reply
 *	text  : the reason phrase for the reply
 *	body    : the body to be included in the request(optional)
 *	extra_headers  : the extra headers to be included in the request(optional)
 * */
int b2b_send_reply(b2b_rpl_data_t* rpl_data)
{
	return _b2b_send_reply(NULL, rpl_data);
}

void b2b_delete_record(b2b_dlg_t* dlg, b2b_table htable, unsigned int hash_index)
{
	if (dlg->ref) {
		dlg->deleted = 1;
		return;
	}

	if(dlg->prev == NULL)
	{
		htable[hash_index].first = dlg->next;
	}
	else
	{
		dlg->prev->next = dlg->next;
	}

	if(dlg->next)
		dlg->next->prev = dlg->prev;

	b2b_free_record(dlg, htable);
}

static void b2b_free_record(b2b_dlg_t *dlg, b2b_table htable)
{
	str reply_text = str_init("Request Timeout");
	struct to_body *pto;

	if(htable == server_htable && dlg->tag[CALLEE_LEG].s)
		shm_free(dlg->tag[CALLEE_LEG].s);

	b2b_delete_legs(&dlg->legs);

	if (b2be_db_mode == WRITE_BACK && dlg->storage.s)
		shm_free(dlg->storage.s);

	if(dlg->uac_tran)
		tmb.unref_cell(dlg->uac_tran);

	if (dlg->logic_key.s)
		shm_free(dlg->logic_key.s);

	b2b_early_free(dlg);

	if(dlg->uas_tran) {

		/* if we come across an already finally replied trans,
		 * just release it; otherwise send 408 */
		if ( dlg->uas_tran->uas.status<200) {
			pto = get_to(dlg->uas_tran->uas.request);
			if (pto == NULL || pto->error != PARSE_OK) {
				LM_ERR("'To' header COULD NOT be parsed\n");
			} else {
				if (run_tm_api(&tmb, t_reply_with_body, dlg->uas_tran,
				408, &reply_text, 0, 0, &pto->tag_value) < 0)
					LM_ERR("Failed to send 408 reply\n");
			}
		}

		tmb.unref_cell(dlg->uas_tran);
	}

	if (dlg->update_tran)
		b2b_end_pending_tran(dlg->update_tran);

	if(dlg->ack_sdp.s)
		shm_free(dlg->ack_sdp.s);

	if (dlg->free_param)
		dlg->free_param(dlg->param);

	shm_free(dlg);
}

void b2b_entity_delete(enum b2b_entity_type et, str* b2b_key,
		 b2b_dlginfo_t* dlginfo, int db_del, int replicate)
{
	b2b_table table;
	unsigned int hash_index, local_index;
	b2b_dlg_t* dlg, tmp_dlg;
	bin_packet_t storage;
	int trig_ev = 0;

	if(et == B2B_SERVER)
		table = server_htable;
	else
		table = client_htable;

	/* parse the key and find the position in hash table */
	if(b2b_parse_key(b2b_key, b2b_et_hsize(et), &hash_index, &local_index) < 0)
	{
		LM_ERR("Wrong format for b2b key\n");
		return;
	}

	B2BE_LOCK_GET(table, hash_index);
	if(dlginfo)
		dlg = b2b_search_htable_dlg(table, hash_index, local_index,
		&dlginfo->totag, &dlginfo->fromtag, &dlginfo->callid);
	else
		dlg = b2b_search_htable(table, hash_index, local_index);

	if(dlg== NULL)
	{
		LM_ERR("No dialog found\n");
		B2BE_LOCK_RELEASE(table, hash_index);
		return;
	}
	if (dlg->deleted) {
		B2BE_LOCK_RELEASE(table, hash_index);
		return;
	}
	LM_DBG("Deleted dlg [%p]->[%.*s] with dlginfo [%p]\n",
			dlg, b2b_key->len, b2b_key->s, dlginfo);

	if (B2BE_SERIALIZE_STORAGE() && replicate) {
		trig_ev = 1;
		if (b2b_run_cb(dlg, hash_index, et, B2BCB_TRIGGER_EVENT,
			B2B_EVENT_DELETE, &storage, serialize_backend) != 0) {
			lock_release(&table[hash_index].lock);
			return;
		}
	}

	if(db_del)
		b2b_entity_db_delete(et, dlg);

	if (trig_ev && b2be_cluster) {
		memset(&tmp_dlg, 0, sizeof tmp_dlg);
		tmp_dlg.state = B2B_TERMINATED;
		if (pkg_str_dup(&tmp_dlg.callid, &dlg->callid) < 0) {
			LM_ERR("oom!\n");
			B2BE_LOCK_RELEASE(table, hash_index);
			return;
		}
		if (pkg_str_dup(&tmp_dlg.tag[0], &dlg->tag[0]) < 0) {
			LM_ERR("oom!\n");
			pkg_free(tmp_dlg.callid.s);
			B2BE_LOCK_RELEASE(table, hash_index);
			return;
		}
		if (pkg_str_dup(&tmp_dlg.tag[1], &dlg->tag[1]) < 0) {
			LM_ERR("oom!\n");
			pkg_free(tmp_dlg.callid.s);
			pkg_free(tmp_dlg.tag[0].s);
			B2BE_LOCK_RELEASE(table, hash_index);
			return;
		}
	}

	b2b_delete_record(dlg, table, hash_index);
	B2BE_LOCK_RELEASE(table, hash_index);

	if (trig_ev && b2be_cluster) {
		replicate_entity_delete(&tmp_dlg, et, hash_index, &storage);
		pkg_free(tmp_dlg.callid.s);
		pkg_free(tmp_dlg.tag[0].s);
		pkg_free(tmp_dlg.tag[1].s);
	}

	if (trig_ev && storage.buffer.s)
		bin_free_packet(&storage);
}

int b2b_entity_exists(enum b2b_entity_type et, str* b2b_key)
{
	b2b_table table;
	b2b_dlg_t* dlg;
	unsigned int hash_index, local_index;

	if(et == B2B_SERVER)
		table = server_htable;
	else
		table = client_htable;

	/* parse the key and find the position in hash table */
	if(b2b_parse_key(b2b_key, b2b_et_hsize(et), &hash_index, &local_index) < 0)
	{
		LM_ERR("Wrong format for b2b key\n");
		return 0;
	}

	B2BE_LOCK_GET(table, hash_index);
	dlg = b2b_search_htable(table, hash_index, local_index);
	B2BE_LOCK_RELEASE(table, hash_index);

	return dlg?1:0;
}

void shm_free_param(void* param)
{
	shm_free(param);
}

dlg_t* b2b_client_dlg(b2b_dlg_t* dlg, unsigned int maxfwd)
{
	return b2b_client_build_dlg(dlg, dlg->legs, maxfwd);
}

void free_tm_dlg(dlg_t* td)
{
	if(!td)
		return;
	if(td->route_set)
		free_rr(&td->route_set);
	pkg_free(td);
}

static int b2b_send_indlg_req(b2b_dlg_t* dlg, enum b2b_entity_type et,
	str* b2b_key, str* method, str* ehdr, unsigned int maxfwd, str* body,
	unsigned int no_cb, dlg_leg_t* leg, unsigned int hash_index)
{
	str* b2b_key_shm = NULL;
	dlg_t* td = NULL;
	transaction_cb* tm_cback;
	int method_value = dlg->last_method;
	int result;
	b2b_table table;

	if (!no_cb) {
		b2b_key_shm= b2b_key_copy_shm(b2b_key);
		if(b2b_key_shm== NULL)
		{
			LM_ERR("no more shared memory\n");
			return -1;
		}
	}

	if(et == B2B_SERVER)
	{
		table = server_htable;
		tm_cback = b2b_server_tm_cback;
	}
	else
	{
		table = client_htable;
		if (!leg)
			leg = dlg->legs;
		tm_cback = b2b_client_tm_cback;
	}
	/* build structure with dialog information */
	if(et == B2B_SERVER)
		td = b2b_server_build_dlg(dlg, maxfwd);
	else
		td = b2b_client_build_dlg(dlg, leg, maxfwd);
	if(td == NULL)
	{
		LM_ERR("Failed to build tm dialog structure, was asked to send [%.*s]"
				" request\n", method->len, method->s);
		if (b2b_key_shm)
			shm_free(b2b_key_shm);
		return -1;
	}

	if(method_value == METHOD_ACK)
	{
		td->loc_seq.value = dlg->last_invite_cseq;
		if(et == B2B_SERVER)
			dlg->cseq[CALLEE_LEG]--;
		else
			dlg->cseq[CALLER_LEG]--;

		if(dlg->ack_sdp.s)
		{
			shm_free(dlg->ack_sdp.s);
			dlg->ack_sdp.s=NULL;
			dlg->ack_sdp.len=0;
		}
		if(body && body->s)
		{
			dlg->ack_sdp.s = (char*)shm_malloc(body->len);
			if(dlg->ack_sdp.s == NULL)
			{
				LM_ERR("No more memory\n");
				goto error;
			}
			memcpy(dlg->ack_sdp.s, body->s, body->len);
			dlg->ack_sdp.len = body->len;
		}
	}
	else
	if(method_value == METHOD_INVITE)
	{
		dlg->last_invite_cseq = td->loc_seq.value +1;
		if(dlg->uac_tran)
			tmb.unref_cell(dlg->uac_tran);
		tmb.setlocalTholder(&dlg->uac_tran);
	}

	/* start tracing for this transaction */
	if (dlg->tracer)
		b2b_arm_uac_tracing( td, dlg->tracer);

	/* local_route may enter b2b_logic and take its lock.  Drop the entity
	 * bucket first, while pinning the dialog until it is reacquired. */
	dlg->ref++;
	B2BE_LOCK_RELEASE(table, hash_index);

	if (no_cb)
	{
		result= run_tm_api(&tmb, t_request_within, method,            /* method*/
			ehdr,               /* extra headers*/
			body,               /* body*/
			td,                 /* dialog structure*/
			NULL,               /* callback function*/
			NULL,               /* callback parameter*/
			NULL);
	}
	else
	{
		td->avps = clone_avp_list( *get_avp_list() );
		td->T_flags = T_NO_AUTOACK_FLAG|T_PASS_PROVISIONAL_FLAG;
		result= run_tm_api(&tmb, t_request_within, method,            /* method*/
			ehdr,               /* extra headers*/
			body,               /* body*/
			td,                 /* dialog structure*/
			tm_cback,           /* callback function*/
			b2b_key_shm,        /* callback parameter*/
			shm_free_param);
	}
	tmb.setlocalTholder(0);
	B2BE_LOCK_GET(table, hash_index);
	if (dlg->deleted) {
		if (current_dlg == dlg)
			current_dlg = NULL;
		b2b_dlg_unref(dlg, table, hash_index);
		free_tm_dlg(td);
		if (result < 0 && b2b_key_shm)
			shm_free(b2b_key_shm);
		return B2BE_DLG_DELETED;
	}
	b2b_dlg_unref(dlg, table, hash_index);

	if(result < 0)
	{
		LM_ERR("failed to send request [%.*s] for dlg=[%p] uac_tran=[%p]\n",
			method->len, method->s, dlg, dlg->uac_tran);
		goto error;
	}
	free_tm_dlg(td);

	return 0;
error:
	if(td)
		free_tm_dlg(td);
	if(b2b_key_shm)
		shm_free(b2b_key_shm);
	return -1;
}

static int build_extra_headers_from_msg(str buf, str *extra_hdr, str *new_hdrs, str *body);

#define RETURN_GOTO_DONE     -2
#define RETURN_GOTO_DELETED  -3
#define RETURN_GOTO_ERROR    -1
#define RETURN_CONTINUE       0
#define RETURN_GOTO_B2B_ROUTE 1

int b2b_send_indlg_auth_req(int statuscode, struct authenticate_body *auth,
							struct sip_msg * msg, struct cell *t,
							b2b_dlg_t *dlg, enum b2b_entity_type etype, str* b2b_key,
							unsigned int hash_index)
{
	struct uac_credential* crd;
	static struct authenticate_nc_cnonce auth_nc_cnonce;
	struct digest_auth_response response;
	str extra_headers = {NULL, 0};
	str body = {NULL, 0};
	str *new_hdr;
	str msg_body;
	int ret;

	crd = uac_auth_api._lookup_realm( &auth->realm );
	if(crd)
	{
		if ((auth->flags & QOP_AUTH_INT) && get_body(msg, &msg_body) < 0) {
			LM_ERR("Failed to get message body\n");
			return RETURN_GOTO_DONE;
		}
		memset(&auth_nc_cnonce, 0,
				sizeof(struct authenticate_nc_cnonce));
		if (uac_auth_api._do_uac_auth(&msg_body, &t->method,
				&TM_BRANCH(t,0).uri, crd, auth, &auth_nc_cnonce,
				&response) != 0)
		{
			LM_ERR("failed in do_uac_auth()\n");
			dlg->state = B2B_TERMINATED;
			return RETURN_GOTO_ERROR;
		}
		new_hdr = uac_auth_api._build_authorization_hdr(statuscode,
				&TM_BRANCH(t,0).uri, crd, auth,
				&auth_nc_cnonce, &response);
		if (!new_hdr)
		{
			LM_ERR("failed to build auth hdr\n");
			dlg->state = B2B_TERMINATED;
			return RETURN_GOTO_ERROR;
		}
		LM_DBG("auth is [%.*s]\n", new_hdr->len, new_hdr->s);
		if (build_extra_headers_from_msg(TM_BRANCH(t,0).request.buffer,
			new_hdr, &extra_headers, &body) < 0 ) {
			LM_ERR("failed to build extra msgs after auth\n");
			dlg->state = B2B_TERMINATED;
			return RETURN_GOTO_ERROR;
		}
		LM_DBG("extra is [%.*s]\n",
			extra_headers.len, extra_headers.s);
		pkg_free(new_hdr->s);
		new_hdr->s = NULL; new_hdr->len = 0;

		ret = b2b_send_indlg_req(dlg, etype, b2b_key, &t->method,
				&extra_headers, 0, &body, 0, NULL,
				hash_index);
		if (ret == B2BE_DLG_DELETED) {
			pkg_free(extra_headers.s);
			return RETURN_GOTO_DELETED;
		}
		pkg_free(extra_headers.s);
		if (ret < 0)
			return RETURN_GOTO_ERROR;

		return RETURN_GOTO_B2B_ROUTE;
	}
	else
		dlg->state = B2B_TERMINATED;

	return RETURN_CONTINUE;
}

int _b2b_send_request(b2b_dlg_t* dlg, b2b_req_data_t* req_data)
{
	enum b2b_entity_type et = req_data->et;
	str* b2b_key = req_data->b2b_key;
	str* method = req_data->method;
	b2b_dlginfo_t* dlginfo = req_data->dlginfo;

	unsigned int hash_index, local_index;
	str ehdr = {NULL, 0};
	b2b_table table;
	str totag={NULL,0}, fromtag={NULL, 0};
	unsigned int method_value;
	int ret;
	bin_packet_t storage;
	int b2b_ev = -1;
	dlg_leg_t* leg = NULL;
	b2b_state_t send_state;
	struct early_pending cpend = {{NULL, 0}, {NULL, 0}, NULL};

	if(et == B2B_SERVER)
	{
		table = server_htable;
	}
	else
	{
		table = client_htable;
	}

	if(dlginfo)
	{
		totag = dlginfo->totag;
		fromtag = dlginfo->fromtag;
	}

	/* parse the key and find the position in hash table */
	if(b2b_parse_key(b2b_key, b2b_et_hsize(et), &hash_index, &local_index) < 0)
	{
		LM_ERR("Wrong format for b2b key [%.*s]\n", b2b_key->len, b2b_key->s);
		return -1;
	}

	if (!dlg) {
		B2BE_LOCK_GET(table, hash_index);
		if(dlginfo == NULL)
		{
			dlg = b2b_search_htable(table, hash_index, local_index);
		}
		else
		{
			dlg = b2b_search_htable_dlg(table, hash_index, local_index,
					&totag, &fromtag, &dlginfo->callid);
		}
		if(dlg== NULL)
		{
			LM_ERR("No dialog found for b2b key [%.*s] and dlginfo=[%p]\n",
				b2b_key->len, b2b_key->s, dlginfo);
			goto error;
		}
	}
	parse_method(method->s, method->s+method->len, &method_value);
	if (req_data->leg_idx > 0) {
		for (leg = dlg->legs; leg; leg = leg->next)
			if (leg->id == req_data->leg_idx - 1)
				break;
		if (!leg) {
			LM_ERR("No leg found for index [%d] in dlg[%p]->[%.*s]\n",
				req_data->leg_idx, dlg, b2b_key->len, b2b_key->s);
			goto error;
		}
	} else if (et == B2B_CLIENT) {
		leg = dlg->legs;
	}

	if(dlg->state == B2B_TERMINATED)
	{
		B2BE_LOCK_RELEASE(table, hash_index);
		if(method_value==METHOD_BYE || method_value==METHOD_CANCEL) {
			LM_DBG("Can not send request [%.*s] for entity type [%d] "
				"for dlg[%p]->[%.*s] in terminated state\n",
				method->len, method->s, et,
				dlg, b2b_key->len, b2b_key->s);
			return 0;
		} else {
			LM_ERR("Can not send request [%.*s] for entity type [%d] "
				"for dlg[%p]->[%.*s] in terminated state\n",
				method->len, method->s, et,
				dlg, b2b_key->len, b2b_key->s);
			return -1;
		}
	}

	if(b2breq_complete_ehdr(req_data->extra_headers, req_data->client_headers,
			&ehdr, req_data->body,
			((et==B2B_SERVER)?&dlg->contact[CALLEE_LEG]:&dlg->contact[CALLER_LEG]),
			req_data->contact_hdr_params)< 0)
	{
		LM_ERR("Failed to complete extra headers\n");
		goto error;
	}

	if (method_value == METHOD_PRACK && leg && leg->prack_headers.s) {
		if (ehdr.len + leg->prack_headers.len > BUF_LEN) {
			LM_ERR("Buffer too small, can not add PRACK headers\n");
			goto error;
		}
		memmove(ehdr.s + leg->prack_headers.len, ehdr.s, ehdr.len);
		memcpy(ehdr.s, leg->prack_headers.s, leg->prack_headers.len);
		ehdr.len += leg->prack_headers.len;
		LM_DBG("PRACK ehdr %d[%.*s]\n", ehdr.len, ehdr.len, ehdr.s);
	}

	if(dlg->state < B2B_CONFIRMED)
	{
		if(method_value == METHOD_BYE && et==B2B_CLIENT) /* send CANCEL*/
		{
			method_value = METHOD_CANCEL;
		}
		else
		if(method_value!=METHOD_UPDATE && method_value!=METHOD_PRACK &&
			method_value!=METHOD_CANCEL && (method_value!=METHOD_INVITE /**/))
		{
			LM_ERR("State [%d] not established, can not send request %.*s, [%.*s]\n",
				dlg->state, method->len, method->s, b2b_key->len, b2b_key->s);
			B2BE_LOCK_RELEASE(table, hash_index);
			return -1;
		}
	}
	else
	if(dlg->state==B2B_CONFIRMED && method_value!=METHOD_ACK &&
			dlg->last_method == METHOD_INVITE)
	{
		send_state = dlg->state;
		/* send it ACK so that you can send the new request */
		dlg->last_method = METHOD_ACK;
		ret = b2b_send_indlg_req(dlg, et, b2b_key, &ack, &ehdr, 0,
			req_data->body, req_data->no_cb, leg, hash_index);
		if (ret == B2BE_DLG_DELETED)
			goto deleted;
		if (ret < 0)
			goto error;
		if (dlg->state == send_state)
			dlg->state= B2B_ESTABLISHED;
	}

	dlg->last_method = method_value;
	LM_DBG("Send request [%.*s] for entity type [%d] for dlg[%p]->[%.*s]\n",
			method->len, method->s, et,
			dlg, b2b_key->len, b2b_key->s);
	UPDATE_DBFLAG(dlg);
	send_state = dlg->state;

	/* send request */
	if(method_value == METHOD_CANCEL)
	{
		if(dlg->state != B2B_CONFIRMED)
		{
			if(dlg->uac_tran)
			{
				struct cell *inv_t;
				LM_DBG("send cancel request\n");
				if (tmb.t_lookup_ident( &inv_t, dlg->uac_tran->hash_index,
				dlg->uac_tran->label) != 1) {
					LM_ERR("Invite trasaction not found\n");
					goto error;
				}
				// FIXME - tracing: how do we get to the cancel transaction?
				ret = run_tm_api(&tmb, t_cancel_trans,  inv_t, &ehdr);
				tmb.unref_cell(inv_t);
				if (dlg->state > B2B_CONFIRMED)
					method_value = METHOD_INVITE;
			}
			else if (et == B2B_CLIENT && dlg->early_replica)
			{
				/* an early entity replicated from the node that sent the
				 * INVITE: there is no transaction here, send its CANCEL
				 * as it was built there, once the lock is released */
				LM_DBG("send the replicated cancel request\n");
				if (b2b_early_prepare_cancel(dlg, &cpend) < 0)
					goto error;
				b2b_early_remember(dlg);
				ret = 0;
			}
			else
			{
				LM_ERR("No transaction saved. Cannot send CANCEL\n");
				goto error;
			}
		}
		else
		{
			dlg->last_method = METHOD_ACK;
			ret = b2b_send_indlg_req(dlg, et, b2b_key, &ack, &ehdr, 0, 0,
				req_data->no_cb, leg, hash_index);
			if (ret == B2BE_DLG_DELETED)
				goto deleted;
			if (ret < 0)
				goto error;
			dlg->last_method = METHOD_BYE;
			ret = b2b_send_indlg_req(dlg, et, b2b_key, &bye, &ehdr, 0, req_data->body,
				req_data->no_cb, leg, hash_index);
			method_value = METHOD_BYE;
		}
	}
	else
	{
		ret = b2b_send_indlg_req(dlg, et, b2b_key, method, &ehdr,
			req_data->maxfwd, req_data->body, req_data->no_cb, leg, hash_index);
	}
	if (ret == B2BE_DLG_DELETED)
		goto deleted;

	if(ret < 0)
	{
		LM_ERR("Failed to send request\n");
		goto error;
	}
	if (dlg->state == send_state)
		set_dlg_state(dlg, method_value);

	if (B2BE_SERIALIZE_STORAGE()) {
		if (dlg->state == B2B_ESTABLISHED) {
			if (b2be_db_mode != NO_DB || dlg->replicated) {
				b2b_ev = B2B_EVENT_ACK;
				if (b2b_run_cb(dlg, hash_index, et, B2BCB_TRIGGER_EVENT,
					b2b_ev, &storage, serialize_backend) != 0)
					goto error;
			}
		} else if (dlg->state == B2B_TERMINATED) {
			b2b_ev = B2B_EVENT_DELETE;
			if (b2b_run_cb(dlg, hash_index, et, B2BCB_TRIGGER_EVENT, b2b_ev,
				&storage, serialize_backend) != 0)
				goto error;
		}
	}

	if(b2be_db_mode==WRITE_THROUGH && current_dlg!=dlg && dlg->state>B2B_CONFIRMED) {
		if(b2be_db_update(dlg, et) < 0)
			LM_ERR("Failed to update in database\n");
	}

	B2BE_LOCK_RELEASE(table, hash_index);

	if (b2be_cluster) {
		if (b2b_ev == B2B_EVENT_ACK && dlg->replicated)
			replicate_entity_update(dlg, et, hash_index, NULL, B2B_EVENT_ACK,
				&storage)	;
		else if (b2b_ev == B2B_EVENT_DELETE)
			replicate_entity_delete(dlg, et, hash_index, &storage);
	}

	if (b2b_ev != -1 && storage.buffer.s)
		bin_free_packet(&storage);

	if (cpend.buf.s && b2b_early_send_pending(&cpend) < 0) {
		LM_ERR("Failed to send the replicated cancel request\n");
		return -1;
	}

	return 0;
error:
	b2b_early_drop_pending(&cpend);
	B2BE_LOCK_RELEASE(table, hash_index);
	return -1;
deleted:
	/* The helper returned with the bucket locked, but consumed the final
	 * dialog reference. */
	b2b_early_drop_pending(&cpend);
	B2BE_LOCK_RELEASE(table, hash_index);
	return -1;
}

/*
 *	Function to send a request inside a b2b dialog
 *	et      : entity type - it can be B2B_SEVER or B2B_CLIENT
 *	b2b_key : the key to identify the dialog
 *	method  : the method for the request
 *	extra_headers  : the extra headers to be included in the request(optional)
 *	body    : the body to be included in the request(optional)
 *	dlginfo : extra params for matching the dialog
 *	no_cb   : no callback required
 * */
int b2b_send_request(b2b_req_data_t* req_data)
{
	return _b2b_send_request(NULL, req_data);
}

dlg_leg_t* b2b_find_leg(b2b_dlg_t* dlg, str to_tag)
{
	dlg_leg_t* leg = dlg->legs;

	while(leg)
	{
		/* compare the tag */
		if(to_tag.len == leg->tag.len &&
				strncmp(to_tag.s, leg->tag.s, to_tag.len)==0)
		{
			LM_DBG("Found existing leg  - Nothing to update\n");
			return leg;
		}
		leg = leg->next;
	}
	return 0;
}

dlg_leg_t* b2b_new_leg(struct sip_msg* msg, str* to_tag, int mem_type)
{
	str contact = {NULL, 0};
	str route_set= {NULL, 0};
	dlg_leg_t* new_leg;
	contact_body_t* b;
	int size;

	if( msg->contact!=NULL && msg->contact->body.s!=NULL)
	{
		if(parse_contact(msg->contact) <0 )
		{
			LM_ERR("failed to parse contact header\n");
			goto error;
		}
		b= (contact_body_t* )msg->contact->parsed;
		if(b == NULL || b->star || b->contacts == NULL)
		{
			LM_ERR("no usable contact in the message\n");
			goto error;
		}
		contact = b->contacts->uri;
	}

	if(msg->record_route!=NULL && msg->record_route->body.s!= NULL)
	{
		if( print_rr_body(msg->record_route, &route_set, 1, 0, NULL)!= 0)
		{
			LM_ERR("failed to process record route\n");
			goto error;
		}
	}
	size = sizeof(dlg_leg_t) + route_set.len + to_tag->len + contact.len;

	if(mem_type == SHM_MEM_TYPE)
		new_leg = (dlg_leg_t*)shm_malloc(size);
	else
		new_leg = (dlg_leg_t*)pkg_malloc(size);

	if(new_leg == NULL)
	{
		LM_ERR("No more shared memory\n");
		if(route_set.s)
			pkg_free(route_set.s);
		goto error;
	}
	memset(new_leg, 0, size);
	size = sizeof(dlg_leg_t);

	if(contact.s && contact.len)
	{
		new_leg->contact.s = (char*)new_leg + size;
		memcpy(new_leg->contact.s, contact.s, contact.len);
		new_leg->contact.len = contact.len;
		size+= contact.len;
	}

	if(route_set.s)
	{
		new_leg->route_set.s = (char*)new_leg + size;
		memcpy(new_leg->route_set.s, route_set.s, route_set.len);
		new_leg->route_set.len = route_set.len;
		size+= route_set.len;
		pkg_free(route_set.s);
	}

	new_leg->tag.s = (char*)new_leg + size;
	memcpy(new_leg->tag.s, to_tag->s, to_tag->len);
	new_leg->tag.len = to_tag->len;
	size += to_tag->len;

	if( msg->cseq==NULL || msg->cseq->body.s==NULL)
	{
		LM_ERR("failed to parse cseq header\n");
		goto error;
	}
	if (str2int( &(get_cseq(msg)->number), &new_leg->cseq)!=0 )
	{
		LM_ERR("failed to parse cseq number - not an integer\n");
		goto error;
	}

	return new_leg;

error:
	return 0;
}

dlg_leg_t* b2b_dup_leg(dlg_leg_t* leg, int mem_type)
{
	int size;
	dlg_leg_t* new_leg;

	size = sizeof(dlg_leg_t) + leg->route_set.len + leg->tag.len + leg->contact.len;

	if(mem_type == SHM_MEM_TYPE)
		new_leg = (dlg_leg_t*)shm_malloc(size);
	else
		new_leg = (dlg_leg_t*)pkg_malloc(size);

	if(new_leg == NULL)
	{
		LM_ERR("No more shared memory\n");
		goto error;
	}
	memset(new_leg, 0, size);
	size = sizeof(dlg_leg_t);

	if(leg->contact.s && leg->contact.len)
	{
		new_leg->contact.s = (char*)new_leg + size;
		memcpy(new_leg->contact.s, leg->contact.s, leg->contact.len);
		new_leg->contact.len = leg->contact.len;
		size+= leg->contact.len;
	}

	if(leg->route_set.s)
	{
		new_leg->route_set.s = (char*)new_leg + size;
		memcpy(new_leg->route_set.s, leg->route_set.s, leg->route_set.len);
		new_leg->route_set.len = leg->route_set.len;
		size+= leg->route_set.len;
	}

	new_leg->tag.s = (char*)new_leg + size;
	memcpy(new_leg->tag.s, leg->tag.s, leg->tag.len);
	new_leg->tag.len = leg->tag.len;
	size += leg->tag.len;

	new_leg->cseq = leg->cseq;
	new_leg->id = leg->id;

	return new_leg;

error:
	return 0;
}

dlg_leg_t* b2b_add_leg(b2b_dlg_t* dlg, struct sip_msg* msg, str* to_tag)
{
	dlg_leg_t* new_leg;

	new_leg = b2b_new_leg(msg, to_tag, SHM_MEM_TYPE);
	if(new_leg == NULL)
	{
		LM_ERR("Failed to create new leg\n");
		return 0;
	}
	if(dlg->legs != NULL)
	{
		new_leg->next = dlg->legs;
		new_leg->id = dlg->legs->id + 1;
	}
	dlg->legs = new_leg;
	return new_leg;
}

static int b2b_send_req(b2b_dlg_t* dlg, enum b2b_entity_type etype,
		dlg_leg_t* leg, str* method, str* extra_headers, str* body,
		unsigned int hash_index)
{
	dlg_t* td;
	int result;
	b2b_table table = etype == B2B_SERVER ? server_htable : client_htable;

	if(!dlg->callid.s || !dlg->callid.len)
		return -1;

	LM_DBG("start type=%d\n", etype);
	if(etype== B2B_SERVER)
		td = b2b_server_build_dlg(dlg, 0);
	else
		td = b2b_client_build_dlg(dlg, leg, 0);

	if(td == NULL)
	{
		LM_ERR("Failed to create dialog info structure\n");
		return -1;
	}
	if(method->len == ACK_LEN && strncmp(method->s, ACK, ACK_LEN)==0)
	{
		td->loc_seq.value = dlg->last_invite_cseq;
		if(etype == B2B_SERVER)
			dlg->cseq[CALLEE_LEG]--;
		else
			dlg->cseq[CALLER_LEG]--;
	}

	/* start tracing for this transaction */
	if (dlg->tracer)
		b2b_arm_uac_tracing( td, dlg->tracer);

	/* t_request_within() synchronously executes local_route. */
	dlg->ref++;
	B2BE_LOCK_RELEASE(table, hash_index);
	result= run_tm_api(&tmb, t_request_within, method,            /* method*/
		extra_headers,      /* extra headers*/
		body,               /* body*/
		td,                 /* dialog structure*/
		NULL,               /* callback function*/
		NULL,               /* callback parameter*/
		NULL);
	B2BE_LOCK_GET(table, hash_index);
	if (dlg->deleted) {
		if (current_dlg == dlg)
			current_dlg = NULL;
		b2b_dlg_unref(dlg, table, hash_index);
		free_tm_dlg(td);
		return B2BE_DLG_DELETED;
	}
	b2b_dlg_unref(dlg, table, hash_index);
	free_tm_dlg(td);
	return result;
}

/* the reply b2b_handle_orphan_reply() last sent an ACK for in this process:
 * while the INVITE transaction still exists, tm passes the same reply to
 * b2b_tm_cback(), which must not send a second ACK */
static unsigned int b2b_orphan_acked_id;

/* Replies to INVITEs sent by a client entity reach b2b_entities through the
 * tm transaction of the INVITE. A node that took over from the one that sent
 * it has none. This is called from the onreply route for such a reply.
 *
 * A reply carries nothing that proves this cluster sent the INVITE, so it
 * only acts for what this node already holds state about:
 *  - an early entity replicated from the other node (it has no transaction
 *    here), matched by its full key and From tag: the reply is processed as
 *    if tm had matched it, a final non-2xx is ACKed first;
 *  - a final non-2xx answering a CANCEL this node sent for such an entity,
 *    matched by Call-ID and From tag: it is ACKed.
 * Anything else, in particular a reply for an INVITE no entity here knows
 * of, is left alone: answering it would let anyone make this node send
 * requests to destinations of their choice.
 * Returns 1 when the reply was consumed (the script should drop it), -1 when
 * it is not for b2b_entities. */
int b2b_handle_orphan_reply(struct sip_msg *msg)
{
	struct tmcb_params ps;
	struct early_pending pend;
	unsigned int hash_index, local_index, cseq_no;
	struct to_body *pfrom, *pto;
	b2b_dlg_t *dlg;
	void *param;
	str key;
	int code, have_ack = 0;
	static str sdp_ct = str_init("Content-Type: application/sdp\r\n");

	/* only entities replicated from another node lack a transaction */
	if (!b2be_cluster || msg->first_line.type != SIP_REPLY)
		return -1;
	if (parse_headers(msg, HDR_EOH_F, 0) < 0 || !msg->cseq || !msg->callid ||
		!msg->to || !msg->from || parse_from_header(msg) < 0)
		return -1;
	if (get_cseq(msg)->method_id != METHOD_INVITE)
		return -1;
	pfrom = get_from(msg);
	if (!pfrom->tag_value.len)
		return -1;

	key = msg->callid->body;
	trim(&key);
	if (b2b_parse_key(&key, client_hsize, &hash_index, &local_index) < 0)
		return -1;

	code = msg->first_line.u.reply.statuscode;

	B2BE_LOCK_GET(client_htable, hash_index);
	/* the key only gives the indexes: the Call-ID and the From tag must
	 * be the entity's own, and other entities may share the indexes */
	dlg = NULL;
	while ((dlg = b2b_search_htable_next(dlg, client_htable, hash_index,
			local_index)))
		if (str_match(&dlg->callid, &key) &&
				str_match(&dlg->tag[CALLER_LEG], &pfrom->tag_value))
			break;
	if (!dlg) {
		B2BE_LOCK_RELEASE(client_htable, hash_index);
		if (code >= 300)
			return b2b_early_ack_remembered(msg) == 0 ? 1 : -1;
		return -1;
	}
	if (dlg->uac_tran) {
		/* tm owns this one */
		B2BE_LOCK_RELEASE(client_htable, hash_index);
		return -1;
	}
	if (code >= 200 && code < 300 && dlg->state >= B2B_CONFIRMED &&
		dlg->state != B2B_TERMINATED) {
		/* a retransmission of the 2xx the dialog was confirmed with: the
		 * callee sends it again when it did not get the ACK, so send the
		 * ACK again, if it was sent for this very INVITE */
		pto = get_to(msg);
		if (dlg->state == B2B_ESTABLISHED && dlg->legs && pto &&
			str_match(&dlg->legs->tag, &pto->tag_value) &&
			str2int(&get_cseq(msg)->number, &cseq_no) == 0 &&
			cseq_no == dlg->last_invite_cseq) {
			b2b_orphan_acked_id = msg->id;
			if (b2b_send_req(dlg, B2B_CLIENT, dlg->legs, &ack,
				dlg->ack_sdp.s ? &sdp_ct : NULL,
				dlg->ack_sdp.s ? &dlg->ack_sdp : NULL, hash_index) < 0)
				LM_ERR("Failed to send the ACK of a retransmitted 2xx\n");
		}
		B2BE_LOCK_RELEASE(client_htable, hash_index);
		return 1;
	}
	/* a replica is ours while it rings, and after this node cancelled it:
	 * the 487 still needs its ACK and a 2xx that crossed the CANCEL its
	 * ACK and BYE */
	if (!dlg->early_replica ||
		(dlg->state >= B2B_CONFIRMED && dlg->state != B2B_TERMINATED)) {
		/* not a replicated early entity: not ours to process */
		B2BE_LOCK_RELEASE(client_htable, hash_index);
		return -1;
	}
	/* the ACK is sent once the lock is released */
	if (code >= 300)
		have_ack = b2b_early_prepare_ack(dlg, msg, &pend) == 0;
	B2BE_LOCK_RELEASE(client_htable, hash_index);
	if (have_ack)
		b2b_early_send_pending(&pend);

	memset(&ps, 0, sizeof ps);
	param = &key;
	ps.rpl = msg;
	ps.code = code;
	ps.param = &param;
	b2b_tm_cback(NULL, client_htable, &ps);
	return 1;
}

static struct sip_msg dummy_msg;
static struct hdr_field callid_hdr, from_hdr, to_hdr;

static int build_extra_headers_from_msg(str buf, str *extra_hdr,
													str *new_hdrs, str *body)
{
	struct sip_msg req;
	struct hdr_field *hdr;
	int len;
	char *p;

	memset( &req, 0, sizeof(req) );
	req.buf = buf.s;
	req.len = buf.len;
	if (parse_msg(buf.s, buf.len, &req)!=0) {
		LM_CRIT("BUG - buffer parsing failed!\n");
		return -1;
	}
	/* parse all headers */
	if (parse_headers(&req, HDR_EOH_F, 0 )<0) {
		LM_ERR("parse_headers failed\n");
		goto error;
	}

	/* first calculate the total len */
	len = extra_hdr->len;
	for( hdr=req.headers; hdr ; hdr=hdr->next ) {
		/* skip all headers that are by default added by build_uac_req()
		 * We want to propagete only custom headers !!! */
		switch(hdr->type){
		case HDR_VIA_T:
		case HDR_TO_T:
		case HDR_FROM_T:
		case HDR_ROUTE_T:
		case HDR_CSEQ_T:
		case HDR_CALLID_T:
		case HDR_MAXFORWARDS_T:
		case HDR_CONTENTLENGTH_T:
		case HDR_USERAGENT_T:
			break;
		default:
			/* count the header (includes the CRLF) */
			len += hdr->len;
		}
	}

	/* allocate */
	new_hdrs->len = len;
	new_hdrs->s = pkg_malloc( len );
	if (new_hdrs->s==NULL) {
		LM_ERR("failed to allocate pkg mem (needed %d)\n",len);
		goto error;
	}

	/* copy headers */
	for( p=new_hdrs->s,hdr=req.headers; hdr ; hdr=hdr->next ) {
		switch(hdr->type){
		case HDR_VIA_T:
		case HDR_TO_T:
		case HDR_FROM_T:
		case HDR_ROUTE_T:
		case HDR_CSEQ_T:
		case HDR_CALLID_T:
		case HDR_MAXFORWARDS_T:
		case HDR_CONTENTLENGTH_T:
		case HDR_USERAGENT_T:
			break;
		default:
			/* copy the header (includes the CRLF) */
			memcpy( p, hdr->name.s , hdr->len);
			p += hdr->len;
		}
	}
	/* and extra */
	memcpy( p, extra_hdr->s, extra_hdr->len);

	if (get_body( &req, body)<0) {
		LM_ERR("failed to extract body\n");
		pkg_free( new_hdrs->s );
		goto error;
	}

	free_sip_msg(&req);

	return 0;
error:
	free_sip_msg(&req);
	new_hdrs->s = body->s = NULL;
	new_hdrs->len = body->len = 0;
	return -1;
}


void b2b_tm_cback(struct cell *t, b2b_table htable, struct tmcb_params *ps)
{
	struct sip_msg * msg;
	str* b2b_key;
	unsigned int hash_index, local_index;
	b2b_notify_t b2b_cback;
	void *b2b_param;
	b2b_dlg_t *dlg, *previous_dlg;
	b2b_dlg_t *aux_dlg,*new_dlg;
	str logic_key= {NULL, 0};
	int statuscode = 0;
	dlg_leg_t* leg;
	struct to_body* pto;
	str to_tag, callid, from_tag;
	struct hdr_field* hdr;
	unsigned int method_id = 0;
	struct cseq_body cb;
	struct hdr_field cseq;
	enum b2b_entity_type etype=(htable==server_htable?B2B_SERVER:B2B_CLIENT);
	int dlg_based_search = 0;
	struct to_body to_hdr_parsed, from_hdr_parsed;
	int dlg_state = 0, prev_state = B2B_UNDEFINED;
	struct authenticate_body *auth = NULL;
	char dummy_fl_buf[7/*SIP/2.0*/ + 1 + 3/*statuscode*/ + 1 + 7/*Timeout*/];
	static str sdp_ct = str_init("Content-Type: application/sdp\r\n");
	int old_route_type;
	bin_packet_t storage, repl_packet;
	int b2b_ev = -1;
	int lock_taken = 0;
	struct b2b_context *ctx;
	int b2b_cb_flags = 0;
	int early_repl = 0, repl_pkt = 0;
	unsigned int reqmask;
	unsigned int ua_flags = 0;
	int ua_ev_type = -1;
	int ua_auto_ack = 0;
	int ret;

	to_hdr_parsed.param_lst = from_hdr_parsed.param_lst = NULL;

	if(ps == NULL || ps->rpl == NULL)
	{
		LM_ERR("wrong ps parameter\n");
		return;
	}
	if( ps->param== NULL || *ps->param== NULL )
	{
		LM_ERR("null callback parameter\n");
		return;
	}

	statuscode = ps->code;

	LM_DBG("tm [%p] notification cb for [%d] reply\n", t, statuscode);

	if(statuscode == 100)
		return;

	profiling_proc_enter( LEVEL_SIP, "B2BE_reply_received", 0 );

	msg = ps->rpl;
	b2b_key = (str*)*ps->param;

	if(b2b_parse_key(b2b_key, b2b_table_hsize(htable),
			&hash_index, &local_index)< 0)
	{
		LM_ERR("Failed to parse b2b logic key [%.*s]\n",b2b_key->len,b2b_key->s);
		goto done;
	}

	if (!t) {
		/* a reply with no transaction, see b2b_handle_orphan_reply() */
		method_id = METHOD_INVITE;
		b2b_cb_flags |= B2B_NOTIFY_FL_NO_TRANS;
	} else if(parse_method(t->method.s, t->method.s + t->method.len, &method_id) == 0)
	{
		LM_ERR("Failed to parse method [%.*s\n]\n", t->method.len, t->method.s);
		goto done;
	}

	if(msg && msg!= FAKED_REPLY)
	{
		/* extract the method */
		if(parse_headers(msg, HDR_EOH_F, 0) < 0)
		{
			LM_ERR("Failed to parse headers\n");
			goto done;
		}

		if( msg->cseq==NULL || msg->cseq->body.s==NULL)
		{
			LM_ERR("failed to parse cseq header\n");
			goto done;
		}

		if( msg->callid==NULL || msg->callid->body.s==NULL)
		{
			LM_ERR("no callid header found\n");
			goto done;
		}
		/* examine the from header */
		if (!msg->from || !msg->from->body.s)
		{
			LM_ERR("cannot find 'from' header!\n");
			goto done;
		}
		if (msg->from->parsed == NULL)
		{
			if ( parse_from_header( msg )<0 )
			{
				LM_ERR("cannot parse From header\n");
				goto done;
			}
		}

		if (msg->to == NULL)
		{
			LM_ERR("cannot find 'to' header!\n");
			goto done;
		}
		pto = get_to(msg);
		if (pto == NULL || pto->error != PARSE_OK)
		{
			LM_ERR("'To' header COULD NOT parsed\n");
			goto done;
		}

		to_tag = pto->tag_value;
		callid = msg->callid->body;
		from_tag = ((struct to_body*)msg->from->parsed)->tag_value;
	} else if (ps->req) {
		if (!(struct to_body*)ps->req->from->parsed) {
			parse_to(ps->req->from->body.s,
					ps->req->from->body.s + ps->req->from->body.len + 1,
					&from_hdr_parsed);
			if (from_hdr_parsed.error == PARSE_ERROR) {
				from_tag.s = NULL;
				from_tag.len = 0;
			} else {
				from_tag = from_hdr_parsed.tag_value;
				free_to_params(&from_hdr_parsed);
			}
		} else {
			from_tag = ((struct to_body*)ps->req->from->parsed)->tag_value;
		}
		if (!(struct to_body*)ps->req->to->parsed) {
			parse_to(ps->req->to->body.s,
					ps->req->to->body.s + ps->req->to->body.len + 1,
					&to_hdr_parsed);
			if (to_hdr_parsed.error == PARSE_ERROR) {
				to_tag.s = NULL;
				to_tag.len = 0;
			} else {
				to_tag = to_hdr_parsed.tag_value;
				free_to_params(&to_hdr_parsed);
			}
		} else {
			to_tag = ((struct to_body*)ps->req->to->parsed)->tag_value;
		}
		callid = ps->req->callid->body;
	} else {
		to_tag.s = NULL;
		to_tag.len = 0;
		from_tag.s = NULL;
		from_tag.len = 0;
		callid.s = NULL;
		callid.len = 0;
	}

	if(callid.s)
		dlg_based_search = 1;

	B2BE_LOCK_GET(htable, hash_index);
	if(!dlg_based_search)
	{
		dlg = b2b_search_htable(htable, hash_index, local_index);
	}
	else
	{
		/* coverity[var_deref_model] */
		dlg = b2b_search_htable_dlg(htable, hash_index, local_index,
			&from_tag, (method_id==METHOD_CANCEL)?NULL:&to_tag, &callid);
	}

	if(dlg== NULL)
	{
		if(callid.s)
		{
		    /* This is a special case of paralel forking:
		     * - this is the cancelled branch of a paralel call fork
		     *   and the entity was deleted already.
		     */
		    /* FIXME: we may revisit the logic of paralel forking and
		     * properly ignore this kind of callbacks.
		     */
			if (method_id==METHOD_INVITE && statuscode==487)
				LM_DBG("No dialog found reply %d for method %.*s, [%.*s]\n",
					statuscode,
					msg==FAKED_REPLY?get_cseq(ps->req)->method.len:
						get_cseq(msg)->method.len,
					msg==FAKED_REPLY?get_cseq(ps->req)->method.s:
						get_cseq(msg)->method.s,
					callid.len, callid.s);
			else
				LM_ERR("No dialog found reply %d for method %.*s, [%.*s]\n",
					statuscode,
					msg==FAKED_REPLY?get_cseq(ps->req)->method.len:
						get_cseq(msg)->method.len,
					msg==FAKED_REPLY?get_cseq(ps->req)->method.s:
						get_cseq(msg)->method.s,
				callid.len, callid.s);
		}
		B2BE_LOCK_RELEASE(htable, hash_index);
		goto done;
	}

	ctx = b2b_get_context();
	if (!ctx) {
		LM_ERR("Failed to get b2b context\n");
		B2BE_LOCK_RELEASE(server_htable, hash_index);
		goto done;
	}
	if (dlg->logic_key.s && pkg_str_dup(&ctx->b2bl_key, &dlg->logic_key) < 0) {
		LM_ERR("Failed to copy b2b_logic key to b2b context\n");
		B2BE_LOCK_RELEASE(server_htable, hash_index);
		goto done;
	}

	previous_dlg = dlg;
	while (dlg && method_id==METHOD_INVITE && dlg->uac_tran != t) {
		LM_DBG("Got unmatching dlg [%p] dlg->uac_tran=[%p] for "
			"transaction [%p]\n", dlg, dlg->uac_tran, t);
		if(dlg_based_search)
			/* coverity[swapped_arguments] */
			/* coverity[var_deref_model] */
			dlg = b2b_search_htable_next_dlg( previous_dlg, htable, hash_index,
				local_index, &from_tag, &to_tag, &callid);
		else
			dlg = b2b_search_htable_next( previous_dlg, htable, hash_index,
				local_index);

		if (dlg) {
			previous_dlg = dlg;
		}
		else {
			dlg = previous_dlg;
			/* if the transaction is no longer saved or is not the same as
			 * the one that the reply belongs to => exit*/
			LM_DBG("I don't care anymore about this transaction for dlg [%p]"
				" last_method=%d method_id=%d t=[%p] dlg->uac_tran=[%p]\n",
					dlg, dlg->last_method, method_id, t, dlg->uac_tran);
			/* if confirmed - send ACK, unless b2b_handle_orphan_reply()
			 * just did for this reply */
			if(statuscode>=200 && statuscode<300 &&
			(dlg->state==B2B_ESTABLISHED || dlg->state==B2B_TERMINATED) &&
			!(msg != FAKED_REPLY && msg->id == b2b_orphan_acked_id))
			{
				leg = b2b_new_leg(msg, &to_tag, PKG_MEM_TYPE);
				if(leg == NULL)
				{
					LM_ERR("Failed to add dialog leg\n");
					B2BE_LOCK_RELEASE(htable, hash_index);
					goto done;
				}
				if(dlg->callid.s==0 || dlg->callid.len==0)
					dlg->callid = msg->callid->body;
				ret = b2b_send_req(dlg, etype, leg, &ack,
							(dlg->ack_sdp.s?&sdp_ct:0),
							(dlg->ack_sdp.s?&dlg->ack_sdp:0), hash_index);
				if (ret == B2BE_DLG_DELETED) {
					pkg_free(leg);
					goto error;
				}
				if(ret < 0)
				{
					LM_ERR("Failed to send ACK request\n");
				}
				pkg_free(leg);
			}

			B2BE_LOCK_RELEASE(htable, hash_index);
			goto done;
		}
	}

	prev_state = dlg->state;

	b2b_cback = dlg->b2b_cback;
	b2b_param = dlg->param;
	if(dlg->logic_key.s)
	{
		logic_key.s = (char*)pkg_malloc(dlg->logic_key.len);
		if(logic_key.s == NULL)
		{
			LM_ERR("No more private memory\n");
			B2BE_LOCK_RELEASE(htable, hash_index);
			goto done;
		}
		memcpy(logic_key.s, dlg->logic_key.s, dlg->logic_key.len);
		logic_key.len = dlg->logic_key.len;
	}

	ua_flags = dlg->ua_flags;

	LM_DBG("Received reply [%d] for dialog [%p], method [%.*s]\n",
		statuscode, dlg, t ? t->method.len : 6, t ? t->method.s : "INVITE");

	if(statuscode >= 300)
	{
		if(t && dlg->uac_tran == t )
		{
			tmb.unref_cell(dlg->uac_tran);
			dlg->uac_tran = NULL;
			LM_DBG("dlg=[%p], uac_tran=NULL\n", dlg);
		}

		if(method_id != METHOD_INVITE)
		{
			current_dlg = dlg;
			dlg_state = dlg->state;
			B2BE_LOCK_RELEASE(htable, hash_index);
			if(msg == FAKED_REPLY)
				goto dummy_reply;
			goto done1;
		}

		if(dlg->state >= B2B_CONFIRMED)
		{
			/* if reinvite */
			LM_DBG("Non final negative reply for reINVITE\n");
			current_dlg = dlg;
			dlg_state = dlg->state;
			/* answering a challenge needs the transaction of the request */
			if(uac_auth_loaded && t)
			{
				switch(statuscode)
				{
				case WWW_AUTH_CODE:
					parse_www_authenticate_header(msg,
					    DAUTH_AHFM_ANYSUP, &auth);
					break;
				case PROXY_AUTH_CODE:
					parse_proxy_authenticate_header(msg,
					    DAUTH_AHFM_ANYSUP, &auth);
					break;
				}
				ret = RETURN_CONTINUE;
				if(auth)
					ret = b2b_send_indlg_auth_req(statuscode, auth, msg, t, dlg,
						etype, b2b_key, hash_index);
				switch(ret)
				{
				case RETURN_GOTO_DONE:
					goto b2b_tm_done1;
					break;
				case RETURN_GOTO_ERROR:
					goto error;
					break;
				case RETURN_GOTO_DELETED:
					goto error;
					break;
				case RETURN_CONTINUE:
					break;
				case RETURN_GOTO_B2B_ROUTE:
					B2BE_LOCK_RELEASE(htable, hash_index);

					/* run the b2b route */
					if(ref_script_route_is_valid(reply_route_ref)) {
						if (t)
							msg->flags = TM_BRANCH(t,0).br_flags;
						swap_route_type(old_route_type, ONREPLY_ROUTE);
						run_top_route(sroutes->request[reply_route_ref->idx], msg);
						set_route_type(old_route_type);
						b2b_apply_lumps(msg);
					}
					goto b2b_route;
					break;
				default:
					LM_ERR("Unexpected return code [%d] from b2b_send_indlg_auth_req()\n", ret);
					goto error;
				}
			}
			B2BE_LOCK_RELEASE(htable, hash_index);
			if(msg == FAKED_REPLY)
				goto dummy_reply;
			goto done1;
		}
		else
		{
			b2b_delete_legs(&dlg->legs);
			if(msg && msg!= FAKED_REPLY)
			{
				if (str2int( &(get_cseq(msg)->number),
				&dlg->cseq[CALLER_LEG])!=0 )
				{
					LM_ERR("failed to parse cseq number - not an integer\n");
				}
				else
				{
					dlg->last_invite_cseq = dlg->cseq[CALLER_LEG];
				}
			}
			if(uac_auth_loaded && t && dlg->state == B2B_NEW)
			{
				switch(statuscode)
				{
				case WWW_AUTH_CODE:
					parse_www_authenticate_header(msg,
					    DAUTH_AHFM_ANYSUP, &auth);
					break;
				case PROXY_AUTH_CODE:
					parse_proxy_authenticate_header(msg,
					    DAUTH_AHFM_ANYSUP, &auth);
					break;
				}
				ret = RETURN_CONTINUE;
				if(auth)
					ret = b2b_send_indlg_auth_req(statuscode, auth, msg, t, dlg,
						etype, b2b_key, hash_index);
				switch(ret)
				{
				case RETURN_GOTO_DONE:
					goto b2b_tm_done1;
					break;
				case RETURN_GOTO_ERROR:
					goto error;
					break;
				case RETURN_GOTO_DELETED:
					goto error;
					break;
				case RETURN_CONTINUE:
					dlg->state = B2B_TERMINATED;
					break;
				case RETURN_GOTO_B2B_ROUTE:
					if (dlg->state == prev_state)
						dlg->state = B2B_NEW_AUTH;
					B2BE_LOCK_RELEASE(htable, hash_index);

					/* run the b2b route */
					if(ref_script_route_is_valid(reply_route_ref)) {
						if (t)
							msg->flags = TM_BRANCH(t,0).br_flags;
						swap_route_type(old_route_type, ONREPLY_ROUTE);
						run_top_route(sroutes->request[reply_route_ref->idx], msg);
						set_route_type(old_route_type);
						b2b_apply_lumps(msg);
					}
					goto b2b_route;
					break;
				default:
					LM_ERR("Unexpected return code [%d] from b2b_send_indlg_auth_req()\n", ret);
					goto error;
				}
			}
		}

		current_dlg = dlg;
		dlg_state = dlg->state;
		UPDATE_DBFLAG(dlg);
		B2BE_LOCK_RELEASE(htable, hash_index);
		if(msg == FAKED_REPLY)
		{
dummy_reply:
			memset(&dummy_msg, 0, sizeof(struct sip_msg));
			dummy_msg.id = 1;
			dummy_msg.first_line.type = SIP_REPLY;

			memcpy(dummy_fl_buf, "SIP/2.0", 7);
			dummy_msg.first_line.u.reply.version.s = dummy_fl_buf;
			dummy_msg.first_line.u.reply.version.len = 7;
			dummy_fl_buf[7] = ' ';

			rctostr(dummy_fl_buf+8, statuscode);
			dummy_msg.first_line.u.reply.status.s = dummy_fl_buf+8;
			dummy_msg.first_line.u.reply.status.len = 3;
			dummy_fl_buf[11] = ' ';

			memcpy(dummy_fl_buf+12, "Timeout", 7);
			dummy_msg.first_line.u.reply.reason.s = dummy_fl_buf+12;
			dummy_msg.first_line.u.reply.reason.len = 7;

			dummy_msg.first_line.u.reply.statuscode = statuscode;

			memset(&cb, 0, sizeof(struct cseq_body));
			memset(&cseq, 0, sizeof(struct hdr_field));
			cb.method = t->method;
			parse_method(cb.method.s, cb.method.s + cb.method.len,
					(unsigned int *)&cb.method_id);

			dummy_msg.rcv.bind_address = TM_BRANCH(t,0).request.dst.send_sock;
			dummy_msg.rcv.proto = dummy_msg.rcv.bind_address->proto;
			dummy_msg.rcv.src_port = dummy_msg.rcv.dst_port
				= dummy_msg.rcv.bind_address->port_no;
			dummy_msg.rcv.src_ip = dummy_msg.rcv.dst_ip
				= dummy_msg.rcv.bind_address->address;

			from_hdr.next = from_hdr.sibling = NULL;
			to_hdr.next = to_hdr.sibling = NULL;
			callid_hdr.next = callid_hdr.sibling = NULL;
			from_hdr.type = HDR_FROM_T;
			to_hdr.type = HDR_TO_T;
			callid_hdr.type = HDR_CALLID_T;

			parse_to(t->to.s+4, t->to.s+t->to.len, &to_hdr_parsed);
			parse_to(t->from.s+6, t->from.s+t->from.len, &from_hdr_parsed);
			from_hdr.parsed   = (struct hdr_field*)(void*)&from_hdr_parsed;
			to_hdr.parsed     = (struct hdr_field*)(void*)&to_hdr_parsed;

			from_hdr.body  = t->from;
			from_hdr.body.len -=6; from_hdr.body.s += 6;
			to_hdr.body    = t->to;
			to_hdr.body.len -=4; to_hdr.body.s += 4;

			from_hdr.len        = t->from.len;
			to_hdr.len          = t->to.len;
			from_hdr.name.s     = t->from.s;
			from_hdr.name.len   = 4;
			to_hdr.name.s       = t->to.s;
			to_hdr.name.len     = 2;

			callid_hdr.name.s   = t->callid.s;
			callid_hdr.name.len = 7;
			callid_hdr.body.s   = t->callid.s + 9;
			callid_hdr.body.len = t->callid.len - 9;
			trim_r(callid_hdr.body); /* callid in T contains also the CRLF */
			callid_hdr.len      = t->callid.len;

			dummy_msg.callid = &callid_hdr;
			dummy_msg.from = &from_hdr;
			dummy_msg.to = &to_hdr;
			dummy_msg.parsed_flag = HDR_EOH_F;
			cseq.parsed = &cb;
			dummy_msg.cseq = &cseq;

			/* simulate some "body" and "headers" - we fake
			   the body with the "from" buffer */
			dummy_msg.buf = t->from.s;
			dummy_msg.len = t->from.len;
			dummy_msg.eoh = dummy_msg.unparsed = t->from.s+t->from.len;
			dummy_msg.headers = dummy_msg.last_header = &from_hdr;

			msg = &dummy_msg;
		}
		goto done1;
	}
	else
	{
		/* if provisional or 200OK reply */
		if(msg == FAKED_REPLY)
		{
			goto error;
		}
		if(method_id != METHOD_INVITE)
		{
			goto b2b_tm_done1;
		}

		if(dlg->uac_tran && statuscode>= 200)
		{
			tmb.unref_cell(dlg->uac_tran);
			dlg->uac_tran = NULL;
			LM_DBG("dlg=[%p], uac_tran=NULL\n", dlg);
		}

		/* if 200 OK received for INVITE and the dialog already ended ->
		 * send ACK and terminate the call (it won't have a cback function) */
		if(dlg->state == B2B_TERMINATED)
		{
			if(statuscode >= 200)
			{
				LM_DBG("Received 200 OK after the call was terminated %.*s\n",
					b2b_key->len, b2b_key->s);
				leg = b2b_new_leg(msg, &to_tag, PKG_MEM_TYPE);
				if(leg == NULL)
				{
					LM_ERR("Failed to add dialog leg\n");
					goto error;
				}
				if(dlg->callid.s==0 || dlg->callid.len==0)
					dlg->callid = msg->callid->body;
				/* seed the CALLER cseq with what was received in 200 OK */
				dlg->cseq[CALLER_LEG] = leg->cseq;
				dlg->last_invite_cseq =  leg->cseq;
				ret = b2b_send_req(dlg, etype, leg, &ack, 0, 0, hash_index);
				if (ret == B2BE_DLG_DELETED) {
					pkg_free(leg);
					goto error;
				}
				if(ret < 0)
				{
					LM_ERR("Failed to send ACK request\n");
				}
				ret = b2b_send_req(dlg, etype, leg, &bye, 0, 0, hash_index);
				if (ret == B2BE_DLG_DELETED) {
					pkg_free(leg);
					goto error;
				}
				if(ret < 0)
				{
					LM_ERR("Failed to send BYE request\n");
				}
				pkg_free(leg);
			}
			b2b_cb_flags |= B2B_NOTIFY_FL_TERMINATED;
			goto b2b_tm_done1;
		}

		if(dlg->legs == NULL && (dlg->state == B2B_NEW ||
					dlg->state == B2B_NEW_AUTH ||
					dlg->state == B2B_EARLY))
		{
			new_dlg = b2b_new_dlg(msg, &dlg->contact[CALLER_LEG],
					dlg, &dlg->logic_key, &dlg->mod_name);
			if(new_dlg == NULL)
			{
				LM_ERR("Failed to create b2b dialog structure\n");
				goto error;
			}
			LM_DBG("Created new dialog structure %p\n", new_dlg);
			new_dlg->id = dlg->id;
			new_dlg->state = dlg->state;
			new_dlg->b2b_cback = dlg->b2b_cback;
			new_dlg->param = dlg->param;
			new_dlg->free_param = dlg->free_param;
			new_dlg->uac_tran = dlg->uac_tran;
			new_dlg->uas_tran = dlg->uas_tran;
			new_dlg->next = dlg->next;
			new_dlg->prev = dlg->prev;
			new_dlg->add_dlginfo = dlg->add_dlginfo;
			new_dlg->last_method = dlg->last_method;
			new_dlg->tracer = dlg->tracer;
			new_dlg->ua_timer_list = dlg->ua_timer_list;
			new_dlg->ua_flags = dlg->ua_flags;

//			dlg = b2b_search_htable(htable, hash_index, local_index);
			if(dlg->prev)
				dlg->prev->next = new_dlg;
			else
				htable[hash_index].first = new_dlg;

			if(dlg->next)
				dlg->next->prev = new_dlg;

			dlg->next= dlg->prev = NULL;
			b2b_delete_legs(&dlg->legs);
			if (dlg->logic_key.s)
				shm_free(dlg->logic_key.s);
			b2b_early_free(dlg);
			shm_free(dlg);
			dlg = new_dlg;
			UPDATE_DBFLAG(dlg);
		}

		if(dlg->state == B2B_NEW ||
			dlg->state == B2B_NEW_AUTH ||
			dlg->state == B2B_EARLY)
		{
			if(statuscode < 200)
			{
				dlg->state = B2B_EARLY;
				/* the standby needs what a CANCEL takes while this leg
				 * still rings, see early.c */
				if (b2be_cluster && etype == B2B_CLIENT && t &&
					prev_state < B2B_EARLY && !dlg->replicated &&
					B2BE_SERIALIZE_STORAGE() &&
					b2b_early_store(dlg, t) == 0) {
					b2b_ev = B2B_EVENT_CREATE;
					early_repl = 1;
				}
				/* search if an existing or a new leg */
				leg = b2b_find_leg(dlg, to_tag);
				if(leg)
				{
					LM_DBG("Found existing leg  - Nothing to update\n");
				} else {
					leg = b2b_add_leg(dlg, msg, &to_tag);
					if(leg == NULL)
					{
						LM_ERR("Failed to add dialog leg\n");
						goto error;
					}
					UPDATE_DBFLAG(dlg);
				}

				/* PRACK handling
				   If "Require: 100rel" header is set, there are couple ways we can handle this:
				   If passthru_prack is set, we'll store the RAck header for when a response PRACK comes.
				   Otherwise, we'll send a PRACK ourselves. */
				hdr = get_header_by_static_name( msg, "Require");
				while(hdr)
				{
					LM_DBG("Found require hdr\n");
					parse_supported_body(&(hdr->body), &reqmask);
					if (reqmask & F_SUPPORTED_100REL) {
						LM_DBG("Found 100rel header\n");
						break;
					}
					hdr = hdr->sibling;
				}
				if(hdr)
				{
					str method={"PRACK", 5};
					str extra_headers;
					str rseq, cseq;
					char *p;
					int rack_overhead;
					hdr = get_header_by_static_name( msg, "RSeq");
					if(!hdr)
					{
						LM_ERR("RSeq header not found\n");
						goto error;
					}
					rseq = hdr->body;
					cseq = msg->cseq->body;
					trim_trailing(&rseq);
					trim_trailing(&cseq);
					rack_overhead = RACK_HDR_PREFIX_LEN + 1 /* space */ + CRLF_LEN;
					if (rseq.len < 0 || cseq.len < 0 ||
							rseq.len > BUF_LEN - rack_overhead ||
							cseq.len > BUF_LEN - rack_overhead - rseq.len) {
						LM_ERR("RAck header too large\n");
						goto error;
					}
					extra_headers.len = rack_overhead + rseq.len + cseq.len;
					extra_headers.s = pkg_malloc(extra_headers.len);
					if (!extra_headers.s) {
						LM_ERR("no more private memory\n");
						goto error;
					}

					p = extra_headers.s;
					memcpy(p, RACK_HDR_PREFIX, RACK_HDR_PREFIX_LEN);
					p += RACK_HDR_PREFIX_LEN;
					memcpy(p, rseq.s, rseq.len);
					p += rseq.len;
					*p++ = ' ';
					memcpy(p, cseq.s, cseq.len);
					p += cseq.len;
					memcpy(p, CRLF, CRLF_LEN);
					if (passthru_prack)
					{
						/* Store the RAck header for when a response PRACK comes */
						if (leg->prack_headers.s) {
							shm_free(leg->prack_headers.s);
							leg->prack_headers.s = NULL;
							leg->prack_headers.len = 0;
						}
						leg->prack_headers.s = shm_malloc(extra_headers.len);
						if (!leg->prack_headers.s) {
							LM_ERR("no more shared memory\n");
							pkg_free(extra_headers.s);
							goto error;
						}
						memcpy(leg->prack_headers.s, extra_headers.s, extra_headers.len);
						leg->prack_headers.len = extra_headers.len;
						LM_DBG("leg->prack_headers %d[%.*s]\n", leg->prack_headers.len ,leg->prack_headers.len, leg->prack_headers.s);
					}
					else
					{
					        /* Let's respond with a PRACK straight away */
						if(dlg->callid.s==0 || dlg->callid.len==0)
							dlg->callid = msg->callid->body;
						ret = b2b_send_req(dlg, etype, leg, &method, &extra_headers, 0,
								hash_index);
						if (ret == B2BE_DLG_DELETED) {
							pkg_free(extra_headers.s);
							goto error;
						}
						if(ret < 0)
						{
							LM_ERR("Failed to send PRACK\n");
						}
				       }
					pkg_free(extra_headers.s);
				}
				goto b2b_tm_done1;
			}
			else /* a final success response */
			{
				LM_DBG("A final response\n");
				/* if the dialog was already confirmed */
				if(dlg->state == B2B_CONFIRMED)
				{
					LM_DBG("The state is already confirmed\n");
					leg = b2b_new_leg(msg, &to_tag, PKG_MEM_TYPE);
					if(leg == NULL)
 					{
						LM_ERR("Failed to add dialog leg\n");
						goto error;
					}

					if(dlg->callid.s==0 || dlg->callid.len==0)
						dlg->callid = msg->callid->body;
					/* send an ACK followed by BYE */
					ret = b2b_send_req(dlg, etype, dlg->legs, &ack,
								(dlg->ack_sdp.s?&sdp_ct:0),
								dlg->ack_sdp.s?&dlg->ack_sdp:0, hash_index);
					if (ret == B2BE_DLG_DELETED)
						goto error;
					if(ret < 0)
					{
						LM_ERR("Failed to send ACK request\n");
					}
					ret = b2b_send_req(dlg, etype, dlg->legs, &bye, 0, 0,
							hash_index);
					if (ret == B2BE_DLG_DELETED)
						goto error;
					if(ret < 0)
					{
						LM_ERR("Failed to send BYE request\n");
					}

					B2BE_LOCK_RELEASE(htable, hash_index);
					goto done;
				}
				else
				{
					b2b_dlginfo_t *dlginfo;
					b2b_add_dlginfo_t add_infof= dlg->add_dlginfo;
					int confirmed_leg_id = b2b_get_leg_index(dlg, &to_tag);

					/* delete all and add the confirmed leg */
					b2b_delete_legs(&dlg->legs);
					leg = b2b_add_leg(dlg, msg, &to_tag);
					if(leg == NULL)
					{
						LM_ERR("Failed to add dialog leg\n");
						goto error;
					}
					if (confirmed_leg_id >= 0)
						leg->id = confirmed_leg_id;
					dlg->tag[CALLEE_LEG] = leg->tag;

					/* Deep-copy dialog info while holding the hash lock.
					 * The previous code did shallow copies of dlg->callid
					 * and dlg->tag[CALLER_LEG] (pointers into shm) and
					 * used them after releasing the lock — a TOCTOU race
					 * where another thread could modify the shm strings
					 * between size calculation and memcpy, causing a
					 * heap buffer overflow. */
					dlginfo = b2b_new_dlginfo(&dlg->callid,
						&to_tag, &dlg->tag[CALLER_LEG]);
					if(dlginfo == NULL)
					{
						LM_ERR("Failed to create dlginfo\n");
						goto error;
					}

					dlg->state = B2B_CONFIRMED;

					current_dlg = dlg;
					dlg_state = dlg->state;

					ua_auto_ack = 1;

					if (B2BE_SERIALIZE_STORAGE())
						b2b_ev = B2B_EVENT_CREATE;

					/* an early replica was sent: send the confirmed dialog
					 * again, the other node replaces it */
					dlg->replicated = 0;
					b2b_early_free(dlg);

					UPDATE_DBFLAG(dlg);

					B2BE_LOCK_RELEASE(htable, hash_index);

					if(add_infof && add_infof(logic_key.s?&logic_key:0, b2b_key,
							etype, dlginfo, b2b_param)< 0)
					{
						LM_ERR("Failed to add dialoginfo\n");
						shm_free(dlginfo);
						goto error1;
					}
					shm_free(dlginfo);

					goto done1;
				}
			}
		}

		LM_DBG("DLG state = %d\n", dlg->state);
		if(dlg->state== B2B_MODIFIED && statuscode >= 200)
		{
			LM_DBG("switched the state CONFIRMED [%p]\n", dlg);
			dlg->state = B2B_CONFIRMED;

			ua_auto_ack = 1;
		}
		else
		if(dlg->state == B2B_CONFIRMED)
		{
			LM_DBG("Retrasmission [%p]\n", dlg);
			goto error;
		}
	}
b2b_tm_done1:
	if(dlg)
	{
		current_dlg = dlg;
		dlg_state = dlg->state;
	}
	B2BE_LOCK_RELEASE(htable, hash_index);
	/* I have to inform the logic that a reply was received */
done1:
	/* run the b2b route */
	if(ref_script_route_is_valid(reply_route_ref)) {
		if (t)
			msg->flags = TM_BRANCH(t,0).br_flags;
		swap_route_type(old_route_type, ONREPLY_ROUTE);
		run_top_route(sroutes->request[reply_route_ref->idx], msg);
		set_route_type(old_route_type);
		if (msg != FAKED_REPLY) b2b_apply_lumps(msg);
	}

	if (ua_flags&(UA_FL_IS_UA_ENTITY|UA_FL_REPORT_REPLIES)) {
		if (statuscode < 200)
			ua_ev_type = UA_SESS_EV_EARLY;
		else if (statuscode >= 200 && statuscode < 300)
			ua_ev_type = UA_SESS_EV_ANSWERED;
		else
			ua_ev_type = UA_SESS_EV_REJECTED;

		if (raise_ua_sess_event(b2b_key, etype, ua_ev_type, ua_flags, msg, NULL) < 0) {
			LM_ERR("Failed to raise E_UA_SESSION event\n");
			goto error1;
		}
	} else {
		if (!b2b_cback)
			LM_DBG("calback not yet registered for [%.*s]\n",
					(logic_key.s?logic_key.len:0), (logic_key.s?logic_key.s:""));
		else
			b2b_cback(msg, b2b_key, B2B_REPLY, logic_key.s?&logic_key:0,
				b2b_param, b2b_cb_flags);
		if(logic_key.s)
		{
			pkg_free(logic_key.s);
			logic_key.s = NULL;
		}
	}

	if (msg == &dummy_msg) {
		free_lump_list(msg->add_rm);
		free_lump_list(msg->body_lumps);
	}

b2b_route:

	if (B2BE_SERIALIZE_STORAGE()) {
		B2BE_LOCK_GET(htable, hash_index);
		lock_taken = 1;
		if (dlg_state == B2B_CONFIRMED && prev_state == B2B_MODIFIED) {

			if (dlg->state != B2B_TERMINATED) {
				b2b_ev = B2B_EVENT_UPDATE;
				if (b2b_run_cb(dlg, hash_index, etype, B2BCB_TRIGGER_EVENT,
					b2b_ev, &storage, serialize_backend) != 0) {
					lock_release(&htable[hash_index].lock);
					goto done;
				}
			} else {
				b2b_ev = -1;
			}
		} else if (b2b_ev == B2B_EVENT_CREATE) {

			if (early_repl) {
				/* the reply route and the logic ran unlocked: is it there? */
				for (aux_dlg = htable[hash_index].first; aux_dlg;
					aux_dlg = aux_dlg->next)
					if (aux_dlg == dlg)
						break;
				if (!aux_dlg) {
					b2b_ev = -1;
					early_repl = 0;
				} else if (dlg->state != B2B_EARLY) {
					/* confirmed meanwhile, by the worker that got the 200:
					 * its CREATE carries what the logic knows once it has
					 * seen the 200, and goes out as the only one, as the
					 * entity is not marked as replicated */
					b2b_ev = -1;
					early_repl = 0;
				}
			}

			if (b2b_ev == -1) {
				/* nothing to replicate */
			} else if (dlg->state != B2B_TERMINATED) {
				if (b2b_run_cb(dlg, hash_index, etype, B2BCB_TRIGGER_EVENT,
					b2b_ev, &storage, serialize_backend) != 0) {
					lock_release(&htable[hash_index].lock);
					goto done;
				}

				if (b2be_db_mode == WRITE_THROUGH && !early_repl)
					b2be_db_insert(dlg, etype);
			} else {
				b2b_ev = -1;
			}
		}
	}

	/* the replication packet is built with the entity still locked, and
	 * sent once the lock is released */
	if (lock_taken && b2be_cluster) {
		if (b2b_ev == B2B_EVENT_UPDATE)
			repl_pkt = replicate_entity_update_pack(dlg, etype, NULL,
				B2B_EVENT_UPDATE, &storage, &repl_packet) == 0;
		else if (b2b_ev == B2B_EVENT_CREATE)
			repl_pkt = replicate_entity_create_pack(dlg, etype, &storage,
				&repl_packet) == 0;
	}

	current_dlg = 0;
	if(b2be_db_mode == WRITE_THROUGH && dlg_state>B2B_CONFIRMED)
	{
		/* the lock is already aquired above, since B2BE_SERIALIZE_STORAGE()
		 * is true for the WRITE_THROUGH b2be_db_mode */

		for(aux_dlg = htable[hash_index].first; aux_dlg; aux_dlg = aux_dlg->next)
		{
			if(aux_dlg == dlg)
				break;
		}
		if(!aux_dlg)
		{
			B2BE_LOCK_RELEASE(htable, hash_index);
			if (repl_pkt)
				bin_free_packet(&repl_packet);
			goto done;
		}

		if (b2be_db_update(dlg, etype) < 0)
			LM_ERR("Failed to update in database\n");
		B2BE_LOCK_RELEASE(htable, hash_index);
	} else if (lock_taken) {
		B2BE_LOCK_RELEASE(htable, hash_index);
	}

	if (repl_pkt)
		replicate_send(&repl_packet);

	if (to_hdr_parsed.param_lst) {
		/* message was built on the fly from T
		 * free side effects of parsing to hdr */
		free_to_params(&to_hdr_parsed);
	}

	if (from_hdr_parsed.param_lst) {
		/* message was built on the fly from T
		 * free side effects of parsing from hdr */
		free_to_params(&from_hdr_parsed);
	}

	if (b2b_ev != -1 && storage.buffer.s)
		bin_free_packet(&storage);

	if (ua_flags&UA_FL_IS_UA_ENTITY) {
		if (ua_auto_ack && !(ua_flags&UA_FL_DISABLE_AUTO_ACK)) {
			if (ua_send_request(etype, b2b_key, &str_init("ACK"),
				NULL, NULL, NULL, 0) < 0) {
				LM_ERR("Failed to send ACK request\n");
				goto done;
			}
		}

		if (dlg_state == B2B_TERMINATED) {
			if (ua_entity_delete(etype, b2b_key,
				b2be_db_mode == WRITE_BACK, 1) < 0)
				LM_ERR("Failed to delete UA session\n");
		}
	}

	goto done;

error:
	B2BE_LOCK_RELEASE(htable, hash_index);
error1:
	if(logic_key.s)
		pkg_free(logic_key.s);
	if (msg == &dummy_msg) {
		free_lump_list(msg->add_rm);
		free_lump_list(msg->body_lumps);
	}
done:
	profiling_proc_exit( LEVEL_SIP, "B2BE_reply_received", 0 );
	return;
}


static inline int is_CT_present(struct hdr_field* headers)
{
	struct hdr_field* hf;
	for (hf=headers; hf; hf=hf->next) {
		if (hf->type == HDR_CONTENTTYPE_T) {
			return 1;
		}
	}

	return 0;
}

int b2breq_complete_ehdr(str* extra_headers, str *client_headers,
		str* ehdr_out, str* body, str* local_contact, str *ct_hdr_params)
{
	str ehdr= {NULL,0};
	static char buf[BUF_LEN];
	static struct sip_msg foo_msg;
	str str_empty = str_init("");
	int ct_hdr_params_len;

	ct_hdr_params_len = ct_hdr_params ? ct_hdr_params->len : 0;
	if(((extra_headers?extra_headers->len:0) + 14 + local_contact->len +
		ct_hdr_params_len + (client_headers?client_headers->len:0))> BUF_LEN)
	{
		LM_ERR("Buffer too small\n");
		return -1;
	}

	ehdr.s = buf;
	if(extra_headers && extra_headers->s && extra_headers->len)
	{
		memcpy(ehdr.s, extra_headers->s, extra_headers->len);
		ehdr.len = extra_headers->len;
	}
	if (!ct_hdr_params)
		ct_hdr_params = &str_empty;
	if (local_contact->s[0] == '<') {
		/* already enclosed */
		ehdr.len += sprintf(ehdr.s+ ehdr.len, "Contact: %.*s%.*s\r\n",
			local_contact->len, local_contact->s,
			ct_hdr_params->len, ct_hdr_params->s);
	} else {
		ehdr.len += sprintf(ehdr.s+ ehdr.len, "Contact: <%.*s>%.*s\r\n",
			local_contact->len, local_contact->s,
			ct_hdr_params->len, ct_hdr_params->s);
	}
	if (client_headers && client_headers->len && client_headers->s)
	{
		memcpy(ehdr.s + ehdr.len, client_headers->s, client_headers->len);
		ehdr.len += client_headers->len;
	}

	/* if not present and body present add content type */
	if(body) {
		/* build a fake sip_msg to parse the headers sip-wisely */
		memset(&foo_msg, 0, sizeof(struct sip_msg));
		foo_msg.len = ehdr.len;
		foo_msg.buf = foo_msg.unparsed = ehdr.s;

		if (parse_headers( &foo_msg, HDR_EOH_F, 0) == -1) {
			LM_ERR("Failed to parse headers\n");
			return -1;
		}

		if (!is_CT_present(foo_msg.headers)) {
			/* add content type header */
			if(ehdr.len + 32 > BUF_LEN)
			{
				LM_ERR("Buffer too small, can not add Content-Type header\n");
				return -1;
			}
			memcpy(ehdr.s+ ehdr.len, "Content-Type: application/sdp\r\n", 31);
			ehdr.len += 31;
			ehdr.s[ehdr.len]= '\0';
		}

		if (foo_msg.headers) free_hdr_field_lst(foo_msg.headers);
	}
	*ehdr_out = ehdr;

	return 0;
}


/* GH#3796: apply pending lumps to a TM faked request.
 *
 * A faked request (FL_TM_FAKE_REQ, built by tm's fake_req() for the async
 * resume / failure routes) is a hybrid: its header-node list is a single pkg
 * block, but the nodes' parsed sub-structures AND the message buffer live in
 * the SHM transaction clone.  The generic in-place path used by
 * b2b_apply_lumps() (free_sip_msg() then reparse into the same buffer) cannot
 * run on it: free_sip_msg() would pkg_free() those SHM parsed structures
 * (the GH#3796 crash) and the reparse would overwrite the SHM clone buffer.
 *
 * Instead, flatten the lumps into a private pkg buffer, parse it into a fresh,
 * fully pkg-owned sip_msg, and graft that self-contained state onto the faked
 * request (the caller holds it by address, so we replace contents, not the
 * pointer).  The pkg fields that fake_req() set up (URIs, advertised
 * address/port, send socket, branch flags) are carried over.  Marking
 * FL_TM_FAKE_REQ_REBUILT tells tm's free_faked_req() that the message is now a
 * standalone pkg structure and must be released as such, rather than via the
 * clone-relative cleanup. */
static int b2b_apply_lumps_fake_req(struct sip_msg *msg)
{
	struct sip_msg nmsg;
	str obuf;
	char *newbuf;

	obuf.s = build_req_buf_from_sip_req(msg, (unsigned int *)&obuf.len,
		msg->rcv.bind_address, msg->rcv.proto, NULL, MSG_TRANS_NOVIA_FLAG);
	if (!obuf.s) {
		LM_ERR("failed to build flattened request buffer\n");
		return -1;
	}

	/* private pkg copy of the flattened buffer */
	newbuf = pkg_malloc(obuf.len + 1);
	if (!newbuf) {
		LM_ERR("no more pkg mem for flattened buffer\n");
		pkg_free(obuf.s);
		return -1;
	}
	memcpy(newbuf, obuf.s, obuf.len);
	newbuf[obuf.len] = '\0';
	pkg_free(obuf.s);

	/* parse the flattened buffer into a fresh, self-contained pkg message */
	memset(&nmsg, 0, sizeof nmsg);
	nmsg.buf = newbuf;
	nmsg.len = obuf.len;
	nmsg.rcv = msg->rcv;
	nmsg.id  = msg->id;
	if (parse_msg(newbuf, obuf.len, &nmsg) != 0) {
		LM_ERR("failed to parse flattened faked request\n");
		free_sip_msg(&nmsg);
		pkg_free(newbuf);
		return -1;
	}
	if (!parse_sdp(&nmsg))
		LM_DBG("flattened faked request has no parsable SDP\n");

	/* carry over the pkg-owned context the reparse cannot reproduce */
	nmsg.flags              = msg->flags;
	nmsg.msg_flags          = msg->msg_flags | FL_TM_FAKE_REQ_REBUILT;
	nmsg.hash_index         = msg->hash_index;
	nmsg.force_send_socket  = msg->force_send_socket;
	nmsg.set_global_address = msg->set_global_address;
	nmsg.set_global_port    = msg->set_global_port;
	nmsg.dst_uri            = msg->dst_uri;
	nmsg.path_vec           = msg->path_vec;
	nmsg.new_uri            = msg->new_uri;
	nmsg.ruri_q             = msg->ruri_q;
	nmsg.ruri_bflags        = msg->ruri_bflags;

	/* release ONLY the old pkg-owned parts of the faked req; the SHM parsed
	 * sub-structures and the SHM buffer belong to the transaction clone and
	 * must NOT be freed.  The header-node list is a single pkg block. */
	if (msg->headers)
		pkg_free(msg->headers);
	if (msg->body)
		free_sip_body(msg->body);

	/* graft the standalone pkg message onto the faked req; the stolen pkg
	 * fields above now have a single owner */
	memcpy(msg, &nmsg, sizeof *msg);

	return 1;
}

int b2b_apply_lumps(struct sip_msg* msg)
{
	str obuf;
	struct sip_msg tmp;
	struct sip_msg rebuilt;

	/* faked reply */
	if (msg==NULL || msg == FAKED_REPLY || msg==&dummy_msg)
		return 0;

	if(!msg->body_lumps && !msg->add_rm && !should_update_sip_body(msg))
		return 0;

	/* TM faked request: cannot reparse in place (SHM-backed headers/buffer
	 * owned by the transaction clone) -- see GH#3796 */
	if (msg->msg_flags & FL_TM_FAKE_REQ)
		return b2b_apply_lumps_fake_req(msg);

	if (msg->first_line.type==SIP_REQUEST)
		obuf.s = build_req_buf_from_sip_req(msg, (unsigned int*)&obuf.len,
			msg->rcv.bind_address, msg->rcv.proto, NULL, MSG_TRANS_NOVIA_FLAG );
	else
		obuf.s = build_res_buf_from_sip_res(msg, (unsigned int*)&obuf.len,
			msg->rcv.bind_address,0);

	if (!obuf.s) {
		LM_ERR("failed to build SIP message\n");
		return -1;
	}
	memset(&rebuilt, 0, sizeof(rebuilt));
	rebuilt.buf = rebuilt.pkg_buf = obuf.s;
	rebuilt.len = obuf.len;
	rebuilt.rcv = msg->rcv;
	if (parse_msg_opt(rebuilt.buf, rebuilt.len, &rebuilt, 0) != 0) {
		LM_ERR("failed to parse rebuilt SIP message\n");
		free_sip_msg(&rebuilt);
		return -1;
	}

	/* temporary copy */
	memcpy(&tmp, msg, sizeof(struct sip_msg));

	/* Keep these pkg strings across the reparse. */
	if(msg->dst_uri.s != NULL)
	{
		msg->dst_uri.s = NULL;
		msg->dst_uri.len = 0;
	}
	if(msg->path_vec.s != NULL)
	{
		msg->path_vec.s = NULL;
		msg->path_vec.len = 0;
	}
	msg->set_global_address.s = NULL;
	msg->set_global_address.len = 0;
	msg->set_global_port.s = NULL;
	msg->set_global_port.len = 0;

	/* free old msg structure */
	free_sip_msg(msg);
	memcpy(msg, &rebuilt, sizeof(*msg));

	/* restore msg fields */
	msg->id                 = tmp.id;
	msg->rcv                = tmp.rcv;
	msg->set_global_address = tmp.set_global_address;
	msg->set_global_port    = tmp.set_global_port;
	msg->flags              = tmp.flags;
	msg->msg_flags          = tmp.msg_flags;
	msg->hash_index         = tmp.hash_index;
	msg->force_send_socket  = tmp.force_send_socket;
	msg->dst_uri            = tmp.dst_uri;
	msg->path_vec           = tmp.path_vec;

	/* SDP is optional; parse it if present. */
	parse_sdp(msg);

	return 1;
}
