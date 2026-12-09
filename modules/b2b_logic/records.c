/*
 * back-to-back logic module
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
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>

#include "../../mem/shm_mem.h"
#include "../../ut.h"
#include "../../parser/parse_uri.h"
#include "../../pt.h"
#include "../../context.h"
#include "../presence/hash.h"
#include "../presence/utils_func.h"
#include "records.h"
#include "entity_storage.h"

static b2bl_set_tracer_f set_tracer_func = NULL;
static unsigned int tracer_msg_flag_filter = -1;

int b2bl_register_set_tracer_cb( b2bl_set_tracer_f f,
												unsigned int msg_flag_filter )
{
	if (set_tracer_func!=NULL) {
		LM_BUG("b2bl tracing function registered more than once\n");
		return -1;
	}
	set_tracer_func = f;
	tracer_msg_flag_filter = msg_flag_filter;

	return 0;
}

struct _b2bl_new_tuple_cb {
	struct b2bl_cback cb;
	struct _b2bl_new_tuple_cb *next;
} *b2bl_new_tuple_list;

static inline void b2bl_get_entity_key(str *key)
{
	char *p;
	int n = 0;

	if (!key || !key->s)
		return;

	p = key->s;
	do {
		p = q_memchr(p, '.', key->s + key->len - p);
		if (!p)
			return;
		if (++n == 5) {
			key->len = p - key->s;
			return;
		}
		p++;
	} while (p < key->s + key->len);
}

static inline int b2bl_entity_key_match(str *entity_key, str *key, int src)
{
	str match_key = *key;

	if (src == B2B_SERVER)
		b2bl_get_entity_key(&match_key);

	return entity_key->len == match_key.len &&
		strncmp(entity_key->s, match_key.s, match_key.len) == 0;
}

int b2bl_register_new_tuple_cb(b2bl_cback_f f, void *param)
{
	struct _b2bl_new_tuple_cb *newcb = pkg_malloc(sizeof *newcb);
	if (!newcb)
		return -1;
	memset(newcb, 0, sizeof *newcb);
	newcb->cb.f = f;
	newcb->cb.param = param;
	newcb->next = b2bl_new_tuple_list;
	b2bl_new_tuple_list = newcb;
	return 0;
}

int b2bl_run_new_tuple_cb(str *key)
{
	int ret = 0;
	b2bl_cb_params_t cb_params;
	struct _b2bl_new_tuple_cb *tcb = b2bl_new_tuple_list;

	memset(&cb_params, 0, sizeof(b2bl_cb_params_t));
	for (; tcb; tcb = tcb->next) {
		cb_params.param = tcb->cb.param;
		cb_params.key = key;
		ret += tcb->cb.f(&cb_params, B2B_NEW_TUPLE_CB);
	}
	return ret;
}


static void _print_entity(int index, b2bl_entity_id_t* e, int level)
{
	b2bl_entity_id_t* c = e;

	while (c)
	{
		LM_GEN1(level, ".type=[%d] index=[%d] [%p]->[%.*s] state=%d no=%d"
			" dlginfo=[%p] peer=[%p] prev:next=[%p][%p]\n",
			c->type, index, c, c->key.len, c->key.s, c->state, c->no,
			c->dlginfo, c->peer, c->prev, c->next);
		if (c->dlginfo)
			LM_GEN1(level, "..........dlginfo=[%p]->[%.*s][%.*s][%.*s]\n",
				c->dlginfo, c->dlginfo->callid.len, c->dlginfo->callid.s,
				c->dlginfo->fromtag.len, c->dlginfo->fromtag.s,
				c->dlginfo->totag.len, c->dlginfo->totag.s);
		c = c->next;
	}
}

void b2bl_print_tuple(b2bl_tuple_t* tuple, int level)
{
	int index;
	b2bl_entity_id_t* e;

	if(tuple)
	{
		LM_GEN1(level, "[%p]->[%.*s] to_del=[%d] lifetime=[%d]"
			" bridge_entities[%p][%p][%p]\n",
			tuple, tuple->key->len, tuple->key->s,
			tuple->to_del, tuple->lifetime,
			tuple->bridge_entities[0], tuple->bridge_entities[1],
			tuple->bridge_entities[2]);
		for (index = 0; index < MAX_B2BL_ENT; index++)
		{
			e = tuple->servers[index];
			if (e) _print_entity(index, e, level);
		}
		for (index = 0; index < MAX_B2BL_ENT; index++)
		{
			e = tuple->clients[index];
			if (e) _print_entity(index, e, level);
		}
		for (index = 0; index < MAX_BRIDGE_ENT; index++)
		{
			e = tuple->bridge_entities[index];
			if (e)
				LM_GEN1(level, ".type=[%d] index=[%d] [%p]"
					" peer=[%p] prev:next=[%p][%p]\n",
					e->type, index, e, e->peer, e->prev, e->next);
		}
	}
}

/* Function that inserts a new b2b_logic record - the lock remains taken */
b2bl_tuple_t* b2bl_insert_new(struct sip_msg* msg, unsigned int hash_index,
	struct b2b_params *init_params, str* custom_hdrs, int local_index,
	str** b2bl_key_s, int db_flag, int repl_flag)
{
	b2bl_tuple_t *it, *prev_it;
	b2bl_tuple_t* tuple = NULL;
	str* b2bl_key;
	int size;
	str extra_headers={0, 0};
	str local_contact={0, 0};
	struct sip_uri *ct_uri = NULL;
	str *ct_user = NULL;
	int locked = 0, linked = 0;

	if (server_address.len > 0)
	{
		if (pv_printf_s(msg, server_address_pve, &local_contact) != 0)
		{
			LM_WARN("Failed to build contact from server address\n");
			if (!msg || get_local_contact(msg->rcv.bind_address, NULL, &local_contact) < 0)
			{
				LM_ERR("Failed to build contact from received address\n");
				goto error;
			}
		}
	}
	else
	{
		if(msg)
		{
			if (contact_user && msg->to) {
				ct_uri = parse_to_uri(msg);
				ct_user = &ct_uri->user;
			}
			if (get_local_contact(msg->rcv.bind_address, ct_user, &local_contact) < 0)
			{
				LM_ERR("Failed to get received address\n");
				goto error;
			}
		}
	}

	size = sizeof(b2bl_tuple_t) + local_contact.len +
		context_size(CONTEXT_B2B_LOGIC);
	tuple = (b2bl_tuple_t*)shm_malloc(size);
	if(tuple == NULL)
	{
		LM_ERR("No more shared memory\n");
		goto error;
	}
	memset(tuple, 0, size);

	tuple->local_contact.s = (char*)(tuple + 1) + context_size(CONTEXT_B2B_LOGIC);
	memcpy(tuple->local_contact.s, local_contact.s, local_contact.len);
	tuple->local_contact.len = local_contact.len;

	if (init_params->id == B2B_TOP_HIDING_ID_PTR ||
		init_params->id == B2B_INTERNAL_ID_PTR) {
		tuple->scenario_id = init_params->id;
	} else {
		tuple->scenario_id = shm_malloc(sizeof(str) + init_params->id->len);
		if (!tuple->scenario_id) {
			LM_ERR("Out of shm memory!\n");
			goto error;
		}
		tuple->scenario_id->s = (char*)(tuple->scenario_id + 1);
		memcpy(tuple->scenario_id->s, init_params->id->s, init_params->id->len);
		tuple->scenario_id->len = init_params->id->len;
	}

	if(msg)
	{
		if(b2b_extra_headers(msg, NULL, custom_hdrs, &extra_headers)< 0)
		{
			LM_ERR("Failed to create extra headers\n");
			goto error;
		}
		if(extra_headers.s)
		{
			tuple->extra_headers = (str*)shm_malloc(sizeof(str) + extra_headers.len);
			if(tuple->extra_headers == NULL)
			{
				LM_ERR("No more shared memory\n");
				goto error;
			}
			tuple->extra_headers->s = (char*)tuple->extra_headers + sizeof(str);
			memcpy(tuple->extra_headers->s, extra_headers.s, extra_headers.len);
			tuple->extra_headers->len = extra_headers.len;
			pkg_free(extra_headers.s);
		}
	} else if (repl_flag == TUPLE_REPL_RECV && custom_hdrs->s) {
		/* all extra headers are received for replicated tuples */
		tuple->extra_headers = shm_malloc(sizeof(str) + custom_hdrs->len);
		if(tuple->extra_headers == NULL)
		{
			LM_ERR("No more shared memory\n");
			goto error;
		}
		tuple->extra_headers->s = (char*)tuple->extra_headers + sizeof(str);
		memcpy(tuple->extra_headers->s, custom_hdrs->s, custom_hdrs->len);
		tuple->extra_headers->len = custom_hdrs->len;
	}

	tuple->state = B2B_INIT_BRIDGING_STATE;
	tuple->init_flags = init_params->flags;

	if (repl_flag != TUPLE_REPL_RECV) {
		B2BL_LOCK_GET(hash_index);
		locked = 1;
	}

	if(local_index>= 0) /* a local index specified */
	{
		tuple->id = local_index;
		if(b2bl_htable[hash_index].first == NULL)
		{
			b2bl_htable[hash_index].first = tuple;
			tuple->prev = tuple->next = NULL;
		}
		else
		{
			prev_it = 0;
			/*insert it in the proper place  */
			for(it = b2bl_htable[hash_index].first; it && it->id<local_index; it=it->next)
			{
				prev_it = it;
			}
			if(!prev_it)
			{
				b2bl_htable[hash_index].first = tuple;
				tuple->prev = 0;
				tuple->next = it;
				it->prev = tuple;
			}
			else
			{
				tuple->prev = prev_it;
				prev_it->next = tuple;
				tuple->next = it;
				if(it)
					it->prev = tuple;
			}
		}
	}
	else
	{

		it = b2bl_htable[hash_index].first;
		if(it == NULL)
		{
			b2bl_htable[hash_index].first = tuple;
			tuple->prev = tuple->next = NULL;
			tuple->id = 0;
		}
		else
		{
			while(it)
			{
				prev_it = it;
				it = it->next;
			}
			prev_it->next = tuple;
			tuple->prev = prev_it;
			tuple->id = prev_it->id +1;
		}
	}
	linked = 1;

	LM_DBG("hash index [%d]:\n", hash_index);
	for(it = b2bl_htable[hash_index].first; it; it=it->next)
	{
		LM_DBG("id [%d]\n", it->id);
	}

	b2bl_key = b2bl_generate_key(hash_index, tuple->id);
	if(b2bl_key == NULL)
	{
		LM_ERR("failed to generate b2b logic key\n");
		goto error;
	}
	tuple->key = b2bl_key;

	*b2bl_key_s = b2bl_key;

	tuple->db_flag = db_flag;
	tuple->repl_flag = repl_flag;

	tuple->hash_index = hash_index;

	if (init_params->req_route) {
		tuple->req_route =
			dup_ref_script_route_in_shm( init_params->req_route, 0);
		if (!tuple->req_route) {
			LM_ERR("failed to duplicate script route reference\n");
			goto error;
		}
	}
	if (init_params->reply_route) {
		tuple->reply_route =
			dup_ref_script_route_in_shm( init_params->reply_route, 0);
		if (!tuple->reply_route) {
			LM_ERR("failed to duplicate script route reference\n");
			goto error;
		}
	}

	if (set_tracer_func && msg && msg->msg_flags&tracer_msg_flag_filter)
		tuple->tracer = *set_tracer_func();

	b2bl_run_new_tuple_cb(tuple->key);

	LM_DBG("new tuple [%p]->[%.*s]\n", tuple, b2bl_key->len, b2bl_key->s);

	return tuple;
error:
	if (tuple) {
		/* once linked, the tuple must leave the table before it is freed */
		if (linked) {
			if (tuple->prev)
				tuple->prev->next = tuple->next;
			else
				b2bl_htable[hash_index].first = tuple->next;
			if (tuple->next)
				tuple->next->prev = tuple->prev;
		}
		if(tuple->key)
			shm_free(tuple->key);
		if(tuple->req_route)
			shm_free(tuple->req_route);
		if(tuple->reply_route)
			shm_free(tuple->reply_route);
		if(tuple->extra_headers)
			shm_free(tuple->extra_headers);
		if(tuple->scenario_id && tuple->scenario_id != B2B_TOP_HIDING_ID_PTR &&
			tuple->scenario_id != B2B_INTERNAL_ID_PTR)
			shm_free(tuple->scenario_id);
		shm_free(tuple);
	}

	if (locked) {
		B2BL_LOCK_RELEASE(hash_index);
	}
	return 0;
}

b2bl_entity_id_t* b2bl_search_entity(b2bl_tuple_t* tuple, str* key, int src,
	b2bl_entity_id_t*** head)
{
	int index;
	b2bl_entity_id_t* e;

	/* search the entity */
	if(src == B2B_SERVER)
		for (index = 0; index < MAX_B2BL_ENT; index++)
		{
			*head = &tuple->servers[index];
			e= tuple->servers[index];
			while (e)
			{
				LM_DBG("Key [%.*s]\n",e->key.len,e->key.s);
				if (b2bl_entity_key_match(&e->key, key, src))
					return e;
				e = e->next;
			}
		}
	else
		for (index = 0; index < MAX_B2BL_ENT; index++)
		{
			*head = &tuple->clients[index];
			e = tuple->clients[index];
			while (e)
			{
				LM_DBG("Key [%.*s]\n",e->key.len,e->key.s);
				if (b2bl_entity_key_match(&e->key, key, src))
					return e;
				e = e->next;
			}
		}

	return e;
}

void unchain_ent(b2bl_entity_id_t *ent, b2bl_entity_id_t **first_ent)
{
	if(*first_ent == ent)
	{
		*first_ent = ent->next;
		if(ent->next)
			ent->next->prev = NULL;
	}
	else
	{
		if(ent->prev)
			ent->prev->next = ent->next;
		if(ent->next)
			ent->next->prev = ent->prev;
	}
	ent->prev = NULL;
	ent->next = NULL;
}


int b2bl_drop_entity(b2bl_entity_id_t* entity, b2bl_tuple_t* tuple)
{
	b2bl_entity_id_t* e;
	unsigned int index;
	int found = 0;
	int i;

	for (index = 0; index < MAX_B2BL_ENT; index++)
	{
		e = tuple->servers[index];
		if (e == entity)
		{
			found = 1;
			switch(index)
			{
				case 0:
					tuple->servers[0] = tuple->servers[1];
					/* fall through */
				case 1:
					tuple->servers[1] = tuple->servers[2];
					/* fall through */
				case 2:
					tuple->servers[2] = NULL;
					for ( i=0 ; i<index ; i++ ) {
						if (tuple->servers[i] == NULL)
							LM_ERR("inconsistent tuple [%p]->[%.*s]\n",
							tuple, tuple->key->len, tuple->key->s);
					}
					break;
				default:
					LM_CRIT("we should never end up here\n");
			}
			break;
		}
		e = tuple->clients[index];
		if (e == entity)
		{
			found = 1;
			switch(index)
			{
				case 0:
					tuple->clients[0] = tuple->clients[1];
					/* fall through */
				case 1:
					tuple->clients[1] = tuple->clients[2];
					/* fall through */
				case 2:
					tuple->clients[2] = NULL;
					for ( i=0 ; i<index ; i++ ) {
						if (tuple->clients[i] == NULL)
							LM_ERR("inconsistent tuple [%p]->[%.*s]\n",
							tuple, tuple->key->len, tuple->key->s);
					}
					break;
				default:
					LM_CRIT("we should never end up here\n");
			}
			break;
		}
	}
	return found;
}

void b2bl_free_entity(b2bl_entity_id_t *entity)
{
	if(entity->dlginfo)
		shm_free(entity->dlginfo);

	if (entity->in_sdp.s)
		shm_free(entity->in_sdp.s);
	if (entity->out_sdp.s)
		shm_free(entity->out_sdp.s);

	shm_free(entity);
}

void b2bl_remove_single_entity(b2bl_entity_id_t *entity, b2bl_entity_id_t **head,
	unsigned int hash_index)
{
	unchain_ent(entity, head);
	b2b_api.entity_delete(entity->type, &entity->key, entity->dlginfo, 0, 1);
	LM_DBG("destroying dlginfo=[%p]\n", entity->dlginfo);
	b2bl_free_entity(entity);

	return;
}

void b2bl_delete_entity(b2bl_entity_id_t* entity, b2bl_tuple_t* tuple,
	unsigned int hash_index, int b2be_del)
{
	unsigned int i;
	int found = 0;

	if (entity->next || entity->prev)
	{
		LM_ERR("Inconsistent entity [%p]\n", entity);
		b2bl_print_tuple(tuple, L_CRIT);
		return;
	}

	found = b2bl_drop_entity(entity, tuple);

	if(found)
	{
		LM_DBG("delete entity [%p]->[%.*s] from tuple [%.*s]\n",
			entity, entity->key.len, entity->key.s, tuple->key->len, tuple->key->s);
		if (b2be_del) {
			b2b_api.entity_delete(entity->type, &entity->key, entity->dlginfo, 1, 1);
		}
	}
	else if (entity->key.len)
	{
		LM_WARN("entity [%p]->[%.*s] not found for tuple [%.*s]\n",
			entity, entity->key.len, entity->key.s, tuple->key->len, tuple->key->s);
	}

	for(i = 0; i< MAX_BRIDGE_ENT; i++)
		if(tuple->bridge_entities[i] == entity)
			tuple->bridge_entities[i] = NULL;

	if (tuple->bridge_initiator == entity)
		tuple->bridge_initiator = NULL;

/*	if(entity->peer && entity->peer->peer==entity)
		entity->peer->peer = NULL;
*/

	for(i = 0; i< MAX_B2BL_ENT; i++)
	{
		if(tuple->servers[i] && tuple->servers[i]->peer==entity)
			tuple->servers[i]->peer= NULL;
		if(tuple->clients[i] && tuple->clients[i]->peer==entity)
			tuple->clients[i]->peer= NULL;
	}

	LM_INFO("delete tuple [%.*s], entity [%.*s]\n",
			tuple->key->len, tuple->key->s, entity->key.len, entity->key.s);
	b2bl_free_entity(entity);

	/* for debuging */
	b2bl_print_tuple(tuple, L_DBG);
}


int b2bl_add_client(b2bl_tuple_t* tuple, b2bl_entity_id_t* entity)
{
	int i, pos;
	LM_INFO("adding entity [%p]->[%.*s] to tuple [%p]->[%.*s]\n",
		entity, entity->key.len, entity->key.s,
		tuple, tuple->key->len, tuple->key->s);

	for (pos = 0; pos < MAX_B2BL_ENT && tuple->clients[pos]; pos++);

	if (pos == MAX_B2BL_ENT) {
 		LM_ERR("unable to add entity [%p]->[%.*s] to tuple [%p]->[%.*s], all spots taken\n",
 			entity, entity->key.len, entity->key.s,
 			tuple, tuple->key->len, tuple->key->s);
 		return -1;
 	}


	/* check for inconsistencies */
	for (i = pos + 1; i < MAX_B2BL_ENT; i++)
		if (tuple->clients[i]) {
			LM_ERR("inconsistent clients state for tuple [%p]->[%.*s] pos %d\n",
				tuple, tuple->key->len, tuple->key->s, i);
			return -1;
		}
	tuple->clients[pos] = entity;

	b2bl_print_tuple(tuple, L_DBG);
	return 0;
}


int b2bl_add_server(b2bl_tuple_t* tuple, b2bl_entity_id_t* entity)
{
	LM_INFO("adding entity [%p]->[%.*s] to tuple [%p]->[%.*s]\n",
		entity, entity->key.len, entity->key.s,
		tuple, tuple->key->len, tuple->key->s);

	if (tuple->servers[0] == NULL)
	{
		if (tuple->servers[1])
		{
			LM_ERR("inconsistent servers state for tuple [%p]->[%.*s]\n",
				tuple, tuple->key->len, tuple->key->s);
			return -1;
		}
		tuple->servers[0] = entity;
	}
	else if (tuple->servers[1] == NULL)
		tuple->servers[1] = entity;
	else
	{
		LM_ERR("unable to add entity [%p]->[%.*s] to tuple [%p]->[%.*s], all spots taken\n",
			entity, entity->key.len, entity->key.s,
			tuple, tuple->key->len, tuple->key->s);
		return -1;
	}

	b2bl_print_tuple(tuple, L_DBG);
	return 0;
}


void b2bl_delete(b2bl_tuple_t* tuple, unsigned int hash_index,
		int db_del, int del_entities)
{
	b2bl_entity_id_t *e;
	int index;
	b2bl_cb_params_t cb_params;
	struct b2b_ctx_val *v;

	LM_DBG("Delete record [%p]->[%.*s], hash_index=[%d], local_index=[%d]\n",
			tuple, tuple->key->len, tuple->key->s, hash_index, tuple->id);

	/*
	 * razvanc: if the tuple is not actually deleted, we do not have to call
	 * the DESTROY callback
	 */
	if(db_del && tuple->cb.f && tuple->cb.mask&B2B_DESTROY_CB)
	{
		memset(&cb_params, 0, sizeof(b2bl_cb_params_t));
		cb_params.param = tuple->cb.param;
		cb_params.stat = NULL;
		cb_params.msg = NULL;
		/* setting it to 0 but it has no meaning in this callback type */
		cb_params.entity = 0;
		cb_params.key = tuple->key;
		tuple->cb.f(&cb_params, B2B_DESTROY_CB);
	}
	context_destroy(CONTEXT_B2B_LOGIC, context_of(tuple));
	if(db_del)
		b2bl_db_delete(tuple);
	if(b2bl_htable[hash_index].first == tuple)
	{
		b2bl_htable[hash_index].first = tuple->next;
		if(tuple->next)
			tuple->next->prev = NULL;
	}
	else
	{
		if(tuple->prev)
			tuple->prev->next = tuple->next;
		if(tuple->next)
			tuple->next->prev = tuple->prev;
	}

	for (index = 0; index < MAX_B2BL_ENT; index++)
	{
		e = tuple->servers[index];
		if (e)
		{
			if (e->key.s && e->key.len && del_entities) {
				b2b_api.entity_delete(e->type, &e->key, e->dlginfo, 0, 1);
			}
			b2bl_free_entity(e);
		}
		e = tuple->clients[index];
		if (e)
		{
			if (e->key.s && e->key.len && del_entities) {
				b2b_api.entity_delete(e->type, &e->key, e->dlginfo, 0, 1);
			}
			b2bl_free_entity(e);
		}
	}
	/* clean up all entities in b2b_entities from db */
	if(del_entities)
		b2b_api.entities_db_delete(*tuple->key);

//	if(tuple->bridge_entities[1] && tuple->bridge_entities[1]->key.s != NULL)
//		shm_free(tuple->bridge_entities[1]->key.s);

	if(tuple->scenario_id != B2B_TOP_HIDING_ID_PTR &&
		tuple->scenario_id != B2B_INTERNAL_ID_PTR)
		shm_free(tuple->scenario_id);

	if(tuple->key)
		shm_free(tuple->key);

	if(tuple->extra_headers)
		shm_free(tuple->extra_headers);

	while (tuple->vals) {
		v = tuple->vals;
		tuple->vals = tuple->vals->next;
		shm_free(v);
	}

	if (tuple->tracer.param && tuple->tracer.f_freep)
		tuple->tracer.f_freep( tuple->tracer.param );

	if(tuple->req_route)
		shm_free(tuple->req_route);
	if(tuple->reply_route)
		shm_free(tuple->reply_route);

	shm_free(tuple);
}

/* key format : hash_index.local *
 */

/* a key part is a plain run of at most 10 digits whose value is <= max:
 * the keys come from the DB and from the cluster peers too.
 * Returns -1 if it is malformed or above hard, -2 if it is well formed but
 * above max (the value is stored all the same) */
static int b2bl_parse_key_part(const char *s, int len, unsigned long long max,
		unsigned long long hard, unsigned int *out)
{
	unsigned long long v = 0;
	int i;

	/* no leading zeros: the key must be the one b2bl_generate_key() builds */
	if(len <= 0 || len > 10 || (len > 1 && s[0] == '0'))
		return -1;
	for(i = 0; i < len; i++)
	{
		if(s[i] < '0' || s[i] > '9')
			return -1;
		v = v * 10 + (s[i] - '0');
	}
	if(v > hard)
		return -1;
	*out = (unsigned int)v;
	if(v > max)
		return -2;
	return 0;
}

int b2bl_parse_key(str* key, unsigned int* hash_index,
		unsigned int* local_index)
{
	char* p;
	int hrc;

	if(!key || !key->s || !key->len)
		return -1;

	/* keys come from the DB and from cluster peers too: they are not
	 * NUL-terminated and their hash index indexes b2bl_htable */
	p= q_memchr(key->s, '.', key->len);
	if(p == NULL)
	{
		LM_ERR("Wrong b2b logic key\n");
		return -1;
	}

	/* hash_size is at most 20: a larger index can never fit */
	hrc = b2bl_parse_key_part(key->s, p - key->s, b2bl_hsize - 1,
		(1ULL << 20) - 1, hash_index);
	if(hrc == -1)
	{
		LM_ERR("b2b logic key [%.*s] has a bad hash index\n",
			key->len, key->s);
		return -1;
	}

	if(b2bl_parse_key_part(p + 1, key->s + key->len - (p + 1), INT_MAX,
		INT_MAX, local_index) < 0)
	{
		LM_ERR("b2b logic key [%.*s] has a bad local index\n",
			key->len, key->s);
		return -1;
	}

	/* a well formed key whose hash index is not below the current table
	 * size (hash_size was lowered): not an error of the key, the caller
	 * decides; *hash_index is set */
	if(hrc == -2)
		return -2;

	LM_DBG("hash_index = [%d]  - local_index= [%d]\n", *hash_index, *local_index);
	return 0;
}


str* b2bl_generate_key(unsigned int hash_index, unsigned int local_index)
{
	char buf[MAX_B2BL_KEY];
	str* b2b_key;
	int len;

	len = snprintf(buf, sizeof buf, "%u.%u", hash_index, local_index);

	b2b_key = (str*)shm_malloc(sizeof(str)+ len);
	if(b2b_key== NULL)
	{
		LM_ERR("no more shared memory\n");
		return NULL;
	}
	b2b_key->s = (char*)b2b_key + sizeof(str);
	memcpy(b2b_key->s, buf, len);
	b2b_key->len = len;

	return b2b_key;
}

b2bl_tuple_t* b2bl_search_tuple_safe(unsigned int hash_index, unsigned int local_index)
{
	b2bl_tuple_t* tuple;


	tuple = b2bl_htable[hash_index].first;
	while(tuple && tuple->id != local_index)
	{
		tuple = tuple->next;
	}

	return tuple;
}

int init_b2bl_htable(void)
{
	int i;
	b2bl_htable = (b2bl_table_t)shm_malloc(b2bl_hsize* sizeof(b2bl_entry_t));
	if(!b2bl_htable)
		ERR_MEM(SHARE_MEM);

	memset(b2bl_htable, 0, b2bl_hsize* sizeof(b2bl_entry_t));
	for(i= 0; i< b2bl_hsize; i++)
	{
		lock_init(&b2bl_htable[i].lock);
		b2bl_htable[i].first = NULL;
	}

	return 0;
error:
	return -1;
}

void destroy_b2bl_htable(void)
{
	int i;
	b2bl_tuple_t* tuple;

	if(!b2bl_htable)
		return;

	for(i= 0; i< b2bl_hsize; i++)
	{
		lock_destroy(&b2bl_htable[i].lock);
		tuple = b2bl_htable[i].first;

		while(tuple)
		{
			b2bl_delete(tuple, i, 0, 0);
			tuple = b2bl_htable[i].first;
		}
	}
	shm_free(b2bl_htable);
}

/* Take headers to pass on the other side:
 *	Content-Type:
 *	Allow:
 *	Supported:
 *	Require
 *	RSeq
 *	Session-Expires
 *	Min-SE
*/
#define HDR_BUF_SIZE  256
int b2b_extra_headers(struct sip_msg* msg, str* b2bl_key, str* custom_hdrs,
															str* extra_headers)
{
	char* p;
	struct hdr_field* require_hdr;
	struct hdr_field* rseq_hdr;
	struct hdr_field* subscription_state_hdr;
	struct hdr_field* hdr;
	struct hdr_field* hdrs[HDR_LST_LEN + HDR_DEFAULT_LEN];
	regmatch_t pmatch;
	int hdrs_no = 0;
	int len = 0;
	int i;
	int custom_hdrs_len = 0;
	char tmp;

	if(msg->content_type)
		hdrs[hdrs_no++] = msg->content_type;
	if(msg->supported)
		hdrs[hdrs_no++] = msg->supported;
	if(msg->allow)
		hdrs[hdrs_no++] = msg->allow;
	if(msg->proxy_require)
		hdrs[hdrs_no++] = msg->proxy_require;
	if(msg->session_expires)
		hdrs[hdrs_no++] = msg->session_expires;
	if(msg->min_se)
		hdrs[hdrs_no++] = msg->min_se;
	if(msg->event)
		hdrs[hdrs_no++] = msg->event;


	require_hdr = get_header_by_static_name( msg, "Require");
	if(require_hdr)
		hdrs[hdrs_no++] = require_hdr;

	rseq_hdr = get_header_by_static_name( msg, "RSeq");
	if(rseq_hdr)
		hdrs[hdrs_no++] = rseq_hdr;

	subscription_state_hdr = get_header_by_static_name( msg,
		"Subscription-state");
	if(subscription_state_hdr)
		hdrs[hdrs_no++] = subscription_state_hdr;

	/* add also the custom headers */
	for(i = 0; i< custom_headers_lst_len; i++)
	{
		hdr = get_header_by_name( msg, custom_headers_lst[i].s,
				custom_headers_lst[i].len);
		if(hdr)
		{
			hdrs[hdrs_no++] = hdr;
		}
	}

	if (custom_headers_re)
	{
		for (hdr=msg->headers; hdr; hdr=hdr->next) {
			tmp = hdr->name.s[hdr->name.len];
			hdr->name.s[hdr->name.len] = '\0';
			i = regexec(custom_headers_re, hdr->name.s, 1, &pmatch, 0);
			hdr->name.s[hdr->name.len] = tmp;

			if (i == 0)
			{
				/* check if added twice */
				for(i = 0; i < hdrs_no; i++)
				{
					if ( hdrs[i]->name.len == hdr->name.len &&
					strncmp(hdrs[i]->name.s, hdr->name.s, hdr->name.len)==0 )
						break;
				}
				if (i == hdrs_no) /* Doubles not found -> add it */
					hdrs[hdrs_no++] = hdr;
			}
		}
	}

	/* calculate the length*/
	for(i = 0; i< hdrs_no; i++)
		len += hdrs[i]->len;

	if(init_callid_hdr.len && msg->callid)
		len += init_callid_hdr.len +
			(int)(msg->callid->name.s+msg->callid->len-msg->callid->body.s) +
			3; /* ": " + \0 */

	if(custom_hdrs && custom_hdrs->s && custom_hdrs->len)
	{
		custom_hdrs_len = custom_hdrs->len;
		len += custom_hdrs_len;
	}

	if(len == 0) return 0;

	extra_headers->s = (char*)pkg_malloc(len);
	if(extra_headers->s == NULL)
	{
		LM_ERR("No more memory\n");
		return -1;
	}

	p = extra_headers->s;

	/* construct the headers string */
	for(i = 0; i< hdrs_no; i++)
	{
		memcpy(p, hdrs[i]->name.s, hdrs[i]->len);
		p += hdrs[i]->len;
	}
	if(custom_hdrs_len)
	{
		memcpy(p, custom_hdrs->s, custom_hdrs_len);
		p += custom_hdrs_len;
	}

	if(init_callid_hdr.s && msg->callid)
	{
		memcpy(p, init_callid_hdr.s, init_callid_hdr.len);
		p += init_callid_hdr.len;
		len = sprintf(p, ": %.*s",
			(int)(msg->callid->name.s +msg->callid->len -msg->callid->body.s),
			msg->callid->body.s);
		p += len;
	}

	extra_headers->len = p - extra_headers->s;

	return 0;
}

/* The function will return with the lock aquired if successful */
b2bl_tuple_t *b2bl_get_tuple(str *key)
{
	unsigned int hash_index, local_index;
	b2bl_tuple_t *tuple;

	if (b2bl_parse_key(key, &hash_index, &local_index) < 0)
		return NULL;

	B2BL_LOCK_GET_AUX(hash_index);

	tuple = b2bl_search_tuple_safe(hash_index, local_index);
	if (!tuple) {
		B2BL_LOCK_RELEASE_AUX(hash_index);
	}

	return tuple;
}
