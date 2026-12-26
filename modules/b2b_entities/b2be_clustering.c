/*
 * Copyright (C) 2020 OpenSIPS Solutions
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library under certain conditions as described in each
 * individual source file, and distribute linked combinations
 * including the two.
 * You must obey the GNU General Public License in all respects
 * for all of the code used other than OpenSSL.  If you modify
 * file(s) with this exception, you may extend this exception to your
 * version of the file(s), but you are not obligated to do so.  If you
 * do not wish to do so, delete this exception statement from your
 * version.  If you delete this exception statement from all source
 * files in the program, then also delete it here.
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 *
 *
 */

#include "../presence/hash.h"
#include "b2be_clustering.h"
#include "early.h"
#include "b2b_entities.h"
#include "b2be_db.h"
#include "../../pt.h"
#include "../../timer.h"

#define NO_REPL_CONSTANT_STRS 10

struct clusterer_binds cl_api;
str entities_repl_cap = str_init("b2be-entities-repl");

void b2be_recv_bin_packets(bin_packet_t *packet);
void b2be_cluster_event(enum clusterer_event ev, int node_id);

int b2be_init_clustering(void)
{
	if (b2be_cluster == 0)
		return 0;

	if (b2be_cluster < 0) {
		LM_ERR("Invalid 'cluster_id'!  It must be a positive integer!\n");
		return -1;
	}

	if (load_clusterer_api(&cl_api) != 0) {
		LM_ERR("failed to load clusterer API\n");
		return -1;
	}

	if (cl_api.register_capability(&entities_repl_cap, b2be_recv_bin_packets,
		b2be_cluster_event, b2be_cluster, 1, NODE_CMP_ANY) < 0) {
		LM_ERR("cannot register callbacks to clusterer module!\n");
		return -1;
	}

	if (cl_api.request_sync(&entities_repl_cap, b2be_cluster, 0) < 0)
		LM_ERR("Sync request failed\n");

	return 0;
}

static inline void bin_pack_entity_coords(bin_packet_t *packet, b2b_dlg_t *dlg,
	int etype)
{
	bin_push_int(packet, etype);

	bin_push_str(packet, &dlg->tag[0]);
	bin_push_str(packet, &dlg->tag[1]);
	bin_push_str(packet, &dlg->callid);
}

void bin_pack_entity(bin_packet_t *packet, b2b_dlg_t *dlg, int etype)
{
	bin_pack_entity_coords(packet, dlg, etype);

	bin_push_str(packet, &dlg->ruri);
	bin_push_str(packet, &dlg->from_uri);
	bin_push_str(packet, &dlg->from_dname);
	bin_push_str(packet, &dlg->to_uri);
	bin_push_str(packet, &dlg->to_dname);
	bin_push_str(packet, &dlg->route_set[0]);
	bin_push_str(packet, &dlg->route_set[1]);
	bin_push_str(packet, dlg->send_sock ?
		get_socket_internal_name(dlg->send_sock) : NULL);
	bin_push_str(packet, &dlg->logic_key);
	bin_push_str(packet, &dlg->mod_name);

	bin_push_int(packet, dlg->state);
	bin_push_int(packet, dlg->cseq[0]);
	bin_push_int(packet, dlg->cseq[1]);
	bin_push_int(packet, dlg->last_method);
	bin_push_int(packet, dlg->last_reply_code);
	bin_push_int(packet, dlg->last_invite_cseq);

	bin_push_str(packet, &dlg->contact[0]);
	bin_push_str(packet, &dlg->contact[1]);

	/* the receiver only reads the leg fields after a non-empty tag */
	if (dlg->legs && dlg->legs->tag.len) {
		bin_push_str(packet, &dlg->legs->tag);
		bin_push_int(packet, dlg->legs->cseq);
		bin_push_str(packet, &dlg->legs->contact);
		bin_push_str(packet, &dlg->legs->route_set);
	} else
		bin_push_str(packet, NULL);
}

void replicate_send(bin_packet_t *packet)
{
	int rc = cl_api.send_all(packet, b2be_cluster);

	switch (rc) {
	case CLUSTERER_CURR_DISABLED:
		LM_INFO("Current node is disabled in cluster: %d\n", b2be_cluster);
		break;
	case CLUSTERER_DEST_DOWN:
		LM_INFO("All destinations in cluster: %d are down or probing\n",
			b2be_cluster);
		break;
	case CLUSTERER_SEND_ERR:
		LM_ERR("Error sending in cluster: %d\n", b2be_cluster);
		break;
	}

	bin_free_packet(packet);
}

/* Builds the replication packet of a new entity. To be called with the
 * entity's hash lock held; the packet is then sent with replicate_send(),
 * once the lock is released. Returns -1 when there is nothing to send. */
int replicate_entity_create_pack(b2b_dlg_t *dlg, int etype,
	bin_packet_t *storage, bin_packet_t *packet)
{
	str storage_cnt_buf;

	if (dlg->replicated || dlg->deleted)
		return -1;
	dlg->replicated = 1;

	/* only an early entity needs the early fields: the rest of the packets
	 * keep the format of the first version, which older nodes read */
	if (bin_init(packet, &entities_repl_cap, REPL_ENTITY_CREATE,
		dlg->state < B2B_CONFIRMED ? B2BE_BIN_VERSION : B2BE_BIN_V1, 0) != 0) {
		LM_ERR("Failed to init bin packet\n");
		return -1;
	}

	bin_pack_entity(packet, dlg, etype);

	if (dlg->state < B2B_CONFIRMED) {
		/* an early entity: what the other node needs to CANCEL it, or
		 * to answer its caller */
		bin_push_str(packet, &dlg->early_cancel);
		bin_push_str(packet, &dlg->early_dst);
	}

	if (storage->buffer.s) {  /* the callback was called */
		bin_get_content_start(storage, &storage_cnt_buf);
		if (storage_cnt_buf.len > 0 &&  /* content has been pushed */
			bin_append_buffer(packet, &storage_cnt_buf) < 0) {
			LM_ERR("Failed to push the entity storage content into the packet\n");
			bin_free_packet(packet);
			return -1;
		}
	}

	LM_DBG("Replicating entity [%.*s] [%.*s]\n", dlg->tag[1].len, dlg->tag[1].s,
		dlg->callid.len, dlg->callid.s);
	return 0;
}

void replicate_entity_create(b2b_dlg_t *dlg, int etype, unsigned int hash_index,
	bin_packet_t *storage)
{
	bin_packet_t packet;
	b2b_table htable = (etype == B2B_SERVER) ? server_htable : client_htable;
	int rc;

	B2BE_LOCK_GET(htable, hash_index);
	rc = replicate_entity_create_pack(dlg, etype, storage, &packet);
	B2BE_LOCK_RELEASE(htable, hash_index);

	if (rc == 0)
		replicate_send(&packet);
}

/* same as replicate_entity_create_pack(), for an update */
int replicate_entity_update_pack(b2b_dlg_t *dlg, int etype, str *b2bl_param,
	int event_type, bin_packet_t *storage, bin_packet_t *packet)
{
	str storage_cnt_buf;
	int pkt_type;

	if (dlg->state < B2B_CONFIRMED || dlg->deleted)
		return -1;

	switch (event_type) {
	case -1:
		pkt_type = REPL_ENTITY_PARAM_UPDATE;
		break;
	case B2B_EVENT_ACK:
		pkt_type = REPL_ENTITY_ACK;
		break;
	case B2B_EVENT_UPDATE:
		pkt_type = REPL_ENTITY_UPDATE;
		break;
	default:
		LM_ERR("Bad entity event %d\n", event_type);
		return -1;
	}

	if (bin_init(packet, &entities_repl_cap, pkt_type, B2BE_BIN_V1, 0) < 0) {
		LM_ERR("Failed to init bin packet\n");
		return -1;
	}

	if (pkt_type == REPL_ENTITY_PARAM_UPDATE) {  /* replicate only the b2bl param update */
		bin_pack_entity_coords(packet, dlg, etype);
		bin_push_str(packet, b2bl_param);
	} else {
		bin_pack_entity(packet, dlg, etype);

		if (storage->buffer.s) {
			bin_get_content_start(storage, &storage_cnt_buf);
			if (storage_cnt_buf.len > 0 &&
				bin_append_buffer(packet, &storage_cnt_buf) < 0) {
				LM_ERR("Failed to push the entity storage content into the packet\n");
				bin_free_packet(packet);
				return -1;
			}
		}
	}

	LM_DBG("Replicating entity update [%.*s] [%.*s]\n", dlg->tag[1].len,
		dlg->tag[1].s, dlg->callid.len, dlg->callid.s);
	return 0;
}

void replicate_entity_update(b2b_dlg_t *dlg, int etype, unsigned int hash_index,
	str *b2bl_param, int event_type, bin_packet_t *storage)
{
	bin_packet_t packet;
	b2b_table htable = (etype == B2B_SERVER) ? server_htable : client_htable;
	int rc;

	B2BE_LOCK_GET(htable, hash_index);
	rc = replicate_entity_update_pack(dlg, etype, b2bl_param, event_type,
		storage, &packet);
	B2BE_LOCK_RELEASE(htable, hash_index);

	if (rc == 0)
		replicate_send(&packet);
}

void replicate_entity_delete(b2b_dlg_t *dlg, int etype, unsigned int hash_index,
	bin_packet_t *storage)
{
	int rc;
	bin_packet_t packet;
	b2b_table htable = (etype == B2B_SERVER) ? server_htable : client_htable;
	str storage_cnt_buf;

	B2BE_LOCK_GET(htable, hash_index);

	if (dlg->state != B2B_TERMINATED) {
		B2BE_LOCK_RELEASE(htable, hash_index);
		return;
	}

	if (bin_init(&packet, &entities_repl_cap, REPL_ENTITY_DELETE,
		B2BE_BIN_V1, 0) != 0) {
		LM_ERR("Failed to init bin packet\n");
		B2BE_LOCK_RELEASE(htable, hash_index);
		return;
	}

	bin_pack_entity_coords(&packet, dlg, etype);

	if (storage->buffer.s) {
		bin_get_content_start(storage, &storage_cnt_buf);
		if (storage_cnt_buf.len > 0 &&
			bin_append_buffer(&packet, &storage_cnt_buf) < 0) {
			LM_ERR("Failed to push the entity storage content into the packet\n");
			B2BE_LOCK_RELEASE(htable, hash_index);
			goto end;
		}
	}

	B2BE_LOCK_RELEASE(htable, hash_index);

	rc = cl_api.send_all(&packet, b2be_cluster);
	switch (rc) {
	case CLUSTERER_CURR_DISABLED:
		LM_INFO("Current node is disabled in cluster: %d\n", b2be_cluster);
		goto end;
	case CLUSTERER_DEST_DOWN:
		LM_INFO("All destinations in cluster: %d are down or probing\n",
			b2be_cluster);
		goto end;
	case CLUSTERER_SEND_ERR:
		LM_ERR("Error sending in cluster: %d\n", b2be_cluster);
		goto end;
	}

	LM_DBG("Replicated entity delete [%.*s] [%.*s]\n", dlg->tag[1].len, dlg->tag[1].s,
		dlg->callid.len, dlg->callid.s);

end:
	bin_free_packet(&packet);
	return;
}

static const struct socket_info *fetch_socket_info(str *addr)
{
	const struct socket_info *sock;
	if (!addr || !addr->len)
		return NULL;

	sock = parse_sock_info(addr);
	if (!sock) {
		LM_WARN("non-local socket <%.*s>...ignoring\n", addr->len, addr->s);
	}

	return sock;
}

/* The key of a server entity without the ".<leg index>" a reply on an
 * indexed early leg adds to it. A key has the prefix and four more dot
 * separated numbers. */
static str b2be_base_key(const str *key)
{
	str base = *key;
	int i, dots = 0, plain = 4;

	for (i = 0; i < b2b_key_prefix.len; i++)
		if (b2b_key_prefix.s[i] == '.')
			plain++;
	for (i = 0; i < key->len; i++)
		if (key->s[i] == '.')
			dots++;
	if (dots <= plain)
		return base;
	for (i = key->len - 1; i > 0 && key->s[i] != '.'; i--)
		if (key->s[i] < '0' || key->s[i] > '9')
			return base;
	if (i > 0 && i < key->len - 1)
		base.len = i;
	return base;
}

/* A server entity's callee tag is its key, or its key followed by
 * ".<leg index>" once a reply went out on an indexed early leg: any of
 * the forms, on either side, names the same entity. */
static int b2be_server_key_match(const str *tag, const str *key)
{
	str a, b;

	if (!tag->s || !key->s)
		return 0;
	a = b2be_base_key(tag);
	b = b2be_base_key(key);
	return a.len == b.len && !memcmp(a.s, b.s, a.len);
}

/* The entity a replicated key names. The indexes in a key are not unique:
 * entities with the same ones are told apart by the full key, which is
 * the callee tag of a server entity and the Call-ID of a client one. */
static b2b_dlg_t *b2be_search_key(b2b_table htable, unsigned int hash_index,
	unsigned int local_index, int type, const str *key)
{
	b2b_dlg_t *dlg = NULL;

	while ((dlg = b2b_search_htable_next(dlg, htable, hash_index,
			local_index)))
		if (type == B2B_SERVER ?
				b2be_server_key_match(&dlg->tag[CALLEE_LEG], key) :
				str_match(&dlg->callid, key))
			return dlg;
	return NULL;
}

/* an early entity this node holds for another one, with no transaction */
static inline int b2be_is_early_replica(const b2b_dlg_t *dlg)
{
	return dlg->early_replica && dlg->state < B2B_CONFIRMED &&
		!dlg->uac_tran && !dlg->uas_tran;
}

/* The CREATE and the DELETE of an entity are sent by the processes that
 * handled its replies, each once it released the entity, and are handled
 * here by any process: the DELETE may be handled first, or while the
 * CREATE is. A CREATE handled after the DELETE would bring back an entity
 * that nothing deletes any more, so the keys deleted lately are kept in
 * their bucket, under its lock, for this many seconds. An entity is copied
 * while it rings, so its CREATE and its DELETE can be milliseconds apart. */
#define B2BE_GONE_LIFETIME 32

struct b2be_gone {
	str key;
	unsigned int expires;
	struct b2be_gone *next;
};

static void b2be_gone_prune(b2b_entry_t *bucket)
{
	struct b2be_gone **pp = &bucket->gone, *g;
	unsigned int now = get_ticks();

	while ((g = *pp)) {
		if (g->expires <= now) {
			*pp = g->next;
			shm_free(g);
		} else {
			pp = &g->next;
		}
	}
}

static struct b2be_gone *b2be_gone_find(b2b_entry_t *bucket, int type,
	const str *key)
{
	struct b2be_gone *g;

	b2be_gone_prune(bucket);
	for (g = bucket->gone; g; g = g->next)
		if (type == B2B_SERVER ? b2be_server_key_match(&g->key, key) :
				str_match(&g->key, key))
			return g;
	return NULL;
}

/* remembers that the entity of @key was deleted */
static void b2be_gone_add(b2b_entry_t *bucket, int type, const str *key)
{
	struct b2be_gone *g;

	g = b2be_gone_find(bucket, type, key);
	if (!g) {
		g = shm_malloc(sizeof *g + key->len);
		if (!g) {
			LM_ERR("no more shm, a late copy of [%.*s] may be kept\n",
				key->len, key->s);
			return;
		}
		g->key.s = (char *)(g + 1);
		memcpy(g->key.s, key->s, key->len);
		g->key.len = key->len;
		g->next = bucket->gone;
		bucket->gone = g;
	}
	g->expires = get_ticks() + B2BE_GONE_LIFETIME;
}

void b2be_gone_destroy(b2b_entry_t *bucket)
{
	struct b2be_gone *g;

	while ((g = bucket->gone)) {
		bucket->gone = g->next;
		shm_free(g);
	}
}

static inline void unpack_update_fields(bin_packet_t *packet, b2b_dlg_t *dlg)
{
	str s;

	bin_skip_str(packet, NO_REPL_CONSTANT_STRS);

	bin_pop_int(packet, &dlg->state);
	bin_pop_int(packet, &dlg->cseq[0]);
	bin_pop_int(packet, &dlg->cseq[1]);
	bin_pop_int(packet, &dlg->last_method);
	bin_pop_int(packet, &dlg->last_reply_code);
	bin_pop_int(packet, &dlg->last_invite_cseq);

	bin_skip_str(packet, 2);

	bin_pop_str(packet, &s);
	if (s.s) {
		bin_skip_int(packet, 1);
		bin_skip_str(packet, 2);
	}
}

int receive_entity_create(bin_packet_t *packet, b2b_dlg_t *dlg, int type,
	b2b_table htable, unsigned int hash_index, unsigned int local_index)
{
	b2b_dlg_t tmp_dlg, *new_dlg = NULL, *old_dlg;
	int promote = 0;
	str early_cancel = {NULL, 0}, early_dst = {NULL, 0};
	unsigned int h_idx, l_idx;
	int rcv_type;
	str sock_str;
	str b2be_key;
	dlg_leg_t leg, *new_leg = NULL;
	int ver = get_bin_pkg_version(packet);
	int rc = 0;

	if (!dlg) {
		memset(&tmp_dlg, 0, sizeof(b2b_dlg_t));

		bin_pop_int(packet, &rcv_type);
		bin_pop_str(packet, &tmp_dlg.tag[0]);
		bin_pop_str(packet, &tmp_dlg.tag[1]);
		bin_pop_str(packet, &tmp_dlg.callid);

		if (rcv_type == B2B_SERVER) {
			htable = server_htable;
			b2be_key = tmp_dlg.tag[1];
			tmp_dlg.tag[1].s = NULL;
			tmp_dlg.tag[1].len = 0;
		} else {
			htable = client_htable;
			b2be_key = tmp_dlg.callid;
		}

		LM_DBG("Received replicated entity [%.*s]\n", b2be_key.len, b2be_key.s);

		if (b2b_parse_key(&b2be_key, b2b_table_hsize(htable),
				&h_idx, &l_idx) < 0) {
			LM_ERR("Wrong format for b2b key [%.*s]\n",
				b2be_key.len, b2be_key.s);
			return -1;
		}

		B2BE_LOCK_GET(htable, h_idx);
		dlg = b2be_search_key(htable, h_idx, l_idx, rcv_type, &b2be_key);
		if (dlg) {
			if (b2be_is_early_replica(dlg))
				/* an early replica: if this is the confirmed dialog (a
				 * create or a sync), it replaces the early one */
				promote = 1;
			else if (packet->type == SYNC_PACKET_TYPE)
				/* treat this as an UPDATE */
				unpack_update_fields(packet, dlg);
			else
				LM_DBG("Entity [%.*s] already created\n",
					b2be_key.len, b2be_key.s);

			B2BE_LOCK_RELEASE(htable, h_idx);
			if (!promote)
				return 0;
		} else {
			B2BE_LOCK_RELEASE(htable, h_idx);
		}

		hash_index = h_idx;
		local_index = l_idx;
		dlg = &tmp_dlg;
		type = rcv_type;
	} else {
		if (type == B2B_SERVER) {
			/* the key is set as the tag when the entity is inserted */
			b2be_key = dlg->tag[1];
			dlg->tag[1].s = NULL;
			dlg->tag[1].len = 0;
		} else {
			b2be_key = dlg->callid;
		}
	}

	dlg->id = local_index;

	bin_pop_str(packet, &dlg->ruri);
	bin_pop_str(packet, &dlg->from_uri);
	bin_pop_str(packet, &dlg->from_dname);
	bin_pop_str(packet, &dlg->to_uri);
	bin_pop_str(packet, &dlg->to_dname);
	bin_pop_str(packet, &dlg->route_set[0]);
	bin_pop_str(packet, &dlg->route_set[1]);
	bin_pop_str(packet, &sock_str);

	if (sock_str.s && !(dlg->send_sock = fetch_socket_info(&sock_str))) {
		LM_ERR("Replicated entity send socket doesn't match any local socket\n");
		return -1;
	}

	bin_pop_str(packet, &dlg->logic_key);
	bin_pop_str(packet, &dlg->mod_name);

	bin_pop_int(packet, &dlg->state);
	bin_pop_int(packet, &dlg->cseq[0]);
	bin_pop_int(packet, &dlg->cseq[1]);
	bin_pop_int(packet, &dlg->last_method);
	bin_pop_int(packet, &dlg->last_reply_code);
	bin_pop_int(packet, &dlg->last_invite_cseq);
	bin_pop_str(packet, &dlg->contact[0]);
	bin_pop_str(packet, &dlg->contact[1]);

	dlg->db_flag = INSERTDB_FLAG;

	memset(&leg, 0, sizeof(dlg_leg_t));

	bin_pop_str(packet, &leg.tag);

	if (leg.tag.s) {
		bin_pop_int(packet, &leg.cseq);
		bin_pop_str(packet, &leg.contact);
		bin_pop_str(packet, &leg.route_set);

		new_leg = b2b_dup_leg(&leg, SHM_MEM_TYPE);
		if (!new_leg) {
			LM_ERR("Failed to construct b2b leg structure\n");
			return -1;
		}
	}

	if (dlg->state < B2B_CONFIRMED) {
		/* only version 2 and later packets carry the early fields */
		if (ver >= B2BE_BIN_VERSION) {
			bin_pop_str(packet, &early_cancel);
			bin_pop_str(packet, &early_dst);
		}
		if (promote) {
			/* the early replica is already here, nothing new */
			if (new_leg)
				shm_free(new_leg);
			return 0;
		}
	}

	new_dlg = b2b_dlg_copy(dlg);
	if (!new_dlg) {
		LM_ERR("Failed to create new dialog structure\n");
		goto error;
	}

	if (leg.tag.s)
		new_dlg->legs = new_leg;

	if (dlg->state < B2B_CONFIRMED &&
		b2b_early_set(new_dlg, type, &early_cancel, &early_dst) < 0) {
		LM_ERR("Failed to store the early entity\n");
		b2b_early_free(new_dlg);
		goto error;
	}

	B2BE_LOCK_GET(htable, hash_index);

	/* the entity was looked up without the lock held: it may have been
	 * deleted since (or before, see b2be_gone_add()), or created or
	 * confirmed by another process */
	if (b2be_gone_find(&htable[hash_index], type, &b2be_key)) {
		LM_DBG("Entity [%.*s] already deleted, dropping its copy\n",
			b2be_key.len, b2be_key.s);
		B2BE_LOCK_RELEASE(htable, hash_index);
		goto drop;
	}
	old_dlg = b2be_search_key(htable, hash_index, local_index, type,
		&b2be_key);
	if (promote ? !old_dlg || !b2be_is_early_replica(old_dlg) : !!old_dlg) {
		LM_DBG("Entity [%.*s] already %s, dropping this copy\n",
			b2be_key.len, b2be_key.s, old_dlg ? "created" : "gone");
		B2BE_LOCK_RELEASE(htable, hash_index);
		goto drop;
	}

	if (promote) {
		if (old_dlg->ref) {
			LM_WARN("Early entity [%.*s] is in use, not replacing it\n",
				b2be_key.len, b2be_key.s);
			B2BE_LOCK_RELEASE(htable, hash_index);
			goto error;
		}
		/* the logic stays attached to the entity */
		new_dlg->b2b_cback = old_dlg->b2b_cback;
		new_dlg->param = old_dlg->param;
		new_dlg->free_param = old_dlg->free_param;
		old_dlg->free_param = NULL;
		b2b_delete_record(old_dlg, htable, hash_index);
	}

	/* an early entity is not written to the database (as on the node that
	 * owns it): the row of the confirmed one is the only one */
	if (!b2b_htable_insert(htable, new_dlg, hash_index, &b2be_key,
		type, 1, new_dlg->state >= B2B_CONFIRMED, 0)) {
		B2BE_LOCK_RELEASE(htable, hash_index);
		LM_ERR("Failed to insert new record\n");
		goto error;
	}

	htable[hash_index].locked_by = process_no;
	b2b_run_cb(new_dlg, hash_index, type, B2BCB_RECV_EVENT, B2B_EVENT_CREATE,
		packet, B2BCB_BACKEND_CLUSTER);
	htable[hash_index].locked_by = -1;

	B2BE_LOCK_RELEASE(htable, hash_index);

	return 0;

error:
	rc = -1;
drop:
	if (new_leg)
		shm_free(new_leg);
	if (new_dlg) {
		b2b_early_free(new_dlg);
		if (new_dlg->logic_key.s)
			shm_free(new_dlg->logic_key.s);
		shm_free(new_dlg);
	}
	return rc;
}

static inline int recv_b2bl_param_update(bin_packet_t *packet, b2b_dlg_t *dlg)
{
	str logic_key;

	bin_pop_str(packet, &logic_key);
	if (shm_str_sync(&dlg->logic_key, &logic_key) < 0) {
		LM_ERR("cannot duplicate logic key!\n");
		return -1;
	}

	return 0;
}

int receive_entity_update(bin_packet_t *packet)
{
	b2b_dlg_t tmp_dlg, *dlg;
	unsigned int hash_index, local_index;
	int type;
	str b2be_key;
	b2b_table htable;
	int rc = 0;

	memset(&tmp_dlg, 0, sizeof(b2b_dlg_t));

	bin_pop_int(packet, &type);
	bin_pop_str(packet, &tmp_dlg.tag[0]);
	bin_pop_str(packet, &tmp_dlg.tag[1]);
	bin_pop_str(packet, &tmp_dlg.callid);

	if (type == B2B_SERVER) {
		htable = server_htable;
		b2be_key = tmp_dlg.tag[1];
		tmp_dlg.tag[1].s = NULL;
		tmp_dlg.tag[1].len = 0;
	} else {
		htable = client_htable;
		b2be_key = tmp_dlg.callid;
	}

	LM_DBG("Received replicated update for entity [%.*s]\n",
		b2be_key.len, b2be_key.s);

	if (b2b_parse_key(&b2be_key, b2b_table_hsize(htable),
			&hash_index, &local_index) < 0) {
		LM_ERR("Wrong format for b2b key [%.*s]\n", b2be_key.len, b2be_key.s);
		return -1;
	}

	B2BE_LOCK_GET(htable, hash_index);

	dlg = b2be_search_key(htable, hash_index, local_index, type, &b2be_key);
	if (!dlg) {
		LM_DBG("Entity [%.*s] not found\n", b2be_key.len, b2be_key.s);
		B2BE_LOCK_RELEASE(htable, hash_index);

		if (packet->type == REPL_ENTITY_UPDATE) {
			/* receive_entity_create() takes the key of a server entity
			 * from here */
			if (type == B2B_SERVER)
				tmp_dlg.tag[1] = b2be_key;
			return receive_entity_create(packet, &tmp_dlg, type, htable,
				hash_index, local_index);
		} else
			return 0;
	}

	if (dlg->state == B2B_TERMINATED) {
		B2BE_LOCK_RELEASE(htable, hash_index);
		return 0;
	}

	if (packet->type != REPL_ENTITY_PARAM_UPDATE) {
		unpack_update_fields(packet, dlg);

		htable[hash_index].locked_by = process_no;
		if ((rc = b2b_run_cb(dlg, hash_index, type, B2BCB_RECV_EVENT,
			packet->type == REPL_ENTITY_UPDATE ? B2B_EVENT_UPDATE : B2B_EVENT_ACK,
			packet, B2BCB_BACKEND_CLUSTER)) != 0) {
			lock_release(&htable[hash_index].lock);
			return rc == -1 ? -1 : 0;
		}
		htable[hash_index].locked_by = -1;
	} else {
		rc = recv_b2bl_param_update(packet, dlg);
	}

	UPDATE_DBFLAG(dlg);
	if (b2be_db_mode == WRITE_THROUGH && b2be_db_update(dlg, type) < 0)
		LM_ERR("Failed to update in database\n");

	B2BE_LOCK_RELEASE(htable, hash_index);

	return rc;
}

int receive_entity_delete(bin_packet_t *packet)
{
	b2b_dlg_t *dlg;
	unsigned int hash_index, local_index;
	int type;
	str *b2be_key;
	b2b_table htable;
	str callid, tag0, tag1;
	int rc;

	bin_pop_int(packet, &type);
	bin_pop_str(packet, &tag0);
	bin_pop_str(packet, &tag1);
	bin_pop_str(packet, &callid);

	if (type == B2B_SERVER) {
		htable = server_htable;
		b2be_key = &tag1;
	} else {
		htable = client_htable;
		b2be_key = &callid;
	}

	LM_DBG("Received replicated delete for entity [%.*s]\n",
		b2be_key->len, b2be_key->s);

	if (b2b_parse_key(b2be_key, b2b_table_hsize(htable),
			&hash_index, &local_index) < 0) {
		LM_ERR("Wrong format for b2b key [%.*s]\n", b2be_key->len, b2be_key->s);
		return -1;
	}

	B2BE_LOCK_GET(htable, hash_index);

	/* a CREATE of this entity may still be on its way */
	b2be_gone_add(&htable[hash_index], type, b2be_key);

	dlg = b2be_search_key(htable, hash_index, local_index, type, b2be_key);
	if (!dlg) {
		LM_DBG("Entity [%.*s] not found\n", b2be_key->len, b2be_key->s);
		B2BE_LOCK_RELEASE(htable, hash_index);

		return 0;
	}

	htable[hash_index].locked_by = process_no;
	if ((rc = b2b_run_cb(dlg, hash_index, type, B2BCB_RECV_EVENT, B2B_EVENT_DELETE,
		packet, B2BCB_BACKEND_CLUSTER)) != 0) {
		htable[hash_index].locked_by = -1;
		lock_release(&htable[hash_index].lock);
		return rc == -1 ? -1 : 0;
	}
	htable[hash_index].locked_by = -1;

	b2b_entity_db_delete(type, dlg);
	b2b_delete_record(dlg, htable, hash_index);

	B2BE_LOCK_RELEASE(htable, hash_index);

	return 0;
}

void b2be_recv_bin_packets(bin_packet_t *pkt)
{
	int rc;

	LM_DBG("received a binary packet [%d]!\n", pkt->type);

	switch (pkt->type) {
	case REPL_ENTITY_CREATE:
		ensure_bin_version2(pkt, B2BE_BIN_V1, B2BE_BIN_VERSION);

		rc = receive_entity_create(pkt, NULL, B2B_NONE, NULL, 0, 0);
		break;
	case REPL_ENTITY_UPDATE:
	case REPL_ENTITY_PARAM_UPDATE:
	case REPL_ENTITY_ACK:
		ensure_bin_version2(pkt, B2BE_BIN_V1, B2BE_BIN_VERSION);

		rc = receive_entity_update(pkt);
		break;
	case REPL_ENTITY_DELETE:
		ensure_bin_version2(pkt, B2BE_BIN_V1, B2BE_BIN_VERSION);

		rc = receive_entity_delete(pkt);
		break;
	case SYNC_PACKET_TYPE:
		ensure_bin_version2(pkt, B2BE_BIN_V1, B2BE_BIN_VERSION);

		while (cl_api.sync_chunk_iter(pkt))
			if (receive_entity_create(pkt, NULL, B2B_NONE, NULL, 0, 0) < 0) {
				LM_ERR("Failed to process sync packet\n");
				return;
			}
		rc = 0;
		break;
	default:
		rc = -1;
		LM_ERR("invalid usrloc binary packet type: %d\n", pkt->type);
	}

	if (rc != 0)
		LM_ERR("failed to process binary packet!\n");
}

static int pack_entities_sync(bin_packet_t **sync_packet, int node_id,
	b2b_table htable, unsigned int hsize, int etype, bin_packet_t *storage,
	int *free_prev)
{
	int i;
	b2b_dlg_t *dlg;
	str storage_cnt_buf;
	int rc;

	storage->buffer.s = NULL;

	for (i = 0; i < hsize; i++) {
		B2BE_LOCK_GET(htable, i);

		for (dlg = htable[i].first; dlg; dlg = dlg->next) {
			if (dlg->state < B2B_CONFIRMED)
				continue;

			if (*free_prev && storage->buffer.s)
				bin_free_packet(storage);

			*sync_packet = cl_api.sync_chunk_start(&entities_repl_cap,
				b2be_cluster, node_id, B2BE_BIN_V1);
			if (!*sync_packet) {
				B2BE_LOCK_RELEASE(htable, i);
				return -1;
			}

			rc = b2b_run_cb(dlg, i, etype, B2BCB_TRIGGER_EVENT, B2B_EVENT_CREATE,
				storage, serialize_backend);
			if (rc == -1) {
				lock_release(&htable[i].lock);
				return -1;
			} else if (rc == 1) {
				/* the entity was deleted while the callback ran unlocked:
				 * the lock is held again, but dlg->next is gone with it */
				break;
			}

			bin_pack_entity(*sync_packet, dlg, etype);

			if (storage->buffer.s) {  /* the callback was called */
				bin_get_content_start(storage, &storage_cnt_buf);
				if (storage_cnt_buf.len > 0 &&  /* content has been pushed */
					bin_append_buffer(*sync_packet, &storage_cnt_buf) < 0) {
					LM_ERR("Failed to push the entity storage content into the packet\n");
					B2BE_LOCK_RELEASE(htable, i);
					return -1;
				}
			}

			*free_prev = 1;
		}

		B2BE_LOCK_RELEASE(htable, i);
	}

	return 0;
}

static int receive_sync_request(int node_id)
{
	bin_packet_t *sync_packet = NULL;
	int free_prev = 0;
	bin_packet_t storage;

	if (pack_entities_sync(&sync_packet, node_id, server_htable, server_hsize,
		B2B_SERVER, &storage, &free_prev) < 0) {
		LM_ERR("Failed to pack sever entities for sync\n");
		return -1;
	}
	if (pack_entities_sync(&sync_packet, node_id, client_htable, client_hsize,
		B2B_CLIENT, &storage, &free_prev) < 0) {
		LM_ERR("Failed to pack client entities for sync\n");
		return -1;
	}

	if (free_prev && storage.buffer.s)
		bin_free_packet(&storage);

	return 0;
}

void b2be_cluster_event(enum clusterer_event ev, int node_id)
{
	if (ev == SYNC_REQ_RCV && receive_sync_request(node_id) < 0)
		LM_ERR("Failed to send sync data to node: %d\n", node_id);
}
