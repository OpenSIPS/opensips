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

#ifndef _B2BE_CLUSTERING_H_
#define _B2BE_CLUSTERING_H_

#include "../clusterer/api.h"
#include "dlg.h"

/* The newest format: the early entities (the CANCEL template and the
 * destination) are replicated, and the entity storage of b2b_logic carries
 * the state of the entity. Only early entities are sent in it. */
#define B2BE_BIN_VERSION 2
/* The format of the nodes without early replication; all the other packets
 * (confirmed entities, updates, deletes, syncs) are still sent in it, so
 * that those nodes read them. */
#define B2BE_BIN_V1 1

#define REPL_ENTITY_CREATE 1
#define REPL_ENTITY_UPDATE 2
#define REPL_ENTITY_PARAM_UPDATE 3
#define REPL_ENTITY_ACK 4
#define REPL_ENTITY_DELETE 5

extern struct clusterer_binds cl_api;
extern int b2be_cluster;
extern str entities_repl_cap;

int b2be_init_clustering(void);
void replicate_entity_create(b2b_dlg_t *dlg, int etype, unsigned int hash_index,
	bin_packet_t *storage);
void replicate_entity_update(b2b_dlg_t *dlg, int etype, unsigned int hash_index,
	str *b2bl_param, int event_type, bin_packet_t *storage);
/* the two above, for a caller holding the entity's hash lock: the packet is
 * built under the lock, then sent with replicate_send() once it is released,
 * so the entity is never used unlocked; -1 when there is nothing to send */
int replicate_entity_create_pack(b2b_dlg_t *dlg, int etype,
	bin_packet_t *storage, bin_packet_t *packet);
int replicate_entity_update_pack(b2b_dlg_t *dlg, int etype, str *b2bl_param,
	int event_type, bin_packet_t *storage, bin_packet_t *packet);
void replicate_send(bin_packet_t *packet);
void replicate_entity_delete(b2b_dlg_t *dlg, int etype, unsigned int hash_index,
	bin_packet_t *storage);
/* frees the deleted keys a bucket remembers */
void b2be_gone_destroy(b2b_entry_t *bucket);

#endif /* _B2BE_CLUSTERING_H_ */
