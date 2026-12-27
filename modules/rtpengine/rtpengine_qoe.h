/*
 * RTPengine media quality (QoE) thresholds, events and statistics
 *
 * Copyright (C) 2026 OpenSIPS Project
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#ifndef _RTPENGINE_QOE_H
#define _RTPENGINE_QOE_H

#include "../../sr_module.h"
#include "../../statistics.h"
#include "../../pvar.h"
#include "bencode.h"
#include "rtpengine.h"

/* rtpengine.c: statistics of the current call, cached in the context */
int rtpe_fetch_stats(struct sip_msg *msg, bencode_buffer_t *retbuf,
		bencode_item_t **retdict);
void pv_handle_rtpstat(enum rtpe_stat s, str *index, pv_value_t *res,
		bencode_item_t *dict);

/* rtpengine_qoe.c */
extern int qoe_min_mos, qoe_max_jitter, qoe_max_packetloss,
	qoe_max_roundtrip, qoe_emit_updates;
extern const stat_export_t rtpe_qoe_stats[];

int rtpe_qoe_init(void);
void rtpe_qoe_destroy(void);
int w_rtpe_qoe_report(struct sip_msg *msg);
int w_rtpe_qoe_final(struct sip_msg *msg);

#endif
