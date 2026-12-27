/*
 * SDP media-security policy checks for OpenSIPS
 *
 * Copyright (C) 2026 OpenSIPS Project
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

#ifndef _MEDIA_SECURITY_H
#define _MEDIA_SECURITY_H

#include "../../parser/msg_parser.h"
#include "../../statistics.h"

extern int require_ice;
extern int require_dtls_srtp;
extern int require_rtcp_mux;
extern int require_turn_relay;
extern int allow_sdes;
extern int emit_compliant;

extern stat_var *ms_checks;
extern stat_var *ms_violations;
extern stat_var *ms_ice_sdps;
extern stat_var *ms_candidate_sdps;
extern stat_var *ms_srflx_sdps;
extern stat_var *ms_dtls_sdps;
extern stat_var *ms_relay_sdps;
extern stat_var *ms_sdes_sdps;
extern stat_var *ms_rtcp_mux_sdps;

int media_security_init(void);

int media_security_check(struct sip_msg *msg);
int media_security_profile(struct sip_msg *msg, str *profile);
int media_security_has(struct sip_msg *msg, str *feature);

#endif /* _MEDIA_SECURITY_H */
