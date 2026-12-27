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

#include <string.h>

#include "../../dprint.h"
#include "../../locking.h"
#include "../../mem/shm_mem.h"
#include "../../parser/msg_parser.h"
#include "../../evi/evi_modules.h"
#include "../../evi/evi_params.h"

#include "rtpengine_qoe.h"

#define QOE_HAVE_MOS        (1U << 0)
#define QOE_HAVE_JITTER     (1U << 1)
#define QOE_HAVE_PACKETLOSS (1U << 2)
#define QOE_HAVE_ROUNDTRIP  (1U << 3)

/* a metric RTPengine did not report (e.g. no RTCP yet) is -1 */
struct qoe_sample {
	long mos;
	long jitter;
	long packetloss;
	long roundtrip;
};

struct qoe_snapshot {
	unsigned long mos;
	unsigned long jitter;
	unsigned long packetloss;
	unsigned long roundtrip;
	unsigned int available_mask;
};

/* RTPengine's MOS values are represented in tenths: 35 means MOS 3.5. */
int qoe_min_mos = 35;
/* Negative thresholds disable the respective degradation check. */
int qoe_max_jitter = -1;
int qoe_max_packetloss = -1;
int qoe_max_roundtrip = -1;
int qoe_emit_updates = 1;

static stat_var *reports;
static stat_var *invalid_reports;
static stat_var *incomplete_reports;
static stat_var *degraded_reports;
static stat_var *final_reports;
static struct qoe_snapshot *last_values;
static gen_lock_t *last_values_lock;

static event_id_t ev_update = EVI_ERROR;
static event_id_t ev_bad = EVI_ERROR;
static event_id_t ev_final = EVI_ERROR;

static str ev_update_name = str_init("E_RTPENGINE_QOE_UPDATE");
static str ev_bad_name = str_init("E_RTPENGINE_QOE_DEGRADED");
static str ev_final_name = str_init("E_RTPENGINE_QOE_FINAL");

static str p_callid = str_init("callid");
static str p_mos = str_init("mos");
static str p_jitter = str_init("jitter");
static str p_packetloss = str_init("packetloss");
static str p_roundtrip = str_init("roundtrip");
static str p_reason = str_init("reason");

static unsigned long stat_last(size_t off)
{
	unsigned long v;

	if (!last_values || !last_values_lock)
		return 0;
	lock_get(last_values_lock);
	v = *(unsigned long *)((char *)last_values + off);
	lock_release(last_values_lock);
	return v;
}

static unsigned long stat_last_mos(void *unused)
{
	return stat_last(offsetof(struct qoe_snapshot, mos));
}

static unsigned long stat_last_jitter(void *unused)
{
	return stat_last(offsetof(struct qoe_snapshot, jitter));
}

static unsigned long stat_last_packetloss(void *unused)
{
	return stat_last(offsetof(struct qoe_snapshot, packetloss));
}

static unsigned long stat_last_roundtrip(void *unused)
{
	return stat_last(offsetof(struct qoe_snapshot, roundtrip));
}

static unsigned long stat_last_available_mask(void *unused)
{
	unsigned long v;

	if (!last_values || !last_values_lock)
		return 0;
	lock_get(last_values_lock);
	v = last_values->available_mask;
	lock_release(last_values_lock);
	return v;
}

const stat_export_t rtpe_qoe_stats[] = {
	{"qoe_reports", 0, &reports},
	{"qoe_invalid_reports", 0, &invalid_reports},
	{"qoe_incomplete_reports", 0, &incomplete_reports},
	{"qoe_degraded_reports", 0, &degraded_reports},
	{"qoe_final_reports", 0, &final_reports},
	{"qoe_last_mos", STAT_IS_FUNC, (stat_var **)stat_last_mos},
	{"qoe_last_jitter", STAT_IS_FUNC, (stat_var **)stat_last_jitter},
	{"qoe_last_packetloss", STAT_IS_FUNC, (stat_var **)stat_last_packetloss},
	{"qoe_last_roundtrip", STAT_IS_FUNC, (stat_var **)stat_last_roundtrip},
	{"qoe_last_available_mask", STAT_IS_FUNC,
		(stat_var **)stat_last_available_mask},
	{0, 0, 0}
};

/* the "<stat>-average" value of the whole call, -1 when RTPengine has none */
static long qoe_stat(bencode_item_t *dict, enum rtpe_stat s)
{
	pv_value_t res;

	pv_handle_rtpstat(s, NULL, &res, dict);
	return (res.flags & PV_VAL_NULL) ? -1 : res.ri;
}

static void qoe_read_sample(bencode_item_t *dict, struct qoe_sample *s)
{
	s->mos = qoe_stat(dict, STAT_MOS_AVERAGE);
	s->jitter = qoe_stat(dict, STAT_JITTER_AVERAGE);
	s->packetloss = qoe_stat(dict, STAT_PACKETLOSS_AVERAGE);
	s->roundtrip = qoe_stat(dict, STAT_ROUNDTRIP_AVERAGE);
}

static int qoe_metrics_in_range(const struct qoe_sample *s)
{
	if (s->mos < -1 || s->jitter < -1 || s->packetloss < -1 || s->roundtrip < -1)
		return 0;
	if (s->mos > 50 || s->packetloss > 100)
		return 0;
	return 1;
}

static void update_last_values(const struct qoe_sample *s)
{
	unsigned int mask = 0;

	if (!last_values || !last_values_lock)
		return;
	lock_get(last_values_lock);
	last_values->mos = s->mos >= 0 ? (unsigned long)s->mos : 0;
	last_values->jitter = s->jitter >= 0 ? (unsigned long)s->jitter : 0;
	last_values->packetloss = s->packetloss >= 0 ? (unsigned long)s->packetloss : 0;
	last_values->roundtrip = s->roundtrip >= 0 ? (unsigned long)s->roundtrip : 0;
	if (s->mos >= 0) mask |= QOE_HAVE_MOS;
	if (s->jitter >= 0) mask |= QOE_HAVE_JITTER;
	if (s->packetloss >= 0) mask |= QOE_HAVE_PACKETLOSS;
	if (s->roundtrip >= 0) mask |= QOE_HAVE_ROUNDTRIP;
	last_values->available_mask = mask;
	lock_release(last_values_lock);
}

static int qoe_reason(const struct qoe_sample *s, str *reason)
{
	static str mos_reason = str_init("mos");
	static str jitter_reason = str_init("jitter");
	static str loss_reason = str_init("packetloss");
	static str rtt_reason = str_init("roundtrip");

	if (qoe_min_mos >= 0 && s->mos >= 0 && s->mos < qoe_min_mos) {
		*reason = mos_reason;
		return 1;
	}
	if (qoe_max_jitter >= 0 && s->jitter >= 0 && s->jitter > qoe_max_jitter) {
		*reason = jitter_reason;
		return 1;
	}
	if (qoe_max_packetloss >= 0 && s->packetloss >= 0 &&
			s->packetloss > qoe_max_packetloss) {
		*reason = loss_reason;
		return 1;
	}
	if (qoe_max_roundtrip >= 0 && s->roundtrip >= 0 &&
			s->roundtrip > qoe_max_roundtrip) {
		*reason = rtt_reason;
		return 1;
	}
	return 0;
}

/* an available metric is sent as an integer, an unavailable one as "null" */
static int qoe_param_add(evi_params_p p, str *name, long value)
{
	static str unavailable = str_init("null");
	int v = value;

	if (value < 0)
		return evi_param_add_str(p, name, &unavailable);
	return evi_param_add_int(p, name, &v);
}

static int raise_qoe_event(event_id_t event, str *callid,
		const struct qoe_sample *s, str *reason)
{
	evi_params_p p;

	if (event == EVI_ERROR || !evi_probe_event(event))
		return 0;
	p = evi_get_params();
	if (!p)
		return -1;
	if (evi_param_add_str(p, &p_callid, callid) < 0 ||
		qoe_param_add(p, &p_mos, s->mos) < 0 ||
		qoe_param_add(p, &p_jitter, s->jitter) < 0 ||
		qoe_param_add(p, &p_packetloss, s->packetloss) < 0 ||
		qoe_param_add(p, &p_roundtrip, s->roundtrip) < 0 ||
		(reason && evi_param_add_str(p, &p_reason, reason) < 0)) {
		evi_free_params(p);
		return -1;
	}
	if (evi_raise_event(event, p) < 0) {
		LM_ERR("failed to raise RTPengine QoE event\n");
		return -1;
	}
	return 0;
}

static int qoe_process(struct sip_msg *msg, int final)
{
	bencode_buffer_t bencbuf;
	bencode_item_t *dict;
	struct qoe_sample s;
	str callid, reason = STR_NULL;
	int rc, degraded;

	if (get_callid(msg, &callid) < 0 || callid.len == 0) {
		LM_ERR("RTPengine QoE report requires a Call-ID\n");
		update_stat(invalid_reports, 1);
		return -1;
	}

	rc = rtpe_fetch_stats(msg, &bencbuf, &dict);
	if (rc < 0) {
		LM_ERR("could not query RTPengine statistics for this call\n");
		update_stat(invalid_reports, 1);
		return -1;
	}
	qoe_read_sample(dict, &s);
	if (!rc)
		bencode_buffer_free(&bencbuf);

	if (!qoe_metrics_in_range(&s)) {
		LM_ERR("invalid RTPengine QoE sample; expected non-negative "
			"integers, MOS 0..50 and packet loss 0..100 percent\n");
		update_stat(invalid_reports, 1);
		return -1;
	}

	update_stat(reports, 1);
	if (s.mos < 0 || s.jitter < 0 || s.packetloss < 0 || s.roundtrip < 0)
		update_stat(incomplete_reports, 1);
	if (final)
		update_stat(final_reports, 1);
	update_last_values(&s);

	degraded = qoe_reason(&s, &reason);
	if (degraded) {
		update_stat(degraded_reports, 1);
		raise_qoe_event(ev_bad, &callid, &s, &reason);
	}
	if (qoe_emit_updates && !final)
		raise_qoe_event(ev_update, &callid, &s, degraded ? &reason : NULL);
	if (final)
		raise_qoe_event(ev_final, &callid, &s, degraded ? &reason : NULL);

	return degraded ? 2 : 1;
}

int w_rtpe_qoe_report(struct sip_msg *msg)
{
	return qoe_process(msg, 0);
}

int w_rtpe_qoe_final(struct sip_msg *msg)
{
	return qoe_process(msg, 1);
}

#ifdef UNIT_TESTS
int rtpe_qoe_test_sample_valid(long mos, long jitter, long packetloss,
	long roundtrip)
{
	struct qoe_sample s = { mos, jitter, packetloss, roundtrip };

	return qoe_metrics_in_range(&s);
}

/* decodes an RTPengine "query" reply and returns its average metrics */
int rtpe_qoe_test_read(const char *bencoded, long out[4])
{
	bencode_buffer_t buf;
	bencode_item_t *dict;
	struct qoe_sample s;

	if (bencode_buffer_init(&buf) < 0)
		return -1;
	dict = bencode_decode_expect(&buf, bencoded, strlen(bencoded),
			BENCODE_DICTIONARY);
	if (!dict) {
		bencode_buffer_free(&buf);
		return -1;
	}
	qoe_read_sample(dict, &s);
	bencode_buffer_free(&buf);
	out[0] = s.mos;
	out[1] = s.jitter;
	out[2] = s.packetloss;
	out[3] = s.roundtrip;
	return 0;
}

int rtpe_qoe_test_reason(long mos, long jitter, long packetloss,
	long roundtrip, int test_min_mos, int test_max_jitter,
	int test_max_packetloss, int test_max_roundtrip)
{
	struct qoe_sample s = { mos, jitter, packetloss, roundtrip };
	int old_min_mos = qoe_min_mos;
	int old_max_jitter = qoe_max_jitter;
	int old_max_packetloss = qoe_max_packetloss;
	int old_max_roundtrip = qoe_max_roundtrip;
	str reason = STR_NULL;
	int rc;

	qoe_min_mos = test_min_mos;
	qoe_max_jitter = test_max_jitter;
	qoe_max_packetloss = test_max_packetloss;
	qoe_max_roundtrip = test_max_roundtrip;

	rc = qoe_reason(&s, &reason);

	qoe_min_mos = old_min_mos;
	qoe_max_jitter = old_max_jitter;
	qoe_max_packetloss = old_max_packetloss;
	qoe_max_roundtrip = old_max_roundtrip;

	if (!rc)
		return 0;
	if (reason.len == 3 && !memcmp(reason.s, "mos", 3))
		return 1;
	if (reason.len == 6 && !memcmp(reason.s, "jitter", 6))
		return 2;
	if (reason.len == 10 && !memcmp(reason.s, "packetloss", 10))
		return 3;
	if (reason.len == 9 && !memcmp(reason.s, "roundtrip", 9))
		return 4;
	return -1;
}
#endif

int rtpe_qoe_init(void)
{
	if (qoe_min_mos > 50) {
		LM_ERR("qoe_min_mos must use RTPengine MOS units (0..50), "
			"or a negative value to disable\n");
		return -1;
	}
	if (qoe_max_packetloss > 100) {
		LM_ERR("qoe_max_packetloss must be 0..100 percent, "
			"or a negative value to disable\n");
		return -1;
	}

	last_values = shm_malloc(sizeof(*last_values));
	if (!last_values) {
		LM_ERR("no shared memory for the QoE snapshot\n");
		return -1;
	}
	memset(last_values, 0, sizeof(*last_values));

	last_values_lock = lock_alloc();
	if (!last_values_lock || !lock_init(last_values_lock)) {
		LM_ERR("failed to initialize the QoE snapshot lock\n");
		if (last_values_lock)
			lock_dealloc(last_values_lock);
		last_values_lock = NULL;
		shm_free(last_values);
		last_values = NULL;
		return -1;
	}

	ev_update = evi_publish_event(ev_update_name);
	ev_bad = evi_publish_event(ev_bad_name);
	ev_final = evi_publish_event(ev_final_name);
	if (ev_update == EVI_ERROR || ev_bad == EVI_ERROR || ev_final == EVI_ERROR) {
		LM_ERR("failed to publish the QoE events\n");
		rtpe_qoe_destroy();
		return -1;
	}
	return 0;
}

void rtpe_qoe_destroy(void)
{
	if (last_values_lock) {
		lock_destroy(last_values_lock);
		lock_dealloc(last_values_lock);
		last_values_lock = NULL;
	}
	if (last_values) {
		shm_free(last_values);
		last_values = NULL;
	}
}
