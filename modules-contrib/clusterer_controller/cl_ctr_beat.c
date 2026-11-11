/*
 * clusterer_controller - heartbeats: every member multicasts its ALIVE each
 * second, with its links and capability states; who is heard decides who is up
 *
 * Copyright (C) 2026 Yury Kirsanov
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
 *
 */

#include "cl_ctr.h"
#include "cl_ctr_caps.h"
#include "cl_ctr_data.h"
#include "node_info.h"
#include "clusterer.h"
#include "clusterer_ctrl.h"

typedef struct {
    uint16_t id;
    uint8_t  heard;
    char     ip[CL_CTR_MAX_IP_LEN + 1];
} cl_ctr_heard_chg_t;

/* who is heard: silent past dead_ms is gone.  Losing many members at once
 * means this node is the slow one, so it waits longer instead (Lifeguard) */
static void cl_ctr_heard_round(cl_ctr_cluster_t *cl)
{
    static cl_ctr_heard_chg_t chg[CL_CTR_MAX_PEERS];
    long long now = cl_ctr_now_ms();
    int       i, n = 0, lost = 0, live = 0, suspect, stretched = 0;

    if (cl->dead_ms < CL_CTR_DEAD_MS)
        cl->dead_ms = CL_CTR_DEAD_MS;

    lock_start_write(cl->peers->lock);
    for (i = 0; i < cl->peers->count; i++) {
        cl_ctr_peer_t *e = &cl->peers->entries[i];
        uint8_t        h;

        if (e->node_id == 0 || strcmp(e->ip, my_ip) == 0)
            continue;
        /* announced, not heard yet: its silence counts from now */
        if (!e->heard_ms)
            e->heard_ms = now;
        h = (now - e->heard_ms < cl->dead_ms) ? CL_CTR_HEARD_YES : CL_CTR_HEARD_NO;
        /* first look: clusterer took it as heard when it was added */
        if (e->heard == CL_CTR_HEARD_UNSET)
            e->heard = CL_CTR_HEARD_YES;
        live += (e->heard == CL_CTR_HEARD_YES);
        if (h == e->heard)
            continue;
        lost += (h == CL_CTR_HEARD_NO);
        chg[n].id    = e->node_id;
        chg[n].heard = h;
        snprintf(chg[n].ip, sizeof chg[n].ip, "%s", e->ip);
        n++;
    }

    suspect = (lost >= CL_CTR_SUSPECT_MIN && lost * 2 >= live);
    if (suspect && cl->dead_ms < CL_CTR_DEAD_MAX_MS) {
        cl->dead_ms *= 2;
        if (cl->dead_ms > CL_CTR_DEAD_MAX_MS)
            cl->dead_ms = CL_CTR_DEAD_MAX_MS;
        stretched = 1;
    }
    if (lost || suspect) {
        cl->dead_clean = 0;
    } else if (cl->dead_ms > CL_CTR_DEAD_MS &&
               ++cl->dead_clean >= CL_CTR_DEAD_RELAX_ROUNDS) {
        cl->dead_ms /= 2;
        if (cl->dead_ms < CL_CTR_DEAD_MS)
            cl->dead_ms = CL_CTR_DEAD_MS;
        cl->dead_clean = 0;
    }

    /* stretched: the members just lost are kept for the longer wait */
    for (i = 0; i < n; ) {
        if (stretched && chg[i].heard == CL_CTR_HEARD_NO) {
            chg[i] = chg[--n];
            continue;
        }
        i++;
    }
    for (i = 0; i < n; i++) {
        cl_ctr_peer_t *e = cl_ctr_peer_by_ip_locked(cl, chg[i].ip);
        if (e)
            e->heard = chg[i].heard;
    }
    lock_stop_write(cl->peers->lock);

    if (stretched)
        LM_WARN("clusterer_controller: [cluster %d] %d of %d members went "
                "silent at once - this node is more likely the slow one; "
                "waiting up to %d ms for them before reporting them down\n",
                cl->cluster_id, lost, live, cl->dead_ms);

    for (i = 0; i < n; i++) {
        int yes = (chg[i].heard == CL_CTR_HEARD_YES);

        LM_INFO("clusterer_controller: [cluster %d] node %u (%s) %s\n",
                cl->cluster_id, chg[i].id, chg[i].ip,
                yes ? "is heard again" : "went silent - reported down");
        if (clctl_loaded)
            clusterer_ctrl_set_heard(cl->cluster_id, chg[i].id, yes);
    }
}

/* every second while ACTIVE */
void cl_ctr_beat(cl_ctr_cluster_t *cl)
{
    cl_ctr_ready_round(cl);
    if (cl->have_session_key)
        cl_ctr_send_alive(cl->sock, cl);
    /* a re-join request nobody answered: forgotten, so its cause asks again */
    if (cl->join_pending) {
        long long now = cl_ctr_now_ms();

        if (!cl->join_pending_ms) {
            cl->join_pending_ms = now;
        } else if (now - cl->join_pending_ms >= CL_CTR_REJOIN_RETRY_MS) {
            cl->join_pending    = 0;
            cl->join_pending_ms = 0;
        }
    } else {
        cl->join_pending_ms = 0;
        /* a superior master asked for its key and queued or not heard: again,
         * while its beacons keep coming */
        if (cl->merge_to[0]) {
            if (cl_ctr_now_ms() - cl->merge_asked_ms >= CL_CTR_MERGE_ASK_MS) {
                cl->merge_to[0] = '\0';
            } else {
                cl->join_pending = 1;
                cl_ctr_send_join_req(cl->sock, cl);
            }
        }
    }
    /* back from full maintenance: nothing was replicated to it meanwhile */
    if (cl->maint_resync_ms && cl_ctr_now_ms() >= cl->maint_resync_ms) {
        cl->maint_resync_ms = 0;
        LM_INFO("clusterer_controller: [cluster %d] this node left full "
                "maintenance - syncing its data again\n", cl->cluster_id);
        if (clctl_loaded)
            clusterer_ctrl_resync_from(cl->cluster_id, 0);
    }
    /* an election held on its peers' word: the master stays in the window
     * between the watchdog rounds, however short the window is */
    if (cl->hold_since_ms && cl->probe_master[0]) {
        time_t t = cl_ctr_now();
        int    k;

        lock_start_write(cl->peers->lock);
        /* only the master still followed, and only as long as a hold may last:
         * once another is elected the old one must age out */
        if (strcmp(cl->peers->last_master, cl->probe_master) != 0 ||
                cl_ctr_i_am_master_locked(cl) ||
                cl_ctr_now_ms() - cl->hold_since_ms >
                    (CL_CTR_PROBE_HOLD_MAX_S + 1) * 1000LL) {
            cl->hold_since_ms = 0;
        } else {
            for (k = 0; k < cl->peers->count; k++)
                if (strcmp(cl->peers->entries[k].ip, cl->probe_master) == 0 &&
                        cl->peers->entries[k].is_master)
                    cl->peers->entries[k].last_seen = t;
        }
        lock_stop_write(cl->peers->lock);
    }
    cl_ctr_heard_round(cl);
    cl_ctr_data_round(cl);
}

/* the enabled capabilities to be synced that are not, and their names in @why */
static int cl_ctr_unsynced(int cluster_id, char *why, int why_sz)
{
    cluster_info_t   *c;
    struct local_cap *cap;
    int               n = 0, len = 0;

    why[0] = '\0';
    if (!clctl_loaded || !cl_list_lock)
        return 0;
    lock_start_read(cl_list_lock);
    c = get_cluster_by_id(cluster_id);
    for (cap = c ? c->capabilities : NULL; cap; cap = cap->next) {
        int st;

        lock_get(c->lock);
        st = cap->flags;
        lock_release(c->lock);
        if ((st & (CAP_STATE_ENABLED | CAP_SYNC_WANTED | CAP_STATE_OK))
                != (CAP_STATE_ENABLED | CAP_SYNC_WANTED))
            continue;
        if (len < why_sz)
            len += snprintf(why + len, why_sz - len, "%s%.*s", n ? ", " : "",
                            cap->reg.name.len, cap->reg.name.s);
        n++;
    }
    lock_stop_read(cl_list_lock);
    return n;
}

/* READY, said in every ALIVE: a member, online, in no maintenance, heard by the
 * master and synced once since.  A later resync does not end it: that would
 * take a node out of the election for a moment's work */
void cl_ctr_ready_round(cl_ctr_cluster_t *cl)
{
    long long      now = cl_ctr_now_ms();
    cl_ctr_peer_t *me;
    char           why[160];
    int            fit, was = cl->ready;

    lock_start_read(cl->peers->lock);
    if (cl_ctr_i_am_master_locked(cl))
        cl->listed = 1;
    me  = cl_ctr_peer_by_ip_locked(cl, my_ip);
    fit = cl->peers->node_state == CL_CTR_NODE_ACTIVE && me && me->node_id &&
          !CL_CTR_NO_ROLE(me) && cl->listed && !cl->unheard && !cl->maint_resync_ms;
    lock_stop_read(cl->peers->lock);

    if (!fit) {
        cl->ready             = 0;
        cl->unsynced_since_ms = 0;
    } else if (!cl->ready) {
        if (!cl_ctr_unsynced(cl->cluster_id, why, sizeof why)) {
            cl->ready             = 1;
            cl->unsynced_since_ms = 0;
        } else if (!cl->unsynced_since_ms) {
            cl->unsynced_since_ms  = now;
            cl->unsynced_warned_ms = now;
        } else if (now - cl->unsynced_warned_ms >= CL_CTR_READY_WARN_MS) {
            cl->unsynced_warned_ms = now;
            LM_WARN("clusterer_controller: [cluster %d] this node is online but "
                    "not READY after %lld s: not synced: %s - it is master only "
                    "while no node is READY, and never backup\n", cl->cluster_id,
                    (now - cl->unsynced_since_ms) / 1000, why);
        }
    }

    lock_start_write(cl->peers->lock);
    me = cl_ctr_peer_by_ip_locked(cl, my_ip);
    if (me) {
        me->ready   = (uint8_t)cl->ready;
        me->caps    = cl_ctr_caps_mine(cl);
        me->caps_ms = now;
    }
    lock_stop_write(cl->peers->lock);
    if (cl->ready != was)
        LM_INFO("clusterer_controller: [cluster %d] this node is %s\n",
                cl->cluster_id, cl->ready
                ? "READY - it may be elected master or backup"
                : "no longer READY");
}

/* [count 1B] then per capability [name length 1B][name][state 1B] */
int cl_ctr_build_capst(cl_ctr_cluster_t *cl, char *p, int room)
{
    cluster_info_t   *c;
    struct local_cap *cap;
    int               len = 1, n = 0, settled;

    if (room < 1)
        return 0;
    p[0] = 0;
    if (!clctl_loaded || !cl_list_lock)
        return 1;
    /* still joining: nothing here is a sync donor's state yet */
    settled = cl_ctr_self_settled(cl->cluster_id);

    lock_start_read(cl_list_lock);
    c = get_cluster_by_id(cl->cluster_id);
    for (cap = c ? c->capabilities : NULL; cap && n < 255; cap = cap->next) {
        int nl = cap->reg.name.len;

        if (nl > 255 || len + 2 + nl > room)
            break;
        p[len] = (char)nl;
        memcpy(p + len + 1, cap->reg.name.s, nl);
        lock_get(c->lock);
        p[len + 1 + nl] = (char)((settled && (cap->flags & CAP_STATE_OK)) ? 1 : 0);
        lock_release(c->lock);
        len += 2 + nl;
        n++;
    }
    lock_stop_read(cl_list_lock);
    p[0] = (char)n;
    return len;
}

/* a member's capability states from its ALIVE, passed on when they changed */
void cl_ctr_note_capst(cl_ctr_cluster_t *cl, const char *ip,
                       const unsigned char *p, int len)
{
    cl_ctr_peer_t *e;
    uint32_t       sum = 2166136261u;     /* FNV-1a over the section */
    uint16_t       nid = 0;
    int            i, n, off, failed = 0;

    if (len < 1 || !clctl_loaded)
        return;
    for (i = 0; i < len; i++)
        sum = (sum ^ p[i]) * 16777619u;

    lock_start_write(cl->peers->lock);
    e = cl_ctr_peer_by_ip_locked(cl, ip);
    if (e && e->node_id && e->capst_sum != sum) {
        e->capst_sum = sum;
        nid = e->node_id;
    }
    lock_stop_write(cl->peers->lock);
    if (!nid)
        return;

    n = p[0];
    for (i = 0, off = 1; i < n && off < len; i++) {
        int nl = p[off];
        str name;

        if (off + 2 + nl > len)
            break;
        name.s   = (char *)p + off + 1;
        name.len = nl;
        if (clusterer_ctrl_set_cap_state(cl->cluster_id, nid, &name,
                                         p[off + 1 + nl] == 1) < 0)
            failed = 1;
        off += 2 + nl;
    }
    /* clusterer did not take it (no such node object yet): told again next time */
    if (failed) {
        lock_start_write(cl->peers->lock);
        e = cl_ctr_peer_by_ip_locked(cl, ip);
        if (e)
            e->capst_sum = 0;
        lock_stop_write(cl->peers->lock);
    }
}

/* member, no master heard: may this joiner be told to wait now?  Each joiner
 * at most once in CL_CTR_JW_GIVEN_MS from each member */
int cl_ctr_join_wait_due(cl_ctr_cluster_t *cl, const char *ip)
{
    uint32_t  ipn = ip_to_num(ip);
    long long now = cl_ctr_now_ms();
    int       i, slot = 0;

    for (i = 0; i < CL_CTR_JW_GIVEN_SZ; i++) {
        if (cl->jw_given[i].ip_num == ipn) {
            if (now - cl->jw_given[i].at_ms < CL_CTR_JW_GIVEN_MS)
                return 0;
            slot = i;
            break;
        }
        if (cl->jw_given[i].at_ms < cl->jw_given[slot].at_ms)
            slot = i;
    }
    cl->jw_given[slot].ip_num = ipn;
    cl->jw_given[slot].at_ms  = now;
    return 1;
}
