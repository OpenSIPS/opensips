/*
 * Dialog module unit tests
 *
 * Copyright (C) 2026 OpenSIPS Solutions
 *
 * This file is part of opensips, a free SIP server.
 * See the project's COPYING file for licensing details.
 */

#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <tap.h>

#include "../dlg_vals.h"
#include "../dlg_db_handler.h"
#include "../dlg_hash.h"
#include "../dlg_handlers.h"
#include "../dlg_timer.h"
#include "../dlg_replication.h"

#ifndef FAKE_DIALOG_TL
#define FAKE_DIALOG_TL ((struct dlg_tl*)-1)
#endif
#include "../dlg_timer_wheel.h"

extern struct dlg_timer *d_timer;

int dlg_test_bin_pop_instance(bin_packet_t *packet, unsigned int *inst);
int dlg_test_repl_id_collision(struct dlg_cell *dlg, str *callid, str *ftag);
int dlg_replicated_value(bin_packet_t *packet);

static void test_dlg_val_bool(void)
{
	static str true_name = {"bool_true", sizeof("bool_true") - 1};
	static str false_name = {"bool_false", sizeof("bool_false") - 1};
	struct dlg_cell dlg = {0};
	struct dlg_cell restored = {0};
	pv_param_t param = {0};
	pv_value_t val;
	int type;
	int_str isval;
	str *serialized;

	dlg.vals_lock = lock_init_rw();
	ok(dlg.vals_lock != NULL, "initialized dialog value lock");
	if (!dlg.vals_lock)
		return;

	ctx_dialog_set(&dlg);
	param.pvn.type = PV_NAME_INTSTR;
	param.pvn.u.isname.type = AVP_NAME_STR;

	param.pvn.u.isname.name.s = true_name;
	val = pv_true;
	val.flags |= PV_VAL_BOOL;
	ok(pv_set_dlg_val(NULL, &param, 0, &val) == 0,
		"stored boolean true in dialog value");
	memset(&val, 0, sizeof val);
	ok(pv_get_dlg_val(NULL, &param, &val) == 0,
		"fetched boolean true from dialog value");
	ok(val.flags & PV_VAL_BOOL,
		"dialog value true retains its boolean type");
	ok((val.flags & PV_VAL_STR) && val.rs.len == 4 &&
		memcmp(val.rs.s, "true", 4) == 0,
		"dialog value true retains its string representation");

	param.pvn.u.isname.name.s = false_name;
	val = pv_false;
	val.flags |= PV_VAL_BOOL;
	ok(pv_set_dlg_val(NULL, &param, 0, &val) == 0,
		"stored boolean false in dialog value");
	memset(&val, 0, sizeof val);
	ok(pv_get_dlg_val(NULL, &param, &val) == 0,
		"fetched boolean false from dialog value");
	ok(val.flags & PV_VAL_BOOL,
		"dialog value false retains its boolean type");
	ok((val.flags & PV_VAL_STR) && val.rs.len == 5 &&
		memcmp(val.rs.s, "false", 5) == 0,
		"dialog value false retains its string representation");

	serialized = write_dialog_vars(&dlg);
	ok(serialized != NULL, "serialized boolean dialog values");
	restored.vals_lock = lock_init_rw();
	ok(restored.vals_lock != NULL, "initialized restored dialog value lock");
	if (serialized && restored.vals_lock) {
		read_dialog_vars(serialized->s, serialized->len, &restored);
		ok(fetch_dlg_value(&restored, &true_name, &type, &isval, 0) == 0 &&
			type == DLG_VAL_TYPE_INT && isval.n == 1,
			"legacy dialog API exposes boolean values as integers");
		ok(fetch_dlg_value_typed(&restored, &true_name, &type,
			&isval, 0) == 0 &&
			type == DLG_VAL_TYPE_BOOL && isval.n == 1,
			"persisted dialog true retains its boolean type");
		ok(fetch_dlg_value_typed(&restored, &false_name, &type,
			&isval, 0) == 0 &&
			type == DLG_VAL_TYPE_BOOL && isval.n == 0,
			"persisted dialog false retains its boolean type");
	}

	val.flags = PV_VAL_INT|PV_TYPE_INT;
	val.ri = 7;
	ok(pv_set_dlg_val(NULL, &param, 0, &val) == 0,
		"overwrote dialog boolean with plain integer");
	memset(&val, 0, sizeof val);
	ok(pv_get_dlg_val(NULL, &param, &val) == 0 &&
		!(val.flags & PV_VAL_BOOL) && val.ri == 7,
		"plain integer assignment clears dialog boolean type");

	pv_set_dlg_val(NULL, &param, 0, NULL);
	param.pvn.u.isname.name.s = true_name;
	pv_set_dlg_val(NULL, &param, 0, NULL);
	ctx_dialog_set(NULL);
	lock_destroy_rw(dlg.vals_lock);
	if (restored.vals_lock) {
		store_dlg_value(&restored, &true_name, NULL,
			DLG_VAL_TYPE_NONE);
		store_dlg_value(&restored, &false_name, NULL,
			DLG_VAL_TYPE_NONE);
		lock_destroy_rw(restored.vals_lock);
	}
}

/*
 * Lifetime timer wheel (dlg_timer_wheel.h), checked against a plain model:
 * every entry is due at one second and must come out of the timer at the
 * first look at or after that second, exactly once, unless it was removed
 * or moved before.
 */
struct wheel_ent {
	struct dlg_tl tl;   /* first: an entry is found from its tl */
	unsigned int due;
	int in;
	unsigned int out;   /* the second it came out at, in w_run() */
	int outs;           /* and how many times it did */
};

static struct dlg_timer w_timer;
static struct wheel_ent *w_ent;
static unsigned int w_n, w_in;
static int w_bad;
static unsigned long long w_rs = 88172645463325252ULL;

static unsigned int w_rnd(void)
{
	w_rs ^= w_rs << 13; w_rs ^= w_rs >> 7; w_rs ^= w_rs << 17;
	return (unsigned int)(w_rs >> 11);
}

#define W_FAIL(...) do { if (!w_bad++) diag(__VA_ARGS__); } while (0)

static void w_setup(unsigned int entries, unsigned int now)
{
	w_n = entries; w_in = 0; w_bad = 0;
	w_ent = calloc(entries, sizeof *w_ent);
	w_timer.first.next = w_timer.first.prev = &w_timer.first;
	w_timer.wheel = malloc(DLG_WHEEL_SIZE * sizeof(struct dlg_tl));
	dlg_wheel_init(w_timer.wheel);
	w_timer.wheel_done = now;
}

static void w_teardown(void)
{
	free(w_ent);
	free(w_timer.wheel);
	w_timer.wheel = NULL;
}

/* lifetimes as a switch sees them: one second, the 32 s of an
 * unacknowledged 200 OK, a minute, an hour, four hours, zero, anything up
 * to past a turn of the wheel */
static unsigned int w_lifetime(void)
{
	unsigned int r = w_rnd() % 100;

	if (r < 30) return 32;
	if (r < 45) return 1;
	if (r < 60) return 61;
	if (r < 70) return 3600;
	if (r < 82) return 14400;
	if (r < 85) return 0;
	if (r < 95) return 1 + w_rnd() % 120;
	return w_rnd() % (3 * DLG_WHEEL_SIZE);
}

static void w_put(struct wheel_ent *x, unsigned int timeout)
{
	x->tl.timeout = timeout;
	dlg_wheel_insert(&w_timer, &x->tl);
	/* only a second that was looked at already moves, to the next one */
	if (x->tl.timeout != timeout &&
			(DLG_TICK_AFTER(timeout, w_timer.wheel_done) ||
			x->tl.timeout != w_timer.wheel_done + 1))
		W_FAIL("insert changed timeout %u to %u", timeout, x->tl.timeout);
	x->due = x->tl.timeout;
	x->in = 1; w_in++;
}

static void w_take(struct wheel_ent *x)
{
	/* as remove_dlg_timer_unsafe() and its caller do */
	x->tl.prev->next = x->tl.next;
	x->tl.next->prev = x->tl.prev;
	x->tl.next = FAKE_DIALOG_TL; x->tl.prev = NULL; x->tl.timeout = 0;
	x->in = 0; w_in--;
}

/* the timer routine at <now> */
static void w_look(unsigned int now)
{
	struct dlg_tl *tl = dlg_wheel_expired(&w_timer, now), *c;
	unsigned int i;

	while (tl != FAKE_DIALOG_TL) {
		struct wheel_ent *x = (struct wheel_ent *)tl;

		c = tl; tl = tl->next;
		if (!x->in)
			W_FAIL("an entry that is not in the timer came out");
		else if (DLG_TICK_AFTER(x->due, now))
			W_FAIL("an entry came out %u s early", x->due - now);
		if (c->prev != NULL || c->timeout != 0)
			W_FAIL("an entry came out without the expired marks");
		x->in = 0; w_in--;
		c->next = NULL;
	}
	if (w_timer.wheel_done != now)
		W_FAIL("the wheel did not note the second it looked at");
	for (i = 0; i < w_n; i++)
		if (w_ent[i].in && !DLG_TICK_AFTER(w_ent[i].due, now)) {
			W_FAIL("an entry due at %u is still in at %u", w_ent[i].due, now);
			break;
		}
}

static void w_shape(void)
{
	unsigned int s, count = 0;

	for (s = 0; s < DLG_WHEEL_SIZE; s++) {
		struct dlg_tl *h = &w_timer.wheel[s], *t;

		for (t = h->next; t != h; t = t->next) {
			if (t->next->prev != t || t->prev->next != t) {
				W_FAIL("a list of the wheel is broken");
				return;
			}
			if ((t->timeout & DLG_WHEEL_MASK) != s)
				W_FAIL("an entry hangs on the wrong list");
			count++;
		}
	}
	if (count != w_in)
		W_FAIL("the wheel holds %u entries, the model %u", count, w_in);
}

static void test_dlg_wheel_model(const char *name, unsigned int start,
		unsigned int entries, unsigned int seconds, unsigned int per_second)
{
	unsigned int now = start, s, k, i;

	w_setup(entries, now);
	for (s = 0; s < seconds && !w_bad; s++) {
		for (k = 0; k < per_second; k++) {
			struct wheel_ent *x = &w_ent[w_rnd() % entries];

			if (!x->in) {
				w_put(x, now + w_lifetime());
			} else if (w_rnd() % 2) {
				w_take(x);
			} else {   /* update_dlg_timer() */
				w_take(x);
				x->tl.next = NULL;
				w_put(x, now + w_lifetime());
			}
		}
		/* the clock: a second, a few, or more than a turn of the wheel */
		i = w_rnd() % 1000;
		now += i < 960 ? 1 : i < 995 ? 2 + w_rnd() % 30 :
			i < 999 ? DLG_WHEEL_SIZE / 2 + w_rnd() % DLG_WHEEL_SIZE :
			2 * DLG_WHEEL_SIZE + w_rnd() % 100;
		/* the timer routine runs nearly every second, sometimes later */
		if (w_rnd() % 10)
			w_look(now);
		if (s % 257 == 0)
			w_shape();
	}
	w_look(now);
	w_shape();
	now += 4 * DLG_WHEEL_SIZE;
	w_look(now);
	ok(!w_bad && w_in == 0, "dialog timer wheel: %s", name);
	w_teardown();
}

/* the timer routine at every second from <from> to <to>, noting for each
 * entry when it came out */
static void w_run(unsigned int from, unsigned int to)
{
	struct dlg_tl *tl;
	unsigned int t;

	for (t = from; ; t++) {
		for (tl = dlg_wheel_expired(&w_timer, t); tl != FAKE_DIALOG_TL;
				tl = tl->next) {
			((struct wheel_ent *)tl)->out = t;
			((struct wheel_ent *)tl)->outs++;
		}
		if (t == to)
			break;
	}
}

#define W_OUT_AT(_x, _t) ((_x)->outs == 1 && (_x)->out == (_t))

/* A timeout that is given as the tick it ends at (the DB sync of a dialog
 * the node knows already), through update_dlg_timer_deadline() on a timer
 * of our own: a dialog that waits in the timer expires at its new second,
 * whether that is before or after the old one. */
static void test_dlg_timer_deadline(void)
{
	struct dlg_timer *saved = d_timer;
	unsigned int now = 1000;
	struct wheel_ent *cut, *raised, *kept, *extended, *past, *idle, *gone;
	int rc_cut, rc_raised, rc_kept, rc_extended, rc_past;

	w_setup(7, now);
	w_timer.lock = lock_alloc();
	if (w_timer.lock == NULL || lock_init(w_timer.lock) == 0) {
		ok(0, "dialog timer deadline: no lock for the timer of the test");
		w_teardown();
		return;
	}
	d_timer = &w_timer;

	cut = &w_ent[0]; raised = &w_ent[1]; kept = &w_ent[2];
	extended = &w_ent[3]; past = &w_ent[4]; idle = &w_ent[5];
	gone = &w_ent[6];

	/* four hours left, and then 30 seconds */
	w_put(cut, now + 14400);
	rc_cut = update_dlg_timer_deadline(&cut->tl, now + 30, 0);
	/* to past a turn of the wheel */
	w_put(raised, now + 100);
	rc_raised = update_dlg_timer_deadline(&raised->tl, now + 20000, 0);
	/* the longest of the two is kept: an earlier one changes nothing */
	w_put(kept, now + 4000);
	rc_kept = update_dlg_timer_deadline(&kept->tl, now + 2000, 1);
	w_put(extended, now + 4000);
	rc_extended = update_dlg_timer_deadline(&extended->tl, now + 6000, 1);
	/* an end that has passed already: the next second */
	w_put(past, now + 8000);
	rc_past = update_dlg_timer_deadline(&past->tl, now - 100, 0);
	ok(rc_cut == 0 && rc_raised == 0 && rc_kept == 0 && rc_extended == 0 &&
		rc_past == 0,
		"dialog timer deadline: a dialog in the timer stays in the timer");

	/* a moved dialog is in the timer for the others: it can be removed, and
	 * then it is left alone */
	w_put(gone, now + 3000);
	update_dlg_timer_deadline(&gone->tl, now + 50, 0);
	ok(remove_dlg_timer(&gone->tl) == 0 &&
		update_dlg_timer_deadline(&gone->tl, now + 60, 0) == -1 &&
		gone->tl.timeout == 0 && gone->tl.prev == NULL,
		"dialog timer deadline: a dialog removed from the timer is not put back");

	/* not in the timer: the value is stored, nothing is linked */
	ok(update_dlg_timer_deadline(&idle->tl, now + 500, 0) == 1 &&
		idle->tl.timeout == now + 500 &&
		update_dlg_timer_deadline(&idle->tl, now + 400, 1) == 1 &&
		idle->tl.timeout == now + 500 &&
		update_dlg_timer_deadline(&idle->tl, now + 600, 1) == 1 &&
		idle->tl.timeout == now + 600 &&
		idle->tl.next == NULL && idle->tl.prev == NULL,
		"dialog timer deadline: a dialog that is not in the timer only has the value stored");

	w_run(now + 1, now + 21000);

	ok(W_OUT_AT(cut, now + 30),
		"dialog timer deadline: four hours cut to 30 s expire after 30 s (at %u, %d time(s))",
		cut->out, cut->outs);
	ok(W_OUT_AT(raised, now + 20000),
		"dialog timer deadline: a timeout raised past a turn of the wheel expires on time");
	ok(W_OUT_AT(kept, now + 4000),
		"dialog timer deadline: the longest is kept, an earlier end changes nothing");
	ok(W_OUT_AT(extended, now + 6000),
		"dialog timer deadline: the longest is kept, a later end replaces it");
	ok(W_OUT_AT(past, now + 1),
		"dialog timer deadline: an end that passed already expires at the next second");
	ok(gone->outs == 0 && idle->outs == 0,
		"dialog timer deadline: only the dialogs in the timer expire");

	/* handed to the timer routine: its marks are kept */
	ok(update_dlg_timer_deadline(&cut->tl, now + 30000, 0) == -1 &&
		cut->tl.timeout == 0 && cut->tl.prev == NULL,
		"dialog timer deadline: an expired dialog is not put back");

	d_timer = saved;
	lock_destroy(w_timer.lock);
	lock_dealloc(w_timer.lock);
	w_timer.lock = NULL;
	w_teardown();
}

/* The tick counter wrapping around: the entries on both sides of the wrap
 * come out at their second, and the wheel goes on turning after it. */
static void test_dlg_wheel_wrap(void)
{
	unsigned int now = UINT_MAX - 10;

	w_setup(5, now);
	w_put(&w_ent[0], now + 8);                    /* before the wrap */
	w_put(&w_ent[1], now + 10);                   /* the last tick */
	w_put(&w_ent[2], now + 11);                   /* tick 0 */
	w_put(&w_ent[3], now + 16);                   /* tick 5 */
	w_put(&w_ent[4], now + 16 + DLG_WHEEL_SIZE);  /* its list, a turn later */
	w_run(now + 1, now + 16 + DLG_WHEEL_SIZE + 5);
	ok(W_OUT_AT(&w_ent[0], now + 8) && W_OUT_AT(&w_ent[1], UINT_MAX) &&
		W_OUT_AT(&w_ent[2], 0) && W_OUT_AT(&w_ent[3], 5) &&
		W_OUT_AT(&w_ent[4], 5 + DLG_WHEEL_SIZE),
		"dialog timer wheel: entries around the wrap of the tick counter expire on time");
	w_teardown();

	/* the last list looked at is the one of the last tick */
	w_setup(1, UINT_MAX);
	w_put(&w_ent[0], 5);
	w_run(0, 10);
	ok(W_OUT_AT(&w_ent[0], 5) && w_timer.wheel_done == 10,
		"dialog timer wheel: the wheel turns on after the last tick of the counter");
	w_teardown();
}

static int did_round_trip(unsigned int idx, unsigned int inst,
		unsigned int h_id)
{
	struct dlg_cell dlg = {0};
	unsigned int h_entry = 0, id = 0;
	str *did;

	dlg.h_entry = dlg_h_entry(idx, inst);
	dlg.h_id = h_id;
	did = dlg_get_did(&dlg);
	return did && did->len <= (int)DLG_DID_SIZE &&
		parse_dlg_did(did, &h_entry, &id) == 0 &&
		h_entry == dlg.h_entry && id == h_id &&
		dlg_h_idx(h_entry) == idx && dlg_h_inst(h_entry) == inst;
}

/* a did written here, not by the module; returns its length */
static int did_by_hand(char *b, unsigned int inst, unsigned int idx,
		unsigned int h_id)
{
	unsigned int part[3] = {inst, idx, h_id};
	int i, n = 0;

	for (i = inst ? 0 : 1; i < 3; i++) {
		do
			b[n++] = "0123456789abcdef"[part[i] & 0xf];
		while (part[i] >>= 4);
		b[n++] = DLG_SEPARATOR;
	}
	return n - 1;
}

static int db_id_round_trip(unsigned int idx, unsigned int inst,
		unsigned int h_id)
{
	struct dlg_cell dlg = {0};
	unsigned int h_entry, id;
	long long db_id;

	dlg.h_entry = dlg_h_entry(idx, inst);
	dlg.h_id = h_id;
	db_id = (long long)dlg_get_db_id(&dlg);
	dlg_parse_db_id(db_id, h_entry, id);
	return db_id >= 0 && h_entry == dlg.h_entry && id == h_id;
}

static void test_dlg_instance_id(void)
{
	static const unsigned int insts[] = {0, 1, 127};
	const unsigned int top = DLG_HASH_SIZE_MAX - 1;
	struct dlg_cell dlg = {0};
	unsigned int h_entry, h_id, i;
	int did_ok = 1, db_ok = 1;
	char room[DLG_DID_SIZE] = "x";
	str *did, buf = {room, 0};

	dlg.h_entry = dlg_h_entry(top, DLG_INSTANCE_MAX);
	dlg.h_id = 0xFFFFFFFF;
	ok(dlg_h_idx(dlg.h_entry) == top &&
		dlg_h_inst(dlg.h_entry) == DLG_INSTANCE_MAX,
		"split the hash index and the instance back from h_entry");
	ok((long long)dlg_get_db_id(&dlg) > 0,
		"dialog DB id of the top instance fits a signed bigint");

	ok(dlg_h_entry(0, 0) == 0 && dlg_h_entry(0x2a, 0) == 0x2a &&
		dlg_h_entry(top, 0) == top,
		"dialog instance 0 leaves h_entry as the hash index");
	ok(dlg_h_idx(dlg_h_entry(0, 1)) == 0 &&
		dlg_h_inst(dlg_h_entry(0, 1)) == 1 &&
		dlg_h_entry(0, 1) == DLG_HASH_SIZE_MAX,
		"dialog instance 1 starts right above the top hash index");
	ok(dlg_h_idx(0xFFFFFFFF) == top && dlg_h_inst(0xFFFFFFFF) == 255 &&
		dlg_h_inst(0x80000000) > DLG_INSTANCE_MAX,
		"an h_entry with the top bit set splits to a bounded index and "
		"an instance above the maximum");

	for (i = 0; i < sizeof insts / sizeof insts[0]; i++) {
		did_ok &= did_round_trip(0, insts[i], 0) &&
			did_round_trip(0, insts[i], 0xFFFFFFFF) &&
			did_round_trip(top, insts[i], 0) &&
			did_round_trip(top, insts[i], 0xFFFFFFFF) &&
			did_round_trip(0x2a, insts[i], 0x1f3);
		db_ok &= db_id_round_trip(0, insts[i], 0) &&
			db_id_round_trip(0, insts[i], 0xFFFFFFFF) &&
			db_id_round_trip(top, insts[i], 0) &&
			db_id_round_trip(top, insts[i], 0xFFFFFFFF);
	}
	ok(did_ok, "dialog did round trip with instance 0, 1 and 127");
	ok(db_ok, "dialog DB id round trip with instance 0, 1 and 127, "
		"sign bit clear");

	dlg.h_entry = dlg_h_entry(0x2a, 0);
	dlg.h_id = 0x1f3;
	did = dlg_get_did(&dlg);
	ok(did && did->len == 6 && memcmp(did->s, "a2.3f1", 6) == 0,
		"dialog did of instance 0 is the did without an instance");
	ok(dlg_get_db_id(&dlg) == ((0x2aULL << 32) | 0x1f3),
		"dialog DB id of instance 0 is the id without an instance");
	dlg.h_entry = dlg_h_entry(top, DLG_INSTANCE_MAX);
	dlg.h_id = 0xFFFFFFFF;
	did = dlg_get_did(&dlg);
	ok(did && did->len == 18 && DLG_DID_SIZE == 18 &&
		memcmp(did->s, "f7.ffffff.ffffffff", 18) == 0,
		"dialog did of the top instance, index and id is 18 characters");
	ok(dlg_get_did_buf(&dlg, &buf) < 0 && room[0] == 'x',
		"dialog did is not printed with no room");
	buf.len = DLG_DID_SIZE - 1;
	ok(dlg_get_did_buf(&dlg, &buf) < 0 && room[0] == 'x',
		"dialog did is not printed with less room than DLG_DID_SIZE");
	buf.len = DLG_DID_SIZE;
	ok(dlg_get_did_buf(&dlg, &buf) == 0 && buf.len == 18 &&
		memcmp(room, "f7.ffffff.ffffffff", 18) == 0,
		"dialog did is printed with room for DLG_DID_SIZE");
	dlg.h_entry = dlg_h_entry(0x2a, 1);
	dlg.h_id = 0x1f3;
	did = dlg_get_did(&dlg);
	ok(did && did->len == 8 && memcmp(did->s, "1.a2.3f1", 8) == 0,
		"dialog did of instance 1 starts with the instance");
	dlg.h_entry = dlg_h_entry(0x2a, 16);
	did = dlg_get_did(&dlg);
	ok(did && did->len == 9 && memcmp(did->s, "01.a2.3f1", 9) == 0,
		"dialog did of instance 16 has the instance in reverse hex");

	dlg_parse_db_id(-1LL, h_entry, h_id);
	ok(dlg_h_inst(h_entry) > DLG_INSTANCE_MAX && h_id == 0xFFFFFFFF,
		"a negative dialog DB id splits to an instance above the maximum");
}

#define DID(_s) _s, sizeof(_s) - 1

static void test_dlg_did_parse(void)
{
	static const struct {
		char *s;
		int len;
		int valid;
		unsigned int h_entry, h_id;
		char *what;
	} t[] = {
		{DID("a2.3f1"), 1, 0x2a, 0x1f3, "two parts"},
		{DID("0.0"), 1, 0, 0, "two parts of one digit"},
		{DID("ffffff.ffffffff"), 1, 0xffffff, 0xffffffff,
			"the top index and id in two parts"},
		{DID("12345600.9abcdef0"), 1, 0x654321, 0x0fedcba9,
			"8 hex digits in each of two parts"},
		{DID("1.a2.3f1"), 1, dlg_h_entry(0x2a, 1), 0x1f3, "three parts"},
		{DID("f7.a2.3f1"), 1, dlg_h_entry(0x2a, 127), 0x1f3,
			"the top instance"},
		{DID("f7.ffffff.ffffffff"), 1, 0x7fffffff, 0xffffffff,
			"the top instance, index and id"},
		{DID("0.a2.3f1"), 1, 0x2a, 0x1f3, "instance 0 as a part"},
		{"1.a2.3f1ff", 8, 1, dlg_h_entry(0x2a, 1), 0x1f3,
			"three parts that end at the length"},

		{DID(""), 0, 0, 0, "empty"},
		{DID("1234"), 0, 0, 0, "one part"},
		{"12.34", 2, 0, 0, 0, "one part inside the length"},
		{DID("."), 0, 0, 0, "two empty parts"},
		{DID(".34"), 0, 0, 0, "an empty first part of two"},
		{DID("12."), 0, 0, 0, "an empty second part of two"},
		{DID("000000001.1"), 0, 0, 0, "9 digits in the first part of two"},
		{DID("1.000000001"), 0, 0, 0, "9 digits in the second part of two"},
		{DID("1g.1"), 0, 0, 0, "a non hex digit in the first part of two"},
		{DID("1.-1"), 0, 0, 0, "a non hex digit in the second part of two"},
		{DID("0000001.1"), 0, 0, 0, "an index of 2^24 in two parts"},
		{DID("a2000050.3f1"), 0, 0, 0, "an instance inside the index"},
		{DID("08.1.1"), 0, 0, 0, "instance 128"},
		{DID("ff.1.1"), 0, 0, 0, "instance 255"},
		{DID("001.1.1"), 0, 0, 0, "instance 256"},
		{DID("1.0000001.1"), 0, 0, 0, "an index of 2^24 in three parts"},
		{DID("1.2.3.4"), 0, 0, 0, "four parts"},
		{DID("1.2.3."), 0, 0, 0, "an empty fourth part"},
		{DID(".."), 0, 0, 0, "three empty parts"},
		{DID(".2.3"), 0, 0, 0, "an empty first part of three"},
		{DID("1..3"), 0, 0, 0, "an empty second part of three"},
		{DID("1.2."), 0, 0, 0, "an empty third part of three"},
		{DID("000000001.2.3"), 0, 0, 0, "9 digits in the first part of three"},
		{DID("1.000000001.3"), 0, 0, 0, "9 digits in the second part of three"},
		{DID("1.2.000000001"), 0, 0, 0, "9 digits in the third part of three"},
		{DID("g.2.3"), 0, 0, 0, "a non hex digit in the first part of three"},
		{DID("1.g.3"), 0, 0, 0, "a non hex digit in the second part of three"},
		{DID("1.2.g"), 0, 0, 0, "a non hex digit in the third part of three"},
	};
	unsigned int h_entry, h_id, i;
	str did;
	int rc;

	for (i = 0; i < sizeof t / sizeof t[0]; i++) {
		did.s = t[i].s;
		did.len = t[i].len;
		h_entry = h_id = 0xdead;
		rc = parse_dlg_did(&did, &h_entry, &h_id);
		if (t[i].valid)
			ok(rc == 0 && h_entry == t[i].h_entry && h_id == t[i].h_id,
				"parsed a did: %s", t[i].what);
		else
			ok(rc < 0 && h_entry == 0xdead && h_id == 0xdead,
				"rejected a did, nothing written: %s", t[i].what);
	}
}

static void test_dlg_follow_id(void)
{
	struct dlg_entry e = {0};
	int saved = dlg_instance_id;

	dlg_instance_id = 3;
	e.next_id = 10;
	dlg_follow_id(&e, dlg_h_entry(5, 3), 20);
	ok(e.next_id == 21, "next_id follows an id of the own instance");
	dlg_follow_id(&e, dlg_h_entry(5, 3), 7);
	dlg_follow_id(&e, dlg_h_entry(5, 3), 20);
	ok(e.next_id == 21, "next_id stays above the ids it followed");
	dlg_follow_id(&e, dlg_h_entry(5, 4), 100);
	dlg_follow_id(&e, dlg_h_entry(5, 0), 100);
	ok(e.next_id == 21, "next_id ignores the ids of other instances");
	dlg_follow_id(&e, dlg_h_entry(5, 3), 0xFFFFFFFF);
	dlg_follow_id(&e, dlg_h_entry(5, 4), 0xFFFFFFFF);
	ok(e.next_id == 21, "next_id does not wrap to 0 on id 0xFFFFFFFF");
	dlg_follow_id(&e, dlg_h_entry(5, 3), 0xFFFFFFFE);
	ok(e.next_id == 0xFFFFFFFF, "next_id follows up to the last id");

	dlg_instance_id = 0;
	e.next_id = 10;
	dlg_follow_id(&e, 5, 20);
	dlg_follow_id(&e, dlg_h_entry(5, 1), 30);
	ok(e.next_id == 21,
		"next_id of instance 0 follows the ids without an instance only");
	dlg_instance_id = saved;
}

/* two dialogs in one bucket with the same h_id and another instance */
static void test_dlg_instance_lookup(void)
{
	static str ci = str_init("dlg-instance-lookup-test");
	static str uri = str_init("sip:test@localhost");
	static str tag = str_init("ftag");
	unsigned int other = (dlg_instance_id + 1) & DLG_INSTANCE_MAX;
	unsigned int third = (dlg_instance_id + 2) & DLG_INSTANCE_MAX;
	unsigned int idx, h_id;
	struct dlg_cell *a, *b, *r;
	char buf[DLG_DID_SIZE + 1];
	str did = {buf, 0}, *d;

	a = build_new_dlg(&ci, &uri, &uri, &tag);
	b = build_new_dlg(&ci, &uri, &uri, &tag);
	ok(a && b, "built two dialogs for the instance lookup");
	if (!a || !b)
		return;

	idx = dlg_h_idx(a->h_entry);
	ok(dlg_h_inst(a->h_entry) == (unsigned int)dlg_instance_id &&
		idx < d_table->size,
		"a new dialog gets the instance of the node");
	b->h_entry = dlg_h_entry(idx, other);
	link_dlg(a, 0);
	link_dlg(b, 0);
	h_id = b->h_id = a->h_id;

	r = lookup_dlg(a->h_entry, h_id, 0);
	ok(r == a, "lookup by ids finds the dialog of the own instance");
	if (r)
		unref_dlg(r, 1);
	r = lookup_dlg(b->h_entry, h_id, 0);
	ok(r == b, "lookup by ids finds the dialog of the other instance");
	if (r)
		unref_dlg(r, 1);
	r = lookup_dlg(dlg_h_entry(idx, third), h_id, 0);
	ok(r == NULL, "lookup by ids finds nothing for a third instance");
	if (r)
		unref_dlg(r, 1);

	did.len = did_by_hand(buf, other, idx, h_id);
	d = dlg_get_did(b);
	ok(d && d->len == did.len && memcmp(d->s, buf, did.len) == 0,
		"the did of the other instance is as written by hand");
	r = get_dlg_by_did(&did, 0);
	ok(r == b, "lookup by did finds the dialog of the other instance");
	if (r)
		unref_dlg(r, 1);
	did.len = did_by_hand(buf, dlg_instance_id, idx, h_id);
	d = dlg_get_did(a);
	ok(d && d->len == did.len && memcmp(d->s, buf, did.len) == 0,
		"the did of the own instance is as written by hand");
	r = get_dlg_by_did(&did, 0);
	ok(r == a, "lookup by did finds the dialog of the own instance");
	if (r)
		unref_dlg(r, 1);

	unref_dlg(a, 1);
	unref_dlg(b, 1);
	ok(lookup_dlg(dlg_h_entry(idx, other), h_id, 0) == NULL &&
		lookup_dlg(dlg_h_entry(idx, dlg_instance_id), h_id, 0) == NULL,
		"both dialogs are gone after their last unref");
}

/* the instance and the field after it, as the receiver of a packet reads
 * them; <cut> bytes are missing at the end of the packet */
static int repl_pop_inst(short ver, int first, int cut, unsigned int *inst,
		int *next)
{
	bin_packet_t snd, rcv;
	int rc;

	*inst = 99;
	*next = -1;
	if (bin_init(&snd, &dlg_repl_cap, REPLICATION_DLG_DELETED, ver, 512) != 0)
		return -2;
	bin_push_int(&snd, first);
	bin_push_int(&snd, 0x1f3);
	bin_init_buffer(&rcv, snd.buffer.s, snd.buffer.len - cut);
	rc = dlg_test_bin_pop_instance(&rcv, inst);
	if (rc == 0 && bin_pop_int(&rcv, next) != 0)
		rc = -2;
	bin_free_packet(&snd);
	return rc;
}

static void test_dlg_repl_instance(void)
{
	unsigned int inst;
	int next;

	ok(repl_pop_inst(DLG_BIN_V6, 0, 0, &inst, &next) == 0 && inst == 0 &&
		next == 0x1f3,
		"replicated packet version 6: instance 0 is read");
	ok(repl_pop_inst(DLG_BIN_V6, 1, 0, &inst, &next) == 0 && inst == 1 &&
		next == 0x1f3,
		"replicated packet version 6: instance 1 is read");
	ok(repl_pop_inst(DLG_BIN_V6, DLG_INSTANCE_MAX, 0, &inst, &next) == 0 &&
		inst == DLG_INSTANCE_MAX && next == 0x1f3,
		"replicated packet version 6: instance 127 is read");

	ok(repl_pop_inst(DLG_BIN_V5, 200, 0, &inst, &next) == 0 && inst == 0 &&
		next == 200,
		"replicated packet version 5: instance 0, nothing is consumed");
	ok(repl_pop_inst(DLG_BIN_V4, 200, 0, &inst, &next) == 0 && inst == 0 &&
		next == 200 &&
		repl_pop_inst(DLG_BIN_V3, 200, 0, &inst, &next) == 0 && inst == 0 &&
		next == 200,
		"replicated packet version 3 and 4: instance 0, nothing is consumed");

	ok(repl_pop_inst(DLG_BIN_V6, DLG_INSTANCE_MAX + 1, 0, &inst, &next) == -1,
		"replicated packet version 6: instance 128 is refused");
	ok(repl_pop_inst(DLG_BIN_V6, 0x01000000, 0, &inst, &next) == -1 &&
		repl_pop_inst(DLG_BIN_V6, -1, 0, &inst, &next) == -1,
		"replicated packet version 6: a large instance is refused");
	ok(repl_pop_inst(DLG_BIN_V6, 1, 2 * sizeof(int), &inst, &next) == -1,
		"replicated packet version 6: a packet that ends before the "
		"instance is refused");
	ok(repl_pop_inst(DLG_BIN_V6, 1, sizeof(int) + 2, &inst, &next) == -1,
		"replicated packet version 6: a packet that ends inside the "
		"instance is refused");
}

static void test_dlg_repl_collision(void)
{
	static str ci = str_init("repl-collision-a");
	static str ci_other = str_init("repl-collision-b");
	static str ci_short = str_init("repl-collision");
	static str ft = str_init("ftag-a");
	static str ft_other = str_init("ftag-b");
	static str ft_long = str_init("ftag-a2");
	struct dlg_cell dlg = {0};
	struct dlg_leg leg;

	memset(&leg, 0, sizeof leg);
	leg.tag = ft;
	dlg.callid = ci;
	dlg.legs = &leg;
	dlg.legs_no[DLG_LEGS_USED] = 1;

	ok(dlg_test_repl_id_collision(&dlg, &ci, &ft) == 0,
		"replicated id: the same Call-ID and From tag is the same call");
	ok(dlg_test_repl_id_collision(&dlg, &ci_other, &ft) == 1,
		"replicated id: another Call-ID is a collision");
	ok(dlg_test_repl_id_collision(&dlg, &ci, &ft_other) == 1,
		"replicated id: the same Call-ID with another From tag is a collision");
	ok(dlg_test_repl_id_collision(&dlg, &ci_short, &ft) == 1 &&
		dlg_test_repl_id_collision(&dlg, &ci, &ft_long) == 1,
		"replicated id: a Call-ID or From tag of another length is a collision");
	ok(dlg_test_repl_id_collision(&dlg, &ci, NULL) == 0,
		"replicated id: with no From tag the same Call-ID is the same call");
	ok(dlg_test_repl_id_collision(&dlg, &ci_other, NULL) == 1,
		"replicated id: with no From tag another Call-ID is a collision");

	dlg.legs = NULL;
	dlg.legs_no[DLG_LEGS_USED] = 0;
	ok(dlg_test_repl_id_collision(&dlg, &ci, &ft) == 1 &&
		dlg_test_repl_id_collision(&dlg, &ci, NULL) == 1,
		"replicated id: a dialog with no legs is a collision");
}

/* a Call-ID other than <ci> that falls in the same bucket */
static int repl_other_callid(str *ci, char *buf, int size, str *out)
{
	unsigned int i;

	out->s = buf;
	for (i = 0; i < 1000000; i++) {
		out->len = snprintf(buf, size, "dlg-repl-other-%u", i);
		if (dlg_hash(out) == dlg_hash(ci))
			return 0;
	}
	return -1;
}

/* a version 6 value packet through its handler; no value with type NONE */
static int repl_value(str *ci, unsigned int h_id, unsigned int inst,
		str *name, int type, int n)
{
	bin_packet_t snd, rcv;
	int rc;

	if (bin_init(&snd, &dlg_repl_cap, REPLICATION_DLG_VALUE, DLG_BIN_V6,
			512) != 0)
		return -2;
	bin_push_str(&snd, ci);
	bin_push_int(&snd, h_id);
	bin_push_int(&snd, inst);
	bin_push_str(&snd, name);
	bin_push_int(&snd, type);
	if (type != DLG_VAL_TYPE_NONE)
		bin_push_int(&snd, n);
	bin_init_buffer(&rcv, snd.buffer.s, snd.buffer.len);
	rc = dlg_replicated_value(&rcv);
	bin_free_packet(&snd);
	return rc;
}

/* a version 6 delete packet through its handler */
static int repl_delete(str *ci, str *ftag, unsigned int h_id,
		unsigned int inst)
{
	bin_packet_t snd, rcv;
	int rc;

	if (bin_init(&snd, &dlg_repl_cap, REPLICATION_DLG_DELETED, DLG_BIN_V6,
			512) != 0)
		return -2;
	bin_push_str(&snd, ci);
	bin_push_str(&snd, ftag);
	bin_push_str(&snd, NULL);
	bin_push_int(&snd, h_id);
	bin_push_int(&snd, inst);
	bin_init_buffer(&rcv, snd.buffer.s, snd.buffer.len);
	rc = dlg_replicated_delete(&rcv);
	bin_free_packet(&snd);
	return rc;
}

static int repl_val_is(struct dlg_cell *dlg, str *name, int n)
{
	int_str val;
	int type;

	return fetch_dlg_value(dlg, name, &type, &val, 0) == 0 &&
		type == DLG_VAL_TYPE_INT && val.n == n;
}

static int repl_val_unset(struct dlg_cell *dlg, str *name)
{
	int_str val;
	int type;

	return fetch_dlg_value(dlg, name, &type, &val, 0) == -2;
}

/* replicated value and delete packets for the id of a linked dialog, from
 * its own call and from another call of the same bucket */
static void test_dlg_repl_handlers(void)
{
	static str ci = str_init("dlg-repl-handler-test");
	static str uri = str_init("sip:test@localhost");
	static str tag = str_init("ftag");
	static str tag_other = str_init("ftag-other");
	static str cseq = str_init("1");
	static str name = str_init("repl_val");
	str empty = {NULL, 0}, other;
	unsigned int h_entry, h_id, inst;
	struct dlg_cell *a;
	char buf[64];
	int rc;

	a = build_new_dlg(&ci, &uri, &uri, &tag);
	ok(a != NULL, "built a dialog for the replicated packets");
	if (!a)
		return;
	a->state = DLG_STATE_CONFIRMED;
	/* one reference of the table, one of the test */
	link_dlg(a, 1);
	rc = repl_other_callid(&ci, buf, sizeof buf, &other);
	if (rc == 0)
		rc = dlg_update_leg_info(DLG_CALLER_LEG, a, &tag, &empty, &empty,
			NULL, &cseq, NULL, NULL, NULL, NULL, NULL);
	ok(rc == 0,
		"the dialog has a caller leg and another Call-ID shares its bucket");
	if (rc != 0) {
		unref_dlg(a, 2);
		return;
	}
	h_entry = a->h_entry;
	h_id = a->h_id;
	inst = dlg_h_inst(h_entry);

	ok(repl_value(&other, h_id, inst, &name, DLG_VAL_TYPE_INT, 42) == 0 &&
		repl_val_unset(a, &name),
		"replicated value of another call under the same id is not stored");
	ok(repl_value(&ci, h_id, DLG_INSTANCE_MAX + 1, &name, DLG_VAL_TYPE_INT,
		42) == -1 && repl_val_unset(a, &name),
		"replicated value with instance 128 is refused");
	ok(repl_value(&ci, h_id + 1, inst, &name, DLG_VAL_TYPE_INT, 42) == 0 &&
		repl_val_unset(a, &name),
		"replicated value for an id that is not held is ignored");
	ok(repl_value(&ci, h_id, inst, &name, DLG_VAL_TYPE_INT, 42) == 0 &&
		repl_val_is(a, &name, 42),
		"replicated value of the same call is stored");
	ok(repl_value(&other, h_id, inst, &name, DLG_VAL_TYPE_INT, 7) == 0 &&
		repl_value(&other, h_id, inst, &name, DLG_VAL_TYPE_NONE, 0) == 0 &&
		repl_val_is(a, &name, 42),
		"replicated value change and delete of another call keep the value");
	ok(repl_value(&ci, h_id, inst, &name, DLG_VAL_TYPE_NONE, 0) == 0 &&
		repl_val_unset(a, &name),
		"replicated value delete of the same call removes the value");

	ok(repl_delete(&other, &tag, h_id, inst) == 0 &&
		a->state == DLG_STATE_CONFIRMED && a->ref == 2,
		"replicated delete of another call under the same id is ignored");
	ok(repl_delete(&ci, &tag_other, h_id, inst) == 0 &&
		a->state == DLG_STATE_CONFIRMED && a->ref == 2,
		"replicated delete with another From tag is ignored");
	ok(repl_delete(&ci, &tag, h_id, DLG_INSTANCE_MAX + 1) == -1 &&
		a->state == DLG_STATE_CONFIRMED && a->ref == 2,
		"replicated delete with instance 128 is refused");
	ok(repl_delete(&ci, &tag, h_id, inst) == 0 &&
		a->state == DLG_STATE_DELETED && a->ref == 1,
		"replicated delete of the same call ends the dialog");
	ok(repl_delete(&ci, &tag, h_id, inst) == 0 && a->ref == 1,
		"a repeated replicated delete finds no active dialog");

	unref_dlg(a, 1);
	ok(lookup_dlg(h_entry, h_id, 0) == NULL,
		"the dialog is gone after the last unref");
}

void mod_tests(void)
{
	test_dlg_val_bool();
	test_dlg_wheel_model("few entries, every second checked", 1000,
		300, 100000, 6);
	test_dlg_wheel_model("thousands of dialogs in progress", 1000,
		20000, 20000, 900);
	test_dlg_wheel_model("across the wrap of the tick counter",
		UINT_MAX - 20000, 300, 100000, 6);
	test_dlg_timer_deadline();
	test_dlg_wheel_wrap();
	test_dlg_instance_id();
	test_dlg_did_parse();
	test_dlg_follow_id();
	test_dlg_instance_lookup();
	test_dlg_repl_instance();
	test_dlg_repl_collision();
	test_dlg_repl_handlers();
}
