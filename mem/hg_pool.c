/*
 * slab allocator with elastic arenas - shared free pool and drained-block GC
 *
 * Copyright (C) 2026 Yury Kirsanov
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

#ifdef HG_MALLOC

#include <string.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>

#include "hg_malloc.h"
#include "hg_arena.h"
#include "hg_buddy.h"
#include "hg_large.h"
#include "hg_dbg.h"
#include "../dprint.h"
#include "../globals.h"
#include "hg_arena_int.h"
#include "hg_xfer.h"

/* everything here runs under hb->lock, except hg_gpool_return(), which takes
 * it itself */

static inline unsigned int grade_of(const struct hg_chunk *ch)
{
	unsigned int g;

	if (ch->in_gpool == 0)
		return HG_GRADE_NONE;
	if (ch->in_gpool >= ch->cells)
		return HG_GRADE_DRAINED;
	g = (ch->in_gpool * HG_GRADES) / ch->cells;
	if (g >= HG_GRADES)
		g = HG_GRADES - 1;
	return g;
}

static inline void list_unlink(struct hg_block *hb, int c, struct hg_chunk *ch)
{
	struct hg_chunk **head;

	if (ch->grade == HG_GRADE_NONE)
		return;
	head = (ch->grade == HG_GRADE_DRAINED) ? &hb->drained[c]
	                                       : &hb->bucket[c][ch->grade];
	if (ch->fprev)
		ch->fprev->fnext = ch->fnext;
	else
		*head = ch->fnext;
	if (ch->fnext)
		ch->fnext->fprev = ch->fprev;
	if (ch->grade == HG_GRADE_DRAINED) {
		if (hb->drained_tail[c] == ch)
			hb->drained_tail[c] = ch->fprev;
		hb->ndrained[c]--;
		ch->flags &= ~HG_CHUNK_DRAINED;
	}
	ch->fnext = ch->fprev = NULL;
	ch->grade = HG_GRADE_NONE;
}

static inline void list_link(struct hg_block *hb, int c, struct hg_chunk *ch,
                             unsigned int g)
{
	struct hg_chunk **head;

	if (g == HG_GRADE_NONE) {
		ch->grade = HG_GRADE_NONE;
		return;
	}
	head = (g == HG_GRADE_DRAINED) ? &hb->drained[c] : &hb->bucket[c][g];
	ch->fprev = NULL;
	ch->fnext = *head;
	if (ch->fnext)
		ch->fnext->fprev = ch;
	*head = ch;
	ch->grade = g;
	if (g == HG_GRADE_DRAINED) {
		if (!ch->fnext)
			hb->drained_tail[c] = ch;          /* was empty */
		hb->ndrained[c]++;
		ch->flags |= HG_CHUNK_DRAINED;
	}
}

static inline void block_regrade(struct hg_block *hb, int c,
                                 struct hg_chunk *ch)
{
	unsigned int g = grade_of(ch);

	if (g == ch->grade)
		return;
	list_unlink(hb, c, ch);
	list_link(hb, c, ch, g);
}

/* -1 if @cell_start is not a cell boundary of @ch */
static inline long cell_index(const struct hg_chunk *ch, const void *cell_start)
{
	unsigned long off = (unsigned long)((const char *)cell_start -
	                                    ((const char *)ch + sizeof(struct hg_chunk)));

	if ((const char *)cell_start < (const char *)ch + sizeof(struct hg_chunk) ||
	    off % ch->cell_size || off / ch->cell_size >= ch->cells)
		return -1;
	return (long)(off / ch->cell_size);
}

static inline void map_set(struct hg_chunk *ch, long i)
{
	ch->gfree[i / HG_CHUNK_MAP_BITS] |= (uint64_t)1 << (i % HG_CHUNK_MAP_BITS);
}

static inline void map_clear(struct hg_chunk *ch, long i)
{
	ch->gfree[i / HG_CHUNK_MAP_BITS] &= ~((uint64_t)1 << (i % HG_CHUNK_MAP_BITS));
}

/* a link the pool follows must be a map-free cell of the same block, else it
 * was overwritten; NULL is a valid end only when the count agrees */
static inline int pool_link_ok(struct hg_block *hb, struct hg_chunk *ch,
                               void *next, unsigned int remaining)
{
	long i;

	if (!next) {
		if (!remaining)
			return 1;
		LM_CRIT("%s: block %p (class %u) free chain ends early, %u cells "
			"short - the link was overwritten after the free; dropping "
			"the rest of the chain\n", hb->name, (void *)ch, ch->cls,
			remaining);
		hg_corrupt(hb, HG_C_NFREE_UNDERFLOW);
		return 0;
	}
	i = cell_index(ch, next);
	if (i < 0 || !map_test(ch, i)) {
		LM_CRIT("%s: block %p (class %u) free chain points at %p, which is "
			"%s - the link was overwritten after the free; dropping the "
			"rest of the chain (%u cells leak)\n", hb->name, (void *)ch,
			ch->cls, next, i < 0 ? "not one of its cells" :
			"not free by the map", remaining);
		hg_corrupt(hb, HG_C_NFREE_UNDERFLOW);
		return 0;
	}
	return 1;
}

/* drained blocks of class @c back to the buddy, down to @keep and at most
 * @limit per call */
static unsigned int gc_class_run(struct hg_block *hb, int c, unsigned int keep,
                                 unsigned int limit);

unsigned int hg_gc_class(struct hg_block *hb, int c, unsigned int keep,
                             unsigned int limit)
{
	hg_ns_t t0 = hg_now_ns();
	unsigned int n;

	n = gc_class_run(hb, c, keep, limit);
	hg_lkstat_add(&hb->lk_gc, hg_now_ns() - t0);
	return n;
}

static unsigned int gc_class_run(struct hg_block *hb, int c, unsigned int keep,
                                 unsigned int limit)
{
	struct hg_chunk *ch;
	unsigned int freed = 0;

	while (hb->ndrained[c] > keep && freed < limit) {
		unsigned int ord;
		unsigned long sz;

		ch = hb->drained_tail[c];
#ifdef HG_PARANOIA
		{
			struct hg_chunk *w = hb->drained[c];

			while (w && w->fnext)
				w = w->fnext;
			if (w != ch) {
				LM_CRIT("%s: class %d drained tail %p disagrees with "
					"the walked tail %p\n", hb->name, c, (void *)ch,
					(void *)w);
				hg_corrupt(hb, HG_C_INTERNAL);
				ch = w;
			}
		}
#endif
		if (!ch) {
			LM_CRIT("%s: class %d claims %u drained blocks but the list "
				"is empty - resetting the count\n", hb->name, c,
				hb->ndrained[c]);
			hg_corrupt(hb, HG_C_INTERNAL);
			hb->ndrained[c] = 0;
			break;
		}

		list_unlink(hb, c, ch);
		hb->gpool_n[c] -= ch->in_gpool;
		ch->in_gpool = 0;
		ch->free_head = NULL;

		if (!chunk_links_ok(hb, ch)) {
			LM_CRIT("%s: block %p (class %d) has damaged chunk-list links "
				"(an overrun from the block before it?) - not returning "
				"it, it leaks\n", hb->name, (void *)ch, c);
			hg_corrupt(hb, HG_C_OVERFLOW);
			continue;
		}
		if (ch->prev)
			ch->prev->next = ch->next;
		else
			hb->chunks = ch->next;
		if (ch->next)
			ch->next->prev = ch->prev;
		hb->nchunks--;
		hb->cls_chunks[c]--;
		hb->cls_cells[c] -= ch->cells;
		hb->slab_capacity -= (unsigned long)ch->cells * ch->cell_size;

		ord = ch->order;
		sz = HG_LEAF_SIZE << ord;
		hb->real_used -= sz;

		/* every read of ch must precede this: the buddy at once reuses
		 * the block's first bytes for its own links */
		hg_san_release(hb, ch, sz);
		hg_buddy_free(hb, ch, ord);
		freed++;
	}

	if (freed) {
		hb->gc_blocks_returned += freed;
		hb->gc_passes++;
		LM_DBG("%s gc class %d: returned %u blocks, %u drained kept\n",
			hb->name, c, freed, hb->ndrained[c]);
	}
	return freed;
}

int hg_gpool_push(struct hg_block *hb, int c, void *cell_start)
{
	struct hg_chunk *ch = cell_block(hb, c, cell_start);
	union hg_hdr_w w;
	unsigned short base;
	long i;
	int st;

	if (!ch)
		return -1;
	/* only a FREE or FRESH cell: a LIVE one pooled would be handed out
	 * twice, and its block returned while in use */
	st = hg_hdr_read(cell_start, &w, &base);
	if ((st != HG_ST_FREE && st != HG_ST_FRESH) || w.f.cls != (unsigned)c) {
		LM_CRIT("%s: cell %p (class %d) about to be pooled is %s - "
			"refusing it\n", hb->name, cell_start, c, st < 0 ? "damaged" :
			hg_st_live(st) ? "still in use" : "of another class");
		hg_corrupt(hb, st < 0 ? HG_C_HEADER : hg_st_live(st) ?
			HG_C_DOUBLE_FREE : HG_C_CLASS_MISMATCH);
		return -1;
	}
	i = cell_index(ch, cell_start);
	if (i < 0) {
		LM_CRIT("%s: %p is inside block %p (class %u) but not on a cell "
			"boundary - refusing to pool it\n", hb->name, cell_start,
			(void *)ch, ch->cls);
		hg_corrupt(hb, HG_C_FOREIGN_PTR);
		return -1;
	}
	if (map_test(ch, i)) {
		/* the block-level test below fires only after the damage */
		LM_CRIT("%s: cell %p (block %p, class %u, index %ld) is already in "
			"the global pool - double free, refusing the second copy\n",
			hb->name, cell_start, (void *)ch, ch->cls, i);
		hg_corrupt(hb, HG_C_DOUBLE_FREE);
		return -1;
	}
	if (ch->in_gpool >= ch->cells) {
		LM_CRIT("%s: block %p already has all %u cells free, refusing to "
			"add another - this is a double free\n",
			hb->name, (void *)ch, ch->cells);
		hg_corrupt(hb, HG_C_DOUBLE_FREE);
		return -1;
	}
	map_set(ch, i);
	cell_set_next(cell_start, ch->free_head);
	ch->free_head = cell_start;
	ch->in_gpool++;
	hb->gpool_n[c]++;
	block_regrade(hb, c, ch);

	if (!hb->gc_deferred &&
	    hb->ndrained[c] > hb->gc_keep[c] + HG_GC_EMERGENCY)
		hb->gc_inline_blocks += hg_gc_class(hb, c, hb->gc_keep[c], HG_GC_EMERGENCY);
	return 0;
}

/* the blocks one return may group; a chain touching more stops there and
 * keeps the rest private. A power of two */
#define HG_RET_SLOTS 64

struct ret_grp {
	struct hg_chunk *ch;
	void *head, *tail;
	uint64_t m[HG_CHUNK_MAP_WORDS];
	unsigned int n;
};

/* NOT under hb->lock: every cell is vetted as hg_gpool_push() does and linked
 * onto its block's group outside the lock (a private cell's block cannot be
 * reclaimed, and its header fields are fixed while it is carved), so the
 * lock covers one map test and one splice per block. A cell the vetting
 * refuses, or a group whose map says a cell is already pooled, goes through
 * hg_gpool_push() under the lock, which names it and pools the group's other
 * cells; a refusal drops the rest of the chain not yet walked, as there */
unsigned int hg_gpool_return(struct hg_block *hb, int c, void **headp,
		unsigned int *nfreep, unsigned int donate, int *refused)
{
	struct ret_grp g[HG_RET_SLOTS];
	unsigned char order[HG_RET_SLOTS];
	unsigned int ng = 0, moved = 0, i, s, k;
	void *d, *next, *bad = NULL;
	struct hg_chunk *ch;
	struct ret_grp *r;
	union hg_hdr_w w;
	unsigned short base;
	uint64_t bit;
	long idx;
	int st;

	*refused = 0;
	for (s = 0; s < HG_RET_SLOTS; s++)
		g[s].ch = NULL;
	for (i = 0; i < donate; i++) {
		d = *headp;
		if (!d)
			break;
		ch = cell_block_try(hb, c, d);
		st = ch ? hg_hdr_read(d, &w, &base) : -1;
		if (!ch || (st != HG_ST_FREE && st != HG_ST_FRESH) ||
		    w.f.cls != (unsigned int)c || (idx = cell_index(ch, d)) < 0) {
			bad = d;
			break;
		}
		s = ((unsigned long)ch >> HG_LEAF_SHIFT) & (HG_RET_SLOTS - 1);
		for (k = 0; g[s].ch && g[s].ch != ch && k < HG_RET_SLOTS; k++)
			s = (s + 1) & (HG_RET_SLOTS - 1);
		if (g[s].ch && g[s].ch != ch)
			break;
		r = &g[s];
		if (!r->ch) {
			r->ch = ch;
			r->head = r->tail = NULL;
			memset(r->m, 0, sizeof r->m);
			r->n = 0;
			order[ng++] = (unsigned char)s;
		}
		bit = (uint64_t)1 << (idx % HG_CHUNK_MAP_BITS);
		/* twice in one chain: a cycle, or a double free before the
		 * cell left this cache */
		if (r->m[idx / HG_CHUNK_MAP_BITS] & bit) {
			bad = d;
			break;
		}
		next = cell_next(d);
		r->m[idx / HG_CHUNK_MAP_BITS] |= bit;
		cell_set_next(d, r->head);
		r->head = d;
		if (!r->tail)
			r->tail = d;
		r->n++;
		*headp = next;
		if (*nfreep)
			(*nfreep)--;
		moved++;
	}

	hg_lock_enter(hb, HG_LK_RETURN);
	for (k = 0; k < ng; k++) {
		r = &g[order[k]];
		ch = r->ch;
		for (i = 0; i < HG_CHUNK_MAP_WORDS; i++)
			if (ch->gfree[i] & r->m[i])
				break;
		if (i < HG_CHUNK_MAP_WORDS || ch->in_gpool + r->n > ch->cells) {
			/* every cell of the group was vetted on its own: one the
			 * pool refuses does not drop the others */
			for (d = r->head, s = 0; d && s < r->n; d = next, s++) {
				next = cell_next(d);
				if (hg_gpool_push(hb, c, d) < 0)
					*refused = 1;
			}
			continue;
		}
		for (i = 0; i < HG_CHUNK_MAP_WORDS; i++)
			ch->gfree[i] |= r->m[i];
		cell_set_next(r->tail, ch->free_head);
		ch->free_head = r->head;
		ch->in_gpool += r->n;
		hb->gpool_n[c] += r->n;
		block_regrade(hb, c, ch);
	}
	if (bad) {
		hg_gpool_push(hb, c, bad);
		*refused = 1;
	}
	if (*refused) {
		*headp = NULL;
		*nfreep = 0;
	}
	hb->ret_batches++;
	hb->ret_cells += moved;
	hb->ret_groups += ng;
	if (!hb->gc_deferred &&
	    hb->ndrained[c] > hb->gc_keep[c] + HG_GC_EMERGENCY)
		hb->gc_inline_blocks += hg_gc_class(hb, c, hb->gc_keep[c], HG_GC_EMERGENCY);
	hg_lock_leave(hb);
	return moved;
}

/* the block a refill takes from: the fewest free cells first, as
 * hg_gpool_pop(), so emptier blocks drain */
static inline struct hg_chunk *take_pick(struct hg_block *hb, int c)
{
	unsigned int g;

	for (g = 0; g < HG_GRADES; g++)
		if (hb->bucket[c][g])
			return hb->bucket[c][g];
	return hb->drained[c];
}

/* whole free lists, block by block, until @want cells or a list that would
 * pass @limit; the walk over the cells - cold, another core freed them - is
 * left to hg_gpool_take_vet() outside the lock, against the map copied
 * here. A block whose list is missing stops the take: hg_gpool_pop() names
 * it. Returns the blocks taken */
unsigned int hg_gpool_take(struct hg_block *hb, int c, unsigned int want,
		unsigned int limit, struct hg_take *t)
{
	unsigned int k = 0, got = 0;
	struct hg_chunk *ch;

	while (got < want && k < HG_TAKE_MAX && (ch = take_pick(hb, c))) {
		if (!ch->free_head || !ch->in_gpool || got + ch->in_gpool > limit)
			break;
		t[k].ch = ch;
		t[k].head = ch->free_head;
		t[k].tail = NULL;
		t[k].n = ch->in_gpool;
		memcpy(t[k].m, ch->gfree, sizeof t[k].m);
		got += ch->in_gpool;
		hb->gpool_n[c] -= ch->in_gpool;
		ch->in_gpool = 0;
		ch->free_head = NULL;
		memset(ch->gfree, 0, sizeof ch->gfree);
		block_regrade(hb, c, ch);
		k++;
	}
	if (k) {
		hb->take_refills++;
		hb->take_blocks += k;
		hb->take_cells += got;
	}
	return k;
}

/* every link must be a cell of the block that was free by the copied map,
 * each met once, and the list exactly as long as the block's count: a link
 * overwritten after the free ends the list there (the rest leaks), so no
 * cell is handed out twice. The block cannot be reclaimed meanwhile - none
 * of its cells is in the pool. Returns the cells kept; @t->tail is the last */
unsigned int hg_gpool_take_vet(struct hg_block *hb, struct hg_take *t)
{
	struct hg_chunk *ch = t->ch;
	void *p = t->head, *prev = NULL;
	unsigned int n = 0;
	uint64_t bit;
	long i;

	while (p && n < t->n) {
		i = cell_index(ch, p);
		bit = i < 0 ? 0 : (uint64_t)1 << (i % HG_CHUNK_MAP_BITS);
		if (i < 0 || !(t->m[i / HG_CHUNK_MAP_BITS] & bit)) {
			LM_CRIT("%s: block %p (class %u) free chain points at %p, "
				"which is %s - the link was overwritten after the "
				"free; dropping the rest of the chain (%u cells "
				"leak)\n", hb->name, (void *)ch, ch->cls, p, i < 0 ?
				"not one of its cells" : "not free by the map",
				t->n - n);
			hg_corrupt(hb, HG_C_NFREE_UNDERFLOW);
			break;
		}
		t->m[i / HG_CHUNK_MAP_BITS] &= ~bit;
		prev = p;
		n++;
		p = cell_next(p);
	}
	if (n < t->n && !p) {
		LM_CRIT("%s: block %p (class %u) free chain ends early, %u cells "
			"short - the link was overwritten after the free\n",
			hb->name, (void *)ch, ch->cls, t->n - n);
		hg_corrupt(hb, HG_C_NFREE_UNDERFLOW);
	} else if (n == t->n && p) {
		LM_CRIT("%s: block %p (class %u) free chain runs past its %u "
			"cells at %p - the link was overwritten after the free; "
			"cut there\n", hb->name, (void *)ch, ch->cls, t->n, p);
		hg_corrupt(hb, HG_C_NFREE_UNDERFLOW);
	}
	if (prev)
		cell_set_next(prev, NULL);
	else
		t->head = NULL;
	t->tail = prev;
	return n;
}

void *hg_gpool_pop(struct hg_block *hb, int c)
{
	struct hg_chunk *ch = NULL;
	void *cell_start;
	unsigned int g;
	long i;

	for (g = 0; g < HG_GRADES; g++)
		if (hb->bucket[c][g]) {
			ch = hb->bucket[c][g];
			break;
		}
	if (!ch)
		ch = hb->drained[c];
	if (!ch)
		return NULL;

	cell_start = ch->free_head;
	if (!cell_start) {
		LM_CRIT("%s: block %p claims %u free cells but its list is empty - "
			"dropping it from the pool\n",
			hb->name, (void *)ch, ch->in_gpool);
		hg_corrupt(hb, HG_C_NFREE_UNDERFLOW);
		hb->gpool_n[c] -= ch->in_gpool;
		ch->in_gpool = 0;
		memset(ch->gfree, 0, sizeof ch->gfree);
		block_regrade(hb, c, ch);
		return NULL;
	}
	/* the head is vetted as well as its link: a first push was never
	 * checked as a link */
	i = cell_index(ch, cell_start);
	if (i < 0 || !map_test(ch, i) ||
	    !pool_link_ok(hb, ch, cell_next(cell_start), ch->in_gpool - 1)) {
		if (i >= 0 && map_test(ch, i)) {
			/* good head, bad link: serve the head and leak the rest
			 * rather than hand a cell out twice */
			map_clear(ch, i);
			hb->gpool_n[c] -= ch->in_gpool;
			ch->in_gpool = 0;
			ch->free_head = NULL;
			memset(ch->gfree, 0, sizeof ch->gfree);
			block_regrade(hb, c, ch);
			return cell_start;
		}
		LM_CRIT("%s: block %p (class %u) free head %p is not a free cell "
			"of the block - dropping the block's chain (%u cells leak)\n",
			hb->name, (void *)ch, ch->cls, cell_start, ch->in_gpool);
		hg_corrupt(hb, HG_C_NFREE_UNDERFLOW);
		hb->gpool_n[c] -= ch->in_gpool;
		ch->in_gpool = 0;
		ch->free_head = NULL;
		memset(ch->gfree, 0, sizeof ch->gfree);
		block_regrade(hb, c, ch);
		return NULL;
	}
	map_clear(ch, i);
	ch->free_head = cell_next(cell_start);
	ch->in_gpool--;
	hb->gpool_n[c]--;
	block_regrade(hb, c, ch);
	return cell_start;
}

void hg_gc_cycle(struct hg_block *hb)
{
	unsigned long budget = hb->size >> HG_GC_KEEP_BUDGET_SHIFT;
	int c;

	hg_xfer_cycle(hb);

	for (c = 0; c < HG_NCLASSES; c++) {
		unsigned int demand = hb->carves_cycle[c], keep = hb->gc_keep[c] / 2;
		unsigned long bsz = chunk_size_for(hb, c);
		unsigned long cap = bsz ? budget / bsz : 0;

		hb->carves_cycle[c] = 0;
		if (demand > keep)
			keep = demand;
		if (cap > HG_GC_KEEP_MAX)
			cap = HG_GC_KEEP_MAX;
		hb->gc_keep[c] = keep > cap ? (unsigned int)cap : keep;
	}
}

/* round-robin, so one class cannot starve the rest of the budget */
unsigned int hg_gc_tick(struct hg_block *hb, unsigned int budget)
{
	unsigned int done = 0, n;
	int i, c;

	for (i = 0; i < HG_NCLASSES && done < budget; i++) {
		c = (hb->gc_next_class + i) % HG_NCLASSES;
		if (hb->ndrained[c] <= hb->gc_keep[c])
			continue;
		n = hg_gc_class(hb, c, hb->gc_keep[c], budget - done);
		done += n;
	}
	hb->gc_next_class = (hb->gc_next_class + 1) % HG_NCLASSES;
	hb->gc_tick_blocks += done;
	return done;
}
#endif /* HG_MALLOC, statistics included */
