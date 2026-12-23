/*
 * Copyright (C) 2026 OpenSIPS Solutions
 * Copyright (C) 2026 Norm Brandinger <n.brandinger@gmail.com>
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 *
 * Shared memory on a cache line boundary (nats_shm_align.h): whatever
 * shm_malloc() returns, the memory handed out is aligned and all of it is
 * the caller's.  A wrong pointer given back stops the debug allocator.
 */

#include <tap.h>
#include <stdint.h>
#include <string.h>

#include "../nats_shm_align.h"

#include "nats_ut.h"

void nats_ut_shm_align(void)
{
	void *pad[8], *p[8];
	int i, aligned = 0, intact = 1;

	/* blocks of different sizes in between move the start around */
	for (i = 0; i < 8; i++) {
		pad[i] = shm_malloc(8 * (i + 1));
		p[i] = nats_shm_malloc_aligned(200);
		if (!pad[i] || !p[i]) {
			ok(0, "shm_align: allocated");
			return;
		}
		memset(p[i], i, 200);
		aligned += (uintptr_t)p[i] % NATS_SHM_ALIGN == 0;
	}
	for (i = 0; i < 8; i++)
		if (((char *)p[i])[0] != i || ((char *)p[i])[199] != i)
			intact = 0;
	ok(aligned == 8, "shm_align: 8 of 8 blocks start on a cache line (%d)",
		aligned);
	ok(intact, "shm_align: no block overlaps another");
	for (i = 0; i < 8; i++) {
		nats_shm_free_aligned(p[i]);
		shm_free(pad[i]);
	}
}
