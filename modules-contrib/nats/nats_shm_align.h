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
 */

/*
 * nats_shm_align.h -- shared memory on a cache line boundary.
 *
 * shm_malloc() aligns to 8 bytes.  A type declared aligned(64), as the
 * per-process statistics slots are, needs more: access at any other
 * address is undefined, and the compiler may use instructions that fault
 * on it.
 */

#ifndef NATS_SHM_ALIGN_H
#define NATS_SHM_ALIGN_H

#include <stddef.h>
#include <stdint.h>

#include "../../mem/shm_mem.h"

#define NATS_SHM_ALIGN 64

/**
 * Allocate shared memory that starts on a NATS_SHM_ALIGN boundary.
 *
 * @param size  Bytes wanted.
 * @return      The memory, not initialized, or NULL.  Freed by
 *              nats_shm_free_aligned() only.
 */
static inline void *nats_shm_malloc_aligned(size_t size)
{
	void *block = shm_malloc(size + NATS_SHM_ALIGN - 1 + sizeof(void *));
	uintptr_t p;

	if (!block)
		return NULL;
	p = ((uintptr_t)block + sizeof(void *) + NATS_SHM_ALIGN - 1)
		& ~(uintptr_t)(NATS_SHM_ALIGN - 1);
	/* what shm_free() takes is kept right before the memory */
	((void **)p)[-1] = block;
	return (void *)p;
}

/* Free what nats_shm_malloc_aligned() returned; not NULL. */
static inline void nats_shm_free_aligned(void *p)
{
	shm_free(((void **)p)[-1]);
}

#endif /* NATS_SHM_ALIGN_H */
