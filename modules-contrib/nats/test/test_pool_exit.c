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
 * What a process published just before it exits.  libnats keeps it in a
 * buffer that its own threads write out, and exit() stops those threads;
 * only the attendant runs mod_destroy, so the pool flushes the connection
 * of every other process from an atexit() handler.
 *
 * The real pool (nats_pool.c) against the fake libnats of nats_ut_fake.c.
 * Each scenario is a child process that ends with exit(), and hands its
 * records over in a shared page from an atexit() handler of its own.
 */

#include <tap.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include "../../../globals.h"
#include "../../../pt.h"
#include "../../../sr_module.h"
#include "../nats_pool.h"

#include "nats_ut.h"
#include "nats_ut_fake.h"

/* what the child had asked libnats for when it was gone */
static struct nats_ut_fake *seen;
static pid_t child;

/* registered before the pool registers its handler, so it runs after it */
static void hand_over(void)
{
	if (getpid() == child)
		*seen = nf;
	_exit(0);
}

static void on_term(int sig)
{
	(void)sig;
	exit(0);
}

static int run_child(void (*f)(void))
{
	pid_t pid;
	int st = -1;

	memset(seen, 0, sizeof *seen);
	pid = fork();
	if (pid == 0) {
		child = getpid();
		process_no = 3;       /* a worker, not the attendant */
		if (atexit(hand_over) != 0)
			_exit(1);
		f();
		exit(0);
	}
	if (pid > 0)
		waitpid(pid, &st, 0);
	return pid > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* ── the children ───────────────────────────────────────────────── */

static void c_jetstream(void)
{
	nats_pool_get_js();
}

static void c_core_only(void)
{
	nats_pool_get();
}

static void c_disconnected(void)
{
	nats_pool_get_js();
	nf.disconnected_cb(nats_pool_get(), NULL);
}

static void c_never_connected(void)
{
}

static void c_forks(void)
{
	pid_t pid;

	/* a child of the worker (the exec module) inherits the connection,
	 * not the threads: its exit must leave libnats alone */
	nats_pool_get_js();
	pid = fork();
	if (pid == 0) {
		child = getpid();
		exit(0);
	}
	waitpid(pid, NULL, 0);
	/* the records of the grandchild; the worker leaves none */
	_exit(0);
}

static void c_sigterm(void)
{
	/* the core's SIGTERM handler exits a process wherever it is, which
	 * may be inside libnats with a lock held */
	signal(SIGTERM, on_term);
	nats_pool_get_js();
	raise(SIGTERM);
}

void nats_ut_pool_exit(void)
{
	seen = mmap(NULL, sizeof *seen, PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (seen == MAP_FAILED) {
		fail("exit: mmap");
		return;
	}
	nats_ut_begin();
	if (nats_pool_drain_timeout_setter(INT_PARAM, (void *)(long)1234) != 0 ||
	    nats_pool_register("nats://127.0.0.1:4222", "test", 2000, 3) != 0) {
		nats_ut_end();
		fail("exit: pool setup");
		return;
	}

	ok(run_child(c_jetstream) && seen->seq_async_complete == 1
		&& seen->async_complete_wait == 1234,
		"a process that exits waits for its JetStream acks, "
		"drain_timeout_ms at most");
	ok(seen->n_flush == 1 && seen->seq_flush == 2
		&& seen->flush_wait > 0 && seen->flush_wait <= 1234,
		"...then flushes the connection, within the same budget");
	ok(seen->n_js_destroy == 0 && seen->n_conn_destroy == 0,
		"...and leaves the handles alone: other threads may use them");
	ok(run_child(c_core_only) && seen->n_connect == 1
		&& seen->seq_async_complete == 0 && seen->n_flush == 1,
		"no JetStream context: flushed as well");
	ok(run_child(c_disconnected) && seen->n_connect == 1
		&& seen->seq_async_complete == 0 && seen->n_flush == 0,
		"disconnected: exits at once");
	ok(run_child(c_never_connected) && seen->n_connect == 0
		&& seen->n_flush == 0,
		"a process without a connection: no libnats call");
	ok(run_child(c_forks) && seen->n_connect == 1
		&& seen->seq_async_complete == 0 && seen->n_flush == 0,
		"a child forked by a worker leaves the worker's connection alone");
	ok(run_child(c_sigterm) && seen->n_connect == 1
		&& seen->seq_async_complete == 0 && seen->n_flush == 0,
		"exit() from the SIGTERM handler: no libnats call");

	nats_ut_end();
	munmap(seen, sizeof *seen);
}
