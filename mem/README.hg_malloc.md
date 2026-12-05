# HG_MALLOC

A memory allocator for shared and private memory, selected at runtime with `-a HG_MALLOC`. This document covers how it works, how to configure, run and monitor it. Measurements: https://github.com/Lt-Flash/opensips/blob/hg_malloc/docs/benchmarks.md

## 1. Allocation

**Size classes.** Requests up to 65,472 B (including an 8-byte cell header) are served from 21 fixed size classes, 64 B to 65,472 B; the four top powers of two are trimmed by 64 B (8,128, 16,320, 32,704 and 65,472 B) so every block they get holds a whole number of cells. Every cell carries a small hidden header with its class, so a free needs no lookup. Larger requests go to a coalescing large tier that packs into whole pages; its free fragments sit on one list per power of two of their size, so a request looks only at lists that can hold it.

**The common path takes no lock.** Each process (and each thread of a threaded process) keeps a private free list per class. An allocation pops from it and a free pushes to it - no lock, no shared cache line. When a private list runs dry it refills a batch from a shared per-class pool; when it grows past its threshold it donates a batch back. Only those batch transfers take the arena lock. A thread's list for a class holds at most its share of a quarter of the arena: the arena's current size, split over the threads that cache in it (every process plus TCP main's I/O threads for a shared arena; the owner, plus its I/O threads in TCP main, for pkg) and over the 21 classes - at least one cell, at most 256, re-sized whenever the arena grows or shrinks. (Setting `event_shm_threshold` adds a read of every process's counters to each shm allocation and free, to compute the percentage.)

**Transfer cache.** In a shared arena a donated batch is parked whole, as a chain, in a small per-class cache, and a refill takes a parked chain whole: one pointer swap under the lock instead of a walk of 32 to 128 cells. A class parks up to 64 chains, 1/128 of the arena and at most 32 MB; when its cache is full or empty, the batch moves cell by cell as before. A class idle for a GC cycle hands a chain back to its blocks, and a carve at exhaustion hands them all back. Private (pkg) arenas have no transfer cache.

**Blocks and the buddy allocator.** The arena is a grid of pages the size of the host's transparent huge page (the PMD size) - 2 MB on x86-64, 32 MB on arm64 with 16 KB base pages; where it is larger than 32 MB (arm64 with 64 KB base pages) the grid is 2 MB - whichever of the four tiers backs them. A boot with another default hugetlb size (`default_hugepagesz=1G`) does not change it: `MAP_HUGETLB` asks for pages of the grid's size. A buddy allocator inside each page hands out blocks, and a block is carved into cells of one class. On 64-bit and SPARC builds each cell's header also holds its offset from its block's start, so a cell going back to the shared pool finds its block without the page's leaf map; an offset that is off the leaf grid or leaves the page is refused, and one that names another block fails the cell-boundary check. The shared pool keeps each block's free cells on that block and refills from the fullest partially-used block, so emptier blocks drain completely. A block whose cells are all free goes back to the buddy and can be re-cut for any class - memory used by a burst of one size is not stranded there.

**Small arenas.** An arena with an INIT under one huge page settles its page size by the backing it gets. On plain 4 KB memory it runs in small mode, on 256 KB pages: at least 256 KB with a cap, 512 KB without. On huge pages its INIT is raised to one huge page, and an arena whose cap leaves no room above that page is refused at startup.

**Idle caches are swept.** Every 30 s each process flushes what its private lists hold back to the shared pool (staggered, a process or two per second), keeping a small residue for the classes it is actively using; TCP main's I/O threads, which IPC cannot reach, flush at their next job after a sweep, and a process without IPC (the attendant, the timers, some module processes) finds a flag in shared memory at its next allocation or donation. The unused cells of a block a thread carved (its bump region) go back too once the class has been idle for a sweep. A process that leaves for good - an auto-scaled worker going away - first hands back everything it holds, the unused rest of the blocks it carved included. Without these, a worker that went idle or left would keep its cells forever; one that crashes still does, until restart.

**Integrity checks.** Every cell header carries the cell's state (fresh, live or free) and a 16-bit checksum over its address, class and state, seeded per run - a check against accidents, not a security mechanism. A free needs an intact header in the live state and moves it to free in one atomic step (under the arena lock for a large fragment). For a double free that leaves three cases: two frees of one cell at the same moment, in two processes - only one takes effect; a second free before the cell is handed out again - refused, whatever came between the two; a second free after the cell was handed out again - not detectable (see Known limits). A pointer into the middle of a cell, or one whose header a neighbour's overflow overwrote, is refused as well; every block leaves its last 32 bytes unused, so a short overrun of its last cell cannot reach the next block's header, and the chunk, free-block and large-chunk links there are checked against their neighbours before an unlink follows them (a damaged chunk is left out, a damaged free list rebuilt from the bitmaps); an allocation takes only an intact fresh or free cell, so a cell is never handed out twice. Each block also keeps a map of which of its cells are in the shared pool, and every free-list link the pool or a private list follows is checked against the arena, so a scribbled link stops the walk instead of leading it off the arena. HG_MALLOC_DBG adds two checks. Every allocation gets a red zone and a trailer after the size asked for, checked at free and at realloc, so a write past the request is found. A freed cell is filled with a poison pattern by the freeing thread and held in that thread's quarantine (up to 256 cells and about a thousandth of the arena's reservation, 16 KB to 1 MB, per thread) before it can be reused; the same thread checks the poison when it lets the cell go - when the quarantine is full, when an allocation would otherwise fail, and when the process leaves for good. A cell in quarantine is on no free list, so it cannot be handed out before that check, and the poison is in the memory itself, so a write through a dangling pointer is found whichever process made it; it is reported with the site of the free, and the cell is leaked. Without the debug variant, `hg_mem_check = 1` gives every new allocation a guard: the size asked for is kept in the cell's last 4 bytes (in the header's alignment pad on a 32-bit build with both or neither of DBG_MALLOC and SHM_EXTRA_STATS), and the 8 bytes after it (fewer where the cell ends sooner, never none: the allocation is sized a byte up) hold a fixed pattern, checked at free and at realloc - a write of even one byte past the request is found, at the cost of the 8-byte store and its check. A cell's own state says whether it carries a guard, so the shared arena guards from the moment the config is read, and cells taken before that are freed unchecked. All are counted in `core:hg_stats` (`corruption`) and logged at CRITICAL on each detection; a refused cell is leaked, never reused, and the process keeps running - unless `hg_mem_check = 2`, which aborts on the first detection, after logging it, for a core at the point of damage, as Q_MALLOC_DBG does.

**Sanitizers.** An arena is one mapping, so on its own ASan or Valgrind sees every byte of it as valid. Built with ASan (or with Valgrind's headers and `-DHG_VALGRIND`), HG tells the tool which bytes of a pkg cell the caller may touch: the bytes asked for, not the rest of the cell, and nothing of a freed cell but its free-list link - so ASan stops a pkg use after free, or an overflow into the rest of the cell, at the faulting instruction (an overflow that reaches the next cell lands on its header, which stays open for the allocator, and is caught by the header's checksum instead). Shared arenas are left unmarked: both tools keep that state per process, so a cell freed in one process and handed out again in another would be reported by the first; HG_MALLOC_DBG's in-band poison covers them instead. Under ThreadSanitizer the arena lock is marked as the acquire and release it is (`mem/hg_san.h`). The ASan path is run in the fork's CI; the Valgrind path (`-DHG_VALGRIND`) is set by no build file and has not been run.

## 2. Backing memory

The arena is acquired through four tiers, best first, each verified from the kernel's own counters rather than assumed:

| tier | mechanism | notes |
|---|---|---|
| 1 | `mmap(MAP_HUGETLB)` | huge pages from the hugetlb pool; unswappable; shared arenas only |
| 2 | THP: `MADV_HUGEPAGE` before first touch | huge pages at fault, from general memory |
| 3 | THP: `MADV_COLLAPSE` after fill | pages collapsed into huge pages afterwards |
| 4 | plain 4 KB pages | always available |

Tiers 2-4 pin the committed arena with `mlock()`. The startup log names the tier achieved, and says why when THP is turned off by a host setting. Huge pages make the allocator's own work cheaper but are not required; an arena on 4 KB pages behaves the same.

In a container whose `/proc/meminfo` is served by LXCFS (Proxmox and LXD, for example), the huge page counts there read 0 (`ShmemHugePages` always, `AnonHugePages` on cgroup v2), so HG counts the process's own from `/proc/self/smaps_rollup` instead.

**Each growth step negotiates its own backing.** A step may land on a different tier than the memory before it, so `core:hg_stats` reports `tier_bytes` - the split by tier - whenever more than one tier holds bytes. On tier 3 a step taken by a worker that ran out of memory is published on 4 KB pages at once and collapsed by the maintenance process afterwards - one page at a time, with the arena lock released, for up to 100 ms a second, retrying a page the kernel cannot collapse yet up to 16 times - so the worker never waits for `MADV_COLLAPSE` (about 36 ms per 16 MB step); a step taken ahead of demand collapses straight away. `core:hg_stats` counts these pages as `collapse_deferred`, `collapsed_late`, `collapse_retries` and `collapse_late_failed`.

**Tier 1 reserves the whole cap from the pool when the arena is created.** Growth on tier 1 therefore cannot fail half-way, and the pool must be sized for the caps (section 7). Pages the arena gives back when it shrinks return to the pool for anyone to take, so growing back into them can fail if something else took them meanwhile. If the pool can hold the initial size but not the cap, the arena keeps huge pages at its initial size, cannot grow, and says so at startup. If it cannot hold even the initial size, the arena starts on THP with its full cap and stays elastic.

**Private arenas never take tier 1.** Each is copied on write into the processes forked after it - the pre-fork arena into every child, a child's own into whatever a module forks without the core's child init - and a copy-on-write fault on a hugetlb page with the pool empty is a SIGBUS, where THP falls back to 4 KB pages.

## 3. Elastic arenas

`-m INIT:CAP` (and `-M INIT:CAP` for the private arenas) makes an arena elastic. Without a cap it is fixed at its size. For the smallest INIT see Small arenas (section 1).

**One mapping, created before fork.** The whole cap is mapped once, shared, before any worker forks, with `MAP_NORESERVE` (it is address space until committed). Growth and shrink never create or change mappings - they populate and release ranges of that one shared object, which every process sees immediately. An untouched reserved range costs only page-table entries. Memory locks do not survive `fork()`, so the attendant pins the shared arenas again after `daemonize()`. Arenas are in core dumps like any allocator's memory; `HG_DUMP_ARENA=0` in the environment keeps them out. `opensips -c` / `-C` only reserves the arenas: INIT is not pre-faulted or pinned, and the RAM check is skipped.

**Committed and reserved.** `committed` is what is backed, pinned and usable; `cap` is the size of the reservation. The buddy's page descriptors are laid out for the whole cap at startup, so a grow only publishes pages - it never needs to find room for metadata in an arena that is full.

### 3.1 Growth

Three triggers, one mechanism:

- **Exhaustion** - always armed once a cap exists. An allocation that finds no memory grows the arena and retries once.
- **Headroom** (`hg_grow_ahead`, default on) - when the free part of the arena drops below twice its reserve floor, one step is grown ahead of demand.
- **Profile** - with an `auto_scaling_profile`, usage is sampled once per cycle; at the end of each block of W cycles, if it was at or above the up-threshold in at least C of them, one step is grown before anything fails.

**A grow is a three-phase commit.** The step is reserved under the arena lock; the expensive part - faulting the pages in, pinning them, verifying their backing - runs with the lock released; the new pages are published under the lock again, in constant time. Other allocations keep running throughout. One grow is in flight at a time: a process that runs out while it is in progress waits for the publish without holding the lock (up to 2 s, then the request fails and `grow_wait_timeouts` counts it).

**The maintenance process.** Elastic shared arenas (the shm arena and module arenas) get a dedicated core process, `HG maintenance`. It serves no requests; every second it applies the headroom rule, every `hg_scaling_cycle` seconds it evaluates the profile and the shrink policy, and it does the populate of any step it grows itself - so no SIP worker waits on a proactive grow. An `mlock()` lasts only as long as the process that made it, so it also pins what a worker grows on exhaustion, and that stays pinned after the worker exits (when the memory-lock limit does not bind; with a limit, its own grows need it). Private arenas have no maintenance process: each process runs its own arena's policy in its 30 s cache sweep. A shared arena without a maintenance process (a fixed `-m`, a fixed module arena) runs its garbage collection from the stats timer at the same 30 s interval.

**Step size.** `shm_grow_granule` / `pkg_grow_granule`, default 16 MB, rounded to the arena page. Smaller steps track demand more closely and make each commit shorter.

### 3.2 Limits

Growth stops at the smallest of three limits:

| limit | what | refusal |
|---|---|---|
| admin | the profile's scale-up target, else the cap | logged as a notice - a limit doing its job |
| backing | the kernel failing to back the memory; on tier 1 also the hugetlb pool (checked at startup) or the memory-lock limit | resource refusal |
| host memory | `MemAvailable` must stay above `hg_ram_floor_mb` (default MemTotal/20, at least the smaller of 256 MB and MemTotal/8); in a memory-limited cgroup (a container, a unit's `MemoryMax`) the cgroup's limit less what it holds must also stay above the same floor computed on the limit | resource refusal |

The host-memory check charges a step's real size, a private arena's too: `MemAvailable` already counts what the other processes hold, and the floor absorbs grows that race each other. Tier 1 skips it: hugetlb pages were taken from host memory when the pool was created.

The same floor guards the INITs: at startup every process's private arena is checked against RAM before anything forks, and each later fork - the auto-scaler's included - is skipped if its INIT does not fit (see [Host memory checks](#host-memory-checks)).

On hugetlb pages every grow is an `mlock()` of the new range, and `mlock()` checks `RLIMIT_MEMLOCK` on hugetlb mappings too, so there a low limit refuses growth: the arena warns at startup, and a refused grow names the resource that ran out - the limit, or the hugetlb pool. On tiers 2-4 the pin is a latency guarantee, not a requirement: an arena that could not pin its initial size runs unpinned, and a grow the limit cannot cover continues unpinned instead of being refused (section 8).

### 3.3 GROW-BLOCKED

Only resource refusals count: on any tier the host floor or the kernel failing to back the memory, and on hugetlb pages also the memory-lock limit or the pool. Reaching the cap or the profile's scale-up target is a limit doing its job: it is logged once as a notice and counted in `grow_refused`, and never latches.

A resource refusal that persists is an incident; a single one is not. The first refusal arms the state. It latches at the next 30 s sweep tick if refusals continued, or sooner if a reclaim pass did not help. It clears on the next successful grow, or when free space recovers above twice the reserve floor. Isolated refusals never latch.

When latched: the `hg_shm_grow_blocked` statistic is 1, one warning is logged, and the `E_CORE_SHM_GROW_BLOCKED` event is raised at the next sweep tick - from the sweep timer, never under the arena lock - with `arena`, `committed_mb`, `cap_mb` and `grow_refused`. While it lasts the event is raised again periodically.

```
event_route[E_CORE_SHM_GROW_BLOCKED] {
    xlog("L_CRIT", "shm arena cannot grow: $param(committed_mb) of $param(cap_mb) MB committed, $param(grow_refused) refusals\n");
}
```

Refusal details are logged once per episode; `grow_refused` carries the count, and `last_grow_refusal` in `core:hg_stats` names what refused the latest grow: `cap`, `profile_ceiling`, `host_ram_floor`, `cgroup_limit`, `memlock_limit`, `hugetlb_pool`, `mlock_failed`, `hole_repin_failed`, `populate_failed` (the kernel could not back the range: host or cgroup memory is short), `grow_wait_timeout` or `dry_run` (`none` until the first refusal). It stays after growth works again; `grow_blocked` says whether it is current.

### 3.4 Shrink

**Only whole free pages are released.** A page is released only when the buddy has merged it back into one free top-level block - which means no cell in it is in use or sitting in any process's private cache. No coordination with other processes is needed: nothing can hold a pointer into it.

**The drain.** The shrink decision is made per policy cycle. With a profile, the arena starts draining after usage has stayed at or below the down-threshold for the profile's C consecutive cycles; a profile without a `scale down` clause never shrinks. Without a profile, an elastic arena drains after 4 quiet sweeps (2 minutes) in which its free space exceeds one page plus four times the reserve floor. A shared arena then releases up to `hg_shrink_step` (default 64 MB) per maintenance tick from the top of the arena, and with `hg_interior_release = 1` up to another `hg_shrink_step` from inside it; a private arena releases one step per quiet window. The gates are re-checked every tick, and the drain stops at the headroom line, so a release never triggers the grow that would undo it. Any grow ends the drain, and shrink counting resumes only after a cool-off: `shm_shrink_cooldown` / `pkg_shrink_cooldown` cycles when set, else 10 x C cycles (C = the profile's scale-down cycle count, the delay OpenSIPS uses for process scaling).

**The release.** Pages leave the free list first, under the lock; the release itself (`MADV_REMOVE` on the shared arena, `MADV_DONTNEED` on a private one) runs with the lock dropped; if the kernel refuses, the pages go straight back. On tier 1 released pages return to the hugetlb pool. A kernel that does not support the advice leaves the arena grown and is noted once; no further release is attempted.

## 4. Private (pkg) arenas

- Each process creates its own private arena at fork, after the configuration is parsed, so `-M INIT:CAP` and `pkg_auto_scaling_profile` apply to every process individually. No private arena uses hugetlb pages (section 2), so no process can fault on the pool through a copy-on-write page. The pre-fork parent arena never gets the profile; it keeps the `-M` cap and can still grow on exhaustion.
- A process grows only its own arena; its policy, and its GROW-BLOCKED latch, run in its own 30 s sweep, whatever `hg_scaling_cycle` is set to. Each process publishes its refusals and GROW-BLOCKED state at that sweep, summed as `hg_pkg_grow_refused` and `hg_pkg_grow_blocked`. A child's copy of the parent's arena, which only the frees of pre-fork pointers reach, is marked as inherited at fork: it is never grown and its figures are not published, but it gives back the pages those frees empty.
- Host cost multiplies with the process count.

## 5. Module arenas

A module can ask for its own HG-managed arena with `mem/mem_arena.h` - for a cache whose size and lifetime have nothing to do with transactions. It gets the same size classes, caches, reclaim and elastic growth, independent of the core `-a` choice, and appears in `core:hg_stats` (not in the `hgmem:` statistics, which describe the core shm arena). When HG_MALLOC is not built, the API compiles to stubs that return NULL, so the module must fall back to ordinary shm itself.

## 6. Monitoring

**MI:** `core:hg_stats` returns, per arena (the shared arena, every module arena, and the calling process's private one):

| field | meaning |
|---|---|
| `tier`, `tier_bytes` | backing achieved at startup; per-tier split when growth mixed tiers |
| `committed`, `cap`, `grow_headroom` | elastic state |
| `pinned_mb`, `unpinned` | memory locked in RAM, counted page by page; `unpinned` is 1 when the arena runs swappable because init could not lock it or the memory-lock limit could not cover a grow |
| `guard` | 1 when new allocations get the `hg_mem_check` guard |
| `grows`, `grows_proactive`, `grows_exhaustion`, `grow_refused`, `last_grow_refusal`, `grow_blocked` | growth history, what refused the latest grow (section 3.3) and the latched gauge |
| `shrinks`, `punches`, `draining`, `whole_free_pages` | release history and what could be released now |
| `punched_pages`, `repins`, `repin_failed`, `hole_regrows` | pages released and not yet taken back, pages taken back and how many of them could not be pinned again, grows served from released pages |
| `grow_inflight`, `grow_waits`, `grow_wait_timeouts`, `maintenance_process` | a grow in progress, workers that waited for one and those that gave up; the `HG maintenance` process number, -1 for a fixed arena |
| `live_committed`, `live_peak`, `live_cells`, `live_payload`, `carved_peak`, `free_to_carve`, per-class carve and reuse | what is in use, its peak, and where |
| `blocks_carved`, `blocks_returned`, `gc_passes`, `gc_tick_blocks`, `gc_inline_blocks`, `gc_kept_blocks`; per class `gc_keep` | the GC: class blocks cut and given back to the buddy, blocks given back by the maintenance tick and inline (memory pressure, a sweep's flush), empty blocks kept for reuse |
| `cache_flushes`, `cells_flushed`, `sweeps_skipped`, `pressure_flushes`, `pressure_cells` | the 30 s sweep: flushes run, cells they brought back, sweeps with nothing to flush; flushes a process made when carving ran out, and their cells |
| `reserve_floor`, `below_floor`, `floor_crossings` | the reserve floor (free memory at 1/16 of the committed pages; dropping below it while the arena cannot grow makes every thread flush its cache for the arena in batches before its next refill, and the rest go at the 30 s sweep; an arena that can grow just grows), 1 from the drop until free memory is back above twice the floor, and how often it dropped below |
| `large_backing`, `large_live`, `large_recycled`, `large_chunks_carved`, `large_chunks_returned` | requests above the top class (65,472 B): bytes of the chunks that hold them, bytes in use, free bytes inside those chunks; chunks taken from and given back to the buddy (taken far ahead of given back means alloc/free churn) |
| `buddy_splits`, `buddy_merges`, `buddy_free_leaves`, `buddy_free_orders` | the buddy allocator: splits and merges since startup, free leaves, and free runs per order, which tells whether a large chunk can still be served |
| `xfer_puts`, `xfer_gets`, `xfer_full`, `xfer_drained`; per class `xfer_chains`, `xfer_cap` | the transfer cache: chains parked and taken whole, donations it had no room for, cells handed back from parked chains; chains parked now and the class's cap |
| `ret_batches`, `ret_cells`, `ret_groups` | cache halves given back to the shared pool past a full transfer cache, the cells in them, and the blocks they were grouped into |
| `take_refills`, `take_blocks`, `take_cells` | refills that took whole block lists from the shared pool, the blocks, and the cells in them |
| `alloc_failed`, `out_of_memory` | allocations refused for lack of memory, and 1 while such an episode is ongoing |
| `lock` | hold and wait histograms per reason (refill, return, flush, large, policy, stats, other), stalls, the worst hold and its reason, commit and release times |
| `corruption` | double frees, foreign pointers, bad classes, damaged headers, writes past the request (HG_MALLOC_DBG or `hg_mem_check`) and - under HG_MALLOC_DBG - after free, counted per kind |

**Statistics:** `hg_shm_*` counters in the `hgmem:` group (growth, refusals, the GROW-BLOCKED gauge), plus `hg_pkg_grow_refused` and `hg_pkg_grow_blocked` summed over every process's private arena, suitable for Prometheus.

**Events:** `E_CORE_SHM_GROW_BLOCKED` (section 3.3) and `E_CORE_HG_LOCK_STALL`, raised for a core shm arena lock hold at or above `hg_lock_stall_us` (default 1000 us), with `reason`, `hold_us`, `process` and `stalls`.

**Note on `shmem:free_size`.** It counts only memory not yet carved into size-class blocks. Free cells already carved - in private caches or the shared pool - are reusable for their class but not counted as free, so free memory reads lower than what is reusable. Alert on `grow_blocked` and on the lock statistics, not on `free_size`.

## 7. Sizing

1. **Memory lock limit:** `LimitMEMLOCK=infinity` in the service unit (or `ulimit -l unlimited`). Required for an elastic arena on hugetlb pages; recommended on the other tiers, where without it the arena runs unpinned and can be swapped.
2. **Tier 1 pool:** reserve the `-m` cap, in 2 MB pages, plus a margin of about 12%; private arenas never use the pool. A pool that cannot fit the cap gives a fixed shared arena on huge pages.
   **Tiers 2-3:** THP `enabled` = `madvise` or `always` for the private arenas, and, instead of a pool, `shmem_enabled` = `advise` or `always` for the shared arena. Without THP the private arenas run on 4 KB pages, and so does the shared arena unless a pool backs it.
3. **Private caps multiply:** `-M 16:64` on 30 processes is up to 1.9 GB of potential pinned growth.
4. **Tier 1 releases go back to the pool,** not to general memory; shrink `vm.nr_hugepages` to give them to the host.
5. **Measuring the pool:** `HugePages_Free` alone also moves with private hugetlb use; the shared arena's pages are `(HugePages_Total - HugePages_Free) - sum of Private_Hugetlb over all processes`.
6. **Memory per object:** a little more than the other allocators, from size-class rounding - +2% live memory on 400k registrations, 5-13% on tm's 1-4 KB objects at rates with no drops. Under overload the total is lower, because nothing waits in memory for retransmissions: see [memory under load](https://github.com/Lt-Flash/opensips/blob/hg_malloc/docs/benchmarks.md#memory-under-load). `used_size` counts each object at its class size, so it reads higher than the bytes requested.

## 8. Troubleshooting

| symptom | cause | fix |
|---|---|---|
| startup: `RLIMIT_MEMLOCK is N KB, but growing on hugetlb pages needs M KB locked` | memory lock limit too low for growth on hugetlb pages | `LimitMEMLOCK=infinity` in the unit |
| `cannot grow ...: RLIMIT_MEMLOCK is N KB` | the same, at grow time | the same |
| warning: `MAP_HUGETLB refused a ... MB shared arena ... although the pool has N free ... pages` | a NUMA binding (numactl, a cpuset) that leaves out the nodes holding the pool, or a hugetlb cgroup limit | bind to a node that holds pages, or reserve the pool on the bound node (`/sys/devices/system/node/nodeN/hugepages/`) |
| notice: `hugetlb pool has N free ... pages ... a ... MB shared arena needs M: it falls back` | the pool is smaller than the arena | raise `vm.nr_hugepages` |
| `hugetlb pool cannot back a ... cap` at startup | `vm.nr_hugepages` smaller than the caps | grow the pool (section 7), restart |
| startup: `below the 512 KB minimum viable arena` | a fixed arena (no cap) under 512 KB | give a cap (`-M 256k:2m`) or INIT of at least 512 KB |
| startup: `on huge pages INIT is at least one huge page ... no room to grow` | INIT under 2 MB on huge pages with a cap of 2 MB or less | raise the cap, or give INIT as 2 MB for a fixed arena |
| notice: `INIT raised from ... to 2 MB` | INIT under 2 MB on huge pages | expected; give INIT as 2 MB to silence it |
| startup: `the N processes started now need ... MB of RAM` | `-M` INIT x processes does not fit in RAM above the floor | lower `-M` INIT or the worker counts, or add memory |
| `not forking more processes until memory frees up` | the auto-scaler wants a process whose INIT does not fit | lower the scale-up maximum or `-M` INIT; OpenSIPS keeps running meanwhile |
| `no more HG_MALLOC arena memory ...`, then `N allocations failed in the last 30 s` | the arena is full and cannot grow (cap reached, or growth refused) | raise the cap or the host's free memory; `core:hg_stats` shows what fills it. The first failure of an episode is logged in full, the rest are summarised every 30 s |
| `the arena has no growth room` | a profile is attached but `-m`/`-M` has no cap | add the cap: `-m 128:1024` |
| `scale-up target ... exceeds the ... reservation` | the profile wants more than the cap | raise the cap or lower the target |
| startup: `RLIMIT_MEMLOCK is N KB, less than the ... cap`, `continuing unpinned`, or `cannot pin a ... grow` | memory lock limit too low on tiers 2-4 | `LimitMEMLOCK=infinity` to keep the arena pinned; meanwhile it grows unpinned (swappable) rather than refusing |
| grown pages on 4 KB on a THP host | each step negotiates its own backing | expected; see `tier_bytes`, or use tier 1 |
| never shrinks | usage above the down-threshold, inside the post-grow cool-off, a profile without `scale down`, or the top page in use | check `core:hg_stats`; enable `hg_interior_release` to release from inside the arena |
| `DRY RUN - would grow` and allocations fail past the initial size | `hg_autoscale_dry_run = 1` blocks all growth | set 0 to act |
| testing under `ulimit -l` shows no refusals | running as root: `CAP_IPC_LOCK` lifts the limit | test as an unprivileged user (`setpriv`) |

## 9. Testing

`modules/hgstress` (excluded from the default build and from the packages; `include_modules= hgstress`, and it loads only with `modparam("hgstress", "enable", 1)`) is a multi-process soak: every worker churns stamped cells across all classes and the large tier, verifies the stamps while the others churn, and reports `PASS`/`FAIL` per worker; with `fill = 0` (and `max_small` to bound the sizes) it skips the stamps and measures the allocator alone, and `parent_pkg_kb` makes the parent hold that much pkg from `mod_init` and log the arena's size and free space after it, so every child forks with the parent's arena that full. Its MI commands park and release stamped memory (`hgstress:hgs_hold`, `hgstress:hgs_release`, to drive grow and shrink) and inject a double free, a scribbled link or a one-byte overrun (`hgstress:hgs_fault`, to exercise the integrity checks; only under HG_MALLOC, as another allocator would take the damage as real). The soak runs under any `-a` allocator.

The unit tests run under HG_MALLOC with `make test UT_ALLOC=HG_MALLOC UT_MEM="-m 64:1024 -M 16:256"` (`UT_ALLOC=HG_MALLOC_DBG` for the debug variant): the core suites, the allocator stress suite (`mem/test/test_malloc.c`, enabled when HG serves shm and pkg) and the HG cases in `mem/test/test_hg_malloc.c` - pkg memory from before `fork()` realloc'ed and freed in a child, cells freed by another process, the large tier, growth past INIT, a process leaving for good, the large tier's free lists, the published pkg figures, the sweep's dispatch, the GROW-BLOCKED latch, `core:hg_stats`, double frees, a damaged header, a pointer into a cell, a realloc of freed memory, and - under HG_MALLOC_DBG - writes past the request and after free. CI runs both variants on every compiler and architecture of the unit-test matrix.

## 10. Configuration

### Command line

| option | meaning |
|---|---|
| `-a HG_MALLOC` | use HG_MALLOC for shared and private memory (`-s` / `-k` select them separately) |
| `-a HG_MALLOC_DBG` | the same, recording file, function and line for every allocation, which `mem:pkg_dump` and `mem:shm_dump` print per site; it also puts a red zone after every request, checked at free and realloc, and holds freed cells poisoned in a per-thread quarantine, checked when they leave it - see Integrity checks (section 1) |
| `-m INIT[:CAP]` | shared arena: initial size, and the cap it may grow to |
| `-M INIT[:CAP]` | private (per-process) arena, same form |

Restart-persistent memory is not served by HG_MALLOC: it lives in a file mapped at a fixed address, and HG_MALLOC reserves its own arenas. With `-a HG_MALLOC` it uses the build's default allocator, as a run without `-a HG_MALLOC` would (its debug variant with `-a HG_MALLOC_DBG`; Q_MALLOC, else F_MALLOC, when HG_MALLOC is the build's default); `-e HG_MALLOC` is refused at startup. The pool file records its allocator, and a pool made by another one is recreated rather than reused.

Sizes are MB, or take a `k`/`m`/`g` suffix (either case): `-m 128:1g`, `-M 512k:16m`. Without a cap the arena is fixed.

The smallest INIT depends on the backing the arena gets:

- **Huge pages:** an arena holds at least one whole huge page (2 MB on x86-64). A smaller INIT is raised to it, with a notice. If the cap leaves no room above that page (`-M 1m:2m`), OpenSIPS refuses to start.
- **Plain 4 KB pages:** the arena runs on 256 KB pages. INIT can be 256 KB when a cap gives it room to grow (`-M 256k:2m`), 512 KB without one.

These are the allocator's limits, not OpenSIPS's needs: the shared arena must also fit core startup, which makes one allocation of about 540 KB, so give `-m` a cap of 2 MB or more. With a cap, an allocation that would fail commits one more grow step and retries, up to the cap. The cap is on the command line because the reservation is made before the configuration is parsed.

### Memory autoscaling profiles

The worker autoscaler's `auto_scaling_profile` grammar also sizes memory arenas. For an arena the numbers are MB (or k/m/g):

```
auto_scaling_profile = MEM_SHM
    scale up to 1024 on 80% for 3 cycles within 10
    scale down to 256 on 30% for 120 cycles

auto_scaling_profile = MEM_PKG
    scale up to 32 on 80% for 2 cycles within 5
    scale down to 8 on 20% for 60 cycles

shm_auto_scaling_profile = MEM_SHM
pkg_auto_scaling_profile = MEM_PKG
```

| element | meaning for an arena |
|---|---|
| `up to N` | growth ceiling: above the initial size and within the `-m`/`-M` cap |
| `on P% for C cycles within W` | usage is sampled once per cycle; at the end of each block of W cycles, if it was at or above P% of the committed arena in at least C of them, one step is grown |
| `down to M` | shrink floor - may be below the initial size, must be below `up to N` |
| `on Q% for C cycles` | release memory after C consecutive cycles at or below Q%; after any grow, shrink counting waits 10 x C cycles |

Usage is live usage - what is handed out - not the carved footprint. A shared-arena cycle is `hg_scaling_cycle` seconds; a pkg profile runs in each process's 30 s cache sweep and governs every process's private arena separately, so its numbers are per process. A profile without a `scale down` clause never shrinks the arena; an elastic arena with no profile at all still releases memory after 2 quiet minutes. A profile written with size suffixes, or with a target of 1000 or more, is refused if it is attached to a process group, so a memory profile cannot be mistaken for a worker count.

Choosing the numbers: `P` is the occupancy you want the arena to run at (70-80% is the usual shape) and `Q` should sit well below it (20-40%), so the band between them absorbs normal swings without growing and shrinking back and forth.

### Global parameters

All optional.

| parameter | default | meaning |
|---|---|---|
| `shm_auto_scaling_profile` | none | profile that drives the shared arena |
| `pkg_auto_scaling_profile` | none | profile that drives each process's private arena |
| `shm_grow_granule` | 16m (one page on a small arena) | size of one grow step of the shared arena, rounded to the arena page |
| `pkg_grow_granule` | 16m (one page on a small arena) | the same for every process's private arena |
| `hg_ram_floor_mb` | 0 = MemTotal/20, at least the smaller of 256 MB and MemTotal/8 (16 MB on a 128 MB host, 128 MB on 1 GB, 256 MB from 2 GB to 5 GB) | host free memory no commit may take the host below: checked at startup, before each new process is forked, and on every grow. The two arenas created before the config is read (the shared arena and the first process's private arena) are checked against the default |
| `hg_autoscale_dry_run` | 0 | 1 = advise only: no growth of any kind and no shrink; logs what it would have done once per episode and counts suppressed grows in `hg_shm_grow_refused`. Allocations beyond the initial size fail |
| `hg_grow_ahead` | 1 | keep free headroom by growing one step before an allocation has to |
| `hg_scaling_cycle` | 30 | seconds per policy cycle of shared arenas (the profile's "cycles"); private arenas use the fixed 30 s sweep |
| `hg_shrink_step` | 64m | most a shared arena releases from its top per maintenance tick (plus up to as much again from inside with `hg_interior_release`); a private arena releases one step per quiet window |
| `shm_shrink_cooldown`, `pkg_shrink_cooldown` | 10 x C | policy cycles after a grow before a shrink may count again, for the shm arena and the pkg arenas (a module arena keeps its profile's 10 x C); at least 10 minutes' worth - 20 cycles at a 30 s cycle (pkg always), 600 at 1 s - and at most 65535, else startup is refused |
| `hg_interior_release` | 0 | 1 = give back whole free pages from anywhere in the arena, not only the top |
| `hg_lock_stall_us` | 1000 | an arena-lock hold at or above this is a stall: counted per arena, and raises `E_CORE_HG_LOCK_STALL` for the core shm arena; 0 disables |
| `hg_mem_check` | 0 | 1 = a guard after every new allocation, checked at free and realloc (see Integrity checks); 2 = the same, and abort on the first corruption any check finds. Ignored by HG_MALLOC_DBG arenas, whose red zone covers more |

Example:

```
shm_auto_scaling_profile = MEM_SHM
shm_grow_granule = 32m
hg_ram_floor_mb = 1024
hg_lock_stall_us = 2000
```

### Events

Both events describe the core shm arena (module arenas raise neither) and are raised from the 30 s cache-sweep timer, never while the arena lock is held. Catch them in the script with `event_route` or send them out with any event transport (`event_datagram`, `event_stream`, `event_rabbitmq`, ...).

#### E_CORE_SHM_GROW_BLOCKED

The shared arena needs to grow and a resource refuses: on any tier the host floor (`hg_ram_floor_mb`) or the kernel failing to back the memory, and on hugetlb pages also the memory-lock limit or the pool. Reaching the `-m` cap or the profile's scale-up target does not raise it - that is logged once as a notice and counted in `hg_shm_grow_refused`. A single refusal does not raise it either: the first refusal arms the state, which latches at the next 30 s sweep tick if refusals continued (or sooner if a reclaim pass did not help). The event is raised at the sweep tick after the state latches and again periodically while it lasts. A successful grow, or free space recovering above twice the reserve floor, clears it.

| parameter | meaning |
|---|---|
| `arena` | `shm` |
| `committed_mb` | memory the arena holds now |
| `cap_mb` | the `-m` cap - committed is below it, since a full arena does not raise this event |
| `grow_refused` | refused grows so far |

What to do: free or add host memory, or on hugetlb pages raise the memory-lock limit or the pool - whichever the log names - or find what is filling the arena (`core:hg_stats`, `core:hg_advise`). With no subscriber the same moment is logged as a warning, and the `hgmem:hg_shm_grow_blocked` statistic reads 1 while it lasts.

#### E_CORE_HG_LOCK_STALL

A process held the core shm arena's lock for `hg_lock_stall_us` (default 1000 us) or longer. Raised at most once per 30 s, carrying the most recent stall; `hg_lock_stall_us = 0` turns it off.

| parameter | meaning |
|---|---|
| `arena` | `shm` |
| `reason` | what the lock was held for: `refill` (taking cells or a new block), `return` (giving cells or a block back), `flush` (a process emptying its private cache), `large` (an allocation too big for the top class), `policy` (a grow or shrink decision), `stats` (a statistics walk), `other` |
| `hold_us` | how long it was held |
| `process` | OpenSIPS process number that held it, as listed by `opensips-cli -x mi ps` |
| `stalls` | stalls since startup |

What to do: an occasional stall during a growth spurt is normal. A steady stream, or one `reason` dominating, is worth a look at the per-reason hold histogram in `core:hg_stats`.

#### Examples

In the script:

```
loadmodule "event_route.so"

event_route[E_CORE_SHM_GROW_BLOCKED] {
    xlog("L_CRIT", "HG: shm arena cannot grow - $param(committed_mb) of $param(cap_mb) MB committed, $param(grow_refused) refusals\n");
}

event_route[E_CORE_HG_LOCK_STALL] {
    xlog("L_WARN", "HG: shm lock held $param(hold_us) us by process $param(process) for $param(reason), $param(stalls) stalls so far\n");
}
```

which logs, for example:

```
CRITICAL:HG: shm arena cannot grow - 896 of 1024 MB committed, 37 refusals
WARNING:HG: shm lock held 1262 us by process 9 for return, 2 stalls so far
```

To another system, with `event_datagram` loaded:

```bash
opensips-cli -x mi event_subscribe E_CORE_SHM_GROW_BLOCKED udp:10.0.0.10:9999
```

### Monitoring

```bash
opensips-cli -x mi core:hg_stats      # per arena: tier, committed and cap, grows and shrinks, lock holds per reason, corruption counters
opensips-cli -x mi core:hg_advise     # what -m and -M should be, from the peak each arena actually reached
opensips-cli -x mi statistics:get hgmem:
```

`core:hg_stats` answers for the process that receives the MI command, so its `pkg` section is that process's private arena; `core:hg_advise` covers the worst process, from the figures each process publishes at its 30 s sweep: its carve peak, committed size and live split. The worst peak ever published is kept after its process exits (an auto-scaled worker), and the pre-fork arena, which holds the parsed config and is sized by the same `-M`, counts too.

For a fixed arena `core:hg_advise` reports `configured_mb`, the peak as a share of it, and `recommended_mb`, the size to give `-m` or `-M`. An elastic arena commits just past its peak, so it is judged against its cap instead: it reports `init_mb`, `committed_mb`, `cap_mb` and `peak_pct_of_cap`, and two recommendations, `recommended_init_mb` (an INIT that holds the peak without growing) and `recommended_cap_mb`. It calls INIT oversized when the peak stays under a fifth of it. The unused part of the cap is not committed, though on hugetlb pages (tier 1) it is reserved from the pool.

The `hgmem:` statistics group holds the shared arena's figures, plus two that sum every process's private arena (each process publishes its own at its 30 s cache sweep). The ones worth alerting on:

| statistic | alert when |
|---|---|
| `hg_shm_grow_blocked` | 1 - growth refused for a sustained period |
| `hg_pkg_grow_blocked` | above 0 - that many processes' private arenas cannot grow (no event for these: alert on this) |
| `hg_pkg_grow_refused` | rising - private-arena grows refused, all processes together |
| `hg_shm_corruption` | above 0 - memory was corrupted and the allocator caught it |
| `hg_shm_repin_failed` | above 0 - memory taken back from the host could not be pinned again |
| `hg_shm_lock_stalls` | rising steadily |
| `hg_shm_committed` against `hg_shm_cap` | committed close to the cap |

Others for graphs: `hg_shm_grows`, `hg_shm_grows_proactive`, `hg_shm_grows_exhaustion`, `hg_shm_grow_refused`, `hg_shm_shrinks`, `hg_shm_shrink_bytes`, `hg_shm_live`, `hg_shm_live_peak`, `hg_shm_carved`, `hg_shm_free_to_carve`, `hg_shm_lock_hold_max_us`, `hg_shm_tier`. The rest of the group (`hg_shm_gc_*`, `hg_shm_buddy_*`, `hg_shm_large_*`, the flush, floor and release counters) carries the shared arena's `core:hg_stats` figures, nearly all under the same name, plus its size and pinned bytes (`hg_shm_total_size`, `hg_shm_pinned_bytes`), for graphs over time.

Note that `shmem:free_size` counts only memory not yet carved into size-class blocks; free cells already carved are reusable for their class but not counted, so it reads lower than what is reusable. Alert on the figures above, not on `free_size`.

### Host requirements

- `LimitMEMLOCK=infinity` in the service unit, or `ulimit -l unlimited`, so the arena stays pinned. Required for an elastic arena on hugetlb pages: every grow there is an `mlock()`, which checks the limit on hugetlb mappings too, and a refused grow names the limit or the hugetlb pool, whichever ran out. Recommended on tiers 2-4: without it the arena runs and grows unpinned (swappable) instead of refusing. HG warns at startup when the limit is too low.
- Huge pages are optional; without them every arena runs on plain 4 KB pages. To use them, provide either or both of:
  - a hugetlb pool (tier 1): `vm.nr_hugepages` large enough for the shared cap, in huge pages (2 MB on x86-64); private arenas never use it. On this tier the whole cap is reserved from the pool when the arena is created. A pool that can hold the initial size but not the cap gives a fixed arena on huge pages instead of an elastic one, and says so; a pool that cannot hold even the initial size leaves the arena on THP, still elastic.
  - transparent huge pages (tiers 2-3): `/sys/kernel/mm/transparent_hugepage/enabled` set to `madvise` or `always` for the private arenas, and `/sys/kernel/mm/transparent_hugepage/shmem_enabled` set to `advise` or `always` for the shared arena. Many distributions ship `shmem_enabled=never`. `MADV_COLLAPSE` (tier 3) needs Linux 6.1 or later.

### Host memory checks

The shared arena commits its `-m` INIT at startup, and every process then creates its own private arena and commits its `-M` INIT, so the number of processes matters as much as the sizes. HG checks before it commits, on every tier: THP and 4 KB memory against `MemAvailable` above `hg_ram_floor_mb`, and memory on hugetlb pages against the pool. A process in a memory-limited cgroup - a container started with a memory limit, a systemd unit with `MemoryMax` - is also held to its cgroup: the tightest limit on its own cgroup or any ancestor, less what that cgroup holds (its inactive file cache counted as free, as `MemAvailable` counts it on the host), must stay above the same floor computed on that limit (cgroup v1 and v2). `/proc/meminfo` shows the whole host inside such a container, so without this an arena would grow until the cgroup's OOM killer stepped in. The shared arena is checked first (against the default floor - the config is not read yet), and every later check counts what is left after it.

- **Shared arena:** its INIT is refused if the host cannot hold it; its growth is refused at the floor (GROW-BLOCKED, `hg_shm_grow_blocked`).
- **Private arenas at startup, before anything forks:** every process's private arena is checked against RAM above the floor. OpenSIPS refuses to start if the processes started at startup do not fit, and warns if the auto-scaling maximum does not, or if the `-m` cap plus `-M` cap x processes exceeds `MemTotal`. An INFO line gives the numbers.
- **Each new process, auto-scaler forks included:** not forked if its INIT does not fit. The auto-scaler keeps the processes it has and tries again on its next cycle, so a profile that allows more processes than the host holds stops short instead of running into the OOM killer.
- **Every arena:** an INIT the host cannot hold is refused when the arena is created.
- **Every grow:** refused if it would cross the floor; a step counts at its real size, a private arena's too. Private-arena refusals show in `hg_pkg_grow_refused` and `hg_pkg_grow_blocked`.

```
INFO:  pkg: 14 processes at startup, up to 16 with auto-scaling, -M INIT 32 MB: 416 MB (480 MB at the maximum) from RAM; 0 MB of RAM available above the 11778 MB floor
ERROR: pkg: the 14 processes started now need 416 MB of RAM for their -M INIT of 32 MB, but 0 MB is available above the 11778 MB floor. ...
ERROR: new process's pkg arena: committing 32 MB now does not fit - ... not forking more processes until memory frees up
```

## 11. For reviewers

### Reading order

| file | what it holds |
|---|---|
| `mem/hg_malloc.h` | the interface to the core: init, status, statistics, the ownership tests, the lock wrappers; it includes the two below |
| `mem/hg_cell.h` | the cell header and its states, the size classes, rounding |
| `mem/hg_block.h` | the data structures: `struct hg_block` (one arena), blocks, the per-thread caches, stats slots, corruption kinds, lock instrumentation |
| `mem/hg_malloc_dyn.h` | the public entry points (`hg_malloc`/`hg_free`/`hg_realloc`, debug and normal) |
| `mem/hg_arena.c` | the fast path: per-thread caches, cell alloc and free, carving blocks into cells; arena init and per-child reset; flushing this thread's caches; the live-cell walk |
| `mem/hg_pool.c` | the shared per-class pool and its integrity checks, block fullness lists, drained-block reclaim |
| `mem/hg_cache.c` | flushing cached cells back to the pool, the sweep's due check, the reserve floor |
| `mem/hg_xfer.c`, `mem/hg_xfer.h` | the transfer cache: parking and taking whole chains, the per-class caps, hand-back of idle classes and the drain at exhaustion |
| `mem/hg_stats.c` | statistics, per-thread stats slots, the core statistics; the lock contract check and stall notes |
| `mem/hg_arena_int.h` | helpers shared by the four files above |
| `mem/hg_buddy.c` | the page grid and the buddy allocator |
| `mem/hg_grow.c` | growth: the three-phase grow, re-growth into holes, deferred collapse, the GROW-BLOCKED latch |
| `mem/hg_shrink.c` | shrinking: trim from the top, interior release, the shrink and drain ticks |
| `mem/hg_buddy_int.h` | helpers shared by the three files above |
| `mem/hg_large.c` | requests above the top class (65,472 B): a coalescing tier carved from buddy blocks |
| `mem/hg_backing.c` | backing memory: the four-tier ladder and its verification, commit, release, re-pin, memlock diagnosis |
| `mem/hg_capacity.c` | host and cgroup memory room, capacity checks at init, fork and grow, the pkg growth figures |
| `mem/hg_backing.h` | helpers shared by `hg_malloc.c`, `hg_backing.c` and `hg_capacity.c` |
| `mem/hg_malloc.c` | init and per-child init, the arena registry, auto-scaling profiles, status and info, allocation-failure reports |
| `mem/hg_maint.c` | the maintenance process |
| `mem/hg_memlimit.c`, `mem/hg_dbg.c`, `mem/hg_san.h` | cgroup limits, the debug checks, sanitizer hooks |
| integration | `mem/mem.c`, `mem/shm_mem.c`, `mem/common.c`, `mem/rpm_mem.c`, `pt.c`, `pt_scaling.c`, `main.c`, `cfg.y`, `core_stats.c`, `mi/mi_core.c`, `evi/evi_core.c` |
| tests | `mem/test/test_hg_malloc.c`, `mem/test/test_hg_fuzz.c`, `mem/test/test_hg_memlimit.c`, `modules/hgstress` |
| tm and dialog | `modules/tm/h_table.c` (timer set) and `modules/dialog/dlg_profile.c` (bucket of a profile without a value), in commits of their own: both were picked from the low bits of the object's address, which are the same for every cell of a size class, so every transaction went to one timer set and every dialog of such a profile to one bucket; both now hash the address with `core_ulong_hash()` (`hash_func.h`) |

### Invariants

1. **One lock per arena.** `hb->lock` (a `gen_lock_t` on its own cache line) guards all shared state of an arena: pools, block lists, the buddy tree, the large tier. No path holds two arena locks, the lock is never re-entered, and the slow system calls - commit, release, re-pin, collapse - run with it released.
2. **The common path takes no lock.** Each thread keeps, per class, a private free list and a bump region. A hit touches only thread-local state, the cell's header word and link word, fields fixed at init, and the process's statistics slot. The lock is taken to refill (32 cells), to give back half of a full cache, or to carve a block. The half given back is checked cell by cell and grouped by block before the lock is taken, so the lock covers one map test and one splice per block, not a walk over cells another core touched last. A refill likewise takes whole block lists while they fit the cache bound, copying each block's map, and walks them after the lock: a link that leaves the block, meets a cell twice, or ends the list before or after the block's count cuts it there, and the cells past it leak rather than go out twice. A carve writes the new block's cell headers with the lock let go - the block is no one else's until it is linked - so the lock covers the buddy take and the link, not a write to every cell of the block.
3. **Ownership is by address.** A pointer belongs to the arena whose reserved range holds it (`hg_owns()`, then a registry of at most 8 arenas inherited across `fork()` - `hg_owner()`; module arenas leave one slot for each child's own pkg arena, and an arena that cannot register is refused); its class is one header byte; its block is found - from the header's block ref on 64-bit and SPARC, else from the address - only when the cell enters the shared pool. A pointer of another arena - pre-fork pkg memory in a child, a module arena - bypasses the private cache and goes to its owner's pool.
4. **A block is reused only when every cell is back.** A block returns to the buddy, and can be re-cut for another class or the large tier, only when all its cells are in the shared pool (`in_gpool == cells`). A cell in any thread's private cache, bump region or quarantine still counts as live, so caching can delay a reclaim but never cause a premature one.
5. **`fork()` never shares private state.** Before allocating anything, a child discards the private cache state it inherited for the shared arenas - otherwise parent and child would hand out the same cells - and gets a pkg arena of its own; pre-fork pkg pointers stay valid and are freed into the child's copy of the inherited arena, which is marked as inherited and never grown (`hg_malloc_child_init_all()`, `pt.c`).
6. **One range operation per arena at a time.** Grow, re-grow, trim and punch take a single in-flight token (`grow_inflight`) under the lock. New pages are published only after they are committed; pages to release are first taken off the free lists and marked `releasing`; a page is released only when it is wholly free; the arena never shrinks below its floor: INIT, or the profile's `scale down to` when one is set. A grower that finds the token taken waits without the lock and retries only if a grow published pages (`grow_gen`).
7. **Host memory is checked before it is committed.** Every arena's INIT at creation; all startup processes before the first fork (`hg_capacity_check()`); each child's INIT before its fork - forks are serialized; every grow, with a pkg grow charged for every process (`hg_grow_room_short()`), read while the grow holds the arena's grow token - one grow at a time per arena - but not its lock. Concurrent pkg grows therefore cannot together cross the floor. Tier 1 skips the RAM check: its pool pages are reserved at creation.
8. **The maintenance process owns proactive work** - headroom grows, the profile and shrink gates, deferred collapse - and a worker that runs out still grows the arena itself.
9. **A cell's header says whether a caller holds it.** Fresh from the carve, live from an allocation, free from a free - by any process; those are the only transitions. Moving a cell between a private cache, the shared pool, the quarantine or the exit drain is not one. A small cell goes from live to free in one compare-and-swap of its header word, a large fragment under the arena lock, so of two frees of one cell exactly one takes effect; an allocation takes only a fresh or free cell (`hg_hdr_claim_free()`, `free_check()`, `hg_large_free()`).

### Known limits

- A stale double free - a second free that arrives after the cell was handed out again - frees the new owner's cell: the header says live, as it would for a legitimate free, and a plain pointer carries nothing that tells the two allocations apart (a generation in the header alone would not help, the stale pointer reaches the same header). Under HG_MALLOC_DBG the quarantine delays the reuse, so most such frees land while the cell is still free and are refused; it narrows the window, it does not close it.
- The header checksum is 16 bits: a random overwrite of a header passes it once in 65,536. Writes past the request are found only under HG_MALLOC_DBG or `hg_mem_check`, and only within the cell's own slack (a write that reaches the next cell is found by that cell's header; at a block's end, 32 unused bytes keep a short overrun off the next block's header); the guard sees only its 8 bytes, so a stray write further on that skips them is not found. Writes after a free are found only under HG_MALLOC_DBG, and only while the cell is in quarantine - not once it has left it, not for the quarantine of a process that crashed, and not for a free that bypasses the private cache (a cell of another arena, or a process with no private slot), which goes straight to the shared pool.
- A process that crashes keeps its cached cells counted as live until restart; one that exits normally or is scaled down hands them back.
- The floor checks are not reservations: independent arenas (shm, module arenas, a child's pkg INIT) growing at the same moment can together pass the floor by one step each.
- If the maintenance process exits, OpenSIPS shuts down. If it hung in the middle of a grow, a worker that runs out would wait 2 s and fail its allocation.
- Each process and each of its other threads (TCP main's I/O threads, a module's library threads) has a statistics slot of its own, 256 in all; a thread's slot is not given back when the thread ends. Past 256 processes, or for a thread that finds none left, slots are shared, and their counters are then added atomically (logged at startup, or when the thread starts), at a small cost per allocation. `E_CORE_HG_LOCK_STALL` is raised for the core shm arena only.

### Properties and the tests that show them

| property | shown by | runs | gap |
|---|---|---|---|
| a cell is never handed to two processes at once | `hgstress`: every worker stamps each word of its blocks and re-verifies them; a foreign stamp is a double hand-out | by hand | not in CI |
| alloc / free / realloc under load, many processes, mixed sizes | the allocator stress suite under HG_MALLOC and HG_MALLOC_DBG | CI | checks alignment and the used-size statistic, not content |
| frees past a class's threshold park whole chains, a refill takes them, no cell is handed out twice, and a drain returns every parked cell | `test_hg_malloc.c`, a module arena | CI | |
| a cell freed by another process comes back intact | `test_hg_malloc.c` | CI | |
| pkg memory from before `fork()` can be realloc'ed and freed in a child | `test_hg_malloc.c`, normal and debug builds | CI | |
| a child's copy of the parent's pkg arena is marked as inherited and its sweep never grows it; a pkg arena that grew one step shrinks again | `test_hg_malloc.c`, normal and debug builds | CI | |
| an arena whose INIT is not a page multiple carves past INIT, its size is the page-rounded span, and its free figure does not wrap | `test_hg_malloc.c` | CI | |
| a size no arena could hold (near `ULONG_MAX`) is refused by malloc and realloc, and the realloc leaves the allocation intact | `test_hg_malloc.c`, pkg and shm; 32-bit in the arm32 cross runs | CI | |
| a process leaving for good gives its cells back | `test_hg_malloc.c`: a child leaves through `dynamic_process_final_exit()`, and every block of the class only it used is whole again | CI | |
| a block's last cell ends 32 bytes before the next block; the top class fills its block | `test_hg_malloc.c` | CI | |
| every class keeps at least one cell in a thread's cache, even on a small shared arena | `test_hg_malloc.c`, a module arena | CI | |
| an idle class's unused bump cells go back at the sweep | `test_hg_malloc.c`, a module arena | CI | |
| a thread other than the main one gets its own statistics slot | `test_hg_malloc.c` | CI | |
| the shm arena is in core dumps by default and its cap is `MAP_NORESERVE` | `test_hg_malloc.c` (`/proc/self/smaps` flags) | CI | |
| the shared pool refuses a cell that is still in use | `test_hg_malloc.c` | CI | |
| 64-bit and SPARC: an intact block ref resolves its block; a zero or off-grid ref is refused before the block is read | `test_hg_malloc.c` | CI | a ref naming another block of the class is left to the cell-boundary check, not tested |
| a cache half going back to the shared pool: every cell lands, a shorter return leaves the rest of the chain in order, and a cell still in use, one the pool already holds, or one met twice in the chain is refused and counted, the cells before it landing and the chain after it dropped | `test_hg_malloc.c`, a module arena | CI | |
| a refill takes a block's whole list only when it fits the cache bound, and not when the block's list is missing; one take spans as many blocks as it needs; a taken list with a link out of the block, a link ending it early, a cycle, or more cells than its block's count keeps the cells before the damage and counts it | `test_hg_malloc.c`, a module arena | CI | |
| a status dump from inside a locked section (a crash handler's) does not wait for its own lock | `test_hg_malloc.c` | CI | |
| a child made by a plain `fork()` (a module's own child) does not take its parent's cached cells | `test_hg_malloc.c` | CI | |
| a double free is refused and counted, not handed out twice, with or without frees in between | `test_hg_malloc.c` (twice in a row; with a free in between; large fragment; realloc of freed memory); `hgstress` fault injection | CI; by hand | |
| a damaged header or a pointer into a cell is refused, not followed | `test_hg_malloc.c` | CI | |
| a free of memory the arena gave back to the kernel is refused without its header being read | `test_hg_malloc.c`: a pointer past the shm arena's committed span, its page checked to stay out of memory | CI | a punched page (interior release, off in the tests) takes the same check, untested |
| two frees of one cell at the same moment: exactly one takes effect | - | - | by construction (one compare-and-swap; the large tier's re-check under its lock); no test can force the interleaving |
| HG_MALLOC_DBG: a write past the request (small cell, large fragment, realloc in place) and a write after free are found | `test_hg_malloc.c`, HG_MALLOC_DBG run | CI | |
| `hg_mem_check`: one byte past the request is found (small cell, large fragment, a cell with a one-byte guard, pkg, realloc in place); a cell taken without the guard is freed unchecked | `test_hg_malloc.c`; `hgstress` fault injection | CI; by hand | |
| alloc, free and realloc against an independent model: no address handed out twice, every block keeps its bytes, realloc keeps the prefix, the arena's counters follow the model; a capped arena fails at its cap and serves again | `test_hg_fuzz.c`: 3 seeds of 20,000 steps on shm, one capped module arena; `HG_FUZZ_SEED` / `HG_FUZZ_OPS` replay a failure | CI | single process; cross-process frees are in the other tests |
| ASan sees pkg cells: open for the bytes asked for, closed after them and once freed; shm cells left alone | `test_hg_malloc.c` in an ASan build | fork CI | the upstream workflows have no sanitizer job |
| large tier (above the top class) | `test_hg_malloc.c` (128 KB - 8 MB, realloc), `hgstress` (1 in 64 allocations) | CI; by hand | |
| on an arena past 256 MB, a large request just under a huge page is served whole and the next large allocation stays in its block | `test_hg_malloc.c`, a 260 MB module arena | CI | |
| a free large fragment sits on the list its size names, a request above a list's fragments is served from a higher list, and every chunk returns once all is freed | `test_hg_malloc.c`, a module arena | CI | |
| each process's pkg figures reach the shared table, count until its slot is reset, and its peak stays the worst after the reset (`core:hg_advise`) | `test_hg_malloc.c` | CI | |
| the sweep flushes the dispatching process's caches at its second; a process without IPC gets a request it takes once; one with IPC gets the flush as an RPC | `test_hg_malloc.c` | CI | the RPC case only where the test process has an IPC pipe |
| `core:hg_stats` names the shm, pkg and module arenas and reports their cap, committed bytes and GROW-BLOCKED state | `test_hg_malloc.c` | CI | the other fields are not compared |
| `shm_shrink_cooldown` / `pkg_shrink_cooldown` replace the profile's delay for the shm and pkg arenas, are refused under 600 s rounded up to whole cycles (pkg counted at 30 s), and leave a module arena's alone | `test_hg_malloc.c` | CI | the parser's 1-65535 range is not tested |
| transactions and dialogs a fixed stride apart spread over all timer sets and profile buckets | `test/test_ut.c` (`core_ulong_hash()`), `modules/tm/test`, `modules/dialog/test` | CI | |
| a large fragment whose boundary tag was overwritten is refused, not coalesced through | `test_hg_malloc.c` | CI | |
| an elastic arena grows past INIT on demand | `test_hg_malloc.c` (one process); `hgstress hold_mb` (every worker, growth seen by all) | CI; by hand | multi-process growth not in CI |
| the debug status dump walks only valid cells | the HG_MALLOC_DBG unit-test run ends with the shm status dump | CI | |
| shrink and interior release never free memory still in use | - | by hand, production | no automated test |
| backing ladder: hugetlb, THP advice, THP collapse, 4 KB | startup log, `core:hg_stats` | by hand | not in CI (runners have no hugetlb pool) |
| memlock limit: unpinned growth on 4 KB / THP, refusal on hugetlb | - | by hand | not in CI |
| the host floor and the memory cgroup's limit: the default floor, the cgroup's room read from fake cgroup v1 and v2 trees (a limit on an ancestor, on the process's own level, above 4 GB), host memory above 4 GB counted whole on a 32-bit build, a grow refused at the floor | `test_hg_memlimit.c` | CI | |
| growth refused at the cap or the host floor returns NULL and raises the event | `test_hg_malloc.c`: a refusal records its cause; a host-floor refusal arms GROW-BLOCKED, which latches after a GC pass or a sweep with new refusals, is disarmed by a quiet sweep and cleared by an unblock; the sweep takes a due grow-blocked or lock-stall event | CI | the event reaching a subscriber is not tested (no event transport in the unit tests); skipped on a hugetlb arena |
| builds: gcc and clang `-Werror`, x86-64, i386, arm32/arm64, glibc and musl, HG compiled out | upstream CI matrix; i386 and musl by hand | CI; by hand | |
