---
title: "DB_REDIS Module"
description: "This module provides an OpenSIPS DB API backend that stores data in a Redis server or a Redis Cluster."
---

## Admin Guide


### Overview


This module is an OpenSIPS DB API backend that keeps tables in a
[Redis](https://redis.io) server or a Redis Cluster. A module is
switched to it by pointing its *db_url* at a *redis://* URL. Unlike
*cachedb_redis*, which gives the script a key-value store, *db_redis*
serves the structured DB interface (query, insert, update, delete,
replace, insert_update, last_inserted_id). It has no raw queries, no
fetch_result and no async functions.


Redis has no tables, so each table is described by a schema hash that
has to be loaded into Redis before OpenSIPS starts (see
[Provisioning](#provisioning)). Rows are Redis hashes; lookups by a
column other than the primary key use secondary indexes that the module
maintains itself.


It was tested, on a single Redis server and on a Redis Cluster with 3
masters, with:


- *clusterer* (node list load and reload);
- *dispatcher* (destination load and reload);
- *dialog* (*db_mode* 1, including an OpenSIPS restart during a call,
and *db_mode* 2);
- *usrloc* in the "sql-only" mode, with *registrar* and *nathelper*;
this needs usrloc built with *-DREDIS_USRLOC* (see
[usrloc in sql-only mode](#usrloc-in-sql-only-mode)).


Provisioning files exist for every table group of OpenSIPS, but only
the modules above were run. Read
[What Redis cannot give you](#what-redis-cannot-give-you) before using
the module.


### Data Model


#### Schema


The hash `schema:<table>` describes one table:


- *__format* - "2". A hash without this field is taken as the old
format: NOT NULL is then not checked on writes. Any other value makes
the table unusable.
- *__cols* - the column names, in order, separated by blanks (1 to
1024 columns).
- *__pk* - the name of the primary-key column. It is always a single
column and cannot be nullable.
- `<column>` - one field per column:
"type[,null][,auto][,unsigned]". The type is one of *int*, *bigint*,
*double*, *string*, *blob*, *datetime*. *null* marks a column that may
be NULL. *unsigned* is for *int* and *bigint* columns. *auto* is for an
*int* or *bigint* primary key and makes it auto-increment.
- `__default:<column>` - the default value of a column.
- *__index* - the columns with an equality index, separated by blanks;
*__idxok* - those of them that lookups may use.
- *__rindex* - the columns with a range index; *__ridxok* - those of
them that lookups may use.


Any other field whose name starts with "__" is ignored; any other
unknown field, an unknown type or attribute, or a column without a type
field makes the table unusable (the reason is logged).


#### Keys


- `<table>:<pk>` - one hash per row, with one field per
non-NULL column. A missing field is NULL. The primary key is the key
suffix, as the module prints it (a number without leading zeros).
- `seq:<table>` - the counter behind an *auto* primary key.
- `idx:<table>:<column>:<value>` - equality index: a
set of the primary keys of the rows with that value. A value longer
than 64 bytes is keyed as
`idx:<table>:<column>#<SHA1 of the value>`.
- `zidx:<table>:<column>` - range index: one sorted set
per column, member `<value>:<pk>`, score = the value.
- `version:<table>` - the rows of the standard OpenSIPS
"version" table, which is a table like any other.


Table names are 1 to 64 bytes long, have no ':' and are not *seq*,
*schema*, *idx* or *zidx*. Every hash under `<table>:` is read as
a row of the table; a key of another type there makes table scans fail.
The module uses no hash tags, so in a cluster a row, its index entries,
the sequence and the schema hash are in general on different shards.


#### Types


- *string* - returned as DB_STRING, a NUL-terminated copy. A NUL byte
inside the value ends it for the reader: use *blob* for binary data.
Comparisons are bytewise, so they are case-sensitive.
- *blob* - returned as DB_BLOB, stored as it is.
- *int*, *bigint* - stored as decimal text. An *unsigned int* holds 0
to 4294967295, an *unsigned bigint* 0 to 18446744073709551615. The DB
API has only signed integers: a value above the signed range reaches
the caller as the negative number with the same bits, and a signed
value given for an unsigned column is taken as its unsigned bits.
- *double* - stored with up to 17 significant digits, so that it reads
back as the same double. NaN and infinity are refused.
- *datetime* - stored as a Unix timestamp in seconds. The text form
"YYYY-MM-DD HH:MM:SS" (local time) is also accepted from callers and on
read.


Every value is converted to the column type before it is written or
compared; a value that does not fit fails the call. A stored value that
does not fit its column type (for example in a row written by hand)
is read as NULL and logged as an error once per process.


### Provisioning


The table schemas are generated from the "db/schema" XML files by
"make dbschema", one file per table group:
`scripts/redis/<group>-create.redis`. Installing the module (see
[Installation](#installation)) puts them, with their README, into
`<prefix>/share/opensips/redis/`. Load
the files of the modules that will use Redis before OpenSIPS starts
(add "-c" for a cluster):


```
redis-cli [-c] < scripts/redis/dialog-create.redis
```


Each file also creates the "version" table schema and the version row
of its tables, and can be loaded again without harm. The generated
schemas declare an equality index on the first column of every index
of the SQL schema, plus *location.username*, and a range index on
*location.expires*; the insert-only tables *acc*, *missed_calls* and
*sip_trace* get none. A file marks its indexes as usable (*__idxok*,
*__ridxok*) only when the schema hash does not exist yet, that is for
a new, empty table.


"scripts/redis/README" is the reference for everything done by hand:
writing rows (dispatcher, clusterer and other tables OpenSIPS only
reads), the sequence of an *auto* key, index entries of hand-written
rows, adding an index to a table that already has rows, rebuilding or
dropping an index. It is not repeated here.


A schema is read at the table version check of the module that uses the
table (a missing or invalid schema then fails startup), otherwise at
the first use of the table. It is read once per process: changing a
schema needs a restart of OpenSIPS. Only *__idxok* and *__ridxok* are
read again, every 5 seconds; a table that had no usable schema is asked
for again after 5 seconds.


### Deployment Modes


The db_url has the form
"redis://[[user]:password@]host[:port]/db". The port defaults to 6379.
"/db" is required and must be a number. With a password the module
sends "AUTH password", with a user name too "AUTH user password", on
every connection.


When a connection is opened the module asks the server "INFO CLUSTER"
and works in one of two modes:


- *single* - one connection to the host of the db_url: a standalone
server, or a load balancer or virtual address that leads to the current
master. "/db" selects the database. The module does not speak the
Sentinel protocol. When the server answers READONLY (a demoted master)
or the connection is found closed, the module reconnects to the same
address once and sends the command again.
- *cluster* - the host of the db_url is only a seed (a replica works
too). The module reads the topology (CLUSTER SHARDS, else CLUSTER
SLOTS), opens a connection to every master and routes each key by its
hash slot. "/db" is ignored (a number above 0 is logged). The slot map
takes about 128 KB of private memory per process.


The [mode](#mode-string) parameter states which of the two is
expected. "INFO CLUSTER" is still asked: startup fails when the server
reports the other kind, and with *auto* also when it gives no answer
(for example INFO is not allowed for the user); with *single* or
*cluster* an unanswered probe is not an error.


Each OpenSIPS process has its own connections. Only masters are used,
for reads too. TCP keepalive is enabled. Host names (of the db_url and
those a cluster announces, up to 255 bytes) are resolved through the
OpenSIPS resolver at every connect, and the first address is used.


Failure handling:


- A command that times out ([query_timeout](#query_timeout-integer)) is
not sent again and fails. A command on a connection found closed or
reset is sent once more over a new connection, except an insert or a
sequence increment that was already written out in full: these are
never sent twice.
- A node whose connect, or first command on a new connection, failed is
left alone for 1 second; commands for it fail at once meanwhile.
- Cluster: MOVED is followed at once and a topology refresh is done
before the next operation; ASK is followed with ASKING; TRYAGAIN is
tried again after 20 ms, 4 tries in all; READONLY makes the module
reload the topology and send the command to the new owner. A command
follows at most 3 redirects. Topology refreshes are at least 1 second
apart, and a failed refresh keeps the old slot map. I/O errors and
timeouts also ask for a refresh. Nodes that own no slot any more are
dropped. The pool holds at most 1024 nodes.


A manual failover of one master and back under REGISTER and lookup
traffic was served without a failed request (see
[Limitations](#limitations) for what was not tested).


### Queries and Indexes


Conditions use `=`, `<`, `>`, `<=`, `>=` and `!=`, all joined by AND or
all by OR. "= NULL" matches NULL, "!= NULL" matches not NULL, every
other comparison with NULL matches nothing. The rows are found in the
first of these ways that applies:


1. *By key* - "pk = value", alone or with further AND conditions, or an
OR list of nothing but "pk = value". One read per key, no index.
2. *Equality index* - under AND (or a single condition), the first
"column = value" with a non-NULL value on a column named in *__index*
and *__idxok*. One SMEMBERS for all primary keys of that value, then
the rows.
3. *Range index* - under AND, the first `<`, `<=`, `>` or `>=` on a
column named in *__rindex* and *__ridxok* (*int*, *bigint* and
*datetime* columns only). The sorted set is read in pages of
[scan_count](#scan_count-integer) members; all members with one and the
same value come in one reply.
4. *Scan* - everything else: `!=`, OR lists over other columns,
"= NULL", any condition on a column without a usable index, and every
whole-table load.


A scan runs `SCAN ... MATCH <table>:*` on every master, so Redis
walks all keys of the database, those of other tables too, and the
module reads every row of the table. Its cost grows with the size of
the whole database, on every call.


What every query guarantees, whichever way is used:


- Every row is read and checked against all conditions; an index only
selects the candidates.
- No row is returned twice.
- The query fails, instead of returning a part of the rows, when a row
or an index cannot be read or, for a scan, when some cluster slot has
no connected master.
- It is not a snapshot: a row added, changed or removed while the query
runs may or may not be seen.


Index reads and scans fetch the rows in pipelines of up to 128 per
node. A lookup through an index removes the entries it
finds stale, so the Redis user needs write permission also for tables
OpenSIPS only reads.


When a declared index is not named in *__idxok* / *__ridxok*, the
module scans and logs one warning per process. While these two fields
cannot be read, the last state read is used; a process that has never
read them fails the operation instead of scanning.


ORDER BY takes "column [ASC|DESC]", several separated by commas, on any
column of the table. Sorting is done in OpenSIPS on the whole result;
NULL sorts first and strings bytewise. Any other ORDER BY text is an
error.


### Writes


Each insert, replace, insert_update, update or delete of *one row* is
one server-side step: a Lua script on the row key (sent with EVALSHA,
and with EVAL when the server does not know the script), or one DEL. No
reader sees a half-written row and a failed write leaves the row as it
was. The Redis user therefore needs the right to run scripts.


- *insert* fails with "duplicate primary key" when the key exists.
- *replace* removes the old row and writes the new one in the same
step.
- *insert_update* merges by primary key: given columns are set, columns
given as NULL are removed, defaults of the other columns are written
only when the row is new.
- *update* never creates a row; for a row that does not exist it
writes nothing and returns success. The primary key cannot be changed.
- *update* and *delete* check, in the same step as the write, that the
columns of the conditions still have the values the row was selected
by. If not, the row is read and checked again, up to 4 times, then the
operation fails.


An operation over several rows writes them one by one, stops at the
first failure and returns an error with the earlier rows already
changed. No row count is returned.


*Defaults and NOT NULL*: on insert, replace and insert_update a column
without a value gets its default; a NOT NULL column with neither is an
error. NULL written to a NOT NULL column stores the default, or fails
when there is none. On read, a NOT NULL column whose field is missing
(a row written by hand) returns its default.


*Auto-increment*: when no value is given for an *auto* key the module
takes the next INCR of `seq:<table>` and then writes the row. An
insert that fails after the INCR leaves a gap. A row written with an
explicit id does not move the sequence, so a later generated id can
meet it and fail as a duplicate: after writing rows by hand, set the
sequence as "scripts/redis/README" says. *last_inserted_id* is kept per
connection and can only return ids up to 2147483647.


*Lost replies*: when the reply to an insert or to the INCR is lost
(timeout, connection reset after the command was sent), the insert
fails and is not repeated, although Redis may have applied it. If the
caller then inserts the same key again it gets a duplicate key error.


*Round trips*. Without indexes: insert 1 (2 with a generated id),
update and delete by primary key 1. With indexes, the entries of one
row write are sent as pipelines, one round trip per pipeline on a
single server and one per involved node on a cluster:


- insert: add the entries, write the row, add them once more = 3;
- update that changes an indexed column: add the new entry, write the
row, confirm the new and remove the old entry, look at the row = 4;
with the same value again 2; with no indexed column in the SET list 1;
- delete: delete the row, remove its entries, look at the row = 3.


Measured for usrloc in sql-only mode on a single server (location with
an equality index on *username* and a range index on *expires*),
including the reads usrloc does first: new REGISTER 5, refresh 6,
un-REGISTER 5, lookup 2, expiry timer with nothing expired 1.


### What Redis cannot give you


- **No transactions across rows.** One row is written atomically.
Anything that touches several rows, or a row and its index entries, is
not: a failure in the middle leaves the first part done.
- **Indexes are hints, the row is the truth.** An index entry and its
row are different keys (different shards in a cluster) and are never
written together. The module adds the entry before the row and removes
old entries afterwards, so a crash, a failed write or a lost reply
leaves at most entries that point to no matching row; those are
harmless and are removed when a lookup meets them. A row is missing
from an index, and then not found by lookups through it, only if it was
written by hand without its entry or by an OpenSIPS that did not know
the index yet, if Redis lost an acknowledged write (failover, restore),
or if a process died in the middle of an index cleanup that raced with
another writer of the same row. Then the index has to be rebuilt
("scripts/redis/README"). The module logs "may be missing: rebuild the
index" when it knows it could not put an entry back.
- **A query without a usable index scans the whole database** on every
master, each time.
- **No constraints beyond the primary key.** The unique indexes of the
SQL schemas are not enforced; there are no foreign keys. NOT NULL and
column defaults are what the module checks itself, nothing more. With
usrloc in sql-only mode two rows for one contact are possible when the
first REGISTER of a contact and its retransmission are handled at the
same time by two processes, as with an SQL backend that has no unique
index on the location table.
- **Durability and failover are those of Redis.** What survives a
restart depends on the persistence settings of the server: with RDB
snapshots everything since the last snapshot can be lost, with AOF and
"appendfsync everysec" about the last second, with no persistence
everything. Replication is asynchronous: a failover can lose writes that
OpenSIPS was told had succeeded, rows and index entries alike.
- **Cluster.** A scan asks every master in turn and fails if one slot
has no connected master. The schema hash of a table is on one shard:
while that shard is down, processes that have read the schema go on
with it and with the last known state of the indexes, but a process
that has not (a restart during the outage) cannot use the table.
- **No fetch_result.** The whole result of a query is held in the
private (pkg) memory of the process, and all primary keys of one value
of an equality index come in one reply.
- **Schema changes need a restart** of every OpenSIPS that uses the
table.
- **No raw queries.** A module that needs them cannot use db_redis.


### Dependencies


#### OpenSIPS Modules


The following modules must be loaded before this module:


- *No dependencies on other OpenSIPS modules*.


#### External Libraries or Applications


- *hiredis* - the Redis client C library. Its development package
(*libhiredis-dev* or *hiredis-devel*) is needed on the host that
compiles the module; the host that runs OpenSIPS needs only the runtime
library.
- *Redis 4.0 or later* (the module and the provisioning files write
several fields with one HSET). The user of the db_url needs: EVAL,
EVALSHA, HSET, HGET, HMGET, HDEL, HGETALL, EXISTS, DEL, INCR, SCAN,
SADD, SREM, SMEMBERS, ZADD, ZREM, ZRANGEBYSCORE, ZSCAN, INFO, SELECT
(single mode with a database above 0), and on a cluster CLUSTER and
ASKING.


### Exported Parameters


#### connect_timeout (integer)


Timeout, in milliseconds, of the TCP connect to one Redis node. Range 1
to 60000; a value outside it fails startup.


*Default value is 1000.*


```opensips title="Set connect_timeout parameter"
...
modparam("db_redis", "connect_timeout", 500)
...
```


#### query_timeout (integer)


Timeout, in milliseconds, of sending one command and reading its reply
on an established connection; it also applies to AUTH and SELECT on a
new connection. Range 1 to 60000. An OpenSIPS process waits this long
for a node that does not answer, so keep it small when SIP workers
write to the database.


*Default value is 2000.*


```opensips title="Set query_timeout parameter"
...
modparam("db_redis", "query_timeout", 1000)
...
```


#### scan_count (integer)


The COUNT hint of the SCAN commands of a table scan, and the page size
(members per read) of a range index read. Range 1 to 10000. A small
value means more round trips per scan.


*Default value is 100.*


```opensips title="Set scan_count parameter"
...
modparam("db_redis", "scan_count", 500)
...
```


#### mode (string)


The expected kind of server: *auto*, *single* or *cluster* (see
[Deployment Modes](#deployment-modes)). Any other value fails startup.


*Default value is "auto".*


```opensips title="Set mode parameter"
...
modparam("db_redis", "mode", "cluster")
...
```


### Exported Functions


No function exported to be used from the configuration file.


### Usage


```opensips title="dialog on a single Redis server"
...
loadmodule "db_redis.so"
loadmodule "dialog.so"

modparam("dialog", "db_mode", 1)
modparam("dialog", "db_url", "redis://:secretpass@127.0.0.1:6379/0")
...
```


```opensips title="dispatcher and clusterer on a Redis Cluster"
...
loadmodule "db_redis.so"
loadmodule "clusterer.so"
loadmodule "dispatcher.so"

modparam("db_redis", "mode", "cluster")
# one node is enough as a seed
modparam("clusterer", "db_url", "redis://:secretpass@10.0.0.20:6379/0")
modparam("dispatcher", "db_url", "redis://:secretpass@10.0.0.20:6379/0")
...
```


```opensips title="usrloc in sql-only mode (usrloc built with -DREDIS_USRLOC)"
...
loadmodule "db_redis.so"
loadmodule "usrloc.so"
loadmodule "registrar.so"

modparam("usrloc", "working_mode_preset", "sql-only")
modparam("usrloc", "db_url", "redis://:secretpass@127.0.0.1:6379/0")
...
```


Load the schema files first, for example:


```
redis-cli < scripts/redis/dialog-create.redis
redis-cli < scripts/redis/usrloc-create.redis
```


### usrloc in sql-only mode


The "sql-only" mode of usrloc requires a DB module with raw queries,
which db_redis does not have. usrloc accepts a redis db_url in this
mode only when it is compiled with *-DREDIS_USRLOC*; without the
define usrloc is unchanged and refuses to start ("database module does
not implement all functions needed by the module"). Pass the define on
the make command line and build usrloc from clean objects:


```
make DEFS_EXTRA_OPTS=-DREDIS_USRLOC modules=modules/usrloc modules
```


Other modes of usrloc were not tested with db_redis.


What the define changes, in sql-only mode only (the third to fifth
point with any DB module, not only db_redis):


- The contacts to ping are read with a plain query (`expires > now`)
when the DB module has no raw queries. The result is kept for one pass
over the partitions, and the partition filter on *contact_id* is
applied in OpenSIPS.
- With a redis db_url the location table is checked at startup: a
missing or invalid "schema:location" or a missing "version:location"
row fails startup.
- The contact is written to the database when save() runs, and a
database failure (read or write) makes save() fail: the REGISTER is
answered 500 instead of 200. The MI commands *ul_show_contact*,
*ul_rm_contact* and *ul_add* answer 500 when the contacts cannot be
read.
- lookup() is not changed: while Redis cannot be read it answers as
for an unknown user ("not found").
- A location row that is not a valid contact (for example a
non-numeric *expires* written by hand) is deleted when its AoR is
loaded.


What to expect:


- The generated schema has the two indexes usrloc needs: lookups and
saves go through *username*, the expiry timer through *expires*. Without
them every lookup and every timer run scans the database.
- *username* and *domain* are matched bytewise (case-sensitive).
- *nathelper* asks for one partition of the contacts to ping every
second, and Redis cannot filter on the partition. Each process that
runs the ping timer therefore reads all live contacts once per pass
over the partitions (*natping_interval* x *natping_partitions* seconds)
and keeps the list in its private memory, about 300 bytes per contact.
That read stalls the process, and the stall grows with the table. A
new contact gets its first ping up to one pass later, and a removed
contact may get one more ping. Measured with 3500 contacts,
*natping_interval* 7, 200 REGISTER/s and 100 lookups/s (Redis 8.0 on
the same host, and a Redis 8.10 cluster with 3 masters on other hosts;
hiredis 1.2.0): REGISTER delay 0.6 ms on average and 120 ms at most
(single), 4.5 ms and 204 ms (cluster); no request lost or
retransmitted.
- A contact with *expires* 0 (permanent) is read by every expiry timer
run.
- A duplicate contact row is possible, see
[What Redis cannot give you](#what-redis-cannot-give-you). Calling
t_newtran() before save() absorbs retransmissions within one OpenSIPS
instance.


### Limitations


- No raw queries, no fetch_result, no async queries, no JOIN.
- TLS and UNIX socket connections to Redis are not supported.
- Redis Sentinel is not supported directly (single mode needs an
address that follows the master).
- A stored row whose key was written by hand in another form than the
module prints (leading zeros) is found by scans only.
- An index on a column with very many rows per value returns all their
primary keys in one reply.
- Not tested: hard failure of a cluster master (kill, unreachable node,
uncovered slots); slot migration (ASK, TRYAGAIN); a Redis user with
restricted ACL; a reply lost on the network during a write; Redis older
than 8.0 and hiredis older than 1.2.0; delete of all rows of a table;
replace and insert_update; updates of an indexed column other than
*location.expires*; index values longer than 64 bytes; usrloc with
*natping_partitions* above 1 and usrloc modes other than sql-only;
modules other than those named in the [Overview](#overview).


### Installation


db_redis is a community-contributed module, kept under
"modules-contrib/". It is not part of the default build: build and
install it explicitly with


```
make modules=modules-contrib/db_redis modules-contrib
make modules=modules-contrib/db_redis install-modules-all
```


The hiredis headers are found through pkg-config (set PKG_CONFIG_PATH
for a custom prefix). When they are missing and the module was asked
for by name as above, make stops with "ERROR: db_redis.so not built";
in a build that merely includes the module, it prints
"[skip] db_redis.so not built" and goes on without it.


The Debian and RPM packaging builds two more packages only with the
"dbredis" build profile (DEB_BUILD_PROFILES=dbredis, or
rpmbuild --with dbredis): "opensips-module-contrib-db-redis" (the
module) and "opensips-dbschema-redis" (the schema files and their
README).
<!-- CONTRIBUTORS -->

### License

All documentation files (i.e. .md extension) are licensed under the Creative Common License 4.0
