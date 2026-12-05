Run from the repository root:

```sh
sh modules/proto_ipsec/test/integration/run.sh
```

The suite requires GCC, libmnl development headers, and pthreads. It builds
temporary binaries with AddressSanitizer, UndefinedBehaviorSanitizer, and leak
checking. Production source is included directly so static callback and lifecycle
helpers are exercised. Unused server entry points are discarded at link time.

The fixtures replace allocation, time, TM lookup, and Netlink transport boundaries.
They do not require root or alter the host's XFRM state. The callback suite mocks
the KV API boundary; the metadata suite independently uses the production map,
KV store, and atomic publication helper, including allocation failures.

Coverage includes shared contacts, reference transfers, duplicate events,
constructor/lookup pins, 1,000 rekeys, concurrent removal, 1,000 promotion/expiry
races, temporary cancellation, persisted context deduplication, port matching,
listener exclusion, kernel rejection, selective rollback, cleanup retry,
inconclusive ACK quarantine, and 11 KV allocation-failure points. All fixture
allocations must return to baseline and every reserved local SPI must be returned
after conclusive cleanup.

The user-map suite also exercises IPv4/IPv6 sibling removal, shared identities,
allocation failures, and 400 deterministic final-release races with lookup and
creation. The cleanup suite evaluates logging arguments and schedules the timer
immediately after queue publication. Callback regressions cover metadata failure
followed by another IMPU save, expiry after an abandoned save, and reattachment
of a detached context still owned by its transaction.

Inconclusive ACK tests explicitly reconcile the simulated kernel before teardown.
Production retains those reservations in quarantine and logs their SPI pair;
operators must reconcile uncertain objects before restarting/recovering the pool.
Definitively rejected cleanup operations are retried by the timer. Unknown deletion
outcomes are not retried by selector, which could delete a replacement object.

Run the additional real-kernel regression in a disposable Docker network namespace:

```sh
sh modules/proto_ipsec/test/integration/run-kernel.sh
```

This requires Docker and an existing image with Python 3.12 or newer (default
`debian-codex:docker-access`; override with `IMS_KERNEL_TEST_IMAGE`). The script
packages the native test and its libmnl dependency over stdin. The container has
its own network namespace, a read-only root, an executable temporary filesystem,
and NET_ADMIN; it has no host mounts or host network access. The host's XFRM
state is never modified.

The real-kernel test confirms matching ACKs, four installed SAs/policies, shared
contact lifetime, 100 rekeys with an eight-value local SPI pool, selective rollback
on a real EEXIST response, and complete SA/policy/SPI reclamation. It exercises
production lifecycle and Netlink code. It does not emulate the SIP registration
exchange; live SIP/UE interoperability remains a separate validation step.

Run the end-to-end SIP/XFRM fixture locally:

```sh
sh modules/proto_ipsec/test/integration/run-sip.sh
```

It rebuilds the core, modified modules, and TM/registrar/SL/signaling against the
current headers, then packages a running OpenSIPS P-CSCF, Python S-CSCF responder,
and UE driver into the same isolated Docker setup. Building the server also
requires its usual build dependencies (including flex and bison). Build logs are
written to `/tmp/ims-sip-core-build.log` and `/tmp/ims-sip-modules-build.log`.

The UE and P-CSCF use real kernel ESP transport over loopback aliases. The
container enables loopback XFRM/policy processing explicitly. The four SA entries
serve both endpoints in this single namespace; four additional policies belong
to the UE fixture and are removed independently of the P-CSCF's four policies.
No host state is changed. The S-CSCF supplies fixed test AKA keys and accepts
the fixture's authentication response; this tests registration and SA ownership,
not an external AKA authentication service or physical handset.

Assertions cover initial REGISTER/401 and key removal, a rejected Security-Verify
without tunnel destruction, protected REGISTER/200 saving both IMPUs, eight
protected rekeys with unchanged Contact and an eight-value SPI pool, a same-SA
refresh, successful SIP OPTIONS through both AORs, continued traffic after first
IMPU removal, and zero SAs/policies after final removal and TM reference drain.
The test also checks the server log for reference-count and context-lookup errors.
Two UEs remain registered during rekeys. Removing the first UE must preserve
lookup and protected traffic for the second. A forced replacement of the final
Contact on the same SA must still work after transaction references drain.
