/* Exercise production lifecycle/XFRM code with counted memory and kernel ACKs. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <poll.h>
#include "../../../../modules/proto_ipsec/ipsec.h"
#include "../../../../modules/proto_ipsec/ipsec_algo.h"
#include "../../../../context.h"

static atomic_int live;
#ifndef IMS_CALLBACK_TEST
int ipsec_tmp_timeout = 30;
#endif
static int fail_alloc;
static void *alloc(size_t size)
{
    void *p;
    if (fail_alloc && --fail_alloc == 0) return NULL;
    p = malloc(size);
    if (p) atomic_fetch_add(&live, 1);
    return p;
}
static void dealloc(void *p)
{
    if (p) { assert(atomic_fetch_sub(&live, 1) > 0); free(p); }
}
#undef shm_malloc
#undef shm_free
#undef lock_alloc
#define shm_malloc(n) alloc(n)
#define shm_free(p) dealloc(p)
#define lock_alloc() alloc(sizeof(gen_lock_t))
#undef LM_ERR
#undef LM_WARN
#undef LM_DBG
#undef LM_CRIT
#undef LM_BUG
#define LM_ERR(...) ((void)0)
#define LM_WARN(...) ((void)0)
#define LM_DBG(...) ((void)0)
#define LM_CRIT(...) ((void)0)
#define LM_BUG(...) abort()

static int reject_type, fail_delete, creates, deletes, timeout_poll;
#ifndef IMS_REAL_KERNEL
struct mnl_socket { unsigned int seq; int type; };
static int ready(struct pollfd *fds, nfds_t n, int timeout)
{ (void)n; (void)timeout; fds->revents = POLLIN; return timeout_poll ? 0 : 1; }
#define poll ready
#endif
#ifdef IMS_CLEANUP_RACE_TEST
/* Keep log arguments live: a discarded LM_ERR hid the cleanup handoff UAF. */
#undef LM_ERR
#define LM_ERR(...) fprintf(stderr, __VA_ARGS__)
#define ip_addr2a(ip) "test-address"
static int cleanup_handoff;
static struct list_head *ipsec_cleanup_contexts;
extern gen_lock_t *ipsec_tmp_contexts_lock;
void ipsec_ctx_timer(unsigned int ticks, void *param);
static void cleanup_unlock(gen_lock_t *lock)
{
    lock_release(lock);
    if (cleanup_handoff && lock == ipsec_tmp_contexts_lock &&
            !list_empty(ipsec_cleanup_contexts)) {
        cleanup_handoff = 0;
        fail_delete = 0;
        /* Schedule the timer as soon as the context becomes visible. */
        ipsec_ctx_timer(0, NULL);
    }
}
#undef lock_release
#define lock_release(lock) cleanup_unlock(lock)
#endif
#include "../../../../modules/proto_ipsec/ipsec.c"
#ifdef IMS_CLEANUP_RACE_TEST
#undef lock_release
#define lock_release(lock) pthread_mutex_unlock(lock)
#endif
#ifndef IMS_REAL_KERNEL
#undef poll
#endif

unsigned int get_ticks(void) { return 100; }
void ipsec_release_user(struct ipsec_user *user)
{ assert(user->ref > 1); user->ref--; }
#ifndef IMS_REAL_KERNEL
struct mnl_socket *mnl_socket_open(int protocol)
{ (void)protocol; return calloc(1, sizeof(struct mnl_socket)); }
int mnl_socket_bind(struct mnl_socket *s, unsigned int groups, pid_t pid)
{ (void)s; (void)groups; (void)pid; return 0; }
int mnl_socket_close(struct mnl_socket *s) { free(s); return 0; }
int mnl_socket_get_fd(const struct mnl_socket *s) { (void)s; return 1; }
unsigned int mnl_socket_get_portid(const struct mnl_socket *s)
{ (void)s; return 123; }
ssize_t mnl_socket_sendto(const struct mnl_socket *s, const void *buf, size_t n)
{
    const struct nlmsghdr *h = buf;
    struct mnl_socket *mutable = (struct mnl_socket *)s;
    assert(h->nlmsg_flags & NLM_F_ACK);
    mutable->seq = h->nlmsg_seq; mutable->type = h->nlmsg_type;
    if (h->nlmsg_type == XFRM_MSG_NEWSA || h->nlmsg_type == XFRM_MSG_NEWPOLICY)
        creates++;
    else deletes++;
    return n;
}
ssize_t mnl_socket_recvfrom(const struct mnl_socket *s, void *buf, size_t size)
{
    struct nlmsghdr *h;
    struct nlmsgerr *e;
    assert(size >= NLMSG_SPACE(sizeof *e));
    memset(buf, 0, size);
    h = mnl_nlmsg_put_header(buf);
    h->nlmsg_type = NLMSG_ERROR; h->nlmsg_seq = s->seq; h->nlmsg_pid = 123;
    e = mnl_nlmsg_put_extra_header(h, sizeof *e);
    if (s->type == reject_type) e->error = -EEXIST;
    if (fail_delete && (s->type == XFRM_MSG_DELSA || s->type == XFRM_MSG_DELPOLICY))
        e->error = -EIO;
    return h->nlmsg_len;
}
#endif

static struct ipsec_ctx *new_ctx(struct ipsec_user *user)
{
    struct ipsec_ctx *ctx = alloc(sizeof *ctx);
    assert(ctx); memset(ctx, 0, sizeof *ctx);
    assert(lock_init(&ctx->lock));
    INIT_LIST_HEAD(&ctx->list); INIT_LIST_HEAD(&ctx->cleanup_list);
    ctx->ref = 1;
    ctx->spi_c = ipsec_alloc_spi(0, 0); ctx->spi_s = ipsec_alloc_spi(0, 0);
    assert(ctx->spi_c && ctx->spi_s);
    ctx->me.spi_c = ctx->spi_c->spi; ctx->me.spi_s = ctx->spi_s->spi;
    assert(ipsec_ctx_push_user(user, ctx, IPSEC_STATE_TMP) == 0);
    return ctx;
}
static void *remove_contact(void *p) { ipsec_ctx_unbind(p); return NULL; }
struct promotion_race { struct ipsec_ctx *ctx; pthread_barrier_t barrier; int bound; };
static void *promote(void *p)
{
    struct promotion_race *race = p;
    pthread_barrier_wait(&race->barrier);
    race->bound = ipsec_ctx_bind(race->ctx, NULL, NULL);
    return NULL;
}
static void *expire(void *p)
{
    struct promotion_race *race = p;
    pthread_barrier_wait(&race->barrier);
    ipsec_ctx_timer(100 + ipsec_tmp_timeout, NULL);
    return NULL;
}
static unsigned int free_spis(void)
{
    unsigned int count = 0; struct list_head *it;
    list_for_each(it, ipsec_spi_free) count++;
    return count;
}
static void kernel_cases(struct ipsec_user *user, int baseline)
{
    struct ipsec_algorithm_desc auth = {"hmac-md5-96", "md5", NULL, 128};
    struct ipsec_algorithm_desc enc = {"null", "cipher_null", NULL, 0};
    struct ipsec_ctx *ctx;
    struct mnl_socket *sock = mnl_socket_open(NETLINK_XFRM);
    int before;
    for (int scenario = 0; scenario < 4; scenario++) {
        ctx = new_ctx(user);
        ctx->alg = &auth; ctx->ealg = &enc;
        ctx->ik = (str)str_init("00000000000000000000000000000000");
        ctx->me.ip.af = ctx->ue.ip.af = AF_INET;
        ctx->me.ip.len = ctx->ue.ip.len = 4;
        ctx->me.port_c = 5100; ctx->me.port_s = 6100;
        ctx->ue.port_c = 42640; ctx->ue.port_s = 41348;
        reject_type = scenario == 0 ? XFRM_MSG_NEWSA :
            scenario == 1 ? XFRM_MSG_NEWPOLICY : 0;
        before = deletes;
        if (scenario < 2) {
            assert(ipsec_sa_add_all(sock, ctx) < 0);
            assert(ctx->sa_mask == 0 && ctx->policy_mask == 0);
            /* EEXIST must not remove the rejected, preexisting object. */
            assert(deletes - before == (scenario == 0 ? 0 : 1));
        } else {
            assert(ipsec_sa_add_all(sock, ctx) == 0);
            assert(ctx->sa_mask == 15 && ctx->policy_mask == 15);
        }
        assert(ipsec_ctx_bind(ctx, NULL, NULL) == 0);
        ipsec_ctx_unbind(ctx);
        if (scenario == 2) fail_delete = 1;
        if (scenario == 3) timeout_poll = 1;
        ipsec_ctx_release(ctx);
        if (scenario >= 2) {
            assert(!list_empty(ipsec_cleanup_contexts) && free_spis() == 6);
            fail_delete = 0;
            timeout_poll = 0;
            before = deletes;
            ipsec_ctx_timer(100, NULL);
            if (scenario == 3) {
                assert(deletes == before); /* cannot retry uncertain deletes */
                assert(ctx->uncertain_mask == 255 && free_spis() == 6);
                ctx->uncertain_mask = 0; /* simulated external reconciliation */
                ipsec_ctx_timer(100, NULL);
            }
            assert(list_empty(ipsec_cleanup_contexts));
        }
        assert(live == baseline && free_spis() == 8 && user->ref == 1);
    }
    ctx = new_ctx(user); ctx->alg = &auth; ctx->ealg = &enc;
    ctx->ik = (str)str_init("00000000000000000000000000000000");
    ctx->me.ip.af = ctx->ue.ip.af = AF_INET;
    ctx->me.ip.len = ctx->ue.ip.len = 4;
    timeout_poll = 1;
    assert(ipsec_sa_add_all(sock, ctx) < 0);
    timeout_poll = 0;
    assert(ctx->uncertain_mask == 1 && ctx->sa_mask == 0);
    assert(ipsec_ctx_bind(ctx, NULL, NULL) == 0); ipsec_ctx_unbind(ctx); ipsec_ctx_release(ctx);
    assert(free_spis() == 6 && !list_empty(ipsec_cleanup_contexts));
    ipsec_ctx_timer(100, NULL);
    assert(free_spis() == 6); /* an inconclusive ACK cannot return these SPIs */
    /* Fixture reconciles the simulated kernel; no object was actually created. */
    ctx->uncertain_mask = 0;
    ipsec_ctx_timer(100, NULL);
    assert(free_spis() == 8 && live == baseline);
    mnl_socket_close(sock);
    puts("PASS: kernel rejection, selective rollback, cleanup quarantine and retry");
}
static void cleanup_fixture(void)
{
    lock_destroy(ipsec_tmp_contexts_lock); dealloc(ipsec_tmp_contexts_lock);
    lock_destroy(ipsec_spi_lock); dealloc(ipsec_spi_lock);
    dealloc(ipsec_spi_free); dealloc(ipsec_spi_map);
    dealloc(ipsec_tmp_contexts); dealloc(ipsec_cleanup_contexts);
    assert(live == 0);
}
int main(void)
{
    struct ipsec_user user = {0};
    struct ipsec_ctx *old, *next, *pin;
    pthread_t a, b;
    int baseline, i;
    assert(lock_init(&user.lock)); user.ref = 1; INIT_LIST_HEAD(&user.sas);
    ipsec_min_spi = 10000; ipsec_max_spi = 10007;
    assert(ipsec_init_spi() == 0);
    ipsec_tmp_contexts = alloc(sizeof *ipsec_tmp_contexts);
    ipsec_cleanup_contexts = alloc(sizeof *ipsec_cleanup_contexts);
    ipsec_tmp_contexts_lock = lock_alloc(); assert(lock_init(ipsec_tmp_contexts_lock));
    INIT_LIST_HEAD(ipsec_tmp_contexts); INIT_LIST_HEAD(ipsec_cleanup_contexts);
    baseline = live;
    old = new_ctx(&user); assert(old->ref == 3);
    assert(ipsec_ctx_bind(old, NULL, NULL) == 0); assert(ipsec_ctx_bind(old, NULL, NULL) == 0);
    assert(old->ref == 4 && old->contacts == 2);
    ipsec_ctx_release(old); /* constructor/processing owner */
    ipsec_ctx_unbind(old); assert(old->contacts == 1 && old->ref == 2);
    ipsec_ctx_unbind(old);
    assert(live == baseline && user.ref == 1 && free_spis() == 8);
    for (i = 0; i < 1000; i++) {
        old = new_ctx(&user); old->ue.port_c = 42640;
        assert(ipsec_ctx_bind(old, NULL, NULL) == 0); assert(ipsec_ctx_bind(old, NULL, NULL) == 0);
        ipsec_ctx_release(old);
        next = new_ctx(&user);
        assert(ipsec_ctx_bind(next, NULL, NULL) == 0);
        ipsec_ctx_unbind(old); /* first IMPU moves */
        assert(old->contacts == 1);
        assert(ipsec_ctx_bind(next, NULL, NULL) == 0);
        pin = ipsec_ctx_find_spi(&user, old->me.spi_c, old->me.spi_s); assert(pin == old);
        ipsec_ctx_unbind(old); /* final IMPU moves; lookup pin delays free */
        assert(old->state == IPSEC_STATE_DETACHED && old->ref == 1);
        assert(ipsec_ctx_find_spi(&user, old->me.spi_c, old->me.spi_s) == NULL);
        ipsec_ctx_release(pin); ipsec_ctx_release(next);
        assert(pthread_create(&a, NULL, remove_contact, next) == 0);
        assert(pthread_create(&b, NULL, remove_contact, next) == 0);
        pthread_join(a, NULL); pthread_join(b, NULL);
        assert(live == baseline && user.ref == 1 && free_spis() == 8);
    }
    old = new_ctx(&user); ipsec_ctx_release(old);
    ipsec_ctx_release_tmp_user(&user);
    assert(list_empty(&user.sas) && list_empty(ipsec_tmp_contexts));
    old = new_ctx(&user); ipsec_ctx_release(old);
    ipsec_ctx_timer(100 + ipsec_tmp_timeout, NULL);
    assert(live == baseline && free_spis() == 8);
    for (i = 0; i < 1000; i++) {
        struct promotion_race race = {.ctx = new_ctx(&user)};
        assert(pthread_barrier_init(&race.barrier, NULL, 2) == 0);
        assert(pthread_create(&a, NULL, promote, &race) == 0);
        assert(pthread_create(&b, NULL, expire, &race) == 0);
        pthread_join(a, NULL); pthread_join(b, NULL);
        if (race.bound == 0) {
            assert(race.ctx->state == IPSEC_STATE_OK && race.ctx->contacts == 1);
            ipsec_ctx_unbind(race.ctx);
        } else {
            assert(race.ctx->state == IPSEC_STATE_INVALID);
        }
        ipsec_ctx_release(race.ctx); /* pin spanning both racing operations */
        pthread_barrier_destroy(&race.barrier);
        assert(live == baseline && free_spis() == 8);
    }
    puts("PASS: 1000 concurrent promotion/expiry races");
    old = new_ctx(&user); assert(ipsec_ctx_bind(old, NULL, NULL) == 0);
    ipsec_ctx_timer(100 + ipsec_tmp_timeout, NULL);
    assert(old->state == IPSEC_STATE_OK && old->contacts == 1);
    ipsec_ctx_unbind(old); ipsec_ctx_release(old);
    assert(live == baseline && free_spis() == 8);
    assert(ipsec_alloc_known_spi(10008) == NULL);
    kernel_cases(&user, baseline);
    puts("PASS: shared contacts, 1000 rekeys, concurrent removal, lookup pins, cancellation, expiry and promotion");
#ifndef IMS_CALLBACK_TEST
    cleanup_fixture();
#endif
    return 0;
}
