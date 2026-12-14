/* Production user map and final release, with deterministic lookup races. */
#include <assert.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include "../../../../modules/proto_ipsec/ipsec_user.h"

static atomic_int live;
static int fail_alloc;
static void *alloc(size_t n)
{
    void *p;
    if (fail_alloc && --fail_alloc == 0) return NULL;
    p = malloc(n);
    if (p) live++;
    return p;
}
static void *resize(void *p, size_t n)
{
    void *next;
    int was_null = !p;
    if (fail_alloc && --fail_alloc == 0) return NULL;
    next = realloc(p, n);
    if (next && was_null) live++;
    return next;
}
static void dealloc(void *p)
{
    if (p) { assert(atomic_fetch_sub(&live, 1) > 0); free(p); }
}
#undef shm_malloc
#undef shm_realloc
#undef shm_free
#define shm_malloc(n) alloc(n)
#define shm_realloc(p, n) resize(p, n)
#define shm_free(p) dealloc(p)
#undef LM_ERR
#undef LM_DBG
#undef LM_BUG
#define LM_ERR(...) ((void)0)
#define LM_DBG(...) ((void)0)
#define LM_BUG(...) abort()

static gen_lock_t *handoff_user_lock, *handoff_map_lock;
static int handoff_armed, wait_for_lookup;
static pthread_barrier_t lookup_start, lookup_done;
static void user_unlock(gen_lock_t *lock)
{
    int r;
    lock_release(lock);
    if (handoff_armed && lock == handoff_user_lock) {
        handoff_armed = 0;
        r = pthread_mutex_trylock(handoff_map_lock);
        assert(r == 0 || r == EBUSY);
        wait_for_lookup = r == 0;
        if (!r) pthread_mutex_unlock(handoff_map_lock);
        pthread_barrier_wait(&lookup_start);
        /* If lookup can enter the map, finish it before finalization resumes.
         * Otherwise it must wait for the protected unlink to complete. */
        if (wait_for_lookup) pthread_barrier_wait(&lookup_done);
    }
}
#undef lock_release
#define lock_release(lock) user_unlock(lock)
#include "../../../../modules/proto_ipsec/ipsec_user.c"
static int debug_level = L_DBG;
int *log_level = &debug_level;
#undef lock_release
#define lock_release(lock) pthread_mutex_unlock(lock)

static str impi = str_init("private"), impu = str_init("public");
static struct ip_addr address(const char *text)
{
    struct ip_addr ip = {0};
    ip.af = strchr(text, ':') ? AF_INET6 : AF_INET;
    ip.len = ip.af == AF_INET ? 4 : 16;
    assert(inet_pton(ip.af, text, &ip.u) == 1);
    return ip;
}
static void survivors(const char **text, unsigned int count)
{
    struct ip_addr ips[8];
    struct ipsec_user *users[8], *found;
    unsigned int order[] = {2, 0, 4, 1, 3};
    int baseline = live;
    assert(count == 5);
    for (unsigned int i = 0; i < count; i++) {
        ips[i] = address(text[i]);
        users[i] = ipsec_get_user(&ips[i], &impi, &impu);
        assert(users[i]);
    }
    for (unsigned int i = 0; i < count; i++) {
        ipsec_release_user(users[order[i]]);
        users[order[i]] = NULL;
        for (unsigned int j = 0; j < count; j++) {
            found = ipsec_find_user(&ips[j], &impi, &impu);
            assert(found == users[j]);
            if (found) ipsec_release_user(found);
        }
    }
    assert(live == baseline);
}
struct lookup_race {
    struct ip_addr ip;
    int create;
    struct ipsec_user *found;
};
static void *lookup(void *param)
{
    struct lookup_race *race = param;
    pthread_barrier_wait(&lookup_start);
    race->found = race->create ? ipsec_get_user(&race->ip, &impi, &impu) :
        ipsec_find_user(&race->ip, &impi, &impu);
    if (wait_for_lookup) pthread_barrier_wait(&lookup_done);
    return NULL;
}
static void release_race(const char *ip, int create)
{
    struct lookup_race race = {.ip = address(ip), .create = create};
    struct ipsec_user *user, *found;
    pthread_t thread;
    int baseline = live;
    user = ipsec_get_user(&race.ip, &impi, &impu);
    assert(user);
    handoff_user_lock = &user->lock;
    handoff_map_lock = race.ip.af == AF_INET ?
        &ipsec_map_ipv4->lock : &ipsec_map_ipv6->lock;
    assert(pthread_barrier_init(&lookup_start, NULL, 2) == 0);
    assert(pthread_barrier_init(&lookup_done, NULL, 2) == 0);
    assert(pthread_create(&thread, NULL, lookup, &race) == 0);
    handoff_armed = 1;
    ipsec_release_user(user);
    pthread_join(thread, NULL);
    assert(!handoff_armed);
    if (create) {
        assert(race.found && race.found->ref == 1);
        found = ipsec_find_user(&race.ip, &impi, &impu);
        assert(found == race.found);
        ipsec_release_user(found);
        ipsec_release_user(race.found);
    } else {
        assert(!race.found);
    }
    pthread_barrier_destroy(&lookup_start);
    pthread_barrier_destroy(&lookup_done);
    assert(live == baseline);
}
static void allocation_failures(const char *text)
{
    struct ip_addr ip = address(text);
    struct ipsec_user *user;
    int baseline = live, failures = 0, success = 0;
    for (int fail = 1; fail < 30; fail++) {
        fail_alloc = fail;
        user = ipsec_get_user(&ip, &impi, &impu);
        fail_alloc = 0;
        if (user) {
            ipsec_release_user(user);
            success = 1;
        } else {
            failures++;
            assert(!ipsec_find_user(&ip, &impi, &impu));
        }
        assert(live == baseline);
        assert(ipsec_map_ipv4->size == 0 && ipsec_map_ipv6->size == 0);
        if (success) break;
    }
    assert(success && failures == ip.len + 3);
}
int main(void)
{
    const char *v4[] = {"198.51.100.7", "198.51.100.8", "198.51.101.7",
        "198.52.100.7", "203.0.113.7"};
    const char *v6[] = {"2001:db8:1::7", "2001:db8:1::8", "2001:db8:2::7",
        "2001:db9::7", "2002:db8::7"};
    struct ip_addr ip = address(v4[0]);
    str second_impi = str_init("another-private"), second_impu = str_init("another-public");
    struct ipsec_user *a, *b, *c, *found;
    assert(ipsec_map_init() == 0);
    survivors(v4, 5); survivors(v6, 5);
    a = ipsec_get_user(&ip, &impi, &impu);
    b = ipsec_get_user(&ip, &impi, &second_impu);
    c = ipsec_get_user(&ip, &second_impi, &impu);
    assert(a && b && c);
    ipsec_release_user(a);
    found = ipsec_find_user(&ip, &impi, &second_impu);
    assert(found == b); ipsec_release_user(found);
    ipsec_release_user(b);
    found = ipsec_find_user(&ip, &second_impi, &impu);
    assert(found == c); ipsec_release_user(found);
    ipsec_release_user(c);
    assert(live == 2);
    allocation_failures(v4[0]); allocation_failures(v6[0]);
    for (int i = 0; i < 100; i++) {
        release_race(v4[0], 0); release_race(v4[0], 1);
        release_race(v6[0], 0); release_race(v6[0], 1);
    }
    ipsec_map_destroy();
    assert(live == 0);
    puts("PASS: IPv4/IPv6 sibling pruning, shared identities, OOM cleanup, 400 final-release/lookup races");
    return 0;
}
