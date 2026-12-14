#define main unused_lifecycle_main
#include "lifecycle.c"
#undef main
#include "../../../../mem/rpm_mem.h"
#undef rpm_malloc
#undef rpm_free
#undef shm_realloc
#define rpm_malloc(n) alloc(n)
#define rpm_free(p) dealloc(p)
static void *resize(void *p, size_t size)
{
    if (!p) return alloc(size);
    if (fail_alloc && --fail_alloc == 0) return NULL;
    return realloc(p, size);
}
#define shm_realloc(p,n) resize(p,n)
#include "../../../../map.c"
#include "../../../../modules/usrloc/kv_store.c"
#include "../../../../modules/usrloc/ucontact_keys.c"

int main(void)
{
    ucontact_t contact = {0};
    str keys[] = {str_init("ipsec.port_uc"), str_init("ipsec.impi")};
    str unrelated = str_init("application.key");
    int_str_t initial = {.i = 42640}, other = {.i = 17};
    int_str_t values[] = {{.i = 43994}, {.is_str = 1, .s = str_init("private-identity")}};
    map_t original;
    int baseline, failures = 0, success = 0;
    contact.kv_storage = map_create(AVLMAP_SHARED);
    assert(kv_put(contact.kv_storage, &keys[0], &initial));
    assert(kv_put(contact.kv_storage, &unrelated, &other));
    baseline = live;
    original = contact.kv_storage;
    for (int fail = 1; fail < 40; fail++) {
        fail_alloc = fail;
        if (put_ucontact_keys(&contact, keys, values, 2) == 0) {
            fail_alloc = 0; success = 1; break;
        }
        fail_alloc = 0; failures++;
        if (contact.kv_storage != original || live != baseline)
            fprintf(stderr, "failure point %d: allocations %d, expected %d\n", fail, (int)live, baseline);
        assert(contact.kv_storage == original && live == baseline);
        assert(kv_get(contact.kv_storage, &keys[0])->i == 42640);
        assert(kv_get(contact.kv_storage, &keys[1]) == NULL);
        assert(kv_get(contact.kv_storage, &unrelated)->i == 17);
    }
    assert(success && failures > 5);
    assert(kv_get(contact.kv_storage, &keys[0])->i == 43994);
    assert(str_match(&kv_get(contact.kv_storage, &keys[1])->s, &values[1].s));
    assert(kv_get(contact.kv_storage, &unrelated)->i == 17);
    store_destroy(contact.kv_storage);
    assert(live == 0);
    printf("PASS: production KV batch publication, %d allocation-failure points, preserved application keys\n", failures);
    return 0;
}
