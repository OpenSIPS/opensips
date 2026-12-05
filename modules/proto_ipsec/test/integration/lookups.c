#define IMS_CALLBACK_TEST
#define main lifecycle_tests_main
#include "lifecycle.c"
#undef main
int ipsec_tmp_timeout = 30;
/* Keep the fixture user-release boundary; exercise the production lookups. */
#define ipsec_release_user map_release_user
#include "../../../../modules/proto_ipsec/ipsec_user.c"
#undef ipsec_release_user
int main(void)
{
    struct ipsec_user user = {0};
    struct ipsec_ctx *a, *b, *found;
    struct receive_info ri = {0};
    int baseline;
    lifecycle_tests_main(); baseline = live;
    assert(lock_init(&user.lock)); user.ref = 1; INIT_LIST_HEAD(&user.sas);
    a = new_ctx(&user); b = new_ctx(&user);
    a->ue.port_c = 41000; a->ue.port_s = 41001; a->me.port_s = 6100;
    b->ue.port_c = 42000; b->ue.port_s = 42001; b->me.port_s = 6100;
    assert(ipsec_ctx_bind(a, NULL, NULL) == 0 && ipsec_ctx_bind(b, NULL, NULL) == 0);
    found = ipsec_get_ctx_user_port(&user, 42001);
    assert(found == b); ipsec_ctx_release(found);
    found = ipsec_get_ctx_user_port(&user, 42000);
    assert(found == b); ipsec_ctx_release(found);
    assert(ipsec_get_ctx_user_port(&user, 43000) == NULL);
    ri.src_port = 42000; ri.dst_port = 6100;
    found = ipsec_get_ctx_user(&user, &ri); assert(found == b);
    assert(b->ref == 4); ipsec_ctx_release(found);
    ri.dst_port = 6101; assert(ipsec_get_ctx_user(&user, &ri) == NULL);
    ipsec_ctx_unbind(a); ipsec_ctx_release(a);
    ipsec_ctx_unbind(b); ipsec_ctx_release(b);
    assert(live == baseline && free_spis() == 8 && user.ref == 1);
    cleanup_fixture();
    puts("PASS: production source/server-port lookups reject unrelated ports and return owned pins");
    return 0;
}
