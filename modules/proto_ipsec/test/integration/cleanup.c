#define IMS_CALLBACK_TEST
#define IMS_CLEANUP_RACE_TEST
#define main lifecycle_tests_main
#include "lifecycle.c"
#undef main
int ipsec_tmp_timeout = 30;

int main(void)
{
    struct ipsec_user user = {0};
    struct ipsec_ctx *ctx;
    int baseline;
    lifecycle_tests_main();
    baseline = live;
    assert(lock_init(&user.lock)); user.ref = 1; INIT_LIST_HEAD(&user.sas);
    ctx = new_ctx(&user);
    ctx->sa_mask = 1; ctx->policy_mask = 1;
    assert(ipsec_ctx_bind(ctx, NULL, NULL) == 0);
    ipsec_ctx_release(ctx);
    fail_delete = 1;
    cleanup_handoff = 1;
    ipsec_ctx_unbind(ctx);
    assert(!cleanup_handoff && list_empty(ipsec_cleanup_contexts));
    assert(live == baseline && free_spis() == 8 && user.ref == 1);
    lock_destroy(&user.lock);
    cleanup_fixture();
    puts("PASS: timer frees queued context immediately; finalizer performs no later access");
    return 0;
}
