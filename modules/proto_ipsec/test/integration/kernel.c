/* Must run in an isolated network namespace: this test creates real XFRM state. */
#define IMS_REAL_KERNEL
#define main unused_fixture_main
#include "lifecycle.c"
#undef main
#include <arpa/inet.h>

static int count_object(const struct nlmsghdr *message, void *data)
{
    (void)message; (*(int *)data)++; return MNL_CB_OK;
}
static int kernel_count(int type)
{
    char buf[MNL_SOCKET_BUFFER_SIZE];
    struct mnl_socket *sock = ipsec_sock_new();
    struct nlmsghdr *header;
    struct pollfd fd;
    unsigned int seq = ++ipsec_seq;
    int count = 0, n, result;
    assert(sock);
    memset(buf, 0, sizeof buf);
    header = mnl_nlmsg_put_header(buf);
    header->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    header->nlmsg_type = type;
    header->nlmsg_seq = seq;
    mnl_nlmsg_put_extra_header(header, type == XFRM_MSG_GETSA ?
        sizeof(struct xfrm_usersa_id) : sizeof(struct xfrm_userpolicy_id));
    assert(mnl_socket_sendto(sock, header, header->nlmsg_len) >= 0);
    fd = (struct pollfd){mnl_socket_get_fd(sock), POLLIN, 0};
    do {
        assert(poll(&fd, 1, 2000) == 1);
        n = mnl_socket_recvfrom(sock, buf, sizeof buf);
        assert(n >= 0);
        result = mnl_cb_run(buf, n, seq, mnl_socket_get_portid(sock), count_object, &count);
        assert(result >= 0);
    } while (result > 0);
    ipsec_sock_close(sock);
    return count;
}

static void counts(int states, int policies)
{
    assert(kernel_count(XFRM_MSG_GETSA) == states);
    assert(kernel_count(XFRM_MSG_GETPOLICY) == policies);
}

int main(void)
{
    struct ipsec_user user = {0};
    struct ipsec_ctx *ctx, *replacement;
    struct ipsec_algorithm_desc auth = {"hmac-md5-96", "md5", NULL, 128};
    struct ipsec_algorithm_desc enc = {"null", "cipher_null", NULL, 0};
    struct mnl_socket *sock;
    int baseline;
    assert(getenv("IMS_ISOLATED_KERNEL_TEST"));
    assert(lock_init(&user.lock)); user.ref = 1; INIT_LIST_HEAD(&user.sas);
    ipsec_min_spi = 10000; ipsec_max_spi = 10007;
    assert(ipsec_init_spi() == 0);
    ipsec_tmp_contexts = alloc(sizeof *ipsec_tmp_contexts);
    ipsec_cleanup_contexts = alloc(sizeof *ipsec_cleanup_contexts);
    ipsec_tmp_contexts_lock = lock_alloc(); assert(lock_init(ipsec_tmp_contexts_lock));
    INIT_LIST_HEAD(ipsec_tmp_contexts); INIT_LIST_HEAD(ipsec_cleanup_contexts);
    baseline = live;
    counts(0, 0);
    sock = ipsec_sock_new(); assert(sock);
    ctx = new_ctx(&user);
    ctx->alg = &auth; ctx->ealg = &enc;
    ctx->ik = (str)str_init("00000000000000000000000000000000");
    ctx->me.ip.af = ctx->ue.ip.af = AF_INET;
    ctx->me.ip.len = ctx->ue.ip.len = 4;
    assert(inet_pton(AF_INET, "198.18.0.1", &ctx->me.ip.u) == 1);
    assert(inet_pton(AF_INET, "198.18.0.2", &ctx->ue.ip.u) == 1);
    ctx->me.port_c = 5100; ctx->me.port_s = 6100;
    ctx->ue.port_c = 42640; ctx->ue.port_s = 41348;
    ctx->ue.spi_c = 200000; ctx->ue.spi_s = 200001;
    if (ipsec_sa_add_all(sock, ctx) < 0) {
        fprintf(stderr, "real kernel rejected SA set: %s\n", strerror(errno));
        abort();
    }
    counts(4, 4);
    assert(ipsec_ctx_bind(ctx, NULL, NULL) == 0 && ipsec_ctx_bind(ctx, NULL, NULL) == 0);
    ipsec_ctx_release(ctx);
    ipsec_ctx_unbind(ctx);
    counts(4, 4); /* the other IMPU still owns the tunnel */
    assert(ipsec_ctx_bind(ctx, NULL, NULL) == 0);
    for (int generation = 1; generation <= 100; generation++) {
        replacement = new_ctx(&user);
        replacement->alg = &auth; replacement->ealg = &enc;
        replacement->ik = ctx->ik;
        replacement->me = ctx->me;
        replacement->me.spi_c = replacement->spi_c->spi;
        replacement->me.spi_s = replacement->spi_s->spi;
        replacement->me.port_c = ctx->me.port_c == 5100 ? 5101 : 5100;
        replacement->ue = ctx->ue;
        replacement->ue.port_c = 42640 + generation;
        replacement->ue.spi_c = 200000 + generation * 2;
        replacement->ue.spi_s = 200001 + generation * 2;
        assert(ipsec_sa_add_all(sock, replacement) == 0);
        assert(ipsec_ctx_bind(replacement, NULL, NULL) == 0);
        ipsec_ctx_unbind(ctx); /* first IMPU moves; old remains usable */
        counts(8, 8);
        assert(ipsec_ctx_bind(replacement, NULL, NULL) == 0);
        ipsec_ctx_unbind(ctx); /* last old attachment retires only the old set */
        ipsec_ctx_release(replacement);
        ctx = replacement;
        counts(4, 4);
        assert(free_spis() == 6 && user.ref == 2);
    }
    /* Same selectors, different local SPIs: kernel must reject the policy,
     * rollback the new SA, and preserve all preexisting objects. */
    replacement = new_ctx(&user);
    replacement->alg = &auth; replacement->ealg = &enc;
    replacement->ik = ctx->ik;
    replacement->me = ctx->me;
    replacement->me.spi_c = replacement->spi_c->spi;
    replacement->me.spi_s = replacement->spi_s->spi;
    replacement->ue = ctx->ue;
    assert(ipsec_sa_add_all(sock, replacement) < 0);
    assert(errno == EEXIST);
    counts(4, 4);
    ipsec_ctx_release(replacement); /* temporary owner remains */
    ipsec_ctx_release_tmp_user(&user);
    ipsec_ctx_unbind(ctx);
    counts(4, 4);
    ipsec_ctx_unbind(ctx);
    counts(0, 0);
    assert(free_spis() == 8 && live == baseline && user.ref == 1);
    ipsec_sock_close(sock);
    cleanup_fixture();
    puts("PASS: real kernel ACKs, 100 rekeys with eight SPIs, shared-contact lifetime, EEXIST rollback and SPI recovery");
    return 0;
}
