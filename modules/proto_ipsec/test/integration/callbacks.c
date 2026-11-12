#define IMS_CALLBACK_TEST
#define main lifecycle_tests_main
#include "lifecycle.c"
#undef main
#undef MODULE_VERSION
#define MODULE_VERSION {0}
#include "../../../../modules/proto_ipsec/proto_ipsec.c"

static struct ipsec_ctx *transaction_ctx;
static struct cell transaction;
static struct ipsec_user restored_user;
static int metadata_failure;
static int transaction_enabled = 1;
static struct socket_info_full server_listener, client_listener;
struct proto_info protos[PROTO_LAST + 1];
static int quiet = -100;
int *log_level = &quiet, log_facility;
char *log_prefix, ctime_buf[64];
int dp_my_pid(void) { return 1; }
void dprint(int level, int facility, const char *module, const char *func,
    char *stderr_fmt, char *syslog_fmt, char *format, ...)
{ (void)level; (void)facility; (void)module; (void)func;
  (void)stderr_fmt; (void)syslog_fmt; (void)format; }
static struct ipsec_algorithm_desc test_auth = {"hmac-md5-96", "md5", NULL, 128};
static struct ipsec_algorithm_desc test_enc = {"null", "cipher_null", NULL, 0};
struct meta { int_str_t values[13]; };
int parse_uri(char *buf, int len, struct sip_uri *uri)
{ (void)buf; (void)len; memset(uri, 0, sizeof *uri);
  uri->host = (str)str_init("198.51.100.7"); return 0; }
struct ipsec_user *ipsec_get_user(struct ip_addr *ip, str *impi, str *impu)
{ (void)ip; (void)impi; (void)impu; restored_user.ref++; return &restored_user; }
struct ipsec_algorithm_desc *ipsec_parse_algorithm(str *name, enum ipsec_algo_type type)
{ (void)name; return type == IPSEC_ALGO_TYPE_AUTH ? &test_auth : &test_enc; }
static struct cell *get_transaction(void)
{ return transaction_enabled ? &transaction : NULL; }
static void *get_transaction_ctx(struct cell *t, int pos)
{ (void)t; (void)pos; return transaction_ctx; }
static int metadata(ucontact_t *c, const str *keys, const int_str_t *values, unsigned int count)
{
    (void)keys; assert(count == 13);
    if (metadata_failure) return -1;
    memcpy(((struct meta *)c->kv_storage)->values, values, sizeof(struct meta));
    return 0;
}
static int_str_t *metadata_get(ucontact_t *c, const str *key)
{
    str keys[] = {ipsec_usrloc_ck, ipsec_usrloc_ik, ipsec_usrloc_impi,
        ipsec_usrloc_impu, ipsec_usrloc_alg, ipsec_usrloc_ealg,
        ipsec_usrloc_spi_pc, ipsec_usrloc_spi_ps, ipsec_usrloc_spi_uc,
        ipsec_usrloc_spi_us, ipsec_usrloc_port_pc, ipsec_usrloc_port_uc,
        ipsec_usrloc_port_us};
    for (int i = 0; i < 13; i++)
        if (str_match(&keys[i], key))
            return &((struct meta *)c->kv_storage)->values[i];
    return NULL;
}
static struct ipsec_ctx *context(struct ipsec_user *user)
{
    struct ipsec_ctx *ctx = new_ctx(user);
    ctx->alg = &test_auth; ctx->ealg = &test_enc;
    ctx->ue.port_c = 42640; ctx->ue.port_s = 41348;
    ctx->me.port_c = 5100; ctx->me.port_s = 6100;
    ctx->ck = ctx->ik = (str)str_init("00000000000000000000000000000000");
    ctx->server = &server_listener.socket_info;
    ctx->client = &client_listener.socket_info;
    return ctx;
}
int main(void)
{
    struct ipsec_user user = {0};
    struct ipsec_ctx *old, *replacement;
    struct meta m1, m2, m3;
    str domain = str_init("location"), aor1 = str_init("imsi"), aor2 = str_init("number");
    ucontact_t c1 = {.contact_id = 1, .domain = &domain, .aor = &aor1,
        .kv_storage = (map_t)&m1}, c2 = {.contact_id = 2, .domain = &domain,
        .aor = &aor2, .kv_storage = (map_t)&m2};
    ucontact_t c3 = {.contact_id = 3, .domain = &domain, .aor = &aor1,
        .kv_storage = (map_t)&m3};
    int baseline;
    lifecycle_tests_main();
    assert(lock_init(&user.lock)); user.ref = 1; INIT_LIST_HEAD(&user.sas);
    user.impi = (str)str_init("private"); user.impu = (str)str_init("public");
    ipsec_bindings = alloc(sizeof *ipsec_bindings); INIT_LIST_HEAD(ipsec_bindings);
    ipsec_bindings_lock = lock_alloc(); assert(lock_init(ipsec_bindings_lock));
    tm_ipsec.t_gett = get_transaction; tm_ipsec.t_ctx_get_ptr = get_transaction_ctx;
    ipsec_put_contact_keys = metadata;
    ul_ipsec.get_ucontact_key = metadata_get;
    server_listener.socket_info.port_no = 6100;
    client_listener.socket_info.port_no = 5100;
    server_listener.socket_info.address.af = client_listener.socket_info.address.af = AF_INET;
    server_listener.socket_info.address.len = client_listener.socket_info.address.len = 4;
    server_listener.next = &client_listener;
    protos[PROTO_IPSEC].listeners = &server_listener;
    assert(find_ipsec_socket_info(NULL, 0, 6100, 5100) == NULL);
    {
        struct socket_info_full third = {0};
        third.socket_info.port_no = 5101; client_listener.next = &third;
        assert(find_ipsec_socket_info(NULL, 0, 6100, 5100) == &third.socket_info);
        assert(find_ipsec_socket_info(NULL, 5100, 6100, 5100) == NULL);
        client_listener.next = NULL;
    }
    c1.sock = c2.sock = &server_listener.socket_info;
    baseline = live;
    old = context(&user); transaction_ctx = old;
    ipsec_usrloc_insert(&c1); ipsec_usrloc_insert(&c2);
    assert(old->contacts == 2);
    replacement = context(&user); transaction_ctx = replacement;
    fail_alloc = 1;
    ipsec_usrloc_insert(&c3);
    fail_alloc = 0;
    assert(ipsec_binding_find(&c3) == NULL && replacement->contacts == 0);
    ipsec_ctx_release(replacement);
    ipsec_ctx_release_tmp_user(&user);
    assert(old->contacts == 2 && free_spis() == 6);
    transaction_ctx = old;
    ipsec_usrloc_update(&c1, NULL, 41348); /* wrong next-hop port cannot matter */
    assert(old->contacts == 2); /* same-SA update is idempotent */
    replacement = context(&user); transaction_ctx = replacement;
    metadata_failure = 1;
    ipsec_usrloc_update(&c1, NULL, 41348);
    assert(ipsec_binding_find(&c1)->ctx == old && old->contacts == 2);
    assert(replacement->state == IPSEC_STATE_TMP && replacement->contacts == 0);
    assert(replacement->ref == 3 && !list_empty(ipsec_tmp_contexts));
    metadata_failure = 0;
    /* The next IMPU can use the same transaction after a transient failure. */
    ipsec_usrloc_update(&c2, NULL, 41348);
    assert(ipsec_binding_find(&c2)->ctx == replacement && old->contacts == 1);
    assert(replacement->contacts == 1 && list_empty(ipsec_tmp_contexts));
    /* usrloc can replace routing fields and deserialize new keys before UPDATE.
     * The old attachment must remain identifiable independently of all of them. */
    c1.received = (str)str_init("sip:203.0.113.9:49999");
    c1.path = (str)str_init("<sip:203.0.113.10:5080;lr>");
    m3 = m1;
    m3.values[6].i = 999999;
    m3.values[7].i = 999998;
    m3.values[11].i = 41348;
    c1.kv_storage = (map_t)&m3;
    ipsec_usrloc_update(&c1, NULL, 41348);
    assert(old->contacts == 0 && replacement->contacts == 2);
    ipsec_usrloc_update(&c2, NULL, 41348);
    assert(old->state == IPSEC_STATE_DETACHED && replacement->contacts == 2);
    ipsec_ctx_release(old); ipsec_ctx_release(replacement);
    ipsec_usrloc_delete(&c1);
    assert(replacement->contacts == 1);
    ipsec_usrloc_delete(&c1); /* duplicate deletion must not consume a reference */
    ipsec_usrloc_delete(&c2);
    assert(list_empty(ipsec_bindings) && user.ref == 1 && live == baseline);
    /* A failed first insert leaves its temporary timer and SPI owners intact. */
    replacement = context(&user); transaction_ctx = replacement;
    metadata_failure = 1;
    ipsec_usrloc_insert(&c1);
    assert(!ipsec_binding_find(&c1) && replacement->contacts == 0);
    assert(replacement->state == IPSEC_STATE_TMP && replacement->ref == 3);
    metadata_failure = 0;
    ipsec_usrloc_insert(&c2);
    ipsec_usrloc_insert(&c1);
    assert(replacement->contacts == 2 && list_empty(ipsec_tmp_contexts));
    ipsec_usrloc_delete(&c1); ipsec_usrloc_delete(&c2);
    /* Both contacts are gone, but the active transaction still owns the SA. */
    assert(replacement->state == IPSEC_STATE_DETACHED && replacement->ref == 1);
    assert(ipsec_ctx_find_spi(&user, replacement->me.spi_c, replacement->me.spi_s) == NULL);
    ipsec_usrloc_insert(&c3);
    assert(ipsec_binding_find(&c3)->ctx == replacement);
    assert(replacement->contacts == 1 && replacement->state == IPSEC_STATE_OK);
    ipsec_ctx_release(replacement);
    ipsec_usrloc_delete(&c3);
    assert(list_empty(ipsec_bindings) && user.ref == 1 && live == baseline);
    /* A failed publication with no retry still expires normally. */
    replacement = context(&user); transaction_ctx = replacement;
    metadata_failure = 1;
    ipsec_usrloc_insert(&c3);
    metadata_failure = 0;
    ipsec_ctx_timer(100 + ipsec_tmp_timeout, NULL);
    assert(replacement->state == IPSEC_STATE_INVALID);
    ipsec_usrloc_insert(&c3);
    assert(!ipsec_binding_find(&c3)); /* expiry cannot be undone by a TM pin */
    ipsec_ctx_release(replacement);
    assert(user.ref == 1 && live == baseline && free_spis() == 8);
    puts("PASS: failed publication remains retryable, expires without retry, and same-SA replacement reattaches");
    c1.received = (str){0}; c1.path = (str){0};
    assert(lock_init(&restored_user.lock)); restored_user.ref = 1;
    INIT_LIST_HEAD(&restored_user.sas);
    restored_user.ip.af = AF_INET; restored_user.ip.len = 4;
    restored_user.impi = user.impi; restored_user.impu = user.impu;
    transaction_enabled = 0;
    old = NULL;
    m3.values[6].is_str = 1; /* persisted SPI with invalid type */
    ipsec_usrloc_insert(&c1);
    assert(ipsec_binding_find(&c1) == NULL && free_spis() == 8 && live == baseline);
    assert(restored_user.ref == 1);
    m3.values[6].is_str = 0;
    fail_alloc = 1; /* actual context constructor after known-SPI reservation */
    ipsec_usrloc_insert(&c1);
    fail_alloc = 0;
    assert(ipsec_binding_find(&c1) == NULL && free_spis() == 8 && live == baseline);
    assert(restored_user.ref == 1);
    ipsec_usrloc_insert(&c1);
    assert(ipsec_binding_find(&c1));
    old = ipsec_binding_find(&c1)->ctx;
    assert(old->contacts == 1);
    ipsec_usrloc_insert(&c2);
    assert(ipsec_binding_find(&c2)->ctx == old && old->contacts == 2);
    ipsec_usrloc_insert(&c1);
    assert(old->contacts == 2); /* duplicate load is idempotent */
    ipsec_usrloc_delete(&c1);
    assert(old->contacts == 1);
    ipsec_usrloc_delete(&c2);
    assert(live == baseline && restored_user.ref == 1 && free_spis() == 8);
    lock_destroy(&restored_user.lock);
    puts("PASS: persisted multi-IMPU restore shares one context and releases all owners");
    puts("PASS: actual usrloc callbacks, same-SA update, failed publication, multi-IMPU transfer, duplicate deletion");
    puts("PASS: routing/KV replacement preserves old ownership; malformed restore metadata acquires no owners");
    lock_destroy(ipsec_bindings_lock); dealloc(ipsec_bindings_lock);
    dealloc(ipsec_bindings);
    cleanup_fixture();
    return 0;
}
