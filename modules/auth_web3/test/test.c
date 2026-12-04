/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Auth API integration tests; contract responses are local file fixtures. */
#include <tap.h>
#include <unistd.h>

#include "../../../sr_module.h"
#include "../../../parser/digest/digest.h"
#include "../auth_web3_mod.h"

static char rpc_url[256];

static int authenticate(const char *header, const char *nonce, str *realm,
        hdr_types_t hftype, int *marked, int *stale)
{
    struct sip_msg msg;
    struct hdr_field *authorized = NULL, *h;
    str method = str_init("REGISTER");
    char buf[2048];
    int len, ret;
    cmd_function authenticate_cmd;

    len = snprintf(buf, sizeof(buf),
        "REGISTER sip:example.com SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 127.0.0.1:5059;branch=z9hG4bK-test\r\n"
        "From: <sip:alice@example.com>;tag=test\r\n"
        "To: <sip:alice@example.com>\r\n"
        "Call-ID: auth-web3-test\r\nCSeq: 1 REGISTER\r\n"
        "%s: Digest username=\"alice\", realm=\"example.com\", "
        "nonce=\"%s\", uri=\"sip:example.com\", "
        "response=\"00000000000000000000000000000000\", algorithm=MD5\r\n"
        "Content-Length: 0\r\n\r\n", header, nonce);
    memset(&msg, 0, sizeof(msg));
    msg.buf = buf;
    msg.len = len;
    if (parse_msg(buf, len, &msg) < 0)
        return AUTH_ERROR;

    authenticate_cmd = find_export(hftype == HDR_AUTHORIZATION_T ?
        "web3_www_authenticate" : "web3_proxy_authenticate", REQUEST_ROUTE);
    ret = authenticate_cmd(&msg, realm, &method, NULL, NULL, NULL, NULL, NULL, NULL);
    h = hftype == HDR_AUTHORIZATION_T ? msg.authorization : msg.proxy_auth;
    *marked = h && get_authorized_cred(h, &authorized) == 0 && authorized;
    *stale = h && h->parsed && ((auth_body_t *)h->parsed)->stale;
    free_sip_msg(&msg);
    return ret;
}

void mod_tests(void)
{
    void *auth = get_mod_handle("auth");
    struct nonce_context **ncp = dlsym(auth, "ncp");
    int (*reserve_index)(void) = dlsym(auth, "reserve_nonce_index");
    int (*make_nonce)(const struct nonce_context *, char *,
        const struct nonce_params *) = dlsym(auth, "calc_nonce");
    struct nonce_params np = {0};
    str realm = str_init("example.com"), other = str_init("other.example");
    char nonce[128], path[] = "/tmp/opensips-auth-web3-test-XXXXXX";
    char *saved_rpc_url = web3_authentication_rpc_url;
    const char result[] = "{\"result\":\"0x0000000000000000000000000000000000000000000000000000000000000001\"}";
    int fd, marked, stale, ret;

    if (!ncp || !*ncp || !reserve_index || !make_nonce)
        bail_out(0, "auth nonce API unavailable");
    fd = mkstemp(path);
    if (fd < 0 || write(fd, result, sizeof(result) - 1) != sizeof(result) - 1)
        bail_out(0, "cannot create local contract fixture");
    close(fd);
    snprintf(rpc_url, sizeof(rpc_url), "file://%s", path);
    web3_authentication_rpc_url = rpc_url;

    ret = authenticate("Authorization", "invalid", &realm,
        HDR_AUTHORIZATION_T, &marked, &stale);
    ok(ret == STALE_NONCE && stale, "invalid nonce rejected before contract success");

    ret = authenticate("Authorization", "invalid", &other,
        HDR_AUTHORIZATION_T, &marked, &stale);
    ok(ret == NO_CREDENTIALS, "credentials for another realm are rejected");
    ret = authenticate("Authorization", "invalid", &realm,
        HDR_PROXYAUTH_T, &marked, &stale);
    ok(ret == NO_CREDENTIALS, "proxy authentication does not use Authorization");
    ret = authenticate("Proxy-Authorization", "invalid", &realm,
        HDR_AUTHORIZATION_T, &marked, &stale);
    ok(ret == NO_CREDENTIALS, "WWW authentication does not use Proxy-Authorization");

    np.alg = ALG_MD5;
    np.qop = QOP_UNSPEC_D;
    clock_gettime(CLOCK_REALTIME, &np.expires);
    np.expires.tv_sec -= 3600;
    np.index = reserve_index();
    if (make_nonce(*ncp, nonce, &np) != 0)
        bail_out(0, "cannot generate expired nonce");
    ret = authenticate("Authorization", nonce, &realm,
        HDR_AUTHORIZATION_T, &marked, &stale);
    ok(ret == STALE_NONCE && stale, "expired server nonce rejected before contract success");

    clock_gettime(CLOCK_REALTIME, &np.expires);
    np.expires.tv_sec += 30;
    np.index = reserve_index() + 1;
    if (make_nonce(*ncp, nonce, &np) != 0)
        bail_out(0, "cannot generate nonce with unreserved index");
    ret = authenticate("Authorization", nonce, &realm,
        HDR_AUTHORIZATION_T, &marked, &stale);
    ok(ret == STALE_NONCE && stale, "unreserved nonce index is rejected");

    np.index = reserve_index();
    if (make_nonce(*ncp, nonce, &np) != 0)
        bail_out(0, "cannot generate fresh nonce");
    ret = authenticate("Authorization", nonce, &realm,
        HDR_AUTHORIZATION_T, &marked, &stale);
    ok(ret == AUTHORIZED && marked && !stale,
        "fresh nonce and contract success authorize and expose parsed credentials");

    np.index = reserve_index();
    if (make_nonce(*ncp, nonce, &np) != 0)
        bail_out(0, "cannot generate proxy nonce");
    ret = authenticate("Proxy-Authorization", nonce, &realm,
        HDR_PROXYAUTH_T, &marked, &stale);
    ok(ret == AUTHORIZED && marked && !stale,
        "proxy authentication uses and marks Proxy-Authorization credentials");

    web3_authentication_rpc_url = saved_rpc_url;
    unlink(path);
}
