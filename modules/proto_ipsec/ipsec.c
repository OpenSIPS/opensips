/*
 * Copyright (C) 2024 - OpenSIPS Solutions
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301  USA
 *
 */

#define _ISOC11_SOURCE /* fix static_assert on older OSes */
#include <assert.h>
#include <poll.h>
#include <time.h>

#include "ipsec.h"
#include "ipsec_user.h"
#include "ipsec_algo.h"
#include "../../dprint.h"
#include "../../context.h"
#include "../../timer.h"

/*
 * Socket - IPSec Netlink/MNL socket
 */

void ipsec_ctx_timer(unsigned int ticks, void* param);

struct ipsec_socket *ipsec_sock_new(void)
{
	struct mnl_socket *sock = mnl_socket_open(NETLINK_XFRM);
	if (!sock) {
		LM_ERR("could not create ipsec socket\n");
		return NULL;
	}
	if (mnl_socket_bind(sock, 0, MNL_SOCKET_AUTOPID) < 0) {
		LM_ERR("could not bind ipsec socket\n");
		mnl_socket_close(sock);
		return NULL;
	}
	return sock;
}

/* A successful send does not imply that XFRM accepted the operation. */
static int ipsec_xfrm_request(struct mnl_socket *sock, struct nlmsghdr *nlh)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct pollfd fd = {mnl_socket_get_fd(sock), POLLIN, 0};
	struct timespec now;
	long long deadline, remaining;
	int n, ret;
	unsigned int seq = nlh->nlmsg_seq;
	nlh->nlmsg_flags |= NLM_F_ACK;
	if (mnl_socket_sendto(sock, nlh, nlh->nlmsg_len) < 0)
		return -1;
	clock_gettime(CLOCK_MONOTONIC, &now);
	deadline = (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 + 1000;
	for (;;) {
		clock_gettime(CLOCK_MONOTONIC, &now);
		remaining = deadline - ((long long)now.tv_sec * 1000 + now.tv_nsec / 1000000);
		if (remaining <= 0) {
			errno = ETIMEDOUT;
			return -2;
		}
		ret = poll(&fd, 1, remaining);
		if (ret < 0 && errno == EINTR)
			continue;
		if (ret <= 0) {
			if (!ret) errno = ETIMEDOUT;
			return -2;
		}
		n = mnl_socket_recvfrom(sock, buf, sizeof buf);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -2;
		}
		for (nlh = (struct nlmsghdr *)buf; mnl_nlmsg_ok(nlh, n);
				nlh = mnl_nlmsg_next(nlh, &n)) {
			struct nlmsgerr *error;
			if (nlh->nlmsg_seq != seq ||
					nlh->nlmsg_pid != mnl_socket_get_portid(sock))
				continue;
			if (nlh->nlmsg_type != NLMSG_ERROR ||
					nlh->nlmsg_len < NLMSG_LENGTH(sizeof *error)) {
				errno = EPROTO;
				return -2;
			}
			error = mnl_nlmsg_get_payload(nlh);
			if (error->error) {
				errno = -error->error;
				return -1;
			}
			return 0;
		}
	}
}

void ipsec_sock_close(struct mnl_socket *sock)
{
	if (sock)
		mnl_socket_close(sock);
}

/*
 * SPI management
 */

struct list_head *ipsec_tmp_contexts;
static struct list_head *ipsec_cleanup_contexts;
gen_lock_t *ipsec_tmp_contexts_lock;

struct ipsec_spi {
	unsigned int spi;
	struct list_head free;
};

static unsigned int ipsec_seq;
static unsigned int ipsec_spi_no;
static struct ipsec_spi *ipsec_spi_map;
static struct list_head *ipsec_spi_free;
static gen_lock_t *ipsec_spi_lock;

unsigned int ipsec_min_spi = IPSEC_DEFAULT_MIN_SPI;
unsigned int ipsec_max_spi = IPSEC_DEFAULT_MAX_SPI;

static int ipsec_ctx_idx = -1;

int ipsec_init_spi(void)
{
	unsigned int tmp, spi, r;
	unsigned int *ipsec_spi_shuffle;

	if ((int)ipsec_min_spi < 0) {
		LM_ERR("negative min_spi(%d) not allowed\n", (int)ipsec_min_spi);
		return -1;
	}

	if ((int)ipsec_max_spi < 0) {
		LM_ERR("negative max_spi(%d) not allowed\n", (int)ipsec_max_spi);
		return -1;
	}

	if (ipsec_min_spi > ipsec_max_spi) {
		LM_WARN("min_spi(%u) > max_spi(%u), swapping them\n",
				ipsec_min_spi, ipsec_max_spi);
		tmp = ipsec_max_spi;
		ipsec_max_spi = ipsec_min_spi;
		ipsec_min_spi = tmp;
	}
	if (ipsec_min_spi == 0) {
		LM_ERR("SPI 0 is not allowed!\n");
		return -1;
	}
	ipsec_spi_lock = lock_alloc();
	if (!ipsec_spi_lock || !lock_init(ipsec_spi_lock)) {
		LM_ERR("oom for IPSec SPI lock\n");
		return -1;
	}

	ipsec_spi_free = shm_malloc(sizeof *ipsec_spi_free);
	if (!ipsec_spi_free) {
		LM_ERR("oom for IPSec SPI free map\n");
		return -1;
	}
	INIT_LIST_HEAD(ipsec_spi_free);
	/* spi is in [ipsec_min_spi, ipsec_max_spi] interval */;
	ipsec_spi_no = ipsec_max_spi - ipsec_min_spi + 1;
	ipsec_spi_map = shm_malloc(ipsec_spi_no * sizeof (*ipsec_spi_map));
	if (!ipsec_spi_map) {
		LM_ERR("oom for IPSec SPI map\n");
		return -1;
	}
	memset(ipsec_spi_map, 0, ipsec_spi_no * sizeof (*ipsec_spi_map));
	/* initialize them in order */
	for (spi = 0; spi < ipsec_spi_no; spi++) {
		INIT_LIST_HEAD(&ipsec_spi_map[spi].free);
		ipsec_spi_map[spi].spi = spi + ipsec_min_spi;
	}

	/* now we create a new array with them suffled */
	ipsec_spi_shuffle = pkg_malloc(ipsec_spi_no * sizeof (*ipsec_spi_shuffle));
	if (!ipsec_spi_shuffle) {
		LM_ERR("oom for IPSec SPI shuffle map\n");
		return -1;
	}
	for (spi = 0; spi < ipsec_spi_no; spi++)
		ipsec_spi_shuffle[spi] = spi;
	/* now apply Fisher-Yates shuffling */
	for (spi =  ipsec_spi_no - 1; spi > 0; spi--) {
		r = rand() % (spi + 1);
		tmp = ipsec_spi_shuffle[r];
		ipsec_spi_shuffle[r] = ipsec_spi_shuffle[spi];
		ipsec_spi_shuffle[spi] = tmp;
	}

	/* now add them in the free array in the (reversed) order they were shuffled */
	for (spi = 0; spi < ipsec_spi_no; spi++)
		list_add(&ipsec_spi_map[ipsec_spi_shuffle[spi]].free, ipsec_spi_free);

	/* the first element in the shuffle is the last one added in the free list */
	pkg_free(ipsec_spi_shuffle);

	return 0;
}

static void ipsec_allocate_spi(struct ipsec_spi *spi)
{
	list_del(&spi->free);
	LM_DBG("allocated SPI %u\n", spi->spi);
}

static struct ipsec_spi *ipsec_alloc_known_spi(unsigned int uspi)
{
	struct ipsec_spi *spi;
	if (uspi < ipsec_min_spi || uspi > ipsec_max_spi) {
		LM_ERR("SPI %u out of range [%u, %u]\n", uspi, ipsec_min_spi, ipsec_max_spi);
		return NULL;
	}
	lock_get(ipsec_spi_lock);

	spi = &ipsec_spi_map[uspi - ipsec_min_spi];
	if (!list_is_valid(&spi->free)) {
		LM_ERR("SPI %u is not free\n", uspi);
		spi = NULL;
	} else {
		ipsec_allocate_spi(spi);
	}

	lock_release(ipsec_spi_lock);
	return spi;
}

int ipsec_spi_match(struct ipsec_spi *spi, unsigned int ispi)
{
	return spi->spi == ispi;
}

static struct ipsec_spi *ipsec_alloc_spi(unsigned int reserved_spi1,
		unsigned int reserved_spi2)
{
	struct ipsec_spi *spi = NULL;
	struct list_head *it;

	lock_get(ipsec_spi_lock);
	list_for_each(it, ipsec_spi_free) {
		spi = list_entry(it, struct ipsec_spi, free);
		if (!ipsec_spi_match(spi, reserved_spi1) && !ipsec_spi_match(spi, reserved_spi2))
			break;
		spi = NULL;
	}
	if (spi) {
		/* unlink from free */
		ipsec_allocate_spi(spi);
	} else {
		LM_CRIT("no more SPI available\n");
	}
	lock_release(ipsec_spi_lock);
	return spi;
}

static void ipsec_spi_release(struct ipsec_spi *spi)
{
	lock_get(ipsec_spi_lock);
	if (!list_is_valid(&spi->free)) {
		list_add_tail(&spi->free, ipsec_spi_free);
		LM_DBG("released SPI %u\n", spi->spi);
	} else {
		LM_BUG("releasing already released SPI %u\n", spi->spi);
	}
	lock_release(ipsec_spi_lock);
}

/*
 * Hash map
 */

/*
 * Init - initializing IPSec structures
 */

int ipsec_init(void)
{
	if (ipsec_init_spi() < 0)
		return -1;

	ipsec_seq = rand();
	ipsec_ctx_idx = context_register_ptr(CONTEXT_GLOBAL, (context_destroy_f)ipsec_ctx_release);

	ipsec_tmp_contexts = shm_malloc(sizeof *ipsec_tmp_contexts);
	if (!ipsec_tmp_contexts) {
		LM_ERR("oom for temporary contexts\n");
		return -1;
	}
	INIT_LIST_HEAD(ipsec_tmp_contexts);
	ipsec_cleanup_contexts = shm_malloc(sizeof *ipsec_cleanup_contexts);
	if (!ipsec_cleanup_contexts)
		return -1;
	INIT_LIST_HEAD(ipsec_cleanup_contexts);
	ipsec_tmp_contexts_lock = lock_alloc();
	if (!ipsec_tmp_contexts_lock || !lock_init(ipsec_tmp_contexts_lock)) {
		LM_ERR("could not allocate tmp lock\n");
		return -1;
	}

	if (register_timer("IPSec timer", ipsec_ctx_timer, NULL, 1,
			TIMER_FLAG_SKIP_ON_DELAY)<0 ) {
		LM_ERR("failed to register timer, halting...");
		return -1;
	}

	return 0;
}

void ipsec_destroy(void)
{
	if (ipsec_tmp_contexts_lock)
		lock_destroy(ipsec_tmp_contexts_lock);
	if (ipsec_tmp_contexts)
		shm_free(ipsec_tmp_contexts);
	if (ipsec_spi_lock)
		lock_destroy(ipsec_spi_lock);
	shm_free(ipsec_spi_map);
}

/*
 * SA - an unidirectional IPSec tunnel
 */

void ipsec_fill_selector(struct xfrm_selector *sel,
		struct ip_addr *src_ip, unsigned short src_port,
		struct ip_addr *dst_ip, unsigned short dst_port)
{
	/* selector - this handles both IPv4 and IPv6 */
	sel->family = src_ip->af;
	memcpy(&sel->saddr, &src_ip->u, src_ip->len);
	memcpy(&sel->daddr, &dst_ip->u, dst_ip->len);
	sel->prefixlen_s = src_ip->len * 8;
	sel->prefixlen_d = dst_ip->len * 8;
	sel->sport = htons(src_port);
	sel->dport = htons(dst_port);
	sel->sport_mask = ~0;
	sel->dport_mask = ~0;
	sel->user = IPSEC_USER_SELECTOR;
	sel->proto = 0; /* to avoid adding two SAs for both TCP and UDP,
							   we allow any protocol in the selector */
}

int ipsec_sa_rm(struct ipsec_socket *sock, struct ipsec_ctx *ctx,
		enum ipsec_dir dir, int client)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;
	struct xfrm_usersa_id *sa_id;
	struct xfrm_userpolicy_id *policy_id;
	xfrm_address_t saddr;
	struct ipsec_endpoint *src, *dst;
	unsigned short src_port, dst_port;
	unsigned int spi;
	unsigned int bit = 1U << (client * 2 + (dir == IPSEC_POLICY_OUT));
	int ret = 0, result;

	if (dir == IPSEC_POLICY_IN) {
		src = &ctx->ue;
		dst = &ctx->me;
	} else {
		src = &ctx->me;
		dst = &ctx->ue;
	}
	if (!client) {
		src_port = src->port_c;
		dst_port = dst->port_s;
		spi = dst->spi_s;
	} else {
		src_port = src->port_s;
		dst_port = dst->port_c;
		spi = dst->spi_c;
	}

	if (!(ctx->sa_mask & bit))
		goto policy;
	/* remove sa */
	memset(buf, 0, sizeof buf);
	nlh = mnl_nlmsg_put_header(buf);
	if (!nlh) {
		LM_ERR("could not store SA header\n");
		goto error;
	}
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_type = XFRM_MSG_DELSA;
	nlh->nlmsg_seq = ++ipsec_seq;

	sa_id = mnl_nlmsg_put_extra_header(nlh, sizeof (struct xfrm_usersa_id));
	if (!sa_id) {
		LM_ERR("could not get sa_id\n");
		goto error;
	}
	sa_id->spi = htonl(spi);
	sa_id->proto = IPPROTO_ESP;
	sa_id->family = dst->ip.af;
	memcpy(&sa_id->daddr, &dst->ip.u, dst->ip.len);
	memcpy(&saddr, &src->ip.u, src->ip.len);

	mnl_attr_put(nlh, XFRMA_SRCADDR, sizeof saddr, &saddr);

	result = ipsec_xfrm_request(sock, nlh);
	if (result < 0 && errno != ESRCH && errno != ENOENT) {
		if (result == -2) {
			/* An unacknowledged delete may have succeeded. Do not retry by
			 * selector/SPI: a replacement object could now have that identity. */
			ctx->uncertain_mask |= bit;
			ctx->sa_mask &= ~bit;
		}
		LM_ERR("kernel rejected SA removal: %s\n", strerror(errno));
		ret = -1;
	} else {
		ctx->sa_mask &= ~bit;
	}

policy:
	if (!(ctx->policy_mask & bit))
		return ret;
	/* remove policy */
	memset(buf, 0, sizeof buf);
	nlh = mnl_nlmsg_put_header(buf);
	if (!nlh) {
		LM_ERR("could not store policy header\n");
		goto error;
	}
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_type = XFRM_MSG_DELPOLICY;
	nlh->nlmsg_seq = ++ipsec_seq;

	policy_id = mnl_nlmsg_put_extra_header(nlh, sizeof (struct xfrm_userpolicy_id));
	if (!policy_id) {
		LM_ERR("could not get policy_id\n");
		goto error;
	}
	policy_id->dir = dir;
	policy_id->index = 0;
	ipsec_fill_selector(&policy_id->sel, &src->ip, src_port, &dst->ip, dst_port);

	result = ipsec_xfrm_request(sock, nlh);
	if (result < 0 && errno != ESRCH && errno != ENOENT) {
		if (result == -2) {
			ctx->uncertain_mask |= bit << 4;
			ctx->policy_mask &= ~bit;
		}
		LM_ERR("communicating with kernel for removing policy: %s\n", strerror(errno));
		goto error;
	}

	ctx->policy_mask &= ~bit;
	LM_DBG("removed %s:%hu -> %s:%hu SA (SPI %u)\n",
			ip_addr2a(&src->ip), src_port, ip_addr2a(&dst->ip), dst_port, spi);
	return ret;
error:
	LM_ERR("failed to remove %s:%hu -> %s:%hu SA (SPI %u)\n",
			ip_addr2a(&src->ip), src_port, ip_addr2a(&dst->ip), dst_port, spi);
	return -1;
}

/* identical to (struct xfrm_algo), except the max key size is known */
struct xfrm_algo_osips {
	char alg_name[64];
	unsigned int alg_key_len;
	char alg_key[IPSEC_ALGO_MAX_KEY_SIZE];
};
static_assert(sizeof(struct xfrm_algo_osips) == sizeof(struct xfrm_algo)
		+ IPSEC_ALGO_MAX_KEY_SIZE, "ERROR!  Unexpected 'xfrm_algo' size!");

int ipsec_sa_add(struct mnl_socket *sock, struct ipsec_ctx *ctx,
		enum ipsec_dir dir, int client)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;
	struct xfrm_usersa_info *sa_info;
	struct xfrm_userpolicy_info *policy_info;
	struct xfrm_algo_osips ia, ie;
	struct xfrm_user_tmpl tmpl;
	unsigned short dst_port;
	unsigned short src_port;
	unsigned int spi;
	unsigned int bit = 1U << (client * 2 + (dir == IPSEC_POLICY_OUT));
	int result;
	struct ipsec_endpoint *src, *dst;

	if (dir == IPSEC_POLICY_IN) {
		src = &ctx->ue;
		dst = &ctx->me;
	} else {
		src = &ctx->me;
		dst = &ctx->ue;
	}
	if (!client) {
		src_port = src->port_c;
		dst_port = dst->port_s;
		spi = dst->spi_s;
	} else {
		src_port = src->port_s;
		dst_port = dst->port_c;
		spi = dst->spi_c;
	}

	/*
	 * According to 3GPP TS 33.203, Annex H
	 * The changes compared to RFC 3329 [21] are:
	 *	"alg" parameter: Addition of "aes-gmac" and "null". Removal of "hmac-md5-96"
	 *	"ealg" parameter: Addition of "aes-cbc" and "aes-gcm". Removal of "des-ede3-cbc"
	 *	"mod" parameter: Addition of "UDP-enc-tun"
	 *
	 * "Hmac-sha-1-96" and "aes-cbc" are not recommended.
	 */
	if (ctx->ik.len && ctx->ik.len != (IPSEC_ALGO_KEY_SIZE / 8) * 2) {
		LM_ERR("invalid authentication key size %d, expected %d\n",
			  ctx->ik.len, ((IPSEC_ALGO_KEY_SIZE / 8) * 2));
		goto error;
	}
	if (ctx->ck.len && ctx->ck.len != (IPSEC_ALGO_KEY_SIZE / 8) * 2) {
		LM_ERR("invalid encryption key size %d, expected %d\n",
			  ctx->ck.len, ((IPSEC_ALGO_KEY_SIZE / 8) * 2));
		goto error;
	}
	memset(&ia, 0, sizeof ia);

	if (ctx->alg->deprecated) {
		LM_WARN("%s\n", ctx->alg->deprecated);
		ctx->alg->deprecated = NULL;
	}
	if (ctx->alg->key_len == IPSEC_ALGO_NULL_KEY_SIZE) {
		if (memcmp(ctx->ealg->name, "aes-gcm", sizeof("aes-gcm"))) {
			LM_ERR("null algorithm should only be used with aes-gcm encryption algorithm\n");
			goto error;
		}
	}

	strncpy(ia.alg_name, ctx->alg->xfrm_name, sizeof ia.alg_name - 1);
	ia.alg_key_len = ctx->alg->key_len;
	if (ctx->alg->key_len != 0 && hex2string(ctx->ik.s, ctx->ik.len, ia.alg_key) < 0) {
		LM_ERR("could not hexa decode integrity key [%.*s]\n", ctx->ik.len, ctx->ik.s);
		goto error;
	}

	memset(&ie, 0, sizeof ie);

	if (ctx->ealg->deprecated) {
		LM_WARN("%s\n", ctx->ealg->deprecated);
		ctx->ealg->deprecated = NULL;
	}
	strncpy(ie.alg_name, ctx->ealg->xfrm_name, sizeof ie.alg_name - 1);
	ie.alg_key_len = ctx->ealg->key_len;
	if (ctx->ealg->key_len != 0 && hex2string(ctx->ck.s, ctx->ck.len, ie.alg_key) < 0) {
		LM_ERR("could not hexa decode confidentialitty key [%.*s]\n", ctx->ck.len, ctx->ck.s);
		goto error;
	}

	/* SA message */
	memset(buf, 0, sizeof buf);
	nlh = mnl_nlmsg_put_header(buf);
	if (!nlh) {
		LM_ERR("could not store SA header\n");
		goto error;
	}
	nlh->nlmsg_flags = NLM_F_REQUEST|NLM_F_CREATE|NLM_F_EXCL;
	nlh->nlmsg_type = XFRM_MSG_NEWSA;
	nlh->nlmsg_seq = ++ipsec_seq;

	sa_info = mnl_nlmsg_put_extra_header(nlh, sizeof (struct xfrm_usersa_info));
	if (!sa_info) {
		LM_ERR("could not get sa_info\n");
		goto error;
	}
	/* selector */
	ipsec_fill_selector(&sa_info->sel, &src->ip, src_port, &dst->ip, dst_port);

	/* id */
	sa_info->id.spi = htonl(spi);
	sa_info->id.proto = IPPROTO_ESP;
	memcpy(&sa_info->id.daddr, &dst->ip.u, dst->ip.len);

	memcpy(&sa_info->saddr, &src->ip.u, src->ip.len);

	sa_info->lft.soft_byte_limit = XFRM_INF;
	sa_info->lft.hard_byte_limit = XFRM_INF;
	sa_info->lft.soft_packet_limit = XFRM_INF;
	sa_info->lft.hard_packet_limit = XFRM_INF;

	sa_info->seq = ipsec_seq;
	sa_info->reqid = htonl(spi);
	sa_info->family = dst->ip.af;
	sa_info->replay_window = 32;
	sa_info->mode = XFRM_MODE_TRANSPORT;

	mnl_attr_put(nlh, XFRMA_ALG_AUTH,
			sizeof(struct xfrm_algo) + ia.alg_key_len / 8, &ia);
	mnl_attr_put(nlh, XFRMA_ALG_CRYPT,
			sizeof(struct xfrm_algo) + ie.alg_key_len / 8, &ie);

	result = ipsec_xfrm_request(sock, nlh);
	if (result < 0) {
		if (result == -2)
			ctx->uncertain_mask |= bit;
		LM_ERR("communicating with kernel for new SA: %s\n", strerror(errno));
		goto error;
	}

	ctx->sa_mask |= bit;
	/* Policy message */
	memset(buf, 0, sizeof buf);
	nlh = mnl_nlmsg_put_header(buf);
	if (!nlh) {
		LM_ERR("could not store policy header\n");
		goto policy_error;
	}
	nlh->nlmsg_flags = NLM_F_REQUEST|NLM_F_CREATE|NLM_F_EXCL;
	nlh->nlmsg_type = XFRM_MSG_NEWPOLICY;
	nlh->nlmsg_seq = ++ipsec_seq;

	policy_info = mnl_nlmsg_put_extra_header(nlh, sizeof (struct xfrm_userpolicy_info));
	if (!policy_info) {
		LM_ERR("could not get policy_info\n");
		goto policy_error;
	}
	/* selector */
	ipsec_fill_selector(&policy_info->sel, &src->ip, src_port, &dst->ip, dst_port);

	policy_info->lft.soft_byte_limit = XFRM_INF;
	policy_info->lft.hard_byte_limit = XFRM_INF;
	policy_info->lft.soft_packet_limit = XFRM_INF;
	policy_info->lft.hard_packet_limit = XFRM_INF;
	policy_info->priority = IPSEC_POLICY_PRIORITY;
	policy_info->index = 0; /* currently not used */
	policy_info->dir = dir;
	policy_info->action = XFRM_POLICY_ALLOW;
	policy_info->flags = 0; /* XFRM_POLICY_LOCALOK|XFRM_POLICY_ICMP */
	policy_info->share = XFRM_SHARE_ANY;

	/* template */
	memset(&tmpl, 0, sizeof tmpl);
	tmpl.id.spi = htonl(spi);
	tmpl.id.proto = IPPROTO_ESP;
	memcpy(&tmpl.id.daddr, &dst->ip.u, dst->ip.len);
	tmpl.family = dst->ip.af;
	memcpy(&tmpl.saddr, &src->ip.u, src->ip.len);
	tmpl.reqid = htonl(spi);
	tmpl.mode = XFRM_MODE_TRANSPORT;
	tmpl.share = XFRM_SHARE_ANY;
	tmpl.optional = 0;
	tmpl.aalgos = 0xffffffff;
	tmpl.ealgos = 0xffffffff;
	tmpl.calgos = 0xffffffff;

	mnl_attr_put(nlh, XFRMA_TMPL, sizeof(struct xfrm_user_tmpl), &tmpl);

	result = ipsec_xfrm_request(sock, nlh);
	if (result < 0) {
		if (result == -2)
			ctx->uncertain_mask |= bit << 4;
		LM_ERR("communicating with kernel for SA policy: %s\n", strerror(errno));
		goto policy_error;
	}

	ctx->policy_mask |= bit;
	LM_DBG("created %s:%hu -> %s:%hu SA (SPI %u)\n",
			ip_addr2a(&src->ip), src_port, ip_addr2a(&dst->ip), dst_port, spi);
	return 0;
policy_error:
	ipsec_sa_rm(sock, ctx, dir, client);
error:
	LM_ERR("failed to create %s:%hu -> %s:%hu SA (SPI %u)\n",
			ip_addr2a(&src->ip), src_port, ip_addr2a(&dst->ip), dst_port, spi);
	return -1;
}

/*
 * CTX - structure that describes an IPSec tunnel
 */

#define IPSEC_GET_CTX() ((struct ipsec_ctx *)context_get_ptr(CONTEXT_GLOBAL, \
		current_processing_ctx, ipsec_ctx_idx))
#define IPSEC_PUT_CTX(_p) context_put_ptr(CONTEXT_GLOBAL, \
		current_processing_ctx, ipsec_ctx_idx, (_p))

void ipsec_sa_rm_all(struct ipsec_socket *sock, struct ipsec_ctx *ctx)
{
	ipsec_sa_rm(sock, ctx, IPSEC_POLICY_IN, 0);
	ipsec_sa_rm(sock, ctx, IPSEC_POLICY_OUT, 0);
	ipsec_sa_rm(sock, ctx, IPSEC_POLICY_IN, 1);
	ipsec_sa_rm(sock, ctx, IPSEC_POLICY_OUT, 1);
}

int ipsec_sa_add_all(struct ipsec_socket *sock, struct ipsec_ctx *ctx)
{
	if (ipsec_sa_add(sock, ctx, IPSEC_POLICY_IN, 0) < 0) {
		LM_ERR("could not add UE(uc)->P(ps) SA\n");
		return -5;
	}
	if (ipsec_sa_add(sock, ctx, IPSEC_POLICY_OUT, 0) < 0) {
		LM_ERR("could not add P(ps)->UE(uc) SA\n");
		goto release_sa1;
	}
	if (ipsec_sa_add(sock, ctx, IPSEC_POLICY_IN, 1) < 0) {
		LM_ERR("could not add UE(us)->P(pc) SA\n");
		goto release_sa2;
	}
	if (ipsec_sa_add(sock, ctx, IPSEC_POLICY_OUT, 1) < 0) {
		LM_ERR("could not add P(pc)->UE(us) SA\n");
		goto release_sa3;
	}
	return 0;

release_sa3:
	ipsec_sa_rm(sock, ctx, IPSEC_POLICY_IN, 1);
release_sa2:
	ipsec_sa_rm(sock, ctx, IPSEC_POLICY_OUT, 0);
release_sa1:
	ipsec_sa_rm(sock, ctx, IPSEC_POLICY_IN, 0);
	return -5;
}

static void ipsec_ctx_free(struct ipsec_ctx *ctx)
{
	if (ctx->sa_mask || ctx->policy_mask || ctx->uncertain_mask) {
		struct ipsec_socket *sock = ipsec_sock_new();
		if (sock) {
			ipsec_sa_rm_all(sock, ctx);
			ipsec_sock_close(sock);
		}
		if (ctx->sa_mask || ctx->policy_mask || ctx->uncertain_mask) {
			/* Exclusive finalizer transfers ownership to the retry queue.
			 * Context is already unlinked, so no lookup can resurrect it. */
			LM_ERR("retaining IPSec SPI-c %u / SPI-s %u for cleanup "
					"(SA mask %x, policy mask %x, uncertain mask %x)\n",
					ctx->me.spi_c, ctx->me.spi_s, ctx->sa_mask,
					ctx->policy_mask, ctx->uncertain_mask);
			ctx->ref = 1;
			lock_get(ipsec_tmp_contexts_lock);
			list_add_tail(&ctx->cleanup_list, ipsec_cleanup_contexts);
			lock_release(ipsec_tmp_contexts_lock);
			/* The timer owns ctx now and may already have freed it. */
			return;
		}
	}
	if (ctx->user)
		ipsec_release_user(ctx->user);
	ipsec_spi_release(ctx->spi_s);
	ipsec_spi_release(ctx->spi_c);
	lock_destroy(&ctx->lock);
	shm_free(ctx);
}

struct ipsec_ctx *ipsec_ctx_new(sec_agree_body_t *sa, struct ip_addr *ip,
		struct socket_info *ss, struct socket_info *sc, str *ck, str *ik,
		unsigned int spi_pc, unsigned int spi_ps)
{
	struct ipsec_spi *spi_s, *spi_c;
	struct ipsec_ctx *ctx;
	struct ipsec_algorithm_desc *alg, *ealg;
	str null_ealg = str_init("null"), *ealg_str;

	if (sc->address.af != ip->af) {
		LM_ERR("local AF %d differs from remote AF %d\n", sc->address.af, ip->af);
		return NULL;
	}

	alg = ipsec_parse_algorithm(&sa->ts3gpp.alg_str, IPSEC_ALGO_TYPE_AUTH);
	if (!alg) {
		LM_BUG("unknown authentication algorithm %.*s\n",
				sa->ts3gpp.alg_str.len, sa->ts3gpp.alg_str.s);
		return NULL;
	}
	ealg_str = (sa->ts3gpp.ealg_str.len?&sa->ts3gpp.ealg_str:&null_ealg);
	ealg = ipsec_parse_algorithm(ealg_str, IPSEC_ALGO_TYPE_ENC);
	if (!ealg) {
		LM_BUG("unknown encryption algorithm %.*s\n",
				ealg_str->len, ealg_str->s);
		return NULL;
	}

	/* allocate SPIs */
	if (!spi_pc)
		spi_c = ipsec_alloc_spi(sa->ts3gpp.spi_c, sa->ts3gpp.spi_s);
	else
		spi_c = ipsec_alloc_known_spi(spi_pc);
	if (!spi_c) {
		LM_ERR("could not allocate new spi-c\n");
		return NULL;
	}
	if (!spi_ps)
		spi_s = ipsec_alloc_spi(sa->ts3gpp.spi_c, sa->ts3gpp.spi_s);
	else
		spi_s = ipsec_alloc_known_spi(spi_ps);
	if (!spi_s) {
		LM_ERR("could not allocate new spi-s\n");
		ipsec_spi_release(spi_c);
		return NULL;
	}
	ctx = shm_malloc(sizeof(*ctx) + ck->len + ik->len);
	if (!ctx) {
		LM_ERR("oom for a new IPSec ctx\n");
		ipsec_spi_release(spi_s);
		ipsec_spi_release(spi_c);
		return NULL;
	}
	memset(ctx, 0, sizeof *ctx);
	ctx->spi_s = spi_s;
	ctx->spi_c = spi_c;
	if (!lock_init(&ctx->lock)) {
		LM_ERR("could not init IPSec ctx lock\n");
		ipsec_spi_release(spi_s);
		ipsec_spi_release(spi_c);
		shm_free(ctx);
		return NULL;
	}
	INIT_LIST_HEAD(&ctx->list);
	INIT_LIST_HEAD(&ctx->cleanup_list);
	ctx->ref = 1;
	ctx->server = ss;
	ctx->client = sc;
	ctx->alg = alg;
	ctx->ealg = ealg;
	/* own information - shortcut */
	memcpy(&ctx->me.ip, &sc->address, sizeof(struct ip_addr));
	ctx->me.spi_s = spi_s->spi;
	ctx->me.spi_c = spi_c->spi;
	ctx->me.port_s = ss->port_no;
	ctx->me.port_c = sc->port_no;
	memcpy(&ctx->ue.ip, ip, sizeof *ip);
	ctx->ue.spi_s = sa->ts3gpp.spi_s;
	ctx->ue.spi_c = sa->ts3gpp.spi_c;
	ctx->ue.port_s = sa->ts3gpp.port_s;
	ctx->ue.port_c = sa->ts3gpp.port_c;
	ctx->ck.s = (char *)(ctx + 1);
	memcpy(ctx->ck.s, ck->s, ck->len);
	ctx->ck.len = ck->len;
	ctx->ik.s = ctx->ck.s + ctx->ck.len;
	memcpy(ctx->ik.s, ik->s, ik->len);
	ctx->ik.len = ik->len;
	return ctx;
}

void ipsec_ctx_push(struct ipsec_ctx *ctx)
{
	/* Transfer the caller reference, releasing the previous slot owner. */
	struct ipsec_ctx *old = IPSEC_GET_CTX();
	IPSEC_PUT_CTX(ctx);
	if (old)
		ipsec_ctx_release(old);
}

struct ipsec_ctx *ipsec_ctx_get(void)
{
	return IPSEC_GET_CTX();
}

struct ipsec_ctx *ipsec_ctx_find_spi(struct ipsec_user *user,
		unsigned int spi_c, unsigned int spi_s)
{
	struct list_head *it;
	struct ipsec_ctx *ctx, *found = NULL;
	lock_get(&user->lock);
	list_for_each(it, &user->sas) {
		ctx = list_entry(it, struct ipsec_ctx, list);
		if (ctx->me.spi_c == spi_c && ctx->me.spi_s == spi_s) {
			IPSEC_CTX_REF(ctx);
			found = ctx;
			break;
		}
	}
	lock_release(&user->lock);
	return found;
}

int ipsec_ctx_release_unsafe(struct ipsec_ctx *ctx)
{
	int free = 0;

	if (!ctx)
		return 0;

	if (ctx->ref > 0) {
		LM_DBG("REF: ctx=%p ref=%d -1 = %d\n", ctx, ctx->ref, ctx->ref - 1);
		free = (--(ctx->ref) == 0);
	} else {
		LM_BUG("invalid ref %d for ctx %p\n", ctx->ref, ctx);
	}
	return free;
}

void ipsec_ctx_release(struct ipsec_ctx *ctx)
{
	int free = 0;

	if (!ctx)
		return;

	lock_get(&ctx->lock);
	free = ipsec_ctx_release_unsafe(ctx);
	lock_release(&ctx->lock);
	if (free)
		ipsec_ctx_free(ctx);
}

struct ipsec_ctx_tmp {
	struct ipsec_ctx *ctx;
	time_t expire;
	struct list_head list;
};

/* Lifecycle lock order: temporary list -> user -> context.
 * Lookup pins under user->lock; finalization runs outside all lifecycle locks. */
int ipsec_ctx_push_user(struct ipsec_user *user, struct ipsec_ctx *ctx,
		enum ipsec_state state)
{
	struct ipsec_ctx_tmp *tmp = NULL;
	if (state == IPSEC_STATE_TMP) {
		tmp = shm_malloc(sizeof *tmp);
		if (!tmp)
			return -1;
		tmp->expire = get_ticks() + ipsec_tmp_timeout;
		tmp->ctx = ctx;
		INIT_LIST_HEAD(&tmp->list);
	}
	lock_get(ipsec_tmp_contexts_lock);
	lock_get(&user->lock);
	lock_get(&ctx->lock);
	ctx->user = user;
	user->ref++; /* pins user even after context retirement */
	ctx->state = state;
	IPSEC_CTX_REF_COUNT_UNSAFE(ctx, tmp ? 2 : 1);
	list_add_tail(&ctx->list, &user->sas);
	if (tmp)
		list_add_tail(&tmp->list, ipsec_tmp_contexts);
	lock_release(&ctx->lock);
	lock_release(&user->lock);
	lock_release(ipsec_tmp_contexts_lock);
	return 0;
}

/* Caller holds lifecycle, user and context locks plus another reference. */
static void ipsec_ctx_retire(struct ipsec_ctx *ctx, enum ipsec_state state)
{
	ctx->state = state;
	if (list_is_valid(&ctx->list)) {
		list_del(&ctx->list);
		IPSEC_CTX_UNREF_UNSAFE(ctx);
	}
}

/* Detach timer ownership while holding the lifecycle lock. */
static int ipsec_ctx_take_timer(struct ipsec_ctx *ctx)
{
	struct list_head *it, *safe;
	struct ipsec_ctx_tmp *tmp;
	list_for_each_safe(it, safe, ipsec_tmp_contexts) {
		tmp = list_entry(it, struct ipsec_ctx_tmp, list);
		if (tmp->ctx == ctx) {
			list_del(it);
			shm_free(tmp);
			return 1;
		}
	}
	return 0;
}

int ipsec_ctx_bind(struct ipsec_ctx *ctx,
		int (*publish)(struct ipsec_ctx *, void *), void *param)
{
	int timer = 0, ret = -1;
	struct ipsec_user *user = ctx->user;
	if (!user)
		return -1;
	lock_get(ipsec_tmp_contexts_lock);
	lock_get(&user->lock);
	lock_get(&ctx->lock);
	if (ctx->state == IPSEC_STATE_TMP || ctx->state == IPSEC_STATE_OK ||
			ctx->state == IPSEC_STATE_DETACHED) {
		/* Publish atomically before changing ownership or removing the timer.
		 * A failed publication leaves this candidate available to other IMPUs. */
		if (publish && publish(ctx, param) < 0)
			goto out;
		if (ctx->state == IPSEC_STATE_DETACHED) {
			/* Only a caller already holding a reference can reach this ctx. */
			list_add_tail(&ctx->list, &user->sas);
			IPSEC_CTX_REF_UNSAFE(ctx);
		}
		ctx->contacts++;
		IPSEC_CTX_REF_UNSAFE(ctx);
		ctx->state = IPSEC_STATE_OK;
		timer = ipsec_ctx_take_timer(ctx);
		ret = 0;
	}
out:
	lock_release(&ctx->lock);
	lock_release(&user->lock);
	lock_release(ipsec_tmp_contexts_lock);
	if (timer)
		ipsec_ctx_release(ctx);
	return ret;
}

void ipsec_ctx_unbind(struct ipsec_ctx *ctx)
{
	struct ipsec_user *user = ctx->user;
	lock_get(ipsec_tmp_contexts_lock);
	lock_get(&user->lock);
	lock_get(&ctx->lock);
	if (!ctx->contacts) {
		LM_BUG("unbinding context without a contact\n");
		lock_release(&ctx->lock);
		lock_release(&user->lock);
		lock_release(ipsec_tmp_contexts_lock);
		return;
	}
	if (--ctx->contacts == 0)
		ipsec_ctx_retire(ctx, IPSEC_STATE_DETACHED);
	lock_release(&ctx->lock);
	lock_release(&user->lock);
	lock_release(ipsec_tmp_contexts_lock);
	ipsec_ctx_release(ctx);
}

static void ipsec_ctx_cancel(struct ipsec_ctx *ctx)
{
	int timer = 0;
	lock_get(ipsec_tmp_contexts_lock);
	lock_get(&ctx->user->lock);
	lock_get(&ctx->lock);
	if (ctx->state == IPSEC_STATE_TMP) {
		timer = ipsec_ctx_take_timer(ctx);
		ipsec_ctx_retire(ctx, IPSEC_STATE_INVALID);
	}
	lock_release(&ctx->lock);
	lock_release(&ctx->user->lock);
	lock_release(ipsec_tmp_contexts_lock);
	if (timer)
		ipsec_ctx_release(ctx);
}

void ipsec_ctx_release_tmp_user(struct ipsec_user *user)
{
	struct list_head *it;
	struct ipsec_ctx *ctx, *found;
	for (;;) {
		found = NULL;
		lock_get(&user->lock);
		list_for_each(it, &user->sas) {
			ctx = list_entry(it, struct ipsec_ctx, list);
			lock_get(&ctx->lock);
			if (ctx->state == IPSEC_STATE_TMP) {
				IPSEC_CTX_REF_UNSAFE(ctx);
				found = ctx;
			}
			lock_release(&ctx->lock);
			if (found)
				break;
		}
		lock_release(&user->lock);
		if (!found)
			break;
		ipsec_ctx_cancel(found);
		ipsec_ctx_release(found);
	}
}

void ipsec_ctx_timer(unsigned int ticks, void *param)
{
	struct ipsec_ctx_tmp *tmp;
	struct ipsec_ctx *ctx;
	struct list_head retry, *it, *safe;
	INIT_LIST_HEAD(&retry);
	lock_get(ipsec_tmp_contexts_lock);
	list_for_each_safe(it, safe, ipsec_cleanup_contexts) {
		list_del(it);
		list_add_tail(it, &retry);
	}
	lock_release(ipsec_tmp_contexts_lock);
	list_for_each_safe(it, safe, &retry) {
		ctx = list_entry(it, struct ipsec_ctx, cleanup_list);
		list_del(it);
		ipsec_ctx_release(ctx);
	}
	for (;;) {
		lock_get(ipsec_tmp_contexts_lock);
		if (list_empty(ipsec_tmp_contexts)) {
			lock_release(ipsec_tmp_contexts_lock);
			return;
		}
		tmp = list_entry(ipsec_tmp_contexts->next, struct ipsec_ctx_tmp, list);
		if (ticks < tmp->expire) {
			lock_release(ipsec_tmp_contexts_lock);
			return;
		}
		ctx = tmp->ctx;
		list_del(&tmp->list);
		shm_free(tmp);
		lock_get(&ctx->user->lock);
		lock_get(&ctx->lock);
		if (ctx->state == IPSEC_STATE_TMP)
			ipsec_ctx_retire(ctx, IPSEC_STATE_INVALID);
		lock_release(&ctx->lock);
		lock_release(&ctx->user->lock);
		lock_release(ipsec_tmp_contexts_lock);
		ipsec_ctx_release(ctx); /* timer owner, after retirement */
	}
}

void ipsec_ctx_extend_tmp(struct ipsec_ctx *ctx)
{
	struct list_head *it, *safe;
	struct ipsec_ctx_tmp *tmp;

	lock_get(ipsec_tmp_contexts_lock);
	lock_get(&ctx->lock);
	if (ctx->state != IPSEC_STATE_TMP)
		goto end;
	list_for_each_safe(it, safe, ipsec_tmp_contexts) {
		tmp = list_entry(it, struct ipsec_ctx_tmp, list);
		if (tmp->ctx == ctx)
			break;
		tmp = NULL;
	}
	if (tmp) {
		list_del(&tmp->list);
		tmp->expire = get_ticks() + ipsec_tmp_timeout;
		list_add_tail(&tmp->list, ipsec_tmp_contexts); /* move to the end */
	} else {
		LM_BUG("temporary ctx %p not found!\n", ctx);
	}
end:
	lock_release(&ctx->lock);
	lock_release(ipsec_tmp_contexts_lock);
}
