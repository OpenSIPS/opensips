/*
 * Unit tests for deterministic SIP OpenTelemetry correlation IDs.
 *
 * Copyright (C) 2026 OpenSIPS Project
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include <tap.h>
#include <string.h>

#include "../../../parser/msg_parser.h"

int opentelemetry_test_transaction_id(const char *callid,
	const char *cseq, const char *branch, char out[33]);
int opentelemetry_test_dialog_id(const char *callid,
	const char *tag_a, const char *tag_b, char out[33]);
int opentelemetry_test_msg_transaction_id(struct sip_msg *msg, char out[33]);

static void test_transaction_id(void)
{
	char a[33], b[33], c[33];

	ok(opentelemetry_test_transaction_id(
		"call-1", "1 INVITE", "z9hG4bK-a", a),
		"otel-transaction-id-built");
	ok(opentelemetry_test_transaction_id(
		"call-1", "1 INVITE", "z9hG4bK-a", b) &&
		!strcmp(a, b),
		"otel-transaction-id-stable");
	ok(opentelemetry_test_transaction_id(
		"call-1", "1 INVITE", "z9hG4bK-b", c) &&
		strcmp(a, c),
		"otel-transaction-id-branch-sensitive");
	ok(opentelemetry_test_transaction_id(
		"call-1", "2 INVITE", "z9hG4bK-a", c) &&
		strcmp(a, c),
		"otel-transaction-id-cseq-sensitive");
}

static void test_dialog_id(void)
{
	char ab[33], ba[33], other[33];

	ok(opentelemetry_test_dialog_id("call-1", "from-a", "to-b", ab),
		"otel-dialog-id-built");
	ok(opentelemetry_test_dialog_id("call-1", "to-b", "from-a", ba) &&
		!strcmp(ab, ba),
		"otel-dialog-id-direction-independent");
	ok(opentelemetry_test_dialog_id("call-1", "from-a", "to-c", other) &&
		strcmp(ab, other),
		"otel-dialog-id-tag-sensitive");
	ok(opentelemetry_test_dialog_id("call-2", "from-a", "to-b", other) &&
		strcmp(ab, other),
		"otel-dialog-id-callid-sensitive");
	ok(opentelemetry_test_dialog_id("call-1", "ab", "c", ab) &&
		opentelemetry_test_dialog_id("call-1", "a", "bc", other) &&
		strcmp(ab, other),
		"otel-dialog-id-unambiguous-split");
}

#define VIA_US "Via: SIP/2.0/UDP 10.0.0.2;branch=z9hG4bK-us"
#define VIA_UAC "Via: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK-uac"
#define TAIL "\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\n" \
	"Call-ID: call-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

static int msg_transaction_id(const char *buf, char out[33])
{
	static char copy[1024];
	struct sip_msg msg;
	int rc;

	memset(&msg, 0, sizeof msg);
	strcpy(copy, buf);
	msg.buf = copy;
	msg.len = strlen(copy);
	rc = parse_msg(msg.buf, msg.len, &msg) == 0 &&
		opentelemetry_test_msg_transaction_id(&msg, out);
	free_sip_msg(&msg);
	return rc;
}

static void test_msg_transaction_id(void)
{
	char req[33], rpl[33], folded[33], local[33], own[33];

	ok(msg_transaction_id("INVITE sip:b@x SIP/2.0\r\n" VIA_UAC TAIL, req),
		"otel-msg-transaction-id-built");
	ok(msg_transaction_id("SIP/2.0 200 OK\r\n" VIA_US "\r\n" VIA_UAC TAIL,
		rpl) && !strcmp(req, rpl),
		"otel-reply-matches-request");
	ok(msg_transaction_id("SIP/2.0 200 OK\r\n" VIA_US
		", SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK-uac" TAIL, folded) &&
		!strcmp(req, folded),
		"otel-reply-matches-request-comma-via");
	/* a reply to a request OpenSIPS originated has a single Via */
	ok(msg_transaction_id("SIP/2.0 200 OK\r\n" VIA_US TAIL, local) &&
		msg_transaction_id("OPTIONS sip:b@x SIP/2.0\r\n" VIA_US TAIL, own) &&
		!strcmp(local, own),
		"otel-reply-single-via");
}

void mod_tests(void)
{
	test_msg_transaction_id();
	test_transaction_id();
	test_dialog_id();
}
