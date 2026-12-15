/*
 * JWT Authentication Module
 *
 * Copyright (C) 2020 OpenSIPS Project
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 *
 * History:
 * --------
 * 2020-03-12 initial release (vlad)
 */

#include <string.h>
#include <ctype.h>
#include <time.h>
#include "../../ut.h"
#include "../../str.h"
#include "../../db/db.h"
#include "../../dprint.h"
#include "../../parser/digest/digest.h"
#include "../../parser/hf.h"
#include "../../parser/parser_f.h"
#include "../../usr_avp.h"
#include "../../mod_fix.h"
#include "../../mem/mem.h"
#include "../../strcommon.h"
#include "jwt_avps.h"
#include "authjwt_mod.h"

#include <jwt.h>

#define RAW_QUERY_BUF_LEN	1024

#define PEM_MARKER		"-----BEGIN"
#define PEM_MARKER_LEN	(sizeof(PEM_MARKER) - 1)

/*
 * libjwt 1.x verifies a token with the algorithm named in the token's own
 * header, whatever the key is. Without further checks, a HS256 token whose
 * HMAC secret is the PEM text of a (public) RSA/EC key verifies just fine
 * against that public key. So make sure the algorithm the token was verified
 * with suits the kind of key used: a PEM key may only verify asymmetric
 * algorithms, anything else is a shared secret and may only verify HMAC ones.
 * libjwt only loads asymmetric keys in PEM format, so no valid setup is
 * affected. "none" is never accepted.
 *
 * Returns 1 if the algorithm is acceptable for the key, 0 otherwise.
 */
static int jwt_alg_matches_key(jwt_t *jwt, const char *key, int key_len)
{
	jwt_alg_t alg = jwt_get_alg(jwt);
	int is_pem;

	is_pem = (key_len >= (int)PEM_MARKER_LEN &&
		l_memmem(key, PEM_MARKER, key_len, PEM_MARKER_LEN) != NULL);

	switch (alg) {
		case JWT_ALG_HS256:
		case JWT_ALG_HS384:
		case JWT_ALG_HS512:
			if (!is_pem)
				return 1;
			break;
		case JWT_ALG_RS256:
		case JWT_ALG_RS384:
		case JWT_ALG_RS512:
		case JWT_ALG_ES256:
		case JWT_ALG_ES384:
		case JWT_ALG_ES512:
#ifndef HAVE_OPENSSL
		/* jwt.h only declares these if HAVE_OPENSSL is not defined */
		case JWT_ALG_PS256:
		case JWT_ALG_PS384:
		case JWT_ALG_PS512:
#endif
			if (is_pem)
				return 1;
			break;
		default:
			break;
	}

	LM_NOTICE("JWT signed with %s not accepted for a %s key\n",
		jwt_alg_str(alg) ? jwt_alg_str(alg) : "unknown",
		is_pem ? "PEM (public)" : "shared secret");
	return 0;
}

/*
 * Parses the optional algorithm a script requires the JWT to be signed with.
 * Returns 0 if no algorithm was given (*out untouched), 1 if a valid one was
 * given (stored in *out), -1 if the algorithm is unknown or "none".
 *
 * Note: do not rely on JWT_ALG_INVAL to detect unknown names: depending on
 * how libjwt 1.x was built, its jwt_alg_t enum (and JWT_ALG_TERM) does not
 * have the same values in the library as in its own header, so make sure
 * the name converts back to itself instead.
 */
static int jwt_parse_req_alg(str *alg, jwt_alg_t *out)
{
	char buf[16];
	const char *name;
	int i;

	if (!alg || !alg->s || alg->len == 0)
		return 0;

	if (alg->len >= (int)sizeof(buf))
		goto error;

	for (i = 0; i < alg->len; i++)
		buf[i] = toupper((unsigned char)alg->s[i]);
	buf[i] = 0;

	*out = jwt_str_alg(buf);
	name = jwt_alg_str(*out);
	if (*out == JWT_ALG_NONE || !name || strcmp(name, buf) != 0)
		goto error;

	return 1;
error:
	LM_ERR("unsupported JWT algorithm [%.*s]\n", alg->len, alg->s);
	return -1;
}

/*
 * Returns 1 if the JWT was verified with the algorithm required by the
 * script (if any), 0 otherwise.
 */
static int jwt_alg_matches_req(jwt_t *jwt, int has_req, jwt_alg_t req_alg)
{
	jwt_alg_t alg;

	if (!has_req)
		return 1;

	alg = jwt_get_alg(jwt);
	if (alg == req_alg)
		return 1;

	LM_NOTICE("JWT signed with %s, but %s is required\n",
		jwt_alg_str(alg) ? jwt_alg_str(alg) : "unknown",
		jwt_alg_str(req_alg));
	return 0;
}

#define DEC_AND_CHECK_LEN(_curr,_size)				\
	 do {							\
		if (_size < 0) {				\
			LM_ERR("Failed to build query \n");	\
			return -1;				\
		}						\
		_curr-=_size; 					\
		if (_curr < 0) { 				\
			LM_ERR("Buffer overflow  \n"); 		\
			return -1; 				\
		}						\
	} while(0)						\

int jwt_db_authorize(struct sip_msg* _msg, str* jwt_token, 
		pv_spec_t* decoded_jwt, pv_spec_t* auth_user, str *alg)
{
	char raw_query_s[RAW_QUERY_BUF_LEN], *p;
	char *escaped_tag_buf = NULL;
	int n,len, i,j;
	str raw_query,secret;
	struct jwt_avp *cred;
	char *jwt_token_buf = NULL,*tag_s;
	jwt_t *jwt = NULL,*jwt_dec=NULL;
	str tag, escaped_tag;
	db_res_t *res = NULL;
	db_row_t *row;
	pv_value_t pv_val;
	int_str ivalue;
	time_t unix_ts;
	jwt_alg_t req_alg = JWT_ALG_NONE;
	int has_req;

	if (jwt_db_mode == 0) {
		LM_ERR("No DB support - needed for this function \n");
		return -1;
	}

	if ((has_req = jwt_parse_req_alg(alg, &req_alg)) < 0)
		return -1;

	jwt_token_buf = pkg_malloc(jwt_token->len + 1);
	if (!jwt_token_buf) {
		LM_ERR("No more pkg mem \n");
		goto err_out;
	}
	memcpy(jwt_token_buf,jwt_token->s,jwt_token->len);
	jwt_token_buf[jwt_token->len] = 0;

	if (jwt_decode(&jwt, jwt_token_buf, NULL,0) != 0 || jwt == NULL) {
		LM_ERR("Failed to decode jwt \n");
		goto err_out;
	}

	tag_s = (char *)jwt_get_grant(jwt,(const char *)jwt_tag_claim.s);
	if (!tag_s) {
		LM_ERR("Failed to find claim %s\n",jwt_tag_claim.s);
		goto err_out;
	}

	LM_DBG("Decoded JWT and found claim %s with value %s \n",jwt_tag_claim.s,tag_s);
	
	tag.s = tag_s;
	tag.len = strlen(tag_s);

	/* Escape the tag value to prevent SQL injection
	 * escape_common() escapes single quotes, double quotes, backslashes, and null bytes
	 * Allocate buffer for worst case: each char escaped = 2x original length + 1 for null
	 */
	escaped_tag_buf = pkg_malloc(tag.len * 2 + 1);
	if (!escaped_tag_buf) {
		LM_ERR("No more pkg mem for escaped tag\n");
		goto err_out;
	}

	escaped_tag.len = escape_common(escaped_tag_buf, tag.s, tag.len);
	escaped_tag.s = escaped_tag_buf;

	LM_DBG("Escaped JWT tag claim from [%.*s] to [%.*s]\n",
		tag.len, tag.s, escaped_tag.len, escaped_tag.s);

	raw_query.s = raw_query_s;
	p = raw_query_s;	
	len = RAW_QUERY_BUF_LEN;

	n = snprintf(p,len,"SELECT a.%.*s,b.%.*s",
	username_column.len,username_column.s,
	secret_column.len,secret_column.s);
	DEC_AND_CHECK_LEN(len, n);
	p+=n;

	for (i=0,cred=jwt_credentials; cred; i++,cred=cred->next) {
		n = snprintf(p,len,",a.%.*s",cred->attr_name.len,cred->attr_name.s);
		DEC_AND_CHECK_LEN(len,n);
		p+=n;
	}

	time( &unix_ts);
	n = snprintf(p,len," from %.*s a inner join %.*s b on a.%.*s = b.%.*s  where a.%.*s='%.*s' and %ld >= b.%.*s and %ld < b.%.*s",
	profiles_table.len,profiles_table.s,
	secrets_table.len,secrets_table.s,
	tag_column.len,tag_column.s,
	secret_tag_column.len,secret_tag_column.s,
	tag_column.len,tag_column.s,
	escaped_tag.len,escaped_tag.s,
	unix_ts, start_ts_column.len,start_ts_column.s,
	unix_ts, end_ts_column.len,end_ts_column.s);

	DEC_AND_CHECK_LEN(len,n);
	p+=n;

	raw_query.len = (int)(p-raw_query_s);
	
	LM_DBG("built JWT raw db query [%.*s]\n",raw_query.len,raw_query.s);
	if (auth_dbf.raw_query(auth_db_handle, &raw_query, &res) < 0) {
		LM_ERR("raw_query failed\n");
		goto err_out;
	}

	if (RES_ROW_N(res) == 0) {
		LM_DBG("No matching JWT profiles for tag [%.*s]\n",tag.len,tag.s);
		goto err_out;
	}

	LM_DBG("Found %d record for tag %.*s\n",RES_ROW_N(res),tag.len,tag.s);
	for (i = 0; i < RES_ROW_N(res); i++) {
		row = RES_ROWS(res) + i;
		if (VAL_NULL(ROW_VALUES(row) + 1) ||
		(secret.s = (char *)VAL_STRING(ROW_VALUES(row) + 1)) == NULL ||
		(secret.len = strlen(secret.s)) == 0) {
			/* an empty key would make libjwt skip signature checks */
			LM_WARN("empty JWT secret for tag %.*s, skipping it\n",
				tag.len, tag.s);
			continue;
		}

		if (jwt_dec) {
			jwt_free(jwt_dec);
			jwt_dec = NULL;
		}

		if (jwt_decode(&jwt_dec, jwt_token_buf, (const unsigned char *)secret.s,secret.len) != 0 || 
		jwt_dec == NULL) {
			LM_DBG("Failed to decode jwt with DB secret \n");
			continue;
		}

		if (!jwt_alg_matches_key(jwt_dec, secret.s, secret.len) ||
		!jwt_alg_matches_req(jwt_dec, has_req, req_alg))
			continue;

		pv_val.flags = PV_VAL_STR;
		pv_val.rs.s =  jwt_dump_str(jwt_dec,0);
		pv_val.rs.len = strlen(pv_val.rs.s);
		if (pv_set_value(_msg,decoded_jwt,0,&pv_val) != 0) {
			LM_ERR("Failed to set decoded JWT pvar \n");
			auth_dbf.free_result(auth_db_handle, res);
			goto err_out;
		} 
	
		pv_val.rs.s = (char *)VAL_STRING(ROW_VALUES(row));
		pv_val.rs.len = strlen(pv_val.rs.s);
		if (pv_set_value(_msg,auth_user,0,&pv_val) != 0) {
			LM_ERR("Failed to set decoded JWT auth user \n");
			auth_dbf.free_result(auth_db_handle, res);
			goto err_out;
		} 

		for (j=2,cred=jwt_credentials; cred; j++,cred=cred->next) {
			switch (res->col.types[j]) {
				case DB_STR:
				case DB_BLOB:
					ivalue.s = VAL_STR(&(res->rows[i].values[j]));
					if (VAL_NULL(&(res->rows[i].values[j])) ||
					ivalue.s.s == NULL || ivalue.s.len==0)
						continue;

					if (add_avp(cred->avp_type|AVP_VAL_STR,
					cred->avp_name,ivalue)!=0){
						LM_ERR("failed to add extra AVP\n");
						auth_dbf.free_result(auth_db_handle, res);
						goto err_out;
					}

					break;
				case DB_STRING:
					ivalue.s.s = (char *)VAL_STRING(&(res->rows[i].values[j]));
					ivalue.s.len = strlen(ivalue.s.s);

					if (VAL_NULL(&(res->rows[i].values[j])) ||
					ivalue.s.s == NULL || ivalue.s.len==0)
						continue;

					if (add_avp(cred->avp_type|AVP_VAL_STR,
					cred->avp_name,ivalue)!=0){
						LM_ERR("failed to add extra AVP\n");
						auth_dbf.free_result(auth_db_handle, res);
						goto err_out;
					}

					break;
				case DB_INT:
					ivalue.n = (int)VAL_INT(&(res->rows[i].values[j]));
					if (VAL_NULL(&(res->rows[i].values[j])))
						continue;
					if (add_avp(cred->avp_type, 
					cred->avp_name, ivalue)!=0) {
						LM_ERR("failed to add AVP\n");
						auth_dbf.free_result(auth_db_handle, res);
						goto err_out;
					}
					break;
				default:
					LM_ERR("Unsupported column type \n");
					break;
			}
		}

		LM_INFO("Validated jwt %s with key %.*s\n",jwt_dump_str(jwt_dec,0),secret.len,secret.s);
		auth_dbf.free_result(auth_db_handle, res);
		if (escaped_tag_buf)
			pkg_free(escaped_tag_buf);
		if (jwt_token_buf)
			pkg_free(jwt_token_buf);
		if (jwt)
			jwt_free(jwt);
		if (jwt_dec)
			jwt_free(jwt_dec);
		return 1;
	}

	auth_dbf.free_result(auth_db_handle, res);

err_out:
	if (escaped_tag_buf)
		pkg_free(escaped_tag_buf);
	if (jwt_token_buf)
		pkg_free(jwt_token_buf);
	if (jwt)
		jwt_free(jwt);
	if (jwt_dec)
		jwt_free(jwt_dec);
	return -1;
}

int jwt_script_authorize(struct sip_msg* _msg, str* jwt_token, str* key, 
		pv_spec_t* decoded_jwt, str *alg)
{
	char *jwt_token_buf = NULL;
	jwt_t *jwt = NULL,*jwt_dec=NULL;
	pv_value_t pv_val;
	int ret_code=-2;
	jwt_alg_t req_alg = JWT_ALG_NONE;
	int has_req;

	if ((has_req = jwt_parse_req_alg(alg, &req_alg)) < 0)
		return -2;

	jwt_token_buf = pkg_malloc(jwt_token->len + 1);
	if (!jwt_token_buf) {
		LM_ERR("No more pkg mem \n");
		goto err_out;
	}
	memcpy(jwt_token_buf,jwt_token->s,jwt_token->len);
	jwt_token_buf[jwt_token->len] = 0;

	if (jwt_decode(&jwt, jwt_token_buf, NULL,0) != 0 || jwt == NULL) {
		LM_ERR("Failed to decode jwt \n");
		goto err_out;
	}

	/* decoded the JWT - we can push to out */
	pv_val.flags = PV_VAL_STR;
	pv_val.rs.s =  jwt_dump_str(jwt,0);
	pv_val.rs.len = strlen(pv_val.rs.s);
	if (pv_set_value(_msg,decoded_jwt,0,&pv_val) != 0) {
		LM_ERR("Failed to set decoded JWT pvar \n");
		goto err_out;
	} 

	/* bump up err code */
	ret_code = -1;

	if (key->len == 0 || key->s == NULL) {
		/* no key, jwt decode only */
		goto err_out;
	}

	if (jwt_decode(&jwt_dec, jwt_token_buf, (const unsigned char *)key->s,key->len) != 0 || 
	jwt_dec == NULL) {
		LM_DBG("Failed to decode jwt with script key \n");
		goto err_out;
	}

	if (!jwt_alg_matches_key(jwt_dec, key->s, key->len) ||
	!jwt_alg_matches_req(jwt_dec, has_req, req_alg))
		goto err_out;
	
	if (jwt_token_buf)
		pkg_free(jwt_token_buf);
	if (jwt)
		jwt_free(jwt);
	if (jwt_dec)
		jwt_free(jwt_dec);

	return 1;

err_out:
	if (jwt_token_buf)
		pkg_free(jwt_token_buf);
	if (jwt)
		jwt_free(jwt);
	if (jwt_dec)
		jwt_free(jwt_dec);
	return ret_code;
}
