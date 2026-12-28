---
title: "rest_client Module"
description: "The *rest_client* module provides a means of interacting with an HTTP server by doing RESTful queries, such as GET, POST and PUT."
---

## Admin Guide


### Overview


The *rest_client* module provides a means of interacting
with an HTTP server by doing RESTful queries, such as GET, POST and PUT.


### TCP Connection Reusage


Unless specified otherwise by the server through a "Connection: close"
indication, the module will keep and reuse the TCP connections it creates
as much as possible, regardless if the script writer performs blocking or
asynchronous HTTP requests.  These connections are not shared among OpenSIPS
workers — each worker maintains its own set of connections.


### Response Caching


With [cachedb_url](#cachedb_url-string) set, the responses to
**rest_get()** are kept in a cachedb backend, and a repeated query is
answered from it with no HTTP request. Only GET is cached. Without the
parameter nothing changes.


How long a response is kept is the origin's word: *Cache-Control*
(*s-maxage*, else *max-age*, less *Age*), else *Expires*. A response marked
*no-store*, *no-cache* or *private*, or one which sets a cookie, is not
stored. Neither is one with *Vary: \**, one whose transfer did not complete, nor one
with a status other than 200, 203, 204, 300, 301, 308, 404, 405, 410, 414
or 501. When the origin gives no lifetime, the response is kept for
[cache_ttl](#cache_ttl-integer) seconds, if that is set. A lifetime given to
**rest_get()** itself goes before the headers of the origin.


An entry is found by the URL, the headers added with **rest_append_hf()**
for the request, in the order they were added, the TLS client domain and
whether redirects are followed. So one URL asked with two *Authorization*
headers gives two entries. The keys in the backend are *rc1:* followed by
32 hex digits.


The backend decides who shares the cache: *cachedb_local* keeps it within
one OpenSIPS instance, a *cachedb_redis* server used by several instances is
shared by them. The lookup and the store are blocking calls to the backend,
made by the SIP worker, for the asynchronous **rest_get()** too. After a
failed call the cache is left out for 10 seconds.


### Dependencies


#### OpenSIPS Modules


The following modules must be loaded before this module:


- *a cachedb module*, if [cachedb_url](#cachedb_url-string) is set.


#### External Libraries or Applications


The following libraries or applications must be installed before
running OpenSIPS with this module loaded:


- *libcurl*.


### Exported Parameters


#### curl_timeout (integer)


The maximum allowed time for any HTTP(S) transfer to complete.  This
interval is inclusive of the initial connect time window, hence the value
of this parameter must be greater than or equal to
[connection_timeout](#connection_timeout-integer).


*Default value is "20" seconds.*


```opensips title="Setting the curl_timeout parameter"
...
modparam("rest_client", "curl_timeout", 10)
...
```


#### connection_timeout (integer)


The maximum allowed time to establish a connection with the server.


*Default value is "20" seconds.*


```opensips title="Setting the connection_timeout parameter"
...
modparam("rest_client", "connection_timeout", 4)
...
```


#### connect_poll_interval (integer)


Only relevant with async requests.  Allows complete control over how
quickly we want to detect libcurl's completed blocking TCP/TLS handshakes,
so the async transfers can be put in the background.  A lower
[connect_poll_interval](#connect_poll_interval-integer) may speed up all async
HTTP transfers, but will also increase CPU usage.


*Default value is "20" milliseconds.*


```opensips title="Setting the connect_poll_interval parameter"
...
modparam("rest_client", "connect_poll_interval", 2)
...
```


#### max_async_transfers (integer)


Maximum number of asynchronous HTTP transfers *a single*
OpenSIPS worker is allowed to run simultaneously. As long as this threshold
is reached for a worker, all new async transfers it attempts to perform
will be done in a blocking manner, with appropriate logging warnings.


*Default value is "100".*


```opensips title="Setting the max_async_transfers parameter"
...
modparam("rest_client", "max_async_transfers", 300)
...
```


#### max_transfer_size (integer)


The maximum allowed size of a single transfer (download).  Reaching
this limit during a transfer will cause the transfer to stop
immediately, returning error -10 at script level.  A value of
**0** will disable the check.


*Default value is "10240" (KB).*


```opensips title="Setting the max_transfer_size parameter"
...
modparam("rest_client", "max_transfer_size", 64)
...
```


#### ssl_verifypeer (integer)


Set this to 0 in order to disable the verification of the remote peer's
certificate. Verification is done using a default bundle of CA certificates
which come with libcurl.


*Default value is "1" (enabled).*


```opensips title="Setting the ssl_verifypeer parameter"
...
modparam("rest_client", "ssl_verifypeer", 0)
...
```


#### ssl_verifyhost (integer)


Set this to 0 in order to disable the verification that the remote peer
actually corresponds to the server listed in the certificate.


*Default value is "1" (enabled).*


```opensips title="Setting the ssl_verifyhost parameter"
...
modparam("rest_client", "ssl_verifyhost", 0)
...
```


#### ssl_capath (string)


An optional path for CA certificates to be used for host verifications.


```opensips title="Setting the ssl_capath parameter"
...
modparam("rest_client", "ssl_capath", "/home/opensips/ca_certificates")
...
```


#### curl_http_version (integer)


Use a specific HTTP version for all requests. Possible values:


- 0 (default) - use whatever is deemed fit by libcurl
- 1 - enforce HTTP 1.0 requests
- 2 - enforce HTTP 1.1 requests
- 3 - attempt HTTP 2 requests. Fall back to HTTP 1.1 if HTTP 2
cannot be negotiated with the server. Requires libcurl 7.33.0+.
- 4 - attempt HTTP 2 over TLS (HTTPS) only. Fall back to HTTP
1.1 if HTTP 2 cannot be negotiated with the HTTPS server.
For clear text HTTP servers, use HTTP 1.1.
Requires libcurl 7.47.0+.
- 5 - Issue non-TLS HTTP requests using HTTP 2 without HTTP 1.1
Upgrade. It requires prior knowledge that the server supports
HTTP 2 straight away. HTTPS requests will still do HTTP/2 the
standard way with negotiated protocol version in the TLS
handshake. Requires libcurl 7.49.0+.


*more details [here](https://curl.haxx.se/libcurl/c/CURLOPT_HTTP_VERSION.html), where the documentation for
this setting was inspired (read: pilfered) from*


```opensips title="Setting the curl_http_version parameter"
...
modparam("rest_client", "curl_http_version", 3)
...
```


#### enable_expect_100 (boolean)


Include a "Expect: 100-continue" HTTP header field whenever the body
size of a POST or PUT request exceeds 1024 bytes.  Once enabled, the
timeout for waiting for a "100 Continue" reply from the server is 1
second, after which the body upload will begin.


*Default value is "false" (disabled).*


```opensips title="Setting the enable_expect_100 parameter"
...
modparam("rest_client", "enable_expect_100", true)
...
```


#### no_concurrent_connects (boolean)


Set to *true* in order to only allow one OpenSIPS
worker to connect to a given URL hostname at a time.  While a worker
is connecting, all other workers will receive error code
**-4 (already connecting)** when attempting
to perform any rest_client operation to the same hostname, regardless if
the operation is sync or async.


For sync transfers, the scope of the worker process serialization
extends to the entire cURL transfer (TCP connect + upload + download),
as all three phases take place within a single cURL library call.


This parameter may be useful in order to prevent system outages caused
by concurrent blocking of all OpenSIPS workers on a failed (hanging)
HTTP service, with no more free workers being left to process incoming
SIP packets.


*Default value is "false" (disabled).*


```opensips title="Setting the no_concurrent_connects parameter"
...
modparam("rest_client", "no_concurrent_connects", true)
...
```


#### curl_conn_lifetime (integer)


Only relevant when [no_concurrent_connects](#no_concurrent_connects-boolean) is enabled.
By setting this parameter, script developers can leverage the connection
reusage capabilities of libcURL and entirely skip the "no concurrent transfers"
logic on a given SIP worker, should that worker already be known to have a TCP
connection to the target URL hostname
(established by a previous rest_xxx() function call).


The parameter denotes the lifetime, in seconds, of TCP connections kept
within libcURL for reusage, a setting which is often operating system
dependant, and which may also be affected by enabling/disabling keepalives.
Consult your operating system's and/or libcurl's documentation for further
information on the max lifetime of your cURL TCP connections.


*Default value is *0* (disabled).*


```opensips title="Setting the curl_conn_lifetime parameter"
...
modparam("rest_client", "curl_conn_lifetime", 1800)
...
```


#### cachedb_url (string)


The cachedb backend which holds the cached responses (see
[Response Caching](#response-caching)). Setting it turns the cache on. The
backend needs *get* and *set*. With one which does not expire its keys, no
response is served past its lifetime, but the space is never freed.


*Default value is NULL (no cache).*


```opensips title="Setting the cachedb_url parameter"
...
loadmodule "cachedb_local.so"
modparam("rest_client", "cachedb_url", "local://")
...
```


#### cache_ttl (integer)


The lifetime, in seconds, of a cached response for which the origin gave no
lifetime. With **0** such a response is not cached. It never stands in for a
lifetime the origin did give, also not for one which is over.


*Default value is *0*.*


```opensips title="Setting the cache_ttl parameter"
...
modparam("rest_client", "cache_ttl", 60)
...
```


#### cache_max_ttl (integer)


The longest lifetime, in seconds, taken from the origin: a longer one is cut
down to it. **0** means no limit. The lifetime given to **rest_get()** is
not limited.


*Default value is *86400*.*


```opensips title="Setting the cache_max_ttl parameter"
...
modparam("rest_client", "cache_max_ttl", 3600)
...
```


#### cache_max_body (integer)


The largest response body, in bytes, which is cached. A larger one is
returned to the script, but not stored. It may not exceed
[max_transfer_size](#max_transfer_size-integer).


*Default value is *65536*.*


```opensips title="Setting the cache_max_body parameter"
...
modparam("rest_client", "cache_max_body", 262144)
...
```


### Exported Functions


#### rest_get(url, body_pv, [ctype_pv], [retcode_pv], [max_redirects], [source_pv], [cache_ttl])


Perform a blocking HTTP GET on the given *url* and
return a representation of the resource.


Parameters:


- *url* (string)
- *body_pv* (var) - output variable which will hold the
body of the HTTP response.
- *ctype_pv* (var, optional) - output variable which will
contain the value of the "Content-Type:" header of the response.
- *retcode_pv* (var, optional) - output variable which will
retain the status code of the HTTP response.
A **0** status code value means no HTTP
reply arrived at all.
- *max_redirects* (integer, optional) - maximum number of HTTP redirects
to follow. A missing or **0** value preserves the previous behavior and does not
follow redirects. Values from **1** to **30** enable redirects up to the requested
limit. Only `http` and `https` redirect targets are accepted; values outside the
**0** to **30** range are invalid.
- *source_pv* (var, optional) - output variable which tells where the
response came from, with the [response cache](#response-caching) on:
**hit** (the cache), **miss** (the origin), **bypass** (the cache took no
part in the call) or **miss:reason** (the origin, and the response was not
stored). The reasons are *status*, *vary*, *set-cookie*, *no-store*,
*no-cache*, *private*, *expired* (the lifetime the origin gave is over, or
cannot be read), *silent* (no lifetime from the origin, and no
[cache_ttl](#cache_ttl-integer)), *oversize* and *incomplete*.
- *cache_ttl* (integer, optional) - the lifetime, in seconds, of this
response in the cache, whatever the origin says. **0** leaves the cache out
of this call.

When redirects are enabled, libcurl applies its normal HTTP redirect method
semantics. In particular, POST requests may be converted to GET after some
3xx responses, as defined by libcurl.


**Return Codes**


- **1** - Success
- **-1** - Connection Refused.
- **-2** - Connection Timeout
(the [connection_timeout](#connection_timeout-integer) was exceeded
before a TCP connection could be established)
- **-3** - Transfer Timeout
(the [curl_timeout](#curl_timeout-integer) was exceeded before the
last byte was received). The *retcode_pv* may
be set to 200 or 0, depending whether a 200 OK was received or not.
If it was, the *body_pv* will contain partially
downloaded data, use at your own risk! (we recommend you only use
this data for logging / debugging purposes)
- **-4** - Already Connecting
(another OpenSIPS worker is already connecting to this URL hostname.
Consult [no_concurrent_connects](#no_concurrent_connects-boolean) for more info).
- **-10** - Internal Error (out of
memory, unexpected libcurl error, etc.)


This function can be used from any route.


```opensips title="rest_get usage"
...
# Example of querying a REST service to get the credit of an account
$var(rc) = rest_get("https://getcredit.org/?account=$fU",
                    $var(credit),
                    $var(ct),
                    $var(rcode),
                    5);
if ($var(rc) < 0) {
	xlog("rest_get() failed with $var(rc), acc=$fU\n");
	send_reply(500, "Server Internal Error");
	exit;
}

if ($var(rcode) != 200) {
	xlog("L_INFO", "rest_get() rcode=$var(rcode), acc=$fU\n");
	send_reply(403, "Forbidden");
	exit;
}
...
```


```opensips title="rest_get usage with the response cache"
...
# a rate table: kept for five minutes, whatever the origin says
rest_get("https://rates.example.org/?prefix=$rU", $var(rate), , $var(rcode),
         , $var(src), 300);
xlog("the rate of $rU came from: $var(src)\n");

# a fraud check is never answered from the cache
rest_get("https://fraud.example.org/?num=$fU", $var(score), , , , , 0);
...
```


#### rest_post(url, send_body, [send_ctype], recv_body_pv, [recv_ctype_pv], [retcode_pv], [max_redirects])


Perform a blocking HTTP POST on the given *url*.


> [!NOTE]
> The *send_body* parameter can also accept a format-string
> but it cannot be larger than 1024 bytes. For larger messages, you must build them in a
> pseudo-variable and pass it to the function.


Parameters:


- *url* (string)
- *send_body* (string) - The request body.
- *send_ctype* (string, optional) - The MIME
Content-Type header for the request. The default is
*"application/x-www-form-urlencoded"*
- *recv_body_pv* (var) - output variable which
will hold the body of the HTTP response.
- *recv_ctype_pv* (var, optional) - output
variable which will contain the value of the "Content-Type"
header of the response
- *retcode_pv* (var, optional) - output variable
which will retain the status code of the HTTP response.
A **0** status code value means no HTTP
reply arrived at all.
- *max_redirects* (integer, optional) - maximum number of HTTP redirects
to follow. A missing or **0** value preserves the previous behavior and does not
follow redirects. Values from **1** to **30** enable redirects up to the requested
limit. Only `http` and `https` redirect targets are accepted; values outside the
**0** to **30** range are invalid.

When redirects are enabled, libcurl applies its normal HTTP redirect method
semantics. In particular, POST requests may be converted to GET after some
3xx responses, as defined by libcurl.


**Return Codes**


- **1** - Success
- **-1** - Connection Refused.
- **-2** - Connection Timeout
(the [connection_timeout](#connection_timeout-integer) was exceeded
before a TCP connection could be established)
- **-3** - Transfer Timeout
(the [curl_timeout](#curl_timeout-integer) was exceeded before the
last byte was received). The *retcode_pv* may
be set to 200 or 0, depending whether a 200 OK was received or not.
If it was, the *body_pv* will contain partially
downloaded data, use at your own risk! (we recommend you only use
this data for logging / debugging purposes)
- **-4** - Already Connecting
(another OpenSIPS worker is already connecting to this URL hostname.
Consult [no_concurrent_connects](#no_concurrent_connects-boolean) for more info).
- **-10** - Internal Error (out of
memory, unexpected libcurl error, etc.)


This function can be used from any route.


```opensips title="rest_post usage"
...
# Creating a resource using a RESTful service with an HTTP POST request
$var(rc) = rest_post("https://myserver.org/register_user",
                     $fU, , $var(body), $var(ct), $var(rcode));
if ($var(rc) < 0) {
	xlog("rest_post() failed with $var(rc), user=$fU\n");
	send_reply(500, "Server Internal Error 1");
	exit;
}

if ($var(rcode) != 200) {
	xlog("rest_post() rcode=$var(rcode), user=$fU\n");
	send_reply(500, "Server Internal Error 2");
	exit;
}
...
```


#### rest_put(url, send_body, [send_ctype], recv_body_pv, [recv_ctype_pv], [retcode_pv], [max_redirects])


Perform a blocking HTTP PUT on the given *url*.


Similar to [rest_post()](#rest_posturl-send_body-send_ctype-recv_body_pv-recv_ctype_pv-retcode_pv), the *send_body_pv*
parameter can also accept a format-string but it cannot be larger than 1024 bytes. For
larger messages, you must build them in a pseudo-variable and pass it to the function.


Parameters:


- *url* (string)
- *send_body* (string) - The request body.
- *send_ctype* (string, optional) - The MIME
Content-Type header for the request. The default is
*"application/x-www-form-urlencoded"*
- *recv_body_pv* (var) - output variable which
will hold the body of the HTTP response.
- *recv_ctype_pv* (var, optional) - output variable
which will contain the value of the "Content-Type" header of the response
- *retcode_pv* (var, optional) - output variable
which will retain the status code of the HTTP response.
A **0** status code value means no HTTP
reply arrived at all.
- *max_redirects* (integer, optional) - maximum number of HTTP redirects
to follow. A missing or **0** value preserves the previous behavior and does not
follow redirects. Values from **1** to **30** enable redirects up to the requested
limit. Only `http` and `https` redirect targets are accepted; values outside the
**0** to **30** range are invalid.

When redirects are enabled, libcurl applies its normal HTTP redirect method
semantics.


**Return Codes**


- **1** - Success
- **-1** - Connection Refused.
- **-2** - Connection Timeout
(the [connection_timeout](#connection_timeout-integer) was exceeded
before a TCP connection could be established)
- **-3** - Transfer Timeout
(the [curl_timeout](#curl_timeout-integer) was exceeded before the
last byte was received). The *retcode_pv* may
be set to 200 or 0, depending whether a 200 OK was received or not.
If it was, the *body_pv* will contain partially
downloaded data, use at your own risk! (we recommend you only use
this data for logging / debugging purposes)
- **-4** - Already Connecting
(another OpenSIPS worker is already connecting to this URL hostname.
Consult [no_concurrent_connects](#no_concurrent_connects-boolean) for more info).
- **-10** - Internal Error (out of
memory, unexpected libcurl error, etc.)


This function can be used from any route.


```opensips title="rest_put usage"
...
# Creating/Updating a resource using a RESTful service with an HTTP PUT request
$var(rc) = rest_put("https://myserver.org/users/$fU",
                    $var(userinfo), , $var(body), $var(ct), $var(rcode));
if ($var(rc) < 0) {
	xlog("rest_put() failed with $var(rc), user=$fU\n");
	send_reply(500, "Server Internal Error 3");
	exit;
}

if ($var(rcode) != 200) {
	xlog("rest_put() rcode=$var(rcode), user=$fU\n");
	send_reply(500, "Server Internal Error 4");
	exit;
}
...
```


#### rest_append_hf(txt)


Append *txt* to the HTTP headers of the subsequent request.
Multiple headers can be appended by making multiple calls
before executing a request.


The contents of *txt* should adhere to the
specification for HTTP headers (ex. Field: Value)


Parameters


- *txt* (string)


This function can be used from any route.


```opensips title="rest_append_hf usage"
...
# Example of querying a REST service requiring additional headers

rest_append_hf("Authorization: Bearer mF_9.B5f-4.1JqM");
$var(rc) = rest_get("http://getcredit.org/?account=$fU", $var(credit));
...
		
```


#### rest_init_client_tls(tls_client_domain)


Force a specific TLS domain to be used at most once, during the next
GET/POST/PUT request.  Refer to the tls_mgm module for additional info
regarding TLS client domains.


If using this function, you must also ensure that tls_mgm is loaded
and properly configured.


Parameters


- *tls_client_domain* (string)


This function can be used from any route.


```opensips title="rest_init_client_tls usage"
...
rest_init_client_tls("dom1");
if (!rest_get("https://example.com"))
    xlog("query failed\n");
...
		
```


### Exported Asynchronous Functions


#### rest_get(url, body_pv, [ctype_pv], [retcode_pv], [max_redirects], [source_pv], [cache_ttl])


Perform an asynchronous HTTP GET.  This function behaves exactly the same as
**rest_get()**
(in terms of input, output and processing),
but in a non-blocking manner.  Script execution is suspended until the
entire content of the HTTP response is available. The optional *max_redirects*,
*source_pv* and *cache_ttl* arguments have the same behavior in asynchronous mode.
A response found in the cache completes the call at once, and the resume
route runs as usual.


```opensips title="async rest_get usage"
route {
	...
	async(rest_get("http://getcredit.org/?account=$fU",
	               $var(credit), , $var(rcode)), resume);
}

route [resume] {
	$var(rc) = $rc;
	if ($var(rc) < 0) {
		xlog("async rest_get() failed with $var(rc), acc=$fU\n");
		send_reply(500, "Server Internal Error");
		exit;
	}

	if ($var(rcode) != 200) {
		xlog("L_INFO", "async rest_get() rcode=$var(rcode), acc=$fU\n");
		send_reply(403, "Forbidden");
		exit;
	}

	...
}
```


#### rest_post(url, send_body_pv, [send_ctype_pv], recv_body_pv, [recv_ctype_pv], [retcode_pv], [max_redirects])


Perform an asynchronous HTTP POST.  This function behaves exactly the same as
**rest_post()** (in
terms of input, output and processing), but in a non-blocking manner.
Script execution is suspended until the entire content of the HTTP
response is available. The optional *max_redirects* argument has the same behavior in asynchronous mode.


```opensips title="async rest_post usage"
route {
	...
	async(rest_post("http://myserver.org/register_user",
	                $fU, , $var(body), $var(ct), $var(rcode)), resume);
}

route [resume] {
	$var(rc) = $rc;
	if ($var(rc) < 0) {
		xlog("async rest_post() failed with $var(rc), user=$fU\n");
		send_reply(500, "Server Internal Error 1");
		exit;
	}
	if ($var(rcode) != 200) {
		xlog("async rest_post() rcode=$var(rcode), user=$fU\n");
		send_reply(500, "Server Internal Error 2");
		exit;
	}

	...
}
```


#### rest_put(url, send_body_pv, [send_ctype_pv], recv_body_pv, [recv_ctype_pv], [retcode_pv], [max_redirects])


Perform an asynchronous HTTP PUT.  This function behaves exactly the same as
**rest_put()** (in
terms of input, output and processing), but in a non-blocking manner.
Script execution is suspended until the entire content of the HTTP
response is available. The optional *max_redirects* argument has the same behavior in asynchronous mode.


```opensips title="async rest_put usage"
route {
	...
	async(rest_put("http://myserver.org/users/$fU", $var(userinfo), ,
	               $var(body), $var(ct), $var(rcode)), resume);
}

route [resume] {
	$var(rc) = $rc;
	if ($var(rc) < 0) {
		xlog("async rest_put() failed with $var(rc), user=$fU\n");
		send_reply(500, "Server Internal Error 3");
		exit;
	}
	if ($var(rcode) != 200) {
		xlog("async rest_put() rcode=$var(rcode), user=$fU\n");
		send_reply(500, "Server Internal Error 4");
		exit;
	}

	...
}
```


### Exported Statistics


#### rest_cache_hits


Number of GET requests answered from the response cache.


#### rest_cache_misses


Number of GET requests looked up in the response cache and not found there.


#### rest_cache_stores


Number of responses written to the response cache.


#### rest_cache_skipped


Number of responses fetched from the origin and not stored; the *source_pv*
of **rest_get()** tells why for each of them.


### Exported script transformations


The module also provides a way for encoding and decoding parameters
contained in an arbitrary script variable, in accordance with
RFC3986. This is done by applying a transformation to a script
variable containing the data to be encoded. The value of the
original variable is not altered and a corresponding string value
is returned. The transformation is performed through libcurl API
method curl_easy_escape (or curl_escape for libcurl < 7.15.4).


#### {rest.escape}


The result of this transformation is to produce percent encoded string value which can be safely used in URI construction.


There are no parameters for this transformation.


```opensips title="rest.escape usage"
...
# This example would produce log entry: "Output: call%40example.com%26safe%3Dfalse"
$var(tmp) = "call@example.com&safe=false";
xlog("Output: $(var(tmp){rest.escape})\n");

# Encode call ID before transmission:
$var(rc) = rest_get("https://call-info.org/?id=$(ci{rest.escape})", $var(body_pv));
...
                
```


#### {rest.unescape}


The result of this transformation is to decode percent encoded string values.


There are no parameters for this transformation.


```opensips title="rest.unescape usage"
...
# This example would produce log entry: "Output: 1+1=2!"
$var(tmp) = "1%2B1%3D2%21";
xlog("Output: $(var(tmp){rest.unescape})\n");

# This example would produce log entry: "OpenSIPs, tastes better with every SIP!"
$var(tmp) = "OpenSIPs%2C%20tastes%20better%20with%20every%20SIP%21";
xlog("$(var(tmp){rest.unescape})\n");
...
                
```
<!-- CONTRIBUTORS -->

### License

All documentation files (i.e. .md extension) are licensed under the Creative Common License 4.0
