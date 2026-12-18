---
title: "B2B_LOGIC"
description: "This module represents the logic engine of B2BUA, responsible of actually implementing the B2BUA services using the functions offered by the low level."
---

## Admin Guide


### Overview


The B2BUA implementation in OpenSIPS is separated in two layers:


- a lower one (implemented in the b2b_entities module) - the basic functions
of a UAS and UAC
- an upper one (implemented in b2b_logic module) - which represents the logic
engine of B2BUA, responsible of actually implementing the B2BUA services
using the functions offered by the low level.


This module is a B2BUA upper level implementation that can be used along with the
b2b_entities module in order to provide various B2BUA services (eg. PBX features).
The actual logic of the B2BUA scenarios can be implemented in dedicated script routes.


A B2B session can be triggered in two ways:


- from the script - at the receipt of an initial INVITE message
- with an extern command (MI) command - the server will connect two
end points in a session(Third Party Call Control).


High Availability for B2B sessions can be achieved by enabling the clustering support
offered by the the lower *b2b_entities* module (by setting the
[cluster_id](../b2b_entities/README.md#cluster_id-int) modparam from *b2b_entities*).


### Scenario Logic


After initializing a B2B session, the call legs will be handled by the b2b_logic
module and the first step will be to put the two initial entities in contact.
Requests and replies belonging to these dialogs will not enter the script through
the standard OpenSIPS routes but instead will be handled in b2b_logic dedicated routes
(defined through the [script_req_route](#script_req_route-str) and
[script_reply_route](#script_reply_route-str) modparams or, the custom routes given as
parameters to [b2b_init_request()](#b2b_init_requestid-flags-req_route-reply_route)).
The further steps of the scenario can be implemented in these routes, by calling
dedicated b2b_logic script functions in order to perform various actions. Normal
"proxy-like" OpenSIPS functions should not be executed in the b2b_logic routes.


Some messages will be handled automatically by the module and will not enter the
b2b_logic routes at all (BYE requests received while in the process of bridging two
entities, ACKs/BYEs/replies for disconnected entities). Also, if no dedicated b2b_logic
reply route is defined, replies will be handled internally by the module, with the
same effects as calling [b2b_handle_reply()](#b2b_handle_replyflags) from such a route if it were defined.


### Dependencies


#### OpenSIPS Modules


- *b2b_entities, a db module*


#### External Libraries or Applications


No libraries or applications required before running OpenSIPS with this module.


### Exported Parameters


#### hash_size (int)


The size of the hash table that stores the session entities.


*Default value is "9"*
(512 records).


```opensips title="Set server_hsize parameter"
...
modparam("b2b_logic", "hash_size", 10)
...
	
```


#### script_req_route (str)


The name of the script route to be called when requests belonging to
an ongoing B2B session are received.


```opensips title="Set script_req_route parameter"
...
modparam("b2b_logic", "script_req_route", "b2b_request")
...
	
```


#### script_reply_route (str)


The name of the script route to be called when replies belonging to
an ongoing B2B session are received.


```opensips title="Set script_repl_route parameter"
...
modparam("b2b_logic", "script_reply_route", "b2b_reply")
...
	
```


#### cleanup_period (int)


The time interval at which to search for an hanged b2b context.
A session is considered expired if the duration of a session exceeds its
defined lifetime. At that moment, BYE is sent in all the dialogs from that
context and the context is deleted.


*Default value is "100".*


```opensips title="Set cleanup_period parameter"
...
modparam("b2b_logic", "cleanup_period", 60)
...
	
```


#### custom_headers_regexp (str)


Regexp to search SIP header by names that should be passed
from the dialog of one side to the other side. There are a number
of headers that are passed by default. They are:


- Max-Forwards (it is decreased by 1)
- Content-Type
- Supported
- Allow
- Proxy-Require
- Session-Expires
- Min-SE
- Require
- RSeq


If you wish some other headers to be passed also you should define them
by setting this parameter.


It can be in forms like "regexp", "/regexp/" and "/regexp/flags".


Meaning of the flags is as follows:


- *i* - Case insensitive search.
- *e* - Use extended regexp.


*Default value is "NULL".*


```opensips title="Set parameter"
...
modparam("b2b_logic", "custom_headers_regexp", "/^x-/i")
...
	
```


#### custom_headers (str)


A list of SIP header names delimited by ';' that should be passed
from the dialog of one side to the other side. There are a number
of headers that are passed by default. They are:


- Max-Forwards (it is decreased by 1)
- Content-Type
- Supported
- Allow
- Proxy-Require
- Session-Expires
- Min-SE
- Require
- RSeq


If you wish some other headers to be passed also you should define them
by setting this parameter.


*Default value is "NULL".*


```opensips title="Set parameter"
...
modparam("b2b_logic", "custom_headers", "User-Agent;Date")
...
	
```


#### custom_contact_header_params (str)


A list of Contact header parameters, delimited by ';', that should
be passed from the dialog of one side to the other side.


Throughout a dialog, the value of each parameter is being
attached to the entity - this means that when an entity is being bridged,
the corresponding entity's headers params are being sent towards the new
entity.


*Default value is "" (no parameter).*


```opensips title="Set custom_contact_header_params parameter"
...
modparam("b2b_logic", "custom_contact_header_params", "audio;video")
...
	
```


#### db_url (str)


Database URL.


```opensips title="Set db_url parameter"
...
modparam("b2b_logic", "db_url", "mysql://opensips:opensipsrw@127.0.0.1/opensips")
...
	
```


#### cachedb_url (str)


URL of a NoSQL database to be used. Only Redis is supported
at the moment.


```opensips title="Set cachedb_url parameter"
...
modparam("b2b_logic", "cachedb_url", "redis://localhost:6379/")
...
		
```


#### cachedb_key_prefix (string)


Prefix to use for every key set in the NoSQL database.


*Default value is "b2bl$".*


```opensips title="Set cachedb_key_prefix parameter"
...
modparam("b2b_logic", "cachedb_key_prefix", "b2b")
...
	
```


#### update_period (int)


The time interval at which to update the info in database.


*Default value is "100".*


```opensips title="Set update_period parameter"
...
modparam("b2b_logic", "update_period", 60)
...
	
```


#### max_duration (int)


The maximum duration of a call. This value is applied as the default
lifetime for all B2B sessions. It can be overridden on a per-bridge
basis by using the *max_duration* flag of the
[b2b_bridge()](#b2b_bridgeentity1-entity2-provmedia_uri-flags) function.


*Default value is "12 * 3600 (12 hours)".*


If you set it to 0, there will be no limitation.


```opensips title="Set max_duration parameter"
...
modparam("b2b_logic", "max_duration", 7200)
...
	
```


#### contact_user (int)


If set to 1, adds user from From: header to generated Contact:


*Default value is "0".*


```opensips title="Set contact_user parameter"
...
modparam("b2b_logic", "contact_user", 1)
...
	
```


#### b2bl_from_spec_param (string)


The name of the pseudo variable for storing the new
"From" header.
The PV must be set before calling "b2b_init_request".


*Default value is "NULL" (disabled).*


```opensips title="Set b2bl_from_spec_param parameter"
...
modparam("b2b_logic", "b2bl_from_spec_param", "$var(b2bl_from)")
...
route{
	...
	# setting the From header
	$var(b2bl_from) = "\"Call ID\" <sip:user@opensips.org>";
	...
	b2b_init_request("top hiding");
	...
}
	
```


#### server_address (str)


The IP address of the machine that will be used as Contact in
the generated messages. This is compulsory only when OpenSIPS
starts a call from the middle. For scenarios triggered by received
calls, if it is not set, it is constructed dynamically from the
socket where the initiating request was received.
This socket will be used to send all the requests, replies for that
session.
This parameter support Pseudo-Variables.


```opensips title="Set server_address parameter"
...
modparam("b2b_logic", "server_address", "sip:sa@10.10.10.10:5060")
...
	
```


```opensips title="Set server_address parameter using Pseudo-Variables"
...
modparam("b2b_logic", "server_address", "sip:$socket_in(advertised_ip):$socket_in(advertised_port)")
...
	
```


#### init_callid_hdr (str)


The module offers the possibility to insert the original callid in a header
in the generated Invites. If you want this, set this parameter to the name
of the header in which to insert the original callid.


```opensips title="Set init_callid_hdr parameter"
...
modparam("b2b_logic", "init_callid_hdr", "Init-CallID")
...
	
```


#### db_mode (int)


The B2B modules have support for the 3 type of database storage


- NO DB STORAGE - set this parameter to 0
- WRITE THROUGH (synchronous write in database) - set this parameter to 1
- WRITE BACK (update in db from time to time) - set this parameter to 2


> [!NOTE]
> When the stored calls are loaded at startup, a record that cannot be
> restored (a malformed key, or no usable legs, for example because it was
> only partially written) is skipped, an error is logged, and the record is
> removed from the database or cachedb so that it is not reported again at the
> next start. A record with a valid key whose hash index does not fit the
> current *hash_size* is not malformed: it is skipped with an error that gives
> the *hash_size* it needs, and it is kept in the store, so it is restored once
> *hash_size* is raised again. Skipping a record does not prevent OpenSIPS from
> starting. Missing optional fields of a cachedb record are read as empty, as
> they are with an SQL database. Running out of shared memory during the
> restore is not a malformed record: it stops the restore and the startup
> fails. The calls that were restored can be bridged with *b2b_bridge*.


*Default value is "2" (WRITE BACK).*


```opensips title="Set db_mode parameter"
...
modparam("b2b_logic", "db_mode", 1)
...
	
```


#### db_table (str)


Name of the database table to be used


*Default value is "b2b_logic"*


```opensips title="Set db_table parameter"
...
modparam("b2b_logic", "db_table", "some_table_name")
...
	
```


#### b2bl_th_init_timeout (int)


Call setup timeout for topology hiding scenario.


*Default value is "60"*


```opensips title="Set b2bl_th_init_timeout parameter"
...
modparam("b2b_logic", "b2bl_th_init_timeout", 60)
...
	
```


#### b2bl_early_update (int)


Allow bridging of calls in early stage by issuing a "UPDATE" request


- 0 - Do not bridge dialogs in early stage
- 1 - Try to update an session in early stage by sending an UPDATE


*Default value is "0" Do not bridge dialogs in early stage*


```opensips title="Set b2bl_early_update parameter"
...
modparam("b2b_logic", "b2bl_early_update", 1)
...
	
```


#### old_entity_term_delay (int)


When the *b2b_bridge_request* is being used with the
*late_bye* flag, this parameter can delay the moment
when the BYE is being sent to the terminating entity. Thus, instead of
terminating it when the new entity is established, the BYE is delayed
with the value of this param, expressed in seconds.


*Default value is "0" - send BYE on the spot*


```opensips title="Set old_entity_term_delay parameter"
...
modparam("b2b_logic", "old_entity_term_delay", 2) # delay the BYE with 2 seconds
...
	
```


### Exported Functions


#### b2b_init_request(id, [flags], [req_route], [reply_route])


This function initializes a new B2B session based on an initial INVITE.
A new server entity and a new client entity must be created before running
this function, with [b2b_server_new()](#b2b_server_newid-adv_contact-extra_hdrs-extra_hdr_bodies) and
[b2b_client_new()](#b2b_client_newid-dest_uri-proxy-from_dname-adv_contact-extra_hdrs-extra_hdr_bodies-flags), respectively. These are the initial
entities to be connected and further scenario logic can be implemented in
the b2b_logic dedicated routes.


Parameters:


- *scenario_id (string)* - identifier for
the scenario of this B2B session. The special value *top hiding*
initializes an internal topology hiding scenario. This scenario will do
a simple pass-through of messages from one side to another, and no additional
scripting or dedicated routes are required.
- *flags (string, optional)* - CSV list of the following flags:

   - *setup-timeout=[nn]* - Call setup timeout. 0 sets timeout to max_duration value. Example: "setup-timeout=300".
   - *transparent-auth* - Transparent authentication. In this mode b2b passes your 401 or 407 authentication request to destination server.
   - *preserve-to* - Preserve To: header.
   - *pass-legs-upstream* - Reuse the downstream reply leg index when forwarding pre-establishment replies upstream.
- *req_route (string, optional)* - name of the script route
to be called when requests belonging to this B2B session are received. This
parameter will override the global [script_req_route](#script_req_route-str)
modparam for this particular B2B session.
- *reply_route (string, optional)* - name of the script route
to be called when replies belonging to this B2B session are received. This
parameter will override the global [script_reply_route](#script_reply_route-str)
modparam for this particular B2B session.


This function can be used from REQUEST_ROUTE.


> [!NOTE]
> If you have a multi interface setup and want to change the outbound interface,
it is mandatory to use the "force_send_socket()" core function before passing
control to b2b function. If you do not do it, the requests may be correctly routed,
but the SIP package may be invalid (as Contact, Via, etc).


```opensips title="b2b_init_request usage"
...
if(is_method("INVITE") && !has_totag() && prepaid_user()) {
   ...
   # create initial entities
   b2b_server_new("server1");
   b2b_client_new("client1", $var(media_uri));

   # initialize B2B session
   b2b_init_request("prepaid");
   exit;
}
...
	
```


#### b2b_server_new(id, [adv_contact], [extra_hdrs], [extra_hdr_bodies])


This function creates a new server entity (dialog where OpenSIPS acts as a UAS)
to be used for initializing a new B2B session. It should only be
used for initial INVITES, before calling [b2b_init_request()](#b2b_init_requestid-flags-req_route-reply_route).


Parameters:


- *id (string)* - ID used to reference this entity
in further B2B actions.
- *adv_contact (string, optional)* - Contact header to
advertise in generated messages.
- *extra_hdrs (var, optional)* - AVP variable holding a list
of extra headers (the header names) to be added for any request sent
to this entity.
- *extra_hdr_bodies (var, optional)* - AVP variable holding a
list of extra header bodies (corresponding to the headers given in the
*extra_hdrs* parameter) to be added for any request
sent to this entity.


This function can be used from REQUEST_ROUTE.


```opensips title="b2b_server_new usage"
...
if(is_method("INVITE") && !has_totag()) {
   b2b_server_new("server1", $avp(b2b_hdrs), $avp(b2b_hdr_bodies));
   ...
}
...
		
```


#### b2b_client_new(id, dest_uri, [proxy], [from_dname], [adv_contact], [extra_hdrs], [extra_hdr_bodies], [flags])


This function creates a new client entity (dialog where OpenSIPS acts as a UAC)
to be used for initializing a new B2B session or for a bridge action. The function
can be used before calling [b2b_init_request()](#b2b_init_requestid-flags-req_route-reply_route) or
[b2b_bridge()](#b2b_bridgeentity1-entity2-provmedia_uri-flags).


Parameters:


- *id (string)* - ID used to reference this entity
in further B2B actions.
- *dest_uri (string)* - URI of the new destination.
- *proxy (string, optional)* - URI of the outbound proxy
to send the INVITE to.
- *from_dname (string, optional)* - Display name to
use in the From header.
- *adv_contact (string, optional)* - Contact header to
advertise in generated messages.
- *extra_hdrs (var, optional)* - AVP variable holding a list
of extra headers (the header names) to be added for any request sent
to this entity.
- *extra_hdr_bodies (var, optional)* - AVP variable holding a
list of extra header bodies (corresponding to the headers given in the
*extra_hdrs* parameter) to be added for any request
sent to this entity.
- *flags (string, optional)* - CSV list of per-entity
flags. Supported values are:

  - *pass-legs-upstream* - Pass the downstream leg index upstream for this client entity only.


This function can be used from REQUEST_ROUTE and the b2b_logic request routes.


```opensips title="b2b_client_new usage"
...
b2b_client_new("client1", "sip:alice@opensips.org");
...
		
```


#### b2b_bridge(entity1, entity2, [provmedia_uri], [flags])


This function bridges two entities, in the context of an existing B2B session
(the initial entities are already connected). At least one of the two entities
has to be a new client entity.

When a *provmedia_uri* is used together with the *provmedia-extra-headers* flag,
the extra headers configured for the new client entity through
[b2b_client_new()](#b2b_client_newid-dest_uri-proxy-from_dname-adv_contact-extra_hdrs-extra_hdr_bodies-flags) are also added to the INVITE sent to the
provisional media server.


Parameters:


- *entity1 (string)* - ID of the first entity to bridge;
the special values: *peer* and *this*
can also be used to refer to existing entities.
- *entity2 (string)* - ID of the second entity to bridge;
the special values: *peer* and *this*
can also be used to refer to existing entities.
- *provmedia_uri (string, optional)* - URI of the provisional
media server to be connected with the caller while the callee answers.
- *flags (string, optional)* - CSV list of the following flags:

   - *max_duration=[nn]* - Maximum duration of the B2B
   session. If the lifetime expires, the B2BUA will send BYE messages to both
   ends and delete the record. This per-bridge value takes precedence over the
   global [max_duration](#max_duration-int) module parameter.
   Example: "max_duration=300".
   - *notify* - Enable rfc3515 NOTIFY to inform the agent
   sending the REFER of the status of the reference.
   - *rollback-failed* - Rollback call to state before
   bridging in case of transfer failed, don't hangup the call
   (default behaviour).
   - *hold* - Put the old entity on hold before bridging
   it to the new entity.
   - *no-late-sdp* - Do not attempt late SDP negotiation
   with the new entity. Start the bridging by first contacting the new entity
   using the initial SDP received from the old entity. After the new entity
   answers, send a reINVITE without body to the old entity. Use the current
   SDP received in this new answer from the old entity to trigger a
   renegotiation with the new entity.
   - *propagate-avps* - When bridging a call, use this flag
   to copy the AVPs from the initial tuple to the new one. This may be
   helpful when doing in-dialog authentication that requires the stored
   AVPs for username and password, but can also be useful to store other
   information across the bridge.
   - *provmedia-extra-headers* - Add the extra headers configured for the new
   client entity to the INVITE sent to the provisional media server.


This function can be used from the b2b_logic request routes.


```opensips title="b2b_bridge usage"
...
route[b2b_logic_request] {
   ...
   b2b_client_new("client2", $hdr(Refer-To));

   b2b_bridge("peer", "client2");
}
...
		
```


#### b2b_bridge_retry(new_entity)


This function can be used to retry a failed bridging action by contacting
a new destination. A new client entity must be created before running this
function with [b2b_client_new()](#b2b_client_newid-dest_uri-proxy-from_dname-adv_contact-extra_hdrs-extra_hdr_bodies-flags).


Parameters:


- *entity1 (string)* - ID of the new entity to bridge.


This function can be used from the b2b_logic reply route.


```opensips title="b2b_bridge usage"
...
route[b2b_logic_reply] {
   ...
   if ($b2b_logic.entity(id) == "client1" && $rm == "INVITE" && $rs >= 300) {
      b2b_client_new("client_retry", "sip:alice@opensips.org");

      b2b_bridge_retry("client_retry");
   } else {
      b2b_handle_reply();
   }
   ...
}
...
		
```


#### b2b_pass_request()


This function passes a request belonging to an existing B2B session
to the peer entity. The function should be called for all requests unless
a different action is required to implement the scenario logic (eg. a
bridge action).


This function can be used from the b2b_logic request routes.


```opensips title="b2b_pass_request usage"
...
route[b2b_logic_request] {
   if ($rm != "BYE") {
      b2b_pass_request();
      exit;
   } else {
      # delete the current entity and bridge the peer to a new one
   }
...
		
```


#### b2b_handle_reply([flags])


This function processes the received reply by taking the appropriate actions
for the current state of the ongoing B2B session (pass reply to peer,
send INVITE or ACK to comeplete an ongoing bridge action etc.).
The function should be called for all replies, if a b2b_logic reply
route is defined.


This function can be used from the b2b_logic reply routes.


Parameters:


- *flags (string, optional)* - a list of comma
separated flags that changes the behavior of the reply processing.
Supported values are:
	* *pass-3xx-contact* - When a redirect reply (3xx) message is received, pass the contact to the other peer just as it is, without modifying it.


```opensips title="b2b_handle_reply usage"
...
route[b2b_logic_reply] {
    xlog("B2B REPLY: [$rs $rm] from entity: $b2b_logic.entity(id)\n");
    b2b_handle_reply();
}
...
		
```


#### b2b_send_reply(code, reason[, headers[, body]])


This function sends a reply to the entity that sent the current
request.


Parameters:


- *code (int)* - reply code
- *reason (string)* - reply reason string
- *headers (string, optional)* - additional headers
- *body (string, optional)* - message body


This function can be used from the b2b_logic request routes.


```opensips title="b2b_send_reply usage"
...
route[b2b_logic_request] {
   if ($rm == "REFER") {
      b2b_send_reply(202, "Accepted");
      ...
   }
}
...
		
```


#### b2b_delete_entity()


This function deletes the entity that sent the current request.


This function can be used from the b2b_logic request routes.


```opensips title="b2b_delete_entity usage"
...
route[b2b_logic_request] {
   if ($rm == "BYE") {
      b2b_send_reply(200, "OK");
      b2b_delete_entity();
      ...
   }
}
...
		
```


#### b2b_end_dlg_leg()


This function sends a BYE request to the entity that sent
the current request. It is not required to also call
[b2b_delete_entity()](#b2b_delete_entity) in order to delete
the current entity.


This function can be used from the b2b_logic request or reply routes.


```opensips title="b2b_end_dlg_leg usage"
...
route[b2b_logic_request] {
   if ($rm == "REFER") {
      b2b_send_reply(202, "Accepted");
      b2b_end_dlg_leg();
   }
}
...
		
```


#### b2b_bridge_request(b2bl_key,entity_no, [adv_contact], [flags])


This function will bridge an initial INVITE with one of the
particapnts from an existing b2b session.


Parameters:


- *b2bl_key (string)* - a string that
contains the b2b_logic key. The key can also be in the form
of *callid;from-tag;to-tag*.
- *entity_no (int)* - an integer that
holds the entity of the entity/participant to bridge.
- *adv_contact (string, optional)* - Contact header to
advertise in generated messages.
- *flags (string, optional)* - Flags that can modify the
behavior of the function. Available flags are:
   * *late_bye* - instead of terminating the replaced entity
      on the stop, leave it pending until the new entity fully establishes.


```opensips title="b2b_bridge_request usage"
...
if ($rU == "pickup") {
    # get the b2b logic key of the parked call for this user
    cache_fetch("local", "$fU", $var(b2bl_key));
    cache_remove("local", "$fU");

    if ($var(b2bl_key) != NULL)
        b2b_bridge_request($var(b2bl_key), 0);
    else
        send_reply(481, "Call/Transaction Does Not Exist");

    exit;
}
...
		
```


#### b2b_trigger_scenario(scenario, [params], peer1, [extra_headers_peer1], [extra_headers_contents_peer1], peer2 [extra_headers_peer2], [extra_headers_contents_peer2])


This function triggers a certain scenario from routing script, e.g.
out-of-dialog REFERs.


Parameters:


- *scenario (string)* - Name of the scenario to be triggered.
- *params (string, optional)* - Parameters to be used in this scenario (optionally as CSV)

  - *n* - Enable rfc3515 NOTIFY to inform the agent sending the
REFER of the status of the reference.
  - *session key (string, optional)* - Internal session key, if the NOTIFY should be sent
in a different session on this B2B-UA (e.g. useful for receiving out-of-dialog REFERs)
  - *party of remote session (int, optional)* - If the NOTIFY should be sent to a different session, which
side should receive the NOTIFY of the session (0 = A-Party of the session, 1 = B-Party of the session)
- *peer1 (string)* - Parameters to define the A-Party of the triggered scenario

  - *entity_name (string)* - Name of the entity
  - *RURI (string)* - R-URI of the entity to contact
  - *Proxy (string, optional)* - Outbound Proxy to be used for this entity
  - *Display-Name (string, optional)* - Display Name to be used for this entity
- *extra_headers_peer1 (var, optional)* - AVP variable holding a list
of extra headers (the header names) to be added for any request sent for the first entity.
- *extra_headers_contents_peer1 (var, optional)* - AVP variable holding a
list of extra header bodies (corresponding to the headers given in the
*extra_headers_peer1* parameter) to be added for any request
sent for the first entity.
- *peer2 (string)* - Parameters to define the B-Party of the
triggered scenario. The format is identical to the definition of *peer1*.
- *extra_headers_peer2 (var, optional)* - AVP variable holding a list
of extra headers (the header names) to be added for any request sent for the second entity.
- *extra_headers_contents_peer2 (var, optional)* - AVP variable holding a
list of extra header bodies (corresponding to the headers given in the
*extra_headers_peer2* parameter) to be added for any request
sent for the second entity.


This function can be used from REQUEST_ROUTE.


```opensips title="b2b_trigger_scenario usage"
...
if(is_method("REFER") && !has_totag()) {
   $avp(header) = "Replaces";
   $avp(header_content) = "call-id=xyz";
   b2b_trigger_scenario("refer", "n", "conf,sip:conference@10.0.0.1", $avp(header), $avp(header_content), "callee,sip:user@10.0.0.1,sip:10.0.0.1");
   ...
}
...
		
```


### Exported MI Functions


#### b2b_logic:trigger_scenario


Replaces obsolete MI command: *b2b_trigger_scenario*.


This command initializes a new B2B session where OpenSIPS will start
a call from the middle. The initial entities to be connected are
specified through the command's parameters and further scenario logic
can be implemented in the b2b_logic dedicated routes.


Name: *b2b_logic:trigger_scenario*


Parameters:


- *scenario_id* : ID for the scenario of this B2B session.
- *entity1* - first entity to be connected; specified
in the following format: *id,dest_uri[,from_dname]* where:

  - *id* - ID used to reference this entity
in further B2B actions
  - *dest_uri* - URI of the new destination
  - *from_dname (optional)* - Display name to
use in the From header.
- *entity2* - second entity to be connected;
specified in the same format as *entity1*
- *context (array, optional)* - array of B2B
context values, in the format: *key=value*


MI FIFO Command Format:


```bash
	opensips-cli -x mi b2b_logic:trigger_scenario marketing client1,sip:bob@opensips.org client2,sip:322@opensips.org:5070 agent_uri=sip:alice@opensips.org
		
```


#### b2b_logic:bridge


Replaces obsolete MI command: *b2b_bridge*.


This command can be used by an external application to tell B2BUA to bridge a
call party from an on going dialog to another destination. By default the caller
is bridged to the new uri and BYE is set to the callee. You can instead bridge
the callee if you send 1 as the third parameter.


Name: *b2b_logic:bridge*


Parameters:


- *dialog_id* : the *b2b_logic key*, or the
*callid;from-tag;to-tag* of the ongoing dialog.
- *new_uri* - the uri of the new destination
- *flag* (optional) - used to specify that the callee must be bridged to the new destination. If not present the caller will be bridged. Possible values are
'0' or '1'.
b2b_logic key
callid;from-tag;to-tag
- *prov_media_uri* (optional) - the uri of a media server able to play 
provisional media starting from the beginning of the bridging scenario
to the end of it. It is optional. If not present, no other entity will be
involved in the bridging scenario


MI FIFO Command Format:


```bash
	opensips-cli -x mi b2b_logic:bridge 1020.30 sip:alice@opensips.org
	
```


opensips-cli Command Format:


```bash
	opensips-cli -x mi b2b_logic:bridge 1020.30 sip:alice@opensips.org
	
```


#### b2b_logic:list


Replaces obsolete MI command: *b2b_list*.


This command can be used to list the internals of b2b_logic entities.


Name: *b2b_logic:list*


Parameters: *none*


MI FIFO Command Format:


```bash
	opensips-cli -x mi b2b_logic:list
	
```


#### b2b_logic:terminate_call


Replaces obsolete MI command: *b2b_terminate_call*.


Terminates an ongoing B2B session.


Name: *b2b_logic:terminate_call*


Parameters:


- *key* : the *b2b_logic key*
or the *callid;from-tag;to-tag* of
one of call legs of the ongoing session.


MI FIFO Command Format:


```bash
	opensips-cli -x mi b2b_logic:terminate_call 159.0
	
```


### Exported Pseudo-Variables


#### $b2b_logic.key


This is a read-only variable that returns the b2b_logic key of the
ongoing B2B session.


The variable can be used in request route, local_route and the dedicated
routes defined through the *b2b_entities* and
*b2b_logic* modules.


```opensips title="$b2b_logic.key usage"
...
local_route {
   ...
   if ($b2b_logic.key) {
      xlog("request belongs to B2B session: $b2b_logic.key\n");
      ...
   }
   ...
}
...
	
```


#### $b2b_logic.entity(field)[idx]


This is a read-only variable that returns information about the
entities(dialogs) involved in the ongoing B2B session.


The available entity information is:


- the Call-ID of the dialog, accessible by using the
*callid* subname;
- the entity key, accessible by using the
*key* subname or no subname at all.
- the entity ID, accessible by using the
*id* subname.
- the From-Tag of the dialog, accessible by using the
*fromtag* subname.
- the To-Tag of the dialog, accessible by using the
*totag* subname.


The index is used to select which entity from the B2B session to refer
to. The only possible values are *0* or *1* and correspond to the positions of the entities
in the scenario. Initially, this depends on the order in which the entities
are created. In the case of the internal topology hiding scenario,
*0* is the caller and *1* is the callee.
When a further bridge action happens, the bridged entity is always placed on the
*0* index and the new entity on *1*.


If no index is provided, the variable will refer to the entity(dialog)
which the current SIP message belongs to.


The variable can be used in request route, local_route and the dedicated
routes defined through the *b2b_entities* and
*b2b_logic* modules.


```opensips title="$b2b_logic.entity usage"
...
modparam("b2b_entities", "script_request_route", "b2b_request")
...
route[b2b_request] {
   ...
   xlog("received request for entity: $b2b_logic.entity\n");
   ...
   if ($rm == "BYE" && $b2b_logic.entity == $(b2b_logic.entity[1]))
      xlog("Disconnecting callee\n")
   ...
}
...
	
```


#### $b2b_logic.ctx(key)


This is a read-write variable that provides access to a custom
Key-Value storage(of string values) in the context of the ongoing
B2B session.


The variable can be used in request route, local_route and the dedicated
routes defined through the *b2b_entities* and
*b2b_logic* modules. In the main request route
the variable can be used for storing a new context value even before
instantiating the scenario with *b2b_init_request()*.


Setting the variable to *NULL* will delete the value
at the given key.


```opensips title="$b2b_logic.ctx usage"
...
modparam("b2b_entities", "script_reply_route", "b2b_reply")
...
route {
   ...
   b2b_init_request("prepaid", "sip:alice@127.0.0.1");

   $b2b_logic.ctx(my_extra_info) = "my_value";
   ...
}
...
route[b2b_reply] {
   ...
   xlog("my info: $b2b_logic.ctx(my_extra_info)\n");
   ...
}
...
	
```


#### $b2b_logic.scenario(key)


This is a read-only variable that returns the scenario ID of the ongoing
B2B session


The variable can be used in request route, local_route and the dedicated
routes defined through the *b2b_entities* and
*b2b_logic* modules.


```opensips title="$b2b_logic.scenario usage"
...
route[b2b_logic_request] {
   if ($b2b_logic.scenario == "prepaid") {
      route(prepaid);
   } else {
      route(marketing);
   }
}
...
	
```


#### $b2b_logic.peer(b2b_key)


This is a read-only variable that returns the peer discussing with
the associated b2b_key, provided in the
*callid;from-tag;to-tag* format.


```opensips title="$b2b_logic.peer usage"
...
	$var(b2b_key) = $ci + ';' + $ft + ';' + $tt;
	xlog("$var(b2b_key) is talking to $b2b_logic.peer($var(b2b_key))\n");
...
	
```


## Developer Guide


The module provides an API that can be used from other OpenSIPS
modules. The API offers the functions for instantiating b2b
scenarios from other modules (this comes as an addition to the
other two means of instantiating b2b scenarios - from script
and with an MI command). Also the instantiations can be
dynamically controlled, by commanding the bridging of an entity
involved in a call to another entity or the termination of the
call or even bridging two existing calls.


### b2b_logic_bind(b2bl_api_t* api)


This function binds the b2b_entities modules and fills the
structure the exported functions that will be described in
detail.


```c title="b2bl_api_t structure"
...
typedef struct b2bl_api
{
	b2bl_init_f init;
	b2bl_bridge_f bridge;
	b2bl_bridge_extern_f bridge_extern;
	b2bl_bridge_2calls_t bridge_2calls;
	b2bl_terminate_call_t terminate_call;
	b2bl_set_state_f set_state;
	b2bl_bridge_msg_t bridge_msg;
}b2bl_api_t;
...
```


### init


Field type:


```opensips
...
typedef str* (*b2bl_init_f)(struct sip_msg* msg, str* name, str* args[5],
		b2bl_cback_f, void* param);
...
```


Initializing a b2b scenario. The last two parameters are the
callback function and the parameter to be called in 3
situations that will be listed below. The callback function has
the following definition:


```c
...
typedef int (*b2b_notify_t)(struct sip_msg* msg, str* id, int type, void* param);
...
```


The first argument is the callback given in the init function.


The second argument is a structure with some statistics about
the call -start time, setup time, call time.


The third argument is the current state of the scenario
instantiation.


The last argument is the event that triggered the callback.
There are 3 events when the callback is called:


- *when a BYE is received from either side- event parameter
will also show from which side the BYE is received, so it
can be B2B_BYE_E1 or B2B_BYE_E2*
- *If while bridging, a negative reply is received from the
second entity - the event is B2B_REJECT_E2.*
- *When the b2b logic entity is deleted- the event is
B2B_DESTROY*


The return code controls what will happen with the
request/reply that caused the event (except for the last event,
when the return code does not matter)


- *-1 - error*
- *0 - drop the BYE or reply*
- *1 - send the BYE or reply on the other side*
- *2 - do what the scenario tells, if no rule defined send the
BYE or reply on the other side*


### bridge


Field type:


```c
...
typedef int (*b2bl_bridge_f)(str* key, str* new_uri, str* new_from_dname,int entity_type);
...
```


This function allows bridging an entity that is in a call
handled by b2b_logic to another entity.


### bridge_extern


Field type:


```c
...
typedef str* (*b2bl_bridge_extern_f)(str* scenario_name, str* args[5],
                b2bl_cback_f cbf, void* cb_param);
...
```


This function allows initiating an extern scenario, when the
B2BUA starts a call from the middle.


### bridge_2calls


Field type:


```c
...
typedef int (*b2bl_bridge_2calls_t)(str* key1, str* key2);
...
```


With this function it is possible to bridge two existing calls.
The first entity from the two calls will be connected and BYE
will be sent to their peers.


### terminate_call


Field type:


```c
...
typedef int (*b2bl_terminate_call_t)(str* key);
...
```


Terminate a call.


### set_state


Field type:


```c
...
typedef int (*b2bl_set_state_f)(str* key, int state);
...
```


Set the scenario state.


### bridge_msg


Field type:


```c
...
typedef int (*b2bl_bridge_msg_t)(struct sip_msg* msg, str* key, int entity_no);
...
```


This function allows bridging an incoming call to an entity from an
existing call.


The first argument is the INVITE message of the current incoming call.


The second argument is the b2bl_key of an existing call.


The third argument is the entity identifier.
<!-- CONTRIBUTORS -->

### License

All documentation files (i.e. .md extension) are licensed under the Creative Common License 4.0
