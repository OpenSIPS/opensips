---
title: "TCP Takeover Module"
description: "This module keeps the TCP, TLS, WS and WSS connections of the clients alive when a floating IP moves to another OpenSIPS node, no matter if the switch was planned or the node crashed."
---

## Admin Guide


### Overview


In an active/backup setup with a floating IP, the registrations and the
dialogs can be replicated by the *usrloc* and *dialog* modules, but the
connections of the clients live in the kernel of the active node. When the
floating IP is moved, the new node does not know them. So, without this module, each
switch means:


- **All the connections are lost**, for TCP, TLS, WS and WSS, no matter if the node
  crashed or the switch was planned.
- **The clients cannot be called.** The new node still has their registrations, but a
  client behind NAT can only be reached over the connection it has opened, and that one
  is gone. This lasts until the client notices it, which may take minutes if it is quiet.
- **The ongoing calls lose their signalling.** Until the client has connected again, it
  does not find out e.g. that the other side has hung up.
- **There is a re-register storm.** Each client which notices it opens a new connection and
  registers again, with a complete handshake for TLS and WSS. With thousands of clients,
  this storm hits the new node right when it has just become active, on top
  of its normal traffic.


In our tests with 10000 clients behind NAT and a server losing its power, all the 10000
connections were lost without this module, and none of the clients could be called. With
it, 0 to 4 of them had to connect again, and all the others could be called right away,
over the connections they already had.


With this module, the active node continuously sends the state of its
connections (TCP sequence numbers, TLS session, partially received messages)
to the backup node, over the *clusterer* module. When the backup node becomes
active, it rebuilds the connections in its own kernel, using the TCP_REPAIR
option of Linux. The clients do not notice anything: they do not reconnect,
and there is no new TLS handshake.


The module only takes care of the connections. The registrations and the
dialogs must be replicated by *usrloc* and *dialog*.


### How a switch works


The module follows a sharing tag of the *clusterer* module: the node where
the tag is active owns the connections.


- *planned switch* - when the tag becomes active on the backup node, the old
  node stops its connections, sends their exact state and lets them go without
  telling the clients. Nothing is lost. The floating IP may be moved before or
  after the tag.
- *crash* - the old node does not answer, so after
  [handover_timeout](#handover_timeout) the connections are rebuilt from
  the last replicated state.


While a node is not the active one, its protected listeners ignore all the
packets, so moving the floating IP too early does not reset any connection.


To make the switch as short as possible, whatever does not have to be done right
then is done before or after it. The backup node allocates in advance the shared
memory for the connections it may have to take over, so it uses about as much
shared memory for each of them as an active node does. The TLS sessions are only
decoded when their connection is used for the first time after the switch. Until
then, the TLS details of that connection are missing from the MI output.


### Known limitations


#### Connections which are not protected


- The ones opened by OpenSIPS, e.g. to trunks, to other proxies or to clients
  it has to connect to. They are lost during a switch, and the new active node
  opens another connection when it has something to send. Until then, a peer
  which only uses the connection opened by OpenSIPS (e.g. a provider we
  register to, using *uac_registrant*) cannot reach it.
- TLS and WSS connections handled by *tls_openssl* or by kernel TLS. Only
  *tls_wolfssl* is supported; OpenSIPS does not start if a TLS or WSS socket is
  protected and another library is used.
- TLS 1.0 and 1.1 connections. They are closed at each switch.
- Connections on which nothing was received yet, or which did not finish the
  TLS or WebSocket handshake.
- TLS connections which changed their keys (a TLS 1.3 KeyUpdate). They keep
  working, but they are reset at the next switch. A client asking for new keys
  after its connection was taken over is disconnected, as the secrets needed for
  generating them are not replicated.
- The listeners using the PROXY protocol, and the ones of any other protocol
  than TCP, TLS, WS and WSS (e.g. MSRP or SMPP), are refused at startup.


#### What may be lost during a switch


- The ongoing transactions, as they are not replicated: calls which are still
  ringing and requests waiting for a reply. This includes the planned switches.
- In a crash, what a client sent in the last moments may have been
  acknowledged by the dead node, but not replicated yet. This data cannot be
  recovered. Such a connection is reset a few seconds after the client sends
  something else, so that it connects again. This is only checked during the first
  two minutes after a switch: a client which is quiet for longer finds out only
  from its own timeouts, which may take many minutes.
- In a crash, the backup node may not know yet about what was just sent to a
  client, unless [write_confirm](#write_confirm-integer) is set. Such a
  connection is reset in the same way. But if the new node is the first one to send
  something, a TCP or WS client may receive the end of a message without its
  beginning, and a quiet client may not be reachable until it connects again. Both
  are rare. TLS and WSS clients notice the broken message and disconnect.
  More connections are affected if the active node does not have enough CPU, as
  the *TCP takeover* process then sends the changes later.
- In a crash, a packet which was sent by the dead node, but lost on its way to
  the client, is not sent again, as nobody else has it. The client cannot read
  anything after it, so it finds out only from its own keepalives or timeouts.
- In a planned switch, the connections which are still busy after 200 ms, usually
  because the client stopped reading while many messages were waiting for it,
  are reset, so that the client connects again.
- If OpenSIPS hangs instead of dying, everybody who sends something meanwhile has to
  connect again, as the kernel still acknowledges the data. The health check should
  also notice an OpenSIPS which does not answer.
- The client certificate is not available anymore after a takeover, only
  whether it was verified.
- The media relayed through the old node. This module only deals with the
  signalling.


#### Unsupported setups


- Restarting or stopping OpenSIPS on the active node. Switch to the other node
  first, restart, then switch back. If it is simply stopped, the other node can
  still take over the connections, but the busiest ones may be lost, as the
  processes of OpenSIPS do not end all at once.
- Starting a node with the sharing tag set to *active* while the other one is
  running. Both should start as *backup*, and the failover script should choose
  the active one.
- A crash while the other node is down or it is just starting, as there is no
  other copy of the connections.
- Nodes running different OpenSIPS builds or on different architectures. This
  also has to be considered when upgrading the nodes one by one.
- Active/active: there is one sharing tag per OpenSIPS instance, so only one
  node owns all the protected connections at a given time.
- More than two nodes per floating IP, and both nodes being active at the same
  time (split brain), were not tested.


### Security


The TLS keys of the live connections are sent to the backup node. Use
*proto_bins* or a private network between the nodes.


The TCP main process keeps the CAP_NET_ADMIN capability, which is needed for
rebuilding connections, after OpenSIPS switches to an unprivileged user. All the
other processes drop it.


Without [confirmations](#write_confirm-integer), which are off by default, or
after they time out, the new active node may not know about the last thing the
old one has sent before a crash. If it then sends something else on that TLS
connection, two different messages are encrypted with the same key and record
number, which weakens the encryption of these two messages for somebody who
captured both.


### Dependencies


#### OpenSIPS Modules


The following modules must be loaded before this module:


- *clusterer*.
- the protocol modules of the protected sockets.
- *tls_mgm* and *tls_wolfssl*, for TLS and WSS.


#### External Libraries or Applications


- Linux 4.18 or newer on both nodes; 5.4 or newer is recommended, as it also tells
  about the packets received out of order, so the connections which cannot be
  continued are found sooner. The module checks at startup whether the kernel has
  everything it needs, and OpenSIPS does not start otherwise. For building, the
  kernel headers must be from Linux 4.8 or newer.
- *wolfSSL* built with session export, which is now part of the *tls_wolfssl*
  Makefile. If the library was already built, run `make clean` in *tls_wolfssl*
  first. With this option, a TLS server domain without a certificate is only
  noticed during the handshake, and not before it.


### System setup


Both nodes must listen on the floating IP, even while they do not have it:


```c
sysctl -w net.ipv4.ip_nonlocal_bind=1
sysctl -w net.ipv6.ip_nonlocal_bind=1   # for an IPv6 floating IP
```


If the OpenSIPS process dies while its server is still running, the kernel
closes the connections and tells it to the clients. These packets have to be
dropped, on both nodes, using the value of the [mark](#mark) parameter.


Then, as long as the floating IP is still there, the kernel resets each
connection on which a client sends something, as it does not know it anymore.
These resets have no mark, so the second rule drops them based on the floating
IP and the protected ports. While OpenSIPS is running, its listeners and
whatever it closes on purpose use the next mark (0x5451 here), so the clients
still find out about the connections which are really gone.


```c
table inet tcp_takeover {
    chain out {
        type filter hook output priority 0;
        meta mark 0x5450 tcp flags & (fin|rst) != 0 drop
        ip saddr 192.0.2.100 tcp sport { 5060, 5061, 8080, 8443 } meta mark 0 tcp flags & rst != 0 drop
        # for an IPv6 floating IP: the same line with "ip6 saddr"
    }
}
```


The failover script (e.g. the notify script of keepalived) of the node
becoming active has to activate the sharing tag:


```c
opensips-cli -x mi clusterer:shtag_set_active vip/1
```


After a crash, the new active node waits for the old one until
[handover_timeout](#handover_timeout) expires, as it cannot know that it is dead.
The script can find this out, by connecting to the clusterer port of the other
node (192.0.2.12:5555 here): even a busy OpenSIPS still accepts connections, while
a dead one does not.


```bash
#!/bin/bash
# the other node is dead, so do not wait for it
timeout 0.1 bash -c "</dev/tcp/192.0.2.12/5555" ||
    opensips-cli -x mi tcp_takeover:peer_down
opensips-cli -x mi clusterer:shtag_set_active vip/1
```


In our tests with keepalived, sending its advertisements every 0.1 seconds, this made
the whole failover shorter by 0.3 to 0.4 seconds: 0.2 instead of 0.7 seconds if
OpenSIPS was killed, and 0.7 instead of 1 second if the server lost its power. Use a
longer time than 0.1 seconds if the nodes need more than that to reach each other. An
OpenSIPS which hangs still accepts connections, so then the timeout is waited for.


### Example


Node A (192.0.2.11) and node B (192.0.2.12) share the floating IP 192.0.2.100. These
are only the parts related to the takeover.


*opensips.cfg* on node A. On node B, swap the node ids and the addresses of the two
nodes; everything else is the same:


```opensips title="Protect all the connections of the clients"
socket=bin:192.0.2.11:5555
socket=tcp:192.0.2.100:5060
socket=tls:192.0.2.100:5061
socket=ws:192.0.2.100:8080
socket=wss:192.0.2.100:8443

loadmodule "proto_tcp.so"
loadmodule "proto_bin.so"
loadmodule "tls_wolfssl.so"
loadmodule "tls_mgm.so"
loadmodule "proto_tls.so"
loadmodule "proto_ws.so"
loadmodule "proto_wss.so"

# the two nodes; both start as backup, the failover script activates one of them
loadmodule "clusterer.so"
modparam("clusterer", "db_mode", 0)
modparam("clusterer", "my_node_id", 1)
modparam("clusterer", "my_node_info", "cluster_id=1, url=bin:192.0.2.11:5555")
modparam("clusterer", "neighbor_node_info", "cluster_id=1, node_id=2, url=bin:192.0.2.12:5555")
modparam("clusterer", "sharing_tag", "vip/1=backup")

# the registrations; only the active node pings the clients
loadmodule "usrloc.so"
modparam("usrloc", "working_mode_preset", "full-sharing-cluster")
modparam("usrloc", "location_cluster", 1)
modparam("usrloc", "pinging_mode", "ownership")
loadmodule "registrar.so"
modparam("registrar", "tcp_persistent_flag", "TCP_PERSIST")

# the calls
loadmodule "dialog.so"
modparam("dialog", "dialog_replication_cluster", 1)

# the connections
loadmodule "tcp_takeover.so"
modparam("tcp_takeover", "cluster_id", 1)
modparam("tcp_takeover", "sharing_tag", "vip")
modparam("tcp_takeover", "socket", "tcp:192.0.2.100:5060")
modparam("tcp_takeover", "socket", "tls:192.0.2.100:5061")
modparam("tcp_takeover", "socket", "ws:192.0.2.100:8080")
modparam("tcp_takeover", "socket", "wss:192.0.2.100:8443")
modparam("tcp_takeover", "mark", 0x5450)

route {
	...
	if (is_method("REGISTER")) {
		# keep the connection as long as the registration
		setflag("TCP_PERSIST");
		save("location", , , "vip");
		exit;
	}
	if (is_method("INVITE") && !has_totag()) {
		create_dialog();
		set_dlg_sharing_tag("vip");
		record_route();
	}
	...
}
```


*keepalived.conf* on node A. On node B, use a lower priority and swap the two
addresses. The script is the one from [System setup](#system-setup), with the address of
the other node:


```c
global_defs {
    script_user root
    enable_script_security
    vrrp_version 3
}
vrrp_script opensips {
    script "/usr/bin/pgrep -x opensips"
    interval 1
    fall 1
    rise 1
}
vrrp_instance phones {
    state BACKUP
    nopreempt
    interface eth0
    virtual_router_id 51
    priority 150
    advert_int 0.1
    unicast_src_ip 192.0.2.11
    unicast_peer {
        192.0.2.12
    }
    virtual_ipaddress {
        192.0.2.100/32 dev eth0
    }
    track_script {
        opensips
    }
    notify_master "/usr/local/bin/opensips_master.sh"
}
```


If OpenSIPS is restarted automatically after a crash (e.g. by systemd), such a periodic
check may miss it, and then no node is active anymore. Make sure that the switch is
done before the restart.


### Exported Parameters


#### cluster_id (integer)


The cluster used for replicating the connections. Mandatory.


```opensips title="Set cluster_id parameter"
...
modparam("tcp_takeover", "cluster_id", 1)
...
```


#### sharing_tag (string)


The sharing tag which is active on the node owning the floating IP.
Mandatory.


```opensips title="Set sharing_tag parameter"
...
modparam("clusterer", "sharing_tag", "vip/1=backup")
modparam("tcp_takeover", "sharing_tag", "vip")
...
```


#### socket (string)


A listener on the floating IP whose connections are protected. It can be set
multiple times.


```opensips title="Set socket parameter"
...
modparam("tcp_takeover", "socket", "tls:192.0.2.100:5061")
modparam("tcp_takeover", "socket", "wss:192.0.2.100:8443")
...
```


#### write_confirm (integer)


Whether to wait for the backup node before writing a message to a client.


- *0* - the message is written right away and the backup node finds out about it
  afterwards, so the clients are answered as fast as without this module. If the
  active node crashes before the backup node finds out, the connection cannot be
  continued: it is reset, and the client has to connect again.
- *1* - the message is first sent to the backup node, and it is written to the
  client only after the backup node confirmed that it has it. After a crash, the
  backup node can send it again. This adds one round trip between the nodes to
  each write, and at least doubles the CPU time a write takes. Messages
  larger than 24 KB are written without waiting.


The planned switches do not lose anything in any of the two modes, as the exact
state of the connections is handed over.


In our tests, with 10000 clients sending 2000 requests per second, 0 to 4 of them
had to connect again after a crash with *write_confirm* set to 0, and none with
*write_confirm* set to 1, if the floating IP was moved right away. If only
OpenSIPS died and the floating IP was left on that node for one more second, there
were about 90, respectively 60 to 70 of them. This is for clients which are quiet most
of the time; a connection carrying hundreds of messages per second, e.g. from another
proxy, is much more likely to be lost with *write_confirm* set to 0.


Set it to 1 if losing a few connections in a crash is worse than slower writes,
or because of the [security](#security) implications.


*Default value is 0.*


```opensips title="Set write_confirm parameter"
...
modparam("tcp_takeover", "write_confirm", 1)
...
```


#### write_confirm_timeout (integer)


How long to wait for the confirmation, in milliseconds, before writing anyway. It
is only used if [write_confirm](#write_confirm-integer) is set to 1.
After a timeout, the confirmations are not waited for during one second.


*Default value is 50.*


```opensips title="Set write_confirm_timeout parameter"
...
modparam("tcp_takeover", "write_confirm_timeout", 20)
...
```


#### handover_timeout (integer)


How long the new active node waits for a sign from the old one, in
milliseconds. If there is none, the old node is considered dead and the
connections are rebuilt from the last replicated state, so after a crash this
is an important part of the takeover time. Once the old node starts to hand
over the connections, the new one waits for all of them, no matter how small
this value is, unless nothing arrives for 500 ms or it takes more than 2 seconds.
After that, the rest of the connections are rebuilt as if the old node had
crashed.


A planned switch does not depend on this value, as the old node usually answers in a
few milliseconds. But if all its TCP workers are busy for longer than this, e.g.
with a slow database query or with many waiting messages, it looks dead: the
connections are still taken over, but the ones in use at that moment are reset and
have to connect again. Raise it if you have to switch away from busy nodes; more
than 2000 has no effect.


Lower it (e.g. to 100) if the takeover after a crash has to be as fast as possible.
If the switch is done by something which knows that the old node is dead,
[tcp_takeover:peer_down](#tcp_takeoverpeer_down) avoids this wait.


*Default value is 500.*


```opensips title="Set handover_timeout parameter"
...
modparam("tcp_takeover", "handover_timeout", 1000)
...
```


#### mark (integer)


The firewall mark of the protected connections (the next value is also used), see
[System setup](#system-setup). With 0, no mark is set, and the connections do
not survive if only the OpenSIPS process dies.


*Default value is 0.*


```opensips title="Set mark parameter"
...
modparam("tcp_takeover", "mark", 0x5450)
...
```


### Exported MI Functions


#### tcp_takeover:status


Shows the state of this node (*active* or *backup*) and its counters:


- *own_connections* - protected connections handled by this node.
- *standby_connections* - connections of the other node, ready to be taken over.
- *taken_over*, *failed* - connections rebuilt, or which could not be rebuilt.
- *handed_over* - connections given to the other node.
- *stalled* - connections reset after a takeover, because of missing data. This
  is checked during the first two minutes.
- *unconfirmed_writes* - writes done without a confirmation, after a timeout.
- *last_takeover_connections*, *last_takeover_ms* - size and duration of the
  last takeover.


#### tcp_takeover:list


Lists the known connections. Only the ones which are *safe* can be taken over.


#### tcp_takeover:peer_down


Tells the new active node that the other one is dead for sure (e.g. it was just
powered off), so there is no reason to wait for it. It has to be run right
before (or after) activating the sharing tag and it is valid for 10 seconds.


Do not use it for planned switches: just activate the sharing tag on the new node, and
the old one hands over its connections. OpenSIPS has to keep running on the old node
until this is over.


```bash
opensips-cli -x mi tcp_takeover:peer_down
opensips-cli -x mi clusterer:shtag_set_active vip/1
```


### Clients behind NAT


A NAT router only sees the same connection going on, so nothing has to be done
for the takeover itself. As usual, the public address of the clients has to be
stored when they register, and the quiet connections have to be kept open by
pinging them. Only the active node can ping them, so let it ping all of them,
instead of sharing this job with the other node:


```opensips
modparam("nathelper|registrar", "received_avp", "$avp(rcv)")
modparam("nathelper", "natping_interval", 30)
modparam("nathelper", "natping_tcp", 1)
modparam("nathelper", "cluster_id", 1)
modparam("nathelper", "cluster_sharing_tag", "vip")
modparam("usrloc", "pinging_mode", "ownership")
...
	fix_nated_register();
	save("location", , , "vip");
```


### Tuning


After any interruption, a client sends at once everything it could not send
before, and all the replies are written at once too. A connection with more
than 32 pending writes is closed, so for clients with a lot of traffic, like
trunks, raise this limit:


```opensips
modparam("proto_tcp", "tcp_async_max_postponed_chunks", 1024)
modparam("proto_tls", "tls_async_max_postponed_chunks", 1024)
modparam("proto_ws", "ws_async_max_postponed_chunks", 1024)
modparam("proto_wss", "wss_async_max_postponed_chunks", 1024)
```


Everything replicated between the nodes shares one connection. It is closed if
too many packets are waiting to be written, e.g. when thousands of clients
register in the same second, so with many clients raise this limit too:


```opensips
modparam("proto_bin", "bin_async_max_postponed_chunks", 16384)
```
