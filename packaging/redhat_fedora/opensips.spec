%if 0%{?rhel} > 0 && 0%{?rhel} < 8
# copied from lm_sensors exclusive arch
%ifnarch alpha i386 i486 i586 i686 pentium3 pentium4 athlon x86_64
%global _without_snmpstats 1
%endif
%endif

%if 0%{?el5:1}
%global _without_db_perlvdb 1
%endif

%if 0%{?rhel} > 6 || 0%{?fedora} > 20
%global _with_cachedb_redis 1
%endif

%if 0%{?rhel} > 6 && 0%{?rhel} < 8
%global _with_cachedb_mongodb 1
%endif

%if 0%{?fedora} > 21
%global _with_cachedb_mongodb 1
%endif

%if 0%{?rhel} > 7 || 0%{?fedora} > 36
%global _with_python3 1
%endif

%if 0%{?fedora} > 32
%global _with_aaa_diameter 1
%endif

%if 0%{?fedora} > 32
%global _without_snmpstats 1
%endif

%if 0%{?rhel} > 7 || 0%{?fedora} > 30
%global _with_wolfssl 1
%endif

%if 0%{?rhel} > 10 || 0%{?fedora} > 43
%global _with_opentelemetry 1
%endif

%if 0%{?rhel} > 10 || 0%{?fedora} > 41
%global _with_wolfssl_stir_shaken 1
%endif

%global EXCLUDE_MODULES %{!?_with_auth_jwt:auth_jwt} %{!?_with_cachedb_cassandra:cachedb_cassandra} %{!?_with_cachedb_couchbase:cachedb_couchbase} %{!?_with_cachedb_dynamodb:cachedb_dynamodb} %{!?_with_event_sqs:event_sqs} %{!?_with_cachedb_mongodb:cachedb_mongodb} %{!?_with_cachedb_redis:cachedb_redis} %{!?_with_db_oracle:db_oracle} %{!?_with_osp:osp} %{!?_with_sngtc:sngtc} %{!?_with_aaa_diameter:aaa_diameter aka_av_diameter} %{?_without_db_perlvdb:db_perlvdb} %{?_without_snmpstats:snmpstats} %{!?_with_wolfssl:tls_wolfssl} %{!?_with_opentelemetry:opentelemetry} launch_darkly http2d rtp.io

# Contrib modules which require separate dependencies belong here. Each must
# have an opensips-module-contrib-<module> package with matching requirements.
#
# The NATS modules (modules-contrib/nats and the four modules built on it)
# need a libnats 3.14 or later at build time, newer than the one most
# distributions ship: they are built only "--with nats", and are never part
# of opensips-modules-contrib.
%global NATS_CONTRIB_MODULES nats event_nats cachedb_nats cachedb_nats_fts nats_consumer
#
# db_redis needs hiredis, like cachedb_redis: it is built whenever that module is.
%global STANDALONE_CONTRIB_MODULES http_health %{?_with_cachedb_redis:db_redis} %{?_with_nats:%{NATS_CONTRIB_MODULES}}
%global SKIP_CONTRIB_MODULES %{!?_with_cachedb_redis:db_redis} %{!?_with_nats:%{NATS_CONTRIB_MODULES}}

# Database backends shipped as opensips-dbschema-<backend> packages.
%global DBSCHEMA_MODULES berkeley mysql postgres sqlite

Summary:  Very fast and configurable SIP server
Name:     opensips
Version:  3.6.0
Release:  1%{?dist}
License:  GPLv2+
Group:    System Environment/Daemons
Source0:  http://download.opensips.org/%{version}/%{name}-%{version}.tar.gz
URL:      https://opensips.org

BuildRequires:  expat-devel
BuildRequires:  libxml2-devel
BuildRequires:  bison
%if 0%{?_with_nats:1}
BuildRequires:  pkgconfig(libnats) >= 3.14
%endif
BuildRequires:  flex
BuildRequires:  subversion
BuildRequires:  which
%if 0%{?rhel} >= 10
BuildRequires:  mariadb-devel
%else
BuildRequires:  mysql-devel
%endif
BuildRequires:  postgresql-devel
BuildRequires:  autoconf
BuildRequires:  automake
BuildRequires:  libtool
BuildRequires:  make
BuildRequires:  docbook-xsl
BuildRequires:  gcc

Requires: m4
BuildRequires:  unixODBC-devel
BuildRequires:  openssl-devel
BuildRequires:  expat-devel
BuildRequires:  xmlrpc-c-devel
BuildRequires:  libconfuse-devel
BuildRequires:  libmnl-devel
%if 0%{?rhel} > 0 && 0%{?rhel} < 8
BuildRequires:  db4-devel
%else
BuildRequires:  libdb-devel
%endif
BuildRequires:  openldap-devel
BuildRequires:  curl-devel
# BuildRequires:  GeoIP-devel
BuildRequires:  libmaxminddb-devel
BuildRequires:  pcre2-devel
%if 0%{?_with_python3:1}
BuildRequires:  python3-devel
%else
BuildRequires:  python-devel
%endif
%if 0%{?fedora} > 38
BuildRequires:  python3-setuptools
%endif
%if 0%{?fedora} > 16 || 0%{?rhel} > 6
BuildRequires:  systemd-units
%endif
BuildRequires:  libxslt
BuildRequires:  lynx
BuildRequires:  json-c-devel

#Initscripts
%if 0%{?fedora} > 16 || 0%{?rhel} > 6
# Users and groups
Requires(pre): shadow-utils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%else
Requires(post): chkconfig
Requires(preun):chkconfig
Requires(preun):initscripts
%endif
BuildRoot:  %{_tmppath}/%{name}-%{version}-%{release}-root-%(%{__id_u} -n)

%description
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
C Shell-like scripting language provides full control over the server's
behaviour. Its modular architecture allows only required functionality to be
loaded.
.
Among others, the following modules are available: Digest Authentication, CPL
scripts, Instant Messaging, MySQL support, Presence Agent, Radius
Authentication, Record Routing, SMS Gateway, Jabber/XMPP Gateway, Transaction
Module, Registrar and User Location, Load Balaning/Dispatching/LCR,
XMLRPC Interface.
.
This package contains the main OpenSIPS binary along with the principal modules
and support binaries.

%package -n %{name}-modules-contrib
Summary:  Community-contributed modules for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-modules-contrib
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package contains community-contributed modules which do not require
external build dependencies. These modules are not maintained by the OpenSIPS
core team and may have different support guarantees.

%package -n %{name}-module-contrib-http-health
Summary: OpenSIPS HTTP health probes contrib module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-httpd = %{version}-%{release}

%description -n %{name}-module-contrib-http-health
This package contains the http_health contrib module for OpenSIPS.
It provides /healthz liveness and /readyz readiness endpoints on the
httpd listener.

%if 0%{?_with_nats:1}
%package -n %{name}-module-contrib-nats
Summary: OpenSIPS nats contrib module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-contrib-nats
This package contains only the nats contrib module for OpenSIPS: the NATS
connection shared by the NATS modules. It loads libnats with dlopen() at
startup, so libnats is not a package dependency: install the libnats it was
built with (the same major.minor version).

%package -n %{name}-module-contrib-event-nats
Summary: OpenSIPS event_nats contrib module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-contrib-nats = %{version}-%{release}

%description -n %{name}-module-contrib-event-nats
This package contains only the event_nats contrib module for OpenSIPS.

%package -n %{name}-module-contrib-cachedb-nats
Summary: OpenSIPS cachedb_nats contrib module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-contrib-nats = %{version}-%{release}

%description -n %{name}-module-contrib-cachedb-nats
This package contains only the cachedb_nats contrib module for OpenSIPS.

%package -n %{name}-module-contrib-cachedb-nats-fts
Summary: OpenSIPS cachedb_nats_fts contrib module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-contrib-cachedb-nats = %{version}-%{release}
Requires: %{name}-module-contrib-nats = %{version}-%{release}

%description -n %{name}-module-contrib-cachedb-nats-fts
This package contains only the cachedb_nats_fts contrib module for OpenSIPS.

%package -n %{name}-module-contrib-nats-consumer
Summary: OpenSIPS nats_consumer contrib module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-contrib-nats = %{version}-%{release}

%description -n %{name}-module-contrib-nats-consumer
This package contains only the nats_consumer contrib module for OpenSIPS.
%endif

%if 0%{?_with_cachedb_redis:1}
%package -n %{name}-module-contrib-db-redis
Summary: OpenSIPS db_redis contrib module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-contrib-db-redis
This package contains only the db_redis contrib module for OpenSIPS: a DB
backend that stores tables in a Redis server or Redis Cluster.

%package -n %{name}-dbschema-redis
Summary:  Redis database schema for OpenSIPS
Group:    System Environment/Daemons

%description -n %{name}-dbschema-redis
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the db_redis table schema files for OpenSIPS, to be
loaded with redis-cli.
%endif

%if 0%{?_with_auth_jwt:1}
%package  auth-jwt-module
Requires: %{name}-module-auth-jwt = %{version}-%{release}
Summary:  JSON Web Tokens authentication module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  auth-jwt-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
The module implements authentication over JSON Web Tokens. In
some cases ( ie. WebRTC ) the user authenticates on another
layer ( other than SIP ), so it makes no sense to
double-authenticate it on the SIP layer. Thus, the SIP client
will simply present the JWT auth token it received from the
server, and pass it on to OpenSIPS which will use that for
authentication purposes. It relies on two DB tables, one
containing JWT profiles ( a profile name and it's SIP username
associated to it ) and one containing JWT secrets. Each secret
has a corresponding profile, the KEY used for signing the JWT
and two timestamps describing a validation interval. Multiple
JWT secrets can point to the same JWT profile.
%endif

%package  auth-web3-module
Requires: %{name}-module-auth-web3 = %{version}-%{release}
Summary:  Web3-based authentication for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  auth-web3-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides Web3-based authentication for OpenSIPS, enabling SIP
authentication through blockchain technology and ENS (Ethereum Name Service)
resolution.

%package  auth-modules
Requires: %{name}-modules-auth = %{version}-%{release}
Summary:  Authentication interfaces for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  auth-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the modules that are being used to provide
SIP authentication in OpenSIPS. It consists of both the
authentication interface (the auth module), as well as the UAC
authentication module (uac_auth).

%package  berkeley-bin
Requires: %{name}-module-db-berkeley-bin = %{version}-%{release}
Summary:  Transitional package for %{name}-module-db-berkeley-bin
Group:    System Environment/Daemons

%description  berkeley-bin
This package preserves the former OpenSIPS Berkeley helper package name.

%package -n %{name}-module-db-berkeley-bin
Summary:  Berkeley Database module for OpenSIPS - helper program
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-db-berkeley-bin
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the berkeley database module for OpenSIPS, a
high-performance embedded DB kernel. You should normally install
opensips-module-db-berkeley and not this package directly.

%package  berkeley-module
Requires: %{name}-module-db-berkeley = %{version}-%{release}
Summary:  Berkeley Database module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  berkeley-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the berkeley database module for OpenSIPS, a
high-performance embedded DB kernel. All database tables are stored
in files, no additional server is necessary

%package  berkeley-dbschema
Requires: %{name}-dbschema-berkeley = %{version}-%{release}
Summary:  Transitional package for %{name}-dbschema-berkeley
Group:    System Environment/Daemons

%description  berkeley-dbschema
This package preserves the former OpenSIPS database schema package name.

%package -n %{name}-dbschema-berkeley
Summary:  Berkeley database schema for OpenSIPS
Group:    System Environment/Daemons

%description -n %{name}-dbschema-berkeley
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the Berkeley database schema files for OpenSIPS.

%package  carrierroute-module
Requires: %{name}-module-carrierroute = %{version}-%{release}
Summary:  Carrierroute module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  carrierroute-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the carrierroute module for OpenSIPS, an integrated
solution for routing, balancing and blacklisting.

%if 0%{?_with_cachedb_cassandra:1}
%package  cassandra-module
Requires: %{name}-module-cachedb-cassandra = %{version}-%{release}
Summary:  Interface module to interact with a Cassandra server
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires:  thrift-cpp-devel

%description  cassandra-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
Cassandra module is an implementation of a cache system designed to
work with a cassandra server.
%endif

%package  cgrates-module
Requires: %{name}-module-cgrates = %{version}-%{release}
Summary:  CGRateS connector for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  cgrates-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides a connnector to the CGRateS rating/billing engine.

%package  compression-module
Requires: %{name}-module-compression = %{version}-%{release}
Summary:  Headers and body compression module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: zlib-devel

%description  compression-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the compression module, that is able to compress
SIP headers and body, as  well as shrink the size of a SIP package.

%if 0%{?_with_cachedb_couchbase:1}
%package couchbase-module
Requires: %{name}-module-cachedb-couchbase = %{version}-%{release}
Summary:  Interface module to interact with a Couchbase server
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires:  libcouchbase-devel

%description couchbase-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module is an implementation of a cache system designed to work with a Couchbase server.
It uses the libcouchbase client library to connect to the server instance,
It uses the Key-Value interface exported from the core.
%endif

%package  cpl-module
Requires: %{name}-module-cpl-c = %{version}-%{release}
Summary:  CPL module (CPL interpreter engine) for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  cpl-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides a CPL (Call Processing Language) interpreter for
OpenSIPS, turning OpenSIPS into a CPL server (storage and interpreter).

%package  dbhttp-module
Requires: %{name}-module-db-http = %{version}-%{release}
Summary:  HTTP database connectivity module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  dbhttp-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the HTTP-based database driver for OpenSIPS

%package  dialplan-module
Requires: %{name}-module-dialplan = %{version}-%{release}
Summary:  Generic string translation module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  dialplan-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides dialplan module that implements generic string
translations based on matching and replacement rules. It can be used to
manipulate R-URI or a PV and to translated to a new format/value.

%if 0%{?_with_aaa_diameter:1}
%package  diameter-module
Requires: %{name}-modules-diameter = %{version}-%{release}
Summary:  Diameter module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: freeDiameter-devel >= 1.4.0

%description  diameter-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides a DIAMETER driver for the AAA API from OpenSIPS.
%endif

%package  emergency-module
Requires: %{name}-module-emergency = %{version}-%{release}
Summary:  Emergency call module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  emergency-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
The emergency module provides emergency call treatment for OpenSIPS, following
the architecture i2 specification of the American entity NENA. (National
Emergency Number Association).

%package  geoip-module
Requires: %{name}-module-mmgeoip = %{version}-%{release}
Summary:  IP address-to-location looku (MaxMind GeoIP API) for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  geoip-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module is a lightweight wrapper for the MaxMind GeoIP API.
It adds IP address-to-location lookup capability to OpenSIPS
scripts. Lookups are executed against the freely-available GeoLite City
database; and the non-free GeoIP City database is drop-in
compatible   Lookups are executed against the freely-available GeoLite City
database; and the non-free GeoIP City database is drop-in compatible

%package  http-modules
Requires: %{name}-modules-http = %{version}-%{release}
Summary:  HTTP transport layer and Management Interface for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: libmicrohttpd-devel

%description  http-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides an HTTP transport layer and Management Interface for
OpenSIPS.

%package  identity-module
Requires: %{name}-module-identity = %{version}-%{release}
Summary:  SIP Identity module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  identity-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides support for SIP Identity (see RFC 4474).

%package  ipsec-module
Requires: %{name}-module-proto-ipsec = %{version}-%{release}
Summary:  IPSec proto module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: libmnl
BuildRequires:  libmnl-devel

%description  ipsec-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides IMS IPSec connections (see TS 33.203).

%package  jabber-module
Requires: %{name}-module-jabber = %{version}-%{release}
Summary:  Jabber gateway module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  jabber-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the SIP to Jabber translator module for OpenSIPS.

%package  json-module
Requires: %{name}-module-json = %{version}-%{release}
Summary:  Support for JSON handling in OpenSIPS script
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  json-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package introduces a new type of variable that provides both
serialization and de-serialization from JSON format. The script variable
provides ways to access (from script) objects and arrays to add,replace or
delete values from the script.

%package  kafka-module
Requires: %{name}-module-event-kafka = %{version}-%{release}
Summary:  Implementation of an Apache Kafka producer
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: librdkafka-devel

%description  kafka-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module is an implementation of an Apache Kafka producer.
It serves as a transport backend for the Event Interface and
also provides a stand-alone connector to be used from the
OpenSIPS script in order to publish messages to Kafka brokers.

%package  ldap-modules
Requires: %{name}-modules-ldap = %{version}-%{release}
Summary:  LDAP modules for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  ldap-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the ldap and h350 modules for OpenSIPS, enabling LDAP
queries from the OpenSIPS config and storage of SIP account data in an LDAP
directory.

%package  lua-module
Requires: %{name}-module-lua = %{version}-%{release}
Summary:  Lua extensions for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
%if 0%{?rhel} > 7 || 0%{?fedora} > 0
BuildRequires: compat-lua-devel
%else
BuildRequires: lua-devel
%endif

%description  lua-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides an interface for OpenSIPS to utilize Lua extensions.

%package  memcached-module
Requires: %{name}-module-cachedb-memcached = %{version}-%{release}
Summary:  Interface module to interact with a memcached server
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires:  libmemcached-devel

%description  memcached-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides an implementation of a cache system designed to work
with a memcached server. It uses libmemcached client library to connect to
several memcached servers that store data. It registers the three functions for
storing, fetching and removing a value to the core memcache management
interface.

%if 0%{?_with_cachedb_mongodb:1}
%package  mongodb-module
Requires: %{name}-module-cachedb-mongodb = %{version}-%{release}
Summary:  Interface module to interact with a MongoDB server
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: mongo-c-driver-devel
BuildRequires: cyrus-sasl-devel

%description  mongodb-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module is an implementation of a cache system designed to work with
MongoDB servers.
%endif

%package  msrp-modules
Requires: %{name}-modules-msrp = %{version}-%{release}
Summary:  Implementation of the MSRP protocol
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  msrp-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the MSRP protocol support for OpenSIPS.

%package  mysql-module
Requires: %{name}-module-db-mysql = %{version}-%{release}
Summary:  MySQL database connectivity module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
%if 0%{?rhel} >= 10
Requires: libmariadb.so.3()(64bit)
%else
Requires: mysql-libs
%endif

%description  mysql-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the MySQL database driver for OpenSIPS.

%package  mysql-dbschema
Requires: %{name}-dbschema-mysql = %{version}-%{release}
Summary:  Transitional package for %{name}-dbschema-mysql
Group:    System Environment/Daemons

%description  mysql-dbschema
This package preserves the former OpenSIPS database schema package name.

%package -n %{name}-dbschema-mysql
Summary:  MySQL database schema for OpenSIPS
Group:    System Environment/Daemons

%description -n %{name}-dbschema-mysql
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the MySQL database schema files for OpenSIPS.

%if 0%{?_with_db_oracle:1}
%package  oracle-module
Requires: %{name}-module-db-oracle = %{version}-%{release}
Summary:  Oracle Storage Support for the OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: oracle-instantclient-devel

%description oracle-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
The %{name}-db_oracle package contains the Oracle plugin for %{name}, which allows
a Oracle-Database to be used for persistent storage.
%endif

%if 0%{?_with_opentelemetry:1}
%package  opentelemetry-module
Requires: %{name}-module-opentelemetry = %{version}-%{release}
Summary:  OpenSIPS observability using OpenTelemetry
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: opentelemetry-cpp-devel

%description  opentelemetry-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides OpenSISP observability using OpenTelemetry.
%endif


%if 0%{?_with_osp:1}
%package  osp-module
Requires: %{name}-module-osp = %{version}-%{release}
Summary:  OSP Support for the OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires:  OSPToolkit-devel

%description  osp-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
The OSP module enables OpenSIPS to support secure, multi-lateral peering using
the OSP standard defined by ETSI (TS 101 321 V4.1.1).
%endif

%package  perl-modules
Requires: %{name}-modules-perl = %{version}-%{release}
Summary:  Perl extensions and database driver for OpenSIPS
Group:    System Environment/Daemons
BuildRequires: perl(ExtUtils::MakeMaker)
BuildRequires: perl-devel
BuildRequires: perl(ExtUtils::Embed)
Requires: %{name} = %{version}-%{release}
Requires: perl(:MODULE_COMPAT_%(eval "`%{__perl} -V:version`"; echo $version))

%description  perl-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides an interface for OpenSIPS to write Perl extensions and
the db_perlvdb database driver for OpenSIPS.

%package  postgres-module
Requires: %{name}-module-db-postgres = %{version}-%{release}
Summary:  PostgreSQL database connectivity module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: postgresql-libs

%description  postgres-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the PostgreSQL database driver for OpenSIPS.

%package  postgres-dbschema
Requires: %{name}-dbschema-postgres = %{version}-%{release}
Summary:  Transitional package for %{name}-dbschema-postgres
Group:    System Environment/Daemons

%description  postgres-dbschema
This package preserves the former OpenSIPS database schema package name.

%package -n %{name}-dbschema-postgres
Summary:  PostgreSQL database schema for OpenSIPS
Group:    System Environment/Daemons

%description -n %{name}-dbschema-postgres
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the PostgreSQL database schema files for OpenSIPS.

%package  presence-modules
Requires: %{name}-modules-presence = %{version}-%{release}
Summary:  SIMPLE presence modules for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  presence-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides several OpenSIPS modules for implementing presence
server and presence user agent for RICH presence, registrar-based presence,
external triggered presence and XCAP support.

%package  prometheus-module
Requires: %{name}-module-prometheus = %{version}-%{release}
Summary:  Prometheus Monitoring support for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-http-modules

%description  prometheus-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module provides support in OpenSIPS for the Prometheus
(https://prometheus.io/) monitoring tool.

%package  python-module
Requires: %{name}-module-python = %{version}-%{release}
Summary:  Python scripting support
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  python-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module provides a Python interface to implement your scripting logic.

%package  rabbitmq-modules
Requires: %{name}-modules-rabbitmq = %{version}-%{release}
Summary:  Interface module to interact with a RabbitMQ server
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: librabbitmq-devel

%description  rabbitmq-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the implementation of a RabbitMQ client for the Event
Interface. It is used to send AMQP messages to a RabbitMQ server each time
the Event Interface triggers an event subscribed for. It also provides a
module to publish RabbitMQ messages to a RabbitMQ server.

%package  radius-modules
Requires: %{name}-modules-radius = %{version}-%{release}
Summary:  Radius modules for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
%if 0%{?rhel} >= 10
BuildRequires:  radcli-compat-devel
%else
BuildRequires:  radcli-devel
%endif

%description  radius-modules
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the RADIUS driver for the AAA API from OpenSIPS.

%if 0%{?_with_cachedb_redis:1}
%package  redis-module
Requires: %{name}-module-cachedb-redis = %{version}-%{release}
Summary:  Interface module to interact with a Redis server
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires:  hiredis-devel

%description  redis-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides an implementation of a cache system designed to
work with a Redis server. It uses hiredis client library to connect
to either a single Redis server instance, or to a Redis Server inside
a Redis Cluster. It uses the Key-Value interface exported from the core.
%endif

%package  regex-module
Requires: %{name}-module-regex = %{version}-%{release}
Summary:  PCRE regexp modules for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  regex-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides a module for matching operations against regular
expressions using the powerful PCRE library. By default, OpenSIPS support
sed-like regular expressions; PCRE library brings perl-like regular
expressions.

%package  restclient-module
Requires: %{name}-module-rest-client = %{version}-%{release}
Summary:  REST client module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  restclient-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the REST client support for OpenSIPS.

%package  sctp-module
Requires: %{name}-module-proto-sctp = %{version}-%{release}
Summary:  SCTP transport module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: lksctp-tools
BuildRequires: lksctp-tools-devel

%description  sctp-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the SCTP support for OpenSIPS.

%package  siprec-module
Requires: %{name}-module-siprec = %{version}-%{release}
Summary:  SIP Call Recording Implementation for the SIPREC Protocol
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: libuuid-devel

%description  siprec-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module provides the means to Record Calls using the SIPREC protocol.

%if 0%{?_with_sngtc:1}
%package  sngtc-module
Requires: %{name}-module-sngtc = %{version}-%{release}
Summary:  Sangoma media transcoding interface for the OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  sngtc-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
The sngtc package implements interface to Sangoma media transcoding.
%endif

%if 0%{!?_without_snmpstats:1}
%package  snmpstats-module
Requires: %{name}-module-snmpstats = %{version}-%{release}
Summary:  SNMP AgentX subagent module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: perl(:MODULE_COMPAT_%(eval "`%{__perl} -V:version`"; echo $version))
BuildRequires: net-snmp-devel

%description  snmpstats-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the snmpstats module for OpenSIPS. This module acts
as an AgentX subagent which connects to a master agent.
%endif

%package  sqlite-module
Requires: %{name}-module-db-sqlite = %{version}-%{release}
Summary:  SQLite database connectivity module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
BuildRequires: sqlite-devel

%description  sqlite-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the SQLite database driver for OpenSIPS.

%package  sqlite-dbschema
Requires: %{name}-dbschema-sqlite = %{version}-%{release}
Summary:  Transitional package for %{name}-dbschema-sqlite
Group:    System Environment/Daemons

%description  sqlite-dbschema
This package preserves the former OpenSIPS database schema package name.

%package -n %{name}-dbschema-sqlite
Summary:  SQLite database schema for OpenSIPS
Group:    System Environment/Daemons

%description -n %{name}-dbschema-sqlite
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the SQLite database schema files for OpenSIPS.

%package  stir-shaken-module
Requires: %{name}-module-stir-shaken = %{version}-%{release}
Summary:  STIR/SHAKEN support for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
%if 0%{?_with_wolfssl_stir_shaken}
Requires: wolfssl
BuildRequires: wolfssl-devel
%else
Requires: openssl
BuildRequires: openssl-devel
%endif

%description  stir-shaken-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This module adds support for implementing STIR/SHAKEN (RFC 8224, RFC 8588)
Authentication and Verification services in OpenSIPS.

%package  tls-openssl-module
Requires: %{name}-module-tls-openssl = %{version}-%{release}
Summary:  TLS transport module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-tlsmgm-module
Requires: openssl
BuildRequires: openssl-devel

%description  tls-openssl-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the OpenSSL implementation for TLS in OpenSIPS.

%if 0%{?_with_wolfssl:1}
%package  tls-wolfssl-module
Requires: %{name}-module-tls-wolfssl = %{version}-%{release}
Summary:  TLS transport module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-tlsmgm-module

%description  tls-wolfssl-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the wolfSSL implementation for TLS in OpenSIPS.
%endif

%package  tls-module
Requires: %{name}-module-proto-tls = %{version}-%{release}
Summary:  TLS transport module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-tlsmgm-module
%if 0%{?rhel} > 7 || 0%{?fedora} > 23
Requires: (%{name}-tls-openssl-module or %{name}-tls-wolfssl-module)
%endif

%description  tls-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the TLS support for OpenSIPS.

%package  tlsmgm-module
Requires: %{name}-module-tls-mgm = %{version}-%{release}
Summary:  TLS management module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  tlsmgm-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides support for TLS management for OpenSIPS.

%package  unixodbc-module
Requires: %{name}-module-db-unixodbc = %{version}-%{release}
Summary:  unixODBC database connectivity module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  unixodbc-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the unixODBC database driver for OpenSIPS.

%package  uuid-module
Requires: %{name}-module-uuid = %{version}-%{release}
Summary:  UUID (Universally Unique Identifier) generator for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  uuid-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides a UUID generator for the OpenSIPS script.

%package  wss-module
Requires: %{name}-module-proto-wss = %{version}-%{release}
Summary:  WebSocket Secure (WSS) transport module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-tlsmgm-module

%description  wss-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the WebSocket Secure (WSS) support for OpenSIPS.

%package  xml-module
Requires: %{name}-module-xml = %{version}-%{release}
Summary:  Support for XML documents handling in OpenSIPS script
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  xml-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package introduces a new type of variable that provides both
serialization and de-serialization from a XML document. The script variable
provides ways to access (from script) objects and arrays to add, replace or
delete values from the script.

%package  xmlrpc-module
Requires: %{name}-module-mi-xmlrpc = %{version}-%{release}
Summary:  XMLRPC support for OpenSIPS's Management Interface
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-http-modules

%description  xmlrpc-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the XMLRPC transport implementation for OpenSIPS's
Management Interface.

%package  xmpp-module
Requires: %{name}-module-xmpp = %{version}-%{release}
Summary:  XMPP gateway module for OpenSIPS
Group:    System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description  xmpp-module
OpenSIPS is a very fast and flexible SIP (RFC3261)
server. Written entirely in C, OpenSIPS can handle thousands calls
per second even on low-budget hardware.
.
This package provides the SIP to XMPP IM translator module for OpenSIPS.



# Canonical one-module packages
%if 0%{?_with_auth_jwt:1}
%package -n %{name}-module-auth-jwt
Summary: OpenSIPS auth_jwt module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-auth-jwt
This package contains only the auth_jwt loadable module for OpenSIPS.

%endif

%package -n %{name}-module-auth-web3
Summary: OpenSIPS auth_web3 module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-auth-web3
This package contains only the auth_web3 loadable module for OpenSIPS.

%package -n %{name}-module-auth
Summary: OpenSIPS auth module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-auth
This package contains only the auth loadable module for OpenSIPS.

%package -n %{name}-module-auth-aka
Summary: OpenSIPS auth_aka module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-auth = %{version}-%{release}

%description -n %{name}-module-auth-aka
This package contains only the auth_aka loadable module for OpenSIPS.

%package -n %{name}-module-uac-auth
Summary: OpenSIPS uac_auth module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-uac-auth
This package contains only the uac_auth loadable module for OpenSIPS.

%package -n %{name}-module-db-berkeley
Summary: OpenSIPS db_berkeley module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-db-berkeley
This package contains only the db_berkeley loadable module for OpenSIPS.

%package -n %{name}-module-carrierroute
Summary: OpenSIPS carrierroute module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-carrierroute
This package contains only the carrierroute loadable module for OpenSIPS.

%if 0%{?_with_cachedb_cassandra:1}
%package -n %{name}-module-cachedb-cassandra
Summary: OpenSIPS cachedb_cassandra module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-cachedb-cassandra
This package contains only the cachedb_cassandra loadable module for OpenSIPS.

%endif

%package -n %{name}-module-cgrates
Summary: OpenSIPS cgrates module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-cgrates
This package contains only the cgrates loadable module for OpenSIPS.

%package -n %{name}-module-compression
Summary: OpenSIPS compression module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-compression
This package contains only the compression loadable module for OpenSIPS.

%if 0%{?_with_cachedb_couchbase:1}
%package -n %{name}-module-cachedb-couchbase
Summary: OpenSIPS cachedb_couchbase module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-cachedb-couchbase
This package contains only the cachedb_couchbase loadable module for OpenSIPS.

%endif

%package -n %{name}-module-cpl-c
Summary: OpenSIPS cpl_c module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-cpl-c
This package contains only the cpl_c loadable module for OpenSIPS.

%package -n %{name}-module-db-http
Summary: OpenSIPS db_http module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-db-http
This package contains only the db_http loadable module for OpenSIPS.

%package -n %{name}-module-dialplan
Summary: OpenSIPS dialplan module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-dialplan
This package contains only the dialplan loadable module for OpenSIPS.

%if 0%{?_with_aaa_diameter:1}
%package -n %{name}-module-aaa-diameter
Summary: OpenSIPS aaa_diameter module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-aaa-diameter
This package contains only the aaa_diameter loadable module for OpenSIPS.

%package -n %{name}-module-aka-av-diameter
Summary: OpenSIPS aka_av_diameter module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-auth-aka = %{version}-%{release}
Requires: %{name}-module-aaa-diameter = %{version}-%{release}

%description -n %{name}-module-aka-av-diameter
This package contains only the aka_av_diameter loadable module for OpenSIPS.
%endif

%package -n %{name}-module-emergency
Summary: OpenSIPS emergency module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-emergency
This package contains only the emergency loadable module for OpenSIPS.

%package -n %{name}-module-mmgeoip
Summary: OpenSIPS mmgeoip module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-mmgeoip
This package contains only the mmgeoip loadable module for OpenSIPS.

%package -n %{name}-module-httpd
Summary: OpenSIPS httpd module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-httpd
This package contains only the httpd loadable module for OpenSIPS.

%package -n %{name}-module-mi-html
Summary: OpenSIPS mi_html module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-httpd = %{version}-%{release}

%description -n %{name}-module-mi-html
This package contains only the mi_html loadable module for OpenSIPS.

%package -n %{name}-module-mi-http
Summary: OpenSIPS mi_http module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-httpd = %{version}-%{release}

%description -n %{name}-module-mi-http
This package contains only the mi_http loadable module for OpenSIPS.

%package -n %{name}-module-pi-http
Summary: OpenSIPS pi_http module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-httpd = %{version}-%{release}

%description -n %{name}-module-pi-http
This package contains only the pi_http loadable module for OpenSIPS.

%package -n %{name}-module-identity
Summary: OpenSIPS identity module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-identity
This package contains only the identity loadable module for OpenSIPS.

%package -n %{name}-module-proto-ipsec
Summary: OpenSIPS proto_ipsec module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: libmnl

%description -n %{name}-module-proto-ipsec
This package contains only the proto_ipsec loadable module for OpenSIPS.

%package -n %{name}-module-jabber
Summary: OpenSIPS jabber module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-jabber
This package contains only the jabber loadable module for OpenSIPS.

%package -n %{name}-module-json
Summary: OpenSIPS json module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-json
This package contains only the json loadable module for OpenSIPS.

%package -n %{name}-module-event-kafka
Summary: OpenSIPS event_kafka module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-event-kafka
This package contains only the event_kafka loadable module for OpenSIPS.

%package -n %{name}-module-h350
Summary: OpenSIPS h350 module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-ldap = %{version}-%{release}

%description -n %{name}-module-h350
This package contains only the h350 loadable module for OpenSIPS.

%package -n %{name}-module-ldap
Summary: OpenSIPS ldap module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-ldap
This package contains only the ldap loadable module for OpenSIPS.

%package -n %{name}-module-lua
Summary: OpenSIPS lua module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-lua
This package contains only the lua loadable module for OpenSIPS.

%package -n %{name}-module-cachedb-memcached
Summary: OpenSIPS cachedb_memcached module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-cachedb-memcached
This package contains only the cachedb_memcached loadable module for OpenSIPS.

%if 0%{?_with_cachedb_mongodb:1}
%package -n %{name}-module-cachedb-mongodb
Summary: OpenSIPS cachedb_mongodb module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-cachedb-mongodb
This package contains only the cachedb_mongodb loadable module for OpenSIPS.

%endif

%package -n %{name}-module-msrp-gateway
Summary: OpenSIPS msrp_gateway module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-msrp-ua = %{version}-%{release}

%description -n %{name}-module-msrp-gateway
This package contains only the msrp_gateway loadable module for OpenSIPS.

%package -n %{name}-module-msrp-relay
Summary: OpenSIPS msrp_relay module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-auth = %{version}-%{release}

%description -n %{name}-module-msrp-relay
This package contains only the msrp_relay loadable module for OpenSIPS.

%package -n %{name}-module-msrp-ua
Summary: OpenSIPS msrp_ua module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-proto-msrp = %{version}-%{release}

%description -n %{name}-module-msrp-ua
This package contains only the msrp_ua loadable module for OpenSIPS.

%package -n %{name}-module-proto-msrp
Summary: OpenSIPS proto_msrp module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-proto-msrp
This package contains only the proto_msrp loadable module for OpenSIPS.

%package -n %{name}-module-db-mysql
Summary: OpenSIPS db_mysql module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
%if 0%{?rhel} >= 10
Requires: libmariadb.so.3()(64bit)
%else
Requires: mysql-libs
%endif

%description -n %{name}-module-db-mysql
This package contains only the db_mysql loadable module for OpenSIPS.

%if 0%{?_with_db_oracle:1}
%package -n %{name}-module-db-oracle
Summary: OpenSIPS db_oracle module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-db-oracle
This package contains only the db_oracle loadable module for OpenSIPS.

%endif

%if 0%{?_with_opentelemetry:1}
%package -n %{name}-module-opentelemetry
Summary: OpenSIPS opentelemetry module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: opentelemetry-cpp-devel

%description -n %{name}-module-opentelemetry
This package contains only the opentelemetry loadable module for OpenSIPS.

%endif

%if 0%{?_with_osp:1}
%package -n %{name}-module-osp
Summary: OpenSIPS osp module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-osp
This package contains only the osp loadable module for OpenSIPS.

%endif

%package -n %{name}-module-perl
Summary: OpenSIPS perl module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: perl(:MODULE_COMPAT_%(eval "`%{__perl} -V:version`"; echo $version))

%description -n %{name}-module-perl
This package contains only the perl loadable module for OpenSIPS.

%package -n %{name}-module-db-perlvdb
Summary: OpenSIPS db_perlvdb module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-perl = %{version}-%{release}
Requires: perl(:MODULE_COMPAT_%(eval "`%{__perl} -V:version`"; echo $version))

%description -n %{name}-module-db-perlvdb
This package contains only the db_perlvdb loadable module for OpenSIPS.

%package -n %{name}-module-db-postgres
Summary: OpenSIPS db_postgres module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: postgresql-libs

%description -n %{name}-module-db-postgres
This package contains only the db_postgres loadable module for OpenSIPS.

%package -n %{name}-module-presence
Summary: OpenSIPS presence module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-presence
This package contains only the presence loadable module for OpenSIPS.

%package -n %{name}-module-presence-callinfo
Summary: OpenSIPS presence_callinfo module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}

%description -n %{name}-module-presence-callinfo
This package contains only the presence_callinfo loadable module for OpenSIPS.

%package -n %{name}-module-presence-dialoginfo
Summary: OpenSIPS presence_dialoginfo module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}

%description -n %{name}-module-presence-dialoginfo
This package contains only the presence_dialoginfo loadable module for OpenSIPS.

%package -n %{name}-module-presence-dfks
Summary: OpenSIPS presence_dfks module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}

%description -n %{name}-module-presence-dfks
This package contains only the presence_dfks loadable module for OpenSIPS.

%package -n %{name}-module-presence-reginfo
Summary: OpenSIPS presence_reginfo module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}

%description -n %{name}-module-presence-reginfo
This package contains only the presence_reginfo loadable module for OpenSIPS.

%package -n %{name}-module-presence-mwi
Summary: OpenSIPS presence_mwi module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}

%description -n %{name}-module-presence-mwi
This package contains only the presence_mwi loadable module for OpenSIPS.

%package -n %{name}-module-presence-xcapdiff
Summary: OpenSIPS presence_xcapdiff module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-presence-xcapdiff
This package contains only the presence_xcapdiff loadable module for OpenSIPS.

%package -n %{name}-module-presence-xml
Summary: OpenSIPS presence_xml module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}

%description -n %{name}-module-presence-xml
This package contains only the presence_xml loadable module for OpenSIPS.

%package -n %{name}-module-pua
Summary: OpenSIPS pua module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-pua
This package contains only the pua loadable module for OpenSIPS.

%package -n %{name}-module-pua-bla
Summary: OpenSIPS pua_bla module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}

%description -n %{name}-module-pua-bla
This package contains only the pua_bla loadable module for OpenSIPS.

%package -n %{name}-module-pua-dialoginfo
Summary: OpenSIPS pua_dialoginfo module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}

%description -n %{name}-module-pua-dialoginfo
This package contains only the pua_dialoginfo loadable module for OpenSIPS.

%package -n %{name}-module-pua-mi
Summary: OpenSIPS pua_mi module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}

%description -n %{name}-module-pua-mi
This package contains only the pua_mi loadable module for OpenSIPS.

%package -n %{name}-module-pua-reginfo
Summary: OpenSIPS pua_reginfo module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}

%description -n %{name}-module-pua-reginfo
This package contains only the pua_reginfo loadable module for OpenSIPS.

%package -n %{name}-module-pua-usrloc
Summary: OpenSIPS pua_usrloc module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}

%description -n %{name}-module-pua-usrloc
This package contains only the pua_usrloc loadable module for OpenSIPS.

%package -n %{name}-module-pua-xmpp
Summary: OpenSIPS pua_xmpp module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}
Requires: %{name}-module-xmpp = %{version}-%{release}

%description -n %{name}-module-pua-xmpp
This package contains only the pua_xmpp loadable module for OpenSIPS.

%package -n %{name}-module-rls
Summary: OpenSIPS rls module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-presence = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}
Requires: %{name}-module-xcap = %{version}-%{release}

%description -n %{name}-module-rls
This package contains only the rls loadable module for OpenSIPS.

%package -n %{name}-module-xcap
Summary: OpenSIPS xcap module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-xcap
This package contains only the xcap loadable module for OpenSIPS.

%package -n %{name}-module-xcap-client
Summary: OpenSIPS xcap_client module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-xcap = %{version}-%{release}

%description -n %{name}-module-xcap-client
This package contains only the xcap_client loadable module for OpenSIPS.

%package -n %{name}-module-prometheus
Summary: OpenSIPS prometheus module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-httpd = %{version}-%{release}

%description -n %{name}-module-prometheus
This package contains only the prometheus loadable module for OpenSIPS.

%package -n %{name}-module-python
Summary: OpenSIPS python module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-python
This package contains only the python loadable module for OpenSIPS.

%package -n %{name}-module-event-rabbitmq
Summary: OpenSIPS event_rabbitmq module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-tls-mgm = %{version}-%{release}
Requires: %{name}-module-tls-openssl = %{version}-%{release}

%description -n %{name}-module-event-rabbitmq
This package contains only the event_rabbitmq loadable module for OpenSIPS.

%package -n %{name}-module-rabbitmq-consumer
Summary: OpenSIPS rabbitmq_consumer module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-tls-mgm = %{version}-%{release}

%description -n %{name}-module-rabbitmq-consumer
This package contains only the rabbitmq_consumer loadable module for OpenSIPS.

%package -n %{name}-module-peering
Summary: OpenSIPS peering module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-peering
This package contains only the peering loadable module for OpenSIPS.

%package -n %{name}-module-aaa-radius
Summary: OpenSIPS aaa_radius module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-aaa-radius
This package contains only the aaa_radius loadable module for OpenSIPS.

%if 0%{?_with_cachedb_redis:1}
%package -n %{name}-module-cachedb-redis
Summary: OpenSIPS cachedb_redis module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-cachedb-redis
This package contains only the cachedb_redis loadable module for OpenSIPS.
%endif

%package -n %{name}-module-regex
Summary: OpenSIPS regex module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-regex
This package contains only the regex loadable module for OpenSIPS.

%package -n %{name}-module-rest-client
Summary: OpenSIPS rest_client module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-rest-client
This package contains only the rest_client loadable module for OpenSIPS.

%package -n %{name}-module-proto-sctp
Summary: OpenSIPS proto_sctp module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: lksctp-tools

%description -n %{name}-module-proto-sctp
This package contains only the proto_sctp loadable module for OpenSIPS.

%package -n %{name}-module-siprec
Summary: OpenSIPS siprec module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-siprec
This package contains only the siprec loadable module for OpenSIPS.

%if 0%{?_with_sngtc:1}
%package -n %{name}-module-sngtc
Summary: OpenSIPS sngtc module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-sngtc
This package contains only the sngtc loadable module for OpenSIPS.

%endif

%package -n %{name}-module-snmpstats
Summary: OpenSIPS snmpstats module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: perl(:MODULE_COMPAT_%(eval "`%{__perl} -V:version`"; echo $version))

%description -n %{name}-module-snmpstats
This package contains only the snmpstats loadable module for OpenSIPS.

%package -n %{name}-module-db-sqlite
Summary: OpenSIPS db_sqlite module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-db-sqlite
This package contains only the db_sqlite loadable module for OpenSIPS.

%package -n %{name}-module-stir-shaken
Summary: OpenSIPS stir_shaken module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
%if 0%{?_with_wolfssl_stir_shaken}
Requires: wolfssl
%else
Requires: openssl
%endif

%description -n %{name}-module-stir-shaken
This package contains only the stir_shaken loadable module for OpenSIPS.

%package -n %{name}-module-tls-openssl
Summary: OpenSIPS tls_openssl module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-tls-mgm = %{version}-%{release}
Requires: openssl

%description -n %{name}-module-tls-openssl
This package contains only the tls_openssl loadable module for OpenSIPS.

%if 0%{?_with_wolfssl:1}
%package -n %{name}-module-tls-wolfssl
Summary: OpenSIPS tls_wolfssl module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-tls-mgm = %{version}-%{release}

%description -n %{name}-module-tls-wolfssl
This package contains only the tls_wolfssl loadable module for OpenSIPS.

%endif

%package -n %{name}-module-proto-tls
Summary: OpenSIPS proto_tls module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-tls-mgm = %{version}-%{release}
%if 0%{?rhel} > 7 || 0%{?fedora} > 23
Requires: (%{name}-module-tls-openssl or %{name}-module-tls-wolfssl)
%endif

%description -n %{name}-module-proto-tls
This package contains only the proto_tls loadable module for OpenSIPS.

%package -n %{name}-module-tls-mgm
Summary: OpenSIPS tls_mgm module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-tls-mgm
This package contains only the tls_mgm loadable module for OpenSIPS.

%package -n %{name}-module-db-unixodbc
Summary: OpenSIPS db_unixodbc module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-db-unixodbc
This package contains only the db_unixodbc loadable module for OpenSIPS.

%package -n %{name}-module-uuid
Summary: OpenSIPS uuid module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-uuid
This package contains only the uuid loadable module for OpenSIPS.

%package -n %{name}-module-proto-wss
Summary: OpenSIPS proto_wss module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-tls-mgm = %{version}-%{release}

%description -n %{name}-module-proto-wss
This package contains only the proto_wss loadable module for OpenSIPS.

%package -n %{name}-module-xml
Summary: OpenSIPS xml module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-xml
This package contains only the xml loadable module for OpenSIPS.

%package -n %{name}-module-mi-xmlrpc
Summary: OpenSIPS mi_xmlrpc module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}
Requires: %{name}-module-httpd = %{version}-%{release}

%description -n %{name}-module-mi-xmlrpc
This package contains only the mi_xmlrpc loadable module for OpenSIPS.

%package -n %{name}-module-xmpp
Summary: OpenSIPS xmpp module
Group: System Environment/Daemons
Requires: %{name} = %{version}-%{release}

%description -n %{name}-module-xmpp
This package contains only the xmpp loadable module for OpenSIPS.

%package -n %{name}-modules-auth
Summary: OpenSIPS auth module bundle
Group: System Environment/Daemons
Requires: %{name}-module-auth = %{version}-%{release}
Requires: %{name}-module-auth-aka = %{version}-%{release}
Requires: %{name}-module-uac-auth = %{version}-%{release}

%description -n %{name}-modules-auth
This metapackage installs the OpenSIPS modules in the auth bundle.

%if 0%{?_with_aaa_diameter:1}
%package -n %{name}-modules-diameter
Summary: OpenSIPS diameter module bundle
Group: System Environment/Daemons
Requires: %{name}-module-aaa-diameter = %{version}-%{release}
Requires: %{name}-module-aka-av-diameter = %{version}-%{release}

%description -n %{name}-modules-diameter
This metapackage installs the OpenSIPS modules in the diameter bundle.
%endif

%package -n %{name}-modules-http
Summary: OpenSIPS http module bundle
Group: System Environment/Daemons
Requires: %{name}-module-httpd = %{version}-%{release}
Requires: %{name}-module-mi-html = %{version}-%{release}
Requires: %{name}-module-mi-http = %{version}-%{release}
Requires: %{name}-module-pi-http = %{version}-%{release}

%description -n %{name}-modules-http
This metapackage installs the OpenSIPS modules in the http bundle.

%package -n %{name}-modules-ldap
Summary: OpenSIPS ldap module bundle
Group: System Environment/Daemons
Requires: %{name}-module-h350 = %{version}-%{release}
Requires: %{name}-module-ldap = %{version}-%{release}

%description -n %{name}-modules-ldap
This metapackage installs the OpenSIPS modules in the ldap bundle.

%package -n %{name}-modules-msrp
Summary: OpenSIPS msrp module bundle
Group: System Environment/Daemons
Requires: %{name}-module-msrp-gateway = %{version}-%{release}
Requires: %{name}-module-msrp-relay = %{version}-%{release}
Requires: %{name}-module-msrp-ua = %{version}-%{release}
Requires: %{name}-module-proto-msrp = %{version}-%{release}

%description -n %{name}-modules-msrp
This metapackage installs the OpenSIPS modules in the msrp bundle.

%package -n %{name}-modules-perl
Summary: OpenSIPS perl module bundle
Group: System Environment/Daemons
Requires: %{name}-module-perl = %{version}-%{release}
Requires: %{name}-module-db-perlvdb = %{version}-%{release}

%description -n %{name}-modules-perl
This metapackage installs the OpenSIPS modules in the perl bundle.

%package -n %{name}-modules-presence
Summary: OpenSIPS presence module bundle
Group: System Environment/Daemons
Requires: %{name}-module-presence = %{version}-%{release}
Requires: %{name}-module-presence-callinfo = %{version}-%{release}
Requires: %{name}-module-presence-dialoginfo = %{version}-%{release}
Requires: %{name}-module-presence-dfks = %{version}-%{release}
Requires: %{name}-module-presence-reginfo = %{version}-%{release}
Requires: %{name}-module-presence-mwi = %{version}-%{release}
Requires: %{name}-module-presence-xcapdiff = %{version}-%{release}
Requires: %{name}-module-presence-xml = %{version}-%{release}
Requires: %{name}-module-pua = %{version}-%{release}
Requires: %{name}-module-pua-bla = %{version}-%{release}
Requires: %{name}-module-pua-dialoginfo = %{version}-%{release}
Requires: %{name}-module-pua-mi = %{version}-%{release}
Requires: %{name}-module-pua-reginfo = %{version}-%{release}
Requires: %{name}-module-pua-usrloc = %{version}-%{release}
Requires: %{name}-module-pua-xmpp = %{version}-%{release}
Requires: %{name}-module-rls = %{version}-%{release}
Requires: %{name}-module-xcap = %{version}-%{release}
Requires: %{name}-module-xcap-client = %{version}-%{release}

%description -n %{name}-modules-presence
This metapackage installs the OpenSIPS modules in the presence bundle.

%package -n %{name}-modules-rabbitmq
Summary: OpenSIPS rabbitmq module bundle
Group: System Environment/Daemons
Requires: %{name}-module-event-rabbitmq = %{version}-%{release}
Requires: %{name}-module-rabbitmq-consumer = %{version}-%{release}

%description -n %{name}-modules-rabbitmq
This metapackage installs the OpenSIPS modules in the rabbitmq bundle.

%package -n %{name}-modules-radius
Summary: OpenSIPS radius module bundle
Group: System Environment/Daemons
Requires: %{name}-module-peering = %{version}-%{release}
Requires: %{name}-module-aaa-radius = %{version}-%{release}

%description -n %{name}-modules-radius
This metapackage installs the OpenSIPS modules in the radius bundle.

%prep
%setup -q -n %{name}-%{version}

%build
LOCALBASE=/usr NICER=0 CFLAGS="%{optflags}" LDFLAGS="%{?__global_ldflags}" %{?_with_python3:PYTHON=python3} %{?_with_db_oracle:ORAHOME="$ORACLE_HOME"} %{!?_with_wolfssl_stir_shaken:STIR_SHAKEN_OPENSSL=true} %{__make} all %{?_smp_mflags} \
  exclude_modules="%EXCLUDE_MODULES" \
  cfg_target=%{_sysconfdir}/opensips/ \
  modules_prefix=%{buildroot}%{_prefix} \
  modules_dir=%{_lib}/%{name}/modules
LOCALBASE=/usr NICER=0 CFLAGS="%{optflags}" LDFLAGS="%{?__global_ldflags}" %{__make} modules-contrib %{?_smp_mflags} \
  modules="$(find modules-contrib -mindepth 1 -maxdepth 1 -type d -printf '%%f\n' | while read -r m; do case " %{SKIP_CONTRIB_MODULES} " in *" $m "*) ;; *) printf 'modules-contrib/%%s ' "$m" ;; esac; done)" \
  cfg_target=%{_sysconfdir}/opensips/ \
  modules_prefix=%{buildroot}%{_prefix} \
  modules_dir=%{_lib}/%{name}/modules

%install
%{__make} install LIBDIR=%{_lib} %{!?_with_wolfssl_stir_shaken:STIR_SHAKEN_OPENSSL=true} \
  exclude_modules="%EXCLUDE_MODULES" \
  basedir=%{buildroot} prefix=%{_prefix} \
  cfg_prefix=%{buildroot} \
  cfg_target=%{_sysconfdir}/opensips/ \
  modules_prefix=%{buildroot}/%{_prefix} \
  modules_dir=%{_lib}/%{name}/modules \
  DBTEXTON=yes # fixed dbtext documentation installation

%{__make} install-modules-files LIBDIR=%{_lib} \
  modules="$(find modules-contrib -mindepth 1 -maxdepth 1 -type d -printf '%%f\n' | while read -r m; do case " %{SKIP_CONTRIB_MODULES} " in *" $m "*) ;; *) printf 'modules-contrib/%%s ' "$m" ;; esac; done)" \
  basedir=%{buildroot} prefix=%{_prefix} \
  cfg_prefix=%{buildroot} cfg_target=%{_sysconfdir}/opensips/ \
  modules_prefix=%{buildroot}/%{_prefix} \
  modules_dir=%{_lib}/%{name}/modules \
  doc_dir=share/doc/%{name}

%if 0%{?_with_cachedb_redis:1}
%{__make} install-modules-dbschema LIBDIR=%{_lib} \
  modules="modules-contrib/db_redis" \
  basedir=%{buildroot} prefix=%{_prefix} \
  cfg_prefix=%{buildroot} cfg_target=%{_sysconfdir}/opensips/
%endif

# Generate the dependency-free contrib package manifest. Modules listed in
# STANDALONE_CONTRIB_MODULES must have opensips-module-contrib-<module>
# declarations and explicit package file lists below.
echo '%defattr(-,root,root,-)' > modules-contrib.files
for module_dir in modules-contrib/*; do
  test -f "$module_dir/Makefile" || continue
  module_name=$(basename "$module_dir")
  case " %{STANDALONE_CONTRIB_MODULES} %{SKIP_CONTRIB_MODULES} " in
    *" $module_name "*) continue ;;
  esac
  echo "%{_libdir}/opensips/modules/$module_name.so" >> modules-contrib.files
  if test -f "%{buildroot}%{_docdir}/%{name}/README.$module_name"; then
    echo "%%doc docdir/README.$module_name" >> modules-contrib.files
  fi
done

# clean some things
%if 0%{?el5}
rm -rf %{buildroot}/%{_libdir}/opensips/perl/OpenSIPS/VDB*
%endif
mkdir -p %{buildroot}/%{perl_vendorlib}
if [ -d "%{buildroot}/%{_prefix}/perl" ]; then
  # for fedora>=11
  mv %{buildroot}/%{_prefix}/perl/* \
    %{buildroot}/%{perl_vendorlib}/
else
  # for fedora<=10
  mv %{buildroot}/%{_libdir}/opensips/perl/* \
    %{buildroot}/%{perl_vendorlib}/
fi
mv %{buildroot}/%{_sysconfdir}/opensips/tls/README \
  %{buildroot}/%{_docdir}/opensips/README.tls
rm -f %{buildroot}%{_docdir}/opensips/INSTALL
mv %{buildroot}/%{_docdir}/opensips docdir
ln -sf mi_xmlrpc.so \
  %{buildroot}/%{_libdir}/opensips/modules/mi_xmlrpc_ng.so

%if 0%{?fedora} > 16 || 0%{?rhel} > 6
# install systemd files
install -D -m 0644 -p packaging/redhat_fedora/%{name}.service %{buildroot}%{_unitdir}/%{name}.service
install -D -m 0644 -p packaging/redhat_fedora/%{name}.tmpfiles.conf %{buildroot}%{_sysconfdir}/tmpfiles.d/%{name}.conf
mkdir -p %{buildroot}%{_localstatedir}/run/%{name}
%else
install -p -D -m 755 packaging/redhat_fedora/opensips.init %{buildroot}%{_initrddir}/opensips
%endif

#install sysconfig file
install -D -p -m 644 packaging/redhat_fedora/%{name}.sysconfig %{buildroot}%{_sysconfdir}/sysconfig/%{name}

%pre
getent group %{name} >/dev/null || groupadd -r %{name}
getent passwd %{name} >/dev/null || \
useradd -r -g %{name} -d %{_localstatedir}/run/%{name} -s /sbin/nologin \
-c "OpenSIPS SIP Server" %{name} 2>/dev/null || :

%post
%if 0%{?fedora} > 16 || 0%{?rhel} > 6
if [ $1 -eq 1 ] ; then
    # Initial installation
    /bin/systemctl daemon-reload >/dev/null 2>&1 || :
fi
%else
/sbin/chkconfig --add %{name}
%endif

%preun
%if 0%{?fedora} > 16 || 0%{?rhel} > 6
if [ $1 -eq 0 ] ; then
    # Package removal, not upgrade
    /bin/systemctl --no-reload disable %{name}.service > /dev/null 2>&1 || :
    /bin/systemctl stop %{name}.service > /dev/null 2>&1 || :
fi
%else
if [ $1 = 0 ]; then
    /sbin/service %{name} stop > /dev/null 2>&1
    /sbin/chkconfig --del %{name}
fi
%endif

%files
%{_sbindir}/opensips

%attr(750,%{name},%{name}) %dir %{_sysconfdir}/opensips
%attr(750,%{name},%{name}) %dir %{_sysconfdir}/opensips/tls
%attr(750,%{name},%{name}) %dir %{_sysconfdir}/opensips/tls/rootCA
%attr(750,%{name},%{name}) %dir %{_sysconfdir}/opensips/tls/rootCA/certs
%attr(750,%{name},%{name}) %dir %{_sysconfdir}/opensips/tls/rootCA/private
%attr(750,%{name},%{name}) %dir %{_sysconfdir}/opensips/tls/user
%dir %{_libdir}/opensips/
%dir %{_libdir}/opensips/modules/

%if 0%{?fedora} > 16 || 0%{?rhel} > 6
%{_unitdir}/%{name}.service
%{_sysconfdir}/tmpfiles.d/%{name}.conf
%dir %attr(0755, %{name}, %{name}) %{_localstatedir}/run/%{name}
%else
%attr(755,root,root) %{_initrddir}/opensips
%endif

%config(noreplace) %{_sysconfdir}/opensips/dictionary.opensips
%config(noreplace) %{_sysconfdir}/sysconfig/%{name}
%attr(640,%{name},%{name}) %config(noreplace) %{_sysconfdir}/opensips/opensips.cfg
%attr(640,%{name},%{name}) %config(noreplace) %{_sysconfdir}/opensips/scenario_callcenter.xml
# these files are just an examples so no need to restrict access to them
%config(noreplace) %{_sysconfdir}/opensips/tls/ca.conf
%config(noreplace) %{_sysconfdir}/opensips/tls/request.conf
%config(noreplace) %{_sysconfdir}/opensips/tls/rootCA/cacert.pem
%config(noreplace) %{_sysconfdir}/opensips/tls/rootCA/certs/01.pem
%config(noreplace) %{_sysconfdir}/opensips/tls/rootCA/index.txt
%config(noreplace) %{_sysconfdir}/opensips/tls/rootCA/private/cakey.pem
%config(noreplace) %{_sysconfdir}/opensips/tls/rootCA/serial
%config(noreplace) %{_sysconfdir}/opensips/tls/user.conf
%config(noreplace) %{_sysconfdir}/opensips/tls/user/user-calist.pem
%config(noreplace) %{_sysconfdir}/opensips/tls/user/user-cert.pem
%config(noreplace) %{_sysconfdir}/opensips/tls/user/user-cert_req.pem
%config(noreplace) %{_sysconfdir}/opensips/tls/user/user-privkey.pem

%dir %{_datadir}/opensips/
%dir %{_datadir}/opensips/dbtext/
%dir %{_datadir}/opensips/dbtext/opensips/
%dir %{_datadir}/opensips/examples/
%dir %{_datadir}/opensips/examples/templates/
%{_datadir}/opensips/dbtext/opensips/*
%{_datadir}/opensips/examples/templates/*.m4
%{_datadir}/opensips/examples/templates/README.md

%{_mandir}/man5/opensips.cfg.5*
%{_mandir}/man8/opensips.8*

%doc docdir/AUTHORS
%doc docdir/NEWS
%doc docdir/README
%doc COPYING

%files -n %{name}-modules-contrib -f modules-contrib.files

%{_libdir}/opensips/modules/acc.so
%{_libdir}/opensips/modules/alias_db.so
%{_libdir}/opensips/modules/auth_aaa.so
%{_libdir}/opensips/modules/auth_db.so
%{_libdir}/opensips/modules/sqlops.so
%{_libdir}/opensips/modules/b2b_entities.so
%{_libdir}/opensips/modules/b2b_logic.so
%{_libdir}/opensips/modules/b2b_sca.so
%{_libdir}/opensips/modules/b2b_sdp_demux.so
%{_libdir}/opensips/modules/benchmark.so
%{_libdir}/opensips/modules/cachedb_local.so
%{_libdir}/opensips/modules/cachedb_sql.so
%{_libdir}/opensips/modules/call_center.so
%{_libdir}/opensips/modules/call_control.so
%{_libdir}/opensips/modules/callops.so
%{_libdir}/opensips/modules/cfgutils.so
%{_libdir}/opensips/modules/clusterer.so
%{_libdir}/opensips/modules/config.so
%{_libdir}/opensips/modules/db_cachedb.so
%{_libdir}/opensips/modules/db_flatstore.so
%{_libdir}/opensips/modules/db_text.so
%{_libdir}/opensips/modules/db_virtual.so
%{_libdir}/opensips/modules/dialog.so
%{_libdir}/opensips/modules/dispatcher.so
%{_libdir}/opensips/modules/diversion.so
%{_libdir}/opensips/modules/dns_cache.so
%{_libdir}/opensips/modules/domain.so
%{_libdir}/opensips/modules/domainpolicy.so
%{_libdir}/opensips/modules/drouting.so
%{_libdir}/opensips/modules/enum.so
%{_libdir}/opensips/modules/event_datagram.so
%{_libdir}/opensips/modules/event_flatstore.so
%{_libdir}/opensips/modules/event_routing.so
%{_libdir}/opensips/modules/event_stream.so
%{_libdir}/opensips/modules/event_virtual.so
%{_libdir}/opensips/modules/event_xmlrpc.so
%{_libdir}/opensips/modules/example.so
%{_libdir}/opensips/modules/exec.so
%{_libdir}/opensips/modules/fraud_detection.so
%{_libdir}/opensips/modules/freeswitch.so
%{_libdir}/opensips/modules/freeswitch_scripting.so
%{_libdir}/opensips/modules/gflags.so
%{_libdir}/opensips/modules/group.so
%{_libdir}/opensips/modules/imc.so
%{_libdir}/opensips/modules/janus.so
%{_libdir}/opensips/modules/jsonrpc.so
%{_libdir}/opensips/modules/load_balancer.so
%{_libdir}/opensips/modules/mangler.so
%{_libdir}/opensips/modules/mathops.so
%{_libdir}/opensips/modules/maxfwd.so
%{_libdir}/opensips/modules/media_exchange.so
%{_libdir}/opensips/modules/mediaproxy.so
%{_libdir}/opensips/modules/mi_datagram.so
%{_libdir}/opensips/modules/mi_fifo.so
%{_libdir}/opensips/modules/mi_script.so
%{_libdir}/opensips/modules/mid_registrar.so
%{_libdir}/opensips/modules/mqueue.so
%{_libdir}/opensips/modules/msilo.so
%{_libdir}/opensips/modules/nat_traversal.so
%{_libdir}/opensips/modules/nathelper.so
%{_libdir}/opensips/modules/options.so
%{_libdir}/opensips/modules/path.so
%{_libdir}/opensips/modules/permissions.so
%{_libdir}/opensips/modules/pike.so
%{_libdir}/opensips/modules/proto_bin.so
%{_libdir}/opensips/modules/proto_bins.so
%{_libdir}/opensips/modules/proto_hep.so
%{_libdir}/opensips/modules/proto_ipsec.so
%{_libdir}/opensips/modules/proto_smpp.so
%{_libdir}/opensips/modules/proto_ws.so
%{_libdir}/opensips/modules/qos.so
%{_libdir}/opensips/modules/qrouting.so
%{_libdir}/opensips/modules/rate_cacher.so
%{_libdir}/opensips/modules/ratelimit.so
%{_libdir}/opensips/modules/registrar.so
%{_libdir}/opensips/modules/rr.so
%{_libdir}/opensips/modules/rtp_relay.so
%{_libdir}/opensips/modules/rtpengine.so
%{_libdir}/opensips/modules/rtpproxy.so
%{_libdir}/opensips/modules/script_helper.so
%{_libdir}/opensips/modules/signaling.so
%{_libdir}/opensips/modules/sip_i.so
%{_libdir}/opensips/modules/sipcapture.so
%{_libdir}/opensips/modules/sipmsgops.so
%{_libdir}/opensips/modules/status_report.so
%{_libdir}/opensips/modules/tracer.so
%{_libdir}/opensips/modules/sl.so
%{_libdir}/opensips/modules/sockets_mgm.so
%{_libdir}/opensips/modules/speeddial.so
%{_libdir}/opensips/modules/sql_cacher.so
%{_libdir}/opensips/modules/sst.so
%{_libdir}/opensips/modules/statistics.so
%{_libdir}/opensips/modules/stun.so
%{_libdir}/opensips/modules/tcp_mgm.so
%{_libdir}/opensips/modules/textops.so
%{_libdir}/opensips/modules/tm.so
%{_libdir}/opensips/modules/topology_hiding.so
%{_libdir}/opensips/modules/trie.so
%{_libdir}/opensips/modules/uac.so
%{_libdir}/opensips/modules/uac_redirect.so
%{_libdir}/opensips/modules/uac_registrant.so
%{_libdir}/opensips/modules/userblacklist.so
%{_libdir}/opensips/modules/usrloc.so

%doc docdir/README.acc
%doc docdir/README.alias_db
%doc docdir/README.auth_aaa
%doc docdir/README.auth_db
%doc docdir/README.sqlops
%doc docdir/README.b2b_entities
%doc docdir/README.b2b_logic
%doc docdir/README.b2b_sca
%doc docdir/README.b2b_sdp_demux
%doc docdir/README.benchmark
%doc docdir/README.cachedb_local
%doc docdir/README.cachedb_sql
%doc docdir/README.call_center
%doc docdir/README.call_control
%doc docdir/README.callops
%doc docdir/README.cfgutils
%doc docdir/README.clusterer
%doc docdir/README.config
%doc docdir/README.db_flatstore
%doc docdir/README.db_text
%doc docdir/README.db_virtual
%doc docdir/README.dialog
%doc docdir/README.dispatcher
%doc docdir/README.diversion
%doc docdir/README.dns_cache
%doc docdir/README.domain
%doc docdir/README.domainpolicy
%doc docdir/README.drouting
%doc docdir/README.enum
%doc docdir/README.event_datagram
%doc docdir/README.event_flatstore
%doc docdir/README.event_routing
%doc docdir/README.event_stream
%doc docdir/README.event_virtual
%doc docdir/README.event_xmlrpc
%doc docdir/README.example
%doc docdir/README.exec
%doc docdir/README.fraud_detection
%doc docdir/README.freeswitch
%doc docdir/README.freeswitch_scripting
%doc docdir/README.gflags
%doc docdir/README.group
%doc docdir/README.imc
%doc docdir/README.janus
%doc docdir/README.jsonrpc
%doc docdir/README.load_balancer
%doc docdir/README.mangler
%doc docdir/README.maxfwd
%doc docdir/README.media_exchange
%doc docdir/README.mediaproxy
%doc docdir/README.mi_datagram
%doc docdir/README.mi_fifo
%doc docdir/README.mi_script
%doc docdir/README.mid_registrar
%doc docdir/README.mqueue
%doc docdir/README.msilo
%doc docdir/README.nat_traversal
%doc docdir/README.nathelper
%doc docdir/README.options
%doc docdir/README.path
%doc docdir/README.permissions
%doc docdir/README.pike
%doc docdir/README.proto_bin
%doc docdir/README.proto_hep
%doc docdir/README.proto_ipsec
%doc docdir/README.proto_smpp
%doc docdir/README.proto_ws
%doc docdir/README.qos
%doc docdir/README.qrouting
%doc docdir/README.rate_cacher
%doc docdir/README.ratelimit
%doc docdir/README.registrar
%doc docdir/README.rr
%doc docdir/README.rtp_relay
%doc docdir/README.rtpengine
%doc docdir/README.rtpproxy
%doc docdir/README.signaling
%doc docdir/README.sip_i
%doc docdir/README.sipcapture
%doc docdir/README.sipmsgops
%doc docdir/README.status_report
%doc docdir/README.tracer
%doc docdir/README.sl
%doc docdir/README.sockets_mgm
%doc docdir/README.speeddial
%doc docdir/README.sql_cacher
%doc docdir/README.sst
%doc docdir/README.statistics
%doc docdir/README.stun
%doc docdir/README.tcp_mgm
%doc docdir/README.textops
%doc docdir/README.tls
%doc docdir/README.tm
%doc docdir/README.topology_hiding
%doc docdir/README.trie
%doc docdir/README.uac
%doc docdir/README.uac_redirect
%doc docdir/README.uac_registrant
%doc docdir/README.userblacklist
%doc docdir/README.usrloc

%files -n %{name}-module-contrib-http-health
%{_libdir}/opensips/modules/http_health.so
%doc docdir/README.http_health

%if 0%{?_with_nats:1}
%files -n %{name}-module-contrib-nats
%{_libdir}/opensips/modules/nats.so
%doc docdir/README.nats

%files -n %{name}-module-contrib-event-nats
%{_libdir}/opensips/modules/event_nats.so
%doc docdir/README.event_nats

%files -n %{name}-module-contrib-cachedb-nats
%{_libdir}/opensips/modules/cachedb_nats.so
%doc docdir/README.cachedb_nats

%files -n %{name}-module-contrib-cachedb-nats-fts
%{_libdir}/opensips/modules/cachedb_nats_fts.so
%doc docdir/README.cachedb_nats_fts

%files -n %{name}-module-contrib-nats-consumer
%{_libdir}/opensips/modules/nats_consumer.so
%doc docdir/README.nats_consumer
%endif

%if 0%{?_with_cachedb_redis:1}
%files -n %{name}-module-contrib-db-redis
%{_libdir}/opensips/modules/db_redis.so
%doc docdir/README.db_redis

%files -n %{name}-dbschema-redis
%dir %{_datadir}/opensips/redis
%{_datadir}/opensips/redis/*.redis
%{_datadir}/opensips/redis/README
%endif

%if 0%{?_with_auth_jwt:1}
%files -n %{name}-module-auth-jwt
%{_libdir}/opensips/modules/auth_jwt.so
%doc docdir/README.auth_jwt
%endif

%files -n %{name}-module-auth-web3
%{_libdir}/opensips/modules/auth_web3.so
%doc docdir/README.auth_web3

%files -n %{name}-module-auth
%{_libdir}/opensips/modules/auth.so
%doc docdir/README.auth

%files -n %{name}-module-auth-aka
%{_libdir}/opensips/modules/auth_aka.so
%doc docdir/README.auth_aka

%files -n %{name}-module-uac-auth
%{_libdir}/opensips/modules/uac_auth.so
%doc docdir/README.uac_auth
%files -n %{name}-module-db-berkeley-bin
%{_sbindir}/bdb_recover

%files -n %{name}-module-db-berkeley
%{_libdir}/opensips/modules/db_berkeley.so
%doc docdir/README.db_berkeley

%files -n %{name}-dbschema-berkeley
%dir %{_datadir}/opensips/db_berkeley
%dir %{_datadir}/opensips/db_berkeley/opensips
%{_datadir}/opensips/db_berkeley/opensips/*

%files -n %{name}-module-carrierroute
%{_libdir}/opensips/modules/carrierroute.so
%doc docdir/README.carrierroute

%if 0%{?_with_cachedb_cassandra:1}
%files -n %{name}-module-cachedb-cassandra
%{_libdir}/opensips/modules/cachedb_cassandra.so
%doc docdir/README.cachedb_cassandra
%endif

%files -n %{name}-module-cgrates
%{_libdir}/opensips/modules/cgrates.so
%doc docdir/README.cgrates

%files -n %{name}-module-compression
%{_libdir}/opensips/modules/compression.so
%doc docdir/README.compression

%if 0%{?_with_cachedb_couchbase:1}
%files -n %{name}-module-cachedb-couchbase
%{_libdir}/opensips/modules/cachedb_couchbase.so
%doc docdir/README.cachedb_couchbase
%endif

%files -n %{name}-module-cpl-c
%{_libdir}/opensips/modules/cpl_c.so
%doc docdir/README.cpl_c

%files -n %{name}-module-db-http
%{_libdir}/opensips/modules/db_http.so
%doc docdir/README.db_http

%files -n %{name}-module-dialplan
%{_libdir}/opensips/modules/dialplan.so
%doc docdir/README.dialplan

%if 0%{?_with_aaa_diameter:1}
%files -n %{name}-module-aaa-diameter
%{_libdir}/opensips/modules/aaa_diameter.so
%doc docdir/README.aaa_diameter

%files -n %{name}-module-aka-av-diameter
%{_libdir}/opensips/modules/aka_av_diameter.so
%doc docdir/README.aka_av_diameter
%endif

%files -n %{name}-module-emergency
%{_libdir}/opensips/modules/emergency.so
%doc docdir/README.emergency

%files -n %{name}-module-mmgeoip
%{_libdir}/opensips/modules/mmgeoip.so
%doc docdir/README.mmgeoip

%files -n %{name}-module-httpd
%{_libdir}/opensips/modules/httpd.so
%doc docdir/README.httpd

%files -n %{name}-module-mi-html
%{_libdir}/opensips/modules/mi_html.so
%doc docdir/README.mi_html

%files -n %{name}-module-mi-http
%{_libdir}/opensips/modules/mi_http.so
%doc docdir/README.mi_http

%files -n %{name}-module-pi-http
%{_libdir}/opensips/modules/pi_http.so
%{_datadir}/opensips/pi/*
%doc docdir/README.pi_http
%files -n %{name}-module-identity
%{_libdir}/opensips/modules/identity.so
%doc docdir/README.identity

%files -n %{name}-module-proto-ipsec
%{_libdir}/opensips/modules/proto_ipsec.so
%doc docdir/README.proto_ipsec

%files -n %{name}-module-jabber
%{_libdir}/opensips/modules/jabber.so
%doc docdir/README.jabber

%files -n %{name}-module-json
%{_libdir}/opensips/modules/json.so
%doc docdir/README.json

%files -n %{name}-module-event-kafka
%{_libdir}/opensips/modules/event_kafka.so
%doc docdir/README.event_kafka

%files -n %{name}-module-h350
%{_libdir}/opensips/modules/h350.so
%doc docdir/README.h350

%files -n %{name}-module-ldap
%{_libdir}/opensips/modules/ldap.so
%doc docdir/README.ldap
%files -n %{name}-module-lua
%{_libdir}/opensips/modules/lua.so
%doc docdir/README.lua

%files -n %{name}-module-cachedb-memcached
%{_libdir}/opensips/modules/cachedb_memcached.so
%doc docdir/README.cachedb_memcached

%if 0%{?_with_cachedb_mongodb:1}
%files -n %{name}-module-cachedb-mongodb
%{_libdir}/opensips/modules/cachedb_mongodb.so
%doc docdir/README.cachedb_mongodb
%endif

%files -n %{name}-module-msrp-gateway
%{_libdir}/opensips/modules/msrp_gateway.so
%doc docdir/README.msrp_gateway

%files -n %{name}-module-msrp-relay
%{_libdir}/opensips/modules/msrp_relay.so
%doc docdir/README.msrp_relay

%files -n %{name}-module-msrp-ua
%{_libdir}/opensips/modules/msrp_ua.so
%doc docdir/README.msrp_ua

%files -n %{name}-module-proto-msrp
%{_libdir}/opensips/modules/proto_msrp.so
%doc docdir/README.proto_msrp
%files -n %{name}-module-db-mysql
%{_libdir}/opensips/modules/db_mysql.so
%doc docdir/README.db_mysql

%files -n %{name}-dbschema-mysql
%dir %{_datadir}/opensips/mysql
%{_datadir}/opensips/mysql/*.sql

%if 0%{?_with_db_oracle:1}
%files -n %{name}-module-db-oracle
%{_sbindir}/opensips_orasel
%{_libdir}/opensips/modules/db_oracle.so
%dir %{_datadir}/opensips/oracle
%{_datadir}/opensips/oracle/*
%doc docdir/README.db_oracle
%endif

%if 0%{?_with_opentelemetry:1}
%files -n %{name}-module-opentelemetry
%{_libdir}/opensips/modules/opentelemetry.so
%doc docdir/README.opentelemetry
%endif

%if 0%{?_with_osp:1}
%files -n %{name}-module-osp
%{_libdir}/opensips/modules/osp.so
%doc docdir/README.osp
%endif

%files -n %{name}-module-perl
%dir %{perl_vendorlib}/OpenSIPS
%dir %{perl_vendorlib}/OpenSIPS/LDAPUtils
%dir %{perl_vendorlib}/OpenSIPS/Utils
%{_libdir}/opensips/modules/perl.so
%{perl_vendorlib}/OpenSIPS.pm
%{perl_vendorlib}/OpenSIPS/Constants.pm
%{perl_vendorlib}/OpenSIPS/LDAPUtils/LDAPConf.pm
%{perl_vendorlib}/OpenSIPS/LDAPUtils/LDAPConnection.pm
%{perl_vendorlib}/OpenSIPS/Message.pm
%{perl_vendorlib}/OpenSIPS/Utils/PhoneNumbers.pm
%{perl_vendorlib}/OpenSIPS/Utils/Debug.pm
%doc docdir/README.perl

%if 0%{!?_without_db_perlvdb:1}
%files -n %{name}-module-db-perlvdb
%dir %{perl_vendorlib}/OpenSIPS/VDB
%dir %{perl_vendorlib}/OpenSIPS/VDB/Adapter
%{_libdir}/opensips/modules/db_perlvdb.so
%{perl_vendorlib}/OpenSIPS/VDB.pm
%{perl_vendorlib}/OpenSIPS/VDB/Adapter/AccountingSIPtrace.pm
%{perl_vendorlib}/OpenSIPS/VDB/Adapter/Alias.pm
%{perl_vendorlib}/OpenSIPS/VDB/Adapter/Auth.pm
%{perl_vendorlib}/OpenSIPS/VDB/Adapter/Describe.pm
%{perl_vendorlib}/OpenSIPS/VDB/Adapter/Speeddial.pm
%{perl_vendorlib}/OpenSIPS/VDB/Adapter/TableVersions.pm
%{perl_vendorlib}/OpenSIPS/VDB/Column.pm
%{perl_vendorlib}/OpenSIPS/VDB/Pair.pm
%{perl_vendorlib}/OpenSIPS/VDB/ReqCond.pm
%{perl_vendorlib}/OpenSIPS/VDB/Result.pm
%{perl_vendorlib}/OpenSIPS/VDB/VTab.pm
%{perl_vendorlib}/OpenSIPS/VDB/Value.pm
%doc docdir/README.db_perlvdb
%endif
%files -n %{name}-module-db-postgres
%{_libdir}/opensips/modules/db_postgres.so
%doc docdir/README.db_postgres

%files -n %{name}-dbschema-postgres
%dir %{_datadir}/opensips/postgres
%{_datadir}/opensips/postgres/*.sql

%files -n %{name}-module-presence
%{_libdir}/opensips/modules/presence.so
%doc docdir/README.presence

%files -n %{name}-module-presence-callinfo
%{_libdir}/opensips/modules/presence_callinfo.so
%doc docdir/README.presence_callinfo

%files -n %{name}-module-presence-dialoginfo
%{_libdir}/opensips/modules/presence_dialoginfo.so
%doc docdir/README.presence_dialoginfo

%files -n %{name}-module-presence-dfks
%{_libdir}/opensips/modules/presence_dfks.so
%doc docdir/README.presence_dfks

%files -n %{name}-module-presence-reginfo
%{_libdir}/opensips/modules/presence_reginfo.so
%doc docdir/README.presence_reginfo

%files -n %{name}-module-presence-mwi
%{_libdir}/opensips/modules/presence_mwi.so
%doc docdir/README.presence_mwi

%files -n %{name}-module-presence-xcapdiff
%{_libdir}/opensips/modules/presence_xcapdiff.so
%doc docdir/README.presence_xcapdiff

%files -n %{name}-module-presence-xml
%{_libdir}/opensips/modules/presence_xml.so
%doc docdir/README.presence_xml

%files -n %{name}-module-pua
%{_libdir}/opensips/modules/pua.so
%doc docdir/README.pua

%files -n %{name}-module-pua-bla
%{_libdir}/opensips/modules/pua_bla.so
%doc docdir/README.pua_bla

%files -n %{name}-module-pua-dialoginfo
%{_libdir}/opensips/modules/pua_dialoginfo.so
%doc docdir/README.pua_dialoginfo

%files -n %{name}-module-pua-mi
%{_libdir}/opensips/modules/pua_mi.so
%doc docdir/README.pua_mi

%files -n %{name}-module-pua-reginfo
%{_libdir}/opensips/modules/pua_reginfo.so
%doc docdir/README.pua_reginfo

%files -n %{name}-module-pua-usrloc
%{_libdir}/opensips/modules/pua_usrloc.so
%doc docdir/README.pua_usrloc

%files -n %{name}-module-pua-xmpp
%{_libdir}/opensips/modules/pua_xmpp.so
%doc docdir/README.pua_xmpp

%files -n %{name}-module-rls
%{_libdir}/opensips/modules/rls.so
%doc docdir/README.rls

%files -n %{name}-module-xcap
%{_libdir}/opensips/modules/xcap.so
%doc docdir/README.xcap

%files -n %{name}-module-xcap-client
%{_libdir}/opensips/modules/xcap_client.so
%doc docdir/README.xcap_client
%files -n %{name}-module-prometheus
%{_libdir}/opensips/modules/prometheus.so
%doc docdir/README.prometheus

%files -n %{name}-module-python
%{_libdir}/opensips/modules/python.so
%doc docdir/README.python

%files -n %{name}-module-event-rabbitmq
%{_libdir}/opensips/modules/event_rabbitmq.so
%doc docdir/README.event_rabbitmq

%files -n %{name}-module-rabbitmq-consumer
%{_libdir}/opensips/modules/rabbitmq_consumer.so
%doc docdir/README.rabbitmq_consumer
%files -n %{name}-module-peering
%{_libdir}/opensips/modules/peering.so
%doc docdir/README.peering

%files -n %{name}-module-aaa-radius
%{_libdir}/opensips/modules/aaa_radius.so
%doc docdir/README.aaa_radius
%if 0%{?_with_cachedb_redis:1}
%files -n %{name}-module-cachedb-redis
%{_libdir}/opensips/modules/cachedb_redis.so
%doc docdir/README.cachedb_redis
%endif

%files -n %{name}-module-regex
%{_libdir}/opensips/modules/regex.so
%doc docdir/README.regex

%files -n %{name}-module-rest-client
%{_libdir}/opensips/modules/rest_client.so
%doc docdir/README.rest_client

%files -n %{name}-module-proto-sctp
%{_libdir}/opensips/modules/proto_sctp.so
%doc docdir/README.proto_sctp

%files -n %{name}-module-siprec
%{_libdir}/opensips/modules/siprec.so
%doc docdir/README.siprec

%if 0%{?_with_sngtc:1}
%files -n %{name}-module-sngtc
%{_libdir}/opensips/modules/sngtc.so
%doc docdir/README.sngtc
%endif

%if 0%{!?_without_snmpstats:1}
%files -n %{name}-module-snmpstats
%{_libdir}/opensips/modules/snmpstats.so
%doc docdir/README.snmpstats
%dir %{_datadir}/snmp
%dir %{_datadir}/snmp/mibs
%{_datadir}/snmp/mibs/OPENSER-MIB
%{_datadir}/snmp/mibs/OPENSER-REG-MIB
%{_datadir}/snmp/mibs/OPENSER-SIP-COMMON-MIB
%{_datadir}/snmp/mibs/OPENSER-SIP-SERVER-MIB
%{_datadir}/snmp/mibs/OPENSER-TC
%endif

%files -n %{name}-module-db-sqlite
%{_libdir}/opensips/modules/db_sqlite.so
%doc docdir/README.db_sqlite

%files -n %{name}-dbschema-sqlite
%dir %{_datadir}/opensips/sqlite
%{_datadir}/opensips/sqlite/*.sql

%files -n %{name}-module-stir-shaken
%{_libdir}/opensips/modules/stir_shaken.so
%doc docdir/README.stir_shaken

%files -n %{name}-module-tls-openssl
%{_libdir}/opensips/modules/tls_openssl.so
%doc docdir/README.tls_openssl

%if 0%{?_with_wolfssl:1}
%files -n %{name}-module-tls-wolfssl
%{_libdir}/opensips/modules/tls_wolfssl.so
%doc docdir/README.tls_wolfssl
%endif

%files -n %{name}-module-proto-tls
%{_libdir}/opensips/modules/proto_tls.so
%doc docdir/README.proto_tls

%files -n %{name}-module-tls-mgm
%{_libdir}/opensips/modules/tls_mgm.so
%doc docdir/README.tls_mgm

%files -n %{name}-module-db-unixodbc
%{_libdir}/opensips/modules/db_unixodbc.so
%doc docdir/README.db_unixodbc

%files -n %{name}-module-uuid
%{_libdir}/opensips/modules/uuid.so
%doc docdir/README.uuid

%files -n %{name}-module-proto-wss
%{_libdir}/opensips/modules/proto_wss.so
%doc docdir/README.proto_wss

%files -n %{name}-module-xml
%{_libdir}/opensips/modules/xml.so
%doc docdir/README.xml

%files -n %{name}-module-mi-xmlrpc
%{_libdir}/opensips/modules/mi_xmlrpc.so
%{_libdir}/opensips/modules/mi_xmlrpc_ng.so
%doc docdir/README.mi_xmlrpc

%files -n %{name}-module-xmpp
%{_libdir}/opensips/modules/xmpp.so
%doc docdir/README.xmpp



# Transitional aliases and bundle metapackages contain no files.
%files berkeley-bin
%files berkeley-dbschema
%files mysql-dbschema
%files postgres-dbschema
%files sqlite-dbschema
%if 0%{?_with_auth_jwt:1}
%files auth-jwt-module
%endif
%files auth-web3-module
%files auth-modules
%files berkeley-module
%files carrierroute-module
%if 0%{?_with_cachedb_cassandra:1}
%files cassandra-module
%endif
%files cgrates-module
%files compression-module
%if 0%{?_with_cachedb_couchbase:1}
%files couchbase-module
%endif
%files cpl-module
%files dbhttp-module
%files dialplan-module
%if 0%{?_with_aaa_diameter:1}
%files diameter-module
%endif
%files emergency-module
%files geoip-module
%files http-modules
%files identity-module
%files ipsec-module
%files jabber-module
%files json-module
%files kafka-module
%files ldap-modules
%files lua-module
%files memcached-module
%if 0%{?_with_cachedb_mongodb:1}
%files mongodb-module
%endif
%files msrp-modules
%files mysql-module
%if 0%{?_with_db_oracle:1}
%files oracle-module
%endif
%if 0%{?_with_opentelemetry:1}
%files opentelemetry-module
%endif
%if 0%{?_with_osp:1}
%files osp-module
%endif
%files perl-modules
%files postgres-module
%files presence-modules
%files prometheus-module
%files python-module
%files rabbitmq-modules
%files radius-modules
%if 0%{?_with_cachedb_redis:1}
%files redis-module
%endif
%files regex-module
%files restclient-module
%files sctp-module
%files siprec-module
%if 0%{?_with_sngtc:1}
%files sngtc-module
%endif
%if 0%{!?_without_snmpstats:1}
%files snmpstats-module
%endif
%files sqlite-module
%files stir-shaken-module
%files tls-openssl-module
%if 0%{?_with_wolfssl:1}
%files tls-wolfssl-module
%endif
%files tls-module
%files tlsmgm-module
%files unixodbc-module
%files uuid-module
%files wss-module
%files xml-module
%files xmlrpc-module
%files xmpp-module
%files -n %{name}-modules-auth
%if 0%{?_with_aaa_diameter:1}
%files -n %{name}-modules-diameter
%endif
%files -n %{name}-modules-http
%files -n %{name}-modules-ldap
%files -n %{name}-modules-msrp
%files -n %{name}-modules-perl
%files -n %{name}-modules-presence
%files -n %{name}-modules-rabbitmq
%files -n %{name}-modules-radius

%changelog
* Tue Oct 13 2026 Razvan Crainea <razvan@opensips.org> - 4.0.0-1
- New module: auth_web3
- Rename module packages and preserve the old names as transitional aliases

* Wed May 14 2025 Razvan Crainea <razvan@opensips.org> - 3.6.0-1
- New module: config

* Tue May 13 2025 Razvan Crainea <razvan@opensips.org> - 3.6.0-1
- New module: sockets_mgm

* Tue Mar 11 2025 Razvan Crainea <razvan@opensips.org> - 3.6.0-1
- New module: janus

* Thu Jan 16 2025 Razvan Crainea <razvan@opensips.org> - 3.6.0-1
- New module: trie

* Mon Aug 19 2024 Razvan Crainea <razvan@opensips.org> - 3.6.0-1
- Replace deprecated dependency for radius modules

* Sat May 18 2024 Nick Altmann <nick@altmann.pro> - 3.5.0-1
- Specification updated for opensips 3.5
- New modules: aka_av_diameter, auth_aka, mqueue, presence_reginfo, proto_ipsec, pua_reginfo

* Thu May 18 2023 Nick Altmann <nick@altmann.pro> - 3.4.0-1
- Specification updated for opensips 3.4

* Wed May 18 2022 Nick Altmann <nick@altmann.pro> - 3.3.0-1
- Specification updated for opensips 3.3
- New modules: b2b_sdp_demux, msrp_gateway, msrp_relay, msrp_ua, proto_msrp, status_report, tcp_mgm
- New packages: msrp-modules
- Removed modules: b2b_logic_xml
- Removed packages: b2bua-module

* Thu May 27 2021 Nick Altmann <nick@altmann.pro> - 3.2.0-1
- Specification updated for opensips 3.2
- New modules: aaa_diameter, b2b_logic, event_kafka, prometeus, rtp_relay, tls_openssl, tls_wolfssl
- New packages: aaa-diameter-module, kafka-module, prometeus-module, tls-openssl-module, tls-wolfssl-module
- Obsoleted modules: b2b_logic_xml

* Fri Feb 26 2021 Razvan Crainea <razvan@opensips.org> - 3.2.0-1
- New modules: prometheus

* Tue Feb 11 2020 Nick Altmann <nick.altmann@gmail.com> - 3.1.0-1
- Specification updated for opensips 3.1
- New modules: b2b_logic_xml, callops, media_exchange, presence_dfks,
  qrouting, rabbitmq_consumer, rate_cacher, stir_shaken, uuid
- New package: stir-shaken-module
- Obsoleted modules: seas, sms
- Renamed: event_jsonrpc -> event_stream
- Removed: opensipsunix, osipsconsole, opensipsctl, opensipsdbctl

* Thu Apr 11 2019 Nick Altmann <nick.altmann@gmail.com> - 3.0.0-1
- Specification updated for opensips 3.0
- Package names and layout were changed similar to debian packaging

* Wed Mar 28 2018 Nick Altmann <nick.altmann@gmail.com> - 2.4.0-1
- Specification updated for opensips 2.4
- New packages: event_jsonrpc, jsonrpc, siprec

* Mon Mar 06 2017 Nick Altmann <nick.altmann@gmail.com> - 2.3.0-1
- Specification updated for opensips 2.3
- New packages: event_routing, freeswitch, mid_registrar, sip_i, xml
- Enabled packages: cachedb_mongodb, lua
- Renamed packages: memcached -> cachedb_memcached, redis -> cachedb_redis,
  unixodbc -> db_unixodbc, xmlrpc -> mi_xmlrpc
- Added possibility to build unsupported modules (from obsolete .spec):
  cachedb_cassandra, cachedb_couchbase,
  cachedb_mongodb, osp, sngtc

* Wed Jan 20 2016 Nick Altmann <nick.altmann@gmail.com> - 2.2.0-1
- Specification updated for opensips 2.2
- New packages: db_sqlite, clusterer, event_flatstore,
  event_virtual, proto_bin, proto_hep, proto_wss, sql_cacher
- Renamed packages: mysql -> db_mysql, postgres -> db_postgres,
  cpl-c -> cpl_c

* Sat Mar 14 2015 Nick Altmann <nick.altmann@gmail.com> - 2.1.0-1
- Specification updated for opensips 2.1
- Removed packages: auth_diameter, tlsops
- New packages: compression, emergency, fraud_detection,
  proto_sctp, proto_tls, proto_ws, rtpengine, topology_hiding

* Fri Mar 21 2014 Nick Altmann <nick.altmann@gmail.com> - 1.11.0-1
- Update to 1.11.0

* Tue Jul 30 2013 Nick Altmann <nick.altmann@gmail.com> - 1.10.0-1
- Update to 1.10.0

* Wed May 22 2013 Nick Altmann <nick.altmann@gmail.com> - 1.9.1-1
- Rebuild specification, add new modules and dependencies

* Tue Jan 22 2013 Peter Lemenkov <lemenkov@gmail.com> - 1.8.2-3
- Revert systemd macros

* Thu Jan 10 2013 Peter Lemenkov <lemenkov@gmail.com> - 1.8.2-2
- Allow rtpproxy module to accept avps
- Few bugfixes

* Tue Nov 06 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.8.2-1
- Ver. 1.8.2 (Bugfix release)

* Sat Sep 22 2012  Remi Collet <remi@fedoraproject.org> - 1.8.1-3
- rebuild against libmemcached.so.11 without SASL

* Fri Aug 17 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.8.1-2
- Enabled json module
- Enabled xmlrpc module
- Enabled cachedb_memcached module on EL5, EL6
- Enabled cachedb_redis module on EL6

* Wed Aug 15 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.8.1-1
- Ver. 1.8.1
- Dropped all upstreamed patches

* Fri Jul 20 2012 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 1.8.0-3
- Rebuilt for https://fedoraproject.org/wiki/Fedora_18_Mass_Rebuild

* Mon Jul 09 2012 Petr Pisar <ppisar@redhat.com> - 1.8.0-2
- Perl 5.16 rebuild

* Tue Jul 03 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.8.0-1
- update to 1.8.0

* Fri Jun 08 2012 Petr Pisar <ppisar@redhat.com> - 1.7.2-8
- Perl 5.16 rebuild

* Sat May 12 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.7.2-7
- Change %%define to %%global

* Sat May 12 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.7.2-6
- Added missing docs

* Fri May 11 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.7.2-5
- Fixed conditional building with Oracle DB

* Sat Apr 28 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.7.2-4
- Fixes for systemd unit

* Sun Apr 22 2012  Remi Collet <remi@fedoraproject.org> - 1.7.2-3
- rebuild against libmemcached.so.10

* Thu Apr 19 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.7.2-2
- Fix building on EPEL

* Thu Apr 19 2012 Peter Lemenkov <lemenkov@gmail.com> - 1.7.2-1
- update to 1.7.2 (bugfix release).
- enable systemd support where possible

* Fri Apr 13 2012 Jindrich Novy <jnovy@redhat.com> - 1.7.1-6
- rebuild against new librpm and libdb

* Sat Mar 03 2012  Remi Collet <remi@fedoraproject.org> - 1.7.1-5
- rebuild against libmemcached.so.9

* Fri Feb 10 2012 Petr Pisar <ppisar@redhat.com> - 1.7.1-4
- Rebuild against PCRE 8.30

* Fri Jan 13 2012 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 1.7.1-3
- Rebuilt for https://fedoraproject.org/wiki/Fedora_17_Mass_Rebuild

* Thu Dec 01 2011 John Khvatov <ivaxer@fedoraproject.org> - 1.7.1-2
- upstream tarball rebuild

* Thu Nov 24 2011 John Khvatov <ivaxer@fedoraproject.org> - 1.7.1-1
- update to 1.7.1 (bugfix release).

* Mon Nov 07 2011 John Khvatov <ivaxer@fedoraproject.org> - 1.7.0-1
- update to 1.7.0
- dropped upstreamed patches
- added new modules: event_datagram and python
- removed lcr module

* Sat Sep 17 2011  Remi Collet <remi@fedoraproject.org> - 1.6.4-13
- rebuild against libmemcached.so.8

* Mon Aug 22 2011 John Khvatov <ivaxer@fedoraproject.org> - 1.6.4-12
- rebuild against new libnetsnmp

* Thu Jul 21 2011 Petr Sabata <contyk@redhat.com> - 1.6.4-11
- Perl mass rebuild

* Wed Jul 20 2011 Petr Sabata <contyk@redhat.com> - 1.6.4-10
- Perl mass rebuild

* Mon Jul 11 2011 Peter Lemenkov <lemenkov@gmail.com> - 1.6.4-9
- Updated init-script

* Mon Jul 11 2011 Peter Lemenkov <lemenkov@gmail.com> - 1.6.4-8
- Upstream re-released traball with several new patches (API compatible)

* Fri Jun 17 2011 Marcela Mašláňová <mmaslano@redhat.com> - 1.6.4-7
- Perl mass rebuild

* Wed Mar 23 2011 Dan Horák <dan@danny.cz> - 1.6.4-6
- rebuilt for mysql 5.5.10 (soname bump in libmysqlclient)

* Tue Feb 08 2011 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 1.6.4-5
- Rebuilt for https://fedoraproject.org/wiki/Fedora_15_Mass_Rebuild

* Wed Dec 22 2010 John Khvatov <ivaxer@fedoraproject.org> - 1.6.4-1
- dropped upstreamed patch (opensips-build.patch)
- update to 1.6.4
- added new module: presence_callinfo

* Sat Oct 30 2010 John Khvatov <ivaxer@fedoraproject.org> - 1.6.3-4
- rebuild against new libnetsnmp

* Wed Oct 06 2010 Remi Collet <fedora@famillecollet.com> - 1.6.3-3
- rebuilt against new libmemcached

* Wed Sep 08 2010 Dan Horák <dan[at]danny.cz> - 1.6.3-2
- fix a build issue

* Thu Aug 12 2010 John Khvatov <ivaxer@gmail.com> - 1.6.3-1
- update to 1.6.3

* Wed Aug 11 2010 David Malcolm <dmalcolm@redhat.com> - 1.6.2-5
- recompiling .py files against Python 2.7 (rhbz#623343)

* Tue Jun 01 2010 Marcela Maslanova <mmaslano@redhat.com> - 1.6.2-4
- Mass rebuild with perl-5.12.0

* Wed May 05 2010 Remi Collet <fedora@famillecollet.com> - 1.6.2-3
- rebuilt against new libmemcached

* Thu Apr 15 2010 John Khvatov <ivaxer@fedoraproject.org> - 1.6.2-2
- Disabled build of the memcached subpackage for EPEL

* Thu Apr 15 2010 John Khvatov <ivaxer@fedoraproject.org> - 1.6.2-1
- Updated to 1.6.2

* Sun Feb 07 2010 Remi Collet <fedora@famillecollet.com> - 1.6.1-2
- rebuilt against new libmemcached

* Tue Dec 22 2009 John Khvatov <ivaxer@fedoraproject.org> - 1.6.1-1
- Updated to 1.6.1
- Dropped upstreamed patches

* Wed Nov 04 2009 John Khvatov <ivaxer@fedoraproject.org> - 1.6.0-4
- Fixed typo: pia_mi to pua_mi in presence_xcapdiff dependencies

* Tue Nov 03 2009 John Khvatov <ivaxer@fedoraproject.org> - 1.6.0-3
- Added patch for compatibility with new openssl

* Thu Oct 29 2009 John Khvatov <ivaxer@fedoraproject.org> - 1.6.0-2
- Added patch for init script to fix malformed comment block
- Added COPYING file
- Fixed not-capitalized summory of memcached subpackage

* Mon Oct 19 2009 John Khvatov <ivaxer@fedoraproject.org> - 1.6.0-1
- Created new package from openser package
- Upgrade to OpenSIPS 1.6
- New modules
- Added osipconsole tool

* Tue Aug 25 2009 Tomas Mraz <tmraz@redhat.com> - 1.3.4-8
- rebuilt with new openssl

* Sat Jul 25 2009 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 1.3.4-7
- Rebuilt for https://fedoraproject.org/wiki/Fedora_12_Mass_Rebuild

* Mon Mar 02 2009 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> - 1.3.4-6
- allow build of this package on fedora<=10

* Sat Feb 28 2009 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> - 1.3.4-5
- fix module path

* Sat Feb 28 2009 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> - 1.3.4-3
- addedd subversion build dependency to avoid svnversion error messages
- fixed installation of perl modules in rawhide

* Fri Jan 23 2009 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.3.4-2
- Rebuild for new mysql.

* Mon Dec  8 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.4-1
- Ver. 1.3.4
- Added sysconfig-file

* Thu Aug 28 2008 Michael Schwendt <mschwendt@fedoraproject.org> - 1.3.3-3
- Include lots of unowned directories.

* Thu Aug 28 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.3-2
- Removed dialplan and drouting modules from upstream

* Thu Aug 28 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.3-1
- Ver. 1.3.3
- Dropped upstreamed patch

* Mon Aug 11 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.2-5
- Typo fix

* Mon Aug 11 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.2-4
- Fix build with --fuzz=0

* Mon Aug 11 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.2-3
- Fixed urls
- Restricted access to openser.cfg and openserctl.cfg
- Service won't start by default (BZ# 441297)

* Fri May 16 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.2-2
- New modules - dialplan and drouting (this one still has no README)

* Thu May 15 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.2-1
- Ver. 1.3.2

* Tue Mar 18 2008 Tom "spot" Callaway <tcallawa@redhat.com> - 1.3.1-3
- add Requires for versioned perl (libperl.so)
- drop silly file Requires

* Fri Mar 14 2008 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> - 1.3.1-2
- removed perl patch, which is not necessary

* Thu Mar 13 2008 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> - 1.3.1-1
- update to upstream
- removed obsolete patches

* Fri Mar  7 2008 Tom "spot" Callaway <tcallawa@redhat.com> - 1.3.0-12
- patch perl code to use PERL_SYS_INIT3_BODY

* Fri Mar  7 2008 Tom "spot" Callaway <tcallawa@redhat.com> - 1.3.0-11
- fix perl build requires

* Thu Mar 06 2008 Tom "spot" Callaway <tcallawa@redhat.com> - 1.3.0-10
- Rebuild for new perl

* Sat Feb 23 2008 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.3.0-9
- ia64 build fix

* Sat Feb  9 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.0-8.1
- typo fix

* Sat Feb  9 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.0-8
- Rebuild for GCC 4.3

* Sat Jan 26 2008 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.3.0-7
- Updated syntax error in default config

* Sat Jan 26 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.0-5
- Merge of acc module into main package

* Fri Jan 25 2008 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.3.0-4
- modify and apply forgotten patch4

* Thu Jan 17 2008 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.3.0-2
- removed openser.init and replaced by upstream version
- fixed configuration path for openserdbctl (#428799)

* Sun Jan 13 2008 Peter Lemenkov <lemenkov@gmail.com> 1.3.0-1.4
- 4th try to remove lm_sensors-devel from EL-[45] at ppc{64}

* Thu Dec 13 2007 Peter Lemenkov <lemenkov@gmail.com> 1.3.0-1
- Final ver. 1.3.0
- Removed some leftovers from spec-file

* Wed Dec 12 2007 Peter Lemenkov <lemenkov@gmail.com> 1.3.0-0.1.pre1
- Latest snapshot - 1.3.0pre1

* Mon Dec 10 2007 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.2.2-11
- added ETCDIR into openserctlrc (need openser-1.3 to work)

* Mon Sep 24 2007 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.2.2-10
- perl scripts moved to perl_vendorlib directory
- added LDAPUtils and Utils subdirectories
- changed perl module BuildRequires

* Mon Sep 24 2007 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.2.2-9
- added reload section to init script
- init script specified with initrddir macro
- documentation converted to UTF-8
- added doc macro for documentation
- documentation moved do proper place (/usr/share/doc/NAME-VERSION/)
- which removed from BuildRequires, it's in guidelines exceptions
- unixodbc subpackage summary update

* Thu Sep  6 2007 Peter Lemenkov <lemenkov@gmail.com> 1.2.2-8
- Added another one missing BR - which (needs by snmpstats module)
- Cosmetic: dropped commented out 'Requires'

* Thu Sep 06 2007 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.2.2-7
- added attr macro for init script
- added -p to install arguments to preserve timestamp
- parallel make used

* Sun Aug 26 2007 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.2.2-6
- Fedora Core 6 build updates
- changed attributes for openser.init to be rpmlint more silent

* Sun Aug 26 2007 Peter Lemenkov <lemenkov@gmail.com> 1.2.2-5
- fixed paths for openssl libs and includes

* Sun Aug 26 2007 Peter Lemenkov <lemenkov@gmail.com> 1.2.2-4
- Introduced acc and acc_radius modules (Jan Ondrej)
- Dropped radius_accounting condition

* Sat Aug 25 2007 Peter Lemenkov <lemenkov@gmail.com> 1.2.2-3
- Changed license according to Fedora's policy
- Make rpmlint more silent

* Fri Aug 24 2007 Jan ONDREJ (SAL) <ondrejj(at)salstar.sk> 1.2.2-2
- added openser.init script
- removed Patch0: openser--Makefile.diff and updated build section
- spec file is 80 characters wide
- added radius_accounting condition

* Wed Aug 22 2007 Peter Lemenkov <lemenkov@gmail.com> 1.2.2-1
- Ver. 1.2.2

* Tue Jul 24 2007 Peter Lemenkov <lemenkov@gmail.com> 1.2.1-1
- Initial spec.
