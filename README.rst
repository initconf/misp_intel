===========================================================================
MISP Intel - Zeek Threat Intelligence Integration
===========================================================================

Zeek package for ingesting MISP (Malware Information Sharing Platform)
threat intelligence feeds and logging matches in a structured JSON format
suitable for SOC/SIEM consumption.

Features
--------

1. Reads and digests MISP-exported intel files into Zeek's Intel framework
2. Logs intel hits as JSON in ``misp.log`` with:
   - Defanged IP addresses for safe display in tickets
   - Human-readable byte counts
   - RFC3339 nanosecond timestamps
   - Connection context (protocol, ports, bytes up/down)
3. Filters noise: MISP sources only, one record a day per local host and
   indicator, byte threshold, source-based exclusion, local-only originator
4. Cluster-aware: the match is sent to the worker that saw the connection,
   which formats the record when the connection ends
5. Operational alerts: a notice when a feed cannot be read

Supported Indicator Types
-------------------------

- Domains (``Intel::DOMAIN``)
- Hostnames
- IP addresses - source and destination (``Intel::ADDR``)
- JA3 fingerprints (``Intel::JA3``)
- File hashes: MD5, SHA1, SHA256, SHA512 (``Intel::FILE_HASH``)
- URLs (``Intel::URL``)

Installation
------------

Via ``zkg`` (recommended)::

    zkg install https://github.com/initconf/misp_intel

Or load directly in ``local.zeek``::

    @load misp_intel/scripts

Configuration
-------------

All configuration is done via ``redef`` in your ``local.zeek``.

**Feed files** (required). The package reads no files by itself; name
your MISP exports in ``Intel::read_files``::

    redef Intel::read_files += {
        "/path/to/your/misp/feeds/misp-domain.intel",
        "/path/to/your/misp/feeds/misp-ip-dst.intel",
    };

``Site::local_nets`` must describe your network: only connections from
inside to outside are logged.

**Which sources are logged** - Zeek's intel framework holds the
indicators of every feed you load, MISP or not, and reports a match for
each. ``misp.log`` takes a match only when the name of one of its sources
(``meta.source`` in the feed file) matches ``Intel::MISP::log_sources``.
The default takes the names MISP's own Zeek export writes,
``<event info> (event ID <n>)``, and any name that contains ``MISP``. If
your export names its sources differently, say so::

    redef Intel::MISP::log_sources = /MISP|\(event ID [0-9]+\)|my-feed/;

To log the matches of every intel source, as versions before 1.1.0 did::

    redef Intel::MISP::log_sources = /./;

**Repeats** - a local host is logged once per indicator in this time
(default: 1 day). Its later connections to the same indicator are in
``intel.log`` and ``conn.log``. ``0 secs`` logs every connection::

    redef Intel::MISP::log_suppress = 1 hr;

**Byte threshold** - suppress matches where both directions are below
this value (default: 4096 bytes)::

    redef Intel::MISP::byte_threshold = 8192;

**Source filtering** - pattern of intel source names to exclude from
``misp.log`` (default: none)::

    redef Intel::MISP::ignore_sources = /SomeSource|SomeOtherSource/;

**Staging time** - how long a match waits for its connection to end
before it is dropped (default: 5 minutes)::

    redef Intel::MISP::misp_stage_expire = 5 mins;

**Debug logging** (default: disabled)::

    redef Intel::MISP::DEBUG = T;

**Feed read failures** - a feed file that is missing, has no usable
header or has lines that do not parse raises the notice
``Intel::MISP::ReadFail``, at most once an hour per message. Which files
count is decided by the file's path: ``Intel::MISP::read_fail_pattern``,
by default any path that contains ``misp``. The notice goes to
``notice.log``. To have it mailed::

    hook Notice::policy(n: Notice::Info)
        {
        if ( n$note == Intel::MISP::ReadFail )
            add n$actions[Notice::ACTION_EMAIL];
        }

What else loading the package turns on
--------------------------------------

The package loads Zeek's ``frameworks/intel/seen``,
``frameworks/intel/do_notice``, ``frameworks/intel/removal`` and
``frameworks/intel/whitelist``. With ``seen`` loaded Zeek checks the
indicators of **every** intel file you have, not only the MISP ones, and
writes ``intel.log`` for them; ``do_notice`` raises ``Intel::Notice`` for
indicators whose feed asks for it (``meta.do_notice``). If you load
large intel lists that you did not match against traffic before, expect
``intel.log`` to grow.

Output Format
-------------

The package generates ``misp.log`` in JSON format::

    {
      "ioc": "malware.example",
      "timestamp_rfc3339ns": "2027-01-01T00:00:00.03000Z",
      "detection": "*TCP Traffic*:: `10[.]1.0.20:40000` -> `203[.]0.113.80:80` [HTTP::IN_HOST_HEADER]\n*Total bytes*: 451.00B up/5.20KB down",
      "ioc_type": "Intel::DOMAIN",
      "uid": "CHhAvVGS1DHFjwGM9",
      "url": ""
    }

Two log files are generated:

1. ``intel.log`` - standard Zeek intel log
2. ``misp.log`` - JSON formatted with enriched connection context

Log files are compatible with ``jq`` for command-line processing.

Feed File Format
----------------

MISP intel files must be in Zeek's tab-separated intel format::

    #fields	indicator	indicator_type	meta.source	meta.desc	meta.url
    example.com	Intel::DOMAIN	Phishing campaign (event ID 123)	Malicious domain	https://misp.example.org/events/123

The third column is the source name that ``Intel::MISP::log_sources``
goes by.

Testing
-------

::

    cd tests && btest -d

Nine tests on synthetic traces: the records, MISP sources only, repeats,
the byte threshold, ignored sources, no indicators, a feed that cannot be
read, bare mode together with loading from a directory of another name,
and a cluster of manager, proxy and two workers (ZeroMQ; skipped when
Zeek has no ZeroMQ cluster backend). They need btest and an
installed Zeek, no Zeek source tree. Passed on Zeek 8.1.1, 8.2.1, 9.0-dev
and 9.1-dev; ``zkg.meta`` asks for 8.1 or later because older versions
were not tested.

The traces are built by ``tests/Traces/make-trace.py`` (python3, standard
library only) and come out byte for byte the same on every run.

Architecture
------------

::

    MISP Feed Files
        |
        v
    Zeek Intel Framework (Intel::read_files)
        |
        | Intel::match -> Intel::log_intel (MISP sources only)
        v
    misp table[uid] (in-memory, 5 min TTL)
        |
        | connection_state_remove
        v
    Intel::MISP::to_json (filter + format)
        |
        | Intel::MISP::log (source filter, repeats)
        v
    misp.log (JSON)

The key design pattern is **deferred enrichment**: intel matches are
cached by connection UID, then enriched with full connection metadata
(byte counts, endpoints) when the connection is torn down. This ensures
the JSON output contains complete connection context that isn't available
at match time.

Cluster
-------

On a cluster Zeek's intel framework makes the match on the manager. The
manager sends a match of a MISP source to the worker that reported the
indicator, and only to that one; matches of other sources are sent
nowhere. The worker keeps the match until the connection ends, formats
the record and hands it to the manager, which writes it unless the same
host was logged for the same indicator within
``Intel::MISP::log_suppress``. So repeats are left out across the whole
cluster, whichever worker sees them. The manager keeps one small entry
per logged host and indicator for that time; the other nodes keep
nothing.

Limits
------

- One record per connection: the first indicator that matched.
- One record per local host and indicator in ``log_suppress``; the byte
  counts are those of the first connection. A restart forgets what was
  logged.
- A connection that ends before its match is back from the manager (a
  round trip of milliseconds) gets no record. The match is still in
  ``intel.log``.
- Intel seen outside a connection is not in ``misp.log``.
- Only connections from ``Site::local_nets`` to outside are logged.

File Structure
--------------

- ``scripts/__load__.zeek`` - Package entry point
- ``scripts/debug.zeek`` - Debug logging utilities
- ``scripts/log_misp_json.zeek`` - Core JSON logging engine
- ``scripts/misp.zeek`` - MISP feed configuration and error handling

License
-------

BSD 3-Clause. Copyright (c) 2010-2026, Aashish Sharma and Lawrence
Berkeley National Laboratory. See COPYING for details.
