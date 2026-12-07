## Writes misp.log: a JSON record for a connection that matched a MISP
## indicator, written when the connection ends so that it carries the byte
## counts. Matches of other intel sources are left to intel.log, and a
## local host is reported once a day per indicator.
##
## On a cluster the intel framework makes the match on the manager. The
## manager sends it to the worker that saw the connection; that worker
## waits for the connection to end, formats the record and hands it to the
## manager, which leaves out repeats and writes it.

@load base/frameworks/intel
@load base/frameworks/cluster
@load base/utils/site
@load ./debug.zeek

module Intel::MISP;

export {
	## How long an undrained intel staging entry is kept. See `misp` below.
	const misp_stage_expire: interval = 5 mins &redef;

	redef enum Log::ID += { Intel::MISP::LOG };

	## Which intel sources are logged in misp.log: a match is logged when
	## the name of one of its sources (meta.source) matches this pattern.
	## The intel framework holds the indicators of every feed that is
	## loaded, whatever it came from; without this, misp.log gets a record
	## for each of them. The default takes the names that MISP's own Zeek
	## export writes, "<event info> (event ID <n>)", and any name that
	## contains "MISP". To log every source: redef it to /./ .
	const log_sources: pattern = /MISP|\(event ID [0-9]+\)/ &redef;

	## A local host is logged once per indicator in this time. Later
	## connections of the same host to the same indicator are still in
	## intel.log and conn.log. 0 secs logs every connection.
	const log_suppress: interval = 1 day &redef;

	# Pattern of intel sources to exclude from misp.log.
	# Matches are checked against each source string on the intel item.
	# The default matches no source.
	const ignore_sources: pattern = /^$/ &redef;

	# Minimum byte threshold. Connections where BOTH directions
	# are below this value are suppressed from misp.log.
	const byte_threshold: count = 4096 &redef;

	type Detection: record {
		connection: string &log &optional;
		ioc_type: Intel::TypeSet &log &optional;
	};

	type format: record {
		ioc: string &log &optional;
		timestamp_rfc3339ns: string &log &optional;
		detection: string &log &optional;
		ioc_type: Intel::Type &log &optional;
		uid: string &log &optional;
		url: string &log &default="";
		sources: set[string] &optional;
		## The local host of the connection. Not logged: it is what
		## log_suppress goes by.
		host: addr &optional;
	};

	global Intel::MISP::log: event(rec: Intel::MISP::format);
	global Intel::MISP::to_json: event(rec: Intel::Info);
	global Intel::MISP::add_uid: event(rec: Intel::Info);

	## Intel matches waiting for their connection to end, by connection
	## UID. An entry is added for an intel match and removed when the
	## connection ends, which is when the byte counts are known. A match
	## whose connection ended before the entry arrived (on a cluster the
	## match is made on the manager and sent back to the worker) is never
	## picked up and leaves by expiry, after misp_stage_expire.
	global misp: table[string] of Intel::Info &read_expire=misp_stage_expire;
}

# Convert a Zeek time value to RFC3339 nanosecond format.
function to_rfc3339ns(t: time): string
	{
	local tt = fmt("%s", t);
	local b = split_string(tt, /\./);
	local nanoseconds = b[1];
	local rfc3339ns = fmt("%s.%s000Z",
	    strftime("%Y-%m-%dT%H:%M:%S", t), nanoseconds);
	return rfc3339ns;
	}

# Convert a byte count to a human-readable string.
function bytes_to_human(num: double): string
	{
	if ( num < 0.0 )
		return "0.00B";

	if ( num < 1024.0 )
		return fmt("%.2fB", num);
	if ( num < 1048576.0 )
		return fmt("%.2fKB", num / 1024.0);
	if ( num < 1073741824.0 )
		return fmt("%.2fMB", num / 1048576.0);
	if ( num < 1099511627776.0 )
		return fmt("%.2fGB", num / 1073741824.0);
	if ( num < 1125899906842624.0 )
		return fmt("%.2fTB", num / 1099511627776.0);

	return fmt("%.2fPB", num / 1125899906842624.0);
	}

# Log policy hook: suppress records whose sources all match ignore patterns.
hook Intel::MISP::log_policy(rec: Intel::MISP::format, id: Log::ID,
    filter: Log::Filter)
	{
	local dominated = T;

	for ( source in rec$sources )
		{
		if ( ignore_sources !in source )
			{
			dominated = F;
			break;
			}
		}

	if ( dominated )
		break;
	}

# Whether a match with these sources belongs in misp.log: one of them is
# a source to log and none is an ignored one.
function wanted_sources(sources: set[string]): bool
	{
	local wanted = F;

	for ( source in sources )
		{
		if ( ignore_sources in source )
			return F;

		if ( log_sources in source )
			wanted = T;
		}

	return wanted;
	}

# Host and indicator pairs logged within log_suppress. Kept where the
# records are written: on the manager of a cluster.
global logged: set[addr, string] &create_expire=log_suppress;

# Event handler: write to misp.log after source filtering, unless this
# host was logged for this indicator within log_suppress.
event Intel::MISP::log(rec: Intel::MISP::format)
	{
	if ( ! wanted_sources(rec$sources) )
		return;

	if ( log_suppress > 0 secs && rec?$host && rec?$ioc )
		{
		if ( [rec$host, rec$ioc] in logged )
			return;

		add logged[rec$host, rec$ioc];
		}

	Log::write(Intel::MISP::LOG, rec);
	}

# Cache intel match by connection UID for later enrichment.
event Intel::MISP::add_uid(rec: Intel::Info)
	{
	if ( rec$uid !in misp )
		misp[rec$uid] = rec;
	}

# Triggered when Zeek logs an intel match. Stores the record for
# enrichment when the connection is torn down.
event Intel::log_intel(rec: Intel::Info)
	{
	# Intel seen outside a connection has nothing to wait for.
	if ( ! rec?$uid )
		return;

	# Matches of other intel sources go no further: they are not sent
	# to a worker and not kept.
	if ( ! wanted_sources(rec$sources) )
		return;

	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::WORKER )
		{
		# The connection lives on the worker that saw the indicator:
		# send the match there, not to every worker.
		if ( rec$seen?$node && rec$seen$node in Cluster::nodes )
			Cluster::publish(Cluster::node_topic(rec$seen$node), Intel::MISP::add_uid, rec);
		else
			Cluster::publish(Cluster::worker_topic, Intel::MISP::add_uid, rec);
		return;
		}

	event Intel::MISP::add_uid(rec);
	}

# Debug hook for Intel::match events.
event Intel::match(s: Intel::Seen, items: set[Intel::Item]) &priority=-10
	{
	log_reporter(fmt("Intel::match: %s, %s", s, items));
	}

# On connection teardown, enrich the cached intel record with full
# connection metadata and emit the JSON log entry.
event connection_state_remove(c: connection)
	{
	if ( c$uid !in misp )
		return;

	log_reporter("inside conn_state_remove");

	misp[c$uid]$seen$conn = c;

	# Formatted and logged on this node: the connection record does not
	# have to travel.
	event Intel::MISP::to_json(misp[c$uid]);

	delete misp[c$uid];
	}

# Format the enriched intel record into the JSON schema and emit the log event.
event Intel::MISP::to_json(rec: Intel::Info)
	{
	log_reporter("Inside Intel::MISP::to_json");

	local orig = rec$id$orig_h;
	local resp = rec$id$resp_h;

	local bytes_up = rec$seen$conn$orig$num_bytes_ip;
	local bytes_down = rec$seen$conn$resp$num_bytes_ip;

	# Condition 1: Stop if the originator is not local.
	if ( orig !in Site::local_nets )
		return;

	# Condition 2: Stop if the destination is also local (internal-to-internal).
	if ( resp in Site::local_nets )
		return;

	# Condition 3: Stop if BOTH upload and download are below threshold.
	if ( bytes_up < byte_threshold && bytes_down < byte_threshold )
		return;

	# Build defanged IP representation for safe display in tickets/alerts:
	# "detection": "*TCP traffic*: `10[.]1.0.21:40001` -> ..."
	local sip: vector of string;
	local dip: vector of string;

	if ( is_v6_addr(orig) )
		{
		sip = split_string1(fmt("%s", orig), /\:/);
		dip = split_string1(fmt("%s", resp), /\:/);
		}
	else
		{
		sip = split_string1(fmt("%s", orig), /\./);
		dip = split_string1(fmt("%s", resp), /\./);
		}

	local sport = fmt("%d", rec$id$orig_p);
	local dport = fmt("%d", rec$id$resp_p);

	local proto = to_upper(fmt("%s", get_port_transport_proto(rec$id$orig_p)));
	proto = fmt("*%s Traffic*:", proto);

	local s: format;
	s$ioc = rec$seen$indicator;
	s$timestamp_rfc3339ns = to_rfc3339ns(rec$ts);
	s$ioc_type = rec$seen$indicator_type;
	s$uid = rec$uid;
	s$sources = rec$sources;
	s$host = orig;

	if ( is_v6_addr(orig) )
		{
		s$detection = fmt(
		    "%s: `%s[:]%s:%s` -> `%s[:]%s:%s` [%s]\n*Total bytes*: %s up/%s down",
		    proto, sip[0], sip[1], sport, dip[0], dip[1], dport,
		    rec$seen$where, bytes_to_human(bytes_up),
		    bytes_to_human(bytes_down));
		}
	else
		{
		s$detection = fmt(
		    "%s: `%s[.]%s:%s` -> `%s[.]%s:%s` [%s]\n*Total bytes*: %s up/%s down",
		    proto, sip[0], sip[1], sport, dip[0], dip[1], dport,
		    rec$seen$where, bytes_to_human(bytes_up),
		    bytes_to_human(bytes_down));
		}

	# Written where the repeats are known: on the manager of a cluster.
	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::MANAGER )
		Cluster::publish(Cluster::manager_topic, Intel::MISP::log, s);
	else
		event Intel::MISP::log(s);
	}

# Initialize the MISP JSON log stream.
event zeek_init()
	{
	Log::create_stream(Intel::MISP::LOG, [$columns=Intel::MISP::format]);

	local f = Log::get_filter(Intel::MISP::LOG, "default");
	f$path = "misp";
	f$config = table(["use_json"] = "T",
	    ["JSON::TimestampFormat"] = "JSON::TS_ISO8601");
	f$policy = Intel::MISP::log_policy;

	Log::add_filter(Intel::MISP::LOG, f);
	}
