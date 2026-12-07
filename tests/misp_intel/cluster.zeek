# @TEST-DOC: Cluster (manager, proxy, 2 workers, ZeroMQ): the manager reads the indicators and makes the matches; each match of a MISP source is sent only to the worker that saw the connection, and a match of another source to nobody; the worker formats the record when the connection ends and the manager writes it, once per host and indicator although the repeats are seen by both workers.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-GROUP: cluster
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: chmod +x ./check-log.sh
# The nodes run in subdirectories with ".." on ZEEKPATH: make the package loadable from
# there by a fixed name, whatever the checkout directory is called.
# @TEST-EXEC: ln -s $PACKAGE package-under-test
# @TEST-EXEC: cp $FILES/zeromq/cluster-layout-no-logger.zeek cluster-layout.zeek
# @TEST-EXEC: cp $FILES/zeromq/test-bootstrap.zeek zeromq-test-bootstrap.zeek
# @TEST-EXEC: cp $FILES/test-site.zeek test-site.zeek
# @TEST-EXEC: cp $FILES/test.intel test.intel
#
# @TEST-EXEC: btest-bg-run manager  "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager  zeek -b ../manager.zeek >out"
# @TEST-EXEC: btest-bg-run proxy    "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=proxy    zeek -b ../node.zeek >out"
# @TEST-EXEC: btest-bg-run worker-1 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-1 EXPECT=4 zeek -b -C -r $TRACES/misp-intel-part1.pcap ../worker.zeek >out"
# @TEST-EXEC: btest-bg-run worker-2 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-2 EXPECT=3 zeek -b -C -r $TRACES/misp-intel-part2.pcap ../worker.zeek >out"
#
# @TEST-EXEC: btest-bg-wait 120
#
# @TEST-EXEC: grep -o '"ioc":"[^"]*"' manager/misp.log | sort > iocs.out
# @TEST-EXEC: btest-diff iocs.out
# Each worker was sent the matches of its own connections only.
# @TEST-EXEC: sort -u worker-1/out > worker-1.out
# @TEST-EXEC: sort -u worker-2/out > worker-2.out
# @TEST-EXEC: btest-diff worker-1.out
# @TEST-EXEC: btest-diff worker-2.out

# @TEST-START-FILE common.zeek
@load ./zeromq-test-bootstrap
@load base/frameworks/cluster
@load base/protocols/conn
@load base/protocols/http

@load package-under-test
@load test-site

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 0.01sec;

# The nodes run one directory down.
redef Intel::read_files = { "../test.intel" };

global finish: event() &is_used;
global feed_ready: event() &is_used;
# @TEST-END-FILE

# @TEST-START-FILE manager.zeek
@load ./common.zeek

global nodes_down: set[string] = { "manager" };
global done = F;
global feed_read = F;

event Input::end_of_data(name: string, source: string)
	{
	feed_read = T;
	}

event check_log()
	{
	# Repeated, so that a worker that connects late hears it too.
	if ( feed_read )
		Cluster::publish(Cluster::worker_topic, feed_ready);

	if ( ! done && file_size("DONE") < 0 )
		system("../check-log.sh");
	if ( file_size("DONE") >= 0 )
		done = T;
	if ( done )
		{
		Cluster::publish(Cluster::worker_topic, finish);
		Cluster::publish(Cluster::proxy_topic, finish);
		}
	schedule 0.2sec { check_log() };
	}

event Cluster::node_down(name: string, id: string)
	{
	add nodes_down[name];
	if ( |nodes_down| == |Cluster::nodes| )
		terminate();
	}

event zeek_init()
	{
	schedule 0.2sec { check_log() };
	}
# @TEST-END-FILE

# @TEST-START-FILE node.zeek
@load ./common.zeek

event finish()
	{
	terminate();
	}
# @TEST-END-FILE

# @TEST-START-FILE worker.zeek
@load ./common.zeek

# Hold the trace until every other node is there and the manager has
# read the indicators and passed them on. The third announcement, not the
# first: the indicators sent to a worker that has just connected are then
# sure to be in.
global up: set[string];
global announcements = 0;
global started = F;

function start()
	{
	if ( started || |up| < |Cluster::nodes| - 1 || announcements < 3 )
		return;
	started = T;
	continue_processing();
	}

event zeek_init() &priority=100
	{
	suspend_processing();
	}

event Cluster::node_up(name: string, id: string)
	{
	add up[name];
	start();
	}

event feed_ready()
	{
	++announcements;
	start();
	}

# The trace opens all connections, then has a marker packet (UDP port 9),
# then closes them. A live connection lasts longer than the round trip of
# its match to the manager and back; a trace read from a file does not, so
# hold it at the marker until the matches of this worker's EXPECT
# connections are here.
global matched: set[string];
global expect = to_count(getenv("EXPECT"));
global at_marker = F;

event new_connection(c: connection)
	{
	if ( c$id$resp_p != 9/udp || at_marker )
		return;

	at_marker = T;
	if ( |matched| < expect )
		suspend_processing();
	}

event Intel::MISP::add_uid(rec: Intel::Info) &priority=10
	{
	print "match received for", rec$id$orig_h;
	add matched[rec$uid];
	if ( at_marker && |matched| >= expect )
		continue_processing();
	}

event finish()
	{
	terminate();
	}
# @TEST-END-FILE

# @TEST-START-FILE check-log.sh
#!/bin/sh
# DONE once the three records are in, plus a grace period so that a wrong one would also land.
[ -f DONE ] && exit 0
[ -f misp.log ] || exit 0
if [ "$(grep -c ioc misp.log)" -ge 3 ]; then
	sleep 3
	echo "DONE" > DONE
fi
exit 0
# @TEST-END-FILE
