# @TEST-DOC: Matches from a source that ignore_sources names are left out of misp.log.
#
# @TEST-EXEC: cp $FILES/test.intel .
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek %INPUT > out
# @TEST-EXEC: grep -o '"ioc":"[^"]*"' misp.log | sort > iocs.out
# @TEST-EXEC: btest-diff iocs.out

redef Intel::MISP::ignore_sources = /feed B/;
