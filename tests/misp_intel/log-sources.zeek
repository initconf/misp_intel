# @TEST-DOC: Only matches of MISP sources are logged by default: the match of the other source is in intel.log and not in misp.log. With log_sources widened it is logged too.
#
# @TEST-EXEC: cp $FILES/test.intel .
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek > out
# @TEST-EXEC: grep -q 203.0.113.83 intel.log
# @TEST-EXEC: grep -o '"ioc":"[^"]*"' misp.log | sort > default.out
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek %INPUT >> out
# @TEST-EXEC: grep -o '"ioc":"[^"]*"' misp.log | sort > all.out
# @TEST-EXEC: btest-diff default.out
# @TEST-EXEC: btest-diff all.out
# @TEST-EXEC: test ! -s out

redef Intel::MISP::log_sources = /./;
