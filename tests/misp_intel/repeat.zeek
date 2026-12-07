# @TEST-DOC: A local host is logged once per indicator: of its three connections to the same address the first is logged. With log_suppress = 0 secs all three are.
#
# @TEST-EXEC: cp $FILES/test.intel .
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek > out
# @TEST-EXEC: grep -o '10\[.\]1.0.21:[0-9]*' misp.log > once.out
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek %INPUT >> out
# @TEST-EXEC: grep -o '10\[.\]1.0.21:[0-9]*' misp.log > every.out
# @TEST-EXEC: btest-diff once.out
# @TEST-EXEC: btest-diff every.out
# @TEST-EXEC: test ! -s out

redef Intel::MISP::log_suppress = 0 secs;
