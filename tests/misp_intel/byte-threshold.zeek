# @TEST-DOC: byte_threshold can be lowered: the small connection is logged too.
#
# @TEST-EXEC: cp $FILES/test.intel .
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek %INPUT > out
# @TEST-EXEC: grep -c ioc misp.log > count.out
# @TEST-EXEC: grep -o '10\[.\]1.0.22:[0-9]*' misp.log >> count.out
# @TEST-EXEC: btest-diff count.out

redef Intel::MISP::byte_threshold = 100;
