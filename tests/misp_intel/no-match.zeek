# @TEST-DOC: Without indicators there is no misp.log.
#
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek %INPUT > out
# @TEST-EXEC: test ! -f misp.log
# @TEST-EXEC: test ! -s out

redef Intel::read_files = set();
