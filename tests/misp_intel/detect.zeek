# @TEST-DOC: Three connections from inside to an indicator with enough bytes get a JSON record each (a domain, two addresses). A small connection, one from outside and one without an indicator do not.
#
# @TEST-EXEC: cp $FILES/test.intel .
# @TEST-EXEC: zeek -C -r $TRACES/misp-intel.pcap $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek %INPUT > out
# @TEST-EXEC: btest-diff misp.log
# @TEST-EXEC: test ! -s out
