# @TEST-DOC: The package parses on its own, also from a directory of another name (as after zkg install), and works in bare mode.
#
# @TEST-EXEC: zeek --parse-only $PACKAGE
# @TEST-EXEC: zeek -b --parse-only $PACKAGE
# @TEST-EXEC: cp -r $PACKAGE installed-under-another-name
# @TEST-EXEC: zeek --parse-only ./installed-under-another-name
# @TEST-EXEC: cp $FILES/test.intel .
# @TEST-EXEC: zeek -b -C -r $TRACES/misp-intel.pcap base/protocols/http $PACKAGE $FILES/test-site.zeek $FILES/wait-for-feed.zeek %INPUT
# @TEST-EXEC: test "$(grep -c ioc misp.log)" = "3"
