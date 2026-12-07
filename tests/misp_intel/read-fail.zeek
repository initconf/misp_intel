# @TEST-DOC: A MISP feed that cannot be read raises ReadFail, once per message, in notice.log and without mail. A file of another feed does not.
#
# @TEST-EXEC: printf '#fields\twrong\theader\n203.0.113.81\tx\n' > misp-broken.intel
# @TEST-EXEC: zeek $PACKAGE $FILES/test-site.zeek %INPUT > out 2> err
# @TEST-EXEC: cat notice.log | zeek-cut note msg actions | sort > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: test ! -s out

redef Intel::read_files = { "misp-broken.intel", "misp-missing.intel", "other-missing.intel" };
redef exit_only_after_terminate = T;

event stop()
	{
	terminate();
	}

event zeek_init()
	{
	schedule 3 secs { stop() };
	}
