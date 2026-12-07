@load base/frameworks/notice
@load base/frameworks/intel
@load frameworks/intel/do_notice
@load frameworks/intel/seen
@load frameworks/intel/removal
@load frameworks/intel/whitelist

module Intel::MISP;

export {
	# Base directory for MISP intel feed files, for use in your own
	# redef of Intel::read_files. The package reads no files by itself.
	const Intel::MISP::feed_dir: string = "" &redef;
}

export {
	## A reporter message that matches this is a failure to read a MISP
	## feed and raises ReadFail. The input framework starts such a message
	## with the name of the file, so the default takes the files with
	## "misp" in their path.
	const read_fail_pattern: pattern = /misp.*\/Input::READER_ASCII:/i &redef;
}

# Notice for MISP intel feed read failures: a file that is missing, has
# no usable header or has lines that do not parse. It goes to notice.log;
# to have it mailed, add Notice::ACTION_EMAIL in a Notice::policy hook.
redef enum Notice::Type += { ReadFail };

function read_fail(msg: string)
	{
	if ( read_fail_pattern !in msg )
		return;

	NOTICE([$note=Intel::MISP::ReadFail, $identifier=cat(msg),
	    $suppress_for=1hrs, $msg=fmt("%s", msg)]);
	}

# Current Zeek reports these as warnings.
event reporter_warning(t: time, msg: string, location: string)
	{
	read_fail(msg);
	}

event reporter_error(t: time, msg: string, location: string)
	{
	read_fail(msg);
	}
