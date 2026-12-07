# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## 1.1.0

Less noise: misp.log holds matches of MISP indicators, once a day per host.

- misp.log had a record for every match of Zeek's intel framework,
  whatever feed the indicator came from: with other intel lists loaded
  (block lists, tracker lists) it filled with their matches. New option
  Intel::MISP::log_sources names the sources that are logged; the default
  takes the names of MISP's Zeek export, "<event info> (event ID <n>)",
  and names that contain "MISP". redef it to /./ for the old behaviour.
  intel.log is not affected.
- On a cluster the matches of other sources are no longer sent to the
  workers.
- A local host is logged once per indicator a day
  (Intel::MISP::log_suppress; 0 secs logs every connection). On a cluster
  the manager writes the record, so this holds across workers.
- Intel::MISP::ReadFail never fired on current Zeek, which reports a feed
  that cannot be read as a warning; it works now, and which files count is
  an option (Intel::MISP::read_fail_pattern). It is no longer mailed by
  default: the README has the hook that mails it.
- README: what else loading the package turns on (intel/seen, do_notice).
- Three new tests; the test feed uses MISP source names.

## 1.0.0

First tagged release, for current Zeek (8.1 or later).

- Memory: on a cluster every match was sent to all workers and kept there
  for six hours, and on the manager too, although only one worker ever
  uses it. A match now goes only to the worker that saw the connection and
  waits there at most Intel::MISP::misp_stage_expire (5 minutes).
- The worker writes the record itself; the connection record is no longer
  sent to the manager.
- Fix: an intel match without a connection caused a script error.
- Intel::MISP::ignore_sources matches no source by default.
- The package reads no feed files by itself: name them in
  Intel::read_files. The sample feeds are no longer included.
- The scripts load what they need, so they work in bare mode.
- The test traces are now synthetic, built by tests/Traces/make-trace.py;
  they replace the earlier traces. Six self-contained tests, one of them a
  four-node cluster.
- README updated; zkg.meta has a summary and a version dependency.
