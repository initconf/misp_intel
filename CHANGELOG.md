# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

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
