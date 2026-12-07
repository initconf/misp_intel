@load ./debug.zeek
@load ./log_misp_json.zeek
@load ./misp.zeek

# Site settings, when present (not part of the public package).
@if ( file_size(fmt("%s/site.zeek", @DIR)) >= 0 )
@load ./site.zeek
@endif
