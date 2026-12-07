# The test network: 10.1.0.0/16 is local, everything else is not. No site feeds.
redef Site::private_address_space_is_local = F;
redef Site::local_nets = { 10.1.0.0/16 };
redef Intel::read_files = { "test.intel" };
redef Intel::MISP::ignore_sources = /^$/;
# The package's own defaults, whatever a site file sets.
redef Intel::MISP::log_sources = /MISP|\(event ID [0-9]+\)/;
redef Intel::MISP::log_suppress = 1 day;
redef Intel::MISP::byte_threshold = 4096;
