##! Attach MD5/SHA1/SHA256 analyzers to every file Zeek sees.
##!
##! `base/files/hash` only registers the analyzers — it does NOT auto-attach
##! them. Without this script, files.log keeps the md5/sha1/sha256 columns
##! but every row is empty. Threat-intel pivots (VirusTotal lookups, hash
##! search across past incidents) become impossible.
##!
##! Loaded by analyzer/zeek_runner.py alongside the file extraction script.

@load base/files/hash

event file_new(f: fa_file) &priority=5
    {
    Files::add_analyzer(f, Files::ANALYZER_MD5);
    Files::add_analyzer(f, Files::ANALYZER_SHA1);
    Files::add_analyzer(f, Files::ANALYZER_SHA256);
    }
