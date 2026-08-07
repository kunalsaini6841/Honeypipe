##! HASSH — SSH client/server algorithm-list fingerprinting (JA3 for SSH).
##!
##! Reference: https://github.com/salesforce/hassh
##!
##! Adds two columns to ssh.log:
##!   hassh         — MD5(kex; enc_c2s; mac_c2s; cmp_c2s)
##!                   Fingerprints the CLIENT software (e.g. OpenSSH 7.6p1,
##!                   libssh2, paramiko, Go x/crypto/ssh, etc.). Catches
##!                   mass scanners and tool-specific brute-forcers across
##!                   source-IP changes.
##!   hassh_server  — MD5(kex; enc_s2c; mac_s2c; cmp_s2c)
##!                   Fingerprints the SERVER software. Useful for
##!                   identifying compromised hosts running the same
##!                   tampered sshd build.
##!
##! Loaded by analyzer/zeek_runner.py alongside the file-hash script.

@load base/protocols/ssh

module SSH;

export {
    redef record SSH::Info += {
        hassh:        string &optional &log;
        hassh_server: string &optional &log;
    };
}

event ssh_capabilities(c: connection, cookie: string,
                       capabilities: SSH::Capabilities)
    {
    if (! c?$ssh)
        return;

    # SSH::Capabilities has per-direction preference lists nested
    # under each Algorithm_Prefs record (encryption_algorithms,
    # mac_algorithms, compression_algorithms each carry
    # client_to_server + server_to_client). HASSH hashes the c2s side
    # of the client's KEXINIT; HASSHServer hashes the s2c side of the
    # server's KEXINIT.
    local enc_cs: string_vec = capabilities$encryption_algorithms?$client_to_server
                              ? capabilities$encryption_algorithms$client_to_server
                              : string_vec();
    local enc_sc: string_vec = capabilities$encryption_algorithms?$server_to_client
                              ? capabilities$encryption_algorithms$server_to_client
                              : string_vec();
    local mac_cs: string_vec = capabilities$mac_algorithms?$client_to_server
                              ? capabilities$mac_algorithms$client_to_server
                              : string_vec();
    local mac_sc: string_vec = capabilities$mac_algorithms?$server_to_client
                              ? capabilities$mac_algorithms$server_to_client
                              : string_vec();
    local cmp_cs: string_vec = capabilities$compression_algorithms?$client_to_server
                              ? capabilities$compression_algorithms$client_to_server
                              : string_vec();
    local cmp_sc: string_vec = capabilities$compression_algorithms?$server_to_client
                              ? capabilities$compression_algorithms$server_to_client
                              : string_vec();

    if (capabilities$is_server)
        c$ssh$hassh_server = md5_hash(fmt("%s;%s;%s;%s",
            join_string_vec(capabilities$kex_algorithms, ","),
            join_string_vec(enc_sc, ","),
            join_string_vec(mac_sc, ","),
            join_string_vec(cmp_sc, ",")));
    else
        c$ssh$hassh = md5_hash(fmt("%s;%s;%s;%s",
            join_string_vec(capabilities$kex_algorithms, ","),
            join_string_vec(enc_cs, ","),
            join_string_vec(mac_cs, ","),
            join_string_vec(cmp_cs, ",")));
    }
