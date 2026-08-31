#pragma once

#include "RSA.hpp"
#include <string>
#include <vector>

namespace crypto {

class KeyStore {
public:
    // Load the host key pair from `dir/host_key`.  Generate a 1024-bit RSA
    // key if the file does not exist.  Returns the private key.
    // On-disk format is Base64 (legacy raw-binary files are still accepted).
    static RSAKey load_or_generate_host_key(const std::string &dir);

    // Load all client public keys from `dir/authorized_clients/*.pub`.
    static std::vector<RSAKey> load_authorized_client_keys(const std::string &dir);

    // Write a client public key to `dir/authorized_clients/<fingerprint>.pub`.
    static void authorize_client_key(const std::string &dir, const RSAKey &key);

    // Load the user's key pair from `dir/user_key`.  Generate a 1024-bit RSA
    // key if the file does not exist.
    static RSAKey load_or_generate_user_key(const std::string &dir);

    // Load a public key from a Base64 (or legacy binary) file.
    static RSAKey load_public_key(const std::string &path);

    // Compute a fingerprint (SHA-256 hex) of the public key.
    static std::string fingerprint(const RSAKey &key);

private:
    static void _ensure_dir(const std::string &dir);
    static std::vector<uint8_t> _read_file(const std::string &path);
    static void _write_file(const std::string &path, const std::vector<uint8_t> &data);
    static void _save_key_pair(const std::string &path, const RSAKey &key);
};

} // namespace crypto
