#pragma once

#include "BigInteger.hpp"
#include <cstdint>
#include <vector>

namespace crypto {

class DiffieHellman {
public:
    // Fixed 2048-bit MODP group (RFC 3526 Group 14).  g = 2.
    DiffieHellman();

    // Generate a private key and compute the corresponding public key.
    void generate_keypair();

    // Get the public key bytes (big-endian, fixed size = 256 bytes).
    std::vector<uint8_t> public_key() const;

    // Load a public key from big-endian bytes.
    void set_public_key(const std::vector<uint8_t> &pub);

    // Compute the shared secret from the other party's public key and our
    // private key.  Returns the raw shared secret as big-endian bytes.
    std::vector<uint8_t> compute_shared_secret(const std::vector<uint8_t> &other_public) const;

    // For testing/loading: set the private key directly.
    void set_private_key(const BigInteger &x);

private:
    BigInteger _p;
    BigInteger _g;
    BigInteger _x;  // private key
    BigInteger _X;  // public key
};

} // namespace crypto
