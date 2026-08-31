#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace crypto {

class KeyDerivation {
public:
    // SSH-style KDF based on SHA-256.
    // key_material = shared secret || exchange hash || id || shared secret || exchange hash
    // Returns `len` bytes by hashing once (and extending if len > 32, which is not needed here).
    static std::vector<uint8_t> derive(const std::vector<uint8_t> &shared_secret,
                                       const std::vector<uint8_t> &exchange_hash,
                                       char id, size_t len);

    // Convenience: derive the two ChaCha20-Poly1305 direction keys (32 bytes each)
    // and the two 12-byte nonces.
    static void derive_session_keys(const std::vector<uint8_t> &shared_secret,
                                    const std::vector<uint8_t> &exchange_hash,
                                    std::array<uint8_t, 32> &client_to_server_key,
                                    std::array<uint8_t, 32> &server_to_client_key,
                                    std::array<uint8_t, 12> &client_to_server_nonce,
                                    std::array<uint8_t, 12> &server_to_client_nonce);

    // Build the exchange hash from the handshake transcript.  Both sides must
    // call this with the same concatenation of public values.
    static std::vector<uint8_t> exchange_hash(const std::vector<uint8_t> &transcript);
};

} // namespace crypto
