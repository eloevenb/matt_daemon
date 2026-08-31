#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace crypto {

class ChaCha20Poly1305 {
public:
    static std::vector<uint8_t> seal(
        const std::array<uint8_t, 32> &key,
        const std::array<uint8_t, 12> &nonce,
        const std::vector<uint8_t> &plaintext,
        const std::vector<uint8_t> &aad = std::vector<uint8_t>()
    );

    static std::vector<uint8_t> open(
        const std::array<uint8_t, 32> &key,
        const std::array<uint8_t, 12> &nonce,
        const std::vector<uint8_t> &ciphertext,
        const std::vector<uint8_t> &aad = std::vector<uint8_t>()
    );

private:
    static std::array<uint8_t, 32> _poly1305_key(const std::array<uint8_t, 32> &key, const std::array<uint8_t, 12> &nonce);
    static std::vector<uint8_t> _pad16(const std::vector<uint8_t> &data);
    static void _write_le64(uint64_t value, uint8_t *out);
};

} // namespace crypto
