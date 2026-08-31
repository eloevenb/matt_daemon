#pragma once

#include <cstdint>
#include <vector>

namespace crypto {

class OAEP {
public:
    // PKCS#1 OAEP encoding with SHA-256 and empty label (MGF1-SHA256).
    // `k` is the RSA modulus length in bytes.
    static std::vector<uint8_t> encode(const std::vector<uint8_t> &message, size_t k);
    static std::vector<uint8_t> decode(const std::vector<uint8_t> &em);

private:
    static std::vector<uint8_t> _mgf1_sha256(const std::vector<uint8_t> &seed, size_t len);
};

} // namespace crypto
