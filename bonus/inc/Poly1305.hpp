#pragma once

#include "BigInteger.hpp"
#include <array>
#include <cstdint>
#include <vector>

namespace crypto {

class Poly1305 {
public:
    Poly1305();
    explicit Poly1305(const std::array<uint8_t, 32> &key);
    explicit Poly1305(const uint8_t *key);

    void init(const std::array<uint8_t, 32> &key);
    void init(const uint8_t *key);
    void update(const std::vector<uint8_t> &data);
    void update(const uint8_t *data, size_t len);
    std::array<uint8_t, 16> finalize();

    static std::array<uint8_t, 16> mac(const std::array<uint8_t, 32> &key, const std::vector<uint8_t> &data);

private:
    BigInteger _r; // 130-bit clamped multiplier
    BigInteger _s; // 128-bit final mask
    BigInteger _acc;
    std::array<uint8_t, 16> _buffer;
    size_t _buffer_len;
};

} // namespace crypto
