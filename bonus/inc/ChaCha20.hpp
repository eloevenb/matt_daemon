#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace crypto {

class ChaCha20 {
public:
    ChaCha20();
    explicit ChaCha20(const std::array<uint8_t, 32> &key, uint32_t counter = 0);
    explicit ChaCha20(const uint8_t *key, uint32_t counter = 0);

    void set_key(const std::array<uint8_t, 32> &key);
    void set_key(const uint8_t *key);
    void set_nonce(const std::array<uint8_t, 12> &nonce);
    void set_nonce(const uint8_t *nonce);
    void set_counter(uint32_t counter);

    void keystream(std::vector<uint8_t> &out, size_t len);
    void encrypt(const std::vector<uint8_t> &in, std::vector<uint8_t> &out);
    void encrypt(const uint8_t *in, uint8_t *out, size_t len);

    void block(std::array<uint32_t, 16> &out_state);

private:
    std::array<uint32_t, 16> _state;

    static void _quarter_round(std::array<uint32_t, 16> &state, size_t a, size_t b, size_t c, size_t d);
    static void _double_round(std::array<uint32_t, 16> &state);
    static uint32_t _rotl(uint32_t x, uint32_t n);
    static void _to_le_bytes(uint32_t value, uint8_t *out);
    static uint32_t _from_le_bytes(const uint8_t *in);
};

} // namespace crypto
