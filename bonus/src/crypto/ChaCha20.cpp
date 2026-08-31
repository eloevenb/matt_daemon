#include "ChaCha20.hpp"
#include <algorithm>
#include <cstring>

namespace crypto {

static const uint8_t SIGMA[16] = {'e', 'x', 'p', 'a', 'n', 'd', ' ', '3', '2', '-', 'b', 'y', 't', 'e', ' ', 'k'};

ChaCha20::ChaCha20() {
    _state.fill(0);
}

ChaCha20::ChaCha20(const std::array<uint8_t, 32> &key, uint32_t counter) {
    _state.fill(0);
    set_key(key);
    set_counter(counter);
}

ChaCha20::ChaCha20(const uint8_t *key, uint32_t counter) {
    _state.fill(0);
    set_key(key);
    set_counter(counter);
}

void ChaCha20::set_key(const std::array<uint8_t, 32> &key) {
    set_key(key.data());
}

void ChaCha20::set_key(const uint8_t *key) {
    for (int i = 0; i < 4; i++)
        _state[i] = _from_le_bytes(SIGMA + i * 4);
    for (int i = 0; i < 8; i++)
        _state[4 + i] = _from_le_bytes(key + i * 4);
}

void ChaCha20::set_nonce(const std::array<uint8_t, 12> &nonce) {
    set_nonce(nonce.data());
}

void ChaCha20::set_nonce(const uint8_t *nonce) {
    _state[13] = _from_le_bytes(nonce);
    _state[14] = _from_le_bytes(nonce + 4);
    _state[15] = _from_le_bytes(nonce + 8);
}

void ChaCha20::set_counter(uint32_t counter) {
    _state[12] = counter;
}

uint32_t ChaCha20::_rotl(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}

void ChaCha20::_quarter_round(std::array<uint32_t, 16> &state, size_t a, size_t b, size_t c, size_t d) {
    state[a] += state[b]; state[d] = _rotl(state[d] ^ state[a], 16);
    state[c] += state[d]; state[b] = _rotl(state[b] ^ state[c], 12);
    state[a] += state[b]; state[d] = _rotl(state[d] ^ state[a], 8);
    state[c] += state[d]; state[b] = _rotl(state[b] ^ state[c], 7);
}

void ChaCha20::_double_round(std::array<uint32_t, 16> &state) {
    // Column rounds
    _quarter_round(state, 0, 4, 8, 12);
    _quarter_round(state, 1, 5, 9, 13);
    _quarter_round(state, 2, 6, 10, 14);
    _quarter_round(state, 3, 7, 11, 15);
    // Diagonal rounds
    _quarter_round(state, 0, 5, 10, 15);
    _quarter_round(state, 1, 6, 11, 12);
    _quarter_round(state, 2, 7, 8, 13);
    _quarter_round(state, 3, 4, 9, 14);
}

void ChaCha20::block(std::array<uint32_t, 16> &out_state) {
    out_state = _state;
    for (int i = 0; i < 10; i++)
        _double_round(out_state);
    for (int i = 0; i < 16; i++)
        out_state[i] += _state[i];
    _state[12]++;
}

void ChaCha20::keystream(std::vector<uint8_t> &out, size_t len) {
    out.resize(len);
    if (len == 0)
        return;

    size_t offset = 0;
    while (offset < len) {
        std::array<uint32_t, 16> block_state;
        block(block_state);
        size_t chunk = std::min(len - offset, size_t(64));
        for (size_t i = 0; i < chunk; i++) {
            out[offset + i] = static_cast<uint8_t>(block_state[i / 4] >> ((i % 4) * 8));
        }
        offset += chunk;
    }
}

void ChaCha20::encrypt(const std::vector<uint8_t> &in, std::vector<uint8_t> &out) {
    out.resize(in.size());
    if (in.empty())
        return;
    encrypt(in.data(), out.data(), in.size());
}

void ChaCha20::encrypt(const uint8_t *in, uint8_t *out, size_t len) {
    if (len == 0)
        return;

    size_t offset = 0;
    while (offset < len) {
        std::array<uint32_t, 16> block_state;
        block(block_state);
        size_t chunk = std::min(len - offset, size_t(64));
        for (size_t i = 0; i < chunk; i++) {
            uint8_t keystream_byte = static_cast<uint8_t>(block_state[i / 4] >> ((i % 4) * 8));
            out[offset + i] = in[offset + i] ^ keystream_byte;
        }
        offset += chunk;
    }
}

void ChaCha20::_to_le_bytes(uint32_t value, uint8_t *out) {
    out[0] = static_cast<uint8_t>(value);
    out[1] = static_cast<uint8_t>(value >> 8);
    out[2] = static_cast<uint8_t>(value >> 16);
    out[3] = static_cast<uint8_t>(value >> 24);
}

uint32_t ChaCha20::_from_le_bytes(const uint8_t *in) {
    return static_cast<uint32_t>(in[0]) |
           (static_cast<uint32_t>(in[1]) << 8) |
           (static_cast<uint32_t>(in[2]) << 16) |
           (static_cast<uint32_t>(in[3]) << 24);
}

} // namespace crypto
