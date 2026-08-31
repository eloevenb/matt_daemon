#include "Poly1305.hpp"
#include "BigInteger.hpp"
#include <algorithm>
#include <cstring>
namespace crypto {

static const BigInteger P("0x3fffffffffffffffffffffffffffffffb"); // 2^130 - 5
static const BigInteger TWO_128("0x100000000000000000000000000000000"); // 2^128

static BigInteger bytes_to_big_le(const uint8_t *data, size_t len, bool append_one) {
    std::vector<uint8_t> bytes;
    bytes.reserve(len + (append_one ? 1 : 0));
    bytes.insert(bytes.end(), data, data + len);
    if (append_one)
        bytes.push_back(0x01);
    return BigInteger(bytes, false); // little-endian
}

static std::array<uint8_t, 16> big_to_bytes16_le(const BigInteger &value) {
    std::vector<uint8_t> bytes = value.to_bytes(16, false);
    std::array<uint8_t, 16> result;
    std::memcpy(result.data(), bytes.data(), 16);
    return result;
}

Poly1305::Poly1305() : _r(0), _s(0), _acc(0), _buffer_len(0) {
    _buffer.fill(0);
}

Poly1305::Poly1305(const std::array<uint8_t, 32> &key) : Poly1305() {
    init(key);
}

Poly1305::Poly1305(const uint8_t *key) : Poly1305() {
    init(key);
}

void Poly1305::init(const std::array<uint8_t, 32> &key) {
    init(key.data());
}

void Poly1305::init(const uint8_t *key) {
    // r = first 16 bytes, clamped
    std::array<uint8_t, 16> r_bytes;
    std::memcpy(r_bytes.data(), key, 16);
    r_bytes[3] &= 0x0f;
    r_bytes[7] &= 0x0f;
    r_bytes[11] &= 0x0f;
    r_bytes[15] &= 0x0f;
    r_bytes[4] &= 0xfc;
    r_bytes[8] &= 0xfc;
    r_bytes[12] &= 0xfc;
    _r = bytes_to_big_le(r_bytes.data(), 16, false);

    _s = bytes_to_big_le(key + 16, 16, false);
    _acc = BigInteger(0);
    _buffer_len = 0;
    _buffer.fill(0);
}

void Poly1305::update(const std::vector<uint8_t> &data) {
    update(data.data(), data.size());
}

void Poly1305::update(const uint8_t *data, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        size_t need = 16 - _buffer_len;
        size_t take = std::min(need, len - offset);
        std::memcpy(_buffer.data() + _buffer_len, data + offset, take);
        _buffer_len += take;
        offset += take;
        if (_buffer_len == 16) {
            _acc = (_acc + bytes_to_big_le(_buffer.data(), 16, true)).mul_mod(_r, P);
            _buffer_len = 0;
        }
    }
}

std::array<uint8_t, 16> Poly1305::finalize() {
    if (_buffer_len > 0) {
        _acc = (_acc + bytes_to_big_le(_buffer.data(), _buffer_len, true)).mul_mod(_r, P);
        _buffer_len = 0;
    }
    BigInteger tag = (_acc + _s) % TWO_128;
    return big_to_bytes16_le(tag);
}

std::array<uint8_t, 16> Poly1305::mac(const std::array<uint8_t, 32> &key, const std::vector<uint8_t> &data) {
    Poly1305 p(key);
    p.update(data);
    return p.finalize();
}

} // namespace crypto
