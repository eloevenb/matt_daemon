#include "ChaCha20Poly1305.hpp"
#include "BigInteger.hpp"

#include <stdexcept>
#include <algorithm>

static const uint32_t CHACHA_CONSTANTS[4] = {
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
};

static const size_t CHACHA_KEY_SIZE = 32;
static const size_t CHACHA_NONCE_SIZE = 12;
static const size_t CHACHA_BLOCK_SIZE = 64;
static const size_t POLY1305_TAG_SIZE = 16;
static const size_t POLY1305_KEY_SIZE = 32;
static const size_t POLY1305_BLOCK_SIZE = 16;

uint32_t ChaCha20Poly1305::_load32_le(const uint8_t *p) {
    return static_cast<uint32_t>(p[0])
        | (static_cast<uint32_t>(p[1]) << 8)
        | (static_cast<uint32_t>(p[2]) << 16)
        | (static_cast<uint32_t>(p[3]) << 24);
}

void ChaCha20Poly1305::_store32_le(uint8_t *p, uint32_t value) {
    p[0] = static_cast<uint8_t>(value);
    p[1] = static_cast<uint8_t>(value >> 8);
    p[2] = static_cast<uint8_t>(value >> 16);
    p[3] = static_cast<uint8_t>(value >> 24);
}

uint32_t ChaCha20Poly1305::_rotl(uint32_t value, int bits) {
    return (value << bits) | (value >> (32 - bits));
}

void ChaCha20Poly1305::_quarter_round(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d) {
    a += b; d ^= a; d = _rotl(d, 16);
    c += d; b ^= c; b = _rotl(b, 12);
    a += b; d ^= a; d = _rotl(d, 8);
    c += d; b ^= c; b = _rotl(b, 7);
}

void ChaCha20Poly1305::_chacha20_block(const std::vector<uint8_t> &key,
                                       const std::vector<uint8_t> &nonce,
                                       uint32_t counter,
                                       std::vector<uint8_t> &output) {
    if (key.size() != CHACHA_KEY_SIZE)
        throw std::invalid_argument("ChaCha20 key must be 32 bytes");
    if (nonce.size() != CHACHA_NONCE_SIZE)
        throw std::invalid_argument("ChaCha20 nonce must be 12 bytes");

    uint32_t state[16];
    for (int i = 0; i < 4; ++i)
        state[i] = CHACHA_CONSTANTS[i];
    for (int i = 0; i < 8; ++i)
        state[4 + i] = _load32_le(&key[i * 4]);
    state[12] = counter;
    for (int i = 0; i < 3; ++i)
        state[13 + i] = _load32_le(&nonce[i * 4]);

    uint32_t working[16];
    for (int i = 0; i < 16; ++i)
        working[i] = state[i];

    for (int round = 0; round < 10; ++round) {
        _quarter_round(working[0], working[4], working[8], working[12]);
        _quarter_round(working[1], working[5], working[9], working[13]);
        _quarter_round(working[2], working[6], working[10], working[14]);
        _quarter_round(working[3], working[7], working[11], working[15]);
        _quarter_round(working[0], working[5], working[10], working[15]);
        _quarter_round(working[1], working[6], working[11], working[12]);
        _quarter_round(working[2], working[7], working[8], working[13]);
        _quarter_round(working[3], working[4], working[9], working[14]);
    }

    for (int i = 0; i < 16; ++i)
        working[i] += state[i];

    output.resize(CHACHA_BLOCK_SIZE);
    for (int i = 0; i < 16; ++i)
        _store32_le(&output[i * 4], working[i]);
}

void ChaCha20Poly1305::_chacha20_crypt(const std::vector<uint8_t> &key,
                                       const std::vector<uint8_t> &nonce,
                                       uint32_t counter,
                                       std::vector<uint8_t> &data) {
    size_t offset = 0;
    while (offset < data.size()) {
        std::vector<uint8_t> block;
        _chacha20_block(key, nonce, counter, block);
        size_t chunk = std::min(data.size() - offset, CHACHA_BLOCK_SIZE);
        for (size_t i = 0; i < chunk; ++i)
            data[offset + i] ^= block[i];
        offset += chunk;
        ++counter;
    }
}

std::vector<uint8_t> ChaCha20Poly1305::_poly1305_keygen(const std::vector<uint8_t> &key,
                                                        const std::vector<uint8_t> &nonce) {
    std::vector<uint8_t> block;
    _chacha20_block(key, nonce, 0, block);
    return std::vector<uint8_t>(block.begin(), block.begin() + POLY1305_KEY_SIZE);
}

static std::vector<uint8_t> _bytes_to_big_endian(const std::vector<uint8_t> &le) {
    std::vector<uint8_t> be = le;
    std::reverse(be.begin(), be.end());
    return be;
}

static std::vector<uint8_t> _bytes_to_little_endian(const std::vector<uint8_t> &be) {
    std::vector<uint8_t> le = be;
    std::reverse(le.begin(), le.end());
    return le;
}

static void _store64_le(std::vector<uint8_t> &out, size_t offset, uint64_t value) {
    for (size_t i = 0; i < 8; ++i)
        out[offset + i] = static_cast<uint8_t>(value >> (i * 8));
}

void ChaCha20Poly1305::_pad16(std::vector<uint8_t> &data) {
    size_t rem = data.size() % POLY1305_BLOCK_SIZE;
    if (rem != 0)
        data.insert(data.end(), POLY1305_BLOCK_SIZE - rem, 0x00);
}

std::vector<uint8_t> ChaCha20Poly1305::_poly1305_mac(const std::vector<uint8_t> &key,
                                                     const std::vector<uint8_t> &data) {
    if (key.size() != POLY1305_KEY_SIZE)
        throw std::invalid_argument("Poly1305 key must be 32 bytes");

    std::vector<uint8_t> r_bytes(key.begin(), key.begin() + POLY1305_BLOCK_SIZE);
    r_bytes[3] &= 0x0f;
    r_bytes[4] &= 0xfc;
    r_bytes[7] &= 0x0f;
    r_bytes[8] &= 0xfc;
    r_bytes[11] &= 0x0f;
    r_bytes[12] &= 0xfc;
    r_bytes[15] &= 0x0f;

    std::vector<uint8_t> s_bytes(key.begin() + POLY1305_BLOCK_SIZE, key.begin() + POLY1305_KEY_SIZE);

    BigInteger r = BigInteger::from_bytes(_bytes_to_big_endian(r_bytes));
    BigInteger s = BigInteger::from_bytes(_bytes_to_big_endian(s_bytes));
    BigInteger p = (BigInteger(1) << 130) - BigInteger(5);
    BigInteger acc = BigInteger(0);

    for (size_t i = 0; i < data.size(); i += POLY1305_BLOCK_SIZE) {
        size_t len = std::min(data.size() - i, POLY1305_BLOCK_SIZE);
        std::vector<uint8_t> block(data.begin() + i, data.begin() + i + len);
        block.insert(block.end(), POLY1305_BLOCK_SIZE - len, 0x00);
        BigInteger n = BigInteger::from_bytes(_bytes_to_big_endian(block));
        n += BigInteger(1) << 128;
        acc += n;
        acc *= r;
        acc %= p;
    }

    acc += s;
    acc %= (BigInteger(1) << 128);
    std::vector<uint8_t> tag_be = acc.to_bytes(POLY1305_BLOCK_SIZE);
    return _bytes_to_little_endian(tag_be);
}

std::vector<uint8_t> ChaCha20Poly1305::encrypt(
    const std::vector<uint8_t> &key,
    const std::vector<uint8_t> &nonce,
    const std::vector<uint8_t> &plaintext,
    const std::vector<uint8_t> &aad) {

    std::vector<uint8_t> poly_key = _poly1305_keygen(key, nonce);

    std::vector<uint8_t> ciphertext = plaintext;
    _chacha20_crypt(key, nonce, 1, ciphertext);

    std::vector<uint8_t> mac_data = aad;
    _pad16(mac_data);
    mac_data.insert(mac_data.end(), ciphertext.begin(), ciphertext.end());
    _pad16(mac_data);
    size_t len_offset = mac_data.size();
    mac_data.resize(len_offset + 16);
    _store64_le(mac_data, len_offset, static_cast<uint64_t>(aad.size()));
    _store64_le(mac_data, len_offset + 8, static_cast<uint64_t>(ciphertext.size()));

    std::vector<uint8_t> tag = _poly1305_mac(poly_key, mac_data);

    std::vector<uint8_t> result;
    result.reserve(ciphertext.size() + tag.size());
    result.insert(result.end(), ciphertext.begin(), ciphertext.end());
    result.insert(result.end(), tag.begin(), tag.end());
    return result;
}

std::vector<uint8_t> ChaCha20Poly1305::decrypt(
    const std::vector<uint8_t> &key,
    const std::vector<uint8_t> &nonce,
    const std::vector<uint8_t> &ciphertext,
    const std::vector<uint8_t> &tag,
    const std::vector<uint8_t> &aad) {

    if (tag.size() != POLY1305_TAG_SIZE)
        throw std::runtime_error("invalid Poly1305 tag size");

    std::vector<uint8_t> poly_key = _poly1305_keygen(key, nonce);

    std::vector<uint8_t> mac_data = aad;
    _pad16(mac_data);
    mac_data.insert(mac_data.end(), ciphertext.begin(), ciphertext.end());
    _pad16(mac_data);
    size_t len_offset = mac_data.size();
    mac_data.resize(len_offset + 16);
    _store64_le(mac_data, len_offset, static_cast<uint64_t>(aad.size()));
    _store64_le(mac_data, len_offset + 8, static_cast<uint64_t>(ciphertext.size()));

    std::vector<uint8_t> expected_tag = _poly1305_mac(poly_key, mac_data);
    if (expected_tag.size() != tag.size() || !std::equal(expected_tag.begin(), expected_tag.end(), tag.begin()))
        throw std::runtime_error("ChaCha20-Poly1305 authentication failed");

    std::vector<uint8_t> plaintext = ciphertext;
    _chacha20_crypt(key, nonce, 1, plaintext);
    return plaintext;
}
