#include "ChaCha20Poly1305.hpp"
#include "ChaCha20.hpp"
#include "Poly1305.hpp"
#include <cstring>
#include <stdexcept>

namespace crypto {

std::array<uint8_t, 32> ChaCha20Poly1305::_poly1305_key(const std::array<uint8_t, 32> &key, const std::array<uint8_t, 12> &nonce) {
    ChaCha20 cipher(key.data(), 0);
    cipher.set_nonce(nonce.data());
    std::vector<uint8_t> first_block(64);
    cipher.keystream(first_block, 64);
    std::array<uint8_t, 32> poly_key;
    std::memcpy(poly_key.data(), first_block.data(), 32);
    return poly_key;
}

std::vector<uint8_t> ChaCha20Poly1305::_pad16(const std::vector<uint8_t> &data) {
    if (data.size() % 16 == 0)
        return data;
    std::vector<uint8_t> padded = data;
    padded.resize(((data.size() + 15) / 16) * 16, 0);
    return padded;
}

void ChaCha20Poly1305::_write_le64(uint64_t value, uint8_t *out) {
    for (int i = 0; i < 8; i++)
        out[i] = static_cast<uint8_t>(value >> (i * 8));
}

std::vector<uint8_t> ChaCha20Poly1305::seal(
    const std::array<uint8_t, 32> &key,
    const std::array<uint8_t, 12> &nonce,
    const std::vector<uint8_t> &plaintext,
    const std::vector<uint8_t> &aad) {

    std::array<uint8_t, 32> poly_key = _poly1305_key(key, nonce);

    ChaCha20 cipher(key.data(), 1);
    cipher.set_nonce(nonce.data());
    std::vector<uint8_t> ciphertext(plaintext.size());
    cipher.encrypt(plaintext.data(), ciphertext.data(), plaintext.size());

    Poly1305 mac(poly_key);
    std::vector<uint8_t> padded_aad = _pad16(aad);
    std::vector<uint8_t> padded_ciphertext = _pad16(ciphertext);
    mac.update(padded_aad);
    mac.update(padded_ciphertext);

    uint8_t lens[16];
    _write_le64(aad.size(), lens);
    _write_le64(ciphertext.size(), lens + 8);
    std::array<uint8_t, 16> lens_arr;
    std::memcpy(lens_arr.data(), lens, 16);
    mac.update(lens_arr.data(), lens_arr.size());

    std::array<uint8_t, 16> tag = mac.finalize();
    ciphertext.insert(ciphertext.end(), tag.begin(), tag.end());
    return ciphertext;
}

std::vector<uint8_t> ChaCha20Poly1305::open(
    const std::array<uint8_t, 32> &key,
    const std::array<uint8_t, 12> &nonce,
    const std::vector<uint8_t> &ciphertext,
    const std::vector<uint8_t> &aad) {

    if (ciphertext.size() < 16)
        throw std::runtime_error("ChaCha20Poly1305 ciphertext too short");

    std::array<uint8_t, 32> poly_key = _poly1305_key(key, nonce);

    std::vector<uint8_t> encrypted(ciphertext.begin(), ciphertext.end() - 16);
    std::array<uint8_t, 16> received_tag;
    std::memcpy(received_tag.data(), ciphertext.data() + ciphertext.size() - 16, 16);

    Poly1305 mac(poly_key);
    std::vector<uint8_t> padded_aad = _pad16(aad);
    std::vector<uint8_t> padded_ciphertext = _pad16(encrypted);
    mac.update(padded_aad);
    mac.update(padded_ciphertext);

    uint8_t lens[16];
    _write_le64(aad.size(), lens);
    _write_le64(encrypted.size(), lens + 8);
    std::array<uint8_t, 16> lens_arr;
    std::memcpy(lens_arr.data(), lens, 16);
    mac.update(lens_arr.data(), lens_arr.size());

    std::array<uint8_t, 16> computed_tag = mac.finalize();
    if (std::memcmp(received_tag.data(), computed_tag.data(), 16) != 0)
        throw std::runtime_error("ChaCha20Poly1305 authentication failed");

    ChaCha20 cipher(key.data(), 1);
    cipher.set_nonce(nonce.data());
    std::vector<uint8_t> plaintext(encrypted.size());
    cipher.encrypt(encrypted.data(), plaintext.data(), encrypted.size());
    return plaintext;
}

} // namespace crypto
