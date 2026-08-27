#pragma once

#include <cstdint>
#include <vector>

class ChaCha20Poly1305 {
public:
    static std::vector<uint8_t> encrypt(
        const std::vector<uint8_t> &key,
        const std::vector<uint8_t> &nonce,
        const std::vector<uint8_t> &plaintext,
        const std::vector<uint8_t> &aad = {}
    );

    static std::vector<uint8_t> decrypt(
        const std::vector<uint8_t> &key,
        const std::vector<uint8_t> &nonce,
        const std::vector<uint8_t> &ciphertext,
        const std::vector<uint8_t> &tag,
        const std::vector<uint8_t> &aad = {}
    );

private:
    static void _chacha20_block(const std::vector<uint8_t> &key,
                                const std::vector<uint8_t> &nonce,
                                uint32_t counter,
                                std::vector<uint8_t> &output);
    static void _chacha20_crypt(const std::vector<uint8_t> &key,
                                const std::vector<uint8_t> &nonce,
                                uint32_t counter,
                                std::vector<uint8_t> &data);
    static std::vector<uint8_t> _poly1305_keygen(const std::vector<uint8_t> &key,
                                                 const std::vector<uint8_t> &nonce);
    static std::vector<uint8_t> _poly1305_mac(const std::vector<uint8_t> &key,
                                              const std::vector<uint8_t> &data);

    static void _quarter_round(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d);
    static uint32_t _rotl(uint32_t value, int bits);
    static uint32_t _load32_le(const uint8_t *p);
    static void _store32_le(uint8_t *p, uint32_t value);
    static void _pad16(std::vector<uint8_t> &data);
};
