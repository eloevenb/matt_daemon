#pragma once

#include <cstdint>
#include <string>
#include <vector>

class Symmetric {
public:
    static constexpr size_t KEY_SIZE = 32;
    static constexpr size_t NONCE_SIZE = 12;
    static constexpr size_t TAG_SIZE = 16;

    static std::vector<uint8_t> generate_key(void);

    // Encrypts plaintext and returns base64(nonce || ciphertext || tag).
    static std::string encrypt(const std::vector<uint8_t> &key, const std::string &plaintext);

    // Decrypts base64(nonce || ciphertext || tag) and returns plaintext.
    static std::string decrypt(const std::vector<uint8_t> &key, const std::string &encoded);

    static std::vector<uint8_t> decode(const std::string &base64);
    static std::string encode(const std::vector<uint8_t> &bytes);

private:
    static const std::string _base64_chars;
    static bool _is_base64(unsigned char c);
};
