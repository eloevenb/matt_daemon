#include "Symmetric.hpp"
#include "ChaCha20Poly1305.hpp"

#include <random>
#include <stdexcept>

const std::string Symmetric::_base64_chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/";

std::vector<uint8_t> Symmetric::generate_key(void) {
    std::vector<uint8_t> key(KEY_SIZE);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto &b : key)
        b = static_cast<uint8_t>(dist(gen));
    return key;
}

std::string Symmetric::encrypt(const std::vector<uint8_t> &key, const std::string &plaintext) {
    if (key.size() != KEY_SIZE)
        throw std::invalid_argument("invalid symmetric key size");

    std::vector<uint8_t> nonce(NONCE_SIZE);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto &b : nonce)
        b = static_cast<uint8_t>(dist(gen));

    std::vector<uint8_t> pt(plaintext.begin(), plaintext.end());
    std::vector<uint8_t> encrypted = ChaCha20Poly1305::encrypt(key, nonce, pt, {});

    std::vector<uint8_t> frame;
    frame.reserve(NONCE_SIZE + encrypted.size());
    frame.insert(frame.end(), nonce.begin(), nonce.end());
    frame.insert(frame.end(), encrypted.begin(), encrypted.end());
    return encode(frame);
}

std::string Symmetric::decrypt(const std::vector<uint8_t> &key, const std::string &encoded) {
    if (key.size() != KEY_SIZE)
        throw std::invalid_argument("invalid symmetric key size");

    std::vector<uint8_t> frame = decode(encoded);
    if (frame.size() < NONCE_SIZE + TAG_SIZE)
        throw std::runtime_error("symmetric frame too short");

    std::vector<uint8_t> nonce(frame.begin(), frame.begin() + NONCE_SIZE);
    std::vector<uint8_t> ciphertext(frame.begin() + NONCE_SIZE, frame.end() - TAG_SIZE);
    std::vector<uint8_t> tag(frame.end() - TAG_SIZE, frame.end());

    std::vector<uint8_t> pt = ChaCha20Poly1305::decrypt(key, nonce, ciphertext, tag, {});
    return std::string(pt.begin(), pt.end());
}

std::string Symmetric::encode(const std::vector<uint8_t> &bytes) {
    std::string encoded;
    encoded.reserve(((bytes.size() + 2) / 3) * 4);
    size_t i = 0;
    uint8_t array3[3];
    uint8_t array4[4];
    for (auto b : bytes) {
        array3[i++] = b;
        if (i == 3) {
            array4[0] = (array3[0] & 0xfc) >> 2;
            array4[1] = ((array3[0] & 0x03) << 4) + ((array3[1] & 0xf0) >> 4);
            array4[2] = ((array3[1] & 0x0f) << 2) + ((array3[2] & 0xc0) >> 6);
            array4[3] = array3[2] & 0x3f;
            for (int j = 0; j < 4; ++j)
                encoded.push_back(_base64_chars[array4[j]]);
            i = 0;
        }
    }
    if (i != 0) {
        for (size_t j = i; j < 3; ++j)
            array3[j] = 0;
        array4[0] = (array3[0] & 0xfc) >> 2;
        array4[1] = ((array3[0] & 0x03) << 4) + ((array3[1] & 0xf0) >> 4);
        array4[2] = ((array3[1] & 0x0f) << 2) + ((array3[2] & 0xc0) >> 6);
        array4[3] = array3[2] & 0x3f;
        for (size_t j = 0; j < i + 1; ++j)
            encoded.push_back(_base64_chars[array4[j]]);
        while (i++ < 3)
            encoded.push_back('=');
    }
    return encoded;
}

std::vector<uint8_t> Symmetric::decode(const std::string &base64) {
    if (base64.size() % 4 != 0)
        throw std::runtime_error("invalid base64 input length");

    size_t in_len = base64.size();
    size_t i = 0;
    uint8_t array4[4];
    uint8_t array3[3];
    std::vector<uint8_t> decoded;

    while (in_len-- && base64[i] != '=' && _is_base64(base64[i])) {
        array4[i % 4] = static_cast<uint8_t>(_base64_chars.find(base64[i]));
        if (++i % 4 == 0) {
            array3[0] = (array4[0] << 2) + ((array4[1] & 0x30) >> 4);
            array3[1] = ((array4[1] & 0x0f) << 4) + ((array4[2] & 0x3c) >> 2);
            array3[2] = ((array4[2] & 0x03) << 6) + array4[3];
            for (int j = 0; j < 3; ++j)
                decoded.push_back(array3[j]);
        }
    }

    if (base64[i] == '=') {
        array4[i % 4] = 0;
        if (i % 4 == 2) {
            array3[0] = (array4[0] << 2) + ((array4[1] & 0x30) >> 4);
            decoded.push_back(array3[0]);
        } else if (i % 4 == 3) {
            array3[0] = (array4[0] << 2) + ((array4[1] & 0x30) >> 4);
            array3[1] = ((array4[1] & 0x0f) << 4) + ((array4[2] & 0x3c) >> 2);
            decoded.push_back(array3[0]);
            decoded.push_back(array3[1]);
        }
    }

    return decoded;
}

bool Symmetric::_is_base64(unsigned char c) {
    return (isalnum(c) || c == '+' || c == '/');
}
