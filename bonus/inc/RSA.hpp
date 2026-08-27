#pragma once

#include "BigInteger.hpp"
#include <random>
#include <vector>

class RSA {
public:
    struct PublicKey {
        BigInteger n;
        uint64_t e;
    };

    struct PrivateKey {
        BigInteger n;
        BigInteger d;
    };

    struct KeyPair {
        PublicKey public_key;
        PrivateKey private_key;
    };

    RSA(size_t key_size = 2048, uint64_t public_exponent = 65537);
    KeyPair generate_key_pair(void);

    static bool load_key_pair(const std::string &private_path, const std::string &public_path, KeyPair &out);
    static void save_key_pair(const std::string &private_path, const std::string &public_path, const KeyPair &keys);
    static KeyPair generate_or_load_key_pair(const std::string &directory,
                                               const std::string &private_name = "privatekey.rsa",
                                               const std::string &public_name = "publickey.rsa");
    static bool load_authorized_keys(const std::string &path, std::vector<PublicKey> &out);

    static BigInteger encrypt(const BigInteger &message, const PublicKey &key);
    static BigInteger decrypt(const BigInteger &ciphertext, const PrivateKey &key);

    static BigInteger encrypt_oaep(const std::vector<uint8_t> &message, const PublicKey &key);
    static std::vector<uint8_t> decrypt_oaep(const BigInteger &ciphertext, const PrivateKey &key);

private:
    size_t _key_size;
    uint64_t _public_exponent;
    std::mt19937_64 _rng;
};
