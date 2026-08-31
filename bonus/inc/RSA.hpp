#pragma once

#include "BigInteger.hpp"
#include <cstdint>
#include <vector>

namespace crypto {

struct RSAKey {
    BigInteger n;  // modulus
    BigInteger e;  // public exponent
    BigInteger d;  // private exponent

    // CRT parameters (optional, for faster signing/decryption)
    BigInteger p;
    BigInteger q;
    BigInteger dp;   // d mod (p-1)
    BigInteger dq;   // d mod (q-1)
    BigInteger qinv; // q^-1 mod p

    bool has_crt() const;
};

class RSA {
public:
    // Generate a key pair with a modulus of `bits` bits (e.g., 1024 or 2048).
    // Default public exponent is 65537.
    static RSAKey generate_key(size_t bits, const BigInteger &e = BigInteger(65537));

    // PKCS#1 v1.5 signature using SHA-256.
    static std::vector<uint8_t> sign_pkcs1_v15(const RSAKey &key, const std::vector<uint8_t> &message);
    static bool verify_pkcs1_v15(const RSAKey &key, const std::vector<uint8_t> &message, const std::vector<uint8_t> &signature);

    // RSA-OAEP with SHA-256 and empty label (MGF1-SHA256).
    static std::vector<uint8_t> encrypt_oaep(const RSAKey &key, const std::vector<uint8_t> &message);
    static std::vector<uint8_t> decrypt_oaep(const RSAKey &key, const std::vector<uint8_t> &ciphertext);

    // Raw RSA primitives (modular exponentiation).
    static std::vector<uint8_t> rsa_public_operation(const RSAKey &key, const std::vector<uint8_t> &data);
    static std::vector<uint8_t> rsa_private_operation(const RSAKey &key, const std::vector<uint8_t> &data);

    // Simple binary export/import: length-prefixed big-endian integers.
    static std::vector<uint8_t> export_public_key(const RSAKey &key);
    static RSAKey import_public_key(const std::vector<uint8_t> &data);
    static std::vector<uint8_t> export_private_key(const RSAKey &key);
    static RSAKey import_private_key(const std::vector<uint8_t> &data);

private:
    static std::vector<uint8_t> _emsa_pkcs1_v15_encode(const std::vector<uint8_t> &message, size_t em_len);
    static bool _emsa_pkcs1_v15_decode(const std::vector<uint8_t> &em, const std::vector<uint8_t> &message);
    static std::vector<uint8_t> _integer_to_bytes(const BigInteger &value, size_t len);
    static BigInteger _bytes_to_integer(const std::vector<uint8_t> &bytes);
    static std::vector<uint8_t> _read_variable_bytes(const std::vector<uint8_t> &data, size_t &offset);
    static void _write_variable_bytes(std::vector<uint8_t> &out, const std::vector<uint8_t> &bytes);
};

} // namespace crypto
