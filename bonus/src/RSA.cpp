#include "../inc/RSA.hpp"
#include "../inc/OAEP.hpp"
#include "../inc/SHA256.hpp"
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <random>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

RSA::RSA(size_t key_size, uint64_t public_exponent) :
    _key_size(key_size),
    _public_exponent(public_exponent) {
    std::random_device rd;
    _rng.seed(rd());
}

RSA::KeyPair RSA::generate_key_pair(void) {
    if (_key_size < 16)
        throw std::invalid_argument("key size too small");

    size_t prime_bits = _key_size / 2;
    BigInteger p = BigInteger::random_prime(prime_bits, _rng);
    BigInteger q = BigInteger::random_prime(prime_bits, _rng);
    while (p == q)
        q = BigInteger::random_prime(prime_bits, _rng);

    BigInteger n = p * q;
    BigInteger phi = (p - 1) * (q - 1);
    BigInteger e(_public_exponent);

    if (BigInteger::gcd(e, phi) != BigInteger(1))
        throw std::runtime_error("public exponent is not coprime with phi");

    BigInteger d = BigInteger::mod_inverse(e, phi);
    PublicKey pub{n, _public_exponent};
    PrivateKey priv{n, d};
    return {pub, priv};
}

BigInteger RSA::encrypt(const BigInteger &message, const PublicKey &key) {
    if (message >= key.n)
        throw std::invalid_argument("message is out of range (must be < n)");
    return message.mod_pow(BigInteger(key.e), key.n);
}

BigInteger RSA::decrypt(const BigInteger &ciphertext, const PrivateKey &key) {
    if (ciphertext >= key.n)
        throw std::invalid_argument("ciphertext is out of range (must be < n)");
    return ciphertext.mod_pow(key.d, key.n);
}

BigInteger RSA::encrypt_oaep(const std::vector<uint8_t> &message, const PublicKey &key) {
    size_t k = (key.n.bit_length() + 7) / 8;
    if (k < 2 * SHA256::DIGEST_SIZE + 2)
        throw std::invalid_argument("key too small for OAEP");

    std::vector<uint8_t> em = OAEP::encode(message, k);
    BigInteger m = BigInteger::from_bytes(em);
    if (m >= key.n)
        throw std::runtime_error("OAEP encoded message out of range");
    return encrypt(m, key);
}

std::vector<uint8_t> RSA::decrypt_oaep(const BigInteger &ciphertext, const PrivateKey &key) {
    BigInteger m = decrypt(ciphertext, key);
    size_t k = (key.n.bit_length() + 7) / 8;
    std::vector<uint8_t> em = m.to_bytes(k);
    return OAEP::decode(em, k);
}

static bool read_public_key_file(const std::string &path, std::string &n, std::string &e) {
    std::ifstream file(path);
    if (!file.is_open())
        return false;
    if (!std::getline(file, n))
        return false;
    while (!n.empty() && n.back() == '\r')
        n.pop_back();

    size_t sp = n.find(' ');
    if (sp == std::string::npos)
        return false;

    e = n.substr(sp + 1);
    size_t comment_sp = e.find(' ');
    if (comment_sp != std::string::npos)
        e = e.substr(0, comment_sp);
    n = n.substr(0, sp);
    return true;
}

static bool write_public_key_file(const std::string &path, const std::string &n, const std::string &e) {
    std::ofstream file(path);
    if (!file.is_open())
        return false;
    file << n << " " << e << "\n";
    file.close();
    chmod(path.c_str(), 0644);
    return true;
}

static bool read_private_key_file(const std::string &path, std::string &n, std::string &d) {
    std::ifstream file(path);
    if (!file.is_open())
        return false;
    if (!std::getline(file, n))
        return false;
    if (!std::getline(file, d))
        return false;
    while (!n.empty() && n.back() == '\r')
        n.pop_back();
    while (!d.empty() && d.back() == '\r')
        d.pop_back();
    return true;
}

static bool write_private_key_file(const std::string &path, const std::string &n, const std::string &d) {
    std::ofstream file(path);
    if (!file.is_open())
        return false;
    file << n << "\n" << d << "\n";
    file.close();
    chmod(path.c_str(), 0600);
    return true;
}

static bool ensure_directory(const std::string &path) {
    if (mkdir(path.c_str(), 0755) == 0)
        return true;
    return errno == EEXIST;
}

static std::string u64_to_hex(uint64_t value) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(value));
    return std::string(buf);
}

bool RSA::load_key_pair(const std::string &private_path, const std::string &public_path, KeyPair &out) {
    std::string pub_n, pub_e;
    if (!read_public_key_file(public_path, pub_n, pub_e))
        return false;
    std::string priv_n, priv_d;
    if (!read_private_key_file(private_path, priv_n, priv_d))
        return false;
    try {
        out.public_key.n = BigInteger::from_hex(pub_n);
        out.public_key.e = static_cast<uint64_t>(std::stoull(pub_e, nullptr, 16));
        out.private_key.n = BigInteger::from_hex(priv_n);
        out.private_key.d = BigInteger::from_hex(priv_d);
    } catch (...) {
        return false;
    }
    return true;
}

void RSA::save_key_pair(const std::string &private_path, const std::string &public_path, const KeyPair &keys) {
    if (!write_public_key_file(public_path, keys.public_key.n.to_hex(), u64_to_hex(keys.public_key.e)))
        throw std::runtime_error("Failed to write public key: " + public_path);
    if (!write_private_key_file(private_path, keys.private_key.n.to_hex(), keys.private_key.d.to_hex()))
        throw std::runtime_error("Failed to write private key: " + private_path);
}

RSA::KeyPair RSA::generate_or_load_key_pair(const std::string &directory,
                                            const std::string &private_name,
                                            const std::string &public_name) {
    std::string private_path = directory + "/" + private_name;
    std::string public_path = directory + "/" + public_name;
    KeyPair keys;
    if (load_key_pair(private_path, public_path, keys))
        return keys;
    if (!ensure_directory(directory))
        throw std::runtime_error("Failed to create directory: " + directory);
    RSA rsa(2048, 65537);
    keys = rsa.generate_key_pair();
    save_key_pair(private_path, public_path, keys);
    return keys;
}

bool RSA::load_authorized_keys(const std::string &path, std::vector<PublicKey> &out) {
    out.clear();
    std::ifstream file(path);
    if (!file.is_open())
        return false;

    std::string line;
    while (std::getline(file, line)) {
        while (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty() || line[0] == '#')
            continue;

        size_t sp = line.find(' ');
        if (sp == std::string::npos)
            continue;

        try {
            PublicKey key;
            key.n = BigInteger::from_hex(line.substr(0, sp));
            key.e = static_cast<uint64_t>(std::stoull(line.substr(sp + 1), nullptr, 16));
            out.push_back(key);
        } catch (const std::exception &) {
            continue;
        }
    }
    return true;
}
