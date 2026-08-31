#include "RSA.hpp"
#include "OAEP.hpp"
#include "SHA256.hpp"
#include "BigInteger.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace crypto {

bool RSAKey::has_crt() const {
    return !p.is_zero() && !q.is_zero() && !dp.is_zero() && !dq.is_zero() && !qinv.is_zero();
}

RSAKey RSA::generate_key(size_t bits, const BigInteger &e) {
    if (bits < 512 || bits % 2 != 0)
        throw std::invalid_argument("RSA key size must be an even number >= 512");

    size_t prime_bits = bits / 2;
    BigInteger p, q, phi, d;

    p = BigInteger::generate_prime(prime_bits);
    while (true) {
        q = BigInteger::generate_prime(prime_bits);
        if (q == p)
            continue;
        BigInteger n = p * q;
        BigInteger p1 = p - BigInteger(1);
        BigInteger q1 = q - BigInteger(1);
        phi = p1 * q1;
        if (e.gcd(phi) != BigInteger(1))
            continue;
        d = e.mod_inverse(phi);
        RSAKey key;
        key.n = n;
        key.e = e;
        key.d = d;
        key.p = p;
        key.q = q;
        key.dp = d % p1;
        key.dq = d % q1;
        key.qinv = q.mod_inverse(p);
        return key;
    }
}

std::vector<uint8_t> RSA::rsa_public_operation(const RSAKey &key, const std::vector<uint8_t> &data) {
    BigInteger m = _bytes_to_integer(data);
    if (m >= key.n)
        throw std::runtime_error("RSA public operation input too large");
    BigInteger c = m.mod_exp(key.e, key.n);
    size_t out_len = (key.n.bit_length() + 7) / 8;
    return _integer_to_bytes(c, out_len);
}

std::vector<uint8_t> RSA::rsa_private_operation(const RSAKey &key, const std::vector<uint8_t> &data) {
    BigInteger c = _bytes_to_integer(data);
    if (c >= key.n)
        throw std::runtime_error("RSA private operation input too large");

    BigInteger m;
    if (key.has_crt()) {
        BigInteger m1 = c.mod_exp(key.dp, key.p);
        BigInteger m2 = c.mod_exp(key.dq, key.q);
        BigInteger h = (m1 - m2) * key.qinv % key.p;
        if (h < BigInteger(0))
            h += key.p;
        m = m2 + key.q * h;
    } else {
        m = c.mod_exp(key.d, key.n);
    }
    size_t out_len = (key.n.bit_length() + 7) / 8;
    return _integer_to_bytes(m, out_len);
}

std::vector<uint8_t> RSA::sign_pkcs1_v15(const RSAKey &key, const std::vector<uint8_t> &message) {
    size_t k = (key.n.bit_length() + 7) / 8;
    std::vector<uint8_t> em = _emsa_pkcs1_v15_encode(message, k);
    return rsa_private_operation(key, em);
}

bool RSA::verify_pkcs1_v15(const RSAKey &key, const std::vector<uint8_t> &message, const std::vector<uint8_t> &signature) {
    size_t k = (key.n.bit_length() + 7) / 8;
    if (signature.size() != k)
        return false;
    std::vector<uint8_t> em;
    try {
        em = rsa_public_operation(key, signature);
    } catch (const std::exception &) {
        return false;
    }
    if (em.size() != k)
        return false;
    return _emsa_pkcs1_v15_decode(em, message);
}

std::vector<uint8_t> RSA::encrypt_oaep(const RSAKey &key, const std::vector<uint8_t> &message) {
    size_t k = (key.n.bit_length() + 7) / 8;
    return rsa_public_operation(key, OAEP::encode(message, k));
}

std::vector<uint8_t> RSA::decrypt_oaep(const RSAKey &key, const std::vector<uint8_t> &ciphertext) {
    size_t k = (key.n.bit_length() + 7) / 8;
    if (ciphertext.size() != k)
        throw std::runtime_error("RSA-OAEP ciphertext length invalid");
    return OAEP::decode(rsa_private_operation(key, ciphertext));
}

std::vector<uint8_t> RSA::export_public_key(const RSAKey &key) {
    std::vector<uint8_t> out;
    std::vector<uint8_t> n_bytes = key.n.to_bytes(0, true);
    std::vector<uint8_t> e_bytes = key.e.to_bytes(0, true);
    _write_variable_bytes(out, n_bytes);
    _write_variable_bytes(out, e_bytes);
    return out;
}

RSAKey RSA::import_public_key(const std::vector<uint8_t> &data) {
    size_t offset = 0;
    RSAKey key;
    key.n = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.e = _bytes_to_integer(_read_variable_bytes(data, offset));
    if (offset != data.size())
        throw std::runtime_error("RSA public key import: extra data");
    return key;
}

std::vector<uint8_t> RSA::export_private_key(const RSAKey &key) {
    std::vector<uint8_t> out;
    _write_variable_bytes(out, key.n.to_bytes(0, true));
    _write_variable_bytes(out, key.e.to_bytes(0, true));
    _write_variable_bytes(out, key.d.to_bytes(0, true));
    _write_variable_bytes(out, key.p.to_bytes(0, true));
    _write_variable_bytes(out, key.q.to_bytes(0, true));
    _write_variable_bytes(out, key.dp.to_bytes(0, true));
    _write_variable_bytes(out, key.dq.to_bytes(0, true));
    _write_variable_bytes(out, key.qinv.to_bytes(0, true));
    return out;
}

RSAKey RSA::import_private_key(const std::vector<uint8_t> &data) {
    size_t offset = 0;
    RSAKey key;
    key.n = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.e = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.d = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.p = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.q = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.dp = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.dq = _bytes_to_integer(_read_variable_bytes(data, offset));
    key.qinv = _bytes_to_integer(_read_variable_bytes(data, offset));
    if (offset != data.size())
        throw std::runtime_error("RSA private key import: extra data");
    return key;
}

// DER-encoded DigestInfo for SHA-256: 30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20
static const uint8_t PKCS1_V15_SHA256_DER[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};

std::vector<uint8_t> RSA::_emsa_pkcs1_v15_encode(const std::vector<uint8_t> &message, size_t em_len) {
    std::vector<uint8_t> hash = SHA256::hash(message);
    std::vector<uint8_t> t;
    t.insert(t.end(), PKCS1_V15_SHA256_DER, PKCS1_V15_SHA256_DER + sizeof(PKCS1_V15_SHA256_DER));
    t.insert(t.end(), hash.begin(), hash.end());

    if (em_len < t.size() + 11)
        throw std::runtime_error("PKCS#1 v1.5 encoding error: intended encoded message length too short");

    size_t ps_len = em_len - t.size() - 3;
    std::vector<uint8_t> em;
    em.push_back(0x00);
    em.push_back(0x01);
    em.insert(em.end(), ps_len, 0xff);
    em.push_back(0x00);
    em.insert(em.end(), t.begin(), t.end());
    return em;
}

bool RSA::_emsa_pkcs1_v15_decode(const std::vector<uint8_t> &em, const std::vector<uint8_t> &message) {
    if (em.size() < 11)
        return false;
    if (em[0] != 0x00 || em[1] != 0x01)
        return false;
    size_t idx = 2;
    while (idx < em.size() && em[idx] == 0xff)
        idx++;
    if (idx >= em.size() || em[idx] != 0x00)
        return false;
    idx++;
    std::vector<uint8_t> t(em.begin() + idx, em.end());
    if (t.size() < sizeof(PKCS1_V15_SHA256_DER) + 32)
        return false;
    if (!std::equal(t.begin(), t.begin() + sizeof(PKCS1_V15_SHA256_DER), PKCS1_V15_SHA256_DER))
        return false;
    std::vector<uint8_t> expected_hash = SHA256::hash(message);
    return std::equal(expected_hash.begin(), expected_hash.end(), t.begin() + sizeof(PKCS1_V15_SHA256_DER));
}

std::vector<uint8_t> RSA::_integer_to_bytes(const BigInteger &value, size_t len) {
    return value.to_bytes(len, true);
}

BigInteger RSA::_bytes_to_integer(const std::vector<uint8_t> &bytes) {
    return BigInteger(bytes, true);
}

std::vector<uint8_t> RSA::_read_variable_bytes(const std::vector<uint8_t> &data, size_t &offset) {
    if (offset + 4 > data.size())
        throw std::runtime_error("RSA key import: truncated length");
    uint32_t len = 0;
    for (int i = 0; i < 4; i++) {
        len = (len << 8) | data[offset + i];
    }
    offset += 4;
    if (offset + len > data.size())
        throw std::runtime_error("RSA key import: truncated data");
    std::vector<uint8_t> result(data.begin() + offset, data.begin() + offset + len);
    offset += len;
    return result;
}

void RSA::_write_variable_bytes(std::vector<uint8_t> &out, const std::vector<uint8_t> &bytes) {
    uint32_t len = static_cast<uint32_t>(bytes.size());
    for (int i = 3; i >= 0; i--) {
        out.push_back(static_cast<uint8_t>(len >> (i * 8)));
    }
    out.insert(out.end(), bytes.begin(), bytes.end());
}

} // namespace crypto
