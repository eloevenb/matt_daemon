#include "OAEP.hpp"
#include "SHA256.hpp"
#include <algorithm>
#include <cstddef>
#include <random>
#include <stdexcept>

namespace crypto {

std::vector<uint8_t> OAEP::_mgf1_sha256(const std::vector<uint8_t> &seed, size_t len) {
    std::vector<uint8_t> out;
    out.reserve(len);
    uint32_t counter = 0;
    while (out.size() < len) {
        std::vector<uint8_t> in = seed;
        for (int i = 3; i >= 0; i--)
            in.push_back(static_cast<uint8_t>(counter >> (i * 8)));
        std::vector<uint8_t> h = SHA256::hash(in);
        out.insert(out.end(), h.begin(), h.end());
        counter++;
    }
    out.resize(len);
    return out;
}

std::vector<uint8_t> OAEP::encode(const std::vector<uint8_t> &message, size_t k) {
    size_t hLen = 32;
    if (k < 2 * hLen + 2)
        throw std::runtime_error("RSA-OAEP modulus too short");
    if (message.size() > k - 2 * hLen - 2)
        throw std::runtime_error("RSA-OAEP message too long");

    std::vector<uint8_t> lHash = SHA256::hash("");
    std::vector<uint8_t> ps(k - message.size() - 2 * hLen - 2, 0);
    std::vector<uint8_t> db;
    db.insert(db.end(), lHash.begin(), lHash.end());
    db.insert(db.end(), ps.begin(), ps.end());
    db.push_back(0x01);
    db.insert(db.end(), message.begin(), message.end());

    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint32_t> dist(0, 0xff);
    std::vector<uint8_t> seed(hLen);
    for (auto &b : seed)
        b = static_cast<uint8_t>(dist(gen));

    std::vector<uint8_t> dbMask = _mgf1_sha256(seed, k - hLen - 1);
    std::vector<uint8_t> maskedDB(db.size());
    for (size_t i = 0; i < db.size(); i++)
        maskedDB[i] = db[i] ^ dbMask[i];

    std::vector<uint8_t> seedMask = _mgf1_sha256(maskedDB, hLen);
    std::vector<uint8_t> maskedSeed(hLen);
    for (size_t i = 0; i < hLen; i++)
        maskedSeed[i] = seed[i] ^ seedMask[i];

    std::vector<uint8_t> em;
    em.push_back(0x00);
    em.insert(em.end(), maskedSeed.begin(), maskedSeed.end());
    em.insert(em.end(), maskedDB.begin(), maskedDB.end());
    return em;
}

std::vector<uint8_t> OAEP::decode(const std::vector<uint8_t> &em) {
    size_t k = em.size();
    size_t hLen = 32;
    if (k < 2 * hLen + 2 || em[0] != 0x00)
        throw std::runtime_error("RSA-OAEP decoding failed");

    std::vector<uint8_t> maskedSeed(em.begin() + 1, em.begin() + 1 + static_cast<std::ptrdiff_t>(hLen));
    std::vector<uint8_t> maskedDB(em.begin() + 1 + static_cast<std::ptrdiff_t>(hLen), em.end());

    std::vector<uint8_t> seedMask = _mgf1_sha256(maskedDB, hLen);
    std::vector<uint8_t> seed(hLen);
    for (size_t i = 0; i < hLen; i++)
        seed[i] = maskedSeed[i] ^ seedMask[i];

    std::vector<uint8_t> dbMask = _mgf1_sha256(seed, k - hLen - 1);
    std::vector<uint8_t> db(maskedDB.size());
    for (size_t i = 0; i < maskedDB.size(); i++)
        db[i] = maskedDB[i] ^ dbMask[i];

    std::vector<uint8_t> lHash = SHA256::hash("");
    if (!std::equal(lHash.begin(), lHash.end(), db.begin()))
        throw std::runtime_error("RSA-OAEP label hash mismatch");

    size_t idx = hLen;
    while (idx < db.size() && db[idx] == 0x00)
        idx++;
    if (idx >= db.size() || db[idx] != 0x01)
        throw std::runtime_error("RSA-OAEP separator not found");
    idx++;
    return std::vector<uint8_t>(db.begin() + static_cast<std::ptrdiff_t>(idx), db.end());
}

} // namespace crypto
