#include "OAEP.hpp"
#include "SHA256.hpp"

#include <algorithm>
#include <random>
#include <stdexcept>

std::vector<uint8_t> OAEP::_hash(const std::vector<uint8_t> &data) {
    return SHA256::hash(data);
}

std::vector<uint8_t> OAEP::_mgf1(const std::vector<uint8_t> &seed, size_t length) {
    std::vector<uint8_t> output;
    output.reserve(length);
    for (uint32_t counter = 0; output.size() < length; ++counter) {
        std::vector<uint8_t> input = seed;
        input.push_back(static_cast<uint8_t>((counter >> 24) & 0xFF));
        input.push_back(static_cast<uint8_t>((counter >> 16) & 0xFF));
        input.push_back(static_cast<uint8_t>((counter >> 8) & 0xFF));
        input.push_back(static_cast<uint8_t>(counter & 0xFF));
        std::vector<uint8_t> hash = _hash(input);
        size_t needed = length - output.size();
        output.insert(output.end(), hash.begin(), hash.begin() + std::min(needed, hash.size()));
    }
    return output;
}

std::vector<uint8_t> OAEP::encode(const std::vector<uint8_t> &message,
                                  size_t em_len,
                                  const std::vector<uint8_t> &label) {
    const size_t hLen = SHA256::DIGEST_SIZE;
    if (em_len < 2 * hLen + 2)
        throw std::invalid_argument("encoded message length too small for OAEP");
    if (message.size() > em_len - 2 * hLen - 2)
        throw std::invalid_argument("message too long for OAEP encoding");

    std::vector<uint8_t> lHash = _hash(label);
    std::vector<uint8_t> ps(em_len - message.size() - 2 * hLen - 2, 0x00);
    std::vector<uint8_t> db;
    db.reserve(em_len - hLen - 1);
    db.insert(db.end(), lHash.begin(), lHash.end());
    db.insert(db.end(), ps.begin(), ps.end());
    db.push_back(0x01);
    db.insert(db.end(), message.begin(), message.end());

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<uint8_t> seed(hLen);
    for (size_t i = 0; i < hLen; ++i)
        seed[i] = static_cast<uint8_t>(dist(gen));

    std::vector<uint8_t> dbMask = _mgf1(seed, em_len - hLen - 1);
    std::vector<uint8_t> maskedDB(db.size());
    for (size_t i = 0; i < db.size(); ++i)
        maskedDB[i] = db[i] ^ dbMask[i];

    std::vector<uint8_t> seedMask = _mgf1(maskedDB, hLen);
    std::vector<uint8_t> maskedSeed(seed.size());
    for (size_t i = 0; i < seed.size(); ++i)
        maskedSeed[i] = seed[i] ^ seedMask[i];

    std::vector<uint8_t> em;
    em.reserve(em_len);
    em.push_back(0x00);
    em.insert(em.end(), maskedSeed.begin(), maskedSeed.end());
    em.insert(em.end(), maskedDB.begin(), maskedDB.end());
    return em;
}

std::vector<uint8_t> OAEP::decode(const std::vector<uint8_t> &encoded_message,
                                  size_t em_len,
                                  const std::vector<uint8_t> &label) {
    const size_t hLen = SHA256::DIGEST_SIZE;
    if (encoded_message.size() != em_len)
        throw std::invalid_argument("invalid encoded message length");
    if (em_len < 2 * hLen + 2)
        throw std::invalid_argument("encoded message length too small for OAEP");
    if (encoded_message[0] != 0x00)
        throw std::invalid_argument("invalid OAEP leading byte");

    std::vector<uint8_t> maskedSeed(encoded_message.begin() + 1,
                                    encoded_message.begin() + 1 + hLen);
    std::vector<uint8_t> maskedDB(encoded_message.begin() + 1 + hLen,
                                  encoded_message.end());

    std::vector<uint8_t> seedMask = _mgf1(maskedDB, hLen);
    std::vector<uint8_t> seed(hLen);
    for (size_t i = 0; i < hLen; ++i)
        seed[i] = maskedSeed[i] ^ seedMask[i];

    std::vector<uint8_t> dbMask = _mgf1(seed, em_len - hLen - 1);
    std::vector<uint8_t> db(maskedDB.size());
    for (size_t i = 0; i < db.size(); ++i)
        db[i] = maskedDB[i] ^ dbMask[i];

    std::vector<uint8_t> lHash = _hash(label);
    for (size_t i = 0; i < hLen; ++i) {
        if (db[i] != lHash[i])
            throw std::runtime_error("OAEP label hash mismatch");
    }

    size_t pos = hLen;
    while (pos < db.size() && db[pos] == 0x00)
        ++pos;
    if (pos == db.size() || db[pos] != 0x01)
        throw std::runtime_error("OAEP padding separator not found");

    return std::vector<uint8_t>(db.begin() + pos + 1, db.end());
}
