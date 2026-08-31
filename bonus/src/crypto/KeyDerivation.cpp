#include "KeyDerivation.hpp"
#include "SHA256.hpp"
#include <cstring>

namespace crypto {

std::vector<uint8_t> KeyDerivation::derive(const std::vector<uint8_t> &shared_secret,
                                           const std::vector<uint8_t> &exchange_hash,
                                           char id, size_t len) {
    if (len == 0)
        return {};
    std::vector<uint8_t> out;
    out.reserve(len);

    std::vector<uint8_t> base;
    base.reserve(shared_secret.size() + exchange_hash.size() + 1 + shared_secret.size() + exchange_hash.size());
    base.insert(base.end(), shared_secret.begin(), shared_secret.end());
    base.insert(base.end(), exchange_hash.begin(), exchange_hash.end());
    base.push_back(static_cast<uint8_t>(id));
    base.insert(base.end(), shared_secret.begin(), shared_secret.end());
    base.insert(base.end(), exchange_hash.begin(), exchange_hash.end());

    std::vector<uint8_t> prev = SHA256::hash(base);
    out.insert(out.end(), prev.begin(), prev.end());

    while (out.size() < len) {
        std::vector<uint8_t> round;
        round.insert(round.end(), base.begin(), base.end());
        round.insert(round.end(), prev.begin(), prev.end());
        prev = SHA256::hash(round);
        out.insert(out.end(), prev.begin(), prev.end());
    }

    out.resize(len);
    return out;
}

void KeyDerivation::derive_session_keys(const std::vector<uint8_t> &shared_secret,
                                        const std::vector<uint8_t> &exchange_hash,
                                        std::array<uint8_t, 32> &client_to_server_key,
                                        std::array<uint8_t, 32> &server_to_client_key,
                                        std::array<uint8_t, 12> &client_to_server_nonce,
                                        std::array<uint8_t, 12> &server_to_client_nonce) {
    std::vector<uint8_t> cs = derive(shared_secret, exchange_hash, 'C', 32);
    std::vector<uint8_t> sc = derive(shared_secret, exchange_hash, 'D', 32);
    std::vector<uint8_t> csn = derive(shared_secret, exchange_hash, 'A', 12);
    std::vector<uint8_t> scn = derive(shared_secret, exchange_hash, 'B', 12);

    std::memcpy(client_to_server_key.data(), cs.data(), 32);
    std::memcpy(server_to_client_key.data(), sc.data(), 32);
    std::memcpy(client_to_server_nonce.data(), csn.data(), 12);
    std::memcpy(server_to_client_nonce.data(), scn.data(), 12);
}

std::vector<uint8_t> KeyDerivation::exchange_hash(const std::vector<uint8_t> &transcript) {
    return SHA256::hash(transcript);
}

} // namespace crypto
