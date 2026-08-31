#pragma once

#include <cstdint>
#include <vector>
#include <string>

namespace crypto {

class SHA256 {
public:
    static std::vector<uint8_t> hash(const std::vector<uint8_t> &data);
    static std::vector<uint8_t> hash(const std::string &data);
    static std::vector<uint8_t> hash(const uint8_t *data, size_t len);

private:
    static void transform(uint32_t state[8], const uint8_t block[64]);
};

} // namespace crypto
