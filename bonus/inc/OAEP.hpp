#pragma once

#include <cstdint>
#include <vector>

class OAEP {
public:
    static std::vector<uint8_t> encode(const std::vector<uint8_t> &message,
                                       size_t em_len,
                                       const std::vector<uint8_t> &label = {});
    static std::vector<uint8_t> decode(const std::vector<uint8_t> &encoded_message,
                                       size_t em_len,
                                       const std::vector<uint8_t> &label = {});

private:
    static std::vector<uint8_t> _hash(const std::vector<uint8_t> &data);
    static std::vector<uint8_t> _mgf1(const std::vector<uint8_t> &seed, size_t length);
};
