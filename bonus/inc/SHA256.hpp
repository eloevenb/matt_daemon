#pragma once

#include <cstdint>
#include <string>
#include <vector>

class SHA256 {
public:
    static constexpr size_t DIGEST_SIZE = 32;

    SHA256(void);

    void update(const uint8_t *data, size_t len);
    void update(const std::string &data);
    void update(const std::vector<uint8_t> &data);
    std::vector<uint8_t> finalize(void);

    static std::vector<uint8_t> hash(const uint8_t *data, size_t len);
    static std::vector<uint8_t> hash(const std::string &data);
    static std::vector<uint8_t> hash(const std::vector<uint8_t> &data);

private:
    uint32_t _state[8];
    uint64_t _bit_count;
    std::vector<uint8_t> _buffer;

    void _process_block(const uint8_t block[64]);
    void _pad(void);
};
