#pragma once

#include <cstdint>
#include <vector>

namespace crypto {

// zlib (RFC 1950) wrapping DEFLATE (RFC 1951), the compression SSH uses
// ("zlib" / "zlib@openssh.com").  Implemented from scratch, no libz.
//
// Each call produces or consumes a complete zlib stream.  Session messages
// are compressed independently after authentication (delayed compression).
class Zlib {
public:
    static const size_t DEFAULT_MAX_OUT = 1024 * 1024;

    static std::vector<uint8_t> compress(const std::vector<uint8_t> &data);
    static std::vector<uint8_t> compress(const uint8_t *data, size_t len);

    static std::vector<uint8_t> decompress(const std::vector<uint8_t> &data,
                                           size_t max_out = DEFAULT_MAX_OUT);
    static std::vector<uint8_t> decompress(const uint8_t *data, size_t len,
                                           size_t max_out = DEFAULT_MAX_OUT);

    static uint32_t adler32(const uint8_t *data, size_t len);
};

} // namespace crypto
