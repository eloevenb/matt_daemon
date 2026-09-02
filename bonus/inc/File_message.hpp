#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct File_message {
    std::string dest;
    std::string name;
    uint64_t total_size;
    bool last;
    std::vector<uint8_t> data;

    std::vector<uint8_t> encode(void) const;
    static bool decode(const std::vector<uint8_t> &payload, File_message &out);
};

inline void file_message_put_u32(std::vector<uint8_t> &out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

inline void file_message_put_u64(std::vector<uint8_t> &out, uint64_t value) {
    for (int i = 7; i >= 0; i--)
        out.push_back(static_cast<uint8_t>(value >> (i * 8)));
}

inline bool file_message_get_u32(const std::vector<uint8_t> &in, size_t &i, uint32_t &value) {
    if (i + 4 > in.size())
        return (false);
    value = (static_cast<uint32_t>(in[i]) << 24)
          | (static_cast<uint32_t>(in[i + 1]) << 16)
          | (static_cast<uint32_t>(in[i + 2]) << 8)
          | static_cast<uint32_t>(in[i + 3]);
    i += 4;
    return (true);
}

inline bool file_message_get_u64(const std::vector<uint8_t> &in, size_t &i, uint64_t &value) {
    if (i + 8 > in.size())
        return (false);
    value = 0;
    for (int n = 0; n < 8; n++)
        value = (value << 8) | static_cast<uint64_t>(in[i + n]);
    i += 8;
    return (true);
}

inline bool file_message_get_bytes(const std::vector<uint8_t> &in, size_t &i, uint32_t len, std::string &out) {
    if (i + len > in.size())
        return (false);
    out.assign(reinterpret_cast<const char *>(in.data() + i), len);
    i += len;
    return (true);
}

inline std::vector<uint8_t> File_message::encode(void) const {
    std::vector<uint8_t> out;

    file_message_put_u32(out, static_cast<uint32_t>(dest.size()));
    out.insert(out.end(), dest.begin(), dest.end());
    file_message_put_u32(out, static_cast<uint32_t>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
    file_message_put_u64(out, total_size);
    out.push_back(last ? 1 : 0);
    out.insert(out.end(), data.begin(), data.end());
    return (out);
}

inline bool File_message::decode(const std::vector<uint8_t> &payload, File_message &out) {
    size_t i = 0;
    uint32_t dest_len = 0;
    uint32_t name_len = 0;
    uint8_t last = 0;

    if (!file_message_get_u32(payload, i, dest_len))
        return (false);
    if (!file_message_get_bytes(payload, i, dest_len, out.dest))
        return (false);
    if (!file_message_get_u32(payload, i, name_len))
        return (false);
    if (!file_message_get_bytes(payload, i, name_len, out.name))
        return (false);
    if (!file_message_get_u64(payload, i, out.total_size))
        return (false);
    if (i >= payload.size())
        return (false);
    last = payload[i++];
    out.last = (last != 0);
    out.data.assign(payload.begin() + static_cast<std::ptrdiff_t>(i), payload.end());
    return (true);
}
