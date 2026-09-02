#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

struct Pty_message {
    enum Kind : uint8_t {
        START = 0,
        DATA = 1,
        END = 2,
        WINCH = 3
    };

    Kind kind = DATA;
    uint16_t rows = 0;
    uint16_t cols = 0;
    std::vector<uint8_t> data;

    std::vector<uint8_t> encode(void) const;
    static bool decode(const std::vector<uint8_t> &payload, Pty_message &out);
};

inline void pty_put_u16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

inline bool pty_get_u16(const std::vector<uint8_t> &in, size_t &i, uint16_t &value) {
    if (i + 2 > in.size())
        return (false);
    value = static_cast<uint16_t>((static_cast<uint16_t>(in[i]) << 8) | in[i + 1]);
    i += 2;
    return (true);
}

inline std::vector<uint8_t> Pty_message::encode(void) const {
    std::vector<uint8_t> out;

    out.push_back(static_cast<uint8_t>(kind));
    if (kind == START || kind == WINCH) {
        pty_put_u16(out, rows);
        pty_put_u16(out, cols);
    }
    out.insert(out.end(), data.begin(), data.end());
    return (out);
}

inline bool Pty_message::decode(const std::vector<uint8_t> &payload, Pty_message &out) {
    if (payload.empty())
        return (false);
    out.kind = static_cast<Kind>(payload[0]);
    out.rows = 0;
    out.cols = 0;
    out.data.clear();
    size_t i = 1;
    if (out.kind == START || out.kind == WINCH) {
        if (!pty_get_u16(payload, i, out.rows) || !pty_get_u16(payload, i, out.cols))
            return (false);
    }
    if (out.kind != START && out.kind != DATA && out.kind != END && out.kind != WINCH)
        return (false);
    out.data.assign(payload.begin() + static_cast<std::ptrdiff_t>(i), payload.end());
    return (true);
}
