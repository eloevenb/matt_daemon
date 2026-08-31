#include "Zlib.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace crypto {

namespace {

const int LEN_BASE[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
const int LEN_EXTRA[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
const int DIST_BASE[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577
};
const int DIST_EXTRA[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};
const int CL_ORDER[19] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
};

uint16_t reverse_bits(uint16_t value, int n) {
    uint16_t out = 0;
    for (int i = 0; i < n; i++) {
        out = static_cast<uint16_t>((out << 1) | (value & 1));
        value >>= 1;
    }
    return out;
}

class BitWriter {
public:
    void write(uint32_t value, int n) {
        if (n <= 0)
            return;
        _buf |= static_cast<uint64_t>(value) << _bits;
        _bits += n;
        while (_bits >= 8) {
            _out.push_back(static_cast<uint8_t>(_buf & 0xff));
            _buf >>= 8;
            _bits -= 8;
        }
    }

    void flush() {
        if (_bits > 0) {
            _out.push_back(static_cast<uint8_t>(_buf & 0xff));
            _buf = 0;
            _bits = 0;
        }
    }

    void append(const uint8_t *data, size_t len) {
        _out.insert(_out.end(), data, data + len);
    }

    std::vector<uint8_t> take() {
        flush();
        return _out;
    }

    const std::vector<uint8_t> &bytes() const {
        return _out;
    }

private:
    std::vector<uint8_t> _out;
    uint64_t _buf = 0;
    int _bits = 0;
};

class BitReader {
public:
    BitReader(const uint8_t *data, size_t len) : _p(data), _end(data + len) {}

    uint32_t read(int n) {
        if (n <= 0)
            return 0;
        while (_bits < n) {
            if (_p >= _end)
                throw std::runtime_error("zlib: truncated deflate stream");
            _buf |= static_cast<uint32_t>(*_p++) << _bits;
            _bits += 8;
        }
        uint32_t value = _buf & ((1u << n) - 1);
        _buf >>= n;
        _bits -= n;
        return value;
    }

    void align() {
        int rem = _bits & 7;
        _buf >>= rem;
        _bits -= rem;
    }

private:
    const uint8_t *_p;
    const uint8_t *_end;
    uint32_t _buf = 0;
    int _bits = 0;
};

class HuffmanDecoder {
public:
    void build(const uint8_t *lengths, int n) {
        std::memset(_count, 0, sizeof(_count));
        for (int i = 0; i < n; i++) {
            if (lengths[i] > 15)
                throw std::runtime_error("zlib: invalid huffman length");
            _count[lengths[i]]++;
        }
        _count[0] = 0;

        int left = 1;
        for (int len = 1; len <= 15; len++) {
            left <<= 1;
            left -= _count[len];
            if (left < 0)
                throw std::runtime_error("zlib: over-subscribed huffman tree");
        }

        int code = 0;
        int idx = 0;
        for (int len = 1; len <= 15; len++) {
            _first[len] = code;
            _offset[len] = idx;
            idx += _count[len];
            code = (code + _count[len]) << 1;
        }

        _values.assign(idx > 0 ? idx : 1, 0);
        int next[16];
        for (int len = 0; len <= 15; len++)
            next[len] = _offset[len];
        for (int i = 0; i < n; i++) {
            int len = lengths[i];
            if (len != 0)
                _values[next[len]++] = i;
        }
    }

    int decode(BitReader &br) const {
        int code = 0;
        for (int len = 1; len <= 15; len++) {
            code = (code << 1) | static_cast<int>(br.read(1));
            int count = _count[len];
            if (count != 0 && code >= _first[len] && code < _first[len] + count)
                return _values[_offset[len] + (code - _first[len])];
        }
        throw std::runtime_error("zlib: invalid huffman code");
    }

private:
    int _count[16] = {};
    int _first[16] = {};
    int _offset[16] = {};
    std::vector<int> _values;
};

void write_litlen(BitWriter &w, int sym) {
    if (sym <= 143)
        w.write(reverse_bits(static_cast<uint16_t>(sym + 0x30), 8), 8);
    else if (sym <= 255)
        w.write(reverse_bits(static_cast<uint16_t>(sym - 144 + 0x190), 9), 9);
    else if (sym <= 279)
        w.write(reverse_bits(static_cast<uint16_t>(sym - 256), 7), 7);
    else
        w.write(reverse_bits(static_cast<uint16_t>(sym - 280 + 0xC0), 8), 8);
}

void write_length(BitWriter &w, int length) {
    for (int i = 0; i < 29; i++) {
        int span = 1 << LEN_EXTRA[i];
        if (length >= LEN_BASE[i] && length < LEN_BASE[i] + span) {
            write_litlen(w, 257 + i);
            w.write(static_cast<uint32_t>(length - LEN_BASE[i]), LEN_EXTRA[i]);
            return;
        }
    }
    throw std::runtime_error("zlib: invalid match length");
}

void write_distance(BitWriter &w, int dist) {
    for (int i = 0; i < 30; i++) {
        int span = 1 << DIST_EXTRA[i];
        if (dist >= DIST_BASE[i] && dist < DIST_BASE[i] + span) {
            w.write(reverse_bits(static_cast<uint16_t>(i), 5), 5);
            w.write(static_cast<uint32_t>(dist - DIST_BASE[i]), DIST_EXTRA[i]);
            return;
        }
    }
    throw std::runtime_error("zlib: invalid match distance");
}

HuffmanDecoder fixed_litlen() {
    uint8_t lengths[288];
    for (int i = 0; i <= 143; i++)
        lengths[i] = 8;
    for (int i = 144; i <= 255; i++)
        lengths[i] = 9;
    for (int i = 256; i <= 279; i++)
        lengths[i] = 7;
    for (int i = 280; i <= 287; i++)
        lengths[i] = 8;
    HuffmanDecoder d;
    d.build(lengths, 288);
    return d;
}

HuffmanDecoder fixed_dist() {
    uint8_t lengths[32];
    for (int i = 0; i < 32; i++)
        lengths[i] = 5;
    HuffmanDecoder d;
    d.build(lengths, 32);
    return d;
}

void inflate_codes(BitReader &br, std::vector<uint8_t> &out, size_t max_out,
                   const HuffmanDecoder &lit, const HuffmanDecoder &dist) {
    for (;;) {
        int sym = lit.decode(br);
        if (sym < 256) {
            if (out.size() >= max_out)
                throw std::runtime_error("zlib: decompressed data too large");
            out.push_back(static_cast<uint8_t>(sym));
        } else if (sym == 256) {
            return;
        } else if (sym <= 285) {
            int lcode = sym - 257;
            if (lcode < 0 || lcode > 28)
                throw std::runtime_error("zlib: invalid length code");
            int length = LEN_BASE[lcode] + static_cast<int>(br.read(LEN_EXTRA[lcode]));
            int dcode = dist.decode(br);
            if (dcode < 0 || dcode > 29)
                throw std::runtime_error("zlib: invalid distance code");
            int distance = DIST_BASE[dcode] + static_cast<int>(br.read(DIST_EXTRA[dcode]));
            if (distance < 1 || static_cast<size_t>(distance) > out.size())
                throw std::runtime_error("zlib: distance too far back");
            if (out.size() + static_cast<size_t>(length) > max_out)
                throw std::runtime_error("zlib: decompressed data too large");
            for (int i = 0; i < length; i++)
                out.push_back(out[out.size() - static_cast<size_t>(distance)]);
        } else {
            throw std::runtime_error("zlib: invalid lit/len symbol");
        }
    }
}

void inflate_stored(BitReader &br, std::vector<uint8_t> &out, size_t max_out) {
    br.align();
    int len = static_cast<int>(br.read(8)) | (static_cast<int>(br.read(8)) << 8);
    int nlen = static_cast<int>(br.read(8)) | (static_cast<int>(br.read(8)) << 8);
    if (len != ((~nlen) & 0xffff))
        throw std::runtime_error("zlib: stored block length mismatch");
    if (out.size() + static_cast<size_t>(len) > max_out)
        throw std::runtime_error("zlib: decompressed data too large");
    for (int i = 0; i < len; i++)
        out.push_back(static_cast<uint8_t>(br.read(8)));
}

void inflate_dynamic(BitReader &br, std::vector<uint8_t> &out, size_t max_out) {
    int hlit = static_cast<int>(br.read(5)) + 257;
    int hdist = static_cast<int>(br.read(5)) + 1;
    int hclen = static_cast<int>(br.read(4)) + 4;
    if (hlit > 286 || hdist > 32 || hclen > 19)
        throw std::runtime_error("zlib: invalid dynamic huffman header");

    uint8_t cl_lengths[19] = {};
    for (int i = 0; i < hclen; i++)
        cl_lengths[CL_ORDER[i]] = static_cast<uint8_t>(br.read(3));

    HuffmanDecoder cl;
    cl.build(cl_lengths, 19);

    std::vector<uint8_t> lengths(static_cast<size_t>(hlit + hdist), 0);
    int i = 0;
    uint8_t prev = 0;
    while (i < hlit + hdist) {
        int sym = cl.decode(br);
        if (sym < 16) {
            lengths[static_cast<size_t>(i++)] = static_cast<uint8_t>(sym);
            prev = static_cast<uint8_t>(sym);
        } else {
            int copy = 0;
            uint8_t fill = 0;
            if (sym == 16) {
                if (i == 0)
                    throw std::runtime_error("zlib: repeat at start of code lengths");
                copy = static_cast<int>(br.read(2)) + 3;
                fill = prev;
            } else if (sym == 17) {
                copy = static_cast<int>(br.read(3)) + 3;
                fill = 0;
                prev = 0;
            } else if (sym == 18) {
                copy = static_cast<int>(br.read(7)) + 11;
                fill = 0;
                prev = 0;
            } else {
                throw std::runtime_error("zlib: invalid code-length symbol");
            }
            if (i + copy > hlit + hdist)
                throw std::runtime_error("zlib: code-length repeat overflow");
            while (copy--)
                lengths[static_cast<size_t>(i++)] = fill;
        }
    }

    HuffmanDecoder lit;
    lit.build(lengths.data(), hlit);
    HuffmanDecoder dist;
    dist.build(lengths.data() + hlit, hdist);
    inflate_codes(br, out, max_out, lit, dist);
}

std::vector<uint8_t> inflate(const uint8_t *data, size_t len, size_t max_out) {
    BitReader br(data, len);
    std::vector<uint8_t> out;
    out.reserve(std::min(len * 2, max_out));
    HuffmanDecoder fixed_ll = fixed_litlen();
    HuffmanDecoder fixed_d = fixed_dist();
    int bfinal = 0;
    do {
        bfinal = static_cast<int>(br.read(1));
        int btype = static_cast<int>(br.read(2));
        if (btype == 0)
            inflate_stored(br, out, max_out);
        else if (btype == 1)
            inflate_codes(br, out, max_out, fixed_ll, fixed_d);
        else if (btype == 2)
            inflate_dynamic(br, out, max_out);
        else
            throw std::runtime_error("zlib: reserved block type");
    } while (bfinal == 0);
    return out;
}

std::vector<uint8_t> deflate_stored(const uint8_t *data, size_t len) {
    BitWriter w;
    size_t off = 0;
    if (len == 0) {
        w.write(1, 1);
        w.write(0, 2);
        w.flush();
        w.write(0, 16);
        w.write(0xffff, 16);
        return w.take();
    }
    while (off < len) {
        size_t chunk = std::min(len - off, static_cast<size_t>(65535));
        bool last = (off + chunk == len);
        w.write(last ? 1 : 0, 1);
        w.write(0, 2);
        w.flush();
        w.write(static_cast<uint32_t>(chunk), 16);
        w.write(static_cast<uint32_t>((~chunk) & 0xffff), 16);
        w.append(data + off, chunk);
        off += chunk;
    }
    return w.take();
}

std::vector<uint8_t> deflate_fixed(const uint8_t *data, size_t len) {
    const int WSIZE = 32768;
    const int HASH_BITS = 15;
    const int HASH_SIZE = 1 << HASH_BITS;
    const int MIN_MATCH = 3;
    const int MAX_MATCH = 258;
    const int MAX_CHAIN = 128;

    BitWriter w;
    w.write(1, 1);
    w.write(1, 2);

    std::vector<uint32_t> head(HASH_SIZE, 0);
    std::vector<uint32_t> prev(WSIZE, 0);

    auto hash3 = [&](size_t pos) -> uint32_t {
        uint32_t h = (static_cast<uint32_t>(data[pos]) << 16) ^
                     (static_cast<uint32_t>(data[pos + 1]) << 8) ^
                     data[pos + 2];
        return (h * 0x1e35a7bdu) >> (32 - HASH_BITS);
    };

    auto insert = [&](size_t pos) {
        if (pos + 2 >= len)
            return;
        uint32_t h = hash3(pos);
        prev[pos & (WSIZE - 1)] = head[h];
        head[h] = static_cast<uint32_t>(pos + 1);
    };

    auto find_match = [&](size_t pos, int &best_dist) -> int {
        if (pos + MIN_MATCH > len)
            return 0;
        uint32_t chain = head[hash3(pos)];
        int best = 0;
        int max_len = static_cast<int>(std::min(static_cast<size_t>(MAX_MATCH), len - pos));
        size_t min_pos = pos > static_cast<size_t>(WSIZE) ? pos - WSIZE : 0;
        int steps = MAX_CHAIN;
        while (chain != 0 && steps-- > 0) {
            size_t match_pos = chain - 1;
            if (match_pos < min_pos)
                break;
            int dist = static_cast<int>(pos - match_pos);
            if (dist < 1 || dist > WSIZE) {
                chain = prev[match_pos & (WSIZE - 1)];
                continue;
            }
            if (data[match_pos] != data[pos] ||
                data[match_pos + 1] != data[pos + 1] ||
                data[match_pos + 2] != data[pos + 2]) {
                chain = prev[match_pos & (WSIZE - 1)];
                continue;
            }
            int match_len = 3;
            while (match_len < max_len && data[pos + match_len] == data[match_pos + match_len])
                match_len++;
            if (match_len > best) {
                best = match_len;
                best_dist = dist;
                if (best == max_len)
                    break;
            }
            chain = prev[match_pos & (WSIZE - 1)];
        }
        return best;
    };

    size_t pos = 0;
    while (pos < len) {
        int dist = 0;
        int match_len = find_match(pos, dist);
        if (match_len >= MIN_MATCH) {
            write_length(w, match_len);
            write_distance(w, dist);
            for (int i = 0; i < match_len; i++)
                insert(pos + static_cast<size_t>(i));
            pos += static_cast<size_t>(match_len);
        } else {
            write_litlen(w, data[pos]);
            insert(pos);
            pos++;
        }
    }
    write_litlen(w, 256);
    return w.take();
}

std::vector<uint8_t> deflate(const uint8_t *data, size_t len) {
    std::vector<uint8_t> fixed = deflate_fixed(data, len);
    std::vector<uint8_t> stored = deflate_stored(data, len);
    return fixed.size() <= stored.size() ? fixed : stored;
}

} // namespace

uint32_t Zlib::adler32(const uint8_t *data, size_t len) {
    uint32_t a = 1;
    uint32_t b = 0;
    const uint32_t MOD = 65521;
    for (size_t i = 0; i < len; i++) {
        a += data[i];
        if (a >= MOD)
            a -= MOD;
        b += a;
        if (b >= MOD)
            b -= MOD;
    }
    return (b << 16) | a;
}

std::vector<uint8_t> Zlib::compress(const std::vector<uint8_t> &data) {
    return compress(data.data(), data.size());
}

std::vector<uint8_t> Zlib::compress(const uint8_t *data, size_t len) {
    std::vector<uint8_t> body = deflate(data, len);
    std::vector<uint8_t> out;
    out.reserve(2 + body.size() + 4);
    out.push_back(0x78);
    out.push_back(0x9c);
    out.insert(out.end(), body.begin(), body.end());
    uint32_t sum = adler32(data, len);
    out.push_back(static_cast<uint8_t>((sum >> 24) & 0xff));
    out.push_back(static_cast<uint8_t>((sum >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((sum >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(sum & 0xff));
    return out;
}

std::vector<uint8_t> Zlib::decompress(const std::vector<uint8_t> &data, size_t max_out) {
    return decompress(data.data(), data.size(), max_out);
}

std::vector<uint8_t> Zlib::decompress(const uint8_t *data, size_t len, size_t max_out) {
    if (len < 6)
        throw std::runtime_error("zlib: stream too short");
    uint8_t cmf = data[0];
    uint8_t flg = data[1];
    if ((cmf & 0x0f) != 8)
        throw std::runtime_error("zlib: unsupported compression method");
    if (((static_cast<uint32_t>(cmf) << 8) | flg) % 31 != 0)
        throw std::runtime_error("zlib: bad header check");
    if (flg & 0x20)
        throw std::runtime_error("zlib: preset dictionary not supported");

    const uint8_t *deflate_data = data + 2;
    size_t deflate_len = len - 6;
    std::vector<uint8_t> out = inflate(deflate_data, deflate_len, max_out);

    uint32_t got = (static_cast<uint32_t>(data[len - 4]) << 24) |
                   (static_cast<uint32_t>(data[len - 3]) << 16) |
                   (static_cast<uint32_t>(data[len - 2]) << 8) |
                   static_cast<uint32_t>(data[len - 1]);
    if (got != adler32(out.data(), out.size()))
        throw std::runtime_error("zlib: adler32 mismatch");
    return out;
}

} // namespace crypto
