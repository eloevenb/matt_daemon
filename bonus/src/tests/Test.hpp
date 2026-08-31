#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

class Test {
public:
    explicit Test(const std::string &suite);
    ~Test();

    Test(const Test &) = delete;
    Test &operator=(const Test &) = delete;

    void section(const std::string &name);
    void info(const std::string &message);
    void expect(bool cond, const std::string &name);
    void expect_eq(const std::vector<uint8_t> &got, const std::vector<uint8_t> &expected,
                   const std::string &name);

    template <typename T>
    void expect_eq(const T &got, const T &expected, const std::string &name) {
        expect(got == expected, name);
    }

    int passed() const;
    int failed() const;
    int result() const;

    static std::vector<uint8_t> from_hex(const std::string &hex);
    static std::string to_hex(const std::vector<uint8_t> &data);

    template <size_t N>
    static std::array<uint8_t, N> array_from_hex(const std::string &hex) {
        std::vector<uint8_t> bytes = from_hex(hex);
        if (bytes.size() != N)
            throw std::invalid_argument("hex length does not match array size");
        std::array<uint8_t, N> out;
        std::memcpy(out.data(), bytes.data(), N);
        return out;
    }

private:
    std::string _suite;
    int _passed;
    int _failed;
    bool _color;
    bool _summarized;

    std::string paint(const char *code, const std::string &text) const;
    void pass(const std::string &name);
    void fail(const std::string &name);
    void summary();
};
