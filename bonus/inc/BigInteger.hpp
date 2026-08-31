#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace crypto {

static const uint64_t BIGINT_BASE = 0x100000000ULL;

class BigInteger {
public:
    BigInteger();
    BigInteger(int value);
    BigInteger(uint64_t value);
    explicit BigInteger(const std::string &hex); // expects "0x..." or decimal
    explicit BigInteger(const std::vector<uint8_t> &bytes, bool big_endian = true);

    bool is_zero() const;
    bool is_odd() const;
    bool is_even() const;
    int sign() const;
    size_t bit_length() const;

    std::string to_hex() const;
    std::string to_decimal() const;
    std::vector<uint8_t> to_bytes(size_t min_len = 0, bool big_endian = true) const;

    bool operator==(const BigInteger &other) const;
    bool operator!=(const BigInteger &other) const;
    bool operator<(const BigInteger &other) const;
    bool operator<=(const BigInteger &other) const;
    bool operator>(const BigInteger &other) const;
    bool operator>=(const BigInteger &other) const;

    BigInteger operator+(const BigInteger &other) const;
    BigInteger operator-(const BigInteger &other) const;
    BigInteger operator*(const BigInteger &other) const;
    BigInteger operator/(const BigInteger &other) const;
    BigInteger operator%(const BigInteger &other) const;
    BigInteger operator-() const;

    BigInteger &operator+=(const BigInteger &other);
    BigInteger &operator-=(const BigInteger &other);
    BigInteger &operator*=(const BigInteger &other);
    BigInteger &operator/=(const BigInteger &other);
    BigInteger &operator%=(const BigInteger &other);

    BigInteger operator<<(size_t shift) const;
    BigInteger operator>>(size_t shift) const;
    BigInteger operator&(const BigInteger &other) const;
    BigInteger operator|(const BigInteger &other) const;
    BigInteger operator^(const BigInteger &other) const;

    BigInteger add_mod(const BigInteger &other, const BigInteger &mod) const;
    BigInteger sub_mod(const BigInteger &other, const BigInteger &mod) const;
    BigInteger mul_mod(const BigInteger &other, const BigInteger &mod) const;
    BigInteger mod_exp(const BigInteger &exp, const BigInteger &mod) const;
    BigInteger mod_inverse(const BigInteger &mod) const;
    BigInteger gcd(const BigInteger &other) const;

    static BigInteger random_bits(size_t bits);
    static BigInteger random_range(const BigInteger &max); // [0, max)
    bool is_probable_prime(int rounds = 40) const;
    static BigInteger generate_prime(size_t bits);

    const std::vector<uint32_t> &digits() const;

private:
    std::vector<uint32_t> _digits; // little-endian, base 2^32
    bool _negative;

    void _trim();
    int _compare_abs(const BigInteger &other) const;
    BigInteger _add_abs(const BigInteger &other) const;
    BigInteger _sub_abs(const BigInteger &other) const; // assumes |this| >= |other|
    BigInteger _mul_abs(const BigInteger &other) const;
    void _div_mod_abs(const BigInteger &divisor, BigInteger &quotient, BigInteger &remainder) const;
    uint32_t _mod_word(uint32_t m) const;
    bool _miller_rabin(int rounds) const;
    BigInteger _shift_left_words(size_t words) const;
    BigInteger _shift_right_words(size_t words) const;
};

} // namespace crypto
