#pragma once

#include <cstdint>
#include <random>
#include <string>
#include <vector>

class BigInteger {
public:
    BigInteger(void);
    BigInteger(uint64_t value);
    BigInteger(const BigInteger &other);
    BigInteger &operator=(const BigInteger &other);
    ~BigInteger(void) = default;

    bool operator==(const BigInteger &other) const;
    bool operator!=(const BigInteger &other) const;
    bool operator<(const BigInteger &other) const;
    bool operator<=(const BigInteger &other) const;
    bool operator>(const BigInteger &other) const;
    bool operator>=(const BigInteger &other) const;

    BigInteger operator+(const BigInteger &other) const;
    BigInteger &operator+=(const BigInteger &other);
    BigInteger operator-(const BigInteger &other) const;
    BigInteger &operator-=(const BigInteger &other);
    BigInteger operator*(const BigInteger &other) const;
    BigInteger operator*(uint32_t value) const;
    BigInteger operator*(uint64_t value) const;
    BigInteger &operator*=(const BigInteger &other);
    BigInteger &operator*=(uint32_t value);
    BigInteger &operator*=(uint64_t value);
    BigInteger operator/(const BigInteger &other) const;
    BigInteger operator%(const BigInteger &other) const;
    BigInteger &operator/=(const BigInteger &other);
    BigInteger &operator%=(const BigInteger &other);

    BigInteger operator<<(int bits) const;
    BigInteger operator>>(int bits) const;
    BigInteger &operator<<=(int bits);
    BigInteger &operator>>=(int bits);

    bool is_zero(void) const;
    bool is_odd(void) const;
    bool is_even(void) const;
    bool bit(size_t index) const;
    void set_bit(size_t index);
    size_t bit_length(void) const;

    std::string to_string(void) const;
    std::string to_hex(void) const;
    static BigInteger from_hex(const std::string &hex);
    std::vector<uint8_t> to_bytes(size_t size) const;
    static BigInteger from_bytes(const std::vector<uint8_t> &bytes);

    BigInteger mod_pow(const BigInteger &exponent, const BigInteger &modulus) const;

    static void divmod(const BigInteger &dividend, const BigInteger &divisor,
                       BigInteger &quotient, BigInteger &remainder);
    static BigInteger gcd(const BigInteger &a, const BigInteger &b);
    static BigInteger mod_inverse(const BigInteger &a, const BigInteger &m);
    static bool is_prime(const BigInteger &n);
    static BigInteger random_bits(size_t bits, std::mt19937_64 &rng);
    static BigInteger random_prime(size_t bits, std::mt19937_64 &rng);

private:
    std::vector<uint32_t> _limbs;

    void _trim(void);
    int _compare(const BigInteger &other) const;
    uint32_t _divmod_uint32(uint32_t divisor, BigInteger &quotient) const;
    static uint32_t _mod_uint32(const BigInteger &n, uint32_t m);
};
