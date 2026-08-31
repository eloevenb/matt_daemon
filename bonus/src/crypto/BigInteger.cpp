#include "BigInteger.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <random>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace crypto {

BigInteger::BigInteger() : _negative(false) {}

BigInteger::BigInteger(int value) : _negative(value < 0) {
    uint64_t v = value < 0 ? -static_cast<uint64_t>(value) : static_cast<uint64_t>(value);
    if (v != 0) {
        _digits.push_back(static_cast<uint32_t>(v & 0xffffffff));
        if (v >> 32)
            _digits.push_back(static_cast<uint32_t>(v >> 32));
    }
}

BigInteger::BigInteger(uint64_t value) : _negative(false) {
    if (value != 0) {
        _digits.push_back(static_cast<uint32_t>(value & 0xffffffff));
        if (value >> 32)
            _digits.push_back(static_cast<uint32_t>(value >> 32));
    }
}

BigInteger::BigInteger(const std::vector<uint8_t> &bytes, bool big_endian) : _negative(false) {
    if (bytes.empty())
        return;

    std::vector<uint8_t> data(bytes);
    if (!big_endian)
        std::reverse(data.begin(), data.end());

    // Remove leading zeros
    while (!data.empty() && data.front() == 0)
        data.erase(data.begin());
    if (data.empty())
        return;

    size_t words = (data.size() + 3) / 4;
    _digits.resize(words, 0);

    for (size_t i = 0; i < data.size(); i++) {
        size_t word = (data.size() - 1 - i) / 4;
        size_t byte = (data.size() - 1 - i) % 4;
        _digits[word] |= static_cast<uint32_t>(data[i]) << (byte * 8);
    }
    _trim();
}

BigInteger::BigInteger(const std::string &s) : _negative(false) {
    if (s.empty())
        return;
    size_t start = 0;
    if (s[0] == '-') {
        _negative = true;
        start = 1;
    }
    if (s.size() > start + 2 && s[start] == '0' && (s[start + 1] == 'x' || s[start + 1] == 'X')) {
        // Hex
        for (size_t i = start + 2; i < s.size(); i++) {
            char c = s[i];
            int digit = 0;
            if (c >= '0' && c <= '9')
                digit = c - '0';
            else if (c >= 'a' && c <= 'f')
                digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                digit = c - 'A' + 10;
            else
                throw std::invalid_argument("Invalid hex digit in BigInteger constructor");
            *this = (*this << 4) + BigInteger(digit);
        }
    } else {
        // Decimal
        for (size_t i = start; i < s.size(); i++) {
            char c = s[i];
            if (c < '0' || c > '9')
                throw std::invalid_argument("Invalid decimal digit in BigInteger constructor");
            int digit = c - '0';
            *this = (*this * BigInteger(10)) + BigInteger(digit);
        }
    }
    if (is_zero())
        _negative = false;
}

void BigInteger::_trim() {
    while (_digits.size() > 1 && _digits.back() == 0)
        _digits.pop_back();
    if (_digits.empty() || (_digits.size() == 1 && _digits[0] == 0))
        _negative = false;
}

bool BigInteger::is_zero() const {
    return _digits.empty() || (_digits.size() == 1 && _digits[0] == 0);
}

bool BigInteger::is_odd() const {
    return !is_zero() && (_digits[0] & 1);
}

bool BigInteger::is_even() const {
    return !is_odd();
}

int BigInteger::sign() const {
    if (is_zero())
        return 0;
    return _negative ? -1 : 1;
}

size_t BigInteger::bit_length() const {
    if (is_zero())
        return 0;
    uint32_t top = _digits.back();
    size_t bits = (_digits.size() - 1) * 32;
    for (int i = 31; i >= 0; i--) {
        if (top & (1u << i)) {
            bits += i + 1;
            break;
        }
    }
    return bits;
}

const std::vector<uint32_t> &BigInteger::digits() const {
    return _digits;
}

std::string BigInteger::to_hex() const {
    if (is_zero())
        return "0x0";
    std::stringstream ss;
    if (_negative)
        ss << '-';
    ss << "0x";
    for (int i = static_cast<int>(_digits.size()) - 1; i >= 0; i--) {
        ss << std::hex;
        if (i == static_cast<int>(_digits.size()) - 1)
            ss << _digits[i];
        else
            ss << std::setw(8) << std::setfill('0') << _digits[i];
    }
    return ss.str();
}

std::string BigInteger::to_decimal() const {
    if (is_zero())
        return "0";
    BigInteger value = *this;
    value._negative = false;
    std::string result;
    while (!value.is_zero()) {
        BigInteger quotient = value / BigInteger(10);
        BigInteger remainder = value % BigInteger(10);
        result.push_back('0' + static_cast<char>(remainder._digits[0]));
        value = quotient;
    }
    if (_negative)
        result.push_back('-');
    std::reverse(result.begin(), result.end());
    return result;
}

std::vector<uint8_t> BigInteger::to_bytes(size_t min_len, bool big_endian) const {
    size_t byte_len = (bit_length() + 7) / 8;
    if (byte_len < min_len)
        byte_len = min_len;
    if (byte_len == 0)
        byte_len = 1;

    std::vector<uint8_t> bytes(byte_len, 0);
    for (size_t i = 0; i < _digits.size(); i++) {
        uint32_t d = _digits[i];
        for (int j = 0; j < 4; j++) {
            size_t pos = i * 4 + j;
            if (pos < byte_len) {
                if (big_endian)
                    bytes[byte_len - 1 - pos] = static_cast<uint8_t>(d >> (j * 8));
                else
                    bytes[pos] = static_cast<uint8_t>(d >> (j * 8));
            }
        }
    }
    return bytes;
}

int BigInteger::_compare_abs(const BigInteger &other) const {
    if (_digits.size() != other._digits.size())
        return _digits.size() < other._digits.size() ? -1 : 1;
    for (int i = static_cast<int>(_digits.size()) - 1; i >= 0; i--) {
        if (_digits[i] != other._digits[i])
            return _digits[i] < other._digits[i] ? -1 : 1;
    }
    return 0;
}

bool BigInteger::operator==(const BigInteger &other) const {
    if (is_zero() && other.is_zero())
        return true;
    if (_negative != other._negative)
        return false;
    return _compare_abs(other) == 0;
}

bool BigInteger::operator!=(const BigInteger &other) const {
    return !(*this == other);
}

bool BigInteger::operator<(const BigInteger &other) const {
    if (is_zero() && other.is_zero())
        return false;
    if (_negative != other._negative)
        return _negative;
    int cmp = _compare_abs(other);
    return _negative ? cmp > 0 : cmp < 0;
}

bool BigInteger::operator<=(const BigInteger &other) const {
    return !(other < *this);
}

bool BigInteger::operator>(const BigInteger &other) const {
    return other < *this;
}

bool BigInteger::operator>=(const BigInteger &other) const {
    return !(*this < other);
}

BigInteger BigInteger::_add_abs(const BigInteger &other) const {
    BigInteger result;
    size_t n = std::max(_digits.size(), other._digits.size());
    result._digits.resize(n + 1, 0);
    uint64_t carry = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t a = i < _digits.size() ? _digits[i] : 0;
        uint64_t b = i < other._digits.size() ? other._digits[i] : 0;
        uint64_t sum = a + b + carry;
        result._digits[i] = static_cast<uint32_t>(sum & 0xffffffff);
        carry = sum >> 32;
    }
    if (carry)
        result._digits[n] = static_cast<uint32_t>(carry);
    result._trim();
    return result;
}

BigInteger BigInteger::_sub_abs(const BigInteger &other) const {
    // Assumes |this| >= |other|
    BigInteger result;
    size_t n = std::max(_digits.size(), other._digits.size());
    result._digits.resize(n, 0);
    int64_t borrow = 0;
    for (size_t i = 0; i < n; i++) {
        int64_t a = i < _digits.size() ? _digits[i] : 0;
        int64_t b = i < other._digits.size() ? other._digits[i] : 0;
        int64_t diff = a - b - borrow;
        if (diff < 0) {
            diff += 0x100000000LL;
            borrow = 1;
        } else {
            borrow = 0;
        }
        result._digits[i] = static_cast<uint32_t>(diff);
    }
    result._trim();
    return result;
}

BigInteger BigInteger::operator+(const BigInteger &other) const {
    if (_negative == other._negative) {
        BigInteger result = _add_abs(other);
        result._negative = _negative;
        return result;
    }
    int cmp = _compare_abs(other);
    if (cmp == 0)
        return BigInteger();
    if (cmp > 0) {
        BigInteger result = _sub_abs(other);
        result._negative = _negative;
        return result;
    }
    BigInteger result = other._sub_abs(*this);
    result._negative = other._negative;
    return result;
}

BigInteger BigInteger::operator-(const BigInteger &other) const {
    return *this + (-other);
}

BigInteger BigInteger::operator-() const {
    BigInteger result = *this;
    if (!is_zero())
        result._negative = !result._negative;
    return result;
}

BigInteger &BigInteger::operator+=(const BigInteger &other) {
    *this = *this + other;
    return *this;
}

BigInteger &BigInteger::operator-=(const BigInteger &other) {
    *this = *this - other;
    return *this;
}

BigInteger BigInteger::_mul_abs(const BigInteger &other) const {
    if (is_zero() || other.is_zero())
        return BigInteger();
    BigInteger result;
    result._digits.resize(_digits.size() + other._digits.size(), 0);
    for (size_t i = 0; i < _digits.size(); i++) {
        uint64_t carry = 0;
        for (size_t j = 0; j < other._digits.size() || carry; j++) {
            uint64_t a = _digits[i];
            uint64_t b = j < other._digits.size() ? other._digits[j] : 0;
            uint64_t current = result._digits[i + j] + a * b + carry;
            result._digits[i + j] = static_cast<uint32_t>(current & 0xffffffff);
            carry = current >> 32;
        }
    }
    result._trim();
    return result;
}

BigInteger BigInteger::operator*(const BigInteger &other) const {
    BigInteger result = _mul_abs(other);
    result._negative = _negative ^ other._negative;
    if (result.is_zero())
        result._negative = false;
    return result;
}

BigInteger &BigInteger::operator*=(const BigInteger &other) {
    *this = *this * other;
    return *this;
}

void BigInteger::_div_mod_abs(const BigInteger &divisor, BigInteger &quotient, BigInteger &remainder) const {
    if (divisor.is_zero())
        throw std::invalid_argument("Division by zero");
    if (_compare_abs(divisor) < 0) {
        quotient = BigInteger();
        remainder = *this;
        remainder._negative = false;
        return;
    }
    if (divisor._digits.size() == 1) {
        quotient._digits.resize(_digits.size(), 0);
        uint64_t d = divisor._digits[0];
        uint64_t rem = 0;
        for (int i = static_cast<int>(_digits.size()) - 1; i >= 0; i--) {
            uint64_t cur = (rem << 32) | _digits[i];
            quotient._digits[i] = static_cast<uint32_t>(cur / d);
            rem = cur % d;
        }
        quotient._trim();
        remainder = BigInteger(rem);
        return;
    }

    // Knuth Algorithm D (normalized long division in base 2^32).
    const uint64_t BASE = 0x100000000ULL;
    const size_t n = divisor._digits.size();
    const size_t m = _digits.size();
    const uint32_t vn1 = divisor._digits[n - 1];
    const int s = vn1 ? __builtin_clz(vn1) : 32;

    std::vector<uint32_t> u(m + 1, 0);
    std::vector<uint32_t> v(n, 0);
    if (s == 0) {
        for (size_t i = 0; i < m; i++)
            u[i] = _digits[i];
        for (size_t i = 0; i < n; i++)
            v[i] = divisor._digits[i];
    } else {
        uint32_t carry = 0;
        for (size_t i = 0; i < m; i++) {
            uint32_t d = _digits[i];
            u[i] = (d << s) | carry;
            carry = d >> (32 - s);
        }
        u[m] = carry;
        carry = 0;
        for (size_t i = 0; i < n; i++) {
            uint32_t d = divisor._digits[i];
            v[i] = (d << s) | carry;
            carry = d >> (32 - s);
        }
    }

    quotient._digits.assign(m - n + 1, 0);
    for (int j = static_cast<int>(m - n); j >= 0; j--) {
        uint64_t numerator = (static_cast<uint64_t>(u[j + n]) << 32) | u[j + n - 1];
        uint64_t qhat = numerator / v[n - 1];
        uint64_t rhat = numerator % v[n - 1];

        while (qhat >= BASE || (n > 1 && qhat * v[n - 2] > (rhat << 32) + u[j + n - 2])) {
            qhat--;
            rhat += v[n - 1];
            if (rhat >= BASE)
                break;
        }

        uint64_t mul_carry = 0;
        int64_t borrow = 0;
        for (size_t i = 0; i < n; i++) {
            uint64_t prod = qhat * v[i] + mul_carry;
            mul_carry = prod >> 32;
            int64_t diff = static_cast<int64_t>(u[j + i]) - static_cast<int64_t>(prod & 0xffffffffULL) - borrow;
            if (diff < 0) {
                u[j + i] = static_cast<uint32_t>(diff + static_cast<int64_t>(BASE));
                borrow = 1;
            } else {
                u[j + i] = static_cast<uint32_t>(diff);
                borrow = 0;
            }
        }
        int64_t diff = static_cast<int64_t>(u[j + n]) - static_cast<int64_t>(mul_carry) - borrow;
        if (diff < 0) {
            qhat--;
            uint64_t add_carry = 0;
            for (size_t i = 0; i < n; i++) {
                uint64_t sum = static_cast<uint64_t>(u[j + i]) + v[i] + add_carry;
                u[j + i] = static_cast<uint32_t>(sum);
                add_carry = sum >> 32;
            }
            u[j + n] = static_cast<uint32_t>(diff + static_cast<int64_t>(BASE) + static_cast<int64_t>(add_carry));
        } else {
            u[j + n] = static_cast<uint32_t>(diff);
        }
        quotient._digits[static_cast<size_t>(j)] = static_cast<uint32_t>(qhat);
    }
    quotient._trim();

    remainder._digits.assign(n, 0);
    if (s == 0) {
        for (size_t i = 0; i < n; i++)
            remainder._digits[i] = u[i];
    } else {
        uint32_t carry = 0;
        for (int i = static_cast<int>(n) - 1; i >= 0; i--) {
            remainder._digits[i] = (u[i] >> s) | (carry << (32 - s));
            carry = u[i] & ((1u << s) - 1);
        }
    }
    remainder._negative = false;
    remainder._trim();
}

uint32_t BigInteger::_mod_word(uint32_t m) const {
    if (m <= 1)
        return 0;
    uint64_t rem = 0;
    for (int i = static_cast<int>(_digits.size()) - 1; i >= 0; i--)
        rem = ((rem << 32) | _digits[i]) % m;
    return static_cast<uint32_t>(rem);
}

BigInteger BigInteger::operator/(const BigInteger &other) const {
    BigInteger quotient, remainder;
    _div_mod_abs(other, quotient, remainder);
    quotient._negative = _negative ^ other._negative;
    if (quotient.is_zero())
        quotient._negative = false;
    return quotient;
}

BigInteger BigInteger::operator%(const BigInteger &other) const {
    BigInteger quotient, remainder;
    _div_mod_abs(other, quotient, remainder);
    remainder._negative = _negative;
    if (remainder.is_zero())
        remainder._negative = false;
    return remainder;
}

BigInteger &BigInteger::operator/=(const BigInteger &other) {
    *this = *this / other;
    return *this;
}

BigInteger &BigInteger::operator%=(const BigInteger &other) {
    *this = *this % other;
    return *this;
}

BigInteger BigInteger::operator<<(size_t shift) const {
    if (is_zero() || shift == 0)
        return *this;
    size_t word_shift = shift / 32;
    size_t bit_shift = shift % 32;
    BigInteger result;
    result._digits.resize(_digits.size() + word_shift + 1, 0);
    for (size_t i = 0; i < _digits.size(); i++) {
        uint64_t val = (static_cast<uint64_t>(_digits[i]) << bit_shift);
        result._digits[i + word_shift] |= static_cast<uint32_t>(val & 0xffffffff);
        if (val >> 32)
            result._digits[i + word_shift + 1] |= static_cast<uint32_t>(val >> 32);
    }
    result._negative = _negative;
    result._trim();
    return result;
}

BigInteger BigInteger::operator>>(size_t shift) const {
    if (is_zero() || shift == 0)
        return *this;
    size_t word_shift = shift / 32;
    size_t bit_shift = shift % 32;
    if (word_shift >= _digits.size())
        return BigInteger();
    BigInteger result;
    result._digits.resize(_digits.size() - word_shift, 0);
    for (size_t i = word_shift; i < _digits.size(); i++) {
        uint64_t val = static_cast<uint64_t>(_digits[i]) >> bit_shift;
        // The low bits of the next higher source word shift into the high
        // bits of the current result word.
        if (i + 1 < _digits.size() && bit_shift != 0) {
            val |= (static_cast<uint64_t>(_digits[i + 1]) << (32 - bit_shift)) & 0xffffffff;
        }
        result._digits[i - word_shift] = static_cast<uint32_t>(val);
    }
    result._negative = _negative;
    result._trim();
    return result;
}

BigInteger BigInteger::operator&(const BigInteger &other) const {
    size_t n = std::max(_digits.size(), other._digits.size());
    BigInteger result;
    result._digits.resize(n, 0);
    for (size_t i = 0; i < n; i++) {
        uint32_t a = i < _digits.size() ? _digits[i] : 0;
        uint32_t b = i < other._digits.size() ? other._digits[i] : 0;
        result._digits[i] = a & b;
    }
    result._trim();
    return result;
}

BigInteger BigInteger::operator|(const BigInteger &other) const {
    size_t n = std::max(_digits.size(), other._digits.size());
    BigInteger result;
    result._digits.resize(n, 0);
    for (size_t i = 0; i < n; i++) {
        uint32_t a = i < _digits.size() ? _digits[i] : 0;
        uint32_t b = i < other._digits.size() ? other._digits[i] : 0;
        result._digits[i] = a | b;
    }
    result._trim();
    return result;
}

BigInteger BigInteger::operator^(const BigInteger &other) const {
    size_t n = std::max(_digits.size(), other._digits.size());
    BigInteger result;
    result._digits.resize(n, 0);
    for (size_t i = 0; i < n; i++) {
        uint32_t a = i < _digits.size() ? _digits[i] : 0;
        uint32_t b = i < other._digits.size() ? other._digits[i] : 0;
        result._digits[i] = a ^ b;
    }
    result._trim();
    return result;
}

BigInteger BigInteger::add_mod(const BigInteger &other, const BigInteger &mod) const {
    BigInteger result = *this + other;
    if (result >= mod)
        result -= mod;
    return result;
}

BigInteger BigInteger::sub_mod(const BigInteger &other, const BigInteger &mod) const {
    BigInteger result = *this - other;
    if (result.is_zero())
        return result;
    if (result._negative) {
        result._negative = false;
        result = mod - result;
    }
    return result;
}

BigInteger BigInteger::mul_mod(const BigInteger &other, const BigInteger &mod) const {
    return (*this * other) % mod;
}

BigInteger BigInteger::mod_exp(const BigInteger &exp, const BigInteger &mod) const {
    if (mod.is_zero() || mod == BigInteger(1))
        return BigInteger();
    BigInteger base = *this % mod;
    BigInteger result(1);
    const BigInteger *e = &exp;
    BigInteger neg_exp;
    if (exp._negative) {
        base = base.mod_inverse(mod);
        neg_exp = -exp;
        e = &neg_exp;
    }
    size_t bits = e->bit_length();
    if (bits == 0)
        return result;
    for (int i = static_cast<int>(bits) - 1; i >= 0; i--) {
        result = result.mul_mod(result, mod);
        size_t word = static_cast<size_t>(i) / 32;
        size_t bit = static_cast<size_t>(i) % 32;
        if (e->_digits[word] & (1u << bit))
            result = result.mul_mod(base, mod);
    }
    return result;
}

BigInteger BigInteger::gcd(const BigInteger &other) const {
    BigInteger a = *this;
    a._negative = false;
    BigInteger b = other;
    b._negative = false;
    while (!b.is_zero()) {
        BigInteger tmp = a % b;
        a = b;
        b = tmp;
    }
    return a;
}

BigInteger BigInteger::mod_inverse(const BigInteger &mod) const {
    BigInteger a = *this % mod;
    a._negative = false;
    BigInteger m = mod;
    m._negative = false;

    BigInteger old_r = a;
    BigInteger r = m;
    BigInteger old_s(1);
    BigInteger s(0);

    while (!r.is_zero()) {
        BigInteger q = old_r / r;
        BigInteger tmp_r = old_r - q * r;
        old_r = r;
        r = tmp_r;

        BigInteger tmp_s = old_s - q * s;
        old_s = s;
        s = tmp_s;
    }

    if (old_r != BigInteger(1))
        throw std::invalid_argument("No modular inverse exists");

    if (old_s._negative)
        old_s += mod;
    return old_s % mod;
}

BigInteger BigInteger::random_bits(size_t bits) {
    if (bits == 0)
        return BigInteger();
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dist(0, 0xffffffffffffffffULL);

    size_t words = (bits + 31) / 32;
    BigInteger result;
    result._digits.resize(words, 0);
    for (size_t i = 0; i < words; i++) {
        result._digits[i] = static_cast<uint32_t>(dist(gen) & 0xffffffff);
    }
    size_t extra = words * 32 - bits;
    if (extra > 0) {
        result._digits[words - 1] &= (0xffffffffU >> extra);
    }
    result._digits[words - 1] |= (1U << ((bits - 1) % 32));
    result._trim();
    return result;
}

BigInteger BigInteger::random_range(const BigInteger &max) {
    if (max.is_zero() || max == BigInteger(1))
        return BigInteger();
    size_t bits = max.bit_length();
    if (bits == 0)
        return BigInteger();
    // If max is exactly a power of two, the smallest number with that bit
    // length equals max, so we must generate one bit fewer.
    if (max == (BigInteger(1) << (bits - 1)))
        bits--;
    BigInteger result;
    do {
        result = random_bits(bits);
    } while (result >= max);
    return result;
}

static const std::vector<uint32_t> &trial_primes() {
    static std::vector<uint32_t> primes;
    if (primes.empty()) {
        const uint32_t limit = 10000;
        std::vector<char> sieve(limit, 1);
        sieve[0] = sieve[1] = 0;
        for (uint32_t i = 2; i * i < limit; i++) {
            if (!sieve[i])
                continue;
            for (uint32_t j = i * i; j < limit; j += i)
                sieve[j] = 0;
        }
        for (uint32_t i = 3; i < limit; i++) {
            if (sieve[i])
                primes.push_back(i);
        }
    }
    return primes;
}

bool BigInteger::_miller_rabin(int rounds) const {
    static const uint32_t bases[] = {2, 3, 5, 7, 11, 13, 23, 29, 31, 37};
    const int use_rounds = std::min(rounds, static_cast<int>(sizeof(bases) / sizeof(bases[0])));

    BigInteger nminus1 = *this - BigInteger(1);
    BigInteger d = nminus1;
    int s = 0;
    while (d.is_even()) {
        d = d >> 1;
        s++;
    }

    for (int i = 0; i < use_rounds; i++) {
        BigInteger a(static_cast<uint64_t>(bases[i]));
        if (a >= *this)
            continue;
        BigInteger x = a.mod_exp(d, *this);
        if (x == BigInteger(1) || x == nminus1)
            continue;
        bool composite = true;
        for (int r = 1; r < s; r++) {
            x = x.mul_mod(x, *this);
            if (x == BigInteger(1))
                return false;
            if (x == nminus1) {
                composite = false;
                break;
            }
        }
        if (composite)
            return false;
    }
    return true;
}

bool BigInteger::is_probable_prime(int rounds) const {
    if (is_zero() || *this == BigInteger(1))
        return false;
    if (*this == BigInteger(2) || *this == BigInteger(3))
        return true;
    if (is_even() || _negative)
        return false;

    const std::vector<uint32_t> &primes = trial_primes();
    for (uint32_t p : primes) {
        if (*this == BigInteger(static_cast<uint64_t>(p)))
            return true;
        if (_mod_word(p) == 0)
            return false;
    }
    return _miller_rabin(rounds);
}

BigInteger BigInteger::generate_prime(size_t bits) {
    if (bits < 3)
        throw std::invalid_argument("Prime bit length must be at least 3");

    const std::vector<uint32_t> &primes = trial_primes();
    std::vector<uint32_t> rem(primes.size());

    while (true) {
        BigInteger candidate = random_bits(bits);
        candidate._digits[0] |= 1;

        for (size_t i = 0; i < primes.size(); i++)
            rem[i] = candidate._mod_word(primes[i]);

        const size_t orig_words = candidate._digits.size();
        for (int step = 0; step < 65536; step++) {
            bool divisible = false;
            for (size_t i = 0; i < primes.size(); i++) {
                if (rem[i] == 0) {
                    divisible = true;
                    break;
                }
            }
            if (!divisible && candidate._miller_rabin(5))
                return candidate;

            uint64_t t = static_cast<uint64_t>(candidate._digits[0]) + 2;
            candidate._digits[0] = static_cast<uint32_t>(t);
            size_t k = 1;
            while (t >> 32) {
                if (k >= candidate._digits.size())
                    candidate._digits.push_back(0);
                t = static_cast<uint64_t>(candidate._digits[k]) + 1;
                candidate._digits[k] = static_cast<uint32_t>(t);
                k++;
            }
            if (candidate._digits.size() > orig_words)
                break;

            for (size_t i = 0; i < primes.size(); i++) {
                rem[i] += 2;
                if (rem[i] >= primes[i])
                    rem[i] -= primes[i];
            }
        }
    }
}

} // namespace crypto
