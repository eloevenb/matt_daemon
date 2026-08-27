#include "../inc/BigInteger.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <stdexcept>

namespace {

class SignedInteger {
public:
    SignedInteger(void) : _negative(false) {}
    explicit SignedInteger(const BigInteger &value) : _value(value), _negative(false) {}
    explicit SignedInteger(int64_t value) : _negative(value < 0) {
        uint64_t abs = value < 0 ? -static_cast<uint64_t>(value) : static_cast<uint64_t>(value);
        _value = BigInteger(abs);
    }

    bool is_negative(void) const { return _negative; }
    const BigInteger &abs(void) const { return _value; }

    SignedInteger operator-(void) const {
        SignedInteger r = *this;
        r._negative = !r._negative;
        return r;
    }

    SignedInteger &operator+=(const SignedInteger &other) {
        if (_negative == other._negative) {
            _value += other._value;
        } else if (_value >= other._value) {
            _value -= other._value;
        } else {
            _value = other._value - _value;
            _negative = other._negative;
        }
        if (_value.is_zero())
            _negative = false;
        return *this;
    }

    SignedInteger &operator-=(const SignedInteger &other) {
        return (*this += (-other));
    }

    SignedInteger &operator*=(const BigInteger &value) {
        _value *= value;
        if (_value.is_zero())
            _negative = false;
        return *this;
    }

private:
    BigInteger _value;
    bool _negative;
};

}

BigInteger::BigInteger(void) {}

BigInteger::BigInteger(uint64_t value) {
    if (value == 0)
        return;
    _limbs.push_back((uint32_t)value);
    if (value >> 32)
        _limbs.push_back((uint32_t)(value >> 32));
}

BigInteger::BigInteger(const BigInteger &other) : _limbs(other._limbs) {}

BigInteger &BigInteger::operator=(const BigInteger &other) {
    if (this != &other)
        _limbs = other._limbs;
    return *this;
}

bool BigInteger::operator==(const BigInteger &other) const {
    return _compare(other) == 0;
}

bool BigInteger::operator!=(const BigInteger &other) const {
    return _compare(other) != 0;
}

bool BigInteger::operator<(const BigInteger &other) const {
    return _compare(other) < 0;
}

bool BigInteger::operator<=(const BigInteger &other) const {
    return _compare(other) <= 0;
}

bool BigInteger::operator>(const BigInteger &other) const {
    return _compare(other) > 0;
}

bool BigInteger::operator>=(const BigInteger &other) const {
    return _compare(other) >= 0;
}

BigInteger BigInteger::operator+(const BigInteger &other) const {
    const std::vector<uint32_t> &a = _limbs;
    const std::vector<uint32_t> &b = other._limbs;
    size_t n = std::max(a.size(), b.size());
    BigInteger res;
    res._limbs.reserve(n + 1);
    uint64_t carry = 0;
    for (size_t i = 0; i < n; ++i) {
        uint64_t av = i < a.size() ? a[i] : 0;
        uint64_t bv = i < b.size() ? b[i] : 0;
        uint64_t sum = av + bv + carry;
        res._limbs.push_back((uint32_t)sum);
        carry = sum >> 32;
    }
    if (carry)
        res._limbs.push_back((uint32_t)carry);
    return res;
}

BigInteger &BigInteger::operator+=(const BigInteger &other) {
    *this = *this + other;
    return *this;
}

BigInteger BigInteger::operator-(const BigInteger &other) const {
    if (*this < other)
        throw std::runtime_error("BigInteger subtraction underflow");
    const std::vector<uint32_t> &a = _limbs;
    const std::vector<uint32_t> &b = other._limbs;
    BigInteger res;
    res._limbs.resize(a.size());
    uint32_t borrow = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        uint32_t bv = i < b.size() ? b[i] : 0;
        uint64_t sub = (uint64_t)bv + borrow;
        uint64_t diff = (uint64_t)a[i] - sub;
        res._limbs[i] = (uint32_t)diff;
        borrow = (diff >> 32) ? 1 : 0;
    }
    res._trim();
    return res;
}

BigInteger &BigInteger::operator-=(const BigInteger &other) {
    *this = *this - other;
    return *this;
}

BigInteger BigInteger::operator*(const BigInteger &other) const {
    if (is_zero() || other.is_zero())
        return BigInteger(0);
    const std::vector<uint32_t> &a = _limbs;
    const std::vector<uint32_t> &b = other._limbs;
    BigInteger res;
    res._limbs.assign(a.size() + b.size(), 0);
    for (size_t i = 0; i < a.size(); ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; j < b.size(); ++j) {
            uint64_t p = (uint64_t)a[i] * b[j] + res._limbs[i + j] + carry;
            res._limbs[i + j] = (uint32_t)p;
            carry = p >> 32;
        }
        res._limbs[i + b.size()] = (uint32_t)carry;
    }
    res._trim();
    return res;
}

BigInteger &BigInteger::operator*=(const BigInteger &other) {
    *this = *this * other;
    return *this;
}

BigInteger BigInteger::operator*(uint32_t value) const {
    if (value == 0 || is_zero())
        return BigInteger(0);
    BigInteger res;
    res._limbs.resize(_limbs.size() + 1);
    uint64_t carry = 0;
    for (size_t i = 0; i < _limbs.size(); ++i) {
        uint64_t p = (uint64_t)_limbs[i] * value + carry;
        res._limbs[i] = (uint32_t)p;
        carry = p >> 32;
    }
    res._limbs.back() = (uint32_t)carry;
    res._trim();
    return res;
}

BigInteger &BigInteger::operator*=(uint32_t value) {
    *this = *this * value;
    return *this;
}

BigInteger BigInteger::operator*(uint64_t value) const {
    if (value == 0 || is_zero())
        return BigInteger(0);
    uint32_t low = (uint32_t)value;
    uint32_t high = (uint32_t)(value >> 32);
    BigInteger res = *this * low;
    if (high) {
        BigInteger high_part = *this * high;
        high_part <<= 32;
        res += high_part;
    }
    return res;
}

BigInteger &BigInteger::operator*=(uint64_t value) {
    *this = *this * value;
    return *this;
}

BigInteger BigInteger::operator/(const BigInteger &other) const {
    BigInteger q;
    BigInteger r;
    divmod(*this, other, q, r);
    return q;
}

BigInteger BigInteger::operator%(const BigInteger &other) const {
    BigInteger q;
    BigInteger r;
    divmod(*this, other, q, r);
    return r;
}

BigInteger &BigInteger::operator/=(const BigInteger &other) {
    *this = *this / other;
    return *this;
}

BigInteger &BigInteger::operator%=(const BigInteger &other) {
    *this = *this % other;
    return *this;
}

BigInteger BigInteger::operator<<(int bits) const {
    if (bits <= 0 || is_zero())
        return BigInteger(*this);
    size_t limb_shift = static_cast<size_t>(bits) / 32;
    int bit_shift = bits % 32;
    BigInteger res;
    res._limbs.resize(_limbs.size() + limb_shift + 1, 0);
    if (bit_shift == 0) {
        for (size_t i = 0; i < _limbs.size(); ++i)
            res._limbs[i + limb_shift] = _limbs[i];
    } else {
        uint64_t carry = 0;
        for (size_t i = 0; i < _limbs.size(); ++i) {
            uint64_t cur = ((uint64_t)_limbs[i] << bit_shift) | carry;
            res._limbs[i + limb_shift] = (uint32_t)cur;
            carry = cur >> 32;
        }
        res._limbs.back() = (uint32_t)carry;
    }
    res._trim();
    return res;
}

BigInteger &BigInteger::operator<<=(int bits) {
    *this = *this << bits;
    return *this;
}

BigInteger BigInteger::operator>>(int bits) const {
    if (bits <= 0 || is_zero())
        return BigInteger(*this);
    size_t limb_shift = static_cast<size_t>(bits) / 32;
    if (limb_shift >= _limbs.size())
        return BigInteger(0);
    int bit_shift = bits % 32;
    BigInteger res;
    res._limbs.resize(_limbs.size() - limb_shift);
    if (bit_shift == 0) {
        for (size_t i = 0; i < res._limbs.size(); ++i)
            res._limbs[i] = _limbs[i + limb_shift];
    } else {
        uint32_t carry = 0;
        uint32_t mask = (1U << bit_shift) - 1U;
        for (int i = static_cast<int>(res._limbs.size()) - 1; i >= 0; --i) {
            uint32_t cur = _limbs[i + limb_shift];
            res._limbs[i] = (cur >> bit_shift) | carry;
            carry = (cur & mask) << (32 - bit_shift);
        }
    }
    res._trim();
    return res;
}

BigInteger &BigInteger::operator>>=(int bits) {
    *this = *this >> bits;
    return *this;
}

bool BigInteger::is_zero(void) const {
    return _limbs.empty();
}

bool BigInteger::is_odd(void) const {
    return !_limbs.empty() && (_limbs[0] & 1U);
}

bool BigInteger::is_even(void) const {
    return !is_odd();
}

bool BigInteger::bit(size_t index) const {
    size_t limb = index / 32;
    if (limb >= _limbs.size())
        return false;
    return (_limbs[limb] >> (index % 32)) & 1U;
}

void BigInteger::set_bit(size_t index) {
    size_t limb = index / 32;
    if (limb >= _limbs.size())
        _limbs.resize(limb + 1, 0);
    _limbs[limb] |= (1U << (index % 32));
    _trim();
}

size_t BigInteger::bit_length(void) const {
    if (is_zero())
        return 0;
    uint32_t top = _limbs.back();
    return 32 * (_limbs.size() - 1) + (32 - __builtin_clz(top));
}

std::string BigInteger::to_string(void) const {
    if (is_zero())
        return "0";
    static const uint32_t chunk = 1000000000U;
    BigInteger n = *this;
    std::vector<uint32_t> digits;
    while (!n.is_zero()) {
        BigInteger q;
        uint32_t r = n._divmod_uint32(chunk, q);
        digits.push_back(r);
        n = q;
    }
    std::string s = std::to_string(digits.back());
    char buf[16];
    for (int i = static_cast<int>(digits.size()) - 2; i >= 0; --i) {
        std::snprintf(buf, sizeof(buf), "%09u", digits[i]);
        s += buf;
    }
    return s;
}

std::string BigInteger::to_hex(void) const {
    if (is_zero())
        return "0";
    std::string s;
    char buf[16];
    for (int i = static_cast<int>(_limbs.size()) - 1; i >= 0; --i) {
        if (i == static_cast<int>(_limbs.size()) - 1)
            std::snprintf(buf, sizeof(buf), "%x", _limbs[i]);
        else
            std::snprintf(buf, sizeof(buf), "%08x", _limbs[i]);
        s += buf;
    }
    return s;
}

BigInteger BigInteger::from_hex(const std::string &hex) {
    size_t i = 0;
    if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
        i = 2;
    if (i == hex.size())
        throw std::invalid_argument("empty hex string");

    BigInteger result;
    for (; i < hex.size(); ++i) {
        char c = hex[i];
        int digit;
        if (c >= '0' && c <= '9')
            digit = c - '0';
        else if (c >= 'a' && c <= 'f')
            digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            digit = c - 'A' + 10;
        else
            throw std::invalid_argument("invalid hex character");
        result <<= 4;
        result += BigInteger(digit);
    }
    return result;
}

std::vector<uint8_t> BigInteger::to_bytes(size_t size) const {
    std::vector<uint8_t> bytes;
    BigInteger n = *this;
    while (!n.is_zero()) {
        BigInteger q;
        uint32_t r = n._divmod_uint32(256, q);
        bytes.push_back(static_cast<uint8_t>(r));
        n = q;
    }
    std::reverse(bytes.begin(), bytes.end());
    if (bytes.size() < size)
        bytes.insert(bytes.begin(), size - bytes.size(), 0);
    else if (bytes.size() > size)
        throw std::invalid_argument("value too large for requested byte size");
    return bytes;
}

BigInteger BigInteger::from_bytes(const std::vector<uint8_t> &bytes) {
    BigInteger result;
    for (uint8_t b : bytes) {
        result <<= 8;
        result += BigInteger(b);
    }
    return result;
}

BigInteger BigInteger::mod_pow(const BigInteger &exponent, const BigInteger &modulus) const {
    if (modulus.is_zero() || modulus == BigInteger(1))
        return BigInteger(0);
    if (exponent.is_zero())
        return BigInteger(1);
    BigInteger result(1);
    BigInteger base = *this % modulus;
    BigInteger exp = exponent;
    while (!exp.is_zero()) {
        if (exp.is_odd())
            result = (result * base) % modulus;
        exp >>= 1;
        if (!exp.is_zero())
            base = (base * base) % modulus;
    }
    return result;
}

void BigInteger::divmod(const BigInteger &dividend, const BigInteger &divisor,
                        BigInteger &quotient, BigInteger &remainder) {
    if (divisor.is_zero())
        throw std::runtime_error("division by zero");
    if (dividend < divisor) {
        quotient = BigInteger(0);
        remainder = dividend;
        return;
    }
    if (divisor._limbs.size() == 1) {
        remainder = BigInteger(dividend._divmod_uint32(divisor._limbs[0], quotient));
        return;
    }

    size_t n = divisor._limbs.size();
    size_t m = dividend._limbs.size() - n;
    uint32_t top = divisor._limbs.back();
    int s = __builtin_clz(top);

    BigInteger v = divisor << s;
    BigInteger u = dividend << s;
    u._limbs.push_back(0);
    quotient._limbs.assign(m + 1, 0);

    uint32_t vn1 = v._limbs[n - 1];
    uint32_t vn2 = (n >= 2) ? v._limbs[n - 2] : 0;
    const uint64_t B = 1ULL << 32;

    for (int64_t j = static_cast<int64_t>(m); j >= 0; --j) {
        uint64_t numerator = ((uint64_t)u._limbs[j + n] << 32) | u._limbs[j + n - 1];
        uint64_t qhat = numerator / vn1;
        uint64_t rhat = numerator % vn1;
        while (qhat >= B || qhat * (uint64_t)vn2 > ((rhat << 32) | u._limbs[j + n - 2])) {
            --qhat;
            rhat += vn1;
            if (rhat >= B)
                break;
        }

        std::vector<uint32_t> temp(n + 1, 0);
        uint64_t carry = 0;
        for (size_t i = 0; i < n; ++i) {
            uint64_t p = qhat * (uint64_t)v._limbs[i] + carry;
            temp[i] = (uint32_t)p;
            carry = p >> 32;
        }
        temp[n] = (uint32_t)carry;

        uint32_t borrow = 0;
        for (size_t i = 0; i <= n; ++i) {
            uint64_t sub = (uint64_t)temp[i] + borrow;
            uint64_t diff = (uint64_t)u._limbs[j + i] - sub;
            u._limbs[j + i] = (uint32_t)diff;
            borrow = (diff >> 32) ? 1 : 0;
        }

        if (borrow) {
            --qhat;
            uint64_t addc = 0;
            for (size_t i = 0; i < n; ++i) {
                uint64_t sum = (uint64_t)u._limbs[j + i] + v._limbs[i] + addc;
                u._limbs[j + i] = (uint32_t)sum;
                addc = sum >> 32;
            }
            u._limbs[j + n] += (uint32_t)addc;
        }
        quotient._limbs[j] = (uint32_t)qhat;
    }

    remainder = u >> s;
    quotient._trim();
    remainder._trim();
}

BigInteger BigInteger::gcd(const BigInteger &a, const BigInteger &b) {
    BigInteger x = a;
    BigInteger y = b;
    while (!y.is_zero()) {
        BigInteger r = x % y;
        x = y;
        y = r;
    }
    return x;
}

BigInteger BigInteger::mod_inverse(const BigInteger &a, const BigInteger &m) {
    BigInteger old_r = a;
    BigInteger r = m;
    SignedInteger old_s(1);
    SignedInteger s(0);

    while (!r.is_zero()) {
        BigInteger q = old_r / r;
        BigInteger tmp = r;
        r = old_r - q * r;
        old_r = tmp;

        SignedInteger new_s = old_s;
        SignedInteger sub = s;
        sub *= q;
        new_s -= sub;
        old_s = s;
        s = new_s;
    }

    if (old_r != BigInteger(1))
        throw std::runtime_error("modular inverse does not exist");

    BigInteger inv = old_s.abs();
    if (old_s.is_negative())
        inv = m - inv;
    return inv;
}

bool BigInteger::is_prime(const BigInteger &n) {
    static const uint32_t small_primes[] = {
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37
    };

    if (n <= BigInteger(1))
        return false;
    if (n == BigInteger(2) || n == BigInteger(3))
        return true;
    if (n.is_even())
        return false;

    for (uint32_t p : small_primes) {
        if (n == BigInteger(p))
            return true;
        if (_mod_uint32(n, p) == 0)
            return false;
    }

    BigInteger d = n - 1;
    int s_count = 0;
    while (d.is_even()) {
        d >>= 1;
        ++s_count;
    }

    static const uint32_t bases[] = {
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37
    };

    for (uint32_t b : bases) {
        BigInteger base(b);
        if (base >= n - 1)
            continue;
        BigInteger x = base.mod_pow(d, n);
        if (x == 1 || x == n - 1)
            continue;
        bool composite = true;
        for (int r = 1; r < s_count; ++r) {
            x = x.mod_pow(BigInteger(2), n);
            if (x == n - 1) {
                composite = false;
                break;
            }
        }
        if (composite)
            return false;
    }
    return true;
}

BigInteger BigInteger::random_bits(size_t bits, std::mt19937_64 &rng) {
    if (bits == 0)
        return BigInteger(0);
    BigInteger r;
    size_t full_limbs = bits / 32;
    size_t extra_bits = bits % 32;
    r._limbs.reserve(full_limbs + (extra_bits ? 1 : 0));
    for (size_t i = 0; i < full_limbs; ++i)
        r._limbs.push_back((uint32_t)rng());
    if (extra_bits) {
        uint32_t mask = (1U << extra_bits) - 1U;
        r._limbs.push_back((uint32_t)rng() & mask);
    }
    r._trim();
    return r;
}

BigInteger BigInteger::random_prime(size_t bits, std::mt19937_64 &rng) {
    if (bits < 2)
        throw std::invalid_argument("prime must have at least 2 bits");
    while (true) {
        BigInteger candidate = random_bits(bits, rng);
        candidate.set_bit(bits - 1);
        candidate.set_bit(0);
        if (is_prime(candidate))
            return candidate;
    }
}

void BigInteger::_trim(void) {
    while (!_limbs.empty() && _limbs.back() == 0)
        _limbs.pop_back();
}

int BigInteger::_compare(const BigInteger &other) const {
    if (_limbs.size() != other._limbs.size())
        return _limbs.size() < other._limbs.size() ? -1 : 1;
    for (int i = static_cast<int>(_limbs.size()) - 1; i >= 0; --i) {
        if (_limbs[i] != other._limbs[i])
            return _limbs[i] < other._limbs[i] ? -1 : 1;
    }
    return 0;
}

uint32_t BigInteger::_divmod_uint32(uint32_t divisor, BigInteger &quotient) const {
    if (divisor == 0)
        throw std::runtime_error("division by zero");
    quotient._limbs.resize(_limbs.size());
    uint64_t rem = 0;
    for (int i = static_cast<int>(_limbs.size()) - 1; i >= 0; --i) {
        uint64_t cur = (rem << 32) | _limbs[i];
        quotient._limbs[i] = (uint32_t)(cur / divisor);
        rem = cur % divisor;
    }
    quotient._trim();
    return (uint32_t)rem;
}

uint32_t BigInteger::_mod_uint32(const BigInteger &n, uint32_t m) {
    if (m == 0)
        throw std::runtime_error("division by zero");
    uint64_t rem = 0;
    for (int i = static_cast<int>(n._limbs.size()) - 1; i >= 0; --i)
        rem = ((rem << 32) | n._limbs[i]) % m;
    return (uint32_t)rem;
}
