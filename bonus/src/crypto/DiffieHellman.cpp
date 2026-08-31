#include "DiffieHellman.hpp"
#include <stdexcept>

namespace crypto {

// RFC 3526 Group 14 (2048-bit MODP) safe prime, generator g = 2.
static const char *GROUP14_P_HEX =
    "0x"
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";

DiffieHellman::DiffieHellman() : _p(GROUP14_P_HEX), _g(2) {
    _x = BigInteger(0);
    _X = BigInteger(0);
}

void DiffieHellman::generate_keypair() {
    BigInteger two(2);
    BigInteger max = _p - two;
    _x = BigInteger::random_range(max) + BigInteger(1);
    _X = _g.mod_exp(_x, _p);
}

std::vector<uint8_t> DiffieHellman::public_key() const {
    if (_X.is_zero())
        throw std::runtime_error("DiffieHellman: public key not generated");
    return _X.to_bytes(256, true);
}

void DiffieHellman::set_public_key(const std::vector<uint8_t> &pub) {
    if (pub.size() != 256)
        throw std::runtime_error("DiffieHellman: public key must be 256 bytes");
    _X = BigInteger(pub, true);
    if (_X >= _p)
        throw std::runtime_error("DiffieHellman: public key out of range");
}

std::vector<uint8_t> DiffieHellman::compute_shared_secret(const std::vector<uint8_t> &other_public) const {
    if (_x.is_zero())
        throw std::runtime_error("DiffieHellman: private key not generated");
    BigInteger Y(other_public, true);
    if (Y <= BigInteger(0) || Y >= _p)
        throw std::runtime_error("DiffieHellman: invalid peer public key");
    BigInteger K = Y.mod_exp(_x, _p);
    return K.to_bytes(256, true);
}

void DiffieHellman::set_private_key(const BigInteger &x) {
    _x = x;
    _X = _g.mod_exp(_x, _p);
}

} // namespace crypto
