#include "crypto_tests.hpp"
#include "Test.hpp"

#include "BigInteger.hpp"
#include "SHA256.hpp"
#include "ChaCha20.hpp"
#include "Poly1305.hpp"
#include "ChaCha20Poly1305.hpp"
#include "OAEP.hpp"
#include "RSA.hpp"
#include "DiffieHellman.hpp"
#include "KeyDerivation.hpp"
#include "KeyStore.hpp"
#include "Zlib.hpp"

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void test_sha256(Test &t) {
    t.section("SHA-256");
    t.expect_eq(crypto::SHA256::hash(std::string("")),
                Test::from_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                "empty string");
    t.expect_eq(crypto::SHA256::hash(std::string("abc")),
                Test::from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
                "abc");
    t.expect_eq(crypto::SHA256::hash(std::string("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
                Test::from_hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
                "56-byte message");
    std::vector<uint8_t> bytes = {0x00, 0x01, 0x02};
    t.expect_eq(crypto::SHA256::hash(bytes), crypto::SHA256::hash(bytes.data(), bytes.size()),
                "vector and pointer overloads match");
}

void test_biginteger(Test &t) {
    t.section("BigInteger");
    crypto::BigInteger a(100);
    crypto::BigInteger b(7);
    t.expect(a + b == crypto::BigInteger(107), "add");
    t.expect(a - b == crypto::BigInteger(93), "sub");
    t.expect(a * b == crypto::BigInteger(700), "mul");
    t.expect(a / b == crypto::BigInteger(14), "div");
    t.expect(a % b == crypto::BigInteger(2), "mod");
    t.expect(crypto::BigInteger(48).gcd(crypto::BigInteger(18)) == crypto::BigInteger(6), "gcd");
    t.expect(crypto::BigInteger(3).mod_exp(crypto::BigInteger(200), crypto::BigInteger(17))
                 == crypto::BigInteger(16),
             "mod_exp 3^200 mod 17");
    t.expect(crypto::BigInteger("0xff") == crypto::BigInteger(255), "hex constructor");
    crypto::BigInteger n = crypto::BigInteger::generate_prime(32);
    t.expect(n.bit_length() >= 31 && n.is_probable_prime(), "generate 32-bit prime");
}

void test_chacha20(Test &t) {
    t.section("ChaCha20 (RFC 8439 2.4.2)");
    auto key = Test::array_from_hex<32>(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    auto nonce = Test::array_from_hex<12>("000000000000004a00000000");
    std::string text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    std::vector<uint8_t> plaintext(text.begin(), text.end());

    crypto::ChaCha20 cipher(key, 1);
    cipher.set_nonce(nonce);
    std::vector<uint8_t> ciphertext;
    cipher.encrypt(plaintext, ciphertext);
    t.expect_eq(ciphertext,
                Test::from_hex("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                               "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                               "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                               "5af90bbf74a35be6b40b8eedf2785e42874d"),
                "ietf encryption vector");

    crypto::ChaCha20 decipher(key, 1);
    decipher.set_nonce(nonce);
    std::vector<uint8_t> recovered;
    decipher.encrypt(ciphertext, recovered);
    t.expect_eq(recovered, plaintext, "encrypt is involution");
}

void test_poly1305(Test &t) {
    t.section("Poly1305 (RFC 8439 2.5.2)");
    auto key = Test::array_from_hex<32>(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    std::string msg = "Cryptographic Forum Research Group";
    std::vector<uint8_t> data(msg.begin(), msg.end());
    std::array<uint8_t, 16> tag = crypto::Poly1305::mac(key, data);
    t.expect_eq(std::vector<uint8_t>(tag.begin(), tag.end()),
                Test::from_hex("a8061dc1305136c6c22b8baf0c0127a9"),
                "ietf mac vector");
}

void test_chacha20poly1305(Test &t) {
    t.section("ChaCha20-Poly1305 (RFC 8439 2.8.2)");
    auto key = Test::array_from_hex<32>(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto nonce = Test::array_from_hex<12>("070000004041424344454647");
    std::string text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    std::vector<uint8_t> plaintext(text.begin(), text.end());
    std::vector<uint8_t> aad = Test::from_hex("50515253c0c1c2c3c4c5c6c7");

    std::vector<uint8_t> sealed = crypto::ChaCha20Poly1305::seal(key, nonce, plaintext, aad);
    t.expect_eq(sealed,
                Test::from_hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                               "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                               "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                               "3ff4def08e4b7a9de576d26586cec64b6116"
                               "1ae10b594f09e26a7e902ecbd0600691"),
                "ietf aead vector");

    std::vector<uint8_t> opened = crypto::ChaCha20Poly1305::open(key, nonce, sealed, aad);
    t.expect_eq(opened, plaintext, "round-trip open");

    std::vector<uint8_t> tampered = sealed;
    tampered[0] ^= 0x01;
    bool auth_failed = false;
    try {
        crypto::ChaCha20Poly1305::open(key, nonce, tampered, aad);
    } catch (const std::runtime_error &) {
        auth_failed = true;
    }
    t.expect(auth_failed, "tampered ciphertext is rejected");
}

void test_oaep(Test &t) {
    t.section("OAEP");
    std::vector<uint8_t> message = {'t', 'e', 's', 't', ' ', 'm', 's', 'g'};
    std::vector<uint8_t> em = crypto::OAEP::encode(message, 128);
    t.expect(em.size() == 128 && em[0] == 0x00, "encoded length and leading zero");
    t.expect_eq(crypto::OAEP::decode(em), message, "encode/decode round-trip");
    std::vector<uint8_t> other = crypto::OAEP::encode(message, 128);
    t.expect(em != other, "encoding is randomized");
}

void test_rsa(Test &t) {
    t.section("RSA (1024-bit)");
    crypto::RSAKey key = crypto::RSA::generate_key(1024);
    t.expect(key.n.bit_length() >= 1023 && key.has_crt(), "generate key");

    std::vector<uint8_t> message = {'h', 'e', 'l', 'l', 'o'};
    std::vector<uint8_t> signature = crypto::RSA::sign_pkcs1_v15(key, message);
    t.expect(crypto::RSA::verify_pkcs1_v15(key, message, signature), "sign/verify");
    std::vector<uint8_t> other = {'h', 'e', 'l', 'p'};
    t.expect(!crypto::RSA::verify_pkcs1_v15(key, other, signature), "verify rejects wrong message");

    std::vector<uint8_t> ciphertext = crypto::RSA::encrypt_oaep(key, message);
    t.expect_eq(crypto::RSA::decrypt_oaep(key, ciphertext), message, "oaep encrypt/decrypt");

    crypto::RSAKey pub = crypto::RSA::import_public_key(crypto::RSA::export_public_key(key));
    t.expect(pub.n == key.n && pub.e == key.e, "export/import public key");
    crypto::RSAKey priv = crypto::RSA::import_private_key(crypto::RSA::export_private_key(key));
    t.expect(priv.n == key.n && priv.d == key.d && priv.has_crt(), "export/import private key");
    t.expect(!crypto::KeyStore::fingerprint(key).empty(), "public-key fingerprint");
}

void test_diffie_hellman(Test &t) {
    t.section("Diffie-Hellman");
    crypto::DiffieHellman alice;
    crypto::DiffieHellman bob;
    alice.set_private_key(crypto::BigInteger(7));
    bob.set_private_key(crypto::BigInteger(11));
    std::vector<uint8_t> alice_pub = alice.public_key();
    std::vector<uint8_t> bob_pub = bob.public_key();
    t.expect(alice_pub.size() == 256 && bob_pub.size() == 256, "public keys are 256 bytes");
    t.expect(alice.compute_shared_secret(bob_pub) == bob.compute_shared_secret(alice_pub),
             "shared secrets match");
    t.expect(alice.compute_shared_secret(bob_pub) != alice_pub, "shared secret is not the public key");
}

void test_key_derivation(Test &t) {
    t.section("KeyDerivation");
    std::vector<uint8_t> secret = Test::from_hex("00112233445566778899aabbccddeeff");
    std::vector<uint8_t> transcript = Test::from_hex("deadbeef");
    std::vector<uint8_t> hash = crypto::KeyDerivation::exchange_hash(transcript);
    t.expect_eq(hash, crypto::SHA256::hash(transcript), "exchange hash is SHA-256");

    std::array<uint8_t, 32> cs1{}, sc1{};
    std::array<uint8_t, 12> csn1{}, scn1{};
    crypto::KeyDerivation::derive_session_keys(secret, hash, cs1, sc1, csn1, scn1);
    std::array<uint8_t, 32> cs2{}, sc2{};
    std::array<uint8_t, 12> csn2{}, scn2{};
    crypto::KeyDerivation::derive_session_keys(secret, hash, cs2, sc2, csn2, scn2);
    t.expect(cs1 == cs2 && sc1 == sc2 && csn1 == csn2 && scn1 == scn2, "derivation is deterministic");
    t.expect(cs1 != sc1, "direction keys differ");
    t.expect(csn1 != scn1, "direction nonces differ");
}

} // namespace

void test_zlib(Test &t) {
    t.section("Zlib (RFC 1950 / DEFLATE)");

    t.expect(crypto::Zlib::adler32(nullptr, 0) == 1, "adler32 empty is 1");
    auto hello = std::vector<uint8_t>{'h', 'e', 'l', 'l', 'o'};
    t.expect(crypto::Zlib::adler32(hello.data(), hello.size()) == 0x062c0215, "adler32 hello");

    auto empty = crypto::Zlib::decompress(Test::from_hex("789c030000000001"));
    t.expect(empty.empty(), "decompress empty (python zlib L6)");
    t.expect_eq(crypto::Zlib::decompress(Test::from_hex("7801010000ffff00000001")),
                std::vector<uint8_t>(),
                "decompress empty stored (python zlib L0)");
    t.expect_eq(crypto::Zlib::decompress(Test::from_hex("789ccb48cdc9c90700062c0215")),
                hello,
                "decompress hello (python zlib L6)");
    t.expect_eq(crypto::Zlib::decompress(Test::from_hex("7801010500faff68656c6c6f062c0215")),
                hello,
                "decompress hello stored (python zlib L0)");
    t.expect_eq(crypto::Zlib::decompress(Test::from_hex("789c4b4c4a0600024d0127")),
                std::vector<uint8_t>{'a', 'b', 'c'},
                "decompress abc (python zlib L6)");

    std::vector<uint8_t> zeros(64, 0);
    t.expect_eq(crypto::Zlib::decompress(Test::from_hex("789c6360a00c000000400001")),
                zeros,
                "decompress 64 zeros (python zlib L6)");

    std::string fox_s = "The quick brown fox jumps over the lazy dog. ";
    std::string fox_repeat;
    for (int i = 0; i < 4; i++)
        fox_repeat += fox_s;
    std::vector<uint8_t> fox(fox_repeat.begin(), fox_repeat.end());
    t.expect_eq(crypto::Zlib::decompress(Test::from_hex(
                    "789c0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d52"
                    "28014ae72456552aa4e4a7eb29840c0ec500fa60409d")),
                fox,
                "decompress repeated sentence (python zlib L6)");

    auto roundtrip = [&](const std::vector<uint8_t> &plain, const std::string &name) {
        std::vector<uint8_t> packed = crypto::Zlib::compress(plain);
        t.expect_eq(crypto::Zlib::decompress(packed), plain, name);
    };
    roundtrip({}, "round-trip empty");
    roundtrip(hello, "round-trip hello");
    roundtrip(std::vector<uint8_t>(1, 0x00), "round-trip single zero");
    roundtrip(zeros, "round-trip 64 zeros");
    roundtrip(fox, "round-trip repeated sentence");

    std::vector<uint8_t> binary(256);
    for (int i = 0; i < 256; i++)
        binary[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
    roundtrip(binary, "round-trip all-byte values");

    std::vector<uint8_t> long_text;
    std::string line = "Matt_daemon session compression with DEFLATE/zlib like SSH.\n";
    for (int i = 0; i < 200; i++)
        long_text.insert(long_text.end(), line.begin(), line.end());
    std::vector<uint8_t> packed_long = crypto::Zlib::compress(long_text);
    t.expect(packed_long.size() < long_text.size() / 4, "repeated text compresses well");
    t.expect_eq(crypto::Zlib::decompress(packed_long), long_text, "round-trip long repeated text");

    bool too_short = false;
    try {
        crypto::Zlib::decompress(Test::from_hex("789c"));
    } catch (const std::runtime_error &) {
        too_short = true;
    }
    t.expect(too_short, "truncated stream is rejected");

    bool bad_sum = false;
    try {
        auto tampered = Test::from_hex("789ccb48cdc9c90700062c0214");
        crypto::Zlib::decompress(tampered);
    } catch (const std::runtime_error &) {
        bad_sum = true;
    }
    t.expect(bad_sum, "bad adler32 is rejected");

    bool zip_bomb = false;
    try {
        crypto::Zlib::decompress(Test::from_hex("789c6360a00c000000400001"), 16);
    } catch (const std::runtime_error &) {
        zip_bomb = true;
    }
    t.expect(zip_bomb, "output larger than max_out is rejected");
}

int run_crypto_tests() {
    Test t("crypto");
    try {
        test_sha256(t);
        test_biginteger(t);
        test_chacha20(t);
        test_poly1305(t);
        test_chacha20poly1305(t);
        test_oaep(t);
        test_rsa(t);
        test_diffie_hellman(t);
        test_key_derivation(t);
        test_zlib(t);
    } catch (const std::exception &e) {
        t.expect(false, std::string("uncaught exception: ") + e.what());
    }
    return t.result();
}
