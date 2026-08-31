#include "KeyStore.hpp"
#include "RSA.hpp"
#include "SHA256.hpp"
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <iomanip>
#include <fstream>

namespace crypto {

static const char B64_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string to_hex(const std::vector<uint8_t> &data) {
    std::stringstream ss;
    ss << std::hex;
    for (auto b : data)
        ss << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    return ss.str();
}

static int b64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

static std::string b64_encode(const std::vector<uint8_t> &data) {
    std::string encoded;
    encoded.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < data.size()) {
        uint32_t n = (static_cast<uint32_t>(data[i]) << 16)
                   | (static_cast<uint32_t>(data[i + 1]) << 8)
                   | static_cast<uint32_t>(data[i + 2]);
        encoded.push_back(B64_ALPHABET[(n >> 18) & 63]);
        encoded.push_back(B64_ALPHABET[(n >> 12) & 63]);
        encoded.push_back(B64_ALPHABET[(n >> 6) & 63]);
        encoded.push_back(B64_ALPHABET[n & 63]);
        i += 3;
    }
    if (i < data.size()) {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size())
            n |= static_cast<uint32_t>(data[i + 1]) << 8;
        encoded.push_back(B64_ALPHABET[(n >> 18) & 63]);
        encoded.push_back(B64_ALPHABET[(n >> 12) & 63]);
        if (i + 1 < data.size()) {
            encoded.push_back(B64_ALPHABET[(n >> 6) & 63]);
            encoded.push_back('=');
        } else {
            encoded.push_back('=');
            encoded.push_back('=');
        }
    }
    std::string wrapped;
    wrapped.reserve(encoded.size() + encoded.size() / 64 + 1);
    for (size_t pos = 0; pos < encoded.size(); pos += 64) {
        wrapped.append(encoded, pos, 64);
        wrapped.push_back('\n');
    }
    return wrapped;
}

static bool looks_like_base64(const std::string &text) {
    size_t n = 0;
    for (unsigned char c : text) {
        if (std::isspace(c))
            continue;
        if (c != '=' && b64_value(c) < 0)
            return false;
        n++;
    }
    return n > 0 && n % 4 == 0;
}

static std::vector<uint8_t> b64_decode(const std::string &text) {
    std::string compact;
    compact.reserve(text.size());
    for (unsigned char c : text) {
        if (!std::isspace(c))
            compact.push_back(static_cast<char>(c));
    }
    if (compact.empty() || compact.size() % 4 != 0)
        throw std::runtime_error("KeyStore: invalid base64");
    std::vector<uint8_t> out;
    out.reserve(compact.size() / 4 * 3);
    for (size_t i = 0; i < compact.size(); i += 4) {
        int v[4];
        int pad = 0;
        for (int j = 0; j < 4; j++) {
            unsigned char c = static_cast<unsigned char>(compact[i + j]);
            if (c == '=') {
                v[j] = 0;
                pad++;
            } else {
                v[j] = b64_value(c);
                if (v[j] < 0)
                    throw std::runtime_error("KeyStore: invalid base64");
            }
        }
        uint32_t n = (static_cast<uint32_t>(v[0]) << 18)
                   | (static_cast<uint32_t>(v[1]) << 12)
                   | (static_cast<uint32_t>(v[2]) << 6)
                   | static_cast<uint32_t>(v[3]);
        out.push_back(static_cast<uint8_t>((n >> 16) & 0xff));
        if (pad < 2)
            out.push_back(static_cast<uint8_t>((n >> 8) & 0xff));
        if (pad < 1)
            out.push_back(static_cast<uint8_t>(n & 0xff));
    }
    return out;
}

void KeyStore::_ensure_dir(const std::string &dir) {
    std::filesystem::create_directories(dir);
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all);
}

std::vector<uint8_t> KeyStore::_read_file(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("KeyStore: cannot read " + path);
    std::string text((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    if (looks_like_base64(text))
        return b64_decode(text);
    return std::vector<uint8_t>(text.begin(), text.end());
}

void KeyStore::_write_file(const std::string &path, const std::vector<uint8_t> &data) {
    std::ofstream out(path);
    if (!out)
        throw std::runtime_error("KeyStore: cannot write " + path);
    out << b64_encode(data);
}

void KeyStore::_save_key_pair(const std::string &path, const RSAKey &key) {
    _write_file(path, RSA::export_private_key(key));
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    _write_file(path + ".pub", RSA::export_public_key(key));
}

std::string KeyStore::fingerprint(const RSAKey &key) {
    std::vector<uint8_t> pub = RSA::export_public_key(key);
    return to_hex(SHA256::hash(pub));
}

RSAKey KeyStore::load_public_key(const std::string &path) {
    std::vector<uint8_t> data = _read_file(path);
    return RSA::import_public_key(data);
}

RSAKey KeyStore::load_or_generate_host_key(const std::string &dir) {
    _ensure_dir(dir);
    std::string path = dir + "/host_key";
    if (std::filesystem::exists(path)) {
        RSAKey key = RSA::import_private_key(_read_file(path));
        _save_key_pair(path, key);
        return key;
    }
    std::cout << "KeyStore: generating host key in " << dir << "..." << std::endl;
    RSAKey key = RSA::generate_key(1024);
    _save_key_pair(path, key);
    std::cout << "KeyStore: host key fingerprint: " << fingerprint(key) << std::endl;
    return key;
}

std::vector<RSAKey> KeyStore::load_authorized_client_keys(const std::string &dir) {
    std::vector<RSAKey> keys;
    std::string auth_dir = dir + "/authorized_clients";
    if (!std::filesystem::exists(auth_dir))
        return keys;
    for (const auto &entry : std::filesystem::directory_iterator(auth_dir)) {
        if (entry.is_regular_file() && entry.path().extension() == ".pub") {
            try {
                keys.push_back(load_public_key(entry.path().string()));
            } catch (const std::exception &e) {
                std::cerr << "KeyStore: warning: skipping " << entry.path().string() << ": " << e.what() << std::endl;
            }
        }
    }
    return keys;
}

void KeyStore::authorize_client_key(const std::string &dir, const RSAKey &key) {
    _ensure_dir(dir + "/authorized_clients");
    std::string path = dir + "/authorized_clients/" + fingerprint(key) + ".pub";
    _write_file(path, RSA::export_public_key(key));
    std::cout << "KeyStore: authorized client key " << fingerprint(key) << std::endl;
}

RSAKey KeyStore::load_or_generate_user_key(const std::string &dir) {
    _ensure_dir(dir);
    std::string path = dir + "/user_key";
    if (std::filesystem::exists(path)) {
        RSAKey key = RSA::import_private_key(_read_file(path));
        _save_key_pair(path, key);
        return key;
    }
    std::cout << "KeyStore: generating user key in " << dir << "..." << std::endl;
    RSAKey key = RSA::generate_key(1024);
    _save_key_pair(path, key);
    std::cout << "KeyStore: user key fingerprint: " << fingerprint(key) << std::endl;
    std::cout << "KeyStore: copy " << path << ".pub to the server authorized_clients directory to allow this client" << std::endl;
    return key;
}

} // namespace crypto
