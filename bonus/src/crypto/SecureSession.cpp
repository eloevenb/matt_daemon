#include "SecureSession.hpp"
#include "RSA.hpp"
#include "KeyDerivation.hpp"
#include "ChaCha20Poly1305.hpp"
#include "Zlib.hpp"
#include <cstring>
#include <iostream>
#include <random>
#include <sys/socket.h>
#include <unistd.h>

namespace crypto {

static std::vector<uint8_t> random_bytes(size_t len) {
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint32_t> dist(0, 0xff);
    std::vector<uint8_t> out(len);
    for (auto &b : out)
        b = static_cast<uint8_t>(dist(gen));
    return out;
}

static std::vector<uint8_t> version_to_bytes(const std::string &version) {
    return std::vector<uint8_t>(version.begin(), version.end());
}

static const size_t MAX_FRAME = 1024 * 1024;

SecureSession::SecureSession(const RSAKey &host_key, const std::vector<RSAKey> &authorized_clients)
    : _state(UNINITIALIZED), _is_server(true), _host_key(host_key), _authorized_clients(authorized_clients),
      _send_counter(0), _recv_counter(0), _raw_log() {}

SecureSession::SecureSession(const RSAKey &user_key)
    : _state(UNINITIALIZED), _is_server(false), _user_key(user_key),
      _send_counter(0), _recv_counter(0), _raw_log() {}

SecureSession::~SecureSession() = default;

SecureSession::State SecureSession::state() const {
    return _state;
}

bool SecureSession::is_established() const {
    return _state == ESTABLISHED;
}

const std::string &SecureSession::peer_version() const {
    return _peer_version;
}

void SecureSession::set_raw_log(std::function<void(const std::string &label, const std::vector<uint8_t> &data, bool encrypted)> cb) {
    _raw_log = std::move(cb);
}

void SecureSession::_log_preauth(const std::string &label, const std::vector<uint8_t> &data) {
    if (_raw_log)
        _raw_log(label, data, false);
}

void SecureSession::_log_cipher(const std::string &label, const std::vector<uint8_t> &data) {
    if (_raw_log)
        _raw_log(label, data, true);
}

bool SecureSession::_send_all(int socket_fd, const std::vector<uint8_t> &data) {
    size_t total = 0;
    while (total < data.size()) {
        ssize_t n = ::send(socket_fd, reinterpret_cast<const char *>(data.data()) + total, data.size() - total, 0);
        if (n <= 0)
            return false;
        total += static_cast<size_t>(n);
    }
    return true;
}

bool SecureSession::_recv_all(int socket_fd, std::vector<uint8_t> &data, size_t len) {
    if (len > MAX_FRAME)
        return false;
    data.resize(len);
    size_t total = 0;
    while (total < len) {
        ssize_t n = ::recv(socket_fd, reinterpret_cast<char *>(data.data()) + total, len - total, 0);
        if (n <= 0)
            return false;
        total += static_cast<size_t>(n);
    }
    return true;
}

bool SecureSession::_send_variable(int socket_fd, const std::vector<uint8_t> &data) {
    uint32_t len = static_cast<uint32_t>(data.size());
    std::vector<uint8_t> out;
    out.reserve(4 + data.size());
    for (int i = 3; i >= 0; i--)
        out.push_back(static_cast<uint8_t>(len >> (i * 8)));
    out.insert(out.end(), data.begin(), data.end());
    return _send_all(socket_fd, out);
}

bool SecureSession::_recv_variable(int socket_fd, std::vector<uint8_t> &data) {
    std::vector<uint8_t> len_bytes;
    if (!_recv_all(socket_fd, len_bytes, 4))
        return false;
    uint32_t len = 0;
    for (int i = 0; i < 4; i++)
        len = (len << 8) | len_bytes[i];
    return _recv_all(socket_fd, data, len);
}

void SecureSession::_append_transcript(const std::vector<uint8_t> &data) {
    _transcript.insert(_transcript.end(), data.begin(), data.end());
}

void SecureSession::_append_transcript(const uint8_t *data, size_t len) {
    _transcript.insert(_transcript.end(), data, data + len);
}

bool SecureSession::_find_authorized_client(const RSAKey &key) const {
    for (const auto &auth : _authorized_clients) {
        if (auth.n == key.n && auth.e == key.e)
            return true;
    }
    return false;
}

bool SecureSession::_increment_nonce(std::array<uint8_t, 12> &nonce, uint64_t &counter) {
    counter++;
    uint16_t carry = 1;
    for (int i = 0; i < 12 && carry != 0; i++) {
        uint16_t sum = static_cast<uint16_t>(nonce[i]) + carry;
        nonce[i] = static_cast<uint8_t>(sum & 0xff);
        carry = static_cast<uint16_t>(sum >> 8);
    }
    return true;
}

bool SecureSession::server_handshake(int socket_fd) {
    if (_state != UNINITIALIZED) return false;
    _state = HANDSHAKE;

    // 1. Send version + host public key
    std::vector<uint8_t> version = version_to_bytes("matt-daemon/1.0");
    if (!_send_variable(socket_fd, version)) return false;
    _log_preauth("send handshake version", version);
    _append_transcript(version);
    std::vector<uint8_t> host_pub = RSA::export_public_key(_host_key);
    if (!_send_variable(socket_fd, host_pub)) return false;
    _log_preauth("send handshake host public key", host_pub);
    _append_transcript(host_pub);

    // 2. Receive client public key
    std::vector<uint8_t> client_pub_data;
    if (!_recv_variable(socket_fd, client_pub_data)) return false;
    _log_preauth("recv handshake client public key", client_pub_data);
    _append_transcript(client_pub_data);
    try {
        _peer_client_key = RSA::import_public_key(client_pub_data);
    } catch (const std::exception &) {
        return false;
    }
    if (!_find_authorized_client(_peer_client_key)) {
        std::cerr << "SecureSession: client key not authorized" << std::endl;
        return false;
    }

    // 3. Send challenge
    std::vector<uint8_t> challenge = random_bytes(32);
    if (!_send_all(socket_fd, challenge)) return false;
    _log_preauth("send handshake challenge", challenge);
    _append_transcript(challenge);

    // 4. Receive signature and verify
    std::vector<uint8_t> signature;
    if (!_recv_variable(socket_fd, signature)) return false;
    _log_preauth("recv handshake client signature", signature);
    if (!RSA::verify_pkcs1_v15(_peer_client_key, challenge, signature)) {
        std::cerr << "SecureSession: client signature verification failed" << std::endl;
        return false;
    }

    // 5. Generate DH keypair and sign DH public key
    _dh.generate_keypair();
    std::vector<uint8_t> dh_pub = _dh.public_key();
    std::vector<uint8_t> dh_sig = RSA::sign_pkcs1_v15(_host_key, dh_pub);

    // 6. Send auth_success + DH public key + signature
    std::vector<uint8_t> auth_msg;
    auth_msg.push_back(0x00); // success
    auth_msg.insert(auth_msg.end(), dh_pub.begin(), dh_pub.end());
    if (!_send_variable(socket_fd, auth_msg)) return false;
    _log_preauth("send handshake auth + dh public key", auth_msg);
    if (!_send_variable(socket_fd, dh_sig)) return false;
    _log_preauth("send handshake dh signature", dh_sig);
    _append_transcript(dh_pub);

    // 7. Receive client DH public key
    std::vector<uint8_t> client_dh_pub;
    if (!_recv_all(socket_fd, client_dh_pub, 256)) return false;
    _log_preauth("recv handshake client dh public key", client_dh_pub);
    _append_transcript(client_dh_pub);

    // 8. Compute shared secret and derive keys
    _shared_secret = _dh.compute_shared_secret(client_dh_pub);
    _derive_keys();

    _state = ESTABLISHED;
    return true;
}

bool SecureSession::client_handshake(int socket_fd, const std::string &version) {
    (void)version;
    if (_state != UNINITIALIZED) return false;
    _state = HANDSHAKE;

    // 1. Receive version and host public key
    std::vector<uint8_t> version_data;
    if (!_recv_variable(socket_fd, version_data)) return false;
    _peer_version.assign(version_data.begin(), version_data.end());
    _append_transcript(version_data);
    std::vector<uint8_t> host_pub_data;
    if (!_recv_variable(socket_fd, host_pub_data)) return false;
    _append_transcript(host_pub_data);
    try {
        _peer_host_key = RSA::import_public_key(host_pub_data);
    } catch (const std::exception &) {
        return false;
    }

    // 2. Send client public key
    std::vector<uint8_t> client_pub = RSA::export_public_key(_user_key);
    if (!_send_variable(socket_fd, client_pub)) return false;
    _append_transcript(client_pub);

    // 3. Receive challenge
    std::vector<uint8_t> challenge;
    if (!_recv_all(socket_fd, challenge, 32)) return false;
    _append_transcript(challenge);

    // 4. Sign and send
    std::vector<uint8_t> signature = RSA::sign_pkcs1_v15(_user_key, challenge);
    if (!_send_variable(socket_fd, signature)) return false;

    // 5. Receive auth_success + server DH public key + signature
    std::vector<uint8_t> auth_msg;
    if (!_recv_variable(socket_fd, auth_msg)) return false;
    if (auth_msg.size() < 1 + 256) return false;
    if (auth_msg[0] != 0x00) {
        std::cerr << "SecureSession: server authentication failed" << std::endl;
        return false;
    }
    std::vector<uint8_t> server_dh_pub(auth_msg.begin() + 1, auth_msg.begin() + 1 + 256);
    std::vector<uint8_t> dh_sig;
    if (!_recv_variable(socket_fd, dh_sig)) return false;
    if (!RSA::verify_pkcs1_v15(_peer_host_key, server_dh_pub, dh_sig)) {
        std::cerr << "SecureSession: server DH signature verification failed" << std::endl;
        return false;
    }
    _append_transcript(server_dh_pub);

    // 6. Generate client DH keypair and send
    _dh.generate_keypair();
    std::vector<uint8_t> dh_pub = _dh.public_key();
    if (!_send_all(socket_fd, dh_pub)) return false;
    _append_transcript(dh_pub);

    // 7. Compute shared secret and derive keys
    _shared_secret = _dh.compute_shared_secret(server_dh_pub);
    _derive_keys();

    _state = ESTABLISHED;
    return true;
}

bool SecureSession::send_message(int socket_fd, MessageType type, const std::vector<uint8_t> &payload) {
    if (_state != ESTABLISHED) return false;

    std::vector<uint8_t> plaintext;
    plaintext.push_back(static_cast<uint8_t>(type));
    plaintext.insert(plaintext.end(), payload.begin(), payload.end());

    std::vector<uint8_t> compressed;
    try {
        compressed = Zlib::compress(plaintext);
    } catch (const std::exception &) {
        return false;
    }

    std::array<uint8_t, 12> nonce = _send_nonce;
    _increment_nonce(_send_nonce, _send_counter);

    std::vector<uint8_t> aad(4);
    uint32_t ciphertext_len = static_cast<uint32_t>(compressed.size() + 16);
    for (int i = 0; i < 4; i++)
        aad[i] = static_cast<uint8_t>(ciphertext_len >> (24 - i * 8));

    std::vector<uint8_t> sealed = ChaCha20Poly1305::seal(_send_key, nonce, compressed, aad);

    std::vector<uint8_t> packet;
    packet.reserve(4 + sealed.size());
    packet.insert(packet.end(), aad.begin(), aad.end());
    packet.insert(packet.end(), sealed.begin(), sealed.end());
    return _send_all(socket_fd, packet);
}

bool SecureSession::receive_message(int socket_fd, MessageType &type, std::vector<uint8_t> &payload) {
    if (_state != ESTABLISHED) return false;

    std::vector<uint8_t> aad;
    if (!_recv_all(socket_fd, aad, 4)) return false;
    uint32_t ciphertext_len = 0;
    for (int i = 0; i < 4; i++)
        ciphertext_len = (ciphertext_len << 8) | aad[i];
    if (ciphertext_len < 16 || ciphertext_len > MAX_FRAME)
        return false;

    std::vector<uint8_t> sealed;
    if (!_recv_all(socket_fd, sealed, ciphertext_len)) return false;

    std::vector<uint8_t> packet;
    packet.reserve(aad.size() + sealed.size());
    packet.insert(packet.end(), aad.begin(), aad.end());
    packet.insert(packet.end(), sealed.begin(), sealed.end());
    _log_cipher("recv ciphertext", packet);

    std::array<uint8_t, 12> nonce = _recv_nonce;
    _increment_nonce(_recv_nonce, _recv_counter);

    try {
        std::vector<uint8_t> compressed = ChaCha20Poly1305::open(_recv_key, nonce, sealed, aad);
        std::vector<uint8_t> plaintext = Zlib::decompress(compressed, MAX_FRAME);
        if (plaintext.empty())
            return false;
        type = static_cast<MessageType>(plaintext[0]);
        payload.assign(plaintext.begin() + 1, plaintext.end());
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

void SecureSession::_derive_keys() {
    std::vector<uint8_t> hash = KeyDerivation::exchange_hash(_transcript);
    std::array<uint8_t, 32> cs_key, sc_key;
    std::array<uint8_t, 12> cs_nonce, sc_nonce;
    KeyDerivation::derive_session_keys(_shared_secret, hash, cs_key, sc_key, cs_nonce, sc_nonce);

    if (_is_server) {
        _send_key = sc_key;
        _recv_key = cs_key;
        _send_nonce = sc_nonce;
        _recv_nonce = cs_nonce;
    } else {
        _send_key = cs_key;
        _recv_key = sc_key;
        _send_nonce = cs_nonce;
        _recv_nonce = sc_nonce;
    }
}

} // namespace crypto
