#pragma once

#include "RSA.hpp"
#include "DiffieHellman.hpp"
#include "KeyDerivation.hpp"
#include "ChaCha20Poly1305.hpp"
#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace crypto {

class SecureSession {
public:
    enum State {
        UNINITIALIZED,
        HANDSHAKE,
        ESTABLISHED,
        ERROR
    };

    enum MessageType : uint8_t {
        MSG_DATA = 0,
        MSG_QUIT = 1,
        MSG_FILE = 2,
        MSG_COMPLETE = 3,
        MSG_PTY = 4
    };

    // Server session: needs the host private key and the list of authorized client public keys.
    SecureSession(const RSAKey &host_key, const std::vector<RSAKey> &authorized_clients);

    // Client session: needs the user's private key.
    explicit SecureSession(const RSAKey &user_key);

    ~SecureSession();

    // Perform the full handshake over a blocking socket.  Returns true on success.
    bool server_handshake(int socket_fd);
    bool client_handshake(int socket_fd, const std::string &version = "matt-daemon/1.0");

    // Send / receive an encrypted application message.  Blocking.
    bool send_message(int socket_fd, MessageType type, const std::vector<uint8_t> &payload);
    bool receive_message(int socket_fd, MessageType &type, std::vector<uint8_t> &payload);

    State state() const;
    bool is_established() const;
    const std::string &peer_version() const;

    // encrypted=true: ciphertext before decrypt (hex). encrypted=false: handshake (ascii+hex).
    void set_raw_log(std::function<void(const std::string &label, const std::vector<uint8_t> &data, bool encrypted)> cb);

private:
    State _state;
    bool _is_server;
    RSAKey _host_key;
    std::vector<RSAKey> _authorized_clients;
    RSAKey _user_key;
    RSAKey _peer_host_key;
    RSAKey _peer_client_key;
    DiffieHellman _dh;
    std::vector<uint8_t> _shared_secret;
    std::vector<uint8_t> _transcript;

    std::array<uint8_t, 32> _send_key;
    std::array<uint8_t, 32> _recv_key;
    std::array<uint8_t, 12> _send_nonce;
    std::array<uint8_t, 12> _recv_nonce;
    uint64_t _send_counter;
    uint64_t _recv_counter;

    std::string _peer_version;
    std::function<void(const std::string &label, const std::vector<uint8_t> &data, bool encrypted)> _raw_log;

    bool _send_all(int socket_fd, const std::vector<uint8_t> &data);
    bool _recv_all(int socket_fd, std::vector<uint8_t> &data, size_t len);
    bool _send_variable(int socket_fd, const std::vector<uint8_t> &data);
    bool _recv_variable(int socket_fd, std::vector<uint8_t> &data);
    bool _find_authorized_client(const RSAKey &key) const;
    void _append_transcript(const std::vector<uint8_t> &data);
    void _append_transcript(const uint8_t *data, size_t len);
    void _derive_keys();
    bool _increment_nonce(std::array<uint8_t, 12> &nonce, uint64_t &counter);
    void _log_preauth(const std::string &label, const std::vector<uint8_t> &data);
    void _log_cipher(const std::string &label, const std::vector<uint8_t> &data);
};

} // namespace crypto
