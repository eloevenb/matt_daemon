#pragma once

#include "RSA.hpp"
#include <string>
#include <vector>

class Client {
    public:
        Client(const std::string &ip, int port, const RSA::KeyPair &keys);
        Client(const Client &other);
        Client &operator=(const Client &other);
        ~Client(void);
        void connect(void);
        void authenticate(void);
        void disconnect(void);
        void shutdown(void);
        void send_message(const std::string &message);
        std::string receive_message(void);
        void send_shell_data(const std::string &data);
        std::string receive_shell_data(void);
        bool is_connected(void) const;
        bool is_authenticated(void) const;
        const RSA::PublicKey &server_public_key(void) const;
        const RSA::KeyPair &key_pair(void) const;
        const std::string &ip(void) const;
        int port(void) const;
        int fd(void) const;
    private:
        [[noreturn]] void _fail(const std::string &message, int errnum) const;
        std::string _receive_line(void);
        void _send_raw(const std::string &message);
        void _exchange_symmetric_key(void);

        std::string _ip;
        int         _port;
        int         _fd;
        RSA::KeyPair _keys;
        RSA::PublicKey _server_public_key;
        bool        _has_server_key;
        bool        _authenticated;
        std::vector<uint8_t> _symmetric_key;
        bool        _has_symmetric_key;
};
