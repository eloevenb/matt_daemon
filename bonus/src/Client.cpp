#include "Client.hpp"
#include "KeyStore.hpp"
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <cstring>
#include <cstdlib>
#include <iostream>
#include <pwd.h>

Client::Client(void) : _socket_fd(-1), _port(4242), _server_address("127.0.0.1") {
}

Client::Client(const Client &other) : _socket_fd(other._socket_fd), _port(other._port), _server_address(other._server_address), _session(nullptr) {
}

Client &Client::operator=(const Client &other) {
    if (this != &other) {
        _socket_fd = other._socket_fd;
        _port = other._port;
        _server_address = other._server_address;
        _session.reset();
    }
    return (*this);
}

Client::~Client(void) {
    if (_socket_fd != -1) {
        close(_socket_fd);
    }
}

int Client::resolve_server_address(const std::string &server_address, struct sockaddr_storage *server_address_storage) {
    struct addrinfo hints;
    struct addrinfo *res = nullptr;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_ADDRCONFIG;

    int status = getaddrinfo(server_address.c_str(), NULL, &hints, &res);
    if (status != 0) {
        freeaddrinfo(res);
        return (status);
    }

    for (addrinfo *p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family == AF_INET || p->ai_family == AF_INET6) {
            memcpy(server_address_storage, p->ai_addr, p->ai_addrlen);
            break;
        }
    }
    if (server_address_storage->ss_family == 0) {
        freeaddrinfo(res);
        return (-1);
    }
    freeaddrinfo(res);
    return (0);
}

int Client::connect(const std::string &server_address, int port)
{
    struct addrinfo hints;
    struct addrinfo *res = nullptr;
    struct addrinfo *p = nullptr;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    std::string port_str = std::to_string(port);
    int status = getaddrinfo(server_address.c_str(), port_str.c_str(), &hints, &res);
    if (status != 0) {
        return (status);
    }

    struct sockaddr_storage connected_addr;
    socklen_t connected_addrlen = 0;
    for (p = res; p != nullptr; p = p->ai_next) {
        this->_socket_fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (this->_socket_fd == -1) {
            continue;
        }
        status = ::connect(this->_socket_fd, p->ai_addr, p->ai_addrlen);
        if (status == 0) {
            memcpy(&connected_addr, p->ai_addr, p->ai_addrlen);
            connected_addrlen = p->ai_addrlen;
            break;
        }
        close(this->_socket_fd);
        this->_socket_fd = -1;
    }

    freeaddrinfo(res);
    if (this->_socket_fd == -1) {
        return (-1);
    }

    std::string home;
    const char *home_env = getenv("HOME");
    if (home_env != nullptr) {
        home = home_env;
    } else {
        struct passwd *pw = getpwuid(getuid());
        if (pw != nullptr && pw->pw_dir != nullptr) {
            home = pw->pw_dir;
        }
    }
    if (home.empty()) {
        close(this->_socket_fd);
        this->_socket_fd = -1;
        return (-1);
    }

    try {
        crypto::RSAKey user_key = crypto::KeyStore::load_or_generate_user_key(home + "/.matt_daemon/keys");
        this->_session = std::make_unique<crypto::SecureSession>(user_key);
        if (!this->_session->client_handshake(this->_socket_fd)) {
            std::cerr << "Client: secure handshake failed" << std::endl;
            this->_session.reset();
            close(this->_socket_fd);
            this->_socket_fd = -1;
            return (-1);
        }
    } catch (const std::exception &e) {
        std::cerr << "Client: handshake error: " << e.what() << std::endl;
        this->_session.reset();
        close(this->_socket_fd);
        this->_socket_fd = -1;
        return (-1);
    }

    this->_port = port;
    this->_server_address = server_address;
    memcpy(&this->_server_address_storage, &connected_addr, connected_addrlen);
    return (0);
}

ssize_t Client::send(const std::string &message) {
    if (this->_socket_fd == -1) {
        return (-1);
    }
    if (this->_session != nullptr && this->_session->is_established()) {
        std::vector<uint8_t> payload(message.begin(), message.end());
        if (!this->_session->send_message(this->_socket_fd, crypto::SecureSession::MSG_DATA, payload)) {
            return (-1);
        }
        return (static_cast<ssize_t>(message.size()));
    }
    size_t total_sent = 0;
    while (total_sent < message.size()) {
        ssize_t sent = ::send(this->_socket_fd, message.c_str() + total_sent, message.size() - total_sent, 0);
        if (sent == -1) {
            return (-1);
        }
        if (sent == 0) {
            return (static_cast<ssize_t>(total_sent));
        }
        total_sent += sent;
    }
    return (static_cast<ssize_t>(total_sent));
}

ssize_t Client::receive(std::string &buffer, size_t max_len) {
    (void)max_len;
    if (this->_socket_fd == -1) {
        return (-1);
    }
    if (this->_session != nullptr && this->_session->is_established()) {
        crypto::SecureSession::MessageType type;
        std::vector<uint8_t> payload;
        if (!this->_session->receive_message(this->_socket_fd, type, payload)) {
            return (-1);
        }
        if (type == crypto::SecureSession::MSG_QUIT) {
            return (0);
        }
        buffer.assign(payload.begin(), payload.end());
        return (static_cast<ssize_t>(buffer.size()));
    }
    if (max_len == 0) {
        buffer.clear();
        return (0);
    }
    buffer.resize(max_len);
    ssize_t n = ::recv(this->_socket_fd, &buffer[0], max_len, 0);
    if (n <= 0) {
        buffer.clear();
        return (n);
    }
    buffer.resize(static_cast<size_t>(n));
    return (n);
}

bool Client::is_connected(void) const {
    return (this->_socket_fd != -1);
}

int Client::get_socket_fd(void) const {
    return (this->_socket_fd);
}