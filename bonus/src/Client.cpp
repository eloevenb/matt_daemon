#include "../inc/Client.hpp"
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <cstring>

Client::Client(void) : _socket_fd(-1), _port(4242), _server_address("127.0.0.1") {
}

Client::Client(const Client &other) : _socket_fd(other._socket_fd), _port(other._port), _server_address(other._server_address) {
}

Client &Client::operator=(const Client &other) {
    _socket_fd = other._socket_fd;
    _port = other._port;
    _server_address = other._server_address;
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

    for (p = res; p != nullptr; p = p->ai_next) {
        this->_socket_fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (this->_socket_fd == -1) {
            continue;
        }
        status = ::connect(this->_socket_fd, p->ai_addr, p->ai_addrlen);
        if (status == 0) {
            break;
        }
        close(this->_socket_fd);
        this->_socket_fd = -1;
    }

    freeaddrinfo(res);
    if (this->_socket_fd == -1) {
        return (-1);
    }

    this->_port = port;
    this->_server_address = server_address;
    memcpy(&this->_server_address_storage, p->ai_addr, p->ai_addrlen);
    return (0);
}