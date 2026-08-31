#pragma once

#include "SecureSession.hpp"
#include <memory>
#include <string>
#include <sys/types.h>
#include <sys/socket.h>

/**
 * @brief Client class to communicate with matt_daemon
 *
 */
class Client {
    public:
        Client(void);
        Client(const Client &other);
        Client &operator=(const Client &other);
        ~Client(void);

        int connect(const std::string &server_address, int port=4242);
        ssize_t send(const std::string &message);
        ssize_t receive(std::string &buffer, size_t max_len = 1024);
        bool is_connected(void) const;
        int get_socket_fd(void) const;
        static int resolve_server_address(const std::string &server_address, struct sockaddr_storage *server_address_storage);
    private:
        int                     _socket_fd;
        int                     _port;
        std::string             _server_address;
        struct sockaddr_storage _server_address_storage;
        std::unique_ptr<crypto::SecureSession> _session;

};