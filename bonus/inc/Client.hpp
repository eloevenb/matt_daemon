#pragma once

#include <string>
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
    
        static int resolve_server_address(const std::string &server_address, struct sockaddr_storage *server_address_storage);
    private:
        int                     _socket_fd;
        int                     _port;
        std::string             _server_address;
        struct sockaddr_storage _server_address_storage;

};