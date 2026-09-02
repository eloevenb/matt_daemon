#pragma once

#include "File_io.hpp"
#include "SecureSession.hpp"
#include <cstdint>
#include <memory>
#include <string>
#include <sys/types.h>
#include <sys/socket.h>
#include <vector>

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
        int handle_line(const std::string &line, std::string &status);
        std::vector<std::string> completions(const std::string &line, size_t cursor);
        ssize_t send(const std::string &message);
        ssize_t receive(std::string &buffer, size_t max_len = 1024);
        bool send_winsize(unsigned short rows, unsigned short cols);
        bool in_shell(void) const;
        bool is_connected(void) const;
        int get_socket_fd(void) const;
        static int resolve_server_address(const std::string &server_address, struct sockaddr_storage *server_address_storage);
    private:
        int _upload(const std::vector<std::string> &args, std::string &status);
        std::vector<std::string> _complete_remote(const std::string &prefix);
        ssize_t _receive_file(const std::vector<uint8_t> &payload, std::string &buffer);
        ssize_t _receive_pty(const std::vector<uint8_t> &payload, std::string &buffer);

        int                     _socket_fd;
        int                     _port;
        std::string             _server_address;
        struct sockaddr_storage _server_address_storage;
        std::unique_ptr<crypto::SecureSession> _session;
        File_sink               _incoming;
        bool                    _in_shell;
};
