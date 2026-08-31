#include "Client.hpp"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sys/select.h>
#include <unistd.h>

int main(int argc, char **argv) {
    Client client;
    std::string host = "127.0.0.1";
    int port = 4242;

    if (argc >= 2)
        host = argv[1];
    if (argc >= 3)
        port = std::atoi(argv[2]);

    if (client.connect(host, port) != 0) {
        std::cerr << "Failed to connect to " << host << ":" << port << std::endl;
        return (1);
    }
    std::cout << "Connected to " << host << ":" << port << std::endl;

    while (client.is_connected()) {
        fd_set readfds;

        FD_ZERO(&readfds);
        FD_SET(STDIN_FILENO, &readfds);
        FD_SET(client.get_socket_fd(), &readfds);

        int max_fd = client.get_socket_fd();
        int activity = select(max_fd + 1, &readfds, NULL, NULL, NULL);

        if (activity < 0) {
            if (errno == EINTR)
                continue;
            std::cerr << "select() failed: " << std::strerror(errno) << std::endl;
            break;
        }

        if (FD_ISSET(STDIN_FILENO, &readfds)) {
            std::string line;
            if (!std::getline(std::cin, line))
                break;
            if (!line.empty()) {
                line += '\n';
                if (client.send(line) < 0) {
                    std::cerr << "Failed to send: " << std::strerror(errno) << std::endl;
                    break;
                }
            }
        }

        if (FD_ISSET(client.get_socket_fd(), &readfds)) {
            std::string message;
            ssize_t n = client.receive(message);
            if (n <= 0) {
                std::cout << "Server disconnected" << std::endl;
                break;
            }
            std::cout << message << std::flush;
        }
    }
    return (0);
}
