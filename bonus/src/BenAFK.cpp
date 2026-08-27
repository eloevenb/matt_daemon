#include <QApplication>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <termios.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/select.h>
#include <cerrno>

#include "Client.hpp"
#include "MainWindow.hpp"
#include "RSA.hpp"

static void print_usage(const char *prog) {
    std::cerr << "Usage: " << prog << " [--tty] [ip] [port]" << std::endl;
}

static void run_shell_mode(Client &client) {
    struct termios old_tio, new_tio;
    if (tcgetattr(STDIN_FILENO, &old_tio) < 0) {
        std::cerr << "Failed to get terminal attributes" << std::endl;
        return;
    }
    new_tio = old_tio;
    new_tio.c_lflag &= ~(ICANON | ECHO);
    new_tio.c_cc[VMIN] = 0;
    new_tio.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &new_tio) < 0) {
        std::cerr << "Failed to set raw terminal mode" << std::endl;
        return;
    }

    int old_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    fcntl(STDIN_FILENO, F_SETFL, old_flags | O_NONBLOCK);

    std::string stdin_buffer;
    bool running = true;

    while (running && client.is_connected()) {
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(STDIN_FILENO, &readfds);
        FD_SET(client.fd(), &readfds);
        int max_fd = std::max(STDIN_FILENO, client.fd());

        int ret = select(max_fd + 1, &readfds, NULL, NULL, NULL);
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (FD_ISSET(STDIN_FILENO, &readfds)) {
            char buf[128];
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n < 0) {
                if (errno != EAGAIN && errno != EINTR)
                    break;
            } else if (n == 0) {
                if (!stdin_buffer.empty()) {
                    try {
                        client.send_shell_data(stdin_buffer);
                    } catch (const std::exception &e) {
                        std::cerr << e.what() << std::endl;
                    }
                    stdin_buffer.clear();
                }
                running = false;
            } else {
                stdin_buffer.append(buf, static_cast<size_t>(n));
                while (stdin_buffer.size() >= 190) {
                    try {
                        client.send_shell_data(stdin_buffer.substr(0, 190));
                    } catch (const std::exception &e) {
                        std::cerr << e.what() << std::endl;
                        running = false;
                        break;
                    }
                    stdin_buffer.erase(0, 190);
                }
            }
        }

        if (FD_ISSET(client.fd(), &readfds)) {
            try {
                std::string msg = client.receive_shell_data();
                if (msg == "SHELL_EXIT") {
                    running = false;
                } else {
                    std::cout.write(msg.data(), static_cast<std::streamsize>(msg.size()));
                    std::cout.flush();
                }
            } catch (const std::exception &e) {
                std::cerr << e.what() << std::endl;
                break;
            }
        }
    }

    if (!stdin_buffer.empty() && client.is_connected()) {
        try {
            client.send_shell_data(stdin_buffer);
        } catch (const std::exception &) {
        }
    }

    fcntl(STDIN_FILENO, F_SETFL, old_flags);
    tcsetattr(STDIN_FILENO, TCSANOW, &old_tio);
}

static int run_tty(const std::string &ip, int port, const RSA::KeyPair &keys) {
    Client client(ip, port, keys);
    client.connect();
    client.authenticate();

    std::cout << "Connected and authenticated. Type commands (or 'quit' to exit)." << std::endl;

    std::string line;
    while (std::getline(std::cin, line)) {
        bool is_quit = (line == "quit");
        bool is_shell = (line == "shell");
        try {
            client.send_message(line);
            std::string response = client.receive_message();
            if (is_shell && response == "SHELL_OK") {
                run_shell_mode(client);
                std::cout << "Server: Shell session ended." << std::endl;
            } else {
                std::cout << "Server: " << response << std::endl;
            }
        } catch (const std::exception &e) {
            if (is_quit)
                break;
            std::cerr << e.what() << std::endl;
        }
        if (is_quit)
            break;
    }
    return 0;
}

int main(int argc, char **argv) {
    bool tty_mode = false;
    bool ip_set = false;
    std::string ip = "127.0.0.1";
    int port = 4242;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--tty") == 0) {
            tty_mode = true;
        } else if (std::strcmp(argv[i], "-h") == 0 || std::strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (!ip_set) {
            ip = argv[i];
            ip_set = true;
        } else {
            try {
                size_t idx = 0;
                port = std::stoi(argv[i], &idx);
                if (idx != std::strlen(argv[i]) || port <= 0 || port > 65535)
                    throw std::invalid_argument("invalid port");
            } catch (const std::exception &) {
                print_usage(argv[0]);
                return 1;
            }
        }
    }

    try {
        const char *home = std::getenv("HOME");
        if (!home)
            throw std::runtime_error("HOME environment variable not set");

        const std::string key_dir = std::string(home) + "/.benafk";
        RSA::KeyPair keys = RSA::generate_or_load_key_pair(key_dir);

        if (tty_mode)
            return run_tty(ip, port, keys);

        QApplication app(argc, argv);
        app.setApplicationName("BenAFK");
        app.setApplicationDisplayName("BenAFK");

        Client client(ip, port, keys);
        client.connect();
        client.authenticate();

        MainWindow window(&client, keys, key_dir);
        window.show();

        return app.exec();
    } catch (const std::exception &e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
