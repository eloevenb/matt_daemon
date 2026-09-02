#include "Client.hpp"
#include "Client_console.hpp"
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sys/select.h>

static volatile std::sig_atomic_t g_winch = 0;

static void on_winch(int signum) {
    (void)signum;
    g_winch = 1;
}

static void send_console_size(Client &client, Client_console &console) {
    unsigned short rows = 24;
    unsigned short cols = 80;

    console.window_size(rows, cols);
    client.send_winsize(rows, cols);
}
/**
 * @brief Handles activity on the input_fd and socket_fd
 * 
 * @param console The console object
 * @param client The client object
 * @return int 0 to continue, -1 to exit on error
 */
int handle_activity(Client_console &console, Client &client) {
    int input_fd = console.get_input_fd();
    int socket_fd = client.get_socket_fd();
    struct timeval tv;
    struct timeval *tvp = NULL;
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(input_fd, &readfds);
    FD_SET(socket_fd, &readfds);

    // set timeout to 0 if there is pending input
    if (console.has_pending()) {
        tv.tv_sec = 0;
        tv.tv_usec = 0;
        tvp = &tv;
    }

    int max_fd = (input_fd > socket_fd) ? input_fd : socket_fd;
    int activity = select(max_fd + 1, &readfds, NULL, NULL, tvp);

    // select() failed
    if (activity < 0) {
        if (errno == EINTR)
            return (0);
        console.display(std::string("select() failed: ") + std::strerror(errno), false);
        return (-1);
    }

    // select() returned activity > 0 and the input_fd is ready to read
    if (console.has_pending() || (activity > 0 && FD_ISSET(input_fd, &readfds))) {
        std::string line;
        int status = console.read_input(line);
        if (status < 0)
            return (-1);
        if (status > 0) {
            std::string status_msg;
            int handled = 0;
            if (console.mode() == Client_console::LINE)
                handled = client.handle_line(line, status_msg);
            if (handled < 0) {
                console.display(status_msg.empty()
                                    ? std::string("Failed to send: ") + std::strerror(errno)
                                    : status_msg,
                                false);
                return (-1);
            }
            if (handled > 0) {
                if (!status_msg.empty())
                    console.display(status_msg);
                return (0);
            }
            if (console.mode() == Client_console::LINE)
                line += '\n';
            if (client.send(line) < 0) {
                console.display(std::string("Failed to send: ") + std::strerror(errno), false);
                return (-1);
            }
        }
    }

    // select() returned activity > 0 and the socket_fd is ready to read
    if (activity > 0 && FD_ISSET(socket_fd, &readfds)) {
        std::string message;
        ssize_t n = client.receive(message);
        if (n <= 0) {
            console.display("Server disconnected", false);
            return (-1);
        }
        if (client.in_shell()) {
            if (console.mode() != Client_console::RAW) {
                console.set_mode(Client_console::RAW);
                send_console_size(client, console);
            }
        } else if (console.mode() != Client_console::LINE)
            console.set_mode(Client_console::LINE);
        if (!message.empty())
            console.display(message);
    }
    if (g_winch) {
        g_winch = 0;
        if (client.in_shell())
            send_console_size(client, console);
    }
    return (0);
}

int main(int argc, char **argv) {
    Client client;
    Client_console console;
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

    console.set_prompt(host, port);
    console.set_completer([&client](const std::string &line, size_t cursor) {
        return client.completions(line, cursor);
    });
    std::signal(SIGWINCH, on_winch);
    console.start();

    while (client.is_connected()) {
        if (handle_activity(console, client) < 0)
            return (1);
    }
    return (0);
}
