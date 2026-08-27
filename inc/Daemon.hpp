#pragma once

#include "Tintin_reporter.hpp"
#include <csignal>
#include <string>

class Daemon {
    public:
        Daemon(void);
        Daemon(const Daemon &other);
        Daemon &operator=(const Daemon &other);
        ~Daemon(void);
        void run(void);
    private:
        void _setup_signal_handlers(void);
        static void _signal_handler(int signum);
        void _daemonize(void);
        void _setup_socket(void);
        void _accept_client(void);
        void _handle_client(int index);
        void _handle_command(const std::string &command);
        void _quit(void);
        void _close_sockets(void);
        [[noreturn]] void _fail(const std::string &message, int errnum);

        enum Command {
            QUIT,
            UNKNOWN
        };
        Command _parse_command(const std::string &command) const;

        Tintin_reporter     _logger;
        std::string         _lock_file_path;
        int                 _lock_file_fd;
        int                 _port;
        int                 _listen_fd;
        static const int    _max_clients = 3;
        int                 _client_fds[_max_clients];
        static volatile std::sig_atomic_t _running;
        static volatile std::sig_atomic_t _received_signal;
};
