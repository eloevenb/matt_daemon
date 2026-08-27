#pragma once

#include "Tintin_reporter.hpp"
#include "Server.hpp"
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
        [[noreturn]] void _fail(const std::string &message, int errnum);

        Tintin_reporter     _logger;
        Server              _server;
        std::string         _lock_file_path;
        int                 _lock_file_fd;
        static volatile std::sig_atomic_t _running;
        static volatile std::sig_atomic_t _received_signal;
};
