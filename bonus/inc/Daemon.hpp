#pragma once

#include "Tintin_reporter.hpp"
#include "SecureSession.hpp"
#include <csignal>
#include <memory>
#include <string>
#include <vector>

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
        void _load_keys(void);
        void _setup_socket(void);
        void _accept_client(void);
        void _handle_client(int index);
        std::string _handle_command(const std::string &command);
        void _send_response(int index, const std::string &response);
        void _quit(void);
        void _close_sockets(void);
        [[noreturn]] void _fail(const std::string &message, int errnum);

        enum Command {
            QUIT,
            UNKNOWN
        };
        Command _parse_command(const std::string &command) const;

        Tintin_reporter     _logger;
        Tintin_reporter     _raw_logger;
        std::string         _log_dir;
        std::string         _lock_dir;
        std::string         _keys_dir;
        std::string         _lock_file_path;
        int                 _lock_file_fd = -1;
        int                 _port = 4242;
        int                 _listen_fd = -1;
        static const int    _max_clients = 3;
        int                 _client_fds[_max_clients] = { -1, -1, -1 };
        std::unique_ptr<crypto::SecureSession> _sessions[_max_clients];
        crypto::RSAKey      _host_key;
        std::vector<crypto::RSAKey> _authorized_clients;
        static volatile std::sig_atomic_t _running;
        static volatile std::sig_atomic_t _received_signal;
};
