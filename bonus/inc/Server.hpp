#pragma once

#include "Tintin_reporter.hpp"
#include "RSA.hpp"
#include <sys/types.h>
#include <string>
#include <vector>

class Server {
    public:
        Server(void);
        Server(const Server &other);
        Server &operator=(const Server &other);
        ~Server(void);
        void start(void);
        bool poll(void);
        void stop(void);
        void reopen_log(void);
        bool is_running(void) const;
    private:
        struct ClientState {
            int fd;
            bool has_public_key;
            bool authenticated;
            RSA::PublicKey public_key;
            std::string challenge;
            std::string recv_buffer;
            int pty_master;
            pid_t shell_pid;
            bool shell_active;
            bool has_symmetric_key;
            std::vector<uint8_t> symmetric_key;
        };

        void _setup_socket(void);
        void _accept_client(void);
        void _handle_client(int index);
        void _handle_line(int index, const std::string &line);
        std::string _handle_command(int index, const std::string &command);
        bool _spawn_shell(int index);
        void _close_shell(int index);
        void _handle_shell_input(int index, const std::string &data);
        void _forward_shell_output(int index);
        void _send_public_key(int index);
        void _send_challenge(int index);
        void _send_auth_ok(int index);
        void _send_encrypted(int index, const std::string &message);
        void _send_symmetric_ready(int index);
        void _send_symmetric(int index, const std::string &message);
        void _handle_symmetric_key(int index, const std::string &line);
        void _send_raw(int index, const std::string &message);
        void _close_client(int index);
        void _quit(void);
        std::string _help(void) const;
        void _close_sockets(void);
        void _load_authorized_keys(void);
        bool _is_key_authorized(const RSA::PublicKey &key) const;
        [[noreturn]] void _fail(const std::string &message, int errnum);

        enum Command {
            QUIT,
            HELP,
            SHELL,
            UNKNOWN
        };
        Command _parse_command(const std::string &command) const;

        Tintin_reporter     _logger;
        RSA::KeyPair        _key_pair;
        int                 _port;
        int                 _listen_fd;
        static const int    _max_clients = 3;
        ClientState         _clients[_max_clients];
        bool                _running;
        std::vector<RSA::PublicKey> _authorized_keys;
        bool                _authorized_keys_enforced;
};
