#include "../inc/Server.hpp"
#include "../inc/Symmetric.hpp"
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <pty.h>
#include <netinet/in.h>
#include <cerrno>
#include <cstdint>
#include <csignal>
#include <cstring>
#include <system_error>
#include <random>
#include <fstream>

static std::string u64_to_hex(uint64_t value) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(value));
    return std::string(buf);
}

static const size_t SHELL_CHUNK_SIZE = 190;

Server::Server(void) {
    _logger = Tintin_reporter("/var/log/matt_daemon", "server.log", "Server");
    _port = 4242;
    _listen_fd = -1;
    _running = true;
    _authorized_keys_enforced = false;
    for (int i = 0; i < _max_clients; i++) {
        _clients[i].fd = -1;
        _clients[i].has_public_key = false;
        _clients[i].authenticated = false;
        _clients[i].public_key = RSA::PublicKey{};
        _clients[i].challenge.clear();
        _clients[i].recv_buffer.clear();
        _clients[i].pty_master = -1;
        _clients[i].shell_pid = -1;
        _clients[i].shell_active = false;
        _clients[i].has_symmetric_key = false;
        _clients[i].symmetric_key.clear();
    }
}

Server::~Server(void) {
    _close_sockets();
    _logger.report("Server stopped");
}

Server::Server(const Server &other) {
    _logger = other._logger;
    _key_pair = other._key_pair;
    _port = other._port;
    _listen_fd = other._listen_fd;
    _running = other._running;
    _authorized_keys = other._authorized_keys;
    _authorized_keys_enforced = other._authorized_keys_enforced;
    for (int i = 0; i < _max_clients; i++)
        _clients[i] = other._clients[i];
}

Server &Server::operator=(const Server &other) {
    if (this != &other) {
        _logger = other._logger;
        _key_pair = other._key_pair;
        _port = other._port;
        _listen_fd = other._listen_fd;
        _running = other._running;
        _authorized_keys = other._authorized_keys;
        _authorized_keys_enforced = other._authorized_keys_enforced;
        for (int i = 0; i < _max_clients; i++)
            _clients[i] = other._clients[i];
    }
    return (*this);
}

void Server::start(void) {
    _running = true;
    try {
        _key_pair = RSA::generate_or_load_key_pair("/etc/matt_daemon");
        _logger.report("RSA keys ready.");
    } catch (const std::exception &e) {
        _logger.report(std::string("RSA key generation failed: ") + e.what(), ERROR);
        throw;
    }
    _load_authorized_keys();
    _setup_socket();
}

void Server::reopen_log(void) {
    _logger.reopen();
}

bool Server::is_running(void) const {
    return (_running);
}

void Server::stop(void) {
    _running = false;
    _close_sockets();
}

void Server::_setup_socket(void) {
    int opt = 1;
    struct sockaddr_in addr = {};

    _listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (_listen_fd < 0)
        _fail("Failed to create socket", errno);
    if (setsockopt(_listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        int errnum = errno;
        close(_listen_fd);
        _listen_fd = -1;
        _fail("Failed to set socket options", errnum);
    }
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(_port);
    if (bind(_listen_fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
        int errnum = errno;
        close(_listen_fd);
        _listen_fd = -1;
        if (errnum == EADDRINUSE)
            throw std::system_error(errnum, std::generic_category(), "Matt_daemon is already running");
        _fail("Failed to bind socket", errnum);
    }
    if (listen(_listen_fd, _max_clients) < 0) {
        int errnum = errno;
        close(_listen_fd);
        _listen_fd = -1;
        _fail("Failed to listen on socket", errnum);
    }
    _logger.report("Listening on port " + std::to_string(_port));
}

void Server::_accept_client(void) {
    int fd = accept(_listen_fd, NULL, NULL);

    if (fd < 0)
        return;
    for (int i = 0; i < _max_clients; i++) {
        if (_clients[i].fd == -1) {
            _clients[i].fd = fd;
            _clients[i].has_public_key = false;
            _clients[i].authenticated = false;
            _clients[i].public_key = RSA::PublicKey{};
            _clients[i].challenge.clear();
            _clients[i].recv_buffer.clear();
            _clients[i].pty_master = -1;
            _clients[i].shell_pid = -1;
            _clients[i].shell_active = false;
            _clients[i].has_symmetric_key = false;
            _clients[i].symmetric_key.clear();
            _logger.report("Client connected");
            _send_public_key(i);
            return;
        }
    }
    _logger.report("Max clients reached, connection rejected");
    close(fd);
}

void Server::_handle_client(int index) {
    char buffer[1024];
    ssize_t n = recv(_clients[index].fd, buffer, sizeof(buffer) - 1, 0);

    if (n <= 0) {
        _close_client(index);
        return;
    }
    buffer[n] = '\0';
    _clients[index].recv_buffer.append(buffer);
    size_t pos;
    while ((pos = _clients[index].recv_buffer.find('\n')) != std::string::npos) {
        std::string line = _clients[index].recv_buffer.substr(0, pos);
        _clients[index].recv_buffer.erase(0, pos + 1);
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r'))
            line.pop_back();
        if (!line.empty())
            _handle_line(index, line);
    }
}

void Server::_handle_line(int index, const std::string &line) {
    if (!_clients[index].authenticated) {
        if (line.rfind("CLIENTKEY ", 0) == 0) {
            std::string rest = line.substr(10);
            size_t sp = rest.find(' ');
            if (sp == std::string::npos) {
                _logger.report("Invalid CLIENTKEY format", ERROR);
                _close_client(index);
                return;
            }
            try {
                _clients[index].public_key.n = BigInteger::from_hex(rest.substr(0, sp));
                _clients[index].public_key.e = static_cast<uint64_t>(std::stoull(rest.substr(sp + 1), nullptr, 16));
                _clients[index].has_public_key = true;
                if (_authorized_keys_enforced && !_is_key_authorized(_clients[index].public_key)) {
                    _logger.report("Client public key not authorized", ERROR);
                    _close_client(index);
                    return;
                }
                _send_challenge(index);
            } catch (const std::exception &e) {
                _logger.report(std::string("Failed to parse client public key: ") + e.what(), ERROR);
                _close_client(index);
            }
            return;
        }
        if (line.rfind("RESPONSE ", 0) == 0 && _clients[index].has_public_key) {
            try {
                BigInteger c = BigInteger::from_hex(line.substr(9));
                std::vector<uint8_t> pt = RSA::decrypt_oaep(c, _key_pair.private_key);
                std::string response(pt.begin(), pt.end());
                if (response == _clients[index].challenge) {
                    _clients[index].authenticated = true;
                    _logger.report("Client authenticated");
                    _send_auth_ok(index);
                } else {
                    _logger.report("Client authentication failed", ERROR);
                    _close_client(index);
                }
            } catch (const std::exception &e) {
                _logger.report(std::string("Failed to verify client response: ") + e.what(), ERROR);
                _close_client(index);
            }
            return;
        }
        _logger.report("Unexpected handshake message", ERROR);
        _close_client(index);
        return;
    }

    if (!_clients[index].has_symmetric_key) {
        if (line.rfind("SYMKEY ", 0) == 0) {
            _handle_symmetric_key(index, line);
            return;
        }
        _logger.report("Expected symmetric key exchange", ERROR);
        _close_client(index);
        return;
    }

    if (_clients[index].shell_active) {
        try {
            std::string message = Symmetric::decrypt(_clients[index].symmetric_key, line);
            _logger.report("User Input: " + message);
            _handle_shell_input(index, message);
        } catch (const std::exception &e) {
            _logger.report(std::string("Failed to decrypt shell input: ") + e.what(), ERROR);
            _close_client(index);
        }
        return;
    }

    try {
        BigInteger c = BigInteger::from_hex(line);
        std::vector<uint8_t> pt = RSA::decrypt_oaep(c, _key_pair.private_key);
        std::string message(pt.begin(), pt.end());
        _logger.report("User Input: " + message);
        std::string response = _handle_command(index, message);
        _send_encrypted(index, response);
    } catch (const std::exception &e) {
        _logger.report(std::string("Failed to decrypt client message: ") + e.what(), ERROR);
        _close_client(index);
    }
}

Server::Command Server::_parse_command(const std::string &command) const {
    if (command == "quit")
        return (QUIT);
    if (command == "help" || command == "?" || command == "h")
        return (HELP);
    if (command == "shell")
        return (SHELL);
    return (UNKNOWN);
}

std::string Server::_handle_command(int index, const std::string &command) {
    switch (_parse_command(command)) {
        case QUIT:
            _quit();
            return ("OK");
        case HELP:
            return (_help());
        case SHELL:
            if (_spawn_shell(index))
                return ("SHELL_OK");
            return ("SHELL_FAIL: could not spawn shell");
        default:
            return ("OK");
    }
}

void Server::_quit(void) {
    _logger.report("Request quit");
    _running = false;
}

std::string Server::_help(void) const {
    return ("Available commands:\n"
            "  help, h, ?  - Show this help message\n"
            "  shell       - Open an interactive shell (PTY)\n"
            "  quit        - Shut down the server");
}

bool Server::_spawn_shell(int index) {
    if (_clients[index].shell_active) {
        _logger.report("Shell already active for client");
        return true;
    }

    int master;
    pid_t pid = forkpty(&master, NULL, NULL, NULL);
    if (pid < 0) {
        _logger.report(std::string("forkpty failed: ") + std::strerror(errno), ERROR);
        return false;
    }
    if (pid == 0) {
        const char *shell = getenv("SHELL");
        if (!shell)
            shell = "/bin/sh";
        execlp(shell, shell, (char *)NULL);
        _exit(127);
    }

    int flags = fcntl(master, F_GETFL, 0);
    if (flags != -1)
        fcntl(master, F_SETFL, flags | O_NONBLOCK);

    _clients[index].pty_master = master;
    _clients[index].shell_pid = pid;
    _clients[index].shell_active = true;
    _logger.report("Shell spawned for client, pid " + std::to_string(pid));
    return true;
}

void Server::_handle_shell_input(int index, const std::string &data) {
    if (!_clients[index].shell_active || _clients[index].pty_master == -1)
        return;
    const char *ptr = data.c_str();
    size_t left = data.size();
    while (left > 0) {
        ssize_t n = write(_clients[index].pty_master, ptr, left);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            _close_shell(index);
            _send_symmetric(index, "SHELL_EXIT");
            return;
        }
        ptr += n;
        left -= static_cast<size_t>(n);
    }
}

void Server::_forward_shell_output(int index) {
    if (!_clients[index].shell_active || _clients[index].pty_master == -1)
        return;

    char buffer[SHELL_CHUNK_SIZE];
    ssize_t n = read(_clients[index].pty_master, buffer, sizeof(buffer));
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            return;
        _close_shell(index);
        _send_symmetric(index, "SHELL_EXIT");
        return;
    }
    if (n == 0) {
        _close_shell(index);
        _send_symmetric(index, "SHELL_EXIT");
        return;
    }

    _send_symmetric(index, std::string(buffer, static_cast<size_t>(n)));
}

void Server::_send_public_key(int index) {
    std::string msg = "PUBKEY " + _key_pair.public_key.n.to_hex() + " " + u64_to_hex(_key_pair.public_key.e) + "\n";
    _send_raw(index, msg);
}

void Server::_send_challenge(int index) {
    std::vector<uint8_t> challenge(32);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto &b : challenge)
        b = static_cast<uint8_t>(dist(gen));
    _clients[index].challenge = std::string(challenge.begin(), challenge.end());
    try {
        BigInteger c = RSA::encrypt_oaep(challenge, _clients[index].public_key);
        _send_raw(index, "CHALLENGE " + c.to_hex() + "\n");
    } catch (const std::exception &e) {
        _logger.report(std::string("Failed to send challenge: ") + e.what(), ERROR);
        _close_client(index);
    }
}

void Server::_send_auth_ok(int index) {
    try {
        std::vector<uint8_t> data = {'A', 'U', 'T', 'H', 'O', 'K'};
        BigInteger c = RSA::encrypt_oaep(data, _clients[index].public_key);
        _send_raw(index, "AUTHOK " + c.to_hex() + "\n");
    } catch (const std::exception &e) {
        _logger.report(std::string("Failed to send auth ok: ") + e.what(), ERROR);
        _close_client(index);
    }
}

void Server::_handle_symmetric_key(int index, const std::string &line) {
    try {
        std::string hex = line.substr(7);
        BigInteger c = BigInteger::from_hex(hex);
        std::vector<uint8_t> pt = RSA::decrypt_oaep(c, _key_pair.private_key);
        if (pt.size() != Symmetric::KEY_SIZE)
            throw std::invalid_argument("invalid symmetric key size");
        _clients[index].symmetric_key = pt;
        _clients[index].has_symmetric_key = true;
        _logger.report("Symmetric key established");
        _send_symmetric_ready(index);
    } catch (const std::exception &e) {
        _logger.report(std::string("Failed to establish symmetric key: ") + e.what(), ERROR);
        _close_client(index);
    }
}

void Server::_send_symmetric_ready(int index) {
    _send_raw(index, "SYMREADY\n");
}

void Server::_send_encrypted(int index, const std::string &message) {
    try {
        std::vector<uint8_t> data(message.begin(), message.end());
        BigInteger c = RSA::encrypt_oaep(data, _clients[index].public_key);
        _send_raw(index, c.to_hex() + "\n");
    } catch (const std::exception &e) {
        _logger.report(std::string("Failed to send encrypted message: ") + e.what(), ERROR);
        _close_client(index);
    }
}

void Server::_send_symmetric(int index, const std::string &message) {
    try {
        std::string encoded = Symmetric::encrypt(_clients[index].symmetric_key, message);
        _send_raw(index, encoded + "\n");
    } catch (const std::exception &e) {
        _logger.report(std::string("Failed to send symmetric message: ") + e.what(), ERROR);
        _close_client(index);
    }
}

void Server::_send_raw(int index, const std::string &message) {
    const char *data = message.c_str();
    size_t left = message.size();
    int fd = _clients[index].fd;
    while (left > 0 && fd != -1) {
        ssize_t n = send(fd, data, left, 0);
        if (n < 0) {
            _close_client(index);
            return;
        }
        data += n;
        left -= static_cast<size_t>(n);
    }
}

void Server::_close_client(int index) {
    _close_shell(index);
    bool was_open = _clients[index].fd != -1;
    if (was_open) {
        close(_clients[index].fd);
        _clients[index].fd = -1;
    }
    _clients[index].has_public_key = false;
    _clients[index].authenticated = false;
    _clients[index].public_key = RSA::PublicKey{};
    _clients[index].challenge.clear();
    _clients[index].recv_buffer.clear();
    _clients[index].has_symmetric_key = false;
    _clients[index].symmetric_key.clear();
    if (was_open)
        _logger.report("Client disconnected");
}

void Server::_close_shell(int index) {
    if (_clients[index].shell_active || _clients[index].pty_master != -1 || _clients[index].shell_pid != -1) {
        _logger.report("Closing shell session");
        _clients[index].shell_active = false;
    }
    if (_clients[index].pty_master != -1) {
        close(_clients[index].pty_master);
        _clients[index].pty_master = -1;
    }
    if (_clients[index].shell_pid != -1) {
        int status;
        pid_t pid = _clients[index].shell_pid;
        _clients[index].shell_pid = -1;
        kill(pid, SIGTERM);
        waitpid(pid, &status, WNOHANG);
    }
}

void Server::_close_sockets(void) {
    if (_listen_fd != -1) {
        close(_listen_fd);
        _listen_fd = -1;
    }
    for (int i = 0; i < _max_clients; i++)
        _close_client(i);
}

void Server::_load_authorized_keys(void) {
    const std::string path = "/etc/matt_daemon/authorized_keys";

    if (RSA::load_authorized_keys(path, _authorized_keys)) {
        _authorized_keys_enforced = true;
        _logger.report("Loaded " + std::to_string(_authorized_keys.size()) + " authorized key(s)");
        return;
    }

    std::ofstream file(path);
    if (file.is_open()) {
        file << "# Authorized client public keys for matt_daemon\n"
             << "# Format: <n_hex> <e_hex> [comment]\n"
             << "# Add one key per line.\n";
        file.close();
        chmod(path.c_str(), 0644);
    }
    _authorized_keys_enforced = true;
    _logger.report("Created empty authorized_keys file; no client keys are authorized yet");
}

bool Server::_is_key_authorized(const RSA::PublicKey &key) const {
    for (const auto &authorized : _authorized_keys) {
        if (authorized.n == key.n && authorized.e == key.e)
            return true;
    }
    return false;
}

void Server::_fail(const std::string &message, int errnum) {
    std::system_error err(errnum, std::generic_category());

    _logger.report(message, ERROR);
    throw err;
}

bool Server::poll(void) {
    fd_set readfds;
    int max_fd = _listen_fd;

    if (_listen_fd < 0 || !_running)
        return (false);
    FD_ZERO(&readfds);
    FD_SET(_listen_fd, &readfds);
    for (int i = 0; i < _max_clients; i++) {
        if (_clients[i].fd != -1) {
            FD_SET(_clients[i].fd, &readfds);
            if (_clients[i].fd > max_fd)
                max_fd = _clients[i].fd;
        }
        if (_clients[i].shell_active && _clients[i].pty_master != -1) {
            FD_SET(_clients[i].pty_master, &readfds);
            if (_clients[i].pty_master > max_fd)
                max_fd = _clients[i].pty_master;
        }
    }
    int activity = select(max_fd + 1, &readfds, NULL, NULL, NULL);
    if (activity < 0) {
        if (errno == EINTR)
            return (true);
        _logger.report("select() failed");
        _running = false;
        return (false);
    }
    if (FD_ISSET(_listen_fd, &readfds))
        _accept_client();
    for (int i = 0; i < _max_clients; i++) {
        if (_clients[i].fd != -1 && FD_ISSET(_clients[i].fd, &readfds))
            _handle_client(i);
        if (_clients[i].shell_active && _clients[i].pty_master != -1 && FD_ISSET(_clients[i].pty_master, &readfds))
            _forward_shell_output(i);
    }
    return (_running);
}
