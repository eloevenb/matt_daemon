#include "Daemon.hpp"
#include "SecureSession.hpp"
#include "KeyStore.hpp"
#include <fcntl.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <signal.h>
#include <cerrno>
#include <cstdlib>
#include <system_error>
#include <vector>

volatile std::sig_atomic_t Daemon::_running = 1;
volatile std::sig_atomic_t Daemon::_received_signal = 0;

Daemon::Daemon(void) : _lock_file_fd(-1), _port(4242), _listen_fd(-1) {
    for (int i = 0; i < _max_clients; i++)
        _client_fds[i] = -1;

    const char *log_dir_env = getenv("MATT_LOG_DIR");
    _log_dir = log_dir_env ? log_dir_env : "/var/log/matt_daemon";
    const char *lock_dir_env = getenv("MATT_LOCK_DIR");
    _lock_dir = lock_dir_env ? lock_dir_env : "/var/lock";
    const char *keys_dir_env = getenv("MATT_KEYS_DIR");
    _keys_dir = keys_dir_env ? keys_dir_env : "/etc/matt_daemon/keys";
    const char *port_env = getenv("MATT_PORT");
    _port = port_env ? std::atoi(port_env) : 4242;

    _logger = Tintin_reporter(_log_dir, "Matt_daemon.log", "Matt_daemon");
    _raw_logger = Tintin_reporter(_log_dir, "Matt_daemon_raw.log", "Matt_daemon_raw");
    _lock_file_path = _lock_dir + "/matt_daemon.lock";
    _lock_file_fd = open(_lock_file_path.c_str(), O_CREAT | O_RDWR, 0644);
    if (_lock_file_fd == -1)
        _fail("Failed to create lock file", errno);
    if (flock(_lock_file_fd, LOCK_EX | LOCK_NB) == -1) {
        int errnum = errno;
        close(_lock_file_fd);
        _lock_file_fd = -1;
        throw std::system_error(errnum, std::generic_category(), "Matt_daemon is already running");
    }
    _setup_signal_handlers();
}

Daemon::~Daemon(void) {
    _close_sockets();
    if (_lock_file_fd != -1) {
        flock(_lock_file_fd, LOCK_UN);
        close(_lock_file_fd);
        unlink(_lock_file_path.c_str());
        _lock_file_fd = -1;
    }
    _logger.report("Daemon stopped");
}

Daemon::Daemon(const Daemon &other) {
    _logger = other._logger;
    _raw_logger = other._raw_logger;
    _log_dir = other._log_dir;
    _lock_dir = other._lock_dir;
    _keys_dir = other._keys_dir;
    _lock_file_path = other._lock_file_path;
    _lock_file_fd = other._lock_file_fd;
    _port = other._port;
    _listen_fd = other._listen_fd;
    _host_key = other._host_key;
    _authorized_clients = other._authorized_clients;
    for (int i = 0; i < _max_clients; i++) {
        _client_fds[i] = other._client_fds[i];
        _sessions[i].reset();
    }
}

Daemon &Daemon::operator=(const Daemon &other) {
    if (this != &other) {
        _logger = other._logger;
        _raw_logger = other._raw_logger;
        _log_dir = other._log_dir;
        _lock_dir = other._lock_dir;
        _keys_dir = other._keys_dir;
        _lock_file_path = other._lock_file_path;
        _lock_file_fd = other._lock_file_fd;
        _port = other._port;
        _listen_fd = other._listen_fd;
        _host_key = other._host_key;
        _authorized_clients = other._authorized_clients;
        for (int i = 0; i < _max_clients; i++) {
            _client_fds[i] = other._client_fds[i];
            _sessions[i].reset();
        }
    }
    return (*this);
}

void Daemon::_signal_handler(int signum) {
    _received_signal = signum;
    _running = 0;
}

void Daemon::_setup_signal_handlers(void) {
    struct sigaction sa;

    sa.sa_handler = Daemon::_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
}

void Daemon::_daemonize(void) {
    int pid_pipe[2];
    pid_t pid;

    if (pipe(pid_pipe) < 0)
        _fail("Failed to create pipe", errno);
    pid = fork();
    if (pid < 0)
        _fail("Failed to fork", errno);
    if (pid > 0) {
        pid_t daemon_pid = 0;

        close(pid_pipe[1]);
        read(pid_pipe[0], &daemon_pid, sizeof(daemon_pid));
        close(pid_pipe[0]);
        _exit(0);
    }
    close(pid_pipe[0]);
    if (setsid() < 0) {
        close(pid_pipe[1]);
        _logger.report("Failed to create a new session");
        _exit(1);
    }
    pid = fork();
    if (pid < 0) {
        close(pid_pipe[1]);
        _exit(1);
    }
    if (pid > 0) {
        close(pid_pipe[1]);
        _exit(0);
    }
    pid = getpid();
    if (write(pid_pipe[1], &pid, sizeof(pid)) < 0) {
        close(pid_pipe[1]);
        _exit(1);
    }
    close(pid_pipe[1]);
    umask(0);
    if (chdir("/") < 0)
        _exit(1);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull < 0)
        _exit(1);
    dup2(devnull, STDIN_FILENO);
    dup2(devnull, STDOUT_FILENO);
    dup2(devnull, STDERR_FILENO);
    if (devnull > STDERR_FILENO)
        close(devnull);
}

void Daemon::_load_keys(void) {
    _host_key = crypto::KeyStore::load_or_generate_host_key(_keys_dir);
    _authorized_clients = crypto::KeyStore::load_authorized_client_keys(_keys_dir);
    _logger.report("Loaded host key and " + std::to_string(_authorized_clients.size()) + " authorized client keys");
}

void Daemon::_setup_socket(void) {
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

void Daemon::_accept_client(void) {
    int fd = accept(_listen_fd, NULL, NULL);

    if (fd < 0)
        return;
    for (int i = 0; i < _max_clients; i++) {
        if (_client_fds[i] == -1) {
            try {
                _sessions[i] = std::make_unique<crypto::SecureSession>(_host_key, _authorized_clients);
                _sessions[i]->set_raw_log([this](const std::string &label, const std::vector<uint8_t> &data, bool encrypted) {
                    if (encrypted)
                        _raw_logger.report_hex(label, data);
                    else
                        _raw_logger.report_raw(label, data);
                });
                if (!_sessions[i]->server_handshake(fd)) {
                    _logger.report("Secure handshake failed", WARNING);
                    _sessions[i].reset();
                    close(fd);
                    return;
                }
                _client_fds[i] = fd;
                _logger.report("Client connected and authenticated");
                _send_response(i, "Welcome to Matt_daemon.");
                return;
            } catch (const std::exception &e) {
                _logger.report(std::string("Handshake error: ") + e.what(), ERROR);
                _sessions[i].reset();
                close(fd);
                return;
            }
        }
    }
    _logger.report("Max clients reached, connection rejected");
    close(fd);
}

void Daemon::_handle_client(int index) {
    if (_sessions[index] != nullptr && _sessions[index]->is_established()) {
        crypto::SecureSession::MessageType type;
        std::vector<uint8_t> payload;
        if (!_sessions[index]->receive_message(_client_fds[index], type, payload)) {
            close(_client_fds[index]);
            _client_fds[index] = -1;
            _sessions[index].reset();
            _logger.report("Client disconnected");
            return;
        }
        if (type == crypto::SecureSession::MSG_QUIT) {
            _logger.report("Client requested quit");
            _quit();
            return;
        }
        std::string message(payload.begin(), payload.end());
        while (!message.empty() && (message.back() == '\n' || message.back() == '\r'))
            message.pop_back();
        if (!message.empty()) {
            try {
                std::string response = _handle_command(message);
                _send_response(index, response);
            } catch (const std::exception &) {
                _logger.report("Failed to log client message", ERROR);
                _send_response(index, "Error: failed to process command");
                throw;
            }
        }
        return;
    }

    char buffer[1024];
    ssize_t n = recv(_client_fds[index], buffer, sizeof(buffer) - 1, 0);

    if (n <= 0) {
        close(_client_fds[index]);
        _client_fds[index] = -1;
        _logger.report("Client disconnected");
        return;
    }
    buffer[n] = '\0';
    std::vector<uint8_t> raw(reinterpret_cast<uint8_t *>(buffer), reinterpret_cast<uint8_t *>(buffer) + n);
    _raw_logger.report_raw("recv unauthenticated", raw);
    std::string message(buffer);
    while (!message.empty() && (message.back() == '\n' || message.back() == '\r'))
        message.pop_back();
    if (!message.empty()) {
        try {
            std::string response = _handle_command(message);
            _send_response(index, response);
        } catch (const std::exception &) {
            _logger.report("Failed to log client message", ERROR);
            _send_response(index, "Error: failed to process command");
            throw;
        }
    }
}

Daemon::Command Daemon::_parse_command(const std::string &command) const {
    if (command == "quit")
        return (QUIT);
    return (UNKNOWN);
}

std::string Daemon::_handle_command(const std::string &command) {
    switch (_parse_command(command)) {
        case QUIT:
            _quit();
            return ("Daemon is shutting down.");
        default:
            _logger.report("User Input: " + command);
            return ("ACK: " + command);
    }
}

void Daemon::_send_response(int index, const std::string &response) {
    if (index < 0 || index >= _max_clients || _client_fds[index] == -1)
        return;
    std::string message = response;
    if (message.empty() || message.back() != '\n')
        message += '\n';
    if (_sessions[index] != nullptr && _sessions[index]->is_established()) {
        std::vector<uint8_t> payload(message.begin(), message.end());
        if (!_sessions[index]->send_message(_client_fds[index], crypto::SecureSession::MSG_DATA, payload)) {
            _logger.report("Failed to send encrypted response to client", WARNING);
        }
        return;
    }
    size_t total = 0;
    while (total < message.size()) {
        ssize_t sent = ::send(_client_fds[index], message.c_str() + total, message.size() - total, 0);
        if (sent == -1) {
            _logger.report("Failed to send response to client", WARNING);
            return;
        }
        total += static_cast<size_t>(sent);
    }
}

void Daemon::_quit(void) {
    _logger.report("Request quit");
    _running = 0;
}

void Daemon::_close_sockets(void) {
    if (_listen_fd != -1) {
        close(_listen_fd);
        _listen_fd = -1;
    }
    for (int i = 0; i < _max_clients; i++) {
        if (_client_fds[i] != -1) {
            close(_client_fds[i]);
            _client_fds[i] = -1;
        }
        _sessions[i].reset();
    }
}

void Daemon::_fail(const std::string &message, int errnum) {
    std::system_error err(errnum, std::generic_category());

    _logger.report(message, ERROR);
    throw err;
}

void Daemon::run(void) {
    std::string signal_name;

    _running = 1;
    _logger.report("Started.");
    _logger.report("Creating server.");
    _load_keys();
    _setup_socket();
    _logger.report("Server created.");
    const char *foreground_env = getenv("MATT_FOREGROUND");
    if (foreground_env != nullptr && std::string(foreground_env) == "1") {
        _logger.report("Running in foreground mode.");
    } else {
        _logger.report("Entering daemon mode.");
        _daemonize();
    }
    _logger.reopen();
    _raw_logger.reopen();
    _logger.report("started. PID: " + std::to_string(getpid()));
    while (_running) {
        fd_set readfds;
        int max_fd = _listen_fd;

        FD_ZERO(&readfds);
        FD_SET(_listen_fd, &readfds);
        for (int i = 0; i < _max_clients; i++) {
            if (_client_fds[i] != -1) {
                FD_SET(_client_fds[i], &readfds);
                if (_client_fds[i] > max_fd)
                    max_fd = _client_fds[i];
            }
        }
        int activity = select(max_fd + 1, &readfds, NULL, NULL, NULL);
        if (activity < 0) {
            if (errno == EINTR)
                continue;
            _logger.report("select() failed");
            break;
        }
        if (FD_ISSET(_listen_fd, &readfds))
            _accept_client();
        for (int i = 0; i < _max_clients; i++) {
            if (_client_fds[i] != -1 && FD_ISSET(_client_fds[i], &readfds))
                _handle_client(i);
        }
    }
    switch (_received_signal) {
        case SIGINT:
            signal_name = "SIGINT";
            break;
        case SIGTERM:
            signal_name = "SIGTERM";
            break;
        case SIGQUIT:
            signal_name = "SIGQUIT";
            break;
        default:
            if (_received_signal == 0)
                return;
            signal_name = std::to_string(_received_signal);
            break;
    }
    _logger.report("Signal handler.");
    _logger.report("Received " + signal_name + ", shutting down.");
}
