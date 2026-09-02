#include "Client.hpp"
#include "Command_handler.hpp"
#include "File_io.hpp"
#include "File_message.hpp"
#include "KeyStore.hpp"
#include "Pty_message.hpp"
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <cstring>
#include <cstdlib>
#include <iostream>
#include <pwd.h>

Client::Client(void) : _socket_fd(-1), _port(4242), _server_address("127.0.0.1"),
    _incoming("get"), _in_shell(false) {
}

Client::Client(const Client &other) : _socket_fd(other._socket_fd), _port(other._port),
    _server_address(other._server_address), _session(nullptr), _incoming("get"),
    _in_shell(false) {
}

Client &Client::operator=(const Client &other) {
    if (this != &other) {
        _socket_fd = other._socket_fd;
        _port = other._port;
        _server_address = other._server_address;
        _session.reset();
        _incoming = File_sink("get");
        _in_shell = false;
    }
    return (*this);
}

Client::~Client(void) {
    if (_socket_fd != -1) {
        close(_socket_fd);
    }
}

int Client::resolve_server_address(const std::string &server_address, struct sockaddr_storage *server_address_storage) {
    struct addrinfo hints;
    struct addrinfo *res = nullptr;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_ADDRCONFIG;

    int status = getaddrinfo(server_address.c_str(), NULL, &hints, &res);
    if (status != 0) {
        freeaddrinfo(res);
        return (status);
    }

    for (addrinfo *p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family == AF_INET || p->ai_family == AF_INET6) {
            memcpy(server_address_storage, p->ai_addr, p->ai_addrlen);
            break;
        }
    }
    if (server_address_storage->ss_family == 0) {
        freeaddrinfo(res);
        return (-1);
    }
    freeaddrinfo(res);
    return (0);
}

int Client::connect(const std::string &server_address, int port)
{
    struct addrinfo hints;
    struct addrinfo *res = nullptr;
    struct addrinfo *p = nullptr;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    std::string port_str = std::to_string(port);
    int status = getaddrinfo(server_address.c_str(), port_str.c_str(), &hints, &res);
    if (status != 0) {
        return (status);
    }

    struct sockaddr_storage connected_addr;
    socklen_t connected_addrlen = 0;
    for (p = res; p != nullptr; p = p->ai_next) {
        this->_socket_fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (this->_socket_fd == -1) {
            continue;
        }
        status = ::connect(this->_socket_fd, p->ai_addr, p->ai_addrlen);
        if (status == 0) {
            memcpy(&connected_addr, p->ai_addr, p->ai_addrlen);
            connected_addrlen = p->ai_addrlen;
            break;
        }
        close(this->_socket_fd);
        this->_socket_fd = -1;
    }

    freeaddrinfo(res);
    if (this->_socket_fd == -1) {
        return (-1);
    }

    std::string home;
    const char *home_env = getenv("HOME");
    if (home_env != nullptr) {
        home = home_env;
    } else {
        struct passwd *pw = getpwuid(getuid());
        if (pw != nullptr && pw->pw_dir != nullptr) {
            home = pw->pw_dir;
        }
    }
    if (home.empty()) {
        close(this->_socket_fd);
        this->_socket_fd = -1;
        return (-1);
    }

    try {
        crypto::RSAKey user_key = crypto::KeyStore::load_or_generate_user_key(home + "/.matt_daemon/keys");
        this->_session = std::make_unique<crypto::SecureSession>(user_key);
        if (!this->_session->client_handshake(this->_socket_fd)) {
            std::cerr << "Client: secure handshake failed" << std::endl;
            this->_session.reset();
            close(this->_socket_fd);
            this->_socket_fd = -1;
            return (-1);
        }
    } catch (const std::exception &e) {
        std::cerr << "Client: handshake error: " << e.what() << std::endl;
        this->_session.reset();
        close(this->_socket_fd);
        this->_socket_fd = -1;
        return (-1);
    }

    this->_port = port;
    this->_server_address = server_address;
    memcpy(&this->_server_address_storage, &connected_addr, connected_addrlen);
    return (0);
}

int Client::handle_line(const std::string &line, std::string &status) {
    std::string name;
    std::vector<std::string> args;

    status.clear();
    Command_handler::tokenize(line, name, args);
    if (name != "upload")
        return (0);
    return (_upload(args, status));
}

int Client::_upload(const std::vector<std::string> &args, std::string &status) {
    if (args.size() != 2) {
        status = "Usage: upload <client-path> <host-path>";
        return (1);
    }
    if (_socket_fd == -1 || _session == nullptr || !_session->is_established()) {
        status = "upload: secure session required";
        return (-1);
    }

    std::vector<uint8_t> data;
    if (!read_local_file(args[0], data, status, "upload"))
        return (1);
    if (!send_file_chunks(*_session, _socket_fd, args[1], file_basename(args[0]), data)) {
        status = "upload: failed to send file";
        return (-1);
    }
    return (1);
}

std::vector<std::string> Client::completions(const std::string &line, size_t cursor) {
    size_t index = 0;
    Command_handler::Token token = Command_handler::token_at(line, cursor, index);
    std::vector<Command_handler::Token> toks = Command_handler::tokens(line);

    if (index == 0) {
        std::vector<std::string> matches;
        for (const std::string &name : Command_handler::command_names()) {
            if (name.compare(0, token.value.size(), token.value) == 0)
                matches.push_back(name);
        }
        return (matches);
    }

    std::string cmd = toks.empty() ? "" : toks[0].value;
    bool remote = false;
    if (cmd == "get")
        remote = (index == 1);
    else if (cmd == "upload")
        remote = (index == 2);
    else
        return (std::vector<std::string>());
    if (index > 2)
        return (std::vector<std::string>());
    if (remote)
        return (_complete_remote(token.value));
    return (list_path_matches(token.value));
}

std::vector<std::string> Client::_complete_remote(const std::string &prefix) {
    std::vector<std::string> matches;

    if (_socket_fd == -1 || _session == nullptr || !_session->is_established())
        return (matches);
    std::vector<uint8_t> payload(prefix.begin(), prefix.end());
    if (!_session->send_message(_socket_fd, crypto::SecureSession::MSG_COMPLETE, payload))
        return (matches);
    crypto::SecureSession::MessageType type;
    std::vector<uint8_t> reply;
    if (!_session->receive_message(_socket_fd, type, reply))
        return (matches);
    if (type == crypto::SecureSession::MSG_FILE) {
        std::string ignored;
        _receive_file(reply, ignored);
        return (matches);
    }
    if (type != crypto::SecureSession::MSG_COMPLETE)
        return (matches);
    decode_complete_list(reply, matches);
    return (matches);
}

ssize_t Client::send(const std::string &message) {
    if (this->_socket_fd == -1) {
        return (-1);
    }
    if (this->_session != nullptr && this->_session->is_established()) {
        if (this->_in_shell) {
            Pty_message msg;
            msg.kind = Pty_message::DATA;
            msg.data.assign(message.begin(), message.end());
            if (!this->_session->send_message(this->_socket_fd, crypto::SecureSession::MSG_PTY,
                                              msg.encode()))
                return (-1);
            return (static_cast<ssize_t>(message.size()));
        }
        std::vector<uint8_t> payload(message.begin(), message.end());
        if (!this->_session->send_message(this->_socket_fd, crypto::SecureSession::MSG_DATA, payload)) {
            return (-1);
        }
        return (static_cast<ssize_t>(message.size()));
    }
    size_t total_sent = 0;
    while (total_sent < message.size()) {
        ssize_t sent = ::send(this->_socket_fd, message.c_str() + total_sent, message.size() - total_sent, 0);
        if (sent == -1) {
            return (-1);
        }
        if (sent == 0) {
            return (static_cast<ssize_t>(total_sent));
        }
        total_sent += sent;
    }
    return (static_cast<ssize_t>(total_sent));
}

ssize_t Client::receive(std::string &buffer, size_t max_len) {
    (void)max_len;
    if (this->_socket_fd == -1) {
        return (-1);
    }
    if (this->_session != nullptr && this->_session->is_established()) {
        crypto::SecureSession::MessageType type;
        std::vector<uint8_t> payload;
        if (!this->_session->receive_message(this->_socket_fd, type, payload)) {
            return (-1);
        }
        if (type == crypto::SecureSession::MSG_QUIT) {
            return (0);
        }
        if (type == crypto::SecureSession::MSG_FILE) {
            return (_receive_file(payload, buffer));
        }
        if (type == crypto::SecureSession::MSG_COMPLETE) {
            buffer.clear();
            return (1);
        }
        if (type == crypto::SecureSession::MSG_PTY) {
            return (_receive_pty(payload, buffer));
        }
        buffer.assign(payload.begin(), payload.end());
        return (static_cast<ssize_t>(buffer.size()));
    }
    if (max_len == 0) {
        buffer.clear();
        return (0);
    }
    buffer.resize(max_len);
    ssize_t n = ::recv(this->_socket_fd, &buffer[0], max_len, 0);
    if (n <= 0) {
        buffer.clear();
        return (n);
    }
    buffer.resize(static_cast<size_t>(n));
    return (n);
}

bool Client::send_winsize(unsigned short rows, unsigned short cols) {
    if (_socket_fd == -1 || _session == nullptr || !_session->is_established())
        return (false);
    Pty_message msg;
    msg.kind = Pty_message::WINCH;
    msg.rows = rows;
    msg.cols = cols;
    return (_session->send_message(_socket_fd, crypto::SecureSession::MSG_PTY, msg.encode()));
}

bool Client::in_shell(void) const {
    return (_in_shell);
}

bool Client::is_connected(void) const {
    return (this->_socket_fd != -1);
}

int Client::get_socket_fd(void) const {
    return (this->_socket_fd);
}

ssize_t Client::_receive_file(const std::vector<uint8_t> &payload, std::string &buffer) {
    File_message msg;

    if (!File_message::decode(payload, msg)) {
        buffer = "get: invalid file message";
        return (static_cast<ssize_t>(buffer.size()));
    }
    if (!_incoming.consume(msg, buffer))
        return (static_cast<ssize_t>(buffer.size()));
    if (buffer.empty())
        return (1);
    return (static_cast<ssize_t>(buffer.size()));
}

ssize_t Client::_receive_pty(const std::vector<uint8_t> &payload, std::string &buffer) {
    Pty_message msg;

    if (!Pty_message::decode(payload, msg)) {
        buffer = "shell: invalid pty message";
        return (static_cast<ssize_t>(buffer.size()));
    }
    if (msg.kind == Pty_message::START) {
        _in_shell = true;
        buffer.clear();
        return (1);
    }
    if (msg.kind == Pty_message::END) {
        _in_shell = false;
        buffer = "Shell session ended.";
        return (static_cast<ssize_t>(buffer.size()));
    }
    if (msg.kind == Pty_message::DATA) {
        buffer.assign(msg.data.begin(), msg.data.end());
        if (buffer.empty())
            return (1);
        return (static_cast<ssize_t>(buffer.size()));
    }
    buffer.clear();
    return (1);
}