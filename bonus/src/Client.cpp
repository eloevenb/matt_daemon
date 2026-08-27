#include "../inc/Client.hpp"
#include "../inc/Symmetric.hpp"
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <system_error>
#include <stdexcept>
#include <vector>

static std::string u64_to_hex(uint64_t value) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(value));
    return std::string(buf);
}

Client::Client(const std::string &ip, int port, const RSA::KeyPair &keys) {
    _ip = ip;
    _port = port;
    _fd = -1;
    _keys = keys;
    _has_server_key = false;
    _authenticated = false;
    _has_symmetric_key = false;
}

Client::~Client(void) {
    disconnect();
}

Client::Client(const Client &other) {
    _ip = other._ip;
    _port = other._port;
    _fd = other._fd;
    _keys = other._keys;
    _server_public_key = other._server_public_key;
    _has_server_key = other._has_server_key;
    _authenticated = other._authenticated;
    _symmetric_key = other._symmetric_key;
    _has_symmetric_key = other._has_symmetric_key;
}

Client &Client::operator=(const Client &other) {
    if (this != &other) {
        _ip = other._ip;
        _port = other._port;
        _fd = other._fd;
        _keys = other._keys;
        _server_public_key = other._server_public_key;
        _has_server_key = other._has_server_key;
        _authenticated = other._authenticated;
        _symmetric_key = other._symmetric_key;
        _has_symmetric_key = other._has_symmetric_key;
    }
    return (*this);
}

void Client::connect(void) {
    struct sockaddr_in addr = {};

    if (_fd != -1)
        disconnect();
    _fd = socket(AF_INET, SOCK_STREAM, 0);
    if (_fd < 0)
        _fail("Failed to create socket", errno);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(_port);
    if (inet_pton(AF_INET, _ip.c_str(), &addr.sin_addr) <= 0) {
        int errnum = errno;
        close(_fd);
        _fd = -1;
        if (errnum == 0)
            throw std::runtime_error("Invalid IP address: " + _ip);
        _fail("Invalid IP address", errnum);
    }
    if (::connect(_fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
        int errnum = errno;
        close(_fd);
        _fd = -1;
        _fail("Failed to connect to " + _ip + ":" + std::to_string(_port), errnum);
    }
}

void Client::authenticate(void) {
    if (_fd < 0)
        throw std::runtime_error("Client is not connected");

    std::string line = _receive_line();
    if (line.rfind("PUBKEY ", 0) != 0)
        throw std::runtime_error("Expected server public key");
    std::string rest = line.substr(7);
    size_t sp = rest.find(' ');
    if (sp == std::string::npos)
        throw std::runtime_error("Invalid PUBKEY format");
    try {
        _server_public_key.n = BigInteger::from_hex(rest.substr(0, sp));
        _server_public_key.e = static_cast<uint64_t>(std::stoull(rest.substr(sp + 1), nullptr, 16));
        _has_server_key = true;
    } catch (const std::exception &e) {
        throw std::runtime_error(std::string("Failed to parse server public key: ") + e.what());
    }

    std::string client_key = "CLIENTKEY " + _keys.public_key.n.to_hex() + " " + u64_to_hex(_keys.public_key.e) + "\n";
    _send_raw(client_key);

    line = _receive_line();
    if (line.rfind("CHALLENGE ", 0) != 0)
        throw std::runtime_error("Expected challenge");
    std::string challenge_hex = line.substr(10);
    std::string challenge;
    try {
        BigInteger c = BigInteger::from_hex(challenge_hex);
        std::vector<uint8_t> pt = RSA::decrypt_oaep(c, _keys.private_key);
        challenge = std::string(pt.begin(), pt.end());
    } catch (const std::exception &e) {
        throw std::runtime_error(std::string("Failed to decrypt challenge: ") + e.what());
    }

    try {
        std::vector<uint8_t> response(challenge.begin(), challenge.end());
        BigInteger c = RSA::encrypt_oaep(response, _server_public_key);
        _send_raw("RESPONSE " + c.to_hex() + "\n");
    } catch (const std::exception &e) {
        throw std::runtime_error(std::string("Failed to send response: ") + e.what());
    }

    line = _receive_line();
    if (line.rfind("AUTHOK ", 0) != 0)
        throw std::runtime_error("Expected AUTHOK");
    try {
        BigInteger c = BigInteger::from_hex(line.substr(7));
        std::vector<uint8_t> pt = RSA::decrypt_oaep(c, _keys.private_key);
        std::string authok(pt.begin(), pt.end());
        if (authok != "AUTHOK")
            throw std::runtime_error("Authentication failed");
        _authenticated = true;
    } catch (const std::exception &e) {
        throw std::runtime_error(std::string("Failed to verify authentication: ") + e.what());
    }

    _exchange_symmetric_key();
}

void Client::disconnect(void) {
    if (_fd != -1) {
        close(_fd);
        _fd = -1;
    }
    _has_server_key = false;
    _authenticated = false;
    _has_symmetric_key = false;
    _symmetric_key.clear();
}

void Client::shutdown(void) {
    if (_fd != -1)
        ::shutdown(_fd, SHUT_RDWR);
}

void Client::send_message(const std::string &message) {
    if (_fd < 0)
        throw std::runtime_error("Client is not connected");
    if (!_authenticated)
        throw std::runtime_error("Client is not authenticated");
    try {
        std::vector<uint8_t> data(message.begin(), message.end());
        BigInteger c = RSA::encrypt_oaep(data, _server_public_key);
        _send_raw(c.to_hex() + "\n");
    } catch (const std::exception &e) {
        throw std::runtime_error(std::string("Failed to encrypt message: ") + e.what());
    }
}

void Client::send_shell_data(const std::string &data) {
    if (_fd < 0)
        throw std::runtime_error("Client is not connected");
    if (!_authenticated)
        throw std::runtime_error("Client is not authenticated");
    if (!_has_symmetric_key)
        throw std::runtime_error("Symmetric key not established");

    static const size_t CHUNK_SIZE = 1024;
    size_t offset = 0;
    while (offset < data.size()) {
        size_t len = std::min(CHUNK_SIZE, data.size() - offset);
        try {
            std::string chunk = data.substr(offset, len);
            std::string encoded = Symmetric::encrypt(_symmetric_key, chunk);
            _send_raw(encoded + "\n");
        } catch (const std::exception &e) {
            throw std::runtime_error(std::string("Failed to encrypt shell data: ") + e.what());
        }
        offset += len;
    }
}

std::string Client::receive_shell_data(void) {
    if (_fd < 0)
        throw std::runtime_error("Client is not connected");
    if (!_authenticated)
        throw std::runtime_error("Client is not authenticated");
    if (!_has_symmetric_key)
        throw std::runtime_error("Symmetric key not established");

    try {
        std::string line = _receive_line();
        return Symmetric::decrypt(_symmetric_key, line);
    } catch (const std::exception &e) {
        throw std::runtime_error(std::string("Failed to receive shell data: ") + e.what());
    }
}

std::string Client::receive_message(void) {
    if (_fd < 0)
        throw std::runtime_error("Client is not connected");
    if (!_authenticated)
        throw std::runtime_error("Client is not authenticated");
    try {
        std::string line = _receive_line();
        BigInteger c = BigInteger::from_hex(line);
        std::vector<uint8_t> pt = RSA::decrypt_oaep(c, _keys.private_key);
        return std::string(pt.begin(), pt.end());
    } catch (const std::exception &e) {
        throw std::runtime_error(std::string("Failed to receive message: ") + e.what());
    }
}

bool Client::is_connected(void) const {
    return (_fd != -1);
}

bool Client::is_authenticated(void) const {
    return (_authenticated);
}

const RSA::PublicKey &Client::server_public_key(void) const {
    return (_server_public_key);
}

const RSA::KeyPair &Client::key_pair(void) const {
    return (_keys);
}

const std::string &Client::ip(void) const {
    return (_ip);
}

int Client::port(void) const {
    return (_port);
}

int Client::fd(void) const {
    return (_fd);
}

void Client::_fail(const std::string &message, int errnum) const {
    throw std::system_error(errnum, std::generic_category(), message);
}

std::string Client::_receive_line(void) {
    std::string line;
    char c;
    while (true) {
        ssize_t n = recv(_fd, &c, 1, 0);
        if (n <= 0)
            throw std::runtime_error("Connection closed while receiving");
        if (c == '\n')
            break;
        line.push_back(c);
    }
    while (!line.empty() && line.back() == '\r')
        line.pop_back();
    return line;
}

void Client::_send_raw(const std::string &message) {
    const char *data = message.c_str();
    size_t left = message.size();
    while (left > 0) {
        ssize_t n = send(_fd, data, left, 0);
        if (n < 0)
            _fail("Failed to send message", errno);
        data += n;
        left -= static_cast<size_t>(n);
    }
}

void Client::_exchange_symmetric_key(void) {
    _symmetric_key = Symmetric::generate_key();
    try {
        std::vector<uint8_t> key_data = _symmetric_key;
        BigInteger c = RSA::encrypt_oaep(key_data, _server_public_key);
        _send_raw("SYMKEY " + c.to_hex() + "\n");
    } catch (const std::exception &e) {
        _symmetric_key.clear();
        throw std::runtime_error(std::string("Failed to send symmetric key: ") + e.what());
    }

    std::string line = _receive_line();
    if (line != "SYMREADY")
        throw std::runtime_error("Expected SYMREADY");
    _has_symmetric_key = true;
}
