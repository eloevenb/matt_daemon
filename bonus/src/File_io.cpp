#include "File_io.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

std::string file_basename(const std::string &path) {
    size_t pos = path.find_last_of('/');
    if (pos == std::string::npos || pos + 1 >= path.size())
        return (path);
    return (path.substr(pos + 1));
}

static std::string join_path(const std::string &dir, const std::string &name) {
    if (dir == "/")
        return ("/" + name);
    if (dir == ".")
        return (name);
    return (dir + "/" + name);
}

std::vector<std::string> list_path_matches(const std::string &prefix) {
    std::string dir = ".";
    std::string base;
    std::string dir_prefix;
    std::vector<std::string> matches;

    if (!prefix.empty()) {
        size_t pos = prefix.find_last_of('/');
        if (pos == std::string::npos) {
            base = prefix;
        } else {
            dir = prefix.substr(0, pos);
            if (dir.empty())
                dir = "/";
            base = prefix.substr(pos + 1);
            dir_prefix = prefix.substr(0, pos + 1);
        }
    }

    DIR *dp = opendir(dir.c_str());
    if (dp == nullptr)
        return (matches);

    bool hidden = !base.empty() && base[0] == '.';
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        std::string name = ent->d_name;
        if (name == "." || name == "..")
            continue;
        if (!hidden && !name.empty() && name[0] == '.')
            continue;
        if (name.compare(0, base.size(), base) != 0)
            continue;
        std::string full = dir_prefix + name;
        struct stat st;
        if (stat(join_path(dir, name).c_str(), &st) == 0 && S_ISDIR(st.st_mode))
            full += '/';
        matches.push_back(full);
        if (matches.size() >= 256)
            break;
    }
    closedir(dp);
    std::sort(matches.begin(), matches.end());
    return (matches);
}

std::vector<uint8_t> encode_complete_list(const std::vector<std::string> &matches) {
    std::vector<uint8_t> out;

    file_message_put_u32(out, static_cast<uint32_t>(matches.size()));
    for (const std::string &match : matches) {
        file_message_put_u32(out, static_cast<uint32_t>(match.size()));
        out.insert(out.end(), match.begin(), match.end());
    }
    return (out);
}

bool decode_complete_list(const std::vector<uint8_t> &payload, std::vector<std::string> &matches) {
    size_t i = 0;
    uint32_t count = 0;

    matches.clear();
    if (!file_message_get_u32(payload, i, count))
        return (false);
    matches.reserve(count);
    for (uint32_t n = 0; n < count; n++) {
        uint32_t len = 0;
        std::string value;
        if (!file_message_get_u32(payload, i, len))
            return (false);
        if (!file_message_get_bytes(payload, i, len, value))
            return (false);
        matches.push_back(value);
    }
    return (i == payload.size());
}

bool read_local_file(const std::string &path, std::vector<uint8_t> &data, std::string &error,
                     const std::string &label) {
    struct stat st;

    data.clear();
    if (stat(path.c_str(), &st) != 0) {
        error = label + ": " + path + ": " + std::strerror(errno);
        return (false);
    }
    if (S_ISDIR(st.st_mode)) {
        error = label + ": " + path + " is a directory";
        return (false);
    }
    if (!S_ISREG(st.st_mode)) {
        error = label + ": " + path + " is not a regular file";
        return (false);
    }
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > k_max_file_size) {
        error = label + ": " + path + " is too large";
        return (false);
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = label + ": cannot open " + path;
        return (false);
    }
    data.resize(static_cast<size_t>(st.st_size));
    if (st.st_size > 0) {
        in.read(reinterpret_cast<char *>(data.data()), st.st_size);
        if (!in) {
            data.clear();
            error = label + ": failed to read " + path;
            return (false);
        }
    }
    error.clear();
    return (true);
}

bool send_file_chunks(crypto::SecureSession &session, int socket_fd, const std::string &dest,
                      const std::string &name, const std::vector<uint8_t> &data) {
    size_t offset = 0;
    bool first = true;

    do {
        File_message msg;
        msg.dest = first ? dest : "";
        msg.name = first ? name : "";
        msg.total_size = data.size();
        size_t remaining = data.size() - offset;
        size_t n = remaining < k_file_chunk_size ? remaining : k_file_chunk_size;
        msg.data.assign(data.begin() + static_cast<std::ptrdiff_t>(offset),
                        data.begin() + static_cast<std::ptrdiff_t>(offset + n));
        offset += n;
        msg.last = (offset == data.size());
        first = false;
        if (!session.send_message(socket_fd, crypto::SecureSession::MSG_FILE, msg.encode()))
            return (false);
    } while (offset < data.size());
    return (true);
}

File_sink::File_sink(void)
    : _label("file"), _fd(-1), _received(0), _total(0) {
}

File_sink::File_sink(const std::string &label)
    : _label(label), _fd(-1), _received(0), _total(0) {
}

File_sink::File_sink(const File_sink &other)
    : _label(other._label), _fd(-1), _received(0), _total(0) {
}

File_sink &File_sink::operator=(const File_sink &other) {
    if (this != &other) {
        _close();
        _label = other._label;
        _fd = -1;
        _dest.clear();
        _received = 0;
        _total = 0;
    }
    return (*this);
}

File_sink::~File_sink(void) {
    _close();
}

bool File_sink::active(void) const {
    return (_fd != -1);
}

void File_sink::_close(void) {
    if (_fd != -1) {
        close(_fd);
        _fd = -1;
    }
}

void File_sink::reset(void) {
    _close();
    _dest.clear();
    _received = 0;
    _total = 0;
}

std::string File_sink::_resolve(const std::string &dest, const std::string &name) const {
    if (dest.empty())
        return (name);
    struct stat st;
    bool is_directory = (stat(dest.c_str(), &st) == 0 && S_ISDIR(st.st_mode));
    if (!name.empty() && (is_directory || dest.back() == '/')) {
        std::string path = dest;
        if (path.back() != '/')
            path += '/';
        path += name;
        return (path);
    }
    return (dest);
}

bool File_sink::consume(const File_message &msg, std::string &message) {
    message.clear();
    if (_fd == -1) {
        if (msg.dest.empty() && msg.name.empty()) {
            message = _label + ": missing destination path";
            return (false);
        }
        std::string path = _resolve(msg.dest, msg.name);
        _fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (_fd == -1) {
            message = _label + ": cannot write " + path + ": " + std::strerror(errno);
            return (false);
        }
        _dest = path;
        _received = 0;
        _total = msg.total_size;
    }
    if (!msg.data.empty()) {
        size_t written = 0;
        while (written < msg.data.size()) {
            ssize_t n = ::write(_fd, msg.data.data() + written, msg.data.size() - written);
            if (n <= 0) {
                message = _label + ": write failed: " + std::strerror(errno);
                reset();
                return (false);
            }
            written += static_cast<size_t>(n);
        }
        _received += written;
    }
    if (msg.last) {
        std::string dest = _dest;
        uint64_t received = _received;
        uint64_t total = _total;
        reset();
        message = "Saved " + std::to_string(received) + " bytes to " + dest;
        if (total != 0 && received != total)
            message += " (expected " + std::to_string(total) + ")";
    }
    return (true);
}
