#pragma once

#include "File_message.hpp"
#include "SecureSession.hpp"
#include <cstdint>
#include <string>
#include <vector>

const uint64_t k_max_file_size = 32ull * 1024ull * 1024ull;
const size_t k_file_chunk_size = 512 * 1024;

std::string file_basename(const std::string &path);
std::vector<std::string> list_path_matches(const std::string &prefix);
std::vector<uint8_t> encode_complete_list(const std::vector<std::string> &matches);
bool decode_complete_list(const std::vector<uint8_t> &payload, std::vector<std::string> &matches);
bool read_local_file(const std::string &path, std::vector<uint8_t> &data, std::string &error,
                     const std::string &label);
bool send_file_chunks(crypto::SecureSession &session, int socket_fd, const std::string &dest,
                      const std::string &name, const std::vector<uint8_t> &data);

class File_sink {
    public:
        File_sink(void);
        explicit File_sink(const std::string &label);
        File_sink(const File_sink &other);
        File_sink &operator=(const File_sink &other);
        ~File_sink(void);

        bool consume(const File_message &msg, std::string &message);
        void reset(void);
        bool active(void) const;

    private:
        std::string _resolve(const std::string &dest, const std::string &name) const;
        void _close(void);

        std::string _label;
        int _fd;
        std::string _dest;
        uint64_t _received;
        uint64_t _total;
};
