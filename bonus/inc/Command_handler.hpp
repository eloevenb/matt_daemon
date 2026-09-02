#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

class Command_handler {
    public:
        enum Action {
            NONE,
            QUIT,
            SEND_FILE,
            START_SHELL
        };

        struct Result {
            Action action = NONE;
            std::string response;
            std::string dest_path;
            std::string file_name;
            std::vector<uint8_t> payload;

            Result(void) = default;
            Result(Action action, const std::string &response)
                : action(action), response(response) {}
        };

        Command_handler(void);
        Command_handler(const Command_handler &other);
        Command_handler &operator=(const Command_handler &other);
        ~Command_handler(void);

        Result handle(const std::string &line) const;
        static void tokenize(const std::string &line, std::string &name, std::vector<std::string> &args);

        struct Token {
            std::string value;
            size_t start;
            size_t end;
            char quote;
        };

        static std::vector<Token> tokens(const std::string &line);
        static Token token_at(const std::string &line, size_t cursor, size_t &index);
        static std::vector<std::string> command_names(void);

    private:
        enum Command {
            CMD_HELP,
            CMD_QUIT,
            CMD_GET,
            CMD_UPLOAD,
            CMD_SHELL,
            CMD_UNKNOWN
        };

        struct Entry {
            const char *name;
            Command id;
            const char *usage;
        };

        static const Entry *_table(size_t &count);
        Command _lookup(const std::string &name) const;
        Result _help(const std::vector<std::string> &args) const;
        Result _quit(const std::vector<std::string> &args) const;
        Result _get(const std::vector<std::string> &args) const;
        Result _upload(const std::vector<std::string> &args) const;
        Result _shell(const std::vector<std::string> &args) const;
        Result _unknown(const std::string &name) const;
};

inline void Command_handler::tokenize(const std::string &line, std::string &name, std::vector<std::string> &args) {
    name.clear();
    args.clear();

    size_t i = 0;
    bool first = true;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t'))
            i++;
        if (i >= line.size())
            break;

        std::string token;
        if (line[i] == '"' || line[i] == '\'') {
            char quote = line[i++];
            while (i < line.size() && line[i] != quote)
                token.push_back(line[i++]);
            if (i < line.size())
                i++;
        } else {
            while (i < line.size() && line[i] != ' ' && line[i] != '\t')
                token.push_back(line[i++]);
        }
        if (first) {
            name = token;
            first = false;
        } else
            args.push_back(token);
    }
}

inline std::vector<std::string> Command_handler::command_names(void) {
    return std::vector<std::string>{ "get", "help", "quit", "shell", "upload" };
}

inline std::vector<Command_handler::Token> Command_handler::tokens(const std::string &line) {
    std::vector<Token> out;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t'))
            i++;
        if (i >= line.size())
            break;
        Token token;
        token.start = i;
        token.quote = 0;
        if (line[i] == '"' || line[i] == '\'') {
            token.quote = line[i++];
            while (i < line.size() && line[i] != token.quote)
                token.value.push_back(line[i++]);
            if (i < line.size())
                i++;
        } else {
            while (i < line.size() && line[i] != ' ' && line[i] != '\t')
                token.value.push_back(line[i++]);
        }
        token.end = i;
        out.push_back(token);
    }
    return (out);
}

inline Command_handler::Token Command_handler::token_at(const std::string &line, size_t cursor, size_t &index) {
    std::vector<Token> all = tokens(line);
    Token out;

    index = 0;
    for (size_t i = 0; i < all.size(); i++) {
        if (cursor < all[i].start)
            break;
        if (cursor <= all[i].end) {
            index = i;
            return (all[i]);
        }
        index = i + 1;
    }
    out.start = cursor;
    out.end = cursor;
    out.quote = 0;
    return (out);
}
