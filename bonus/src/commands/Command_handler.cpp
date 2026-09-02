#include "Command_handler.hpp"

Command_handler::Command_handler(void) {
}

Command_handler::Command_handler(const Command_handler &other) {
    (void)other;
}

Command_handler &Command_handler::operator=(const Command_handler &other) {
    (void)other;
    return (*this);
}

Command_handler::~Command_handler(void) {
}

const Command_handler::Entry *Command_handler::_table(size_t &count) {
    static const Entry table[] = {
        { "get", CMD_GET, "copy a host file to the client" },
        { "help", CMD_HELP, "list available commands" },
        { "quit", CMD_QUIT, "shut down the daemon" },
        { "shell", CMD_SHELL, "open a PTY shell on the host (as root with the login shell)" },
        { "upload", CMD_UPLOAD, "copy a client file to the host" },
    };
    count = sizeof(table) / sizeof(table[0]);
    return (table);
}

Command_handler::Command Command_handler::_lookup(const std::string &name) const {
    size_t count = 0;
    const Entry *table = _table(count);

    for (size_t i = 0; i < count; i++) {
        if (name == table[i].name)
            return (table[i].id);
    }
    return (CMD_UNKNOWN);
}

Command_handler::Result Command_handler::_help(const std::vector<std::string> &args) const {
    (void)args;
    size_t count = 0;
    const Entry *table = _table(count);
    size_t width = 0;
    for (size_t i = 0; i < count; i++) {
        size_t n = std::string(table[i].name).size();
        if (n > width)
            width = n;
    }

    Result result(NONE, "Available commands:\n");
    for (size_t i = 0; i < count; i++) {
        result.response += "  ";
        result.response += table[i].name;
        result.response.append(width - std::string(table[i].name).size(), ' ');
        result.response += "  ";
        result.response += table[i].usage;
        if (i + 1 < count)
            result.response += '\n';
    }
    return (result);
}

Command_handler::Result Command_handler::_quit(const std::vector<std::string> &args) const {
    (void)args;
    return (Result(QUIT, "Daemon is shutting down."));
}

Command_handler::Result Command_handler::_unknown(const std::string &name) const {
    std::string shown = name.empty() ? "(empty)" : name;
    return (Result(NONE, "Unknown command: " + shown + "\nType 'help' for a list of commands."));
}

Command_handler::Result Command_handler::handle(const std::string &line) const {
    std::string name;
    std::vector<std::string> args;

    tokenize(line, name, args);
    switch (_lookup(name)) {
        case CMD_HELP:
            return (_help(args));
        case CMD_QUIT:
            return (_quit(args));
        case CMD_GET:
            return (_get(args));
        case CMD_UPLOAD:
            return (_upload(args));
        case CMD_SHELL:
            return (_shell(args));
        default:
            return (_unknown(name));
    }
}
