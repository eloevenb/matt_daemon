#include "Command_handler.hpp"

Command_handler::Result Command_handler::_shell(const std::vector<std::string> &args) const {
    if (!args.empty())
        return (Result(NONE, "Usage: shell"));
    return (Result(START_SHELL, ""));
}
