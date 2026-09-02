#include "Command_handler.hpp"

Command_handler::Result Command_handler::_upload(const std::vector<std::string> &args) const {
    (void)args;
    return (Result(NONE, "Usage: upload <client-path> <host-path>"));
}
