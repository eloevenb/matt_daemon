#include "Command_handler.hpp"
#include "File_io.hpp"

Command_handler::Result Command_handler::_get(const std::vector<std::string> &args) const {
    if (args.size() != 2)
        return (Result(NONE, "Usage: get <host-path> <client-path>"));

    Result result;
    std::string error;
    if (!read_local_file(args[0], result.payload, error, "get"))
        return (Result(NONE, error));
    result.action = SEND_FILE;
    result.dest_path = args[1];
    result.file_name = file_basename(args[0]);
    return (result);
}
