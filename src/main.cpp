#include <unistd.h>
#include <iostream>
#include "../inc/Daemon.hpp"

int main(int argc, char **argv) {
    (void)argc;
    if (geteuid() != 0) {
        execlp("sudo", "sudo", argv[0], (char *)NULL);
        perror("execlp");
        return (1);
    }
    try {
        Daemon daemon;
        daemon.run();
    } catch (const std::exception &e) {
        std::cerr << e.what() << std::endl;
        return (1);
    }
    return (0);
}