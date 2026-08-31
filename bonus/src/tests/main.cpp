#include "crypto_tests.hpp"
#include "client_tests.hpp"

int main(void) {
    int status = 0;
    if (run_crypto_tests() != 0)
        status = 1;
    if (run_client_tests() != 0)
        status = 1;
    return status;
}
