#include "terminal.hpp"

#include <termios.h>
#include <unistd.h>

#include <iostream>
#include <stdexcept>
#include <string>

namespace pm {
namespace {

class EchoGuard {
   public:
    EchoGuard() {
        active_ = isatty(STDIN_FILENO) == 1 &&
                  tcgetattr(STDIN_FILENO, &original_) == 0;
        if (active_) {
            termios hidden = original_;
            hidden.c_lflag &= static_cast<unsigned long>(~ECHO);
            if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) != 0) {
                active_ = false;
            }
        }
    }

    ~EchoGuard() {
        if (active_) {
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &original_);
        }
    }

   private:
    termios original_{};
    bool active_ = false;
};

}  // namespace

std::string read_line(const std::string& prompt) {
    std::cout << prompt;
    std::string value;
    if (!std::getline(std::cin, value)) {
        throw std::runtime_error("failed to read input");
    }
    return value;
}

std::string read_secret(const std::string& prompt) {
    std::cout << prompt;
    EchoGuard guard;
    std::string value;
    if (!std::getline(std::cin, value)) {
        std::cout << '\n';
        throw std::runtime_error("failed to read secret input");
    }
    std::cout << '\n';
    return value;
}

}  // namespace pm
