#ifndef PASSWORD_MANAGER_TERMINAL_HPP
#define PASSWORD_MANAGER_TERMINAL_HPP

#include <string>

namespace pm {

std::string read_secret(const std::string& prompt);
std::string read_line(const std::string& prompt);

}  // namespace pm

#endif
