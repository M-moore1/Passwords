#ifndef PASSWORD_MANAGER_PASSWORD_GENERATOR_HPP
#define PASSWORD_MANAGER_PASSWORD_GENERATOR_HPP

#include <cstddef>
#include <string>

namespace pm {

struct GeneratorOptions {
    std::size_t length = 20;
    bool uppercase = true;
    bool lowercase = true;
    bool digits = true;
    bool symbols = true;
};

std::string generate_password(const GeneratorOptions& options);

}  // namespace pm

#endif
