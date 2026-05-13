#include "password_generator.hpp"

#include "crypto.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace pm {
namespace {

constexpr char kUppercase[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
constexpr char kLowercase[] = "abcdefghijklmnopqrstuvwxyz";
constexpr char kDigits[] = "0123456789";
constexpr char kSymbols[] = "!@#$%^&*()-_=+[]{};:,.?/|~";

std::size_t random_index(std::size_t upper_bound) {
    if (upper_bound == 0 ||
        upper_bound > static_cast<std::size_t>(std::numeric_limits<unsigned int>::max())) {
        throw std::runtime_error("invalid random range");
    }

    // Rejection sampling avoids modulo bias in generated passwords.
    const unsigned int max = std::numeric_limits<unsigned int>::max();
    const unsigned int limit = max - (max % static_cast<unsigned int>(upper_bound));

    while (true) {
        Bytes bytes = random_bytes(sizeof(unsigned int));
        unsigned int value = 0;
        for (unsigned char byte : bytes) {
            value = (value << 8) | byte;
        }
        if (value < limit) {
            return value % upper_bound;
        }
    }
}

void append_charset(bool enabled, const std::string& charset,
                    std::string& combined, std::vector<std::string>& required) {
    if (enabled) {
        combined += charset;
        required.push_back(charset);
    }
}

}  // namespace

std::string generate_password(const GeneratorOptions& options) {
    if (options.length < 8) {
        throw std::runtime_error("password length must be at least 8 characters");
    }

    std::string combined;
    std::vector<std::string> required_sets;
    append_charset(options.uppercase, kUppercase, combined, required_sets);
    append_charset(options.lowercase, kLowercase, combined, required_sets);
    append_charset(options.digits, kDigits, combined, required_sets);
    append_charset(options.symbols, kSymbols, combined, required_sets);

    if (combined.empty()) {
        throw std::runtime_error("enable at least one character set");
    }
    if (options.length < required_sets.size()) {
        throw std::runtime_error("password length is too short for selected sets");
    }

    std::string password;
    password.reserve(options.length);

    // Guarantee at least one character from each selected class.
    for (const std::string& set : required_sets) {
        password.push_back(set[random_index(set.size())]);
    }
    while (password.size() < options.length) {
        password.push_back(combined[random_index(combined.size())]);
    }

    // Fisher-Yates shuffle using the same CSPRNG so required characters are not
    // predictably placed at the beginning.
    for (std::size_t i = password.size() - 1; i > 0; --i) {
        std::size_t j = random_index(i + 1);
        std::swap(password[i], password[j]);
    }

    return password;
}

}  // namespace pm
