#include "password_generator.hpp"
#include "terminal.hpp"
#include "vault.hpp"

#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr const char* kDefaultVaultPath = "vault.pmdb";

void print_usage() {
    std::cout
        << "Password Manager\n\n"
        << "Usage:\n"
        << "  passman init [--vault path]\n"
        << "  passman add <service> <username> [--vault path] [--generate length]\n"
        << "  passman list [--vault path]\n"
        << "  passman get <service> <username> [--vault path]\n"
        << "  passman remove <service> <username> [--vault path]\n"
        << "  passman generate [length] [--no-symbols]\n\n"
        << "Examples:\n"
        << "  passman init\n"
        << "  passman add github mason --generate 24\n"
        << "  passman get github mason\n";
}

bool has_flag(const std::vector<std::string>& args, const std::string& flag) {
    for (const std::string& arg : args) {
        if (arg == flag) {
            return true;
        }
    }
    return false;
}

std::string option_value(const std::vector<std::string>& args,
                         const std::string& option,
                         const std::string& fallback) {
    for (std::size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == option) {
            return args[i + 1];
        }
    }
    return fallback;
}

std::size_t parse_length(const std::string& value) {
    std::size_t consumed = 0;
    unsigned long parsed = std::stoul(value, &consumed);
    if (consumed != value.size()) {
        throw std::runtime_error("length must be a positive number");
    }
    return static_cast<std::size_t>(parsed);
}

std::string require_arg(const std::vector<std::string>& args, std::size_t index,
                        const std::string& name) {
    if (index >= args.size() || args[index].rfind("--", 0) == 0) {
        throw std::runtime_error("missing required argument: " + name);
    }
    return args[index];
}

void ensure_vault_exists(const pm::Vault& vault) {
    if (!vault.exists()) {
        throw std::runtime_error("vault does not exist; run `passman init` first");
    }
}

std::string ask_master_password_existing() {
    std::string password = pm::read_secret("Master password: ");
    if (password.empty()) {
        throw std::runtime_error("master password cannot be empty");
    }
    return password;
}

std::string ask_master_password_new() {
    std::string password = pm::read_secret("Create master password: ");
    std::string confirm = pm::read_secret("Confirm master password: ");

    if (password.empty()) {
        throw std::runtime_error("master password cannot be empty");
    }
    if (password.size() < 12) {
        throw std::runtime_error("master password should be at least 12 characters");
    }
    if (password != confirm) {
        throw std::runtime_error("master passwords do not match");
    }

    return password;
}

void command_init(const std::vector<std::string>& args) {
    pm::Vault vault(option_value(args, "--vault", kDefaultVaultPath));
    vault.initialize(ask_master_password_new());
    std::cout << "Created encrypted vault.\n";
}

void command_add(const std::vector<std::string>& args) {
    std::string service = require_arg(args, 2, "service");
    std::string username = require_arg(args, 3, "username");
    pm::Vault vault(option_value(args, "--vault", kDefaultVaultPath));
    ensure_vault_exists(vault);

    std::string generated_length = option_value(args, "--generate", "");
    std::string password;
    if (!generated_length.empty()) {
        pm::GeneratorOptions options;
        options.length = parse_length(generated_length);
        password = pm::generate_password(options);
        std::cout << "Generated password: " << password << '\n';
    } else {
        password = pm::read_secret("Password to store: ");
    }

    pm::Credential credential;
    credential.service = service;
    credential.username = username;
    credential.password = password;
    credential.notes = pm::read_line("Notes (optional): ");

    std::string master_password = ask_master_password_existing();
    vault.load(master_password);
    vault.add_or_update(std::move(credential));
    vault.save(master_password);

    std::cout << "Credential saved for " << service << " / " << username << ".\n";
}

void command_list(const std::vector<std::string>& args) {
    pm::Vault vault(option_value(args, "--vault", kDefaultVaultPath));
    ensure_vault_exists(vault);
    vault.load(ask_master_password_existing());

    if (vault.entries().empty()) {
        std::cout << "No credentials stored.\n";
        return;
    }

    for (const pm::Credential& entry : vault.entries()) {
        std::cout << entry.service << " / " << entry.username << '\n';
    }
}

void command_get(const std::vector<std::string>& args) {
    std::string service = require_arg(args, 2, "service");
    std::string username = require_arg(args, 3, "username");
    pm::Vault vault(option_value(args, "--vault", kDefaultVaultPath));
    ensure_vault_exists(vault);
    vault.load(ask_master_password_existing());

    const pm::Credential* credential = vault.find(service, username);
    if (!credential) {
        throw std::runtime_error("credential not found");
    }

    std::cout << "Service:  " << credential->service << '\n'
              << "Username: " << credential->username << '\n'
              << "Password: " << credential->password << '\n';
    if (!credential->notes.empty()) {
        std::cout << "Notes:    " << credential->notes << '\n';
    }
}

void command_remove(const std::vector<std::string>& args) {
    std::string service = require_arg(args, 2, "service");
    std::string username = require_arg(args, 3, "username");
    pm::Vault vault(option_value(args, "--vault", kDefaultVaultPath));
    ensure_vault_exists(vault);

    std::string master_password = ask_master_password_existing();
    vault.load(master_password);
    if (!vault.remove(service, username)) {
        throw std::runtime_error("credential not found");
    }
    vault.save(master_password);

    std::cout << "Credential removed.\n";
}

void command_generate(const std::vector<std::string>& args) {
    pm::GeneratorOptions options;
    if (args.size() > 2 && args[2].rfind("--", 0) != 0) {
        options.length = parse_length(args[2]);
    }
    options.symbols = !has_flag(args, "--no-symbols");

    std::cout << pm::generate_password(options) << '\n';
}

}  // namespace

int main(int argc, char* argv[]) {
    std::vector<std::string> args(argv, argv + argc);

    try {
        if (args.size() < 2 || args[1] == "--help" || args[1] == "-h") {
            print_usage();
            return args.size() < 2 ? 1 : 0;
        }

        const std::string command = args[1];
        if (command == "init") {
            command_init(args);
        } else if (command == "add") {
            command_add(args);
        } else if (command == "list") {
            command_list(args);
        } else if (command == "get") {
            command_get(args);
        } else if (command == "remove") {
            command_remove(args);
        } else if (command == "generate") {
            command_generate(args);
        } else {
            throw std::runtime_error("unknown command: " + command);
        }
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
