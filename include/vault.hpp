#ifndef PASSWORD_MANAGER_VAULT_HPP
#define PASSWORD_MANAGER_VAULT_HPP

#include "crypto.hpp"

#include <string>
#include <vector>

namespace pm {

struct Credential {
    std::string service;
    std::string username;
    std::string password;
    std::string notes;
};

class Vault {
   public:
    explicit Vault(std::string path);

    bool exists() const;
    void initialize(const std::string& master_password);
    void load(const std::string& master_password);
    void save(const std::string& master_password) const;

    void add_or_update(Credential credential);
    bool remove(const std::string& service, const std::string& username);
    const Credential* find(const std::string& service,
                           const std::string& username) const;
    const std::vector<Credential>& entries() const;

   private:
    std::string path_;
    std::vector<Credential> entries_;
};

}  // namespace pm

#endif
