#ifndef PASSWORD_MANAGER_CRYPTO_HPP
#define PASSWORD_MANAGER_CRYPTO_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pm {

using Bytes = std::vector<unsigned char>;

struct EncryptedPayload {
    Bytes salt;
    Bytes nonce;
    Bytes tag;
    Bytes ciphertext;
};

Bytes random_bytes(std::size_t length);
Bytes derive_key(const std::string& master_password, const Bytes& salt);
EncryptedPayload encrypt_bytes(const Bytes& plaintext,
                               const std::string& master_password);
Bytes decrypt_bytes(const EncryptedPayload& payload,
                    const std::string& master_password);

}  // namespace pm

#endif
