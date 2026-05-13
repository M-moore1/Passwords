#include "crypto.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <memory>
#include <stdexcept>

namespace pm {
namespace {

constexpr std::size_t kSaltSize = 16;
constexpr std::size_t kNonceSize = 12;  // Recommended size for AES-GCM.
constexpr std::size_t kTagSize = 16;
constexpr std::size_t kKeySize = 32;    // AES-256.
constexpr int kPbkdf2Iterations = 600000;

struct CipherContextDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const { EVP_CIPHER_CTX_free(ctx); }
};

using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, CipherContextDeleter>;

CipherContext make_cipher_context() {
    CipherContext ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate OpenSSL cipher context");
    }
    return ctx;
}

}  // namespace

Bytes random_bytes(std::size_t length) {
    Bytes bytes(length);
    if (length > 0 && RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        throw std::runtime_error("secure random byte generation failed");
    }
    return bytes;
}

Bytes derive_key(const std::string& master_password, const Bytes& salt) {
    Bytes key(kKeySize);

    // PBKDF2 intentionally slows down offline guessing if the vault file leaks.
    if (PKCS5_PBKDF2_HMAC(master_password.c_str(),
                          static_cast<int>(master_password.size()), salt.data(),
                          static_cast<int>(salt.size()), kPbkdf2Iterations,
                          EVP_sha256(), static_cast<int>(key.size()),
                          key.data()) != 1) {
        throw std::runtime_error("key derivation failed");
    }

    return key;
}

EncryptedPayload encrypt_bytes(const Bytes& plaintext,
                               const std::string& master_password) {
    EncryptedPayload payload;
    payload.salt = random_bytes(kSaltSize);
    payload.nonce = random_bytes(kNonceSize);
    payload.tag.resize(kTagSize);
    payload.ciphertext.resize(plaintext.size());

    Bytes key = derive_key(master_password, payload.salt);
    CipherContext ctx = make_cipher_context();

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                           nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(payload.nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(),
                           payload.nonce.data()) != 1) {
        throw std::runtime_error("encryption initialization failed");
    }

    int written = 0;
    if (!plaintext.empty() &&
        EVP_EncryptUpdate(ctx.get(), payload.ciphertext.data(), &written,
                          plaintext.data(),
                          static_cast<int>(plaintext.size())) != 1) {
        throw std::runtime_error("encryption failed");
    }

    int final_written = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), payload.ciphertext.data() + written,
                            &final_written) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(payload.tag.size()),
                            payload.tag.data()) != 1) {
        throw std::runtime_error("encryption finalization failed");
    }

    payload.ciphertext.resize(static_cast<std::size_t>(written + final_written));
    return payload;
}

Bytes decrypt_bytes(const EncryptedPayload& payload,
                    const std::string& master_password) {
    Bytes key = derive_key(master_password, payload.salt);
    Bytes plaintext(payload.ciphertext.size());
    CipherContext ctx = make_cipher_context();

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                           nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(payload.nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(),
                           payload.nonce.data()) != 1) {
        throw std::runtime_error("decryption initialization failed");
    }

    int written = 0;
    if (!payload.ciphertext.empty() &&
        EVP_DecryptUpdate(ctx.get(), plaintext.data(), &written,
                          payload.ciphertext.data(),
                          static_cast<int>(payload.ciphertext.size())) != 1) {
        throw std::runtime_error("decryption failed");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(payload.tag.size()),
                            const_cast<unsigned char*>(payload.tag.data())) != 1) {
        throw std::runtime_error("authentication setup failed");
    }

    int final_written = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + written,
                            &final_written) != 1) {
        throw std::runtime_error(
            "wrong master password or vault file authentication failed");
    }

    plaintext.resize(static_cast<std::size_t>(written + final_written));
    return plaintext;
}

}  // namespace pm
