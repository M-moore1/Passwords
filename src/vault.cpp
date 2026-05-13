#include "vault.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace pm {
namespace {

constexpr std::array<unsigned char, 8> kMagic = {'P', 'M', 'V', 'A',
                                                 'U', 'L', 'T', '1'};
constexpr std::uint32_t kFormatVersion = 1;

void append_u32(Bytes& bytes, std::uint32_t value) {
    bytes.push_back(static_cast<unsigned char>((value >> 24) & 0xff));
    bytes.push_back(static_cast<unsigned char>((value >> 16) & 0xff));
    bytes.push_back(static_cast<unsigned char>((value >> 8) & 0xff));
    bytes.push_back(static_cast<unsigned char>(value & 0xff));
}

std::uint32_t read_u32(const Bytes& bytes, std::size_t& offset) {
    if (offset + 4 > bytes.size()) {
        throw std::runtime_error("vault data is truncated");
    }
    std::uint32_t value = (static_cast<std::uint32_t>(bytes[offset]) << 24) |
                          (static_cast<std::uint32_t>(bytes[offset + 1]) << 16) |
                          (static_cast<std::uint32_t>(bytes[offset + 2]) << 8) |
                          static_cast<std::uint32_t>(bytes[offset + 3]);
    offset += 4;
    return value;
}

void append_string(Bytes& bytes, const std::string& value) {
    if (value.size() > UINT32_MAX) {
        throw std::runtime_error("field is too large to store");
    }
    append_u32(bytes, static_cast<std::uint32_t>(value.size()));
    bytes.insert(bytes.end(), value.begin(), value.end());
}

std::string read_string(const Bytes& bytes, std::size_t& offset) {
    std::uint32_t length = read_u32(bytes, offset);
    if (offset + length > bytes.size()) {
        throw std::runtime_error("vault field is truncated");
    }
    std::string value(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                      bytes.begin() + static_cast<std::ptrdiff_t>(offset + length));
    offset += length;
    return value;
}

Bytes serialize_entries(const std::vector<Credential>& entries) {
    if (entries.size() > UINT32_MAX) {
        throw std::runtime_error("too many credentials to store");
    }

    Bytes bytes;
    append_u32(bytes, kFormatVersion);
    append_u32(bytes, static_cast<std::uint32_t>(entries.size()));

    for (const Credential& entry : entries) {
        append_string(bytes, entry.service);
        append_string(bytes, entry.username);
        append_string(bytes, entry.password);
        append_string(bytes, entry.notes);
    }

    return bytes;
}

std::vector<Credential> deserialize_entries(const Bytes& bytes) {
    std::size_t offset = 0;
    if (read_u32(bytes, offset) != kFormatVersion) {
        throw std::runtime_error("unsupported vault format version");
    }

    std::uint32_t count = read_u32(bytes, offset);
    std::vector<Credential> entries;
    entries.reserve(count);

    for (std::uint32_t i = 0; i < count; ++i) {
        entries.push_back({read_string(bytes, offset), read_string(bytes, offset),
                           read_string(bytes, offset), read_string(bytes, offset)});
    }

    if (offset != bytes.size()) {
        throw std::runtime_error("vault contains unexpected trailing data");
    }

    return entries;
}

void write_block(Bytes& out, const Bytes& block) {
    if (block.size() > UINT32_MAX) {
        throw std::runtime_error("encrypted block is too large");
    }
    append_u32(out, static_cast<std::uint32_t>(block.size()));
    out.insert(out.end(), block.begin(), block.end());
}

Bytes read_block(const Bytes& bytes, std::size_t& offset) {
    std::uint32_t length = read_u32(bytes, offset);
    if (offset + length > bytes.size()) {
        throw std::runtime_error("encrypted vault block is truncated");
    }
    Bytes block(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                bytes.begin() + static_cast<std::ptrdiff_t>(offset + length));
    offset += length;
    return block;
}

Bytes read_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("could not open vault file: " + path);
    }
    return Bytes(std::istreambuf_iterator<char>(file), {});
}

void write_file_private(const std::string& path, const Bytes& bytes) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        throw std::runtime_error("could not write vault file: " + path);
    }
    file.write(reinterpret_cast<const char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
    if (!file) {
        throw std::runtime_error("failed while writing vault file");
    }

    std::filesystem::permissions(
        path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace);
}

}  // namespace

Vault::Vault(std::string path) : path_(std::move(path)) {}

bool Vault::exists() const { return std::filesystem::exists(path_); }

void Vault::initialize(const std::string& master_password) {
    if (exists()) {
        throw std::runtime_error("vault already exists: " + path_);
    }
    entries_.clear();
    save(master_password);
}

void Vault::load(const std::string& master_password) {
    Bytes file_bytes = read_file(path_);
    if (file_bytes.size() < kMagic.size()) {
        throw std::runtime_error("vault file is too small");
    }

    for (std::size_t i = 0; i < kMagic.size(); ++i) {
        if (file_bytes[i] != kMagic[i]) {
            throw std::runtime_error("not a Password Manager vault file");
        }
    }

    std::size_t offset = kMagic.size();
    EncryptedPayload payload;
    payload.salt = read_block(file_bytes, offset);
    payload.nonce = read_block(file_bytes, offset);
    payload.tag = read_block(file_bytes, offset);
    payload.ciphertext = read_block(file_bytes, offset);

    if (offset != file_bytes.size()) {
        throw std::runtime_error("vault file has unexpected trailing data");
    }

    entries_ = deserialize_entries(decrypt_bytes(payload, master_password));
}

void Vault::save(const std::string& master_password) const {
    EncryptedPayload payload = encrypt_bytes(serialize_entries(entries_), master_password);

    Bytes file_bytes(kMagic.begin(), kMagic.end());
    write_block(file_bytes, payload.salt);
    write_block(file_bytes, payload.nonce);
    write_block(file_bytes, payload.tag);
    write_block(file_bytes, payload.ciphertext);
    write_file_private(path_, file_bytes);
}

void Vault::add_or_update(Credential credential) {
    auto match = std::find_if(entries_.begin(), entries_.end(),
                              [&](const Credential& entry) {
                                  return entry.service == credential.service &&
                                         entry.username == credential.username;
                              });
    if (match == entries_.end()) {
        entries_.push_back(std::move(credential));
    } else {
        *match = std::move(credential);
    }
}

bool Vault::remove(const std::string& service, const std::string& username) {
    auto old_size = entries_.size();
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [&](const Credential& entry) {
                                      return entry.service == service &&
                                             entry.username == username;
                                  }),
                   entries_.end());
    return entries_.size() != old_size;
}

const Credential* Vault::find(const std::string& service,
                              const std::string& username) const {
    auto match = std::find_if(entries_.begin(), entries_.end(),
                              [&](const Credential& entry) {
                                  return entry.service == service &&
                                         entry.username == username;
                              });
    return match == entries_.end() ? nullptr : &(*match);
}

const std::vector<Credential>& Vault::entries() const { return entries_; }

}  // namespace pm
