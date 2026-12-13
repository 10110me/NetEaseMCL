#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace nova {

enum class AccountKind { Sauth, Password4399 };

struct Account {
    std::string id;
    std::string name;
    AccountKind kind{AccountKind::Sauth};
    std::string username;
    std::string password;
    std::string sauth;
    std::string updated_at;
};

struct AccountData {
    std::vector<Account> accounts;
    std::string launcher_path;
    std::string selected_account_id;
};

// All strings are UTF-8. Data is encrypted with Windows CurrentUser DPAPI; the
// owning Windows account is required to read it. load() returns empty data only
// when the file does not exist and throws on unreadable/corrupt/unknown data.
// No internal synchronization: keep one UI-thread owner, or synchronize callers.
class AccountStore {
public:
    explicit AccountStore(std::filesystem::path file);
    AccountData load() const;
    // Validates first, then writes and flushes a same-directory temporary file
    // before replacing the destination. Failure leaves the previous file intact.
    void save(const AccountData& data) const;
    const std::filesystem::path& path() const noexcept;

private:
    std::filesystem::path file_;
};

std::string new_account_id();
std::string account_timestamp();

} // namespace nova
