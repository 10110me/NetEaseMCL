#pragma once

#include <memory>
#include <string>

namespace nova {

struct LauncherInfo {
    std::wstring path;
    std::wstring version;
};

std::wstring discover_launcher();
void launch_launcher(const std::wstring& path);
bool is_admin();
std::wstring executable_directory();

// Owns only Nova's hosts marker block and the exact certificate recorded in
// data/redirect-state.json. Destruction attempts cleanup; callers should call
// deactivate() explicitly so errors can be shown to the user.
class LoginRedirect {
public:
    LoginRedirect();
    ~LoginRedirect();
    LoginRedirect(const LoginRedirect&) = delete;
    LoginRedirect& operator=(const LoginRedirect&) = delete;
    LoginRedirect(LoginRedirect&&) = delete;
    LoginRedirect& operator=(LoginRedirect&&) = delete;

    void activate(const std::string& certificatePem);
    void deactivate();
    bool active() const;

    static bool has_stale_state();
    static void recover();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nova
