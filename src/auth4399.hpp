#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace nova {

// One object owns one HTTPS cookie session. Calls are serialized internally; the
// caller must keep the object alive until its worker has finished. Never copy it.
class Auth4399 {
public:
    struct Captcha {
        std::vector<unsigned char> image;
        std::string id;
    };

    Auth4399();
    ~Auth4399();
    Auth4399(Auth4399&&) noexcept;
    Auth4399& operator=(Auth4399&&) noexcept;
    Auth4399(const Auth4399&) = delete;
    Auth4399& operator=(const Auth4399&) = delete;

    Captcha fetch_captcha();
    // Throws std::runtime_error with a credential-free UTF-8 message on failure.
    // Captchas are single-use; fetch another after a login attempt.
    // Returns the compact INNER Sauth JSON (not a sauth_json wrapper).
    std::string login(const std::string& username, const std::string& password,
                      const std::string& captcha_code,
                      const std::function<void(const std::string&)>& log = {});

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nova
