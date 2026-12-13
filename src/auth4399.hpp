#pragma once

#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include "sdk_verification.hpp"

namespace nova {

enum class AuthErrorKind { CaptchaRejected, CredentialsRejected, SecurityRequired, ServerRejected };

// Only CaptchaRejected is safe for the automatic captcha retry loop. Network,
// protocol and unexpected failures keep their original runtime_error semantics.
class AuthError final : public std::runtime_error {
public:
    AuthError(AuthErrorKind kind, std::string message)
        : std::runtime_error(std::move(message)), kind_(kind) {}
    AuthErrorKind kind() const noexcept { return kind_; }
private:
    AuthErrorKind kind_;
};

// Conservative response classification; the response itself is never logged or
// included in the error because it can contain identifiers and credentials.
AuthErrorKind classify_4399_rejection(const std::string& body);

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
    // Throws std::runtime_error (or AuthError) with a credential-free UTF-8
    // message on failure. Only AuthErrorKind::CaptchaRejected may be retried.
    // Captchas are single-use; fetch another after a login attempt.
    // Returns the compact INNER Sauth JSON (not a sauth_json wrapper).
    std::string login(const std::string& username, const std::string& password,
                      const std::string& captcha_code,
                      const std::function<void(const std::string&)>& log = {},
                      const std::function<bool(const SdkCheckResult&)>& verification = {},
                      const std::function<bool()>& cancelled = {});
    // Checks the exact inner Sauth, including business errors delivered with
    // HTTP 403. Serialized with login/fetch_captcha; no credentials in errors.
    SdkCheckResult check_sauth(const std::string& sauth);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nova
