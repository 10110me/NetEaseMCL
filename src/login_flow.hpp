#pragma once

#include "auth4399.hpp"

#include <functional>
#include <stdexcept>
#include <string>

namespace nova {

class LoginCancelled final : public std::runtime_error {
public:
    LoginCancelled() : std::runtime_error("登录已取消") {}
};

struct ManualCaptchaAnswer {
    enum class Action { Submit, Refresh, Cancel };
    Action action = Action::Cancel;
    std::string code;
};

// Call all callbacks from the login worker. The GUI must marshal manual() to
// its UI thread and keep this call's captures alive until it returns. A manual
// refresh/cancel returns an action; it must not fetch or submit on its own.
struct LoginFlowCallbacks {
    std::function<Auth4399::Captcha()> fetch_captcha;
    std::function<std::string(const std::vector<unsigned char>&)> recognize;
    std::function<std::string(const std::string&)> submit;
    std::function<ManualCaptchaAnswer(const Auth4399::Captcha&, const std::string&)> manual;
    std::function<void(const std::string&)> log;
    std::function<bool()> cancelled;
};

// Maximum three automatic attempts, each with a new single-use captcha. OCR
// failure/invalid output counts as an attempt; only an explicit captcha server
// rejection retries a submission. Other auth/network/protocol errors propagate.
// After three failures, request a fresh image and enter the manual loop.
std::string login_with_captcha(const LoginFlowCallbacks& callbacks);

} // namespace nova
