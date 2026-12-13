#include "login_flow.hpp"

#include <algorithm>
#include <cctype>

namespace nova {
namespace {

void check_cancelled(const LoginFlowCallbacks& callbacks) {
    if (callbacks.cancelled && callbacks.cancelled()) throw LoginCancelled();
}

void report(const LoginFlowCallbacks& callbacks, const std::string& message) {
    if (callbacks.log) callbacks.log(message);
}

std::string clean_code(std::string code) {
    const auto is_space = [](unsigned char ch) { return std::isspace(ch) != 0; };
    code.erase(code.begin(), std::find_if_not(code.begin(), code.end(), is_space));
    code.erase(std::find_if_not(code.rbegin(), code.rend(), is_space).base(), code.end());
    return code;
}

bool valid_code(const std::string& code) {
    return !code.empty() && code.size() <= 16U &&
        std::all_of(code.begin(), code.end(), [](unsigned char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') ||
                   (ch >= 'a' && ch <= 'z');
        });
}

Auth4399::Captcha fetch(const LoginFlowCallbacks& callbacks) {
    check_cancelled(callbacks);
    auto captcha = callbacks.fetch_captcha();
    check_cancelled(callbacks);
    if (captcha.image.empty()) throw std::runtime_error("验证码图片为空，请重试");
    return captcha;
}

std::string submit(const LoginFlowCallbacks& callbacks, const std::string& code) {
    check_cancelled(callbacks);
    auto sauth = callbacks.submit(code);
    check_cancelled(callbacks);
    if (sauth.empty()) throw std::runtime_error("4399 登录没有返回 Sauth");
    return sauth;
}

} // namespace

std::string login_with_captcha(const LoginFlowCallbacks& callbacks) {
    if (!callbacks.fetch_captcha || !callbacks.recognize || !callbacks.submit || !callbacks.manual)
        throw std::invalid_argument("验证码登录回调不完整");
    std::string previous_error;
    for (unsigned attempt = 1; attempt <= 3U; ++attempt) {
        check_cancelled(callbacks);
        report(callbacks, "正在自动识别验证码（" + std::to_string(attempt) + "/3）…");
        const auto captcha = fetch(callbacks);
        std::string code;
        try {
            check_cancelled(callbacks);
            code = clean_code(callbacks.recognize(captcha.image));
            check_cancelled(callbacks);
            if (!valid_code(code)) throw std::runtime_error("OCR 未返回有效验证码");
        } catch (const LoginCancelled&) {
            throw;
        } catch (const std::exception&) {
            check_cancelled(callbacks);
            previous_error = "自动识别未取得有效验证码";
            report(callbacks, previous_error + "（" + std::to_string(attempt) + "/3）");
            continue;
        }
        try {
            return submit(callbacks, code);
        } catch (const AuthError& error) {
            check_cancelled(callbacks);
            if (error.kind() != AuthErrorKind::CaptchaRejected) throw;
            previous_error = "服务器未接受自动识别的验证码";
            report(callbacks, previous_error + "（" + std::to_string(attempt) + "/3）");
        }
    }

    report(callbacks, "自动识别三次未通过，已转为人工识别");
    auto captcha = fetch(callbacks);
    previous_error = "自动识别三次未通过，请输入图片中的验证码";
    for (;;) {
        check_cancelled(callbacks);
        const auto answer = callbacks.manual(captcha, previous_error);
        check_cancelled(callbacks);
        if (answer.action == ManualCaptchaAnswer::Action::Cancel) throw LoginCancelled();
        if (answer.action == ManualCaptchaAnswer::Action::Refresh) {
            captcha = fetch(callbacks);
            previous_error.clear();
            continue;
        }
        const auto code = clean_code(answer.code);
        if (!valid_code(code)) {
            previous_error = "请输入图片中的英文字母或数字";
            continue; // No submission: this captcha is still unused.
        }
        try {
            return submit(callbacks, code);
        } catch (const AuthError& error) {
            check_cancelled(callbacks);
            if (error.kind() != AuthErrorKind::CaptchaRejected) throw;
            previous_error = "验证码错误，已换一张图片，请重新输入";
            report(callbacks, previous_error);
            captcha = fetch(callbacks);
        }
    }
}

} // namespace nova
