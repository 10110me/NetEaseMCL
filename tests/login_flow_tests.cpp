#include "../src/login_flow.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
int assertions = 0;
void check(bool condition, const char* message) {
    ++assertions;
    if (!condition) throw std::runtime_error(message);
}

template <typename Error, typename Action> void throws(Action action, const char* message) {
    ++assertions;
    try { action(); }
    catch (const Error&) { return; }
    throw std::runtime_error(message);
}

struct Fixture {
    unsigned fetched = 0, recognized = 0, submitted = 0, manual = 0;
    bool cancelled = false;
    std::vector<std::string> logs;
    nova::LoginFlowCallbacks callbacks;

    Fixture() {
        callbacks.fetch_captcha = [this] {
            ++fetched;
            return nova::Auth4399::Captcha{{static_cast<unsigned char>(fetched)}, std::to_string(fetched)};
        };
        callbacks.recognize = [this](const std::vector<unsigned char>& image) {
            ++recognized;
            check(image.at(0) == fetched, "OCR received stale image");
            return "Ab12";
        };
        callbacks.submit = [this](const std::string&) { ++submitted; return "sauth"; };
        callbacks.manual = [this](const nova::Auth4399::Captcha&, const std::string&) {
            ++manual;
            return nova::ManualCaptchaAnswer{nova::ManualCaptchaAnswer::Action::Cancel, {}};
        };
        callbacks.log = [this](const std::string& message) { logs.push_back(message); };
        callbacks.cancelled = [this] { return cancelled; };
    }
};

void success_tests() {
    Fixture fixture;
    check(nova::login_with_captcha(fixture.callbacks) == "sauth", "First OCR success failed");
    check(fixture.fetched == 1U && fixture.recognized == 1U && fixture.submitted == 1U && !fixture.manual,
          "First success did extra work");

    Fixture retry;
    retry.callbacks.submit = [&retry](const std::string&) {
        ++retry.submitted;
        if (retry.submitted < 3U)
            throw nova::AuthError(nova::AuthErrorKind::CaptchaRejected, "captcha error");
        return std::string("third-success");
    };
    check(nova::login_with_captcha(retry.callbacks) == "third-success", "Third OCR success failed");
    check(retry.fetched == 3U && retry.recognized == 3U && retry.submitted == 3U && !retry.manual,
          "Retry count not exactly three");

    Fixture trim;
    trim.callbacks.recognize = [](const auto&) { return std::string(" \tAb12\r\n"); };
    trim.callbacks.submit = [&trim](const std::string& code) {
        ++trim.submitted;
        check(code == "Ab12", "OCR whitespace not trimmed");
        return std::string("trim-success");
    };
    check(nova::login_with_captcha(trim.callbacks) == "trim-success", "Trimmed code failed");
}

void fallback_tests() {
    Fixture fixture;
    fixture.callbacks.submit = [&fixture](const std::string& code) {
        ++fixture.submitted;
        if (fixture.submitted <= 3U)
            throw nova::AuthError(nova::AuthErrorKind::CaptchaRejected, "captcha error");
        check(code == "Manual4", "Manual code not submitted");
        return std::string("manual-success");
    };
    fixture.callbacks.manual = [&fixture](const nova::Auth4399::Captcha& image, const std::string& error) {
        ++fixture.manual;
        check(image.id == "4", "Manual fallback did not fetch a fresh captcha");
        check(!error.empty(), "Manual fallback has no reason");
        return nova::ManualCaptchaAnswer{nova::ManualCaptchaAnswer::Action::Submit, "Manual4"};
    };
    check(nova::login_with_captcha(fixture.callbacks) == "manual-success", "Manual fallback failed");
    check(fixture.fetched == 4U && fixture.recognized == 3U && fixture.submitted == 4U && fixture.manual == 1U,
          "Manual fallback exceeded automatic limit");
    check(!fixture.logs.empty() && fixture.logs.back().find("人工") != std::string::npos,
          "Manual fallback was not logged");

    Fixture unavailable;
    unavailable.callbacks.recognize = [&unavailable](const auto&) -> std::string {
        ++unavailable.recognized;
        throw std::runtime_error("model unavailable, potentially sensitive details");
    };
    throws<nova::LoginCancelled>([&] { nova::login_with_captcha(unavailable.callbacks); }, "Cancel not propagated");
    check(unavailable.fetched == 4U && unavailable.recognized == 3U && unavailable.submitted == 0U &&
          unavailable.manual == 1U, "OCR failures did not reach fallback after three attempts");
    for (const auto& log : unavailable.logs)
        check(log.find("potentially sensitive") == std::string::npos, "OCR exception details leaked into logs");

    Fixture invalid;
    invalid.callbacks.recognize = [&invalid](const auto&) {
        ++invalid.recognized;
        return std::string("????");
    };
    throws<nova::LoginCancelled>([&] { nova::login_with_captcha(invalid.callbacks); }, "Invalid OCR cancel failed");
    check(invalid.recognized == 3U && invalid.submitted == 0U && invalid.manual == 1U,
          "Invalid OCR output was submitted");
}

void manual_tests() {
    Fixture fixture;
    fixture.callbacks.recognize = [&fixture](const auto&) { ++fixture.recognized; return std::string(); };
    fixture.callbacks.manual = [&fixture](const nova::Auth4399::Captcha& captcha, const std::string& error) {
        ++fixture.manual;
        if (fixture.manual == 1U) {
            check(captcha.id == "4", "Initial manual image incorrect");
            return nova::ManualCaptchaAnswer{nova::ManualCaptchaAnswer::Action::Refresh, {}};
        }
        if (fixture.manual == 2U) {
            check(captcha.id == "5", "Manual refresh did not replace image");
            return nova::ManualCaptchaAnswer{nova::ManualCaptchaAnswer::Action::Submit, "?"};
        }
        if (fixture.manual == 3U) {
            check(captcha.id == "5" && !error.empty(), "Invalid manual code consumed captcha");
            return nova::ManualCaptchaAnswer{nova::ManualCaptchaAnswer::Action::Submit, "Wrong"};
        }
        check(captcha.id == "6" && !error.empty(), "Rejected manual captcha not renewed");
        return nova::ManualCaptchaAnswer{nova::ManualCaptchaAnswer::Action::Submit, "Good"};
    };
    fixture.callbacks.submit = [&fixture](const std::string& code) {
        ++fixture.submitted;
        if (code == "Wrong") throw nova::AuthError(nova::AuthErrorKind::CaptchaRejected, "error");
        check(code == "Good", "Unexpected manual submission");
        return std::string("manual-retry-success");
    };
    check(nova::login_with_captcha(fixture.callbacks) == "manual-retry-success", "Manual retry failed");
    check(fixture.fetched == 6U && fixture.recognized == 3U && fixture.submitted == 2U && fixture.manual == 4U,
          "Manual refresh/retry counters wrong");
}

void abort_tests() {
    for (const auto kind : {nova::AuthErrorKind::CredentialsRejected, nova::AuthErrorKind::SecurityRequired,
                            nova::AuthErrorKind::ServerRejected}) {
        Fixture fixture;
        fixture.callbacks.submit = [&fixture, kind](const auto&) -> std::string {
            ++fixture.submitted;
            throw nova::AuthError(kind, "non captcha failure");
        };
        throws<nova::AuthError>([&] { nova::login_with_captcha(fixture.callbacks); }, "Auth error swallowed");
        check(fixture.fetched == 1U && fixture.submitted == 1U && !fixture.manual,
              "Non captcha auth error was retried");
    }
    Fixture network;
    network.callbacks.fetch_captcha = [&network]() -> nova::Auth4399::Captcha {
        ++network.fetched;
        throw std::runtime_error("network failed");
    };
    throws<std::runtime_error>([&] { nova::login_with_captcha(network.callbacks); }, "Fetch error swallowed");
    check(network.fetched == 1U && !network.recognized && !network.manual, "Fetch network error retried");

    Fixture submit_error;
    submit_error.callbacks.submit = [&submit_error](const auto&) -> std::string {
        ++submit_error.submitted;
        throw std::runtime_error("network failed");
    };
    throws<std::runtime_error>([&] { nova::login_with_captcha(submit_error.callbacks); }, "Submit error swallowed");
    check(submit_error.submitted == 1U && !submit_error.manual, "Submit network error retried");

    Fixture cancelled;
    cancelled.cancelled = true;
    throws<nova::LoginCancelled>([&] { nova::login_with_captcha(cancelled.callbacks); }, "Pre-cancel ignored");
    check(!cancelled.fetched && !cancelled.submitted, "Pre-cancel did network work");

    Fixture after_fetch;
    after_fetch.callbacks.fetch_captcha = [&after_fetch] {
        ++after_fetch.fetched;
        after_fetch.cancelled = true;
        return nova::Auth4399::Captcha{{1}, "1"};
    };
    throws<nova::LoginCancelled>([&] { nova::login_with_captcha(after_fetch.callbacks); }, "Fetch cancellation ignored");
    check(!after_fetch.recognized && !after_fetch.submitted, "Cancelled fetch led to submission");

    Fixture after_submit;
    after_submit.callbacks.submit = [&after_submit](const auto&) {
        ++after_submit.submitted;
        after_submit.cancelled = true;
        return std::string("discarded-sauth");
    };
    throws<nova::LoginCancelled>([&] { nova::login_with_captcha(after_submit.callbacks); }, "Submit cancellation ignored");

    Fixture missing;
    missing.callbacks.manual = {};
    throws<std::invalid_argument>([&] { nova::login_with_captcha(missing.callbacks); }, "Missing callback accepted");
}

void classification_tests() {
    using Kind = nova::AuthErrorKind;
    check(nova::classify_4399_rejection("验证码错误") == Kind::CaptchaRejected, "Legacy captcha response changed");
    check(nova::classify_4399_rejection(R"({"message":"\u9a8c\u8bc1\u7801\u9519\u8bef"})") ==
          Kind::CaptchaRejected, "Escaped JSON captcha error not classified");
    check(nova::classify_4399_rejection("验证码已过期") == Kind::CaptchaRejected, "Expired captcha not classified");
    check(nova::classify_4399_rejection("用户名或密码错误") == Kind::CredentialsRejected, "Password rejection missed");
    check(nova::classify_4399_rejection("需要安全验证") == Kind::SecurityRequired, "Security rejection missed");
    check(nova::classify_4399_rejection("登录过于频繁") == Kind::SecurityRequired, "Rate limit rejection missed");
    check(nova::classify_4399_rejection("登录失败，请检查验证码和密码") == Kind::ServerRejected,
          "Ambiguous error incorrectly treated as captcha rejection");
    check(nova::classify_4399_rejection("密码错误，验证码错误") == Kind::CredentialsRejected,
          "Captcha retry overrides explicit password failure");
}
} // namespace

int main() {
    try {
        success_tests();
        fallback_tests();
        manual_tests();
        abort_tests();
        classification_tests();
        std::cout << "login_flow_tests: " << assertions << " assertions passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "login_flow_tests failed: " << error.what() << '\n';
        return 1;
    }
}
