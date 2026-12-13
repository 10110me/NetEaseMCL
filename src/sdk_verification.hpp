#pragma once

#include <functional>
#include <string>

namespace nova {

struct SdkCheckResult {
    bool accepted = false;
    bool can_recheck = false;
    int code = 0;
    std::string message;
    std::string status;
    std::string sms_number;
    std::string sms_content;
};

// Parse the SDK JSON body, independently of HTTP status. Only an explicit
// integer code=200 is accepted; malformed/missing codes fail closed. Visible
// instructions are plain text, and sms fields are extracted only from a valid
// sms: href. No original payload/debug text is included in parser exceptions.
SdkCheckResult parse_sdk_check(const std::string& body);

struct SdkVerificationCallbacks {
    std::function<SdkCheckResult(const std::string&)> check;
    // Called on the login worker. Marshal to the UI thread and return true only
    // after the human explicitly requests a recheck. False means cancellation.
    std::function<bool(const SdkCheckResult&)> prompt;
    std::function<void(const std::string&)> log;
    std::function<bool()> cancelled;
};

// Keep the same Sauth for human-driven SDK rechecks. No polling or automatic
// retry occurs; every rejected business403 requires another explicit prompt.
// A prompt is optional until a403 challenge requires human interaction.
// Throws LoginCancelled on cancellation, AuthError on a terminal rejection.
void verify_sauth_interactively(const std::string& sauth,
                               const SdkVerificationCallbacks& callbacks);

} // namespace nova
