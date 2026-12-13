#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <string>
#include <vector>
#include "account_store.hpp"
#include "login_flow.hpp"
#include "sdk_verification.hpp"

namespace nova::ui {

// UI-thread calls. The caller owns owner/font and keeps both alive until return.
// Changes the supplied account only after validation and a Save click.
bool edit_account(HWND owner, HFONT font, Account& account, bool view_only = false);
ManualCaptchaAnswer manual_captcha(HWND owner, HFONT font,
    const std::vector<unsigned char>& image, const std::string& previous_error);
// Displays the provider challenge for the person to complete using their phone.
// true means the person explicitly requested another server check. No network,
// SMS, clipboard or URL operations are performed by this dialog.
bool security_verification(HWND owner, HFONT font, const SdkCheckResult& check);
// Ends the currently open Nova modal as Cancel. Safe when no dialog is open.
void cancel_active_dialog() noexcept;

} // namespace nova::ui
