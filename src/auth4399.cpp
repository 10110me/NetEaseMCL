// 4399 OAuth flow adapted from WPFLauncher_Hook (GPL-3.0), commit 28dac89.
#include "auth4399.hpp"
#include "login_flow.hpp"
#include "../third_party/json.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <initializer_list>
#include <limits>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace nova {
namespace {
using Json = nlohmann::json;
constexpr std::size_t kMaxResponse = 2U * 1024U * 1024U;
constexpr char kRedirectUri[] =
    "https://m.4399api.com/openapi/oauth-callback.html?gamekey=44770&game_key=115716";
constexpr wchar_t kUserAgent[] =
    L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    L"(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36";

class InternetHandle {
public:
    explicit InternetHandle(HINTERNET value = nullptr) noexcept : value_(value) {}
    ~InternetHandle() { if (value_) WinHttpCloseHandle(value_); }
    InternetHandle(const InternetHandle&) = delete;
    InternetHandle& operator=(const InternetHandle&) = delete;
    InternetHandle(InternetHandle&& other) noexcept
        : value_(std::exchange(other.value_, nullptr)) {}
    InternetHandle& operator=(InternetHandle&& other) noexcept {
        if (this != &other) {
            if (value_) WinHttpCloseHandle(value_);
            value_ = std::exchange(other.value_, nullptr);
        }
        return *this;
    }
    HINTERNET get() const noexcept { return value_; }
private:
    HINTERNET value_;
};

[[noreturn]] void winhttp_error(const char* phase) {
    const auto code = GetLastError();
    throw std::runtime_error(std::string(phase) + "失败（Windows 错误 " +
                             std::to_string(code) + "）");
}

std::wstring utf16(const std::string& value) {
    if (value.empty()) return {};
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::runtime_error("请求数据过长");
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                          static_cast<int>(value.size()), nullptr, 0);
    if (!count) throw std::runtime_error("请求地址不是有效 UTF-8");
    std::wstring output(static_cast<std::size_t>(count), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), output.data(), count) != count)
        throw std::runtime_error("请求地址转换失败");
    return output;
}

std::string utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw std::runtime_error("服务器返回了无效地址");
    std::string output(static_cast<std::size_t>(count), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), output.data(), count, nullptr, nullptr) != count)
        throw std::runtime_error("服务器地址转换失败");
    return output;
}

std::string random_hex(std::size_t bytes) {
    std::vector<unsigned char> input(bytes);
    if (BCryptGenRandom(nullptr, input.data(), static_cast<ULONG>(input.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        throw std::runtime_error("无法生成登录随机数");
    constexpr char hex[] = "0123456789ABCDEF";
    std::string output;
    output.reserve(bytes * 2U);
    for (const auto ch : input) { output += hex[ch >> 4U]; output += hex[ch & 15U]; }
    return output;
}

std::string form_encode(std::string_view text) {
    constexpr char hex[] = "0123456789ABCDEF";
    std::string output;
    for (const unsigned char ch : text) {
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '~')
            output += static_cast<char>(ch);
        else if (ch == ' ') output += '+';
        else { output += '%'; output += hex[ch >> 4U]; output += hex[ch & 15U]; }
    }
    return output;
}

int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

std::string form_decode(std::string_view value) {
    std::string output;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '+') output += ' ';
        else if (value[i] == '%') {
            if (i + 2U >= value.size() || hex_value(value[i + 1U]) < 0 ||
                hex_value(value[i + 2U]) < 0)
                throw std::runtime_error("OAuth 参数编码无效");
            output += static_cast<char>((hex_value(value[i + 1U]) << 4) | hex_value(value[i + 2U]));
            i += 2U;
        } else output += value[i];
    }
    if (output.find('\0') != std::string::npos)
        throw std::runtime_error("OAuth 参数包含无效字符");
    return output;
}

std::map<std::string, std::string> query_fields(const std::string& url) {
    std::map<std::string, std::string> result;
    const auto question = url.find('?');
    if (question == std::string::npos) return result;
    const auto hash = url.find('#', question);
    const auto query = std::string_view(url).substr(question + 1U,
        hash == std::string::npos ? std::string::npos : hash - question - 1U);
    std::size_t start = 0;
    while (start < query.size()) {
        const auto end = query.find('&', start);
        const auto pair = query.substr(start, end == std::string::npos ? query.size() - start : end - start);
        const auto equals = pair.find('=');
        result[form_decode(pair.substr(0, equals))] = equals == std::string::npos
            ? std::string() : form_decode(pair.substr(equals + 1U));
        if (end == std::string::npos) break;
        start = end + 1U;
    }
    return result;
}

struct ParsedUrl { std::wstring host; std::wstring path; INTERNET_PORT port{}; };

ParsedUrl parse_https_url(const std::string& value) {
    if (value.size() > 16384U || value.find_first_of("\r\n\0", 0, 3) != std::string::npos)
        throw std::runtime_error("登录服务器返回了无效地址");
    const auto wide = utf16(value);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwHostNameLength = static_cast<DWORD>(-1);
    parts.dwUrlPathLength = static_cast<DWORD>(-1);
    parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    parts.dwUserNameLength = static_cast<DWORD>(-1);
    parts.dwPasswordLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(wide.c_str(), static_cast<DWORD>(wide.size()), 0, &parts) ||
        parts.nScheme != INTERNET_SCHEME_HTTPS || parts.nPort != INTERNET_DEFAULT_HTTPS_PORT ||
        parts.dwUserNameLength || parts.dwPasswordLength || !parts.dwHostNameLength)
        throw std::runtime_error("仅支持标准 HTTPS 登录地址");
    ParsedUrl output;
    output.host.assign(parts.lpszHostName, parts.dwHostNameLength);
    std::transform(output.host.begin(), output.host.end(), output.host.begin(),
        [](wchar_t ch) { return ch >= L'A' && ch <= L'Z' ? ch - L'A' + L'a' : ch; });
    output.port = parts.nPort;
    output.path = parts.dwUrlPathLength ? std::wstring(parts.lpszUrlPath, parts.dwUrlPathLength) : L"/";
    if (parts.dwExtraInfoLength) output.path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
    const auto fragment = output.path.find(L'#');
    if (fragment != std::wstring::npos) output.path.resize(fragment);
    return output;
}

void require_host(const std::string& url, const std::wstring& expected) {
    if (parse_https_url(url).host != expected)
        throw std::runtime_error("OAuth 返回了未预期的登录域名");
}

std::wstring base_headers() {
    return L"Accept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\n"
        L"sec-ch-ua: \"Google Chrome\";v=\"129\", \"Chromium\";v=\"129\", \"Not=A?Brand\";v=\"24\"\r\n"
        L"sec-ch-ua-mobile: ?0\r\nsec-ch-ua-platform: \"Windows\"\r\n";
}

std::wstring navigation_headers(const std::string& referer = {}) {
    auto value = base_headers() + L"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
        L"Upgrade-Insecure-Requests: 1\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-User: ?1\r\n";
    value += referer.empty() ? L"Sec-Fetch-Site: none\r\n" : L"Sec-Fetch-Site: cross-site\r\nReferer: " + utf16(referer) + L"\r\n";
    return value;
}

struct Response {
    DWORD status = 0;
    std::vector<unsigned char> bytes;
    std::string location;
    std::string body() const { return std::string(bytes.begin(), bytes.end()); }
};

Json parse_object(const std::string& data, const char* phase) {
    auto parsed = Json::parse(data, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object())
        throw std::runtime_error(std::string(phase) + "返回格式异常，请稍后重试");
    return parsed;
}

std::string scalar_string(const Json& object, const char* key) {
    const auto it = object.find(key);
    if (it == object.end()) return {};
    if (it->is_string()) return it->get<std::string>();
    if (it->is_number_integer() || it->is_number_unsigned()) return it->dump();
    return {};
}

void require_http_success(const Response& response, const char* phase) {
    if (response.status < 200U || response.status >= 300U)
        throw std::runtime_error(std::string(phase) + "失败（HTTP " +
                                 std::to_string(response.status) + "）");
}

void report(const std::function<void(const std::string&)>& log, const char* message) {
    if (log) log(message);
}

// A password form contains sensitive data. Its own buffer is cleared on unwind.
struct FormBuffer {
    std::string value;
    ~FormBuffer() { if (!value.empty()) SecureZeroMemory(value.data(), value.size()); }
    void add(const char* key, const std::string& item) {
        if (!value.empty()) value += '&';
        value += form_encode(key); value += '='; value += form_encode(item);
    }
};

} // namespace

AuthErrorKind classify_4399_rejection(const std::string& body) {
    // JSON may escape the Chinese error text as \uXXXX. Decode strings for
    // classification, while retaining the old exact body match for HTML.
    std::string text = body;
    const auto parsed = Json::parse(body, nullptr, false);
    if (!parsed.is_discarded()) {
        const auto collect = [&text](const auto& self, const Json& item, unsigned depth) -> void {
            if (depth > 8U) return;
            if (item.is_string()) { text += '\n'; text += item.get<std::string>(); }
            else if (item.is_object() || item.is_array()) {
                for (const auto& child : item) self(self, child, depth + 1U);
            }
        };
        collect(collect, parsed, 0U);
    }
    const auto contains = [&text](std::initializer_list<const char*> terms) {
        return std::any_of(terms.begin(), terms.end(), [&text](const char* term) {
            return text.find(term) != std::string::npos;
        });
    };
    if (contains({"密码错误", "密码不正确", "账号或密码错误", "帐号或密码错误",
                  "用户名或密码错误", "用户名不存在", "账号不存在", "帐号不存在"}))
        return AuthErrorKind::CredentialsRejected;
    if (contains({"安全验证", "短信验证", "手机验证", "账号已被锁定", "帐号已被锁定",
                  "账号被封", "帐号被封", "登录过于频繁", "操作过于频繁", "滑块验证"}))
        return AuthErrorKind::SecurityRequired;
    if (contains({"验证码错误", "验证码不正确", "验证码已失效", "验证码已过期", "验证码过期"}))
        return AuthErrorKind::CaptchaRejected;
    return AuthErrorKind::ServerRejected;
}

struct Auth4399::Impl {
    InternetHandle session;
    std::mutex operation_mutex;
    std::string captcha_id;

    Impl() : session(WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0)) {
        if (!session.get()) winhttp_error("初始化 HTTPS 会话");
        if (!WinHttpSetTimeouts(session.get(), 30000, 30000, 30000, 30000))
            winhttp_error("设置登录超时");
        DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
        protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
        if (!WinHttpSetOption(session.get(), WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) {
            protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            if (!WinHttpSetOption(session.get(), WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols)))
                winhttp_error("启用 TLS 1.2");
        }
    }

    Response request(const std::string& url, const wchar_t* method,
                     const std::wstring& headers, const std::string& body = {},
                     bool follow_redirects = true) {
        const auto parsed = parse_https_url(url);
        InternetHandle connection(WinHttpConnect(session.get(), parsed.host.c_str(), parsed.port, 0));
        if (!connection.get()) winhttp_error("连接登录服务器");
        InternetHandle call(WinHttpOpenRequest(connection.get(), method, parsed.path.c_str(),
            nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
        if (!call.get()) winhttp_error("创建登录请求");
        DWORD redirect_policy = follow_redirects ? WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP
                                                 : WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(call.get(), WINHTTP_OPTION_REDIRECT_POLICY,
                              &redirect_policy, sizeof(redirect_policy)))
            winhttp_error("设置登录重定向");
        DWORD max_redirects = 5;
        if (!WinHttpSetOption(call.get(), WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS,
                              &max_redirects, sizeof(max_redirects)))
            winhttp_error("设置重定向次数");
        DWORD decompression = WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE;
        if (!WinHttpSetOption(call.get(), WINHTTP_OPTION_DECOMPRESSION, &decompression, sizeof(decompression)))
            winhttp_error("设置响应解压");
        if (!headers.empty() && !WinHttpAddRequestHeaders(call.get(), headers.c_str(),
            static_cast<DWORD>(headers.size()), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE))
            winhttp_error("设置登录请求头");
        if (body.size() > std::numeric_limits<DWORD>::max()) throw std::runtime_error("登录表单过长");
        const DWORD size = static_cast<DWORD>(body.size());
        if (!WinHttpSendRequest(call.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0,
            body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()), size, size, 0))
            winhttp_error("发送登录请求");
        if (!WinHttpReceiveResponse(call.get(), nullptr)) winhttp_error("接收登录响应");
        Response result;
        DWORD status_size = sizeof(result.status);
        if (!WinHttpQueryHeaders(call.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &result.status, &status_size, WINHTTP_NO_HEADER_INDEX))
            winhttp_error("读取登录状态");
        DWORD location_size = 0;
        if (!WinHttpQueryHeaders(call.get(), WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
            nullptr, &location_size, WINHTTP_NO_HEADER_INDEX)) {
            const auto error = GetLastError();
            if (error == ERROR_INSUFFICIENT_BUFFER && location_size > 0U) {
                if (location_size > 32768U) throw std::runtime_error("登录重定向地址过长");
                std::wstring location(location_size / sizeof(wchar_t), L'\0');
                if (!WinHttpQueryHeaders(call.get(), WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                    location.data(), &location_size, WINHTTP_NO_HEADER_INDEX)) winhttp_error("读取回调地址");
                location.resize(location_size / sizeof(wchar_t));
                while (!location.empty() && location.back() == L'\0') location.pop_back();
                result.location = utf8(location);
            } else if (error != ERROR_WINHTTP_HEADER_NOT_FOUND) {
                winhttp_error("读取回调地址");
            }
        }
        std::array<unsigned char, 16384> buffer{};
        for (;;) {
            DWORD read = 0;
            if (!WinHttpReadData(call.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &read))
                winhttp_error("读取登录响应");
            if (!read) break;
            if (result.bytes.size() > kMaxResponse - read)
                throw std::runtime_error("登录服务器响应过大");
            result.bytes.insert(result.bytes.end(), buffer.begin(), buffer.begin() + read);
        }
        return result;
    }
};

Auth4399::Auth4399() : impl_(std::make_unique<Impl>()) {}
Auth4399::~Auth4399() = default;
Auth4399::Auth4399(Auth4399&&) noexcept = default;
Auth4399& Auth4399::operator=(Auth4399&&) noexcept = default;

Auth4399::Captcha Auth4399::fetch_captcha() {
    if (!impl_) throw std::runtime_error("4399 会话已移动");
    const std::lock_guard<std::mutex> lock(impl_->operation_mutex);
    impl_->captcha_id.clear();
    auto id = random_hex(16);
    const auto response = impl_->request("https://ptlogin.4399.com/ptlogin/captcha.do?captchaId=" + id,
        L"GET", base_headers() + L"Accept: image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8\r\n"
        L"Referer: https://ptlogin.4399.com/\r\nSec-Fetch-Dest: image\r\n"
        L"Sec-Fetch-Mode: no-cors\r\nSec-Fetch-Site: same-origin\r\n");
    require_http_success(response, "获取验证码");
    if (response.bytes.size() < 4U) throw std::runtime_error("验证码图片为空，请重新获取");
    const bool jpeg = response.bytes[0] == 0xffU && response.bytes[1] == 0xd8U;
    const bool png = response.bytes[0] == 0x89U && response.bytes[1] == 'P' && response.bytes[2] == 'N' && response.bytes[3] == 'G';
    const bool gif = response.bytes[0] == 'G' && response.bytes[1] == 'I' && response.bytes[2] == 'F';
    if (!jpeg && !png && !gif) throw std::runtime_error("验证码接口未返回图片，请稍后重试");
    impl_->captcha_id = id;
    return {response.bytes, std::move(id)};
}

std::string Auth4399::login(const std::string& username, const std::string& password,
    const std::string& captcha_code, const std::function<void(const std::string&)>& log,
    const std::function<bool(const SdkCheckResult&)>& verification,
    const std::function<bool()>& cancelled) {
    if (!impl_) throw std::runtime_error("4399 会话已移动");
    std::unique_lock<std::mutex> lock(impl_->operation_mutex);
    const auto check_cancel = [&cancelled] { if (cancelled && cancelled()) throw LoginCancelled(); };
    check_cancel();
    if (username.empty() || password.empty()) throw std::runtime_error("请输入 4399 账号和密码");
    if (username.size() > 1024U || password.size() > 4096U || username.find('\0') != std::string::npos ||
        password.find('\0') != std::string::npos) throw std::runtime_error("账号或密码格式无效");
    if (captcha_code.empty() || captcha_code.size() > 16U ||
        !std::all_of(captcha_code.begin(), captcha_code.end(), [](unsigned char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
        })) throw std::runtime_error("请输入图片中的验证码");
    if (impl_->captcha_id.empty()) throw std::runtime_error("请先获取验证码");
    const auto captcha_id = std::exchange(impl_->captcha_id, {});

    report(log, "正在取得 4399 OAuth 参数…");
    const auto bootstrap = impl_->request(kRedirectUri, L"GET", navigation_headers());
    check_cancel();
    require_http_success(bootstrap, "取得 OAuth 参数");
    const auto bootstrap_json = parse_object(bootstrap.body(), "4399 OAuth");
    const auto oauth_url = scalar_string(bootstrap_json, "result");
    if (oauth_url.empty()) throw std::runtime_error("4399 未返回 OAuth 地址，请刷新验证码重试");
    require_host(oauth_url, L"ptlogin.4399.com");
    const auto query = query_fields(oauth_url);
    const auto field = [&query](const char* key) {
        const auto it = query.find(key); return it == query.end() ? std::string() : it->second;
    };
    const auto client_id = field("client_id");
    const auto oauth_state = field("state");
    if (client_id.empty() || oauth_state.empty())
        throw std::runtime_error("4399 OAuth 参数不完整，请刷新验证码重试");
    const auto priming = impl_->request(oauth_url, L"GET", navigation_headers(kRedirectUri));
    check_cancel();
    require_http_success(priming, "建立 4399 会话");

    FormBuffer form;
    form.add("auth_action", "ORILOGIN"); form.add("bizId", "2100001792");
    form.add("captcha", captcha_code); form.add("captcha_id", captcha_id);
    form.add("client_id", client_id); form.add("isInputRealname", "false");
    form.add("isVaildRealname", "false"); form.add("password", password);
    form.add("redirect_uri", kRedirectUri); form.add("ref", field("ref"));
    form.add("response_type", "TOKEN"); form.add("scope", "basic");
    form.add("sec", "0"); form.add("state", oauth_state); form.add("username", username);
    const auto login_headers = base_headers() +
        L"Accept: application/json, text/plain, */*\r\n"
        L"Content-Type: application/x-www-form-urlencoded\r\n"
        L"Origin: https://ptlogin.4399.com\r\nReferer: https://ptlogin.4399.com/\r\n"
        L"Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Site: same-origin\r\n";
    report(log, "正在提交 4399 登录…");
    Response result;
    for (unsigned attempt = 0; attempt < 20U; ++attempt) {
        check_cancel();
        result = impl_->request("https://ptlogin.4399.com/oauth2/loginAndAuthorize.do?channel=&sdk=op&sdk_version=3.18.0.682",
                                L"POST", login_headers, form.value, false);
        check_cancel();
        if (result.status != 202U) break;
        if (attempt + 1U < 20U) {
            report(log, "4399 服务繁忙，正在重试…");
            for (unsigned tick = 0; tick < 20U; ++tick) { check_cancel(); Sleep(50); }
        }
    }
    if (result.status == 202U) throw std::runtime_error("4399 服务繁忙，请稍后重新获取验证码再试");
    if (result.status >= 400U) require_http_success(result, "4399 登录");
    const auto body = result.body();
    if (classify_4399_rejection(body) == AuthErrorKind::CaptchaRejected)
        throw AuthError(AuthErrorKind::CaptchaRejected, "验证码错误或已过期，请重新获取验证码");
    if (result.location.empty() || (result.status != 302U && result.status != 303U && !body.empty())) {
        const auto kind = classify_4399_rejection(body);
        if (kind == AuthErrorKind::CredentialsRejected)
            throw AuthError(kind, "4399 账号或密码不正确，请修改账号信息后重试");
        if (kind == AuthErrorKind::SecurityRequired)
            throw AuthError(kind, "4399 要求账号安全验证或限制了请求，请完成验证后重试");
        throw AuthError(kind, "4399 未接受登录，请检查账号、密码或账号安全状态后重试");
    }
    auto callback_url = result.location;
    if (!callback_url.empty() && callback_url.front() == '/') callback_url = "https://ptlogin.4399.com" + callback_url;
    const auto callback_host = parse_https_url(callback_url).host;
    if (callback_host != L"m.4399api.com" && callback_host != L"ptlogin.4399.com")
        throw std::runtime_error("4399 返回了未预期的回调域名");
    report(log, "正在读取 4399 登录回调…");
    const auto callback = impl_->request(callback_url, L"GET", navigation_headers("https://ptlogin.4399.com/"));
    check_cancel();
    require_http_success(callback, "4399 登录回调");
    const auto callback_json = parse_object(callback.body(), "4399 回调");
    const auto callback_result = callback_json.find("result");
    if (callback_result == callback_json.end() || !callback_result->is_object())
        throw std::runtime_error("4399 登录回调缺少身份数据");
    const auto uid = scalar_string(*callback_result, "uid");
    const auto state = scalar_string(*callback_result, "state");
    if (uid.empty() || state.empty()) throw std::runtime_error("4399 登录回调缺少凭据");
    Json sauth = {
        {"aim_info", "{\"aim\":\"127.0.0.1\",\"country\":\"CN\",\"tz\":\"+0800\",\"tzid\":\"\"}"},
        {"realname", "{\"realname_type\":2}"}, {"app_channel", "4399com"},
        {"platform", "ad"}, {"client_login_sn", "4399_Gen"}, {"gameid", "x19"},
        {"login_channel", "4399com"}, {"sdk_version", "3.12.2"}, {"sdkuid", uid},
        {"sessionid", state}, {"udid", random_hex(8)}, {"deviceid", "4399_Gen"}
    };
    const auto sauth_text = sauth.dump();
    lock.unlock();
    report(log, "正在向网易 SDK 提交渠道凭据…");
    SdkVerificationCallbacks callbacks;
    // No session lock is held while a human verification window is open.
    callbacks.check = [this](const std::string& exact_sauth) {
        return check_sauth(exact_sauth);
    };
    callbacks.prompt = verification; callbacks.log = log; callbacks.cancelled = cancelled;
    verify_sauth_interactively(sauth_text, callbacks);
    report(log, "4399 渠道凭据已取得，等待启动器完成登录");
    return sauth_text;
}

SdkCheckResult Auth4399::check_sauth(const std::string& sauth) {
    if (!impl_) throw std::runtime_error("4399 会话已移动");
    const std::lock_guard<std::mutex> lock(impl_->operation_mutex);
    if (sauth.empty() || sauth.size() > kMaxResponse) throw std::runtime_error("Sauth 为空或过大");
    parse_object(sauth, "Sauth");
    const auto sdk = impl_->request("https://mgbsdk.matrix.netease.com/x19/sdk/uni_sauth", L"POST",
        base_headers() + L"Accept: application/json\r\nContent-Type: application/json; charset=utf-8\r\n",
        sauth, false);
    const auto result = parse_sdk_check(sdk.body());
    if (result.accepted) require_http_success(sdk, "网易 SDK 渠道校验");
    return result;
}

} // namespace nova
