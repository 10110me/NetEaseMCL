#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <winhttp.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "proxy.hpp"
#include "protocol.hpp"
#include "../third_party/json.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace nova {
namespace {
constexpr std::size_t max_header = 32 * 1024;
constexpr std::size_t max_body = 8 * 1024 * 1024;
constexpr unsigned worker_count = 4;
constexpr std::size_t max_clients = 16;
constexpr char production_host[] = "x19obtcore.nie.netease.com";
using Bytes = std::vector<unsigned char>;
using Headers = std::vector<std::pair<std::string, std::string>>;
using Clock = std::chrono::steady_clock;

struct Winsock {
    Winsock() { WSADATA data{}; if (WSAStartup(MAKEWORD(2, 2), &data) != 0) throw std::runtime_error("WSAStartup failed"); }
    ~Winsock() { WSACleanup(); }
};
struct InternetCloser { void operator()(void* h) const noexcept { if (h) WinHttpCloseHandle(h); } };
using Internet = std::unique_ptr<void, InternetCloser>;
using Ssl = std::unique_ptr<SSL, decltype(&SSL_free)>;
using SslContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;

std::string lower(std::string value) {
    for (char& ch : value) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
    return value;
}
std::string trim(std::string_view value) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
    return std::string(value);
}
bool safe_header(std::string_view value) {
    return std::none_of(value.begin(), value.end(), [](unsigned char c) { return c == '\r' || c == '\n' || c == 0; });
}
bool token(std::string_view value) {
    if (value.empty()) return false;
    constexpr std::string_view separators = "()<>@,;:\"/[]?={} \t";
    return std::all_of(value.begin(), value.end(), [&](unsigned char c) { return c > 32 && c < 127 && separators.find(static_cast<char>(c)) == std::string_view::npos; });
}
std::wstring widen_ascii(std::string_view text) {
    std::wstring result; result.reserve(text.size());
    for (unsigned char ch : text) result.push_back(static_cast<wchar_t>(ch));
    return result;
}
std::string narrow_headers(std::wstring_view text) {
    std::string result; result.reserve(text.size());
    for (wchar_t ch : text) {
        if (ch > 255) throw std::runtime_error("Unsupported non-ASCII upstream header");
        result.push_back(static_cast<char>(ch));
    }
    return result;
}
std::string win_error(const char* stage) { return std::string(stage) + " (WinHTTP " + std::to_string(GetLastError()) + ")"; }

bool is_ipv4(const std::string& value) { IN_ADDR address{}; return InetPtonA(AF_INET, value.c_str(), &address) == 1; }
bool loopback_ipv4(const std::string& value) { return value.rfind("127.", 0) == 0 || value == "0.0.0.0"; }
std::string resolve_real_ip() {
    PDNS_RECORDA records = nullptr;
    const DNS_STATUS status = DnsQuery_UTF8(production_host, DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE, nullptr, &records, nullptr);
    std::unique_ptr<DNS_RECORDA, void(*)(DNS_RECORDA*)> owner(records, [](DNS_RECORDA* p) { if (p) DnsRecordListFree(p, DnsFreeRecordList); });
    if (status == ERROR_SUCCESS) {
        for (auto* row = records; row; row = row->pNext) {
            if (row->wType != DNS_TYPE_A) continue;
            IN_ADDR address{}; address.S_un.S_addr = row->Data.A.IpAddress;
            std::array<char, INET_ADDRSTRLEN> buffer{};
            if (InetNtopA(AF_INET, &address, buffer.data(), static_cast<DWORD>(buffer.size())) && !loopback_ipv4(buffer.data())) return buffer.data();
        }
    }
    throw std::runtime_error("Cannot resolve real upstream IPv4 through DNS; check network DNS or configure an upstream IP");
}

void add_extension(X509* cert, int nid, const char* value) {
    X509V3_CTX context{}; X509V3_set_ctx_nodb(&context); X509V3_set_ctx(&context, cert, cert, nullptr, nullptr, 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension(X509V3_EXT_conf_nid(nullptr, &context, nid, value), X509_EXTENSION_free);
    if (!extension || X509_add_ext(cert, extension.get(), -1) != 1) throw std::runtime_error("Certificate extension failed");
}
std::pair<SslContext, std::string> make_tls_context() {
    PkeyContext key_context(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* raw_key = nullptr;
    if (!key_context || EVP_PKEY_keygen_init(key_context.get()) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(key_context.get(), 2048) <= 0 || EVP_PKEY_keygen(key_context.get(), &raw_key) <= 0) throw std::runtime_error("TLS RSA key generation failed");
    Pkey key(raw_key, EVP_PKEY_free);
    Certificate cert(X509_new(), X509_free);
    if (!cert || X509_set_version(cert.get(), 2) != 1) throw std::runtime_error("TLS certificate initialization failed");
    std::array<unsigned char, 16> serial{};
    if (RAND_bytes(serial.data(), static_cast<int>(serial.size())) != 1) throw std::runtime_error("Certificate random serial failed");
    serial.front() &= 0x7f; serial.back() |= 1;
    std::unique_ptr<BIGNUM, decltype(&BN_free)> bn(BN_bin2bn(serial.data(), static_cast<int>(serial.size()), nullptr), BN_free);
    std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> integer(bn ? BN_to_ASN1_INTEGER(bn.get(), nullptr) : nullptr, ASN1_INTEGER_free);
    if (!integer || X509_set_serialNumber(cert.get(), integer.get()) != 1 || !X509_gmtime_adj(X509_getm_notBefore(cert.get()), -300) || !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 30L * 24 * 60 * 60) || X509_set_pubkey(cert.get(), key.get()) != 1) throw std::runtime_error("TLS certificate parameters failed");
    X509_NAME* name = X509_get_subject_name(cert.get());
    if (X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Nova Login Local Proxy"), -1, -1, 0) != 1 || X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(production_host), -1, -1, 0) != 1 || X509_set_issuer_name(cert.get(), name) != 1) throw std::runtime_error("TLS certificate subject failed");
    add_extension(cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    add_extension(cert.get(), NID_key_usage, "critical,digitalSignature,keyEncipherment");
    add_extension(cert.get(), NID_ext_key_usage, "serverAuth");
    add_extension(cert.get(), NID_subject_alt_name, "DNS:x19obtcore.nie.netease.com");
    if (X509_sign(cert.get(), key.get(), EVP_sha256()) <= 0) throw std::runtime_error("TLS certificate signing failed");
    SslContext context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    if (!context || SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) != 1 || SSL_CTX_use_certificate(context.get(), cert.get()) != 1 || SSL_CTX_use_PrivateKey(context.get(), key.get()) != 1 || SSL_CTX_check_private_key(context.get()) != 1) throw std::runtime_error("TLS server context failed");
    SSL_CTX_set_options(context.get(), SSL_OP_NO_COMPRESSION);
    Bio pem(BIO_new(BIO_s_mem()), BIO_free);
    if (!pem || PEM_write_bio_X509(pem.get(), cert.get()) != 1) throw std::runtime_error("TLS certificate PEM failed");
    char* data = nullptr; const long length = BIO_get_mem_data(pem.get(), &data);
    if (length <= 0 || !data) throw std::runtime_error("TLS certificate PEM is empty");
    return {std::move(context), std::string(data, static_cast<std::size_t>(length))};
}

void wait_tls(SSL* ssl, int error, Clock::time_point deadline) {
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) throw std::runtime_error("TLS connection closed or I/O failed");
    auto* active = static_cast<std::atomic<bool>*>(SSL_get_app_data(ssl));
    const SOCKET socket = static_cast<SOCKET>(SSL_get_fd(ssl));
    for (;;) {
        if ((active && !active->load()) || Clock::now() >= deadline) throw std::runtime_error("TLS I/O canceled or deadline exceeded");
        fd_set readable, writable; FD_ZERO(&readable); FD_ZERO(&writable);
        if (error == SSL_ERROR_WANT_READ) FD_SET(socket, &readable); else FD_SET(socket, &writable);
        timeval interval{0, 100000};
        const int available = select(0, &readable, &writable, nullptr, &interval);
        if (available == SOCKET_ERROR) throw std::runtime_error("TLS socket wait failed");
        if (available > 0) return;
    }
}
void tls_handshake(SSL* ssl) {
    const auto deadline = Clock::now() + std::chrono::seconds(10);
    for (;;) { const int result = SSL_accept(ssl); if (result == 1) return; wait_tls(ssl, SSL_get_error(ssl, result), deadline); }
}
void tls_write(SSL* ssl, const unsigned char* bytes, std::size_t size) {
    const auto deadline = Clock::now() + std::chrono::seconds(30);
    while (size) {
        const int count = SSL_write(ssl, bytes, static_cast<int>(std::min<std::size_t>(size, INT_MAX)));
        if (count <= 0) { wait_tls(ssl, SSL_get_error(ssl, count), deadline); continue; }
        bytes += count; size -= static_cast<std::size_t>(count);
    }
}
void tls_write(SSL* ssl, const std::string& value) { tls_write(ssl, reinterpret_cast<const unsigned char*>(value.data()), value.size()); }

class Reader {
public:
    explicit Reader(SSL* ssl) : ssl_(ssl), deadline_(Clock::now() + std::chrono::seconds(30)) {}
    std::string line(std::size_t limit) {
        for (;;) {
            const auto found = std::search(buffer_.begin(), buffer_.end(), crlf.begin(), crlf.end());
            if (found != buffer_.end()) {
                const std::size_t length = static_cast<std::size_t>(found - buffer_.begin());
                if (length > limit) throw std::runtime_error("HTTP line exceeds limit");
                std::string value(buffer_.begin(), found); buffer_.erase(buffer_.begin(), found + 2); return value;
            }
            if (buffer_.size() > limit) throw std::runtime_error("HTTP line exceeds limit");
            fill();
        }
    }
    Bytes exact(std::size_t size) {
        if (size > max_body) throw std::runtime_error("HTTP body exceeds limit");
        Bytes result; result.reserve(size);
        while (result.size() != size) {
            if (buffer_.empty()) fill();
            const auto count = std::min(size - result.size(), buffer_.size());
            result.insert(result.end(), buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count));
            buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count));
        }
        return result;
    }
private:
    void fill() {
        if (Clock::now() > deadline_) throw std::runtime_error("HTTP read deadline exceeded");
        std::array<unsigned char, 8192> bytes{};
        for (;;) {
            const int count = SSL_read(ssl_, bytes.data(), static_cast<int>(bytes.size()));
            if (count <= 0) { wait_tls(ssl_, SSL_get_error(ssl_, count), deadline_); continue; }
            buffer_.insert(buffer_.end(), bytes.begin(), bytes.begin() + count); break;
        }
    }
    static constexpr std::array<unsigned char, 2> crlf{{'\r', '\n'}};
    SSL* ssl_; Bytes buffer_; Clock::time_point deadline_;
};

std::size_t parse_size(const std::string& input, int base) {
    if (input.empty() || input.front() == '-' || input.front() == '+') throw std::runtime_error("Invalid HTTP body size");
    std::size_t used = 0; unsigned long long result = 0;
    try { result = std::stoull(input, &used, base); } catch (...) { throw std::runtime_error("Invalid HTTP body size"); }
    if (used != input.size() || result > max_body) throw std::runtime_error("HTTP body size exceeds limit");
    return static_cast<std::size_t>(result);
}
struct Request { std::string method, target; Headers headers; Bytes body; };
Headers read_headers(Reader& reader) {
    Headers headers; std::size_t total = 0;
    while (true) {
        std::string line = reader.line(max_header); total += line.size() + 2;
        if (total > max_header) throw std::runtime_error("HTTP headers exceed limit");
        if (line.empty()) break;
        const auto colon = line.find(':');
        if (colon == std::string::npos || !token(std::string_view(line).substr(0, colon))) throw std::runtime_error("Malformed HTTP header");
        const auto value = trim(std::string_view(line).substr(colon + 1));
        if (!safe_header(value)) throw std::runtime_error("Invalid HTTP header value");
        headers.emplace_back(line.substr(0, colon), value);
        if (headers.size() > 256) throw std::runtime_error("Too many HTTP headers");
    }
    return headers;
}
Request read_request(SSL* ssl) {
    Reader reader(ssl); Request request; const auto first = reader.line(8192);
    const auto space = first.find(' '), last = first.rfind(' ');
    if (space == std::string::npos || last == space || !token(std::string_view(first).substr(0, space))) throw std::runtime_error("Malformed HTTP request line");
    request.method = first.substr(0, space); request.target = first.substr(space + 1, last - space - 1);
    if (request.target.empty() || request.target.front() != '/' || !safe_header(request.target) || request.target.find(' ') != std::string::npos || (first.substr(last + 1) != "HTTP/1.1" && first.substr(last + 1) != "HTTP/1.0")) throw std::runtime_error("Unsupported HTTP request target or version");
    request.headers = read_headers(reader);
    std::string length; bool chunked = false, expect = false;
    for (const auto& header : request.headers) {
        const auto name = lower(header.first);
        if (name == "content-length") { if (!length.empty() && length != header.second) throw std::runtime_error("Conflicting Content-Length"); length = header.second; }
        if (name == "transfer-encoding") { if (lower(header.second) != "chunked") throw std::runtime_error("Unsupported Transfer-Encoding"); chunked = true; }
        if (name == "expect" && lower(header.second) == "100-continue") expect = true;
    }
    if (chunked && !length.empty()) throw std::runtime_error("Ambiguous HTTP body framing");
    if (expect) tls_write(ssl, "HTTP/1.1 100 Continue\r\n\r\n");
    if (!chunked) { if (!length.empty()) request.body = reader.exact(parse_size(length, 10)); return request; }
    for (;;) {
        auto size_line = reader.line(128); const auto extension = size_line.find(';'); if (extension != std::string::npos) size_line.resize(extension);
        const auto size = parse_size(trim(size_line), 16);
        if (size == 0) { (void)read_headers(reader); break; }
        if (size > max_body - request.body.size()) throw std::runtime_error("Chunked body exceeds limit");
        auto bytes = reader.exact(size); request.body.insert(request.body.end(), bytes.begin(), bytes.end());
        if (!reader.line(0).empty()) throw std::runtime_error("Malformed HTTP chunk terminator");
    }
    return request;
}

std::set<std::string> excluded_headers(const Headers& headers) {
    std::set<std::string> names{"connection", "proxy-connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "content-length", "proxy-authorization", "proxy-authenticate"};
    for (const auto& header : headers) if (lower(header.first) == "connection") {
        std::size_t pos = 0;
        while (pos < header.second.size()) { const auto comma = header.second.find(',', pos); names.insert(lower(trim(std::string_view(header.second).substr(pos, comma == std::string::npos ? std::string::npos : comma - pos)))); if (comma == std::string::npos) break; pos = comma + 1; }
    }
    return names;
}
struct Response { unsigned status = 502; std::string reason = "Bad Gateway"; Headers headers; Bytes body; };
bool failed_login_response(const Response& response) noexcept {
    if (response.status >= 400) return true;
    const auto nonzero_code = [](const std::string& plain) {
        const auto document = nlohmann::json::parse(plain, nullptr, false);
        if (!document.is_object()) return false;
        const auto code = document.find("code");
        // The host response contract is an integer; strings, booleans, doubles,
        // null and absent codes cannot establish a business failure.
        return code != document.end() && code->is_number_integer() && *code != 0;
    };
    try {
        if (nonzero_code(std::string(response.body.begin(), response.body.end()))) return true;
        if (response.body.size() >= 33 && (response.body.size() - 17) % 16 == 0) {
            try { return nonzero_code(x19_decrypt(response.body)); } catch (...) {}
        }
    } catch (...) {}
    return false;
}

std::wstring query_header(HINTERNET request, DWORD info) {
    DWORD bytes = 0;
    if (WinHttpQueryHeaders(request, info, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &bytes, WINHTTP_NO_HEADER_INDEX)) return {};
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes > max_header * sizeof(wchar_t)) throw std::runtime_error("Upstream headers missing or exceed limit");
    std::wstring result(bytes / sizeof(wchar_t), L'\0');
    if (!WinHttpQueryHeaders(request, info, WINHTTP_HEADER_NAME_BY_INDEX, result.data(), &bytes, WINHTTP_NO_HEADER_INDEX)) throw std::runtime_error(win_error("Query upstream headers failed"));
    while (!result.empty() && result.back() == L'\0') result.pop_back();
    return result;
}
Headers parse_response_headers(const std::wstring& raw) {
    const auto text = narrow_headers(raw); Headers result; std::size_t offset = text.find("\r\n");
    if (offset == std::string::npos) return result;
    offset += 2;
    while (offset < text.size()) {
        const auto end = text.find("\r\n", offset); if (end == std::string::npos || end == offset) break;
        const auto line = text.substr(offset, end - offset);
        const auto colon = line.find(':');
        if (colon != std::string::npos && token(std::string_view(line).substr(0, colon))) result.emplace_back(line.substr(0, colon), trim(std::string_view(line).substr(colon + 1)));
        offset = end + 2;
    }
    return result;
}

struct Endpoint { std::string ip, hostname = production_host; unsigned short port = 8443; bool tls = true; };
Response forward(const Request& source, const Endpoint& endpoint) {
    Internet session(WinHttpOpen(L"NovaLogin/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session || !WinHttpSetTimeouts(session.get(), 10000, 10000, 10000, 10000)) throw std::runtime_error(win_error("Create upstream session failed"));
    const auto hostname = widen_ascii(endpoint.hostname), ip = widen_ascii(endpoint.ip), target = widen_ascii(source.target), method = widen_ascii(source.method);
    Internet connection, request;
    const auto open = [&](const std::wstring& server) {
        connection.reset(WinHttpConnect(session.get(), server.c_str(), endpoint.port, 0));
        if (!connection) throw std::runtime_error(win_error("Connect upstream failed"));
        request.reset(WinHttpOpenRequest(connection.get(), method.c_str(), target.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, endpoint.tls ? WINHTTP_FLAG_SECURE : 0));
        if (!request) throw std::runtime_error(win_error("Open upstream request failed"));
    };
    open(hostname);
    // Resolve the original TLS hostname to our retained numeric address without
    // changing Host, SNI or certificate-name validation (Windows option 165).
    if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_RESOLUTION_HOSTNAME, const_cast<wchar_t*>(ip.c_str()), static_cast<DWORD>((ip.size() + 1) * sizeof(wchar_t)))) {
        // Windows 10 builds such as 19045 do not implement option 165 and fail
        // with ERROR_WINHTTP_INVALID_OPTION. Fall back to connecting to the
        // retained numeric address while keeping the original Host header and
        // ignoring only the certificate CN mismatch.
        request.reset();
        connection.reset();
        open(ip);
        if (endpoint.tls) {
            DWORD security = SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
            if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_SECURITY_FLAGS, &security, sizeof(security)))
                throw std::runtime_error(win_error("Set upstream certificate flags failed"));
        }
    }
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
    if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled))) throw std::runtime_error(win_error("Set upstream redirect policy failed"));
    auto excluded = excluded_headers(source.headers); excluded.insert("host"); excluded.insert("expect");
    std::wstring headers = L"Host: " + hostname + L":" + std::to_wstring(endpoint.port) + L"\r\n";
    for (const auto& header : source.headers) if (!excluded.count(lower(header.first))) headers += widen_ascii(header.first + ": " + header.second + "\r\n");
    headers += L"Connection: close\r\n";
    if (!WinHttpSendRequest(request.get(), headers.c_str(), static_cast<DWORD>(headers.size()), source.body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<unsigned char*>(source.body.data()), static_cast<DWORD>(source.body.size()), static_cast<DWORD>(source.body.size()), 0) || !WinHttpReceiveResponse(request.get(), nullptr)) throw std::runtime_error(win_error("Upstream request failed"));
    Response result; DWORD code = 0, code_size = sizeof(code);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &code_size, WINHTTP_NO_HEADER_INDEX)) throw std::runtime_error(win_error("Upstream status failed"));
    result.status = code; result.reason = narrow_headers(query_header(request.get(), WINHTTP_QUERY_STATUS_TEXT));
    if (result.reason.empty() || !safe_header(result.reason)) result.reason = "Response";
    result.headers = parse_response_headers(query_header(request.get(), WINHTTP_QUERY_RAW_HEADERS_CRLF));
    const auto deadline = Clock::now() + std::chrono::seconds(30);
    std::array<unsigned char, 16384> buffer{};
    for (;;) {
        if (Clock::now() > deadline) throw std::runtime_error("Upstream body deadline exceeded");
        DWORD count = 0;
        if (!WinHttpReadData(request.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &count)) throw std::runtime_error(win_error("Read upstream body failed"));
        if (!count) break;
        if (count > max_body - result.body.size()) throw std::runtime_error("Upstream body exceeds limit");
        result.body.insert(result.body.end(), buffer.begin(), buffer.begin() + count);
    }
    return result;
}
void send_response(SSL* ssl, const Response& response, bool head) {
    std::string headers = "HTTP/1.1 " + std::to_string(response.status) + " " + response.reason + "\r\n";
    const auto excluded = excluded_headers(response.headers);
    for (const auto& header : response.headers) if (!excluded.count(lower(header.first)) && safe_header(header.second)) headers += header.first + ": " + header.second + "\r\n";
    headers += "Content-Length: " + std::to_string(response.body.size()) + "\r\nConnection: close\r\n\r\n";
    tls_write(ssl, headers); if (!head && !response.body.empty()) tls_write(ssl, response.body.data(), response.body.size());
}
} // namespace

struct LoginProxy::Impl {
    explicit Impl(Log callback) : log(std::move(callback)), context(nullptr, SSL_CTX_free) {}
    Winsock winsock; Log log;
    std::atomic<bool> active{false};
    mutable std::mutex state_mutex; std::mutex lifecycle_mutex, clients_mutex;
    std::condition_variable ready; std::deque<SOCKET> queue; std::set<SOCKET> clients;
    std::vector<std::thread> workers; std::thread accept_thread;
    SOCKET listener = INVALID_SOCKET;
    SslContext context; std::string pem, sauth; Endpoint endpoint; LoginFailure login_failure;

    void emit(const std::string& message) noexcept { try { if (log) log(message); } catch (...) {} }
    void notify_login_failure(const std::string& used_sauth) noexcept {
        try {
            LoginFailure callback;
            { std::lock_guard<std::mutex> lock(state_mutex); callback = login_failure; }
            if (callback) callback(used_sauth);
        } catch (...) { /* Callback failure must never alter an already sent response. */ }
    }
    void release_client(SOCKET socket) noexcept {
        { std::lock_guard<std::mutex> lock(clients_mutex); clients.erase(socket); }
        shutdown(socket, SD_BOTH); closesocket(socket);
    }
    void handle(SOCKET socket) {
        Ssl ssl(SSL_new(context.get()), SSL_free);
        if (!ssl || SSL_set_fd(ssl.get(), static_cast<int>(socket)) != 1) return;
        SSL_set_app_data(ssl.get(), &active);
        tls_handshake(ssl.get());
        try {
            Request request = read_request(ssl.get());
            const auto query = request.target.find('?');
            std::string used_sauth;
            if (request.target.substr(0, query) == "/login-otp") {
                if (request.method != "POST") throw std::runtime_error("Login endpoint requires POST");
                for (const auto& header : request.headers) if (lower(header.first) == "content-encoding" && lower(header.second) != "identity") throw std::runtime_error("Compressed login request is unsupported");
                std::string selected; { std::lock_guard<std::mutex> lock(state_mutex); selected = sauth; }
                used_sauth = selected;
                bool encrypted = false;
                std::string updated;
                // An IV can begin with '{', and valid plaintext can have the
                // same length as a frame. Confirm both decryption and JSON shape
                // rather than classifying by a single byte or length alone.
                if (request.body.size() >= 33 && (request.body.size() - 17) % 16 == 0) {
                    try { updated = rewrite_login_body(x19_decrypt(request.body), selected); encrypted = true; }
                    catch (const std::exception&) {}
                }
                if (!encrypted) updated = rewrite_login_body(std::string(request.body.begin(), request.body.end()), selected);
                request.body = encrypted ? x19_encrypt(updated) : Bytes(updated.begin(), updated.end());
                const bool has_signature = std::any_of(request.headers.begin(), request.headers.end(), [](const auto& h) { return lower(h.first) == "user-token"; });
                if (has_signature) {
                    request.headers.erase(std::remove_if(request.headers.begin(), request.headers.end(), [](const auto& h) { return lower(h.first) == "user-token"; }), request.headers.end());
                    request.headers.emplace_back("user-token", dynamic_token(request.target, updated, ""));
                }
                emit("已替换登录请求中的 Sauth，正在转发到原服务器");
            }
            const auto response = forward(request, endpoint);
            send_response(ssl.get(), response, request.method == "HEAD");
            if (request.target.substr(0, query) == "/login-otp") {
                emit("原服务器登录响应 HTTP " + std::to_string(response.status) + " 已转回启动器");
                if (failed_login_response(response)) notify_login_failure(used_sauth);
            }
        } catch (const std::exception& error) {
            emit(std::string("代理请求失败：") + error.what());
            try {
                Response response; response.headers.emplace_back("Content-Type", "application/json; charset=utf-8");
                constexpr char body[] = "{\"error\":\"Local login proxy could not forward this request\"}";
                response.body.assign(body, body + sizeof(body) - 1); send_response(ssl.get(), response, false);
            } catch (...) {}
        }
        // No blocking close_notify wait: every HTTP response explicitly closes.
    }
    void worker() noexcept {
        while (true) {
            SOCKET socket = INVALID_SOCKET;
            {
                std::unique_lock<std::mutex> lock(clients_mutex); ready.wait(lock, [&] { return !active.load() || !queue.empty(); });
                if (queue.empty()) return;
                socket = queue.front(); queue.pop_front();
            }
            if (active.load()) { try { handle(socket); } catch (...) { emit("代理连接处理失败"); } }
            release_client(socket);
        }
    }
    void accept_loop(SOCKET listening) noexcept {
        while (active.load()) {
            fd_set readable; FD_ZERO(&readable); FD_SET(listening, &readable);
            timeval interval{0, 200000};
            const int available = select(0, &readable, nullptr, nullptr, &interval);
            if (!active.load()) break;
            if (available == 0) continue;
            if (available == SOCKET_ERROR) { if (active.load()) emit("代理监听等待失败"); break; }
            SOCKET socket = accept(listening, nullptr, nullptr);
            if (socket == INVALID_SOCKET) {
                if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
                if (active.load()) emit("代理接收连接失败");
                break;
            }
            u_long nonblocking = 1;
            if (ioctlsocket(socket, FIONBIO, &nonblocking) != 0) { closesocket(socket); continue; }
            DWORD timeout = 10000;
            if (setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) != 0 || setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) != 0) { closesocket(socket); continue; }
            {
                std::lock_guard<std::mutex> lock(clients_mutex);
                if (!active.load() || clients.size() >= max_clients) { closesocket(socket); continue; }
                clients.insert(socket); queue.push_back(socket);
            }
            ready.notify_one();
        }
    }
    void stop_locked() {
        active.store(false);
        if (listener != INVALID_SOCKET) { shutdown(listener, SD_BOTH); closesocket(listener); listener = INVALID_SOCKET; }
        { std::lock_guard<std::mutex> lock(clients_mutex); for (SOCKET socket : clients) shutdown(socket, SD_BOTH); }
        ready.notify_all();
        if (accept_thread.joinable()) accept_thread.join();
        for (auto& thread : workers) if (thread.joinable()) thread.join();
        workers.clear(); queue.clear(); context.reset();
    }
};

LoginProxy::LoginProxy(Log log) : impl_(std::make_unique<Impl>(std::move(log))) {}
LoginProxy::~LoginProxy() { stop(); }
void LoginProxy::start(const std::string& sauth, unsigned short port) {
    const auto normalized = normalize_sauth(sauth);
    if (!port) throw std::invalid_argument("Proxy port must not be zero");
    std::lock_guard<std::mutex> lifecycle(impl_->lifecycle_mutex);
    if (impl_->active.load()) throw std::runtime_error("Proxy is already running");
    if (impl_->endpoint.ip.empty()) impl_->endpoint.ip = resolve_real_ip();
    auto tls = make_tls_context(); impl_->context = std::move(tls.first);
    { std::lock_guard<std::mutex> state(impl_->state_mutex); impl_->sauth = normalized; impl_->pem = std::move(tls.second); }
    impl_->listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (impl_->listener == INVALID_SOCKET) throw std::runtime_error("Proxy socket creation failed");
    BOOL exclusive = TRUE;
    if (setsockopt(impl_->listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0) { impl_->stop_locked(); throw std::runtime_error("Proxy exclusive socket setup failed"); }
    u_long nonblocking = 1;
    if (ioctlsocket(impl_->listener, FIONBIO, &nonblocking) != 0) { impl_->stop_locked(); throw std::runtime_error("Proxy nonblocking listener setup failed"); }
    sockaddr_in address{}; address.sin_family = AF_INET; address.sin_port = htons(port); address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(impl_->listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR || listen(impl_->listener, 16) == SOCKET_ERROR) { impl_->stop_locked(); throw std::runtime_error("Proxy port is occupied or cannot be bound"); }
    impl_->active.store(true);
    try {
        for (unsigned i = 0; i < worker_count; ++i) impl_->workers.emplace_back([this] { impl_->worker(); });
        const SOCKET listening = impl_->listener;
        impl_->accept_thread = std::thread([this, listening] { impl_->accept_loop(listening); });
    } catch (...) { impl_->stop_locked(); throw; }
}
void LoginProxy::stop() { if (impl_) { std::lock_guard<std::mutex> lock(impl_->lifecycle_mutex); impl_->stop_locked(); } }
void LoginProxy::set_sauth(const std::string& sauth) { const auto normalized = normalize_sauth(sauth); std::lock_guard<std::mutex> lock(impl_->state_mutex); impl_->sauth = normalized; }
void LoginProxy::set_login_failure_callback(LoginFailure callback) { std::lock_guard<std::mutex> lock(impl_->state_mutex); impl_->login_failure = std::move(callback); }
bool LoginProxy::running() const { return impl_->active.load(); }
std::string LoginProxy::certificate_pem() const { std::lock_guard<std::mutex> lock(impl_->state_mutex); return impl_->pem; }
void LoginProxy::set_upstream_ip(const std::string& ipv4) { configure_upstream(ipv4, 8443, true, production_host); }
void LoginProxy::configure_upstream(const std::string& ipv4, unsigned short port, bool tls, const std::string& hostname) {
    if (!is_ipv4(ipv4) || !port || hostname.empty() || !safe_header(hostname) || hostname.find_first_of(" /\\") != std::string::npos) throw std::invalid_argument("Invalid upstream endpoint");
    std::lock_guard<std::mutex> lock(impl_->lifecycle_mutex);
    if (impl_->active.load()) throw std::runtime_error("Stop proxy before changing upstream endpoint");
    impl_->endpoint = Endpoint{ipv4, hostname, port, tls};
}
} // namespace nova
