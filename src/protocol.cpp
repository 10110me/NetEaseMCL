#include "protocol.hpp"

#include "../third_party/json.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace nova {
namespace {

using Json = nlohmann::ordered_json;
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using DigestContext = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
constexpr std::size_t kBlock = 16;
constexpr std::size_t kMaxBody = 16 * 1024 * 1024;
constexpr std::array<std::string_view, 16> kKeys{
    "MK6mipwmOUedplb6", "OtEylfId6dyhrfdn", "VNbhn5mvUaQaeOo9", "bIEoQGQYjKd02U0J",
    "fuaJrPwaH2cfXXLP", "LEkdyiroouKQ4XN1", "jM1h27H4UROu427W", "DhReQada7gZybTDk",
    "ZGXfpSTYUvcdKqdY", "AZwKf7MWZrJpGR5W", "amuvbcHw38TcSyPU", "SI4QotspbjhyFdT0",
    "VP4dhjKnDGlSJtbB", "UXDZx4KhZywQ2tcn", "NIK73ZNvNqzva4kd", "WeiW7qU766Q1YQZI"};
constexpr std::string_view kAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

bool ascii_space(unsigned char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

std::string_view trim(std::string_view text) {
    while (!text.empty() && ascii_space(static_cast<unsigned char>(text.front()))) text.remove_prefix(1);
    while (!text.empty() && ascii_space(static_cast<unsigned char>(text.back()))) text.remove_suffix(1);
    return text;
}

Json parse_json(const std::string& text) {
    if (text.size() > kMaxBody) throw std::invalid_argument("JSON input exceeds the 16 MiB limit");
    auto value = trim(text);
    if (value.size() >= 3 && value.substr(0, 3) == std::string_view("\xEF\xBB\xBF", 3))
        value = trim(value.substr(3));
    try {
        return Json::parse(value.begin(), value.end());
    } catch (const Json::exception&) {
        throw std::invalid_argument("Invalid JSON or UTF-8 input");
    }
}

bool identity_value(const Json& value) {
    return (value.is_string() && !trim(value.get_ref<const std::string&>()).empty()) ||
           value.is_number_integer() || value.is_number_unsigned();
}

bool has_identity(const Json& value) {
    if (!value.is_object()) return false;
    for (const auto* key : {"sdkuid", "userid"}) {
        const auto found = value.find(key);
        if (found != value.end() && identity_value(*found)) return true;
    }
    return false;
}

bool has_session(const Json& value) {
    const auto found = value.find("sessionid");
    return found != value.end() && found->is_string() &&
           !trim(found->get_ref<const std::string&>()).empty();
}

std::string random_ascii(std::size_t count) {
    std::string output;
    output.reserve(count);
    while (output.size() < count) {
        std::array<unsigned char, 32> bytes{};
        if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
            throw std::runtime_error("Secure random generation failed");
        for (const auto byte : bytes) {
            // 248 is the largest multiple of 62 below 256.
            if (byte < 248) output.push_back(kAlphabet[byte % kAlphabet.size()]);
            if (output.size() == count) break;
        }
    }
    return output;
}

std::vector<unsigned char> aes_cbc(bool encrypt, const unsigned char* data, std::size_t length,
                                    std::string_view key, const unsigned char* iv) {
    if (length > kMaxBody + 2 * kBlock || length > static_cast<std::size_t>(INT_MAX))
        throw std::invalid_argument("X19 payload exceeds the size limit");
    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context || EVP_CipherInit_ex(context.get(), EVP_aes_128_cbc(), nullptr,
                                    reinterpret_cast<const unsigned char*>(key.data()), iv,
                                    encrypt ? 1 : 0) != 1 ||
        EVP_CIPHER_CTX_set_padding(context.get(), 0) != 1)
        throw std::runtime_error("AES initialization failed");
    std::vector<unsigned char> output(length + kBlock);
    int written = 0;
    int final_written = 0;
    if (EVP_CipherUpdate(context.get(), output.data(), &written, data, static_cast<int>(length)) != 1 ||
        EVP_CipherFinal_ex(context.get(), output.data() + written, &final_written) != 1)
        throw std::runtime_error("AES transformation failed");
    output.resize(static_cast<std::size_t>(written) + static_cast<std::size_t>(final_written));
    return output;
}

std::string md5_hex(std::string_view input) {
    DigestContext context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::array<unsigned char, EVP_MAX_MD_SIZE> hash{};
    unsigned int length = 0;
    if (!context || EVP_DigestInit_ex(context.get(), EVP_md5(), nullptr) != 1 ||
        EVP_DigestUpdate(context.get(), input.data(), input.size()) != 1 ||
        EVP_DigestFinal_ex(context.get(), hash.data(), &length) != 1 || length != 16)
        throw std::runtime_error("Protocol MD5 calculation failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(32);
    for (unsigned int i = 0; i < length; ++i) {
        result.push_back(hex[hash[i] >> 4]);
        result.push_back(hex[hash[i] & 15]);
    }
    return result;
}

}  // namespace

std::string normalize_sauth(const std::string& input) {
    auto value = parse_json(input);
    for (int depth = 0; depth < 4; ++depth) {
        if (value.is_string()) {
            value = parse_json(value.get<std::string>());
            continue;
        }
        if (!value.is_object()) throw std::invalid_argument("Sauth must be a JSON object");
        const auto nested = value.find("sauth_json");
        if (nested == value.end()) break;
        if (!nested->is_string() && !nested->is_object())
            throw std::invalid_argument("sauth_json must contain a JSON string or object");
        // Copy before assigning because the nested value belongs to the old document.
        auto inner = *nested;
        value = std::move(inner);
    }
    if (!value.is_object() || value.contains("sauth_json"))
        throw std::invalid_argument("Sauth wrapper nesting is too deep");
    if (!has_identity(value)) throw std::invalid_argument("Sauth is missing sdkuid or userid");
    if (!has_session(value)) throw std::invalid_argument("Sauth is missing sessionid");
    return value.dump();
}

std::vector<unsigned char> x19_encrypt(const std::string& plain) {
    if (plain.size() > kMaxBody) throw std::invalid_argument("X19 plaintext exceeds the 16 MiB limit");
    const auto padded_length = ((plain.size() + kBlock + kBlock - 1) / kBlock) * kBlock;
    std::vector<unsigned char> padded(padded_length, 0);
    std::copy(plain.begin(), plain.end(), padded.begin());
    const auto trailer = random_ascii(kBlock);
    std::copy(trailer.begin(), trailer.end(), padded.begin() + static_cast<std::ptrdiff_t>(plain.size()));
    const auto iv = random_ascii(kBlock);
    unsigned char random_selector = 0;
    // The source chooses Random.Next(0,15): key 15 is accepted when decoding but not emitted.
    do {
        if (RAND_bytes(&random_selector, 1) != 1) throw std::runtime_error("Secure random generation failed");
    } while (random_selector >= 255);
    const auto selector = static_cast<unsigned char>(((random_selector % 15) << 4) | 2);
    const auto encrypted = aes_cbc(true, padded.data(), padded.size(), kKeys[selector >> 4],
                                   reinterpret_cast<const unsigned char*>(iv.data()));
    std::vector<unsigned char> frame;
    frame.reserve(kBlock + encrypted.size() + 1);
    frame.insert(frame.end(), iv.begin(), iv.end());
    frame.insert(frame.end(), encrypted.begin(), encrypted.end());
    frame.push_back(selector);
    return frame;
}

bool looks_x19(const std::vector<unsigned char>& frame) {
    return frame.size() >= 2 * kBlock + 1 && frame.size() <= kMaxBody + 3 * kBlock + 1 &&
           (frame.size() - kBlock - 1) % kBlock == 0 && (frame.back() & 15) == 2;
}

std::string x19_decrypt(const std::vector<unsigned char>& frame) {
    if (frame.size() < 2 * kBlock + 1 || frame.size() > kMaxBody + 3 * kBlock + 1 ||
        (frame.size() - kBlock - 1) % kBlock != 0)
        throw std::invalid_argument("Invalid X19 frame length");
    // Only the high nibble selects a key in the original implementation.
    const auto plain = aes_cbc(false, frame.data() + kBlock, frame.size() - kBlock - 1,
                               kKeys[frame.back() >> 4], frame.data());
    std::size_t end = plain.size();
    std::size_t zeros = 0;
    while (end > 0 && plain[end - 1] == 0) {
        --end;
        ++zeros;
    }
    if (zeros >= kBlock || end < kBlock) throw std::invalid_argument("Invalid X19 random trailer");
    // The source generator writes exactly sixteen alphanumeric bytes, then at most 15 zeros.
    // Checking that marker prevents malformed ciphertext being silently returned as plaintext.
    for (std::size_t i = end - kBlock; i < end; ++i) {
        if (kAlphabet.find(static_cast<char>(plain[i])) == std::string_view::npos)
            throw std::invalid_argument("Invalid X19 random trailer");
    }
    end -= kBlock;
    return std::string(reinterpret_cast<const char*>(plain.data()), end);
}

std::string dynamic_token(const std::string& path, const std::string& body, const std::string& token) {
    if (path.size() > kMaxBody || body.size() > kMaxBody || token.size() > kMaxBody)
        throw std::invalid_argument("Signature input exceeds the size limit");
    auto normalized_path = path;
    while (!normalized_path.empty() && normalized_path.back() == '?') normalized_path.pop_back();
    const auto hash = md5_hex(md5_hex(token) + body + "0eGsBkhl" + normalized_path);
    std::array<unsigned char, 32> transformed{};
    for (std::size_t i = 0; i < hash.size(); ++i) {
        const auto current = static_cast<unsigned char>(hash[i]);
        const auto next = static_cast<unsigned char>(hash[(i + 1) % hash.size()]);
        transformed[i] = static_cast<unsigned char>(((current << 6) | (next >> 2)) ^ current);
    }
    std::array<unsigned char, 45> encoded{};
    if (EVP_EncodeBlock(encoded.data(), transformed.data(), static_cast<int>(transformed.size())) != 44)
        throw std::runtime_error("Protocol Base64 calculation failed");
    std::string result(reinterpret_cast<const char*>(encoded.data()), 16);
    std::replace(result.begin(), result.end(), '+', 'm');
    std::replace(result.begin(), result.end(), '/', 'o');
    return result + '1';
}

std::string rewrite_login_body(const std::string& plain, const std::string& sauth) {
    const auto normalized = normalize_sauth(sauth);
    auto request = parse_json(plain);
    if (!request.is_object()) throw std::invalid_argument("Login body must be a JSON object");
    if (request.contains("sauth_json")) {
        request["sauth_json"] = normalized;
        return request.dump();
    }
    if (has_identity(request) && has_session(request)) return normalized;
    throw std::invalid_argument("Login body has no sauth_json credential field");
}

}  // namespace nova
