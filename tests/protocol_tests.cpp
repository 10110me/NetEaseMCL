#include "../src/protocol.hpp"
#include "../third_party/json.hpp"
#include <openssl/evp.h>
#include <array>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
int assertions = 0;
void check(bool value, const char* message) {
    ++assertions;
    if (!value) throw std::runtime_error(message);
}
template <typename Action> void rejects(Action action, const char* message) {
    ++assertions;
    try { action(); } catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}
std::vector<unsigned char> hex(const std::string& value) {
    std::vector<unsigned char> result;
    for (std::size_t i = 0; i < value.size(); i += 2)
        result.push_back(static_cast<unsigned char>(std::stoul(value.substr(i, 2), nullptr, 16)));
    return result;
}
std::vector<unsigned char> raw_frame(std::vector<unsigned char> plain) {
    const std::string key = "MK6mipwmOUedplb6";
    const std::string iv = "0123456789abcdef";
    auto ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_cbc(), nullptr,
        reinterpret_cast<const unsigned char*>(key.data()), reinterpret_cast<const unsigned char*>(iv.data())) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1) throw std::runtime_error("Fixture AES init failed");
    std::vector<unsigned char> encrypted(plain.size() + 16);
    int count = 0, tail = 0;
    if (EVP_EncryptUpdate(ctx.get(), encrypted.data(), &count, plain.data(), static_cast<int>(plain.size())) != 1 ||
        EVP_EncryptFinal_ex(ctx.get(), encrypted.data() + count, &tail) != 1) throw std::runtime_error("Fixture AES failed");
    encrypted.resize(static_cast<std::size_t>(count + tail));
    std::vector<unsigned char> frame(iv.begin(), iv.end());
    frame.insert(frame.end(), encrypted.begin(), encrypted.end());
    frame.push_back(2);
    return frame;
}
void sauth_tests() {
    const std::string inner = R"({"sdkuid":"123","sessionid":"ticket","login_channel":"4399com","昵称":"测试"})";
    const auto wrapper = nlohmann::json{{"sauth_json", inner}, {"ignored", true}}.dump();
    check(nova::normalize_sauth(inner) == inner, "Raw Sauth changed");
    check(nova::normalize_sauth(wrapper) == inner, "String wrapper not unwrapped");
    check(nlohmann::json::parse(nova::normalize_sauth(nlohmann::json{{"sauth_json", nlohmann::json::parse(inner)}}.dump())) ==
        nlohmann::json::parse(inner), "Object wrapper not unwrapped");
    std::string bom;
    for (unsigned char byte : std::array<unsigned char,3>{0xef, 0xbb, 0xbf}) bom.push_back(static_cast<char>(byte));
    check(nova::normalize_sauth(" " + bom + "  " + wrapper + "  ") == inner, "BOM/whitespace not stripped");
    check(nlohmann::json::parse(nova::normalize_sauth(R"({"userid":123,"sessionid":"ok"})"))["userid"] == 123, "Numeric userid rejected");
    check(nova::normalize_sauth(nlohmann::json(inner).dump()) == inner, "JSON string input rejected");
    rejects([] { nova::normalize_sauth("{}"); }, "Missing identity accepted");
    rejects([] { nova::normalize_sauth(R"({"sdkuid":"123","sessionid":" "})"); }, "Empty session accepted");
    rejects([] { nova::normalize_sauth(R"({"sdkuid":[],"sessionid":"ok"})"); }, "Invalid identity accepted");
    rejects([] { nova::normalize_sauth(R"({"sauth_json":42})"); }, "Invalid wrapper accepted");
    rejects([] { nova::normalize_sauth("[]"); }, "Array accepted");
    rejects([] { nova::normalize_sauth("{broken"); }, "Broken JSON accepted");
    auto deep = nlohmann::json::parse(inner);
    for (int i = 0; i < 8; ++i) deep = nlohmann::json{{"sauth_json", deep}};
    rejects([&] { nova::normalize_sauth(deep.dump()); }, "Deep nesting accepted");
    const std::string request = R"({"device_id":"preserve","sauth_json":"old","count":5,"nested":{"x":true}})";
    const auto rewritten = nlohmann::json::parse(nova::rewrite_login_body(request, inner));
    check(rewritten["device_id"] == "preserve" && rewritten["count"] == 5 && rewritten["nested"]["x"] == true, "Other fields lost");
    check(rewritten["sauth_json"] == inner, "Sauth not rewritten as JSON string");
    check(nova::rewrite_login_body(inner, inner) == inner, "Raw Sauth body unsupported");
    rejects([&] { nova::rewrite_login_body(R"({"device_id":"x"})", inner); }, "Unknown request shape changed");
    rejects([&] { nova::rewrite_login_body("[]", inner); }, "Non-object request changed");
}
void crypto_tests() {
    // Independent .NET Aes CBC/None: plaintext {"a":1}, trailer abcdefghijklmnop, 9 zero bytes.
    const auto fixture = hex("30313233343536373839616263646566722466337DF03567A8CE423F469831431C681EA45343DFCCF14508D281A87C4802");
    check(nova::x19_decrypt(fixture) == R"({"a":1})", "Independent .NET AES fixture mismatch");
    check(nova::looks_x19(fixture), "Valid frame not detected");
    auto legacy = fixture;
    legacy.back() = 0x0f;
    check(nova::x19_decrypt(legacy) == R"({"a":1})", "Legacy selector rejected");
    check(!nova::looks_x19(legacy), "Format hint accepted arbitrary selector");
    auto wrong_key = fixture;
    wrong_key.back() = 0x12;
    rejects([&] { nova::x19_decrypt(wrong_key); }, "Wrong key selector accepted");
    rejects([] { nova::x19_decrypt({}); }, "Empty frame accepted");
    rejects([] { nova::x19_decrypt(std::vector<unsigned char>(32)); }, "Truncated frame accepted");
    auto truncated = fixture;
    truncated.pop_back();
    rejects([&] { nova::x19_decrypt(truncated); }, "Misaligned frame accepted");
    rejects([] { nova::x19_decrypt(raw_frame(std::vector<unsigned char>(16, 0))); }, "Zero trailer accepted");
    rejects([] { nova::x19_decrypt(raw_frame(std::vector<unsigned char>(16, '!'))); }, "Malformed trailer accepted");
    std::string embedded_zero = "ab";
    embedded_zero.insert(1, 1, char(0));
    for (const auto& value : {std::string(), std::string("x"), std::string(16, 'A'), std::string(17, 'B'), std::string("中文 UTF-8 😀"), embedded_zero}) {
        const auto frame = nova::x19_encrypt(value);
        check(nova::looks_x19(frame), "Encrypted frame shape wrong");
        check(nova::x19_decrypt(frame) == value, "Roundtrip mismatch");
        check((frame.back() >> 4) < 15, "Encoder key range mismatch");
    }
    check(nova::x19_encrypt("same") != nova::x19_encrypt("same"), "Random material reused");
    // Independently calculated with Python hashlib.md5 and base64.
    check(nova::dynamic_token("/login-otp", R"({"sauth_json":"{}"})") == "m6vr760haD1tOCkp1", "Empty-token fixture mismatch");
    check(nova::dynamic_token("/authentication/update???", R"({"x":"中文"})", "a1b2c3d4e5f6g7h8") == "aOrre3S4YSzufX3q1", "Known-token fixture mismatch");
    check(nova::dynamic_token("/a?", "") == nova::dynamic_token("/a", ""), "Query trim mismatch");
    check(nova::dynamic_token("/a?x=1", "") != nova::dynamic_token("/a", ""), "Real query lost");
}
}
int main() {
    try {
        sauth_tests(); crypto_tests();
        std::cout << "Protocol tests passed: " << assertions << " assertions" << std::endl;
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Protocol failure after " << assertions << " assertions: " << error.what() << std::endl;
        return 1;
    }
}
