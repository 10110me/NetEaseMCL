#include "captcha_ocr.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}
std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
}
int main(int argc, char** argv) {
    try {
        const auto assets = argc > 1 ? std::filesystem::path(argv[1]) : std::filesystem::path("dist/ocr");
        nova::CaptchaOcr ocr(assets);
        require(ocr.available(), ocr.status());
        std::cout << ocr.status() << '\n';
        const char* expected[] = {"tp7y","ktm3","ehe3","4p3x","nvk2","dgcn","kewh","f6mu"};
        for (unsigned i = 0; i < 8; ++i) {
            const std::string file = "tests/ocr/fresh-" + std::to_string(i) + ".png";
            std::ifstream input(file, std::ios::binary);
            require(static_cast<bool>(input), "Missing fixture " + file);
            const std::vector<unsigned char> image{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
            const std::string actual = ocr.recognize(image);
            std::cout << i << ": " << actual << '\n';
            require(lower(actual) == expected[i], "Unexpected recognition for " + file);
        }
        bool threw = false;
        try { (void)ocr.recognize({1,2,3}); } catch (const std::runtime_error&) { threw = true; }
        require(threw, "Invalid image accepted");
        threw = false;
        try { (void)ocr.recognize({}); } catch (const std::runtime_error&) { threw = true; }
        require(threw, "Empty image accepted");
        nova::CaptchaOcr missing("build/missing-ocr-assets");
        require(!missing.available(), "Missing assets reported available");
        require(!missing.status().empty(), "Missing assets had no diagnostic");
        auto moved = std::move(ocr);
        require(moved.available() && !ocr.available(), "Move ownership failed");
        std::cout << "captcha OCR: 8 real fixtures and error paths passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n'; return 1;
    }
}
