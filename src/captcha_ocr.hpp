#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace nova {

// Owns the CPU inference session and the dynamically loaded ONNX Runtime.
// The default asset directory is <executable directory>/ocr. Initialization
// failure is reported by status(); recognition throws a credential-free error.
// Inference calls are serialized. Keep this object alive until workers finish.
class CaptchaOcr {
public:
    explicit CaptchaOcr(std::filesystem::path asset_directory = {});
    ~CaptchaOcr();
    CaptchaOcr(CaptchaOcr&&) noexcept;
    CaptchaOcr& operator=(CaptchaOcr&&) noexcept;
    CaptchaOcr(const CaptchaOcr&) = delete;
    CaptchaOcr& operator=(const CaptchaOcr&) = delete;

    bool available() const noexcept;
    std::string status() const;
    std::string recognize(const std::vector<unsigned char>& encoded_image);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nova
