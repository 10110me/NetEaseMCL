#pragma once

#include <cstddef>
#include <filesystem>
#include <memory>

namespace nova {

struct EmbeddedBytes {
    const unsigned char* data{};
    std::size_t size{};
};

// Keeps verified runtime files pinned against writes/deletion while ONNX Runtime
// is loaded. Destroy this after unloading all modules from runtime_directory().
// Model/configuration are views into the current EXE's read-only resources.
class BundledOcrAssets {
public:
    explicit BundledOcrAssets(std::filesystem::path cache_root = {});
    ~BundledOcrAssets();
    BundledOcrAssets(BundledOcrAssets&&) noexcept;
    BundledOcrAssets& operator=(BundledOcrAssets&&) noexcept;
    BundledOcrAssets(const BundledOcrAssets&) = delete;
    BundledOcrAssets& operator=(const BundledOcrAssets&) = delete;

    EmbeddedBytes model() const;
    EmbeddedBytes configuration() const;
    const std::filesystem::path& runtime_directory() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nova
