// Includes implementation solely to exercise private pure transforms. This
// test must never call activate(), deactivate(), recover(), or certificate APIs.
#include "../src/system_integration.cpp"

#include <iostream>
#include <limits>

namespace {
void expect(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template <typename F> void expect_failure(F&& action, const char* message) {
    try { action(); } catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}

std::string utf16_ascii(const std::string& value, bool little) {
    std::string output = little ? std::string("\xff\xfe", 2) : std::string("\xfe\xff", 2);
    for (const char c : value) {
        output.push_back(little ? c : '\0');
        output.push_back(little ? '\0' : c);
    }
    return output;
}

struct MemoryFile {
    std::string bytes;
    std::size_t position = 0;
    DWORD chunk = std::numeric_limits<DWORD>::max();
    int writes = 0;
    int failWrite = -1;
    int zeroWrite = -1;
    bool failRollback = false;
    bool failTruncate = false;
    bool failFlush = false;
    int rewinds = 0;
    bool rewind() { position = 0; ++rewinds; return true; }
    bool write(const char* input, DWORD length, DWORD& count) {
        ++writes;
        count = 0;
        if (writes == failWrite || (failRollback && rewinds > 1)) { SetLastError(ERROR_WRITE_FAULT); return false; }
        if (writes == zeroWrite) return true;
        count = std::min(length, chunk);
        if (position + count > bytes.size()) bytes.resize(position + count);
        bytes.replace(position, count, input, count);
        position += count;
        return true;
    }
    bool truncate() {
        if (failTruncate) { failTruncate = false; SetLastError(ERROR_WRITE_FAULT); return false; }
        bytes.resize(position);
        return true;
    }
    bool flush() {
        if (failFlush) { failFlush = false; SetLastError(ERROR_WRITE_FAULT); return false; }
        return true;
    }
};

void test_write_rollback() {
    const std::string original = "# original\r\n127.0.0.1 localhost\r\n";
    const std::string replacement = "# replacement content\r\n";
    MemoryFile partial{original}; partial.chunk = 3;
    nova::replace_verified_contents(original, replacement, partial);
    expect(partial.bytes == replacement && partial.writes > 1, "short successful writes were not completed");
    for (int failure = 0; failure < 4; ++failure) {
        MemoryFile file{original}; file.chunk = 4;
        if (failure == 0) file.failWrite = 2;
        if (failure == 1) file.zeroWrite = 2;
        if (failure == 2) file.failTruncate = true;
        if (failure == 3) file.failFlush = true;
        expect_failure([&] { nova::replace_verified_contents(original, replacement, file); }, "injected save failure not reported");
        expect(file.bytes == original, "save failure did not roll back exact original bytes");
        expect(file.rewinds == 2, "rollback did not use the original operation owner");
    }
    MemoryFile failed{original}; failed.chunk = 4; failed.failWrite = 2; failed.failRollback = true;
    try { nova::replace_verified_contents(original, replacement, failed); }
    catch (const std::exception& error) {
        expect(std::string(error.what()).find("未清理恢复记录") != std::string::npos, "rollback failure omitted recovery journal requirement");
        return;
    }
    throw std::runtime_error("failed rollback was accepted");
}

void test_cleanup_retry() {
    std::string order;
    bool journal = true;
    bool certificate = true;
    int flushes = 0;
    auto flush = [&] {
        order += 'D';
        if (++flushes == 1) throw std::runtime_error("injected DNS failure");
    };
    auto removeCertificate = [&] { order += 'C'; certificate = false; };
    auto removeState = [&] { order += 'J'; journal = false; };
    expect_failure([&] { nova::finish_cleanup(true, journal, flush, removeCertificate, removeState); }, "DNS failure not reported");
    expect(journal && certificate && order == "D", "DNS failure removed retry state or certificate");
    // The hosts removal from the first call is already complete here.
    nova::finish_cleanup(false, journal, flush, removeCertificate, removeState);
    expect(!journal && !certificate && order == "DDCJ", "DNS not retried before removing journal and certificate");
    order.clear();
    nova::finish_cleanup(false, false, [&] { order += 'D'; }, [] {}, [] {});
    expect(order.empty(), "unowned unchanged hosts unnecessarily flushed");
}

void test_pending_hosts_write() {
    const nova::Json pending{{"hosts_write_pending", true}};
    const std::string original = "# original without terminal newline";
    const std::string full = original + "\n# BEGIN NOVA LOGIN\n127.0.0.1 x19obtcore.nie.netease.com\n# END NOVA LOGIN\n";
    nova::verify_pending_hosts(&pending, original, original);
    nova::verify_pending_hosts(&pending, full, original);
    expect_failure([&] { nova::verify_pending_hosts(&pending, "# partial corrupted bytes", original); }, "markerless partial write was accepted as recovered");
    expect_failure([&] { nova::verify_pending_hosts(&pending, original + "\n# BE", original); }, "partial marker write was accepted as recovered");
    const nova::Json committed{{"hosts_write_pending", false}};
    nova::verify_pending_hosts(&committed, "# allowed independent edit after completed write", original);
}
} // namespace

int main() {
    try {
        test_write_rollback();
        test_cleanup_retry();
        test_pending_hosts_write();
        const std::string plain = "# hosts\r\n127.0.0.1 localhost\r\n";
        const std::vector<std::string> originals = {
            {}, plain, std::string("\xef\xbb\xbf") + plain,
            utf16_ascii(plain, true), utf16_ascii(plain, false),
            "# 中文备注\n127.0.0.1 localhost\n", "# no terminal newline"
        };
        for (const auto& original : originals) {
            auto document = nova::HostsText::decode(original);
            expect(document.encode() == original, "hosts encoding roundtrip failed");
            const auto initial = document.text;
            const bool separator = !initial.empty() && initial.back() != '\n';
            if (separator) document.text += "\r\n";
            document.text += "# BEGIN NOVA LOGIN\r\n127.0.0.1 x19obtcore.nie.netease.com\r\n# END NOVA LOGIN\r\n";
            expect(nova::is_target_mapping(document.text), "added mapping not found");
            document.text = nova::remove_own_block(document.text, separator);
            expect(document.text == initial, "owned block removal lost original text");
            expect(document.encode() == original, "owned block roundtrip lost original bytes");
        }
        expect(nova::is_target_mapping("127.0.0.1 X19OBTCORE.NIE.NETEASE.COM. # test\n"), "case-insensitive mapping missed");
        expect(nova::is_target_mapping("::1 example.test x19obtcore.nie.netease.com\n"), "alias mapping missed");
        expect(!nova::is_target_mapping("# 127.0.0.1 x19obtcore.nie.netease.com\n"), "comment produced mapping");
        expect(!nova::is_target_mapping("127.0.0.1 x19obtcore.nie.netease.com.example\n"), "suffix produced mapping");
        const std::string block = "# BEGIN NOVA LOGIN\n127.0.0.1 x19obtcore.nie.netease.com\n# END NOVA LOGIN\n";
        expect(nova::remove_own_block("# pre\n"+block+"# later\n", false) == "# pre\n# later\n", "independent later edit lost");
        expect_failure([&]{ nova::remove_own_block(block+block, false); }, "duplicate owned blocks accepted");
        expect_failure([]{ nova::remove_own_block("# BEGIN NOVA LOGIN\n", false); }, "partial block accepted");
        expect_failure([]{ nova::remove_own_block("# BEGIN NOVA LOGIN\n# unrelated edit\n# END NOVA LOGIN\n", false); }, "altered owned block removed");
        expect_failure([]{ nova::HostsText::decode(std::string("\xff\xfeX", 3)); }, "odd UTF16 length accepted");
        expect(nova::hash_bytes("0123456789ABCDEF0123456789ABCDEF01234567").size() == 20, "journal hash decoding failed");
        expect_failure([]{ nova::hash_bytes("not-a-hash"); }, "invalid journal hash accepted");
        std::cout << "system_integration pure tests passed; no hosts/certificate mutation performed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
