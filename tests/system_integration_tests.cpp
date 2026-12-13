// Includes implementation solely to exercise private pure transforms. This
// test must never call activate(), deactivate(), recover(), or certificate APIs.
#include "../src/system_integration.cpp"

#include <iostream>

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
} // namespace

int main() {
    try {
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
