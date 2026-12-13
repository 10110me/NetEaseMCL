#include "proxy.hpp"
#include "protocol.hpp"

#include <chrono>
#include <atomic>
#include <condition_variable>
#include <fstream>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>

int main(int argc, char** argv) {
    try {
        if (argc != 3) throw std::runtime_error("usage: proxy_integration proxyPort upstreamPort");
        const auto proxy_port = std::stoul(argv[1]);
        const auto upstream_port = std::stoul(argv[2]);
        if (proxy_port == 0 || proxy_port > 65535 || upstream_port == 0 || upstream_port > 65535) throw std::runtime_error("invalid test port");
        const std::string replacement = R"({"sdkuid":"fixture-new-user","sessionid":"fixture-new-session","login_channel":"4399com","display":"测试账户"})";
        const std::string original = R"({"sauth_json":"{\"sdkuid\":\"fixture-old\",\"sessionid\":\"fixture-old-session\"}","unchanged":{"unicode":"保持原样","n":17}})";
        const auto encrypted = nova::x19_encrypt(original);
        {
            std::ofstream file("build/proxy-fixture.bin", std::ios::binary);
            file.write(reinterpret_cast<const char*>(encrypted.data()), static_cast<std::streamsize>(encrypted.size()));
            if (!file) throw std::runtime_error("cannot write encrypted fixture");
        }
        const std::string replacement_two = R"({"sdkuid":"fixture-second-user","sessionid":"fixture-second-session","login_channel":"4399com"})";
        {
            const auto encrypted_failure = nova::x19_encrypt(R"({"code":403,"message":"fixture SMS verification required"})");
            std::ofstream file("build/proxy-response-fixture.bin", std::ios::binary);
            file.write(reinterpret_cast<const char*>(encrypted_failure.data()), static_cast<std::streamsize>(encrypted_failure.size()));
            if (!file) throw std::runtime_error("cannot write encrypted response fixture");
        }
        std::mutex failure_mutex;
        std::condition_variable failure_ready;
        unsigned failures = 0;
        bool first_identity = true, second_identity = true;
        nova::LoginProxy proxy([](const std::string& line) { std::cerr << line << std::endl; });
        proxy.set_login_failure_callback([&](const std::string& used) {
            unsigned count;
            {
                std::lock_guard<std::mutex> lock(failure_mutex);
                count = ++failures;
                if (count <= 2) first_identity = first_identity && used == nova::normalize_sauth(replacement);
                else second_identity = second_identity && used == nova::normalize_sauth(replacement_two);
            }
            // Exercise setter reentrancy: callback must run outside proxy locks.
            if (count == 1) proxy.set_sauth(replacement_two);
            failure_ready.notify_all();
            if (count == 3) throw std::runtime_error("synthetic callback exception");
        });
        proxy.configure_upstream("127.0.0.1", static_cast<unsigned short>(upstream_port), false);
        proxy.start(replacement, static_cast<unsigned short>(proxy_port));
        {
            std::ofstream file("build/proxy-certificate.pem", std::ios::binary);
            file << proxy.certificate_pem();
            if (!file) throw std::runtime_error("cannot write test certificate");
        }
        std::cout << "READY" << std::endl;
        std::string command;
        while (std::getline(std::cin, command) && command != "STOP") {
            if (command.rfind("WAIT ", 0) == 0) {
                const auto expected = std::stoul(command.substr(5));
                std::unique_lock<std::mutex> lock(failure_mutex);
                if (!failure_ready.wait_for(lock, std::chrono::seconds(5), [&] { return failures >= expected; })) throw std::runtime_error("callback notification deadline exceeded");
                std::cout << "FAILURES " << failures << " FIRST_IDENTITY " << first_identity << " SECOND_IDENTITY " << second_identity << std::endl;
            } else if (command == "STATS") {
                std::lock_guard<std::mutex> lock(failure_mutex);
                std::cout << "FAILURES " << failures << " FIRST_IDENTITY " << first_identity << " SECOND_IDENTITY " << second_identity << std::endl;
            }
        }
        const auto before = std::chrono::steady_clock::now();
        proxy.stop();
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - before).count();
        if (proxy.running()) throw std::runtime_error("stop did not clear running state");
        std::cout << "STOPPED " << elapsed << std::endl;
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl; return 1;
    }
}
