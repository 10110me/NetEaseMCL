#pragma once

#include <functional>
#include <memory>
#include <string>

namespace nova {

// Owns a loopback TLS listener and its bounded worker pool. The callback must
// marshal UI changes to the UI thread. It never receives request bodies.
class LoginProxy {
public:
    using Log = std::function<void(const std::string&)>;
    using LoginFailure = std::function<void(const std::string& sauth)>;

    explicit LoginProxy(Log log = {});
    ~LoginProxy();
    LoginProxy(const LoginProxy&) = delete;
    LoginProxy& operator=(const LoginProxy&) = delete;

    void start(const std::string& sauth, unsigned short port = 8443);
    void stop();
    void set_sauth(const std::string& sauth);
    // Runs on a proxy worker after the original response was sent. Callbacks
    // must post to the UI rather than block or perform network requests. The
    // owning credential string is valid for the callback duration; copy to retain.
    void set_login_failure_callback(LoginFailure callback);
    bool running() const;
    std::string certificate_pem() const;

    // Call before start. The default resolves the production hostname directly
    // through DNS, bypassing hosts; the numeric endpoint prevents recursion.
    void set_upstream_ip(const std::string& ipv4);
    // Explicit endpoint injection also permits a local mock in integration tests.
    void configure_upstream(const std::string& ipv4, unsigned short port,
                            bool tls = true,
                            const std::string& hostname = "x19obtcore.nie.netease.com");

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nova
