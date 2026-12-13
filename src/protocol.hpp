#pragma once

#include <string>
#include <vector>

namespace nova {

// Returns the compact inner Sauth object. Throws std::invalid_argument on invalid input.
// All inputs/outputs own their storage; JSON credentials are never included in errors.
std::string normalize_sauth(const std::string& input);

// X19 framing: 16-byte IV | AES-128-CBC ciphertext | key selector.
std::vector<unsigned char> x19_encrypt(const std::string& plain);
std::string x19_decrypt(const std::vector<unsigned char>& frame);

// Conservative format hint only. Decryption accepts legacy selector low nibbles.
bool looks_x19(const std::vector<unsigned char>& frame);

// Recomputes the host user-token signature over the exact plaintext and request path.
std::string dynamic_token(const std::string& path, const std::string& body,
                          const std::string& token = "");

// Changes only sauth_json in a launcher request. A raw Sauth object is also accepted.
// Throws if the shape is unknown, so unrelated requests cannot be silently rewritten.
std::string rewrite_login_body(const std::string& plain, const std::string& sauth);

}  // namespace nova
