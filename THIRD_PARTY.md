# Third-party sources

- WPFLauncher_Hook, commit 28dac89e8671f4da300bd2e39cfd2400b3178c48,
  https://github.com/daijunhaoMinecraft/WPFLauncher_Hook .
  X19 wire format and 4399 OAuth behavior were ported from its C# sources.
  This project is provided under GPL-3.0-or-later; see LICENSE.
- nlohmann/json 3.11.3, MIT. Vendored at third_party/json.hpp, original license
  at third_party/nlohmann-LICENSE.MIT.
  Header SHA256: 9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6.
- OpenSSL 3.5.2, Apache-2.0, supplied by the user's MSYS2 mingw64 installation.
  The release build links its static libraries. See third_party/OpenSSL-LICENSE.txt.
- GCC libstdc++/libgcc runtime libraries, GCC Runtime Library Exception.

The inspected reference executable and its DLLs are not included or loaded by
this implementation. Its local proxy behavior was used only as a compatibility
reference; no embedded certificate, key, code or account data is redistributed.
