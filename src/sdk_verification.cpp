#include "sdk_verification.hpp"
#include "login_flow.hpp"
#include "../third_party/json.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <limits>
#include <optional>
#include <string_view>
#include <utility>

namespace nova {
namespace {
using Json = nlohmann::json;
constexpr std::size_t kMaxBody = 2U * 1024U * 1024U;
constexpr std::size_t kMaxText = 16384U;

[[noreturn]] void invalid_response() {
    throw std::runtime_error("网易 SDK 返回格式异常，请稍后重试");
}

char lower_ascii(char ch) {
    return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch - 'A' + 'a') : ch;
}

std::string lower_ascii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](char ch) { return lower_ascii(ch); });
    return value;
}

bool ascii_space(unsigned char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f';
}

std::string trim(std::string value) {
    const auto nonspace = [](unsigned char ch) { return !ascii_space(ch); };
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), nonspace));
    value.erase(std::find_if(value.rbegin(), value.rend(), nonspace).base(), value.end());
    return value;
}

void append_utf8(std::string& result, std::uint32_t value) {
    if (!value || value > 0x10ffffU || (value >= 0xd800U && value <= 0xdfffU)) return;
    if (value < 0x80U) result += static_cast<char>(value);
    else if (value < 0x800U) {
        result += static_cast<char>(0xc0U | (value >> 6U));
        result += static_cast<char>(0x80U | (value & 0x3fU));
    } else if (value < 0x10000U) {
        result += static_cast<char>(0xe0U | (value >> 12U));
        result += static_cast<char>(0x80U | ((value >> 6U) & 0x3fU));
        result += static_cast<char>(0x80U | (value & 0x3fU));
    } else {
        result += static_cast<char>(0xf0U | (value >> 18U));
        result += static_cast<char>(0x80U | ((value >> 12U) & 0x3fU));
        result += static_cast<char>(0x80U | ((value >> 6U) & 0x3fU));
        result += static_cast<char>(0x80U | (value & 0x3fU));
    }
}

int digit_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

std::string decode_entities(std::string_view source) {
    std::string result;
    result.reserve(source.size());
    for (std::size_t pos = 0; pos < source.size(); ++pos) {
        if (source[pos] != '&') { result += source[pos]; continue; }
        const auto end = source.find(';', pos + 1U);
        if (end == std::string_view::npos || end - pos > 16U) { result += '&'; continue; }
        const auto entity = source.substr(pos + 1U, end - pos - 1U);
        std::string decoded;
        if (entity == "amp") decoded = "&";
        else if (entity == "lt") decoded = "<";
        else if (entity == "gt") decoded = ">";
        else if (entity == "quot") decoded = "\"";
        else if (entity == "apos" || entity == "#39") decoded = "'";
        else if (entity == "nbsp") decoded = " ";
        else if (!entity.empty() && entity.front() == '#') {
            std::size_t at = 1U;
            const unsigned base = at < entity.size() && (entity[at] == 'x' || entity[at] == 'X') ? 16U : 10U;
            if (base == 16U) ++at;
            std::uint32_t value = 0;
            bool valid = at < entity.size();
            for (; at < entity.size(); ++at) {
                const int digit = digit_value(entity[at]);
                if (digit < 0 || static_cast<unsigned>(digit) >= base || value > (0x10ffffU - static_cast<unsigned>(digit)) / base) {
                    valid = false; break;
                }
                value = value * base + static_cast<unsigned>(digit);
            }
            if (valid) append_utf8(decoded, value);
        }
        if (decoded.empty()) { result += '&'; continue; }
        result += decoded;
        pos = end;
    }
    return result;
}

std::optional<std::string> percent_decode(std::string_view source) {
    std::string result;
    result.reserve(source.size());
    for (std::size_t pos = 0; pos < source.size(); ++pos) {
        if (source[pos] != '%') { result += source[pos]; continue; }
        if (pos + 2U >= source.size()) return std::nullopt;
        const int hi = digit_value(source[pos + 1U]), lo = digit_value(source[pos + 2U]);
        if (hi < 0 || lo < 0) return std::nullopt;
        result += static_cast<char>((hi << 4) | lo);
        pos += 2U;
    }
    return result;
}

bool valid_utf8(std::string_view source) {
    for (std::size_t i = 0; i < source.size();) {
        const auto lead = static_cast<unsigned char>(source[i++]);
        if (lead < 0x80U) continue;
        unsigned count;
        std::uint32_t value;
        if (lead >= 0xc2U && lead <= 0xdfU) { count=1U;value=lead&0x1fU; }
        else if (lead >= 0xe0U && lead <= 0xefU) { count=2U;value=lead&0x0fU; }
        else if (lead >= 0xf0U && lead <= 0xf4U) { count=3U;value=lead&0x07U; }
        else return false;
        if (source.size() - i < count) return false;
        for (unsigned part = 0; part < count; ++part) {
            const auto ch = static_cast<unsigned char>(source[i++]);
            if ((ch & 0xc0U) != 0x80U) return false;
            value=(value<<6U)|(ch&0x3fU);
        }
        if ((count==1U && value<0x80U) || (count==2U && value<0x800U) ||
            (count==3U && value<0x10000U) || value>0x10ffffU || (value>=0xd800U&&value<=0xdfffU)) return false;
    }
    return true;
}

// Keep visible instructions but drop markup, executable/style contents and
// control characters. Numeric entity decoding is bounded and never recursive.
std::string plain_text(std::string source) {
    source = decode_entities(source);
    std::string result;
    result.reserve(source.size());
    std::string hidden;
    for (std::size_t pos = 0; pos < source.size();) {
        if (source[pos] == '<') {
            const auto end = source.find('>', pos + 1U);
            if (end == std::string::npos) { ++pos;continue; }
            auto tag = trim(lower_ascii(source.substr(pos + 1U, end - pos - 1U)));
            const auto boundary = tag.find_first_of(" \t\r\n/");
            const auto name = tag.substr(0, boundary);
            if (name == "script" || name == "style") hidden=name;
            else if (!hidden.empty() && tag.rfind("/"+hidden,0)==0U) hidden.clear();
            if (hidden.empty() && (name == "br" || name == "p" || name == "div" || tag == "/p" || tag == "/div")) result+='\n';
            pos=end+1U;continue;
        }
        const auto ch = static_cast<unsigned char>(source[pos++]);
        if (!hidden.empty()) continue;
        if (ch == '\r') result += '\n';
        else if (ch == '\n' || ch == '\t' || ch >= 0x20U) {
            if (ch != 0x7fU) result += static_cast<char>(ch);
        }
    }
    return trim(result);
}

std::optional<std::string> href_value(std::string_view tag) {
    std::size_t pos=0;
    while (pos<tag.size()) {
        while(pos<tag.size() && (ascii_space(static_cast<unsigned char>(tag[pos])) || tag[pos]=='/')) ++pos;
        const auto begin=pos;
        while(pos<tag.size() && !ascii_space(static_cast<unsigned char>(tag[pos])) && tag[pos]!='=' && tag[pos]!='/') ++pos;
        if (begin==pos) { ++pos;continue; }
        const auto key=lower_ascii(std::string(tag.substr(begin,pos-begin)));
        while(pos<tag.size()&&ascii_space(static_cast<unsigned char>(tag[pos]))) ++pos;
        if(pos==tag.size()||tag[pos]!='=') continue;
        ++pos;
        while(pos<tag.size()&&ascii_space(static_cast<unsigned char>(tag[pos]))) ++pos;
        std::string_view value;
        if(pos<tag.size()&&(tag[pos]=='\''||tag[pos]=='"')) {
            const auto quote=tag[pos++];const auto start=pos;
            while(pos<tag.size()&&tag[pos]!=quote) ++pos;
            if(pos==tag.size()) return std::nullopt;
            value=tag.substr(start,pos-start);++pos;
        } else {
            const auto start=pos;
            while(pos<tag.size()&&!ascii_space(static_cast<unsigned char>(tag[pos]))) ++pos;
            value=tag.substr(start,pos-start);
        }
        if(key=="href") return decode_entities(value);
    }
    return std::nullopt;
}

bool parse_sms(std::string href,std::string& number,std::string& content) {
    href=trim(std::move(href));
    if(href.size()<4U||lower_ascii(href.substr(0,4U))!="sms:") return false;
    std::string_view value(href.data()+4U,href.size()-4U);
    if(value.substr(0,2U)=="//") value.remove_prefix(2U);
    const auto separator=value.find_first_of("?&");
    const auto raw_number=value.substr(0,separator);
    const auto decoded_number=percent_decode(raw_number);
    if(!decoded_number) return false;
    std::string cleaned;
    for(const auto ch:*decoded_number) {
        if(ch>='0'&&ch<='9') cleaned+=ch;
        else if(ch=='+'&&cleaned.empty()) cleaned+=ch;
        else if(ch!=' '&&ch!='-'&&ch!='('&&ch!=')') return false;
    }
    if(cleaned.empty()) return false;
    const auto digit_count=cleaned.size()-(cleaned.front()=='+'?1U:0U);
    if(digit_count<3U||digit_count>24U) return false;
    std::string decoded_body;
    bool found_body=false;
    if(separator!=std::string_view::npos) {
        auto query=value.substr(separator+1U);
        for(std::size_t start=0;start<=query.size();) {
            const auto end=query.find('&',start);
            const auto pair=query.substr(start,end==std::string_view::npos?std::string_view::npos:end-start);
            const auto equals=pair.find('=');
            if(lower_ascii(std::string(pair.substr(0,equals)))=="body") {
                if(found_body||equals==std::string_view::npos) return false;
                const auto decoded=percent_decode(pair.substr(equals+1U));
                if(!decoded) return false;
                decoded_body=decode_entities(*decoded);found_body=true;
            }
            if(end==std::string_view::npos) break;
            start=end+1U;
        }
    }
    if(decoded_body.size()>512U||!valid_utf8(decoded_body)) return false;
    for(const unsigned char ch:decoded_body) if(ch<0x20U||ch==0x7fU||ch=='<'||ch=='>') return false;
    number=std::move(cleaned);content=std::move(decoded_body);return true;
}

void extract_sms(const std::string& msg,SdkCheckResult& result) {
    // Extract only attribute values, never scan arbitrary text for an actionable
    // URI. This rejects javascript/file/http links and malformed recipients.
    std::string hidden;
    for(std::size_t pos=0;pos<msg.size();) {
        const auto begin=msg.find('<',pos);if(begin==std::string::npos) return;
        const auto end=msg.find('>',begin+1U);if(end==std::string::npos) return;
        const auto tag=std::string_view(msg).substr(begin+1U,end-begin-1U);
        const auto name_end=tag.find_first_of(" \t\r\n/");
        const auto name=lower_ascii(std::string(tag.substr(0,name_end)));
        if(name=="script"||name=="style") hidden=name;
        else if(!hidden.empty()&&lower_ascii(std::string(tag)).rfind("/"+hidden,0)==0U) hidden.clear();
        else if(hidden.empty()&&(name=="ntsdk"||name=="a")) {
            const auto href=href_value(tag);
            if(href&&parse_sms(*href,result.sms_number,result.sms_content)) return;
        }
        pos=end+1U;
    }
}

std::string optional_text(const Json& json,const char* field) {
    const auto found=json.find(field);
    if(found==json.end()||found->is_null()) return {};
    if(!found->is_string()) invalid_response();
    const auto value=found->get<std::string>();
    if(value.size()>kMaxText) invalid_response();
    return value;
}

bool valid_channel_debug(const std::string& source) {
    if(source.empty()||source.size()>32768U||source.size()%4U!=0U) return false;
    std::string decoded;decoded.reserve(source.size()/4U*3U);
    constexpr std::string_view alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for(std::size_t at=0;at<source.size();at+=4U) {
        std::uint32_t packed=0;unsigned padding=0;
        for(unsigned part=0;part<4U;++part) {
            const char ch=source[at+part];
            if(ch=='=') {
                if(at+4U!=source.size()||part<2U) return false;
                ++padding;packed<<=6U;
            } else {
                if(padding) return false;
                const auto index=alphabet.find(ch);if(index==std::string_view::npos) return false;
                packed=(packed<<6U)|static_cast<std::uint32_t>(index);
            }
        }
        if(padding>2U) return false;
        decoded+=static_cast<char>((packed>>16U)&0xffU);
        if(padding<2U) decoded+=static_cast<char>((packed>>8U)&0xffU);
        if(!padding) decoded+=static_cast<char>(packed&0xffU);
    }
    const auto json=Json::parse(decoded,nullptr,false);
    return json.is_object()&&json.contains("code")&&json["code"].is_number_integer()&&
        json.contains("message")&&json["message"].is_string();
}

void check_cancelled(const SdkVerificationCallbacks& callbacks) {
    if(callbacks.cancelled&&callbacks.cancelled()) throw LoginCancelled();
}
void report(const SdkVerificationCallbacks& callbacks,const char* text) {
    if(callbacks.log) callbacks.log(text);
}
} // namespace

SdkCheckResult parse_sdk_check(const std::string& body) {
    if(body.empty()||body.size()>kMaxBody) invalid_response();
    Json json;
    try {
        json=Json::parse(body,[](int depth,Json::parse_event_t,const Json&){
            if(depth>32) invalid_response();
            return true;
        },false);
    } catch(const std::exception&) { invalid_response(); }
    if(!json.is_object()) invalid_response();
    const auto code=json.find("code");
    if(code==json.end()||!code->is_number_integer()) invalid_response();
    if(code->is_number_unsigned()) {
        if(code->get<std::uint64_t>()>static_cast<std::uint64_t>(std::numeric_limits<int>::max())) invalid_response();
    } else if(code->get<std::int64_t>()<std::numeric_limits<int>::min()||
              code->get<std::int64_t>()>std::numeric_limits<int>::max()) invalid_response();
    SdkCheckResult result;result.code=code->get<int>();
    result.accepted=result.code==200;result.can_recheck=result.code==403;
    result.status=plain_text(optional_text(json,"status"));
    const auto raw_msg=optional_text(json,"msg");
    result.message=plain_text(raw_msg);
    if(result.can_recheck) extract_sms(raw_msg,result);
    if(result.accepted) {
        result.message="网易 SDK 已接受登录凭据";
        result.sms_number.clear();result.sms_content.clear();return result;
    }
    if(result.message.empty()) {
        const auto debug=optional_text(json,"debug_message");
        if(valid_channel_debug(debug)) result.message="渠道凭据验证失败，请重新登录获取 Sauth";
        else if(result.can_recheck) result.message="网易 SDK 要求完成账号安全验证，请按平台指引完成后重新检查";
        else result.message="网易 SDK 拒绝登录凭据，请重新登录获取 Sauth";
    }
    return result;
}

void verify_sauth_interactively(const std::string& sauth,const SdkVerificationCallbacks& callbacks) {
    if(sauth.empty()) throw std::invalid_argument("Sauth 为空，无法检查登录凭据");
    if(!callbacks.check) throw std::invalid_argument("SDK 验证回调不完整");
    for(;;) {
        check_cancelled(callbacks);
        const auto result=callbacks.check(sauth);
        check_cancelled(callbacks);
        if(result.accepted&&result.code==200) {report(callbacks,"网易 SDK 已接受登录凭据");return;}
        if(result.code!=403||!result.can_recheck)
            throw AuthError(AuthErrorKind::ServerRejected,"网易 SDK 拒绝登录凭据，请重新登录获取 Sauth");
        if(!callbacks.prompt)
            throw AuthError(AuthErrorKind::SecurityRequired,"网易 SDK 要求账号安全验证，请打开安全验证窗口完成");
        report(callbacks,"网易 SDK 要求账号安全验证，等待人工完成后重新检查");
        check_cancelled(callbacks);
        const bool retry=callbacks.prompt(result);
        check_cancelled(callbacks);
        if(!retry) throw LoginCancelled();
        report(callbacks,"正在重新检查账号安全验证状态…");
    }
}

} // namespace nova
