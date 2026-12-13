#include "../src/sdk_verification.hpp"
#include "../src/login_flow.hpp"
#include "../third_party/json.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
int assertions=0;
void check(bool value,const char* message) {
    ++assertions;if(!value) throw std::runtime_error(message);
}
template<typename Error,typename Action> void throws(Action action,const char* message) {
    ++assertions;
    try {action();} catch(const Error&) {return;}
    throw std::runtime_error(message);
}
std::string body(int code,const std::string& message={}) {
    return nlohmann::json{{"code",code},{"msg",message}}.dump();
}

void parser_tests() {
    const auto accepted=nova::parse_sdk_check(R"({"code":200})");
    check(accepted.accepted&&!accepted.can_recheck&&accepted.code==200,"Explicit200 not accepted");
    check(accepted.message.find("接受")!=std::string::npos,"Accepted message missing");
    const auto generic=nova::parse_sdk_check(R"({"code":403,"subcode":42,"popup":1,"status":"risk"})");
    check(!generic.accepted&&generic.can_recheck&&generic.code==403,"Business403 not recheckable");
    check(generic.sms_number.empty()&&generic.sms_content.empty(),"Generic403 mislabeled SMS");
    check(generic.status=="risk"&&!generic.message.empty(),"Business403 context missing");
    const auto denied=nova::parse_sdk_check(body(401,"登录已过期"));
    check(!denied.accepted&&!denied.can_recheck&&denied.code==401,"Non403 rejection recheckable");
    check(denied.message=="登录已过期","Visible rejection lost");
    const auto debug=nova::parse_sdk_check(R"({"code":401,"debug_message":"eyJjb2RlIjoxMDIwNCwibWVzc2FnZSI6InNlY3JldC10b2tlbj1hYmMxMjMifQ=="})");
    check(debug.message.find("渠道")!=std::string::npos,"Channel debug not recognized");
    check(debug.message.find("secret")==std::string::npos&&debug.message.find("abc123")==std::string::npos,
          "Debug credentials displayed");
    check(nova::parse_sdk_check(R"({"code":401,"debug_message":"!!notbase64!!"})").message.find("重新登录")!=std::string::npos,
          "Invalid debug no generic fallback");
    const auto visible=nova::parse_sdk_check(body(403,"请使用任意手机号发送 <b>JF1234</b> 至 106900。<br>完成后点击检查。<ntsdk action=\"outlink\" href=\"sms:106900?body=JF1234\">立即发送</ntsdk>"));
    check(visible.message.find("JF1234")!=std::string::npos&&visible.message.find("106900")!=std::string::npos,
          "Meaningful instructions stripped");
    check(visible.message.find("立即发送")!=std::string::npos,"Rich link visible text lost");
    check(visible.message.find('<')==std::string::npos&&visible.message.find("href")==std::string::npos,"Markup not sanitized");
    check(visible.sms_number=="106900"&&visible.sms_content=="JF1234","SMS target/content not extracted");
    const auto script=nova::parse_sdk_check(body(403,"<script>secret</script><style>hidden</style><p>安全验证 &amp; 请继续</p>"));
    check(script.message=="安全验证 & 请继续","Executable/style contents not sanitized");
    const auto controls=nova::parse_sdk_check(body(403,std::string("验证")+char(1)+char(127)+"完成"));
    check(controls.message=="验证完成","Control characters retained");
    check(nova::parse_sdk_check(body(403,"&#x8bf7;&#21457;&#36865; &quot;JF&quot; &apos;OK&apos;")).message=="请发送 \"JF\" 'OK'",
          "Numeric/named entities not decoded");
    const auto integer_min=nova::parse_sdk_check(R"({"code":-2147483648})");
    check(integer_min.code==-2147483647-1&&!integer_min.accepted,"Minimum integer code rejected");
    for(const auto& bad:std::vector<std::string>{"", "{}", "[]", "null", "{broken", "{\"code\":\"200\"}",
            "{\"code\":200.0}", "{\"code\":true}", "{\"code\":null}","{\"code\":2147483648}",
            "{\"code\":-2147483649}","{\"code\":18446744073709551615}","{\"code\":403,\"msg\":12}",
            "{\"code\":403,\"status\":{}}",body(403,std::string(17000,'X'))}) {
        throws<std::runtime_error>([&]{nova::parse_sdk_check(bad);},"Malformed SDK result accepted");
        try {nova::parse_sdk_check(bad);} catch(const std::runtime_error& error) {
            check(std::string(error.what()).find(bad.empty()?"__empty__":bad)==std::string::npos,"Payload leaked in parse error");
        }
    }
    throws<std::runtime_error>([]{nova::parse_sdk_check(std::string(2U*1024U*1024U+1U,'X'));},"Huge body accepted");
    auto nested=nlohmann::json::object();for(int i=0;i<40;++i) nested=nlohmann::json{{"x",nested}};
    nested["code"]=403;
    throws<std::runtime_error>([&]{nova::parse_sdk_check(nested.dump());},"Excessive JSON depth accepted");
}

void sms_tests() {
    const auto parse=[](const std::string& tag){return nova::parse_sdk_check(body(403,tag));};
    for(const auto& tag:std::vector<std::string>{
            "<ntsdk href='sms:106900?body=JF1234'>发送</ntsdk>",
            "<Ntsdk HREF=\"SMS:106900?body=JF1234\" action=\"outlink\">发送</Ntsdk>",
            "<a href=sms:106900?body=JF1234>发送</a>",
            "<ntsdk href='sms:106900?ignored=1&amp;body=JF1234'>发送</ntsdk>",
            "<ntsdk href='sms:106900&amp;body=JF1234'>发送</ntsdk>",
            "<ntsdk href='sms:106900?body=JF%31%32%33%34'>发送</ntsdk>"}) {
        const auto result=parse(tag);
        check(result.sms_number=="106900"&&result.sms_content=="JF1234","SMS href variant failed");
    }
    const auto international=parse("<ntsdk href='sms:%2B86%20106900?body=JF%2B123'>发送</ntsdk>");
    check(international.sms_number=="+86106900"&&international.sms_content=="JF+123","SMS plus decoded incorrectly");
    const auto unicode=parse("<ntsdk href='sms:106900?body=%E9%AA%8C%E8%AF%81%20JF'>发送</ntsdk>");
    check(unicode.sms_content=="验证 JF","SMS UTF8 percent decode failed");
    const auto entities=parse("<ntsdk href='sms:106900?body=JF&#49;&#50;'>发送</ntsdk>");
    check(entities.sms_content=="JF12","SMS numeric entity failed");
    const auto no_body=parse("<ntsdk href='sms:106900'>发送</ntsdk>");
    check(no_body.sms_number=="106900"&&no_body.sms_content.empty(),"SMS recipient-only URI failed");
    for(const auto& tag:std::vector<std::string>{
            "<ntsdk href='javascript:alert(1)'>发送</ntsdk>",
            "<ntsdk href='https://example.invalid/sms:106900?body=JF123'>发送</ntsdk>",
            "<ntsdk href='sms:?body=JF123'>发送</ntsdk>",
            "<ntsdk href='sms:+?body=JF123'>发送</ntsdk>",
            "<ntsdk href='sms:12?body=JF123'>发送</ntsdk>",
            "<ntsdk href='sms:106900@evil?body=JF123'>发送</ntsdk>",
            "<ntsdk href='sms:106900;106901?body=JF123'>发送</ntsdk>",
            "<ntsdk href='sms:106900?body=%0d%0aHeader:bad'>发送</ntsdk>",
            "<ntsdk href='sms:106900?body=%00bad'>发送</ntsdk>",
            "<ntsdk href='sms:106900?body=%C0%80'>发送</ntsdk>",
            "<ntsdk href='sms:106900?body=%ff'>发送</ntsdk>",
            "<ntsdk href='sms:106900?body=%'><b>发送</b></ntsdk>",
            "<ntsdk href='sms:106900?body=A&body=B'>发送</ntsdk>",
            "<ntsdk href='sms:106900?body=%3cscript%3e'>发送</ntsdk>",
            "<script href='sms:106900?body=JF123'>发送</script>",
            "<script><ntsdk href='sms:106900?body=JF123'>发送</ntsdk></script>",
            "sms:106900?body=JF123"}) {
        const auto result=parse(tag);
        check(result.sms_number.empty()&&result.sms_content.empty(),"Unsafe SMS URI accepted");
    }
    const auto accepted=nova::parse_sdk_check(body(200,"<ntsdk href='sms:106900?body=JF123'>发送</ntsdk>"));
    check(accepted.sms_number.empty()&&accepted.sms_content.empty(),"Accepted response produced SMS challenge");
    const auto denied=nova::parse_sdk_check(body(401,"<ntsdk href='sms:106900?body=JF123'>发送</ntsdk>"));
    check(denied.sms_number.empty()&&denied.sms_content.empty(),"Terminal response produced SMS challenge");
}

struct FlowFixture {
    unsigned checks=0,prompts=0;
    bool cancelled=false;
    std::vector<std::string> inputs,logs;
    nova::SdkVerificationCallbacks cb;
    FlowFixture() {
        cb.check=[this](const std::string& input){++checks;inputs.push_back(input);return nova::parse_sdk_check(body(200));};
        cb.prompt=[this](const auto&){++prompts;return false;};
        cb.log=[this](const std::string& message){logs.push_back(message);};
        cb.cancelled=[this]{return cancelled;};
    }
};
void flow_tests() {
    const std::string sauth="{\"sdkuid\":\"same\",\"sessionid\":\"sensitive-session\"}";
    FlowFixture accepted;
    nova::verify_sauth_interactively(sauth,accepted.cb);
    check(accepted.checks==1U&&!accepted.prompts,"Accepted result prompted/retried");
    FlowFixture optional_prompt; optional_prompt.cb.prompt={};
    nova::verify_sauth_interactively(sauth,optional_prompt.cb);
    check(optional_prompt.checks==1U,"Successful legacy caller without prompt failed");
    optional_prompt.cb.check=[](const std::string&){return nova::parse_sdk_check(body(403));};
    throws<nova::AuthError>([&]{nova::verify_sauth_interactively(sauth,optional_prompt.cb);},"Missing human prompt must report security verification");

    FlowFixture retry;
    retry.cb.check=[&retry](const std::string& input) {
        ++retry.checks;retry.inputs.push_back(input);return nova::parse_sdk_check(body(retry.checks<3U?403:200));
    };
    retry.cb.prompt=[&retry](const auto& result){++retry.prompts;check(result.code==403,"Wrong result prompted");return true;};
    nova::verify_sauth_interactively(sauth,retry.cb);
    check(retry.checks==3U&&retry.prompts==2U,"Retry did not require explicit prompt each time");
    for(const auto& input:retry.inputs) check(input==sauth,"Recheck changed Sauth");
    for(const auto& log:retry.logs) check(log.find("sensitive-session")==std::string::npos,"Sauth leaked in logs");

    FlowFixture cancel;
    cancel.cb.check=[&cancel](const std::string& input){++cancel.checks;cancel.inputs.push_back(input);return nova::parse_sdk_check(body(403));};
    throws<nova::LoginCancelled>([&]{nova::verify_sauth_interactively(sauth,cancel.cb);},"Prompt cancellation ignored");
    check(cancel.checks==1U&&cancel.prompts==1U,"Cancel retried check");
    FlowFixture terminal;
    terminal.cb.check=[&terminal](const std::string&){++terminal.checks;return nova::parse_sdk_check(body(401,"sensitive debug"));};
    throws<nova::AuthError>([&]{nova::verify_sauth_interactively(sauth,terminal.cb);},"Terminal rejection swallowed");
    check(terminal.checks==1U&&!terminal.prompts,"Terminal rejection prompted");
    try {nova::verify_sauth_interactively(sauth,terminal.cb);} catch(const nova::AuthError& error) {
        check(std::string(error.what()).find("sensitive")==std::string::npos,"Terminal payload displayed");
    }
    FlowFixture before;
    before.cancelled=true;
    throws<nova::LoginCancelled>([&]{nova::verify_sauth_interactively(sauth,before.cb);},"Pre-check cancel ignored");
    check(!before.checks,"Cancelled flow called network check");
    FlowFixture after;
    after.cb.check=[&after](const std::string&){++after.checks;after.cancelled=true;return nova::parse_sdk_check(body(403));};
    throws<nova::LoginCancelled>([&]{nova::verify_sauth_interactively(sauth,after.cb);},"Post-check cancel ignored");
    check(!after.prompts,"Cancelled check still prompted");
    FlowFixture prompted;
    prompted.cb.check=[](const std::string&){return nova::parse_sdk_check(body(403));};
    prompted.cb.prompt=[&prompted](const auto&){++prompted.prompts;prompted.cancelled=true;return true;};
    throws<nova::LoginCancelled>([&]{nova::verify_sauth_interactively(sauth,prompted.cb);},"Post-prompt cancel ignored");
    check(prompted.prompts==1U,"Cancelled prompt re-entered");
    FlowFixture missing;
    missing.cb.check={};
    throws<std::invalid_argument>([&]{nova::verify_sauth_interactively(sauth,missing.cb);},"Missing callback accepted");
    throws<std::invalid_argument>([&]{nova::verify_sauth_interactively("",accepted.cb);},"Empty Sauth accepted");
    FlowFixture error;
    error.cb.check=[](const std::string&)->nova::SdkCheckResult{throw std::runtime_error("network failed");};
    throws<std::runtime_error>([&]{nova::verify_sauth_interactively(sauth,error.cb);},"Network failure swallowed");
    check(!error.prompts,"Network failure prompted");
}
} // namespace

int main() {
    try {parser_tests();sms_tests();flow_tests();std::cout<<"sdk_verification_tests: "<<assertions<<" assertions passed\n";return 0;}
    catch(const std::exception& error){std::cerr<<"sdk_verification_tests failed: "<<error.what()<<'\n';return 1;}
}
