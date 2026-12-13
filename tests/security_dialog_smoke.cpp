// Independent visual fixture. Contains synthetic data only; no network APIs.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include "ui_dialogs.hpp"

int WINAPI wWinMain(HINSTANCE instance,HINSTANCE,PWSTR,int) {
    SetProcessDPIAware();
    INITCOMMONCONTROLSEX controls{sizeof(controls),ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    HWND owner=nullptr;HFONT font=nullptr;int result=1;
    try {
        bool generic=false,allow_recheck=true;
        int argc=0;wchar_t** argv=CommandLineToArgvW(GetCommandLineW(),&argc);
        if(!argv) throw std::runtime_error("Cannot read smoke arguments");
        std::unique_ptr<wchar_t*,decltype(&LocalFree)> args(argv,&LocalFree);
        for(int index=1;index<argc;++index) {
            if(std::wstring(argv[index])==L"--generic") generic=true;
            if(std::wstring(argv[index])==L"--no-recheck") allow_recheck=false;
        }
        owner=CreateWindowExW(0,L"STATIC",L"nova security dialog smoke",WS_OVERLAPPEDWINDOW,
            100,100,680,590,nullptr,nullptr,instance,nullptr);
        if(!owner) throw std::runtime_error("Cannot create smoke owner");
        HDC dc=GetDC(owner);const int dpi=GetDeviceCaps(dc,LOGPIXELSY);ReleaseDC(owner,dc);
        font=CreateFontW(-MulDiv(15,dpi,96),0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,
            DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,
            DEFAULT_PITCH,L"Microsoft YaHei UI");
        if(!font) throw std::runtime_error("Cannot create smoke font");
        // A visible owner lets desktop automation enumerate the owned modal.
        ShowWindow(owner,SW_SHOWNORMAL);
        UpdateWindow(owner);
        nova::SdkCheckResult check;check.code=403;check.status="security_check";
        check.can_recheck=allow_recheck;
        check.message=generic
            ?"服务器要求进行账号安全验证。请在官方客户端按提示完成后再重新检查。\r\n这是独立的合成界面测试，不会连接服务器。"
            :"请使用账号绑定的手机发送短信内容 JF0000 至 106900000000 进行验证。\r\n这是独立的合成界面测试，请勿实际发送短信。";
        if(!generic) {check.sms_number="106900000000";check.sms_content="JF0000";}
        const bool recheck=nova::ui::security_verification(owner,font,check);
        wchar_t executable[32768]{};const DWORD count=GetModuleFileNameW(nullptr,executable,32768);
        if(count&&count<32768) {
            std::ofstream log(std::filesystem::path(executable).parent_path()/L"security_dialog_smoke.result.txt",std::ios::trunc);
            if(log) log<<(recheck?"Recheck":"Cancel")<<'\n';
        }
        result=0;
    } catch(...) {MessageBoxW(owner,L"账号安全验证测试窗口无法启动。",L"nova smoke",MB_ICONERROR);}
    if(owner) DestroyWindow(owner);
    if(font) DeleteObject(font);
    return result;
}
