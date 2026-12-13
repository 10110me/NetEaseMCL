// Standalone, credential-free visual harness. Does not link auth/proxy/system.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <objidl.h>
#include <gdiplus.h>
#include <shellapi.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include "ui_dialogs.hpp"

int WINAPI wWinMain(HINSTANCE instance,HINSTANCE,PWSTR,int) {
    SetProcessDPIAware();
    INITCOMMONCONTROLSEX controls{sizeof(controls),ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    Gdiplus::GdiplusStartupInput input;
    ULONG_PTR token=0;
    if(Gdiplus::GdiplusStartup(&token,&input,nullptr)!=Gdiplus::Ok) return 1;
    HWND owner=nullptr;
    HFONT font=nullptr;
    int result=1;
    try {
        wchar_t executable[32768]{};
        const DWORD count=GetModuleFileNameW(nullptr,executable,32768);
        if(!count||count>=32768) throw std::runtime_error("Cannot locate smoke fixture");
        std::filesystem::path fixture=std::filesystem::path(executable).parent_path().parent_path()/L"tests"/L"ocr"/L"fresh-0.png";
        int argc=0;
        wchar_t** argv=CommandLineToArgvW(GetCommandLineW(),&argc);
        if(!argv) throw std::runtime_error("Cannot read smoke arguments");
        std::unique_ptr<wchar_t*,decltype(&LocalFree)> arguments(argv,&LocalFree);
        if(argc>1) fixture=argv[1];
        std::ifstream stream(fixture,std::ios::binary);
        if(!stream) throw std::runtime_error("Cannot open smoke fixture");
        std::vector<unsigned char> image{std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>()};
        if(image.empty()||image.size()>2*1024*1024) throw std::runtime_error("Invalid smoke fixture");
        owner=CreateWindowExW(0,L"STATIC",L"nova manual dialog smoke",WS_OVERLAPPEDWINDOW,
            100,100,680,510,nullptr,nullptr,instance,nullptr);
        if(!owner) throw std::runtime_error("Cannot create smoke owner");
        HDC dc=GetDC(owner);const int dpi=GetDeviceCaps(dc,LOGPIXELSY);ReleaseDC(owner,dc);
        font=CreateFontW(-MulDiv(15,dpi,96),0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,
            DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,
            DEFAULT_PITCH,L"Microsoft YaHei UI");
        if(!font) throw std::runtime_error("Cannot create smoke font");
        // Keep the owner visible so UI automation can find the owned modal.
        ShowWindow(owner,SW_SHOWNORMAL);
        UpdateWindow(owner);
        const auto answer=nova::ui::manual_captcha(owner,font,image,
            "自动识别三次未通过，请输入图片中的验证码（独立界面测试，不会提交）");
        // Report only the chosen action; deliberately omit entered image text.
        const wchar_t* action=answer.action==nova::ManualCaptchaAnswer::Action::Submit?L"Submit":
            answer.action==nova::ManualCaptchaAnswer::Action::Refresh?L"Refresh":L"Cancel";
        std::ofstream log(std::filesystem::path(executable).parent_path()/L"manual_dialog_smoke.result.txt",std::ios::trunc);
        if(log) {for(const wchar_t* p=action;*p;++p) log.put(static_cast<char>(*p));log.put('\n');}
        result=0;
    } catch(...) {MessageBoxW(owner,L"人工验证码界面测试无法启动，请检查 fixture 路径。",L"nova smoke",MB_ICONERROR);}
    if(owner) DestroyWindow(owner);
    if(font) DeleteObject(font);
    Gdiplus::GdiplusShutdown(token);
    return result;
}
