#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <objidl.h>
#include <gdiplus.h>
#include <shellapi.h>
#include <atomic>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include "auth4399.hpp"
#include "protocol.hpp"
#include "proxy.hpp"
#include "system_integration.hpp"

namespace {
constexpr UINT kLog = WM_APP + 1;
constexpr UINT kResult = WM_APP + 2;
enum : int { Path=100, Browse, Sauth, Username, Password, Code, CaptchaImage,
    FetchCaptcha, Login4399, Start, Stop, Launch, Recover, LogBox };

std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    int n=MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);
    if (!n) return L"文本编码错误";
    std::wstring out(n,L'\0');
    MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),out.data(),n);
    return out;
}
std::string utf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    if (!n) throw std::runtime_error("无法转换输入文字");
    std::string out(n,'\0');
    WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),out.data(),n,nullptr,nullptr);
    return out;
}
struct Result {
    std::string error;
    std::string sauth;
    std::vector<unsigned char> image;
};
class Application {
public:
    HWND window=nullptr;
    HFONT font=nullptr;
    HBITMAP captchaBitmap=nullptr;
    bool busy=false, closing=false;
    std::thread worker;
    nova::Auth4399 auth;
    nova::LoginRedirect redirect;
    nova::LoginProxy proxy;
    Application() : proxy([this](const std::string& s){ log(s); }) {}
    ~Application() {
        if(worker.joinable()) worker.join();
        try { redirect.deactivate(); } catch(...) {}
        proxy.stop();
        if(captchaBitmap) DeleteObject(captchaBitmap);
        if(font) DeleteObject(font);
    }
    HWND control(int id) const { return GetDlgItem(window,id); }
    std::wstring text(int id) const {
        HWND h=control(id); int n=GetWindowTextLengthW(h);
        std::wstring s(static_cast<size_t>(n)+1,L'\0');
        GetWindowTextW(h,s.data(),n+1); s.resize(n); return s;
    }
    void log(const std::string& s) {
        auto message=std::make_unique<std::wstring>(wide(s));
        if(PostMessageW(window,kLog,0,reinterpret_cast<LPARAM>(message.get()))) message.release();
    }
    void append_log(const std::wstring& s) {
        SYSTEMTIME t{}; GetLocalTime(&t);
        wchar_t time[24]{}; swprintf(time,24,L"[%02u:%02u:%02u] ",t.wHour,t.wMinute,t.wSecond);
        HWND h=control(LogBox);
        if(GetWindowTextLengthW(h)>24000) SetWindowTextW(h,L"");
        SendMessageW(h,EM_SETSEL,static_cast<WPARAM>(-1),static_cast<LPARAM>(-1));
        auto line=std::wstring(time)+s+L"\r\n";
        SendMessageW(h,EM_REPLACESEL,FALSE,reinterpret_cast<LPARAM>(line.c_str()));
    }
    void update_controls() {
        for(int id : {Browse,FetchCaptcha,Login4399,Start,Launch,Recover}) EnableWindow(control(id),!busy);
        EnableWindow(control(Stop),!busy && proxy.running());
        SetWindowTextW(control(Start),proxy.running()?L"更新所用 Sauth":L"开启上号服务");
        SetWindowTextW(window,proxy.running()?L"nova 上号器 · 服务运行中":L"nova 上号器 · Sauth / 4399");
    }
    void run(std::function<void(Result&)> work) {
        if(busy) return;
        if(worker.joinable()) worker.join();
        busy=true; update_controls();
        worker=std::thread([this,work=std::move(work)] {
            auto r=std::make_unique<Result>();
            try { work(*r); } catch(const std::exception& e) { r->error=e.what(); }
              catch(...) { r->error="操作失败：未知异常"; }
            if(PostMessageW(window,kResult,0,reinterpret_cast<LPARAM>(r.get()))) r.release();
        });
    }
    void set_image(const std::vector<unsigned char>& bytes) {
        if(bytes.empty()) return;
        HGLOBAL memory=GlobalAlloc(GMEM_MOVEABLE,bytes.size());
        if(!memory) throw std::runtime_error("验证码图片内存不足");
        void* p=GlobalLock(memory);
        if(!p) {GlobalFree(memory); throw std::runtime_error("验证码图片内存锁定失败");}
        CopyMemory(p,bytes.data(),bytes.size()); GlobalUnlock(memory);
        IStream* raw=nullptr;
        if(FAILED(CreateStreamOnHGlobal(memory,TRUE,&raw))) {GlobalFree(memory);throw std::runtime_error("验证码图片流创建失败");}
        std::unique_ptr<IStream,void(*)(IStream*)> stream(raw,[](IStream* q){q->Release();});
        Gdiplus::Bitmap image(stream.get());
        HBITMAP next=nullptr;
        if(image.GetLastStatus()!=Gdiplus::Ok || image.GetHBITMAP(Gdiplus::Color::White,&next)!=Gdiplus::Ok)
            throw std::runtime_error("验证码图片无法解码，请重新获取");
        SendMessageW(control(CaptchaImage),STM_SETIMAGE,IMAGE_BITMAP,reinterpret_cast<LPARAM>(next));
        if(captchaBitmap) DeleteObject(captchaBitmap);
        captchaBitmap=next;
    }
    void result(std::unique_ptr<Result> r) {
        if(worker.joinable()) worker.join();
        busy=false;
        if(!r->error.empty()) append_log(L"失败："+wide(r->error));
        if(!r->sauth.empty()) {
            SetWindowTextW(control(Sauth),wide(r->sauth).c_str());
            SetWindowTextW(control(Password),L"");
            SetWindowTextW(control(Code),L"");
        }
        try { set_image(r->image); } catch(const std::exception& e) {append_log(wide(e.what()));}
        update_controls();
        if(closing && !r->error.empty()) {
            closing=false;
            append_log(L"恢复未完成，窗口保持打开。请处理错误后重试停止并恢复网络。");
        } else if(closing) PostMessageW(window,WM_CLOSE,0,0);
    }
    void create_control(const wchar_t* cls,const wchar_t* label,DWORD style,int x,int y,int w,int h,int id=0) {
        HWND child=CreateWindowExW((style&WS_BORDER)?WS_EX_CLIENTEDGE:0,cls,label,WS_CHILD|WS_VISIBLE|style,
            x,y,w,h,window,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
        if(!child) throw std::runtime_error("创建窗口控件失败");
        SendMessageW(child,WM_SETFONT,reinterpret_cast<WPARAM>(font),TRUE);
    }
    void initialize() {
        font=CreateFontW(-17,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Microsoft YaHei UI");
        create_control(L"STATIC",L"启动器路径",0,22,18,120,25);
        create_control(L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL,22,47,664,28,Path);
        create_control(L"BUTTON",L"浏览…",BS_PUSHBUTTON,697,46,105,30,Browse);
        SetWindowTextW(control(Path),nova::discover_launcher().c_str());
        create_control(L"BUTTON",L"4399 账号密码 → Sauth",BS_GROUPBOX,20,88,784,173);
        create_control(L"STATIC",L"账号",0,36,118,50,24);
        create_control(L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL,89,115,270,28,Username);
        create_control(L"STATIC",L"密码",0,379,118,50,24);
        create_control(L"EDIT",L"",WS_BORDER|ES_PASSWORD|ES_AUTOHSCROLL,431,115,351,28,Password);
        create_control(L"STATIC",L"验证码",0,36,164,65,24);
        create_control(L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL,104,160,116,29,Code);
        create_control(L"STATIC",L"",SS_BITMAP|SS_CENTERIMAGE|WS_BORDER,236,151,180,56,CaptchaImage);
        create_control(L"BUTTON",L"获取 / 刷新验证码",BS_PUSHBUTTON,432,158,173,33,FetchCaptcha);
        create_control(L"BUTTON",L"4399 登录",BS_PUSHBUTTON,620,158,162,33,Login4399);
        create_control(L"STATIC",L"先获取验证码，输入图片文字后登录；成功会填入下方 Sauth。",0,36,218,738,27);
        create_control(L"STATIC",L"Sauth（可粘贴原始 JSON 或含 sauth_json 的包装 JSON）",0,22,274,780,27);
        create_control(L"EDIT",L"",WS_BORDER|WS_VSCROLL|ES_MULTILINE|ES_AUTOVSCROLL|ES_WANTRETURN,22,306,780,139,Sauth);
        SendMessageW(control(Sauth),EM_SETLIMITTEXT,1024*1024,0);
        create_control(L"BUTTON",L"开启上号服务",BS_DEFPUSHBUTTON,22,460,190,38,Start);
        create_control(L"BUTTON",L"停止并恢复网络",BS_PUSHBUTTON,225,460,190,38,Stop);
        create_control(L"BUTTON",L"启动网易启动器",BS_PUSHBUTTON,428,460,190,38,Launch);
        create_control(L"BUTTON",L"恢复上次残留",BS_PUSHBUTTON,631,460,171,38,Recover);
        create_control(L"STATIC",L"开启服务后，在启动器完成一次登录；它的 Sauth 将替换为上方凭据。",0,22,511,780,26);
        create_control(L"EDIT",L"",WS_BORDER|WS_VSCROLL|ES_MULTILINE|ES_AUTOVSCROLL|ES_READONLY,22,544,780,144,LogBox);
        append_log(L"就绪。密码和 Sauth 仅保存在本次运行内存中。");
        if(nova::LoginRedirect::has_stale_state()) append_log(L"发现上次运行残留，请先点击“恢复上次残留”。");
        update_controls();
    }
    void command(int id) {
        if(busy) return;
        try {
            if(id==Browse) {
                wchar_t path[32768]{}; auto old=text(Path); wcsncpy(path,old.c_str(),32767);
                OPENFILENAMEW o{};o.lStructSize=sizeof(o);o.hwndOwner=window;o.lpstrFile=path;o.nMaxFile=32768;
                o.lpstrFilter=L"网易启动器\0WPFLauncher*.exe\0可执行文件\0*.exe\0\0";
                o.Flags=OFN_FILEMUSTEXIST|OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR;
                if(GetOpenFileNameW(&o)) SetWindowTextW(control(Path),path);
            } else if(id==FetchCaptcha) {
                SetWindowTextW(control(Code),L"");
                run([this](Result& r){ r.image=auth.fetch_captcha().image;log("验证码已刷新");});
            } else if(id==Login4399) {
                auto user=utf8(text(Username)),pass=utf8(text(Password)),code=utf8(text(Code));
                if(user.empty()||pass.empty()||code.empty()) throw std::runtime_error("请填写账号、密码和验证码");
                run([this,user=std::move(user),pass=std::move(pass),code=std::move(code)](Result& r){
                    r.sauth=auth.login(user,pass,code,[this](const std::string& s){log(s);});
                    log("4399 凭据已取得；现在可以开启上号服务");
                });
            } else if(id==Start) {
                auto sauth=nova::normalize_sauth(utf8(text(Sauth)));
                if(proxy.running()) {proxy.set_sauth(sauth);append_log(L"已更新下次登录所用 Sauth。");return;}
                if(!nova::is_admin()) throw std::runtime_error("开启服务需要写入 hosts，请以管理员身份重新运行本程序");
                run([this,sauth=std::move(sauth)](Result&){
                    if(nova::LoginRedirect::has_stale_state()) nova::LoginRedirect::recover();
                    proxy.start(sauth);
                    try {redirect.activate(proxy.certificate_pem());} catch(...) {
                        if(!redirect.active()) proxy.stop();
                        throw;
                    }
                    log("服务已开启：127.0.0.1:8443。请在启动器进行一次登录");
                });
            } else if(id==Stop) {
                run([this](Result&){redirect.deactivate();proxy.stop();log("服务已停止，已撤销本程序的网络配置");});
            } else if(id==Launch) {
                nova::launch_launcher(text(Path));append_log(L"已启动所选启动器。");
            } else if(id==Recover) {
                if(proxy.running()) throw std::runtime_error("请先停止当前服务");
                run([this](Result&){nova::LoginRedirect::recover();log("已恢复本程序上次运行的残留配置");});
            }
        } catch(const std::exception& e) {append_log(L"失败："+wide(e.what()));}
    }
    void close() {
        closing=true;
        if(busy) {append_log(L"正在结束操作，完成后自动关闭…");return;}
        if(proxy.running()||redirect.active()) {
            run([this](Result&){redirect.deactivate();proxy.stop();});return;
        }
        DestroyWindow(window);
    }
};
LRESULT CALLBACK window_proc(HWND h,UINT m,WPARAM w,LPARAM l) {
    auto* app=reinterpret_cast<Application*>(GetWindowLongPtrW(h,GWLP_USERDATA));
    if(m==WM_NCCREATE) {
        app=static_cast<Application*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
        app->window=h;SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(app));
    }
    if(app) {
        if(m==WM_COMMAND) {app->command(LOWORD(w));return 0;}
        if(m==kLog) {std::unique_ptr<std::wstring> s(reinterpret_cast<std::wstring*>(l));app->append_log(*s);return 0;}
        if(m==kResult) {app->result(std::unique_ptr<Result>(reinterpret_cast<Result*>(l)));return 0;}
        if(m==WM_CLOSE) {app->close();return 0;}
        if(m==WM_DESTROY) {PostQuitMessage(0);return 0;}
    }
    return DefWindowProcW(h,m,w,l);
}
}
int WINAPI wWinMain(HINSTANCE instance,HINSTANCE,PWSTR,int show) {
    HANDLE mutexRaw=CreateMutexW(nullptr,FALSE,L"Local\\NovaLoginExternalProxy-v1");
    if(!mutexRaw) return 1;
    const DWORD mutexStatus=GetLastError();
    std::unique_ptr<void,decltype(&CloseHandle)> instanceMutex(mutexRaw,&CloseHandle);
    if(mutexStatus==ERROR_ALREADY_EXISTS) {
        MessageBoxW(nullptr,L"nova 上号器已在运行，请使用已打开的窗口。",L"nova 上号器",MB_ICONINFORMATION);
        return 0;
    }
    SetProcessDPIAware();
    INITCOMMONCONTROLSEX cc{sizeof(cc),ICC_STANDARD_CLASSES};InitCommonControlsEx(&cc);
    Gdiplus::GdiplusStartupInput input;ULONG_PTR gdiplus=0;
    if(Gdiplus::GdiplusStartup(&gdiplus,&input,nullptr)!=Gdiplus::Ok) return 1;
    int exitCode=0;
    try {
        Application app;
        WNDCLASSEXW c{};c.cbSize=sizeof(c);c.hInstance=instance;c.lpfnWndProc=window_proc;c.lpszClassName=L"NovaLoginWindow";
        c.hCursor=LoadCursorW(nullptr,IDC_ARROW);c.hIcon=LoadIconW(nullptr,IDI_APPLICATION);c.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_BTNFACE+1);
        if(!RegisterClassExW(&c)) throw std::runtime_error("注册窗口失败");
        RECT rect{0,0,826,710};AdjustWindowRectEx(&rect,WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,FALSE,0);
        HWND h=CreateWindowExW(0,c.lpszClassName,L"nova 上号器 · Sauth / 4399",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,
            CW_USEDEFAULT,CW_USEDEFAULT,rect.right-rect.left,rect.bottom-rect.top,nullptr,nullptr,instance,&app);
        if(!h) throw std::runtime_error("创建主窗口失败");
        app.initialize();ShowWindow(h,show);UpdateWindow(h);
        MSG msg{};int status;
        while((status=GetMessageW(&msg,nullptr,0,0))>0) {if(!IsDialogMessageW(h,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
        if(status<0) exitCode=1;
    } catch(const std::exception& e) {MessageBoxW(nullptr,wide(e.what()).c_str(),L"nova 上号器",MB_ICONERROR);exitCode=1;}
    Gdiplus::GdiplusShutdown(gdiplus);
    return exitCode;
}
