#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <objidl.h>
#include <gdiplus.h>
#include <windowsx.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include "account_store.hpp"
#include "auth4399.hpp"
#include "captcha_ocr.hpp"
#include "login_flow.hpp"
#include "protocol.hpp"
#include "proxy.hpp"
#include "system_integration.hpp"
#include "ui_dialogs.hpp"

namespace {
constexpr UINT kLog=WM_APP+1, kResult=WM_APP+2, kManual=WM_APP+3,
    kSecurity=WM_APP+4, kLoginFailure=WM_APP+5;
enum : int { Accounts=100, Add, Edit, View, Use, Remove, Refresh, Toggle,
    Launch, Browse, Recover, Path, LogBox, Count, DetailName, DetailType,
    DetailUser, DetailCache, DetailTime, ServiceState, ActiveName, OcrState, Verify };
constexpr COLORREF ink=RGB(26,37,57), muted=RGB(104,118,139), accent=RGB(67,94,224);
constexpr COLORREF canvas=RGB(244,246,251), line=RGB(227,232,242);

std::wstring wide(const std::string& s) {
    if(s.empty()) return {};
    const int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);
    if(!n) return L"文本编码错误";
    std::wstring out(static_cast<size_t>(n),L'\0');
    MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),out.data(),n);
    return out;
}
std::string utf8(const std::wstring& s) {
    if(s.empty()) return {};
    const int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    if(!n) throw std::runtime_error("无法转换输入文字");
    std::string out(static_cast<size_t>(n),'\0');
    WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),out.data(),n,nullptr,nullptr);
    return out;
}
std::wstring control_text(HWND h) {
    const int n=GetWindowTextLengthW(h);
    std::wstring s(static_cast<size_t>(n)+1,L'\0');
    GetWindowTextW(h,s.data(),n+1);s.resize(static_cast<size_t>(n));return s;
}
void fill(HDC dc,RECT r,COLORREF color) {
    HBRUSH b=CreateSolidBrush(color);FillRect(dc,&r,b);DeleteObject(b);
}
struct Result {
    std::string error,account_id,sauth;
    bool cancelled=false,use_after=false,start_after=false,verification_only=false;
};
struct ManualRequest {
    std::mutex mutex;
    std::condition_variable ready;
    bool done=false;
    nova::Auth4399::Captcha captcha;
    std::string error;
    nova::ManualCaptchaAnswer answer;
};
struct SecurityRequest {
    std::mutex mutex;
    std::condition_variable ready;
    bool done=false,answer=false;
    nova::SdkCheckResult check;
};

class Application {
public:
    HWND window=nullptr;
    HFONT font=nullptr,titleFont=nullptr,nameFont=nullptr,smallFont=nullptr;
    HBRUSH background=CreateSolidBrush(canvas),white=CreateSolidBrush(RGB(255,255,255));
    int dpi=96;
    bool busy=false,closing=false,listUpdating=false,storageHealthy=true;
    std::atomic<bool> cancel{false};
    std::thread worker;
    std::shared_ptr<ManualRequest> manualRequest;
    std::shared_ptr<SecurityRequest> securityRequest;
    std::string pendingVerification,verifyingSauth; // UI-thread owned, never logged.
    nova::AccountStore store;
    nova::AccountData data;
    std::optional<nova::Account> active;
    nova::Auth4399 auth;
    nova::CaptchaOcr ocr;
    nova::LoginRedirect redirect;
    nova::LoginProxy proxy;

    Application():store(std::filesystem::path(nova::executable_directory())/L"data"/L"accounts.dat"),
        proxy([this](const std::string& s){log(s);}) {
        proxy.set_login_failure_callback([this](const std::string& sauth) {
            auto message=std::make_unique<std::string>(sauth);
            if(PostMessageW(window,kLoginFailure,0,reinterpret_cast<LPARAM>(message.get()))) message.release();
        });
    }
    ~Application() {
        cancel=true;cancel_manual();
        if(worker.joinable()) worker.join();
        try {if(redirect.active()) redirect.deactivate();} catch(...) {}
        proxy.stop();
        for(HFONT f:{font,titleFont,nameFont,smallFont}) if(f) DeleteObject(f);
        if(background) DeleteObject(background);
        if(white) DeleteObject(white);
    }
    int px(int n) const {return MulDiv(n,dpi,96);}
    HWND control(int id) const {return GetDlgItem(window,id);}
    void set(int id,const std::wstring& s) {SetWindowTextW(control(id),s.c_str());}
    void append_log(const std::wstring& s) {
        SYSTEMTIME t{};GetLocalTime(&t);
        wchar_t time[24]{};swprintf(time,24,L"%02u:%02u:%02u  ",t.wHour,t.wMinute,t.wSecond);
        HWND h=control(LogBox);if(!h) return;
        if(GetWindowTextLengthW(h)>24000) SetWindowTextW(h,L"");
        SendMessageW(h,EM_SETSEL,static_cast<WPARAM>(-1),-1);
        const auto text=std::wstring(time)+s+L"\r\n";
        SendMessageW(h,EM_REPLACESEL,FALSE,reinterpret_cast<LPARAM>(text.c_str()));
    }
    void log(const std::string& s) {
        auto message=std::make_unique<std::wstring>(wide(s));
        if(PostMessageW(window,kLog,0,reinterpret_cast<LPARAM>(message.get()))) message.release();
    }
    nova::Account* selected() {
        const auto index=SendMessageW(control(Accounts),LB_GETCURSEL,0,0);
        if(index<0||static_cast<size_t>(index)>=data.accounts.size()) return nullptr;
        return &data.accounts[static_cast<size_t>(index)];
    }
    void commit(nova::AccountData next) {
        if(!storageHealthy) throw std::runtime_error("账号文件读取失败，已禁止覆盖；请先备份并修复 data/accounts.dat 后重启");
        next.launcher_path=utf8(control_text(control(Path)));
        store.save(next);data=std::move(next);
    }
    void refresh_list(const std::string& id={}) {
        listUpdating=true;
        SendMessageW(control(Accounts),LB_RESETCONTENT,0,0);
        int chosen=-1;
        for(size_t i=0;i<data.accounts.size();++i) {
            auto name=wide(data.accounts[i].name);
            SendMessageW(control(Accounts),LB_ADDSTRING,0,reinterpret_cast<LPARAM>(name.c_str()));
            if(data.accounts[i].id==(id.empty()?data.selected_account_id:id)) chosen=static_cast<int>(i);
        }
        if(chosen<0&&!data.accounts.empty()) chosen=0;
        SendMessageW(control(Accounts),LB_SETCURSEL,static_cast<WPARAM>(chosen),0);
        listUpdating=false;details();
    }
    void details() {
        const auto* a=selected();
        set(Count,L"账号列表  ·  "+std::to_wstring(data.accounts.size()));
        set(DetailName,a?wide(a->name):L"添加第一个账号");
        set(DetailType,a?(a->kind==nova::AccountKind::Sauth?L"Sauth 账号":L"4399 账号密码"):L"支持 Sauth 与 4399 账号密码");
        set(DetailUser,a?(a->kind==nova::AccountKind::Password4399?L"登录账号    "+wide(a->username):L"凭据类型    Sauth JSON"):L"点击“添加账号”开始");
        set(DetailCache,a?(a->sauth.empty()?L"Sauth 状态    尚未获取，点击使用会自动登录":L"Sauth 状态    已保存，可直接使用"):L"账号仅加密保存在本机");
        set(DetailTime,a?L"更新时间    "+wide(a->updated_at):L"");
        update_controls();InvalidateRect(control(Accounts),nullptr,FALSE);
    }
    void update_controls() {
        const auto* a=selected();
        for(int id:{Add,Browse,Launch,Recover,Path}) EnableWindow(control(id),!busy&&!closing);
        for(int id:{Edit,View,Use,Remove}) EnableWindow(control(id),a&&!busy&&!closing);
        EnableWindow(control(Refresh),a&&a->kind==nova::AccountKind::Password4399&&!busy&&!closing);
        EnableWindow(control(Verify),a&&!a->sauth.empty()&&!busy&&!closing);
        EnableWindow(control(Toggle),!busy&&!closing&&(proxy.running()||active.has_value()||a));
        EnableWindow(control(Accounts),!busy&&!closing);
        set(Toggle,proxy.running()?L"●  已开启  /  点击关闭":L"○  已关闭  /  点击开启");
        set(ServiceState,busy?L"正在处理…":proxy.running()?L"上号服务运行中":L"上号服务已关闭");
        set(ActiveName,active?L"当前使用："+wide(active->name):L"当前未选择使用账号");
        SetWindowTextW(window,proxy.running()?L"nova 上号器 · 服务运行中":L"nova 上号器 · 账号管理");
        InvalidateRect(control(Toggle),nullptr,TRUE);
    }
    void run(std::function<void(Result&)> work) {
        if(busy) return;
        if(worker.joinable()) worker.join();
        cancel=false;busy=true;update_controls();
        try {worker=std::thread([this,work=std::move(work)] {
            auto result=std::make_unique<Result>();
            try {work(*result);} catch(const nova::LoginCancelled&) {result->cancelled=true;}
            catch(const std::exception& e){result->error=e.what();}
            catch(...){result->error="操作失败：未知异常";}
            if(PostMessageW(window,kResult,0,reinterpret_cast<LPARAM>(result.get()))) result.release();
        });} catch(...) {busy=false;update_controls();throw;}
    }
    nova::ManualCaptchaAnswer request_manual(const nova::Auth4399::Captcha& captcha,const std::string& error) {
        auto request=std::make_shared<ManualRequest>();request->captcha=captcha;request->error=error;
        auto holder=std::make_unique<std::shared_ptr<ManualRequest>>(request);
        if(!PostMessageW(window,kManual,0,reinterpret_cast<LPARAM>(holder.get()))) throw nova::LoginCancelled();
        holder.release();
        std::unique_lock<std::mutex> lock(request->mutex);
        while(!request->done&&!cancel.load()) request->ready.wait_for(lock,std::chrono::milliseconds(100));
        if(cancel) throw nova::LoginCancelled();
        return request->answer;
    }
    void cancel_manual() {
        nova::ui::cancel_active_dialog();
        if(manualRequest) {
            {std::lock_guard<std::mutex> lock(manualRequest->mutex);manualRequest->done=true;}
            manualRequest->ready.notify_all();
        }
        if(securityRequest) {
            {std::lock_guard<std::mutex> lock(securityRequest->mutex);securityRequest->done=true;securityRequest->answer=false;}
            securityRequest->ready.notify_all();
        }
    }
    void manual(std::shared_ptr<ManualRequest> request) {
        manualRequest=request;
        nova::ManualCaptchaAnswer answer;
        if(!closing&&!cancel) {
            try {answer=nova::ui::manual_captcha(window,font,request->captcha.image,request->error);}
            catch(const std::exception& e){append_log(L"验证码窗口失败："+wide(e.what()));}
            catch(...){append_log(L"验证码窗口发生未知错误，已取消登录。");}
        }
        {std::lock_guard<std::mutex> lock(request->mutex);request->answer=std::move(answer);request->done=true;}
        request->ready.notify_all();manualRequest.reset();
    }
    bool request_security(const nova::SdkCheckResult& check) {
        auto request=std::make_shared<SecurityRequest>();request->check=check;
        auto holder=std::make_unique<std::shared_ptr<SecurityRequest>>(request);
        if(!PostMessageW(window,kSecurity,0,reinterpret_cast<LPARAM>(holder.get()))) throw nova::LoginCancelled();
        holder.release();
        std::unique_lock<std::mutex> lock(request->mutex);
        while(!request->done&&!cancel.load()) request->ready.wait_for(lock,std::chrono::milliseconds(100));
        if(cancel) throw nova::LoginCancelled();
        return request->answer;
    }
    void security(std::shared_ptr<SecurityRequest> request) {
        securityRequest=request;bool answer=false;
        if(!closing&&!cancel) {
            try {answer=nova::ui::security_verification(window,font,request->check);}
            catch(...) {append_log(L"安全验证窗口无法显示，已取消本次操作。");}
        }
        {std::lock_guard<std::mutex> lock(request->mutex);request->answer=answer;request->done=true;}
        request->ready.notify_all();securityRequest.reset();
    }
    void verify_cached(std::string sauth) {
        if(busy||closing) return;
        verifyingSauth=sauth;
        try {run([this,sauth=std::move(sauth)](Result& result) {
            nova::SdkVerificationCallbacks cb;
            cb.check=[this](const std::string& exact){return auth.check_sauth(exact);};
            cb.prompt=[this](const nova::SdkCheckResult& check){return request_security(check);};
            cb.log=[this](const std::string& text){log(text);};
            cb.cancelled=[this]{return cancel.load();};
            nova::verify_sauth_interactively(sauth,cb);
            result.verification_only=true;
        });} catch(...) {verifyingSauth.clear();throw;}
    }
    void login_failure(const std::string& sauth) {
        if(closing||!active||active->sauth!=sauth) return;
        if(busy) {if(verifyingSauth!=sauth) pendingVerification=sauth;return;}
        append_log(L"启动器登录未通过，正在查询账号安全验证详情。");
        verify_cached(sauth);
    }
    void authenticate(nova::Account account,bool useAfter,bool startAfter) {
        run([this,account=std::move(account),useAfter,startAfter](Result& result){
            nova::LoginFlowCallbacks cb;
            cb.fetch_captcha=[this]{return auth.fetch_captcha();};
            cb.recognize=[this](const std::vector<unsigned char>& image){return ocr.recognize(image);};
            cb.submit=[this,&account](const std::string& code){return auth.login(account.username,account.password,code,
                [this](const std::string& s){log(s);},
                [this](const nova::SdkCheckResult& check){return request_security(check);},
                [this]{return cancel.load();});};
            cb.manual=[this](const nova::Auth4399::Captcha& captcha,const std::string& error){return request_manual(captcha,error);};
            cb.log=[this](const std::string& s){log(s);};cb.cancelled=[this]{return cancel.load();};
            result.sauth=nova::normalize_sauth(nova::login_with_captcha(cb));
            result.account_id=account.id;result.use_after=useAfter;result.start_after=startAfter;
        });
    }
    void choose_account(const nova::Account& account,bool startAfter=false) {
        if(account.sauth.empty()) {authenticate(account,true,startAfter);return;}
        auto chosen=account;chosen.sauth=nova::normalize_sauth(chosen.sauth);
        if(proxy.running()) proxy.set_sauth(chosen.sauth);
        active=std::move(chosen);append_log(L"已使用所选账号；后续启动器登录将使用该账号。");
        details();if(startAfter&&!proxy.running()) start_service();
    }
    void start_service() {
#ifdef NOVA_UI_SMOKE
        throw std::runtime_error("界面测试版本不开启网络服务");
#endif
        if(!active) throw std::runtime_error("请先使用一个账号");
        if(!nova::is_admin()) throw std::runtime_error("开启服务需要管理员权限，请重新运行正式版本");
        const auto sauth=active->sauth;
        run([this,sauth](Result&){
            if(nova::LoginRedirect::has_stale_state()) nova::LoginRedirect::recover();
            proxy.start(sauth);
            try {redirect.activate(proxy.certificate_pem());} catch(...) {if(!redirect.active()) proxy.stop();throw;}
            log("上号服务已开启，请在网易启动器进行一次登录");
        });
    }
    void result(std::unique_ptr<Result> result) {
        if(worker.joinable()) worker.join();
        busy=false;
        verifyingSauth.clear();
        if(result->cancelled) append_log(L"已取消登录。");
        if(!result->error.empty()) append_log(L"失败："+wide(result->error));
        if(result->verification_only) append_log(L"网易 SDK 已接受凭据；请回到启动器重新登录以确认上号结果。");
        if(!proxy.running()&&active&&std::none_of(data.accounts.begin(),data.accounts.end(),[&](const auto& a){return a.id==active->id;})) active.reset();
        try {
            if(!result->sauth.empty()&&!closing) {
                auto next=data;
                auto it=std::find_if(next.accounts.begin(),next.accounts.end(),[&](const auto& a){return a.id==result->account_id;});
                if(it==next.accounts.end()) throw std::runtime_error("账号已不存在，未保存新凭据");
                it->sauth=result->sauth;it->updated_at=nova::account_timestamp();const auto updated=*it;
                commit(std::move(next));refresh_list(updated.id);append_log(L"Sauth 已刷新并加密保存。");
                if(result->use_after||(active&&active->id==updated.id)) choose_account(updated,result->start_after);
            }
        } catch(const std::exception& e){result->error=e.what();append_log(L"失败："+wide(result->error));}
        update_controls();
        if(closing&&!result->error.empty()) {closing=false;append_log(L"操作未完成，窗口保持打开。请处理错误后重试关闭。");update_controls();}
        else if(closing) PostMessageW(window,WM_CLOSE,0,0);
        if(!busy&&!closing&&!pendingVerification.empty()) {
            auto pending=std::exchange(pendingVerification,{});
            if(active&&active->sauth==pending&&proxy.running()) login_failure(pending);
        }
    }
    void create(const wchar_t* cls,const wchar_t* label,DWORD style,int id,HFONT face=nullptr) {
        const DWORD extended=wcscmp(cls,L"EDIT")==0?WS_EX_CLIENTEDGE:0;
        HWND child=CreateWindowExW(extended,cls,label,WS_CHILD|WS_VISIBLE|style,0,0,0,0,window,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
        if(!child) throw std::runtime_error("创建界面控件失败");
        SendMessageW(child,WM_SETFONT,reinterpret_cast<WPARAM>(face?face:font),TRUE);
    }
    void initialize() {
        HDC dc=GetDC(window);dpi=GetDeviceCaps(dc,LOGPIXELSX);ReleaseDC(window,dc);
        auto makefont=[this](int size,int weight){return CreateFontW(-px(size),0,0,0,weight,FALSE,FALSE,FALSE,
            DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Microsoft YaHei UI");};
        font=makefont(15,FW_NORMAL);smallFont=makefont(13,FW_NORMAL);titleFont=makefont(24,FW_BOLD);nameFont=makefont(27,FW_BOLD);
        create(L"STATIC",L"账号列表",0,Count);
        create(L"LISTBOX",L"",WS_TABSTOP|WS_VSCROLL|LBS_NOTIFY|LBS_OWNERDRAWFIXED|LBS_HASSTRINGS|LBS_NOINTEGRALHEIGHT,Accounts);
        SendMessageW(control(Accounts),LB_SETITEMHEIGHT,0,px(72));
        create(L"STATIC",L"",0,DetailName,nameFont);create(L"STATIC",L"",0,DetailType);
        create(L"STATIC",L"",0,DetailUser);create(L"STATIC",L"",0,DetailCache);create(L"STATIC",L"",0,DetailTime,smallFont);
        create(L"STATIC",L"",0,ServiceState);create(L"STATIC",L"",0,ActiveName,smallFont);create(L"STATIC",L"",0,OcrState,smallFont);
        for(auto pair:std::vector<std::pair<int,const wchar_t*>>{{Add,L"添加账号"},{Edit,L"更改"},{View,L"查看"},{Use,L"使用账号"},
            {Remove,L"删除"},{Refresh,L"刷新 Sauth"},{Verify,L"安全验证"},{Toggle,L"开启"},{Launch,L"启动网易启动器"},{Browse,L"浏览…"},{Recover,L"恢复上次残留"}})
            create(L"BUTTON",pair.second,WS_TABSTOP|BS_OWNERDRAW,pair.first);
        create(L"EDIT",L"",WS_TABSTOP|ES_AUTOHSCROLL,Path);
        create(L"EDIT",L"",WS_VSCROLL|ES_MULTILINE|ES_AUTOVSCROLL|ES_READONLY,LogBox,smallFont);
        SendMessageW(control(Path),EM_SETLIMITTEXT,32760,0);
        try {data=store.load();} catch(const std::exception& e){storageHealthy=false;append_log(L"账号读取失败："+wide(e.what()));}
        set(Path,data.launcher_path.empty()?nova::discover_launcher():wide(data.launcher_path));
        set(OcrState,ocr.available()?L"验证码：本地 OCR · 自动三次后人工输入":L"验证码：OCR 不可用 · 将使用人工输入");
        if(!ocr.available()) append_log(L"OCR："+wide(ocr.status()));
        refresh_list();layout();
        append_log(L"就绪。账号使用 Windows DPAPI 加密保存在 data/accounts.dat。");
        if(nova::LoginRedirect::has_stale_state()) append_log(L"检测到网络恢复记录；当前有其他实例运行时请勿恢复。");
    }
    void move(int id,int x,int y,int w,int h){MoveWindow(control(id),px(x),px(y),px(w),px(h),TRUE);}
    void layout() {
        if(!font) return;
        RECT r{};GetClientRect(window,&r);const int w=MulDiv(r.right,96,dpi),h=MulDiv(r.bottom,96,dpi);
        const int x=348,right=w-x-28;
        move(Count,24,103,270,26);move(Accounts,16,144,288,h-168);
        move(ServiceState,x,32,right-260,24);move(ActiveName,x,64,right-260,24);move(Toggle,w-270,34,242,43);
        move(Add,x,116,124,37);move(Edit,x+138,116,82,37);move(View,x+234,116,82,37);move(Remove,w-110,116,82,37);
        move(DetailName,x+24,191,right-48,40);move(DetailType,x+24,238,right-48,25);
        move(DetailUser,x+24,279,right-48,25);move(DetailCache,x+24,313,right-48,26);move(DetailTime,x+24,347,right-48,23);
        move(Use,x+24,389,148,41);move(Refresh,x+186,389,148,41);move(OcrState,x+24,449,right-48,23);
        move(Verify,x+348,389,136,41);
        move(Path,x,h-194,right-104,28);move(Browse,w-118,h-195,90,30);
        move(Launch,x,h-152,174,36);move(Recover,x+188,h-152,160,36);move(LogBox,x,h-103,right,79);
        InvalidateRect(window,nullptr,TRUE);
    }
    void paint() {
        PAINTSTRUCT ps{};HDC dc=BeginPaint(window,&ps);RECT r{};GetClientRect(window,&r);fill(dc,r,canvas);
        fill(dc,RECT{0,0,px(320),r.bottom},RGB(255,255,255));fill(dc,RECT{px(319),0,px(320),r.bottom},line);
        SetBkMode(dc,TRANSPARENT);SetTextColor(dc,ink);SelectObject(dc,titleFont);
        RECT brand{px(24),px(25),px(298),px(63)};DrawTextW(dc,L"nova  上号器",-1,&brand,DT_LEFT|DT_SINGLELINE);
        SelectObject(dc,smallFont);SetTextColor(dc,muted);RECT sub{px(25),px(65),px(298),px(89)};
        DrawTextW(dc,L"SAUTH  /  4399 ACCOUNT",-1,&sub,DT_LEFT|DT_SINGLELINE);
        fill(dc,RECT{px(348),px(174),r.right-px(28),r.bottom-px(222)},RGB(255,255,255));EndPaint(window,&ps);
    }
    void draw(DRAWITEMSTRUCT& item) {
        HDC dc=item.hDC;SetBkMode(dc,TRANSPARENT);
        if(item.CtlID==Accounts) {
            if(item.itemID==static_cast<UINT>(-1)||item.itemID>=data.accounts.size()) return;
            const auto& a=data.accounts[item.itemID];const bool selectedRow=(item.itemState&ODS_SELECTED)!=0;
            fill(dc,item.rcItem,selectedRow?RGB(235,239,255):RGB(255,255,255));
            if(selectedRow) fill(dc,RECT{item.rcItem.left,item.rcItem.top+px(10),item.rcItem.left+px(3),item.rcItem.bottom-px(10)},accent);
            RECT title=item.rcItem;title.left+=px(15);title.right-=px(10);title.top+=px(12);title.bottom=title.top+px(24);
            SelectObject(dc,font);SetTextColor(dc,ink);auto name=wide(a.name);DrawTextW(dc,name.c_str(),-1,&title,DT_SINGLELINE|DT_END_ELLIPSIS);
            RECT meta=title;meta.top+=px(28);meta.bottom+=px(28);SelectObject(dc,smallFont);SetTextColor(dc,muted);
            auto description=a.kind==nova::AccountKind::Sauth?L"Sauth  ·  已保存":a.sauth.empty()?L"4399  ·  等待获取 Sauth":L"4399  ·  Sauth 已缓存";
            DrawTextW(dc,description,-1,&meta,DT_SINGLELINE|DT_END_ELLIPSIS);
            if(active&&active->id==a.id) {RECT dot{item.rcItem.right-px(20),item.rcItem.top+px(18),item.rcItem.right-px(12),item.rcItem.top+px(26)};fill(dc,dot,RGB(38,166,116));}
            if(item.itemState&ODS_FOCUS) DrawFocusRect(dc,&item.rcItem);
            return;
        }
        const bool primary=item.CtlID==Use||item.CtlID==Add;
        const bool on=item.CtlID==Toggle&&proxy.running();const bool disabled=(item.itemState&ODS_DISABLED)!=0;
        COLORREF bg=on?RGB(33,151,112):primary?accent:RGB(232,236,245);
        if(disabled) bg=RGB(230,232,237);else if(item.itemState&ODS_SELECTED) bg=on?RGB(22,128,92):RGB(198,208,243);
        fill(dc,item.rcItem,bg);SelectObject(dc,font);SetTextColor(dc,disabled?RGB(153,160,173):(primary||on)?RGB(255,255,255):ink);
        auto text=control_text(item.hwndItem);RECT label=item.rcItem;DrawTextW(dc,text.c_str(),-1,&label,DT_CENTER|DT_VCENTER|DT_SINGLELINE);
        if(item.itemState&ODS_FOCUS) {InflateRect(&label,-px(4),-px(4));DrawFocusRect(dc,&label);}
    }
    void context_menu(POINT p) {
        if(busy||closing) return;
        if(p.x==-1&&p.y==-1) {RECT r{};GetWindowRect(control(Accounts),&r);p={r.left+px(30),r.top+px(40)};}
        else {POINT local=p;ScreenToClient(control(Accounts),&local);const auto hit=SendMessageW(control(Accounts),LB_ITEMFROMPOINT,0,MAKELPARAM(local.x,local.y));
            if(HIWORD(hit)==0) {SendMessageW(control(Accounts),LB_SETCURSEL,LOWORD(hit),0);details();}}
        const auto* a=selected();if(!a) return;
        HMENU menu=CreatePopupMenu();AppendMenuW(menu,MF_STRING,Use,L"使用账号");
        if(a->kind==nova::AccountKind::Password4399) AppendMenuW(menu,MF_STRING,Refresh,L"刷新 Sauth");
        if(!a->sauth.empty()) AppendMenuW(menu,MF_STRING,Verify,L"安全验证");
        AppendMenuW(menu,MF_STRING,Edit,L"更改");AppendMenuW(menu,MF_STRING,View,L"查看");
        const auto id=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,p.x,p.y,0,window,nullptr);DestroyMenu(menu);
        if(id) command(static_cast<int>(id),0);
    }
    void command(int id,int notification) {
        if(id==Accounts&&notification==LBN_SELCHANGE&&!listUpdating) {details();return;}
        if(busy||closing) return;
        try {
            if(id==Accounts) {if(notification==LBN_DBLCLK&&selected()) choose_account(*selected());return;}
            if(id==Add||id==Edit||id==View) {
                nova::Account a;if(id!=Add) {if(!selected()) return;a=*selected();}
                if(nova::ui::edit_account(window,font,a,id==View)&&id!=View) {
                    a.updated_at=nova::account_timestamp();
                    auto next=data;if(id==Add){a.id=nova::new_account_id();next.accounts.push_back(a);}
                    else {auto it=std::find_if(next.accounts.begin(),next.accounts.end(),[&](const auto& old){return old.id==a.id;});if(it!=next.accounts.end()) *it=a;}
                    next.selected_account_id=a.id;commit(std::move(next));refresh_list(a.id);append_log(L"账号已加密保存。");
                    if(active&&active->id==a.id) append_log(L"已保存更改；点击“使用账号”应用新凭据。");
                }
            } else if(id==Remove&&selected()) {
                const auto account=*selected();
                if(MessageBoxW(window,L"删除所选账号及其本地凭据？",L"删除账号",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES) return;
                auto next=data;next.accounts.erase(std::remove_if(next.accounts.begin(),next.accounts.end(),[&](const auto& a){return a.id==account.id;}),next.accounts.end());
                next.selected_account_id.clear();commit(std::move(next));refresh_list();
                if(active&&active->id==account.id) {if(!proxy.running()) active.reset();else append_log(L"账号已删除；当前服务凭据保留至切换账号或停止。");}
                details();
            } else if(id==Use&&selected()) choose_account(*selected());
            else if(id==Refresh&&selected()&&selected()->kind==nova::AccountKind::Password4399) authenticate(*selected(),false,false);
            else if(id==Verify&&selected()&&!selected()->sauth.empty()) verify_cached(selected()->sauth);
            else if(id==Toggle) {
                if(proxy.running()) run([this](Result&){redirect.deactivate();proxy.stop();log("服务已停止，网络配置已恢复");});
                else if(active) start_service();else if(selected()) choose_account(*selected(),true);
            } else if(id==Browse) {
                wchar_t path[32768]{};const auto old=control_text(control(Path));wcsncpy(path,old.c_str(),32767);
                OPENFILENAMEW o{};o.lStructSize=sizeof(o);o.hwndOwner=window;o.lpstrFile=path;o.nMaxFile=32768;
                o.lpstrFilter=L"网易启动器\0WPFLauncher*.exe\0可执行文件\0*.exe\0\0";o.Flags=OFN_FILEMUSTEXIST|OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR;
                if(GetOpenFileNameW(&o)){set(Path,path);commit(data);}
            } else if(id==Launch) {commit(data);nova::launch_launcher(control_text(control(Path)));append_log(L"已启动所选启动器。");}
            else if(id==Recover) {
#ifdef NOVA_UI_SMOKE
                throw std::runtime_error("界面测试版本不修改网络配置");
#endif
                if(proxy.running()) throw std::runtime_error("请先关闭当前服务");
                run([](Result&){nova::LoginRedirect::recover();});}
        } catch(const std::exception& e){append_log(L"失败："+wide(e.what()));}
    }
    void close() {
        closing=true;cancel=true;cancel_manual();
        if(busy) {append_log(L"正在取消操作，完成网络恢复后关闭…");update_controls();return;}
        if(proxy.running()||redirect.active()) {run([this](Result&){redirect.deactivate();proxy.stop();});return;}
        try {if(storageHealthy){if(const auto* a=selected()) data.selected_account_id=a->id;commit(data);}}
        catch(const std::exception& e){append_log(L"保存设置失败："+wide(e.what()));}
        DestroyWindow(window);
    }
};

LRESULT CALLBACK window_proc(HWND h,UINT m,WPARAM w,LPARAM l) {
    auto* app=reinterpret_cast<Application*>(GetWindowLongPtrW(h,GWLP_USERDATA));
    if(m==WM_NCCREATE){app=static_cast<Application*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);app->window=h;SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(app));}
    if(app) try {
        if(m==WM_COMMAND){app->command(LOWORD(w),HIWORD(w));return 0;}
        if(m==WM_PAINT){app->paint();return 0;}
        if(m==WM_ERASEBKGND) return 1;
        if(m==WM_SIZE){app->layout();return 0;}
        if(m==WM_GETMINMAXINFO){auto* info=reinterpret_cast<MINMAXINFO*>(l);info->ptMinTrackSize={app->px(1040),app->px(760)};return 0;}
        if(m==WM_CTLCOLORSTATIC||m==WM_CTLCOLOREDIT||m==WM_CTLCOLORLISTBOX){HDC dc=reinterpret_cast<HDC>(w);SetTextColor(dc,ink);SetBkMode(dc,TRANSPARENT);
            const int id=GetDlgCtrlID(reinterpret_cast<HWND>(l));return reinterpret_cast<LRESULT>((id==ServiceState||id==ActiveName)?app->background:app->white);}
        if(m==WM_DRAWITEM){app->draw(*reinterpret_cast<DRAWITEMSTRUCT*>(l));return TRUE;}
        if(m==WM_MEASUREITEM){reinterpret_cast<MEASUREITEMSTRUCT*>(l)->itemHeight=static_cast<UINT>(app->px(72));return TRUE;}
        if(m==WM_CONTEXTMENU&&reinterpret_cast<HWND>(w)==app->control(Accounts)){app->context_menu(POINT{GET_X_LPARAM(l),GET_Y_LPARAM(l)});return 0;}
        if(m==kLog){std::unique_ptr<std::wstring> s(reinterpret_cast<std::wstring*>(l));app->append_log(*s);return 0;}
        if(m==kResult){app->result(std::unique_ptr<Result>(reinterpret_cast<Result*>(l)));return 0;}
        if(m==kManual){std::unique_ptr<std::shared_ptr<ManualRequest>> request(reinterpret_cast<std::shared_ptr<ManualRequest>*>(l));app->manual(*request);return 0;}
        if(m==kSecurity){std::unique_ptr<std::shared_ptr<SecurityRequest>> request(reinterpret_cast<std::shared_ptr<SecurityRequest>*>(l));app->security(*request);return 0;}
        if(m==kLoginFailure){std::unique_ptr<std::string> sauth(reinterpret_cast<std::string*>(l));app->login_failure(*sauth);return 0;}
        if(m==WM_CLOSE){app->close();return 0;}
        if(m==WM_DESTROY){PostQuitMessage(0);return 0;}
    } catch(const std::exception& e){app->append_log(L"失败："+wide(e.what()));return 0;}
      catch(...){app->append_log(L"界面操作出现未知错误");return 0;}
    return DefWindowProcW(h,m,w,l);
}
}

int WINAPI wWinMain(HINSTANCE instance,HINSTANCE,PWSTR,int show) {
#ifdef NOVA_UI_SMOKE
    constexpr auto mutexName=L"Local\\NovaLoginExternalProxy-ui-smoke";
#else
    constexpr auto mutexName=L"Local\\NovaLoginExternalProxy-v1";
#endif
    HANDLE raw=CreateMutexW(nullptr,FALSE,mutexName);if(!raw) return 1;const DWORD state=GetLastError();
    std::unique_ptr<void,decltype(&CloseHandle)> mutex(raw,&CloseHandle);
    if(state==ERROR_ALREADY_EXISTS){MessageBoxW(nullptr,L"nova 上号器已在运行，请先关闭旧窗口再启动新版。",L"nova 上号器",MB_ICONINFORMATION);return 0;}
    SetProcessDPIAware();INITCOMMONCONTROLSEX cc{sizeof(cc),ICC_STANDARD_CLASSES};InitCommonControlsEx(&cc);
    Gdiplus::GdiplusStartupInput input;ULONG_PTR token=0;if(Gdiplus::GdiplusStartup(&token,&input,nullptr)!=Gdiplus::Ok) return 1;
    int exitCode=0;
    try {
        Application app;
        WNDCLASSEXW cls{};cls.cbSize=sizeof(cls);cls.hInstance=instance;cls.lpfnWndProc=window_proc;cls.lpszClassName=L"NovaLoginAccountWindow";
        cls.hCursor=LoadCursorW(nullptr,IDC_ARROW);cls.hIcon=LoadIconW(nullptr,IDI_APPLICATION);cls.hbrBackground=app.background;
        if(!RegisterClassExW(&cls)) throw std::runtime_error("注册窗口失败");
        HDC dc=GetDC(nullptr);app.dpi=GetDeviceCaps(dc,LOGPIXELSX);ReleaseDC(nullptr,dc);
        const DWORD style=WS_OVERLAPPEDWINDOW;
        RECT rect{0,0,app.px(1120),app.px(730)};AdjustWindowRectEx(&rect,style,FALSE,0);
        HWND h=CreateWindowExW(0,cls.lpszClassName,L"nova 上号器 · 账号管理",style,CW_USEDEFAULT,CW_USEDEFAULT,
            rect.right-rect.left,rect.bottom-rect.top,nullptr,nullptr,instance,&app);
        if(!h) throw std::runtime_error("创建主窗口失败");
        app.initialize();ShowWindow(h,show);UpdateWindow(h);
        MSG msg{};int status;
        while((status=GetMessageW(&msg,nullptr,0,0))>0){if(!IsDialogMessageW(h,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
        if(status<0) exitCode=1;
    } catch(const std::exception& e){MessageBoxW(nullptr,wide(e.what()).c_str(),L"nova 上号器",MB_ICONERROR);exitCode=1;}
    Gdiplus::GdiplusShutdown(token);return exitCode;
}
