#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ui_dialogs.hpp"
#include "protocol.hpp"
#include <objidl.h>
#include <gdiplus.h>
#include <algorithm>
#include <cctype>
#include <memory>
#include <stdexcept>
#include <utility>

namespace nova::ui {
namespace {
constexpr COLORREF kBackground = RGB(246,248,252);
constexpr COLORREF kMuted = RGB(100,116,139);
constexpr UINT kCancelDialog = WM_APP + 97;
HWND active_dialog = nullptr; // UI thread only.

std::wstring wide(const std::string& value) {
    if (value.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0);
    if (!count) throw std::runtime_error("文本不是有效的 UTF-8");
    std::wstring result(static_cast<std::size_t>(count), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), count);
    return result;
}
std::string utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw std::runtime_error("无法读取输入文字");
    std::string result(static_cast<std::size_t>(count), '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), count, nullptr, nullptr);
    return result;
}
std::wstring get_text(HWND control) {
    const int count = GetWindowTextLengthW(control);
    std::wstring value(static_cast<std::size_t>(count) + 1, L'\0');
    GetWindowTextW(control, value.data(), count + 1);
    value.resize(static_cast<std::size_t>(count));
    return value;
}
std::string trim(std::string value) {
    auto not_space = [](unsigned char c) {return !std::isspace(c);};
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), not_space));
    value.erase(std::find_if(value.rbegin(), value.rend(), not_space).base(), value.end());
    return value;
}

struct Modal {
    HWND window = nullptr;
    HWND owner = nullptr;
    HFONT font = nullptr;
    HFONT title_font = nullptr;
    HBRUSH background = nullptr;
    bool done = false;
    bool accepted = false;
    int dpi = 96;
    explicit Modal(HWND owner_value, HFONT font_value) : owner(owner_value), font(font_value) {
        dpi = static_cast<int>(GetDpiForWindow(owner));
        if (dpi <= 0) dpi = 96;
        background = CreateSolidBrush(kBackground);
        title_font = CreateFontW(-scale(23),0,0,0,FW_SEMIBOLD,FALSE,FALSE,FALSE,
            DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,
            DEFAULT_PITCH,L"Microsoft YaHei UI");
        if (!background || !title_font) {
            if(title_font) DeleteObject(title_font);
            if(background) DeleteObject(background);
            title_font=nullptr;background=nullptr;
            throw std::runtime_error("创建对话框样式失败");
        }
    }
    virtual ~Modal() {
        if (window && IsWindow(window)) DestroyWindow(window);
        if (title_font) DeleteObject(title_font);
        if (background) DeleteObject(background);
    }
    int scale(int value) const {return MulDiv(value,dpi,96);}
    HWND item(int id) const {return GetDlgItem(window,id);}
    HWND add(const wchar_t* cls, const wchar_t* label, DWORD style,
             int x,int y,int w,int h,int id = 0) {
        const DWORD ex = (style & WS_BORDER) ? WS_EX_CLIENTEDGE : 0;
        HWND child = CreateWindowExW(ex,cls,label,WS_CHILD|WS_VISIBLE|style,
            scale(x),scale(y),scale(w),scale(h),window,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
        if (!child) throw std::runtime_error("创建对话框控件失败");
        SendMessageW(child,WM_SETFONT,reinterpret_cast<WPARAM>(font),TRUE);
        return child;
    }
    void title(const wchar_t* label, int width) {
        HWND heading = add(L"STATIC",label,0,26,22,width,36);
        SendMessageW(heading,WM_SETFONT,reinterpret_cast<WPARAM>(title_font),TRUE);
    }
    void move(int id,int x,int y,int w,int h) {
        MoveWindow(item(id),scale(x),scale(y),scale(w),scale(h),TRUE);
    }
    void finish(bool success) {accepted=success;done=true;ShowWindow(window,SW_HIDE);}
    virtual void initialize() = 0;
    virtual void command(int id,int notification) = 0;
    virtual HWND first_focus() const = 0;
    static LRESULT CALLBACK procedure(HWND h,UINT message,WPARAM w,LPARAM l) {
        auto* self=reinterpret_cast<Modal*>(GetWindowLongPtrW(h,GWLP_USERDATA));
        if(message==WM_NCCREATE) {
            self=static_cast<Modal*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
            self->window=h;
            SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(self));
        }
        if(!self) return DefWindowProcW(h,message,w,l);
        try {
            switch(message) {
            case WM_COMMAND:
                self->command(LOWORD(w),HIWORD(w));return 0;
            case DM_GETDEFID: {
                const HWND save=self->item(IDOK);
                return MAKELRESULT(save&&IsWindowVisible(save)&&IsWindowEnabled(save)?IDOK:IDCANCEL,DC_HASDEFID);
            }
            case WM_CLOSE: case kCancelDialog:
                self->finish(false);return 0;
            case WM_CTLCOLORSTATIC: {
                HDC dc=reinterpret_cast<HDC>(w);
                SetTextColor(dc,kMuted);SetBkColor(dc,kBackground);
                return reinterpret_cast<LRESULT>(self->background);
            }
            case WM_CTLCOLORDLG: case WM_CTLCOLORBTN:
                return reinterpret_cast<LRESULT>(self->background);
            case WM_ERASEBKGND: {
                RECT rect{};GetClientRect(h,&rect);
                FillRect(reinterpret_cast<HDC>(w),&rect,self->background);return 1;
            }
            case WM_NCDESTROY:
                self->window=nullptr;SetWindowLongPtrW(h,GWLP_USERDATA,0);break;
            default:break;
            }
        } catch(const std::exception& error) {
            // No C++ exception may leave a window procedure. Messages contain no input values.
            std::wstring message_text;
            try {message_text=wide(error.what());} catch(...) {message_text=L"操作失败，请重试。";}
            MessageBoxW(h,message_text.c_str(),L"nova 上号器",MB_OK|MB_ICONINFORMATION);
            return 0;
        } catch(...) {
            MessageBoxW(h,L"操作失败，请重试。",L"nova 上号器",MB_OK|MB_ICONERROR);return 0;
        }
        return DefWindowProcW(h,message,w,l);
    }
    bool run(const wchar_t* caption,int width,int height) {
        static const ATOM registered=[] {
            WNDCLASSEXW c{};c.cbSize=sizeof(c);c.hInstance=GetModuleHandleW(nullptr);
            c.lpfnWndProc=procedure;c.lpszClassName=L"NovaAccountModal-v1";
            c.hCursor=LoadCursorW(nullptr,IDC_ARROW);
            return RegisterClassExW(&c);
        }();
        if (!registered) throw std::runtime_error("注册对话框失败");
        constexpr DWORD style=WS_POPUP|WS_CAPTION|WS_SYSMENU;
        RECT extent{0,0,scale(width),scale(height)};
        AdjustWindowRectEx(&extent,style,FALSE,WS_EX_DLGMODALFRAME);
        RECT parent{};GetWindowRect(owner,&parent);
        const int w=extent.right-extent.left,h=extent.bottom-extent.top;
        int x=parent.left+(parent.right-parent.left-w)/2;
        int y=parent.top+(parent.bottom-parent.top-h)/2;
        MONITORINFO monitor{};monitor.cbSize=sizeof(monitor);
        if(GetMonitorInfoW(MonitorFromWindow(owner,MONITOR_DEFAULTTONEAREST),&monitor)) {
            x=std::max(static_cast<int>(monitor.rcWork.left),
                std::min(x,static_cast<int>(monitor.rcWork.right)-w));
            y=std::max(static_cast<int>(monitor.rcWork.top),
                std::min(y,static_cast<int>(monitor.rcWork.bottom)-h));
        }
        HWND hwindow=CreateWindowExW(WS_EX_DLGMODALFRAME,L"NovaAccountModal-v1",caption,
            style,x,y,w,h,owner,nullptr,GetModuleHandleW(nullptr),this);
        if(!hwindow) throw std::runtime_error("创建对话框失败");
        initialize();
        const bool owner_was_enabled=IsWindowEnabled(owner)!=FALSE;
        EnableWindow(owner,FALSE);
        HWND previous=active_dialog;active_dialog=hwindow;
        ShowWindow(hwindow,SW_SHOW);SetForegroundWindow(hwindow);SetFocus(first_focus());
        MSG message{};
        while(!done) {
            const BOOL status=GetMessageW(&message,nullptr,0,0);
            if(status<=0) {
                if(status==0) PostQuitMessage(static_cast<int>(message.wParam));
                done=true;accepted=false;break;
            }
            if(message.message==WM_KEYDOWN && message.wParam==VK_TAB && !(GetKeyState(VK_CONTROL)&0x8000)) {
                const HWND next=GetNextDlgTabItem(hwindow,GetFocus(),(GetKeyState(VK_SHIFT)&0x8000)?TRUE:FALSE);
                if(next) SetFocus(next);
                continue;
            }
            if(message.message==WM_KEYDOWN && message.wParam==VK_ESCAPE) {
                finish(false);continue;
            }
            if(!IsDialogMessageW(hwindow,&message)) {TranslateMessage(&message);DispatchMessageW(&message);}
        }
        active_dialog=previous;
        if(owner_was_enabled && IsWindow(owner)) EnableWindow(owner,TRUE);
        if(IsWindow(owner)) SetActiveWindow(owner);
        if(window) DestroyWindow(window);
        return accepted;
    }
};

enum : int {Type=100,Name,UserLabel,User,PassLabel,Pass,ShowPassword,
    SauthLabel,Sauth,Hint,Image,Code,Refresh,SecurityMessage,SmsNumber,SmsContent};
struct AccountDialog final : Modal {
    Account original;
    Account result;
    bool view;
    AccountDialog(HWND owner_value,HFONT font_value,const Account& value,bool read_only)
        : Modal(owner_value,font_value),original(value),result(value),view(read_only) {}
    void initialize() override {
        title(view?L"账号详情":(original.id.empty()?L"添加账号":L"更改账号"),590);
        add(L"STATIC",view?L"凭据已在本机加密保存。":L"选择登录方式，保存后即可在左侧账号列表中使用。",0,28,65,590,24);
        add(L"STATIC",L"账号类型",0,28,105,92,25);
        HWND type=add(L"COMBOBOX",L"",WS_TABSTOP|CBS_DROPDOWNLIST|WS_VSCROLL,124,101,202,220,Type);
        SendMessageW(type,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"Sauth 登录"));
        SendMessageW(type,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"4399 账号密码"));
        SendMessageW(type,CB_SETCURSEL,original.kind==AccountKind::Password4399?1:0,0);
        EnableWindow(type,!view);
        add(L"STATIC",L"显示名称",0,28,150,92,25);
        add(L"EDIT",wide(original.name).c_str(),WS_TABSTOP|WS_BORDER|ES_AUTOHSCROLL,124,146,494,30,Name);
        SendMessageW(item(Name),EM_SETLIMITTEXT,128,0);
        add(L"STATIC",L"4399 账号",0,28,197,92,25,UserLabel);
        add(L"EDIT",wide(original.username).c_str(),WS_TABSTOP|WS_BORDER|ES_AUTOHSCROLL,124,193,494,30,User);
        SendMessageW(item(User),EM_SETLIMITTEXT,512,0);
        add(L"STATIC",L"密码",0,28,243,92,25,PassLabel);
        add(L"EDIT",wide(original.password).c_str(),WS_TABSTOP|WS_BORDER|ES_AUTOHSCROLL|ES_PASSWORD,124,239,352,30,Pass);
        SendMessageW(item(Pass),EM_SETLIMITTEXT,1024,0);
        add(L"BUTTON",L"显示密码",WS_TABSTOP|BS_AUTOCHECKBOX,488,240,130,28,ShowPassword);
        add(L"STATIC",L"Sauth",0,28,196,590,26,SauthLabel);
        add(L"EDIT",wide(original.sauth).c_str(),WS_TABSTOP|WS_BORDER|WS_VSCROLL|
            ES_MULTILINE|ES_AUTOVSCROLL|ES_WANTRETURN,28,227,590,228,Sauth);
        SendMessageW(item(Sauth),EM_SETLIMITTEXT,1024*1024,0);
        add(L"STATIC",L"",0,28,470,590,58,Hint);
        add(L"BUTTON",view?L"关闭":L"取消",WS_TABSTOP|BS_PUSHBUTTON,390,543,105,37,IDCANCEL);
        add(L"BUTTON",L"保存账号",WS_TABSTOP|BS_DEFPUSHBUTTON,508,543,110,37,IDOK);
        if(view) {
            ShowWindow(item(IDOK),SW_HIDE);move(IDCANCEL,508,543,110,37);
            for(int id:{Name,User,Pass,Sauth}) SendMessageW(item(id),EM_SETREADONLY,TRUE,0);
        }
        update_kind();
    }
    void update_kind() {
        const bool password=SendMessageW(item(Type),CB_GETCURSEL,0,0)==1;
        for(int id:{UserLabel,User,PassLabel,Pass,ShowPassword}) ShowWindow(item(id),password?SW_SHOW:SW_HIDE);
        SetWindowTextW(item(SauthLabel),password?L"已缓存 Sauth":L"Sauth（原始 JSON 或含 sauth_json 的包装 JSON）");
        move(SauthLabel,28,password?291:196,590,26);
        move(Sauth,28,password?321:227,590,password?134:228);
        SendMessageW(item(Sauth),EM_SETREADONLY,view||password,0);
        SetWindowTextW(item(Hint),password
            ?L"使用账号时可自动取得 Sauth；在左侧选择“刷新 Sauth”可重新登录。更改账号或密码后会清除旧缓存。"
            :L"支持粘贴完整的 Sauth。保存时会检查格式，之后可直接选择并使用。");
        InvalidateRect(window,nullptr,TRUE);
    }
    HWND first_focus() const override {return item(view?IDCANCEL:Name);}
    void command(int id,int notification) override {
        if(id==IDCANCEL) {finish(false);return;}
        if(id==ShowPassword && notification==BN_CLICKED) {
            const bool show=SendMessageW(item(ShowPassword),BM_GETCHECK,0,0)==BST_CHECKED;
            SendMessageW(item(Pass),EM_SETPASSWORDCHAR,show?0:static_cast<WPARAM>(L'●'),0);
            InvalidateRect(item(Pass),nullptr,TRUE);return;
        }
        if(id==Type && notification==CBN_SELCHANGE) {update_kind();return;}
        if(id!=IDOK || view) return;
        Account next=original;
        next.name=trim(utf8(get_text(item(Name))));
        if(next.name.empty()) throw std::runtime_error("请填写账号的显示名称");
        next.kind=SendMessageW(item(Type),CB_GETCURSEL,0,0)==1?AccountKind::Password4399:AccountKind::Sauth;
        if(next.kind==AccountKind::Password4399) {
            next.username=trim(utf8(get_text(item(User))));
            next.password=utf8(get_text(item(Pass)));
            if(next.username.empty()||next.password.empty()) throw std::runtime_error("请填写 4399 账号和密码");
            if(original.kind!=AccountKind::Password4399 || next.username!=original.username || next.password!=original.password)
                next.sauth.clear();
        } else {
            next.sauth=normalize_sauth(utf8(get_text(item(Sauth))));
            next.username.clear();next.password.clear();
        }
        result=std::move(next);finish(true);
    }
};

struct CaptchaDialog final : Modal {
    const std::vector<unsigned char>& image;
    const std::string& previous_error;
    HBITMAP bitmap=nullptr;
    ManualCaptchaAnswer answer;
    CaptchaDialog(HWND owner_value,HFONT font_value,const std::vector<unsigned char>& bytes,const std::string& error)
        : Modal(owner_value,font_value),image(bytes),previous_error(error) {}
    ~CaptchaDialog() override {
        if(bitmap) {
            if(window) SendMessageW(item(Image),STM_SETIMAGE,IMAGE_BITMAP,0);
            DeleteObject(bitmap);
        }
    }
    void initialize() override {
        title(L"请手动输入验证码",466);
        add(L"STATIC",L"自动识别未通过，请输入图片中的文字继续登录。",0,28,67,466,26);
        add(L"STATIC",L"",SS_BITMAP|SS_CENTERIMAGE,28,109,224,70,Image);
        add(L"BUTTON",L"换一张图片",WS_TABSTOP|BS_PUSHBUTTON,279,126,215,36,Refresh);
        add(L"STATIC",L"验证码",0,28,205,75,27);
        add(L"EDIT",L"",WS_TABSTOP|WS_BORDER|ES_AUTOHSCROLL,111,200,383,34,Code);
        SendMessageW(item(Code),EM_SETLIMITTEXT,32,0);
        std::wstring detail=previous_error.empty()?L"输入不区分两侧空格，验证码仅用于本次登录。":wide(previous_error);
        add(L"STATIC",detail.c_str(),SS_ENDELLIPSIS,28,250,466,39);
        add(L"BUTTON",L"取消登录",WS_TABSTOP|BS_PUSHBUTTON,266,304,106,38,IDCANCEL);
        add(L"BUTTON",L"继续登录",WS_TABSTOP|BS_DEFPUSHBUTTON,385,304,109,38,IDOK);
        set_image();
    }
    void set_image() {
        if(image.empty() || image.size()>2*1024*1024) throw std::runtime_error("验证码图片为空或过大，请刷新");
        HGLOBAL memory=GlobalAlloc(GMEM_MOVEABLE,image.size());
        if(!memory) throw std::runtime_error("验证码图片内存不足");
        void* data=GlobalLock(memory);
        if(!data) {GlobalFree(memory);throw std::runtime_error("验证码图片无法读取");}
        CopyMemory(data,image.data(),image.size());GlobalUnlock(memory);
        IStream* raw=nullptr;
        if(FAILED(CreateStreamOnHGlobal(memory,TRUE,&raw))) {
            GlobalFree(memory);throw std::runtime_error("验证码图片流创建失败");
        }
        std::unique_ptr<IStream,void(*)(IStream*)> stream(raw,[](IStream* value){value->Release();});
        Gdiplus::Bitmap source(stream.get());
        if(source.GetLastStatus()!=Gdiplus::Ok || !source.GetWidth() || !source.GetHeight())
            throw std::runtime_error("验证码图片解码失败，请刷新");
        const int image_width=scale(224),image_height=scale(70);
        Gdiplus::Bitmap scaled(image_width,image_height,PixelFormat32bppARGB);
        Gdiplus::Graphics graphics(&scaled);
        graphics.Clear(Gdiplus::Color::White);
        graphics.SetInterpolationMode(Gdiplus::InterpolationModeNearestNeighbor);
        const double ratio=std::min(static_cast<double>(image_width)/source.GetWidth(),
            static_cast<double>(image_height)/source.GetHeight());
        const int w=static_cast<int>(source.GetWidth()*ratio),h=static_cast<int>(source.GetHeight()*ratio);
        if(graphics.DrawImage(&source,(image_width-w)/2,(image_height-h)/2,w,h)!=Gdiplus::Ok ||
           scaled.GetHBITMAP(Gdiplus::Color::White,&bitmap)!=Gdiplus::Ok)
            throw std::runtime_error("验证码图片无法显示，请刷新");
        SendMessageW(item(Image),STM_SETIMAGE,IMAGE_BITMAP,reinterpret_cast<LPARAM>(bitmap));
    }
    HWND first_focus() const override {return item(Code);}
    void command(int id,int) override {
        if(id==IDCANCEL) {finish(false);return;}
        if(id==Refresh) {answer.action=ManualCaptchaAnswer::Action::Refresh;finish(true);return;}
        if(id==IDOK) {
            answer.code=trim(utf8(get_text(item(Code))));
            if(answer.code.empty()) throw std::runtime_error("请输入图片中的验证码");
            answer.action=ManualCaptchaAnswer::Action::Submit;finish(true);
        }
    }
};

struct SecurityDialog final : Modal {
    const SdkCheckResult& check;
    SecurityDialog(HWND owner_value,HFONT font_value,const SdkCheckResult& challenge)
        : Modal(owner_value,font_value),check(challenge) {}
    void initialize() override {
        title(L"需要完成安全验证",564);
        add(L"STATIC",L"请按服务器提示完成账号安全验证。",0,28,65,564,26);
        std::wstring label=L"服务器提示";
        if(check.code) label+=L"  ·  "+std::to_wstring(check.code);
        if(!check.status.empty()) label+=L"  /  "+wide(check.status);
        add(L"STATIC",label.c_str(),SS_ENDELLIPSIS,28,103,564,25);
        std::wstring message=check.message.empty()?L"服务器未提供详细步骤，请在官方客户端完成账号安全验证后重新检查。":wide(check.message);
        add(L"EDIT",message.c_str(),WS_TABSTOP|WS_BORDER|WS_VSCROLL|ES_MULTILINE|
            ES_AUTOVSCROLL|ES_READONLY,28,132,564,150,SecurityMessage);
        SendMessageW(item(SecurityMessage),EM_SETLIMITTEXT,1024*1024,0);
        const bool has_sms=!check.sms_number.empty()||!check.sms_content.empty();
        if(has_sms) {
            add(L"STATIC",L"短信收件人",0,28,301,110,26);
            add(L"EDIT",wide(check.sms_number).c_str(),WS_TABSTOP|WS_BORDER|
                ES_AUTOHSCROLL|ES_READONLY,145,297,447,31,SmsNumber);
            add(L"STATIC",L"短信内容",0,28,345,110,26);
            add(L"EDIT",wide(check.sms_content).c_str(),WS_TABSTOP|WS_BORDER|
                ES_AUTOHSCROLL|ES_READONLY,145,341,447,31,SmsContent);
            add(L"STATIC",L"可选中文字后复制，在手机短信应用中按提示发送。",0,28,384,564,28,Hint);
        } else {
            add(L"STATIC",L"完成服务器要求的步骤后，再点击“我已完成，重新检查”。",0,28,302,564,49,Hint);
        }
        const int button_y=has_sms?435:390;
        add(L"BUTTON",L"取消登录",WS_TABSTOP|BS_PUSHBUTTON,235,button_y,110,38,IDCANCEL);
        add(L"BUTTON",L"我已完成，重新检查",WS_TABSTOP|BS_DEFPUSHBUTTON,359,button_y,233,38,IDOK);
        EnableWindow(item(IDOK),check.can_recheck);
        if(!check.can_recheck) SetWindowTextW(item(Hint),L"当前验证结果无法直接重新检查，请取消后重新登录。");
    }
    HWND first_focus() const override {return item(check.can_recheck?IDOK:IDCANCEL);}
    void command(int id,int) override {
        if(id==IDCANCEL) finish(false);
        else if(id==IDOK&&check.can_recheck) finish(true);
    }
};
} // namespace

bool edit_account(HWND owner,HFONT font,Account& account,bool view_only) {
    AccountDialog dialog(owner,font,account,view_only);
    const bool saved=dialog.run(view_only?L"查看账号 · nova":L"管理账号 · nova",646,606);
    if(saved&&!view_only) account=std::move(dialog.result);
    return saved&&!view_only;
}
ManualCaptchaAnswer manual_captcha(HWND owner,HFONT font,
    const std::vector<unsigned char>& image,const std::string& previous_error) {
    CaptchaDialog dialog(owner,font,image,previous_error);
    if(!dialog.run(L"人工验证码 · nova",522,365)) return {};
    return std::move(dialog.answer);
}
bool security_verification(HWND owner,HFONT font,const SdkCheckResult& check) {
    SecurityDialog dialog(owner,font,check);
    const bool has_sms=!check.sms_number.empty()||!check.sms_content.empty();
    return dialog.run(L"账号安全验证 · nova",620,has_sms?500:455);
}
void cancel_active_dialog() noexcept {
    if(active_dialog&&IsWindow(active_dialog)) SendMessageW(active_dialog,kCancelDialog,0,0);
}
} // namespace nova::ui
