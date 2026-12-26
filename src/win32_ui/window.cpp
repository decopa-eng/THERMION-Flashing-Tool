#include <thermion/ui/window.hpp>
#include "renderer.hpp"
#include "drop.hpp"
#include <algorithm>
#include <cwchar>
#include <exception>
namespace thermion::ui {
namespace {
constexpr wchar_t class_name[]=L"THERMION.HostPreview.v1";
constexpr DWORD style=WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN;
constexpr DWORD exstyle=WS_EX_CONTROLPARENT;
int scale(int n,UINT dpi)noexcept{return MulDiv(n,static_cast<int>(dpi),96);}
struct Buffer {
    std::array<wchar_t,8192> text{};std::size_t n{};
    void add(std::wstring_view s)noexcept{
        const auto count=std::min(s.size(),text.size()-1-n);
        std::copy_n(s.begin(),count,text.begin()+static_cast<std::ptrdiff_t>(n));n+=count;text[n]=L'\0';
    }
    template<class T>void number(std::optional<T> v,std::wstring_view absent)noexcept{
        if(!v){add(absent);return;}
        wchar_t tmp[32]{};const auto len=std::swprintf(tmp,std::size(tmp),L"%llu",static_cast<unsigned long long>(*v));
        if(len>0)add(std::wstring_view(tmp,static_cast<std::size_t>(len)));
    }
};
}
struct Window::State {
    Requests& requests;DWORD thread=GetCurrentThreadId();HWND hwnd{},mode{},language{},review{},cancel{},browse_button{},crash_button{},profile_label{},profile_combo{},status_label{},status{};
    std::optional<bool> profile_language;
    HFONT font{};UINT dpi=96;bool reduced=true,contrast=false;bool has_view=false,close_requested=false;bool offline_only{};
    std::size_t last_timeline_size{};std::uint64_t last_timeline_generation{},last_timeline_sequence{};
    p::Model model;p::View last{};Renderer renderer;
    std::shared_ptr<Mailbox> mailbox=std::make_shared<Mailbox>();DropRegistration drop;
    std::uint64_t import_operation{},import_generation{};
    std::optional<p::d::CrashSummary> last_crash_result;
    CrashSelectionIssue last_crash_issue{CrashSelectionIssue::none};
    IntakeStatus last_intake_status{IntakeStatus::idle};IntakeOutcome last_outcome{IntakeOutcome::not_reported};bool last_intake_ready{},last_intake_working{};
    explicit State(Requests& r,bool software,bool offline):requests(r),offline_only(offline),renderer(software){}
    ~State(){if(GetCurrentThreadId()!=thread)std::terminate();if(hwnd)DestroyWindow(hwnd);mailbox->retire();drop.close();if(font)DeleteObject(font);}
    void settings()noexcept{
        BOOL animation=FALSE;
        reduced=!SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION,0,&animation,0)||!animation;
        HIGHCONTRASTW hc{};hc.cbSize=static_cast<UINT>(sizeof(hc));
        contrast=SystemParametersInfoW(SPI_GETHIGHCONTRAST,static_cast<UINT>(sizeof(hc)),&hc,0)&&(hc.dwFlags&HCF_HIGHCONTRASTON)!=0;
        renderer.discard();
    }
    HWND child(const wchar_t* cls,const wchar_t* text,DWORD flags,int id,DWORD ex=0)noexcept{
        return CreateWindowExW(ex,cls,text,WS_CHILD|WS_VISIBLE|flags,0,0,1,1,hwnd,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
    }
    bool controls()noexcept{
        mode=child(L"BUTTON",L"Expert mode",WS_TABSTOP|BS_PUSHBUTTON,mode_id);
        language=child(L"BUTTON",L"Türkçe",WS_TABSTOP|BS_PUSHBUTTON,language_id);
        review=child(L"BUTTON",L"Review only",WS_TABSTOP|BS_PUSHBUTTON,review_id);
        cancel=child(L"BUTTON",L"Request cancel",WS_TABSTOP|BS_PUSHBUTTON,cancel_id);
        browse_button=child(L"BUTTON",L"Browse files",WS_TABSTOP|BS_PUSHBUTTON,browse_id);
        crash_button=child(L"BUTTON",L"Crash dump",WS_TABSTOP|BS_PUSHBUTTON,crash_id);
        profile_label=child(L"STATIC",L"Dump format",SS_LEFT,110);
        profile_combo=child(L"COMBOBOX",L"",WS_TABSTOP|CBS_DROPDOWNLIST|WS_VSCROLL,crash_profile_id);
        if(!offline_only){ShowWindow(profile_label,SW_HIDE);ShowWindow(profile_combo,SW_HIDE);}
        status_label=child(L"STATIC",L"Status and details",SS_LEFT,106);
        status=child(L"EDIT",L"",WS_TABSTOP|ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL,status_id,WS_EX_CLIENTEDGE);
        return mode&&language&&review&&cancel&&browse_button&&crash_button&&profile_label&&profile_combo&&status_label&&status;
    }
    void set_font()noexcept{
        HFONT fresh=CreateFontW(-scale(15,dpi),0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,DEFAULT_QUALITY,DEFAULT_PITCH|FF_DONTCARE,L"Segoe UI");
        if(!fresh)return;
        for(auto child_hwnd:{mode,language,review,cancel,browse_button,crash_button,profile_label,profile_combo,status_label,status})if(child_hwnd)SendMessageW(child_hwnd,WM_SETFONT,reinterpret_cast<WPARAM>(fresh),TRUE);
        if(font)DeleteObject(font);
        font=fresh;
    }
    void layout()noexcept{
        if(!status)return;
        RECT b{};if(!GetClientRect(hwnd,&b)||b.right<=0||b.bottom<=0)return;
        const int margin=scale(16,dpi),gap=scale(8,dpi),button_h=scale(36,dpi),top=scale(164,dpi);
        const int width=std::max(1,static_cast<int>(b.right)-2*margin);
        const int button_w=std::max(1,(width-5*gap)/6);
        unsigned i=0;
        for(auto h:{mode,language,review,cancel,browse_button,crash_button}){
            MoveWindow(h,margin+static_cast<int>(i)*(button_w+gap),top,button_w,button_h,TRUE);++i;
        }
        int y=top+button_h+gap;const int label_h=scale(24,dpi);
        if(offline_only){
            const int label_w=std::min(scale(164,dpi),width/3);
            MoveWindow(profile_label,margin,y,label_w,scale(28,dpi),TRUE);
            MoveWindow(profile_combo,margin+label_w+gap,y,std::max(1,width-label_w-gap),scale(160,dpi),TRUE);
            y+=scale(32,dpi)+gap;
        }
        MoveWindow(status_label,margin,y,width,label_h,TRUE);
        MoveWindow(status,margin,y+label_h,width,std::max(1,static_cast<int>(b.bottom)-y-label_h-margin),TRUE);
        renderer.resize(static_cast<UINT>(b.right),static_cast<UINT>(b.bottom),dpi);
    }
    void profile_text(bool tr)noexcept{
        if(profile_language&&*profile_language==tr)return;
        SetWindowTextW(profile_label,tr?L"Çökme kaydı biçimi":L"Dump format");
        SendMessageW(profile_combo,CB_RESETCONTENT,0,0);
        const std::array<const wchar_t*,4> labels{
            tr?L"Biçimi açıkça seçin":L"Select format explicitly",
            L"ELF32 RISC-V",L"ESP-IDF 5.3.5 CRC32",L"ESP-IDF 5.3.5 SHA-256"};
        for(const auto* label:labels){
            if(SendMessageW(profile_combo,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(label))<0){
                SendMessageW(profile_combo,CB_RESETCONTENT,0,0);profile_language.reset();return;
            }
        }
        if(SendMessageW(profile_combo,CB_SETCURSEL,0,0)!=0){
            SendMessageW(profile_combo,CB_RESETCONTENT,0,0);profile_language.reset();return;
        }
        profile_language=tr;
    }
    void refresh(bool force=false)noexcept{
        const auto v=model.view();const auto timeline=model.timeline();
        const auto gen=timeline.empty()?0:timeline.back().generation,seq=timeline.empty()?0:timeline.back().sequence;
        const bool same_timeline=last_timeline_size==timeline.size()&&last_timeline_generation==gen&&last_timeline_sequence==seq;
        mailbox->allow(v.available&&!v.stream_error&&v.phase==p::d::Phase::idle&&!v.report);
        const auto intake_status=mailbox->status();const bool intake_ready=mailbox->ready(),intake_working=mailbox->working();const auto outcome=mailbox->outcome();
        const auto crash_result=mailbox->crash_result();const auto crash_issue=mailbox->crash_issue();
        if(has_view&&!force&&crash_result==last_crash_result&&crash_issue==last_crash_issue&&v==last&&same_timeline&&last_intake_status==intake_status&&last_intake_ready==intake_ready&&last_intake_working==intake_working&&last_outcome==outcome)return;
        last_crash_result=crash_result;last_crash_issue=crash_issue;last_intake_status=intake_status;last_intake_ready=intake_ready;last_intake_working=intake_working;last_outcome=outcome;
        last_timeline_size=timeline.size();last_timeline_generation=gen;last_timeline_sequence=seq;
        last=v;has_view=true;const bool tr=v.language==p::Language::tr;
        if(!v.cancel_request&&!intake_working)close_requested=false;
        SetWindowTextW(mode,v.mode==p::Mode::basic?(tr?L"Uzman modu":L"Expert mode"):(tr?L"Temel mod":L"Basic mode"));
        SetWindowTextW(language,tr?L"English":L"Türkçe");
        SetWindowTextW(review,tr?L"Yalnız incele":L"Review only");
        SetWindowTextW(cancel,tr?L"İptal iste":L"Request cancel");
        SetWindowTextW(browse_button,tr?L"Dosya seç":L"Browse files");EnableWindow(browse_button,intake_ready);
        profile_text(tr);
        EnableWindow(profile_combo,offline_only&&intake_ready&&profile_language.has_value());
        SetWindowTextW(crash_button,tr?L"Çökme kaydı":L"Crash dump");EnableWindow(crash_button,offline_only&&intake_ready);
        SetWindowTextW(status_label,tr?L"Durum ve ayrıntılar":L"Status and details");
        EnableWindow(review,!offline_only&&v.review_request);EnableWindow(cancel,(!offline_only&&v.cancel_request)||intake_working);
        Buffer b;const auto unknown=p::fact(v.language,p::d::Fact::unknown).visible;
        b.add(tr?L"MODEL ÖNİZLEMESİ — fiziksel kabul yok\r\n":L"MODEL PREVIEW — no physical acceptance\r\n");
        if(offline_only)b.add(tr?L"ÇEVRİMDIŞI ÖNİZLEME — başlangıç testi başarılı; cihaz erişimi yok.\r\n":L"OFFLINE PREVIEW — startup self-test passed; no device access.\r\n");
        b.add(tr?L"Durum: ":L"State: ");b.add(v.available?p::label(v.language,v.phase).visible:unknown);b.add(L"\r\n");
        for(const auto& item:std::array<std::pair<std::wstring_view,p::d::Fact>,4>{{
            {tr?L"Bağlantı: ":L"Connection: ",v.connected},{tr?L"Paket güveni: ":L"Package trust: ",v.package_trusted},
            {tr?L"İzolasyon: ":L"Isolation: ",v.isolated},{tr?L"Önkontrol: ":L"Preflight: ",v.preflight}}}){
            b.add(item.first);b.add(p::fact(v.language,item.second).visible);b.add(L"\r\n");
        }
        b.add(tr?L"Depolama: ":L"Storage: ");
        b.add(v.storage==p::d::Storage::flash_verified?(tr?L"Flash doğrulandı (model)":L"Flash verified (model)"):
            v.storage==p::d::Storage::no_write_verified?(tr?L"Yazmasız doğrulandı (model)":L"No write verified (model)"):unknown);
        b.add(tr?L" | Açılış: ":L" | Boot: ");
        b.add(v.boot==p::d::Boot::observed?(tr?L"Gözlemlendi (model)":L"Observed (model)"):
            v.boot==p::d::Boot::not_tested?(tr?L"Test edilmedi":L"Not tested"):unknown);b.add(L"\r\n");
        b.add(tr?L"Planlanan / uzlaştırılan sektör: ":L"Planned / reconciled sectors: ");b.number(v.planned,unknown);b.add(L" / ");b.number(v.reconciled,unknown);b.add(L"\r\n");
        b.add(tr?L"Aktarım B / B/s: ":L"Transfer B / B/s: ");b.number(v.transferred,unknown);b.add(L" / ");b.number(v.bytes_per_second,unknown);b.add(L"\r\n");
        b.add(tr?L"Harita: dolu = planlanan yazma; çerçeve = korunması beklenen; nokta = bilinmeyen.\r\n":L"Map: solid = planned write; outline = expected retained; dot = unknown.\r\n");
        b.add(tr?L"Dosya alımı: ":L"File intake: ");
        switch(intake_status){
        case IntakeStatus::queued:b.add(tr?L"İnceleme isteği sırada":L"Review request queued");break;
        case IntakeStatus::working:b.add(tr?L"İnceleme bekleniyor":L"Review pending");break;
        case IntakeStatus::rejected:
            b.add(tr?L"Dosya seçimi reddedildi":L"Selection rejected");
            switch(crash_issue){
            case CrashSelectionIssue::dialog:b.add(tr?L" — dosya seçicisi hatası":L" — diagnostic dialog failed");break;
            case CrashSelectionIssue::profile:b.add(tr?L" — çökme kaydı biçimini seçin":L" — choose a diagnostic format");break;
            case CrashSelectionIssue::shape:b.add(tr?L" — tek dosya sonucu gerekli":L" — single diagnostic path required");break;
            case CrashSelectionIssue::offsets:b.add(tr?L" — dosya seçicisi çıktı alanları uyuşmuyor":L" — diagnostic dialog offsets inconsistent");break;
            case CrashSelectionIssue::path:b.add(tr?L" — yerel dosya yolu kurallara uymuyor":L" — diagnostic path not permitted");break;
            case CrashSelectionIssue::unavailable:b.add(tr?L" — inceleme isteği alınamadı":L" — diagnostic request unavailable");break;
            case CrashSelectionIssue::none:break;
            }
            break;
        case IntakeStatus::retired:b.add(tr?L"Eski istek iptal edildi":L"Request retired");break;
        case IntakeStatus::finished:
            switch(outcome){
            case IntakeOutcome::capture_rejected:b.add(tr?L"Dosya okuma güvenlik kontrolü başarısız":L"Local capture rejected");break;
            case IntakeOutcome::catalog_rejected:b.add(tr?L"Paket katalogla eşleşmedi":L"Package catalog mismatch");break;
            case IntakeOutcome::content_match:b.add(tr?L"İçerik katalogla eşleşti; köken ve yazma yetkisi doğrulanmadı":L"Content matches catalog; origin and write authority not verified");break;
            case IntakeOutcome::cancelled:b.add(tr?L"İnceleme iptal edildi":L"Review cancelled");break;
            case IntakeOutcome::unavailable:b.add(tr?L"İnceleme gerçekleştirilemedi":L"Review unavailable");break;
            default:b.add(tr?L"İstek tamamlandı; güven kanıtı değil":L"Request finished; not trust evidence");break;
            }break;
        default:b.add(tr?L"Hazır değilse dosya alımı kapalı":L"Intake disabled unless idle");break;
        }b.add(L"\r\n");
        if(!drop.registered())b.add(tr?L"Sürükle-bırak kapalı; Dosya seç kullanılabilir.\r\n":L"Drag/drop unavailable; use Browse.\r\n");
        if(v.diagnostic){
            const auto& a=*v.diagnostic;using L=p::d::LogState;
            b.add(tr?L"Tanılama (model): ":L"Diagnostics (model): ");
            b.add(a.state==L::complete?(tr?L"Tam":L"Complete"):a.state==L::incomplete?(tr?L"Eksik":L"Incomplete"):unknown);
            if(a.state!=L::unavailable){
                b.add(tr?L" | Satır / açılış / panic / bozuk: ":L" | Lines / boot / panic / malformed: ");
                b.number(std::optional(a.lines),unknown);b.add(L" / ");b.number(std::optional(a.boot_markers),unknown);b.add(L" / ");
                b.number(std::optional(a.panic_markers),unknown);b.add(L" / ");b.number(std::optional(a.malformed_lines),unknown);
            }b.add(L"\r\n");
        }
        const auto shown_crash=offline_only?crash_result:v.crash;
        if(shown_crash){
            using C=p::d::CrashState;const auto& a=*shown_crash;
            if(offline_only)b.add(tr?L"Yerel çökme kaydı: ":L"Local crash dump: ");
            else b.add(tr?L"Çökme kaydı (model): ":L"Crash dump (model): ");
            switch(a.state){
            case C::empty:b.add(tr?L"Boş":L"Empty");break;
            case C::too_large:b.add(tr?L"Boyut sınırı":L"Size limit");break;
            case C::unsupported:b.add(tr?L"Desteklenmiyor veya inceleme gerçekleştirilemedi":L"Unsupported or review unavailable");break;
            case C::malformed:b.add(tr?L"Bozuk yapı":L"Malformed structure");break;
            case C::checksum_mismatch:b.add(tr?L"Sağlama toplamı uyuşmuyor":L"Checksum mismatch");break;
            case C::cancelled:b.add(tr?L"İptal edildi":L"Cancelled");break;
            case C::elf:b.add(L"ELF32");break;
            case C::crc32:b.add(L"ELF32 + CRC32");break;
            case C::sha256:b.add(L"ELF32 + SHA-256");break;
            }
            if(a.state>=C::elf){
                b.add(tr?L" — yalnızca yapı; arıza nedeni doğrulanmadı":L" — structure only; cause not verified");
                b.add(tr?L" | Yük / not bölümü / not: ":L" | Load / note segments / notes: ");
                b.number(std::optional(a.load_segments),unknown);b.add(L" / ");b.number(std::optional(a.note_segments),unknown);
                b.add(L" / ");b.number(std::optional(a.notes),unknown);
                b.add(tr?L" | Bildirilen B: ":L" | Declared B: ");b.number(std::optional(a.declared_bytes),unknown);
            }b.add(L"\r\n");
        }
        if(v.report){
            using R=p::d::ReportState;using J=p::d::JournalState;
            const auto& r=*v.report;
            b.add(tr?L"Rapor (model): ":L"Report (model): ");
            switch(r.state){
            case R::blocked:b.add(tr?L"Engellendi":L"Blocked");break;
            case R::interrupted:b.add(tr?L"Kesintiye uğradı":L"Interrupted");break;
            case R::flash_verified:b.add(tr?L"Flash doğrulandı":L"Flash verified");break;
            case R::no_write_verified:b.add(tr?L"Yazmasız doğrulandı":L"No write verified");break;
            default:b.add(unknown);break;
            }
            b.add(tr?L" | Günlük: ":L" | Journal: ");
            switch(r.journal){
            case J::complete:b.add(tr?L"Tam":L"Complete");break;
            case J::incomplete:b.add(tr?L"Eksik":L"Incomplete");break;
            case J::unreadable:b.add(tr?L"Okunamıyor":L"Unreadable");break;
            default:b.add(tr?L"Yok":L"Not supplied");break;
            }
            if(r.pending)b.add(tr?L" | Çözümlenmemiş işlem":L" | Pending intent");
            b.add(L"\r\n");
        }
        if(offline_only)b.add(tr?L"Yerel BIN ve manifest dosyalarını seçin; cihaz işlemleri kapalı.":L"Select local BIN and manifest files; device operations disabled.");
        else b.add(p::help(v.language,v.guidance).visible);
        b.add(L"\r\n");
        if(v.mode==p::Mode::expert){b.add(tr?L"Zaman çizelgesi (model):\r\n":L"Timeline (model):\r\n");
            for(const auto& entry:timeline){b.add(p::label(v.language,entry.phase).visible);b.add(L"\r\n");}}
        SetWindowTextW(status,b.text.data());InvalidateRect(hwnd,nullptr,FALSE);
    }
    static LRESULT CALLBACK proc(HWND h,UINT message,WPARAM w,LPARAM l)noexcept{
        auto* s=reinterpret_cast<State*>(GetWindowLongPtrW(h,GWLP_USERDATA));
        if(message==WM_NCCREATE){
            s=static_cast<State*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
            if(!s)return FALSE;
            s->hwnd=h;SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(s));
        }
        if(!s)return DefWindowProcW(h,message,w,l);
        switch(message){
        case WM_CREATE:
            s->dpi=GetDpiForWindow(h);if(!s->dpi)s->dpi=96;
            if(!s->controls())return -1;
            s->mailbox->attach(h);if(!s->drop.open(h,s->mailbox))return -1;
            s->settings();s->set_font();s->layout();s->refresh(true);return 0;
        case WM_GETMINMAXINFO:{
            RECT r{0,0,640,490};AdjustWindowRectExForDpi(&r,style,FALSE,exstyle,s->dpi);
            auto* mm=reinterpret_cast<MINMAXINFO*>(l);mm->ptMinTrackSize={r.right-r.left,r.bottom-r.top};return 0;}
        case WM_SIZE: if(w==SIZE_MINIMIZED)s->renderer.discard();else {s->layout();InvalidateRect(h,nullptr,FALSE);}return 0;
        case WM_DPICHANGED:{
            const UINT next=HIWORD(w);if(next>=96&&next<=480){s->dpi=next;s->set_font();
                const auto* r=reinterpret_cast<const RECT*>(l);
                if(r)SetWindowPos(h,nullptr,r->left,r->top,r->right-r->left,r->bottom-r->top,SWP_NOACTIVATE|SWP_NOZORDER);
                s->layout();InvalidateRect(h,nullptr,FALSE);}
            return 0;}
        case WM_SETTINGCHANGE:s->settings();InvalidateRect(h,nullptr,FALSE);return 0;
        case WM_DISPLAYCHANGE:s->renderer.discard();InvalidateRect(h,nullptr,FALSE);return 0;
        case WM_ERASEBKGND:return 1;
        case WM_PAINT:{PAINTSTRUCT ps{};HDC dc=BeginPaint(h,&ps);if(dc)s->renderer.draw(h,dc,s->dpi,s->last,s->contrast);EndPaint(h,&ps);return 0;}
        case intake_message:s->mailbox->consume_notification();s->refresh();return 0;
        case WM_COMMAND:
            if(HIWORD(w)!=BN_CLICKED)return 0;
            if(LOWORD(w)==mode_id&&reinterpret_cast<HWND>(l)==s->mode){
                (void)s->model.preferences(s->last.mode==p::Mode::basic?p::Mode::expert:p::Mode::basic,s->last.language);s->refresh(true);
            }else if(LOWORD(w)==language_id&&reinterpret_cast<HWND>(l)==s->language){
                (void)s->model.preferences(s->last.mode,s->last.language==p::Language::tr?p::Language::en:p::Language::tr);s->refresh(true);
            }else if(LOWORD(w)==browse_id&&reinterpret_cast<HWND>(l)==s->browse_button&&s->mailbox->ready()){
                auto q=s->mailbox;browse(h,*q);if(s->hwnd)s->refresh(true);
            }else if(LOWORD(w)==crash_id&&reinterpret_cast<HWND>(l)==s->crash_button&&s->offline_only&&s->mailbox->ready()){
                auto q=s->mailbox;
                const auto selected=SendMessageW(s->profile_combo,CB_GETCURSEL,0,0);
                const auto count=SendMessageW(s->profile_combo,CB_GETCOUNT,0,0);
                if(!s->profile_language||count!=4||selected<1||selected>3)
                    q->reject_crash(q->epoch(),CrashSelectionIssue::profile);
                else browse_crash(h,*q,s->last.language==p::Language::tr,static_cast<CrashProfile>(selected-1));
                if(s->hwnd)s->refresh(true);
            }else if(LOWORD(w)==review_id&&reinterpret_cast<HWND>(l)==s->review&&!s->offline_only&&s->last.review_request)s->requests.request(Request::review);
            else if(LOWORD(w)==cancel_id&&reinterpret_cast<HWND>(l)==s->cancel&&((!s->offline_only&&s->last.cancel_request)||s->mailbox->working()))s->requests.request(Request::cancel);
            return 0;
        case WM_CLOSE:
            if(s->last.cancel_request||s->last.stream_error||s->mailbox->working()){
                if((s->last.cancel_request||s->mailbox->working())&&!s->close_requested){s->close_requested=true;s->requests.request(Request::cancel);}return 0;
            }
            DestroyWindow(h);return 0;
        case WM_DESTROY:s->mailbox->retire();s->drop.revoke();return 0;
        case WM_NCDESTROY:
            s->renderer.discard();s->hwnd=nullptr;SetWindowLongPtrW(h,GWLP_USERDATA,0);break;
        default:break;
        }
        return DefWindowProcW(h,message,w,l);
    }
};
Window::Window(std::unique_ptr<State> s)noexcept:state_(std::move(s)){}
Window::~Window()=default;
std::unique_ptr<Window> Window::create(Requests& r,bool software,bool offline)noexcept{
    try{
        auto s=std::make_unique<State>(r,software,offline);
        WNDCLASSEXW wc{};wc.cbSize=sizeof(wc);wc.lpfnWndProc=State::proc;wc.hInstance=GetModuleHandleW(nullptr);wc.lpszClassName=class_name;wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);
        // Shared icon from the exact approved derived PE resource; test hosts may omit it.
        wc.hIcon=LoadIconW(wc.hInstance,MAKEINTRESOURCEW(101));wc.hIconSm=wc.hIcon;
        if(!RegisterClassExW(&wc)){
            WNDCLASSEXW existing{};existing.cbSize=sizeof(existing);
            if(GetLastError()!=ERROR_CLASS_ALREADY_EXISTS||!GetClassInfoExW(wc.hInstance,class_name,&existing)||existing.lpfnWndProc!=State::proc)return {};
        }
        const auto prior=SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);if(!prior)return {};
        HWND h=CreateWindowExW(exstyle,class_name,offline?L"THERMION Flashing Tool — Offline Preview":L"THERMION Flashing Tool — Host Preview",style,
            CW_USEDEFAULT,CW_USEDEFAULT,780,620,nullptr,nullptr,wc.hInstance,s.get());
        if(h){RECT wanted{0,0,scale(760,s->dpi),scale(550,s->dpi)};
            if(AdjustWindowRectExForDpi(&wanted,style,FALSE,exstyle,s->dpi))
                SetWindowPos(h,nullptr,0,0,wanted.right-wanted.left,wanted.bottom-wanted.top,SWP_NOMOVE|SWP_NOACTIVATE|SWP_NOZORDER);}
        SetThreadDpiAwarenessContext(prior);
        if(!h)return {};
        return std::unique_ptr<Window>(new Window(std::move(s)));
    }catch(const std::bad_alloc&){return {};}
}
HWND Window::handle()const noexcept{return state_->hwnd;}
UINT Window::dpi()const noexcept{return state_->dpi;}
RenderStats Window::stats()const noexcept{return state_->renderer.stats;}
bool Window::reduced_motion()const noexcept{return state_->reduced;}
p::Update Window::ingest(const p::d::Frame& f)noexcept{
    if(GetCurrentThreadId()!=state_->thread||!state_->hwnd)return p::Update::rejected;
    if(state_->offline_only&&(f.phase!=p::d::Phase::idle||f.connected==p::d::Fact::yes||f.preflight==p::d::Fact::yes||f.package_trusted==p::d::Fact::yes||f.isolated==p::d::Fact::yes||f.report||f.diagnostic||f.crash))return p::Update::rejected;
    const auto result=state_->model.ingest(f);
    if(result!=p::Update::stale){
        const bool changed=result==p::Update::accepted&&(state_->import_operation!=f.operation||state_->import_generation!=f.generation);
        if(changed){state_->mailbox->allow(false);state_->import_operation=f.operation;state_->import_generation=f.generation;}
        state_->refresh(changed);
    }
    return result;
}
bool Window::drop_registered()const noexcept{return state_->drop.registered();}
std::optional<ImportJob> Window::take_import()noexcept{
    if(GetCurrentThreadId()!=state_->thread||!state_->hwnd)return std::nullopt;
    auto job=state_->mailbox->take();if(job)state_->refresh(true);return job;
}
bool Window::finish_import(std::uint64_t ticket,IntakeOutcome outcome)noexcept{
    if(GetCurrentThreadId()!=state_->thread||!state_->hwnd)return false;
    const bool close=state_->close_requested;
    const bool was_working=state_->mailbox->working();
    const auto result=state_->mailbox->finish(ticket,outcome);state_->refresh(true);
    // Matching retired completion settles the joined worker without publishing.
    if(close&&state_->offline_only&&was_working&&!state_->mailbox->working()&&!state_->last.cancel_request&&!state_->last.stream_error)DestroyWindow(state_->hwnd);
    return result;
}
bool Window::submit_crash(CrashProfile profile,std::wstring_view path)noexcept{
    if(GetCurrentThreadId()!=state_->thread||!state_->hwnd||!state_->offline_only)return false;
    const bool accepted=state_->mailbox->submit_crash(state_->mailbox->epoch(),profile,path);
    state_->refresh(true);return accepted;
}
std::optional<CrashJob> Window::take_crash()noexcept{
    if(GetCurrentThreadId()!=state_->thread||!state_->hwnd||!state_->offline_only)return std::nullopt;
    auto job=state_->mailbox->take_crash();if(job)state_->refresh(true);return job;
}
bool Window::finish_crash(std::uint64_t ticket,const p::d::CrashSummary& summary)noexcept{
    if(GetCurrentThreadId()!=state_->thread||!state_->hwnd||!state_->offline_only)return false;
    const bool close=state_->close_requested;
    const bool was_working=state_->mailbox->working();
    const auto result=state_->mailbox->finish_crash(ticket,summary);state_->refresh(true);
    // A matching invalid/retired completion still settles the joined job.
    if(close&&was_working&&!state_->mailbox->working()&&!state_->last.cancel_request&&!state_->last.stream_error)DestroyWindow(state_->hwnd);
    return result;
}
bool Window::dialog_message(MSG& m)noexcept{
    return GetCurrentThreadId()==state_->thread&&state_->hwnd&&IsDialogMessageW(state_->hwnd,&m)!=FALSE;
}
}
