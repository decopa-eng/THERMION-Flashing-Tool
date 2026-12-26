#include <thermion/presentation/view.hpp>
#include <algorithm>
namespace thermion::presentation {
namespace {
using P=d::Phase;using F=d::Fact;using S=d::Storage;using B=d::Boot;
struct Pair{std::wstring_view en,tr;};
constexpr std::array<Pair,21> phases{{
    {L"Idle",L"Hazır"},
    {L"Offline inspection",L"Çevrimdışı inceleme"},
    {L"Package review",L"Paket incelemesi"},
    {L"Passive discovery",L"Pasif cihaz keşfi"},
    {L"Isolation confirmation",L"Fiziksel izolasyon onayı"},
    {L"Session inspection",L"Oturum incelemesi"},
    {L"Read-only result",L"Salt okunur sonuç"},
    {L"Dry-run result",L"Yazmasız önizleme"},
    {L"Plan review",L"Plan incelemesi"},
    {L"Backup",L"Yedekleme"},
    {L"Awaiting execution",L"Yürütme bekleniyor"},
    {L"Writing (model)",L"Yazma (model)"},
    {L"Verifying",L"Doğrulanıyor"},
    {L"Flash verified (model)",L"Flash doğrulandı (model)"},
    {L"No write verified (model)",L"Yazmasız doğrulandı (model)"},
    {L"Boot review",L"Açılış incelemesi"},
    {L"Boot observation",L"Açılış gözlemi"},
    {L"Boot observed (model)",L"Açılış gözlemlendi (model)"},
    {L"Complete (model)",L"Tamamlandı (model)"},
    {L"Blocked",L"Engellendi"},
    {L"Recovery review required",L"Kurtarma incelemesi gerekli"}
}};
constexpr std::array<Pair,10> helps{{
    {L"Select an offline or passive review.",L"Çevrimdışı veya pasif inceleme seçin."},
    {L"Wait for the current result; cancel is a request only.",L"Mevcut sonucu bekleyin; iptal yalnızca istektir."},
    {L"Review the exact plan and consequences; no write authorization.",L"Planı ve sonuçlarını inceleyin; yazma yetkisi verilmez."},
    {L"Keep the heater isolated; request qualified isolation review.",L"Isıtıcıyı izole tutun; doğrulanmış izolasyon incelemesi isteyin."},
    {L"Check connection without opening or resetting the device.",L"Cihazı açmadan veya sıfırlamadan bağlantıyı kontrol edin."},
    {L"Review the package trust evidence; do not bypass checks.",L"Paket güven kanıtını inceleyin; kontrolleri atlamayın."},
    {L"Inspect the recorded evidence; unknown is not success.",L"Kayıtlı kanıtı inceleyin; bilinmiyor başarı değildir."},
    {L"Keep isolated. New recovery review and consent required; no automatic resume.",L"İzole tutun. Yeni kurtarma incelemesi ve onay gerekli; otomatik devam yok."},
    {L"Review the result; model success is not physical acceptance.",L"Sonucu inceleyin; model başarısı fiziksel kabul değildir."},
    {L"Event stream invalid. Keep isolated and request a fresh review.",L"Olay akışı geçersiz. İzole tutun ve yeni inceleme isteyin."}
}};
constexpr std::array<Pair,3> facts{{
    {L"Unknown",L"Bilinmiyor"},
    {L"No",L"Hayır"},
    {L"Yes",L"Evet"}
}};
constexpr std::array<Pair,3> marks{{
    {L"Unknown sector",L"Bilinmeyen sektör"},
    {L"Planned write, not verified",L"Planlanan yazma, doğrulanmadı"},
    {L"Expected retained, not verified",L"Korunması beklenen, doğrulanmadı"}
}};
template<std::size_t N,class E>Text text(Language l,E e,const std::array<Pair,N>& a)noexcept{
    const auto n=static_cast<std::size_t>(e);
    if(n>=N||(l!=Language::en&&l!=Language::tr))return {L"Unknown / Bilinmiyor",L"Unknown / Bilinmiyor"};
    const auto s=l==Language::tr?a[n].tr:a[n].en;return {s,s};
}
bool terminal(P p)noexcept{return p==P::complete||p==P::blocked||p==P::recovery_required;}
bool busy(P p)noexcept{return p==P::backup||p==P::armed||p==P::writing||p==P::verifying||p==P::boot_observing;}
std::uint32_t count(const d::FlashMap& m)noexcept{return static_cast<std::uint32_t>(std::count(m.marks.begin(),m.marks.end(),d::Mark::planned_write));}
bool valid(const d::Frame& f)noexcept{
    if(!f.operation||!f.generation||!f.sequence||f.phase>=P::count||f.storage>S::no_write_verified||f.boot>B::observed)return false;
    for(auto v:{f.connected,f.package_trusted,f.isolated,f.preflight,f.prior_retired})if(v>F::yes)return false;
    for(std::size_t i=0;i<f.map.marks.size();++i){
        const auto m=f.map.marks[i];
        if(!f.map.known?m!=d::Mark::unknown:(m!=d::Mark::planned_write&&m!=d::Mark::expected_retained))return false;
        if(i>=0x1f0000u/d::sector_bytes&&m==d::Mark::planned_write)return false;
    }
    const auto n=count(f.map);
    if(f.phase==P::idle&&(f.map.known||f.reconciled||f.transfer))return false;
    if(f.reconciled&&(!f.map.known||*f.reconciled>n))return false;
    if(f.storage!=S::unknown&&(!f.map.known||!f.reconciled||*f.reconciled!=n||
       (f.storage==S::no_write_verified?n!=0:n==0)))return false;
    if(f.phase==P::flash_verified&&f.storage!=S::flash_verified)return false;
    if(f.phase==P::no_write_verified&&f.storage!=S::no_write_verified)return false;
    if(f.storage!=S::unknown&&f.phase!=P::flash_verified&&f.phase!=P::no_write_verified&&f.phase!=P::boot_review&&f.phase!=P::boot_observing&&f.phase!=P::boot_observed&&f.phase!=P::complete&&f.phase!=P::recovery_required)return false;
    if(f.boot==B::observed&&(f.storage==S::unknown||(f.phase!=P::boot_observed&&f.phase!=P::complete&&f.phase!=P::recovery_required)))return false;
    if((f.phase==P::boot_review||f.phase==P::boot_observing||f.phase==P::boot_observed||f.phase==P::complete)&&f.storage==S::unknown)return false;
    if(f.phase==P::boot_observed&&f.boot!=B::observed)return false;
    if((f.phase==P::plan_review||f.phase==P::backup||f.phase==P::armed||f.phase==P::writing||f.phase==P::verifying)&&!f.map.known)return false;
    if((f.phase==P::armed||f.phase==P::writing||f.phase==P::verifying)&&n==0)return false;
    if(f.transfer&&f.transfer->bytes>64ull*1024*1024)return false;
    if(f.diagnostic){
        const auto& a=*f.diagnostic;
        if(a.state>d::LogState::unavailable||a.lines>1024u*1024u||
           a.boot_markers>a.lines||a.panic_markers>a.lines-a.boot_markers||
           a.malformed_lines>a.lines-a.boot_markers-a.panic_markers)return false;
        if(a.state==d::LogState::unavailable&&a.lines)return false;
    }
    if(f.crash&&(f.phase!=P::offline||!d::crash_valid(*f.crash)||f.map.known||f.reconciled||
       f.transfer||f.report||f.storage!=S::unknown||f.boot!=B::not_tested))return false;
    if(f.report){
        const auto& r=*f.report;using R=d::ReportState;using J=d::JournalState;
        if(r.state>R::no_write_verified||r.boot>B::observed||r.journal>J::complete||
           r.planned>d::sectors||r.verified>r.planned||
           (r.pending&&r.verified==r.planned)||
           (r.journal==J::complete&&(r.pending||r.verified!=r.planned))||
           ((r.journal==J::not_supplied||r.journal==J::unreadable)&&(r.pending||r.verified)))return false;
        if(f.map.known&&r.planned!=n)return false;
        if(r.state==R::flash_verified&&(f.storage!=S::flash_verified||r.journal!=J::complete||!r.planned))return false;
        if(r.state==R::no_write_verified&&(f.storage!=S::no_write_verified||r.planned||r.journal!=J::not_supplied))return false;
        if(r.state==R::blocked&&(f.storage!=S::unknown||r.pending||r.verified||(f.phase!=P::idle&&f.phase!=P::blocked)))return false;
        if(r.state==R::interrupted&&(f.storage!=S::unknown||f.phase!=P::recovery_required))return false;
        if(r.state!=R::unknown&&r.boot!=f.boot)return false;
        if(r.boot==B::observed&&f.boot!=B::observed)return false;
        if(f.phase!=P::complete&&f.phase!=P::recovery_required&&f.phase!=P::blocked&&f.phase!=P::idle)return false;
    }
    return true;
}
// UI does not reimplement policy edges or issue authority. Reject impossible
// terminal regressions, missing sequence and immutable evidence changes.
Help guide(const d::Frame& f)noexcept{
    if(f.phase==P::recovery_required)return Help::recovery;
    if(f.report&&(f.report->state==d::ReportState::blocked||f.report->state==d::ReportState::unknown))return Help::inspect_history;
    if(f.phase==P::blocked)return Help::inspect_history;
    if(f.phase==P::complete||f.phase==P::flash_verified||f.phase==P::no_write_verified||f.phase==P::boot_observed)return Help::done;
    if(busy(f.phase))return Help::wait;
    if(f.phase==P::isolation||f.isolated==F::no)return Help::isolate;
    if(f.connected==F::no)return Help::check_connection;
    if(f.package_trusted==F::no)return Help::check_package;
    if(f.phase==P::plan_review||f.phase==P::boot_review)return Help::review;
    return f.phase==P::idle?Help::idle:Help::inspect_history;
}
}
Text label(Language l,d::Phase p)noexcept{return text(l,p,phases);}
Text help(Language l,Help h)noexcept{return text(l,h,helps);}
Text fact(Language l,d::Fact f)noexcept{return text(l,f,facts);}
Text mark(Language l,d::Mark m)noexcept{return text(l,m,marks);}
bool Model::preferences(Mode m,Language l)noexcept{
    if(m>Mode::expert||l>Language::tr)return false;
    mode_=m;lang_=l;return true;
}
Update Model::ingest(const d::Frame& f)noexcept{
    const auto reject=[&]()noexcept{fault_=true;rate_.reset();return Update::rejected;};
    if(has_&&f.generation<last_.generation&&f.generation)return Update::stale;
    if(has_&&f.generation==last_.generation){
        if(f.sequence&&f.sequence<last_.sequence)return Update::stale;
        if(f.sequence==last_.sequence)return f==last_?Update::stale:reject();
    }
    if(!valid(f))return reject();
    const bool fresh=!has_||f.generation>last_.generation;
    if(fresh){
        if(f.sequence!=1)return reject();
        const bool boot_continuation=has_&&f.operation==last_.operation;
        if(boot_continuation){
            if(fault_||last_.phase!=P::boot_observing||f.phase!=P::boot_observed||
               f.storage!=last_.storage||f.map!=last_.map||f.reconciled!=last_.reconciled)return reject();
        }else{
            if(f.phase!=P::idle||f.storage!=S::unknown||f.boot!=B::not_tested||f.map.known||f.reconciled||f.transfer||f.report||f.diagnostic||f.crash)return reject();
            if(has_&&((fault_&&f.prior_retired!=F::yes)||(!fault_&&!terminal(last_.phase)&&last_.phase!=P::idle)))return reject();
            used_=0;
        }
        high_.reset();rate_.reset();fault_=false;
    }else{
        if(fault_||f.operation!=last_.operation||last_.sequence==std::numeric_limits<std::uint64_t>::max()||f.sequence!=last_.sequence+1)return reject();
        if(terminal(last_.phase)&&f.phase!=last_.phase)return reject();
        if(last_.report&&f.report!=last_.report)return reject();
        if(last_.report&&f.phase!=last_.phase)return reject();
        if(!d::transition_allowed(last_.phase,f.phase))return reject();
        const bool review_closed=f.phase==P::idle&&(last_.phase==P::dry_run||last_.phase==P::read_only||last_.phase==P::offline);
        if(last_.crash&&!review_closed&&f.crash!=last_.crash)return reject();
        if(!review_closed&&last_.map.known&&f.map!=last_.map)return reject();
        if(!review_closed&&last_.reconciled&&(!f.reconciled||*f.reconciled<*last_.reconciled))return reject();
        if(review_closed)high_.reset();
        if(last_.storage!=S::unknown&&f.storage!=last_.storage)return reject();
        if(f.boot==B::observed&&last_.boot!=B::observed)return reject();
        if(last_.boot==B::observed&&f.boot!=B::observed)return reject();
    }
    rate_.reset();
    if(f.transfer){
        if(high_){
            if(f.transfer->bytes<high_->bytes||f.transfer->milliseconds<high_->milliseconds||
               (f.transfer->milliseconds==high_->milliseconds&&f.transfer->bytes!=high_->bytes))return reject();
            if(f.transfer->milliseconds>high_->milliseconds)
                rate_=(f.transfer->bytes-high_->bytes)*1000ull/(f.transfer->milliseconds-high_->milliseconds);
        }
        high_=f.transfer;
    }
    if(fresh||f.phase!=last_.phase){
        if(used_==timeline_cap)return reject();
        timeline_[used_++]={f.sequence,f.generation,f.phase};
    }
    last_=f;has_=true;return Update::accepted;
}
View Model::view()const noexcept{
    View v{};v.mode=mode_;v.language=lang_;v.stream_error=fault_;
    if(fault_){v.guidance=Help::stream_error;v.cancel_request=has_&&busy(last_.phase);return v;}
    if(!has_)return v;
    v.available=true;v.phase=last_.phase;v.connected=last_.connected;v.package_trusted=last_.package_trusted;
    v.isolated=last_.isolated;v.preflight=last_.preflight;v.storage=last_.storage;v.boot=last_.boot;
    v.map=last_.map;if(v.map.known)v.planned=count(v.map);v.reconciled=last_.reconciled;
    if(last_.transfer){v.transferred=last_.transfer->bytes;v.bytes_per_second=rate_;}
    v.diagnostic=last_.diagnostic;v.report=last_.report;v.crash=last_.crash;
    v.guidance=guide(last_);v.cancel_request=busy(last_.phase);
    v.review_request=(last_.phase==P::plan_review||last_.phase==P::boot_review)&&last_.connected==F::yes&&
        last_.package_trusted==F::yes&&last_.isolated==F::yes&&last_.preflight==F::yes&&last_.map.known;
    return v;
}
}
