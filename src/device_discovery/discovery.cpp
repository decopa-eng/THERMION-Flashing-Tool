#include <thermion/discovery/discovery.hpp>
#include <algorithm>
#include <new>
namespace thermion::discovery {
namespace {
constexpr wchar_t upper(wchar_t x)noexcept{return x>=L'a'&&x<=L'z'?static_cast<wchar_t>(x-L'a'+L'A'):x;}
bool prefix(std::wstring_view s,std::wstring_view p)noexcept{
    if(s.size()<p.size())return false;
    for(std::size_t j=0;j<p.size();++j)if(upper(s[j])!=p[j])return false;
    return true;
}
Result<std::uint16_t> number(std::wstring_view s)noexcept{
    if(s.empty()||s.size()>5||s[0]==L'0')return std::unexpected(Error::invalid);
    unsigned n=0;
    for(auto x:s){if(x<L'0'||x>L'9')return std::unexpected(Error::invalid);n=n*10+static_cast<unsigned>(x-L'0');}
    if(n==0||n>65535)return std::unexpected(Error::invalid);
    return static_cast<std::uint16_t>(n);
}
bool valid_id(std::wstring_view s)noexcept{
    if(s.empty()||s.size()>platform::identity_limit)return false;
    // Conservative supported PnP ID profile; no control characters or embedded NUL.
    return std::all_of(s.begin(),s.end(),[](wchar_t x){return x>=33&&x<=126;});
}
}
Result<std::uint16_t> parse_com(std::wstring_view s)noexcept{
    if(!prefix(s,L"COM"))return std::unexpected(Error::invalid);
    return number(s.substr(3));
}
void Tracker::invalidate()noexcept{
    ready_=false;pending_=false;rows_.clear();
    const auto n=core::add(generation_,std::uint64_t{1});
    if(n)generation_=*n;else exhausted_=true;
}
Result<std::uint64_t> Tracker::begin_scan()noexcept{
    invalidate();
    if(exhausted_)return std::unexpected(Error::exhausted);
    pending_=true;return generation_;
}
Result<void> Tracker::finish_scan(std::uint64_t scan,const platform::Inventory& input,const core::CancellationToken& cancel)noexcept{
    // A hotplug hint or a newer scan retires earlier outstanding results.
    if(!pending_||scan!=generation_)return std::unexpected(Error::stale);
    pending_=false;
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    if(!input||input->size()>platform::inventory_limit)return std::unexpected(Error::incomplete);
    try{
        if(!identity_)identity_=std::make_shared<const int>(0);
        std::vector<Candidate> next;
        for(const auto& row:*input){
            if(cancel.cancelled())return std::unexpected(Error::cancelled);
            if(!valid_id(row.instance))return std::unexpected(Error::incomplete);
            if(prefix(row.port,L"LPT")&&number(std::wstring_view(row.port).substr(3)))continue;
            const auto n=parse_com(row.port);
            if(!n)return std::unexpected(Error::incomplete);
            Candidate c{row.instance,*n,generation_,identity_};
            for(auto& x:c.instance_)x=upper(x);
            if(std::any_of(next.begin(),next.end(),[&](const Candidate& prev){return prev.port_==c.port_||prev.instance_==c.instance_;}))
                return std::unexpected(Error::ambiguous);
            next.push_back(std::move(c));
        }
        if(cancel.cancelled())return std::unexpected(Error::cancelled);
        std::sort(next.begin(),next.end(),[](const Candidate& a,const Candidate& b){return a.port_<b.port_;});
        rows_=std::move(next);ready_=true;return {};
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
Result<Candidate> Tracker::candidate(std::uint16_t port,std::uint64_t gen)const noexcept{
    if(!ready_||gen!=generation_)return std::unexpected(Error::stale);
    const auto it=std::find_if(rows_.begin(),rows_.end(),[&](const Candidate& row){return row.port_==port;});
    if(it==rows_.end())return std::unexpected(Error::absent);
    try{return *it;}catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
bool Tracker::current(const Candidate& c)const noexcept{
    return ready_&&c.owner_==identity_&&c.generation_==generation_&&std::find(rows_.begin(),rows_.end(),c)!=rows_.end();
}
}
