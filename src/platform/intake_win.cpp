#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <thermion/platform/intake.hpp>
#include <array>
#include <algorithm>
namespace thermion::platform::intake {
namespace {
bool eq(std::wstring_view a,std::wstring_view b)noexcept{
    return CompareStringOrdinal(a.data(),static_cast<int>(a.size()),b.data(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}
std::wstring_view name(std::wstring_view p)noexcept{return p.substr(p.rfind(L'\\')+1);}
bool reserved(std::wstring_view s)noexcept{
    auto base=s.substr(0,s.find(L'.'));while(!base.empty()&&base.back()==L' ')base.remove_suffix(1);
    for(auto x:{L"CON",L"PRN",L"AUX",L"NUL",L"CONIN$",L"CONOUT$"})if(eq(base,x))return true;
    if(base.size()==4&&(eq(base.substr(0,3),L"COM")||eq(base.substr(0,3),L"LPT"))){
        const auto n=base[3];if((n>=L'0'&&n<=L'9')||n==L'\u00b9'||n==L'\u00b2'||n==L'\u00b3')return true;
    }
    return false;
}
bool component(std::wstring_view s)noexcept{
    if(s.empty()||s.size()>255||s==L"."||s==L".."||s.back()==L'.'||s.back()==L' '||reserved(s))return false;
    for(std::size_t i=0;i<s.size();++i){
        const auto ch=s[i];
        if(ch<32||ch==127||std::wstring_view(L"<>:\"/\\|?*~").find(ch)!=std::wstring_view::npos||
           (ch>=0x202a&&ch<=0x202e)||(ch>=0x2066&&ch<=0x2069))return false;
        if(ch>=0xd800&&ch<=0xdbff){if(++i==s.size()||s[i]<0xdc00||s[i]>0xdfff)return false;}
        else if(ch>=0xdc00&&ch<=0xdfff)return false;
    }
    return true;
}
bool absolute(std::wstring_view p)noexcept{
    if(p.size()<4||p.size()>path_cap||!((p[0]>=L'A'&&p[0]<=L'Z')||(p[0]>=L'a'&&p[0]<=L'z'))||p[1]!=L':'||p[2]!=L'\\')return false;
    std::size_t start=3,n=0;
    for(;;){const auto end=p.find(L'\\',start);if(++n>depth_cap||!component(p.substr(start,end==p.npos?p.size()-start:end-start)))return false;
        if(end==p.npos)return true;
        start=end+1;}
}
bool manifest(std::wstring_view n)noexcept{return eq(n,L"manifest.txt");}
bool supported(std::wstring_view n)noexcept{return manifest(n)||(n.size()>4&&eq(n.substr(n.size()-4),L".bin"));}
struct Handle {
    HANDLE h{};
    Handle()=default;explicit Handle(HANDLE value)noexcept:h(value){}
    ~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    Handle(Handle&& v)noexcept:h(std::exchange(v.h,nullptr)){}
    Handle& operator=(Handle&& v)noexcept{if(this!=&v){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);h=std::exchange(v.h,nullptr);}return *this;}
    explicit operator bool()const noexcept{return h&&h!=INVALID_HANDLE_VALUE;}
};
// SDK's user-mode NtCreateFile relative RootDirectory contract. Each
// component is opened without reparse processing, then its handle inspected.
// No untrusted multi-component NT name, fallback, or undocumented flag mix.
Handle open_one(HANDLE parent,std::wstring_view n,bool leaf)noexcept{
    UNICODE_STRING u{};u.Length=static_cast<USHORT>(n.size()*sizeof(wchar_t));u.MaximumLength=u.Length;u.Buffer=const_cast<wchar_t*>(n.data());
    OBJECT_ATTRIBUTES a{};a.Length=static_cast<ULONG>(sizeof(a));a.RootDirectory=parent;a.ObjectName=&u;a.Attributes=OBJ_CASE_INSENSITIVE;
    IO_STATUS_BLOCK io{};HANDLE out=nullptr;
    constexpr ULONG open_existing=1,synchronous=0x20,open_reparse=0x00200000;
    const ACCESS_MASK access=FILE_READ_ATTRIBUTES|SYNCHRONIZE|(leaf?FILE_READ_DATA:FILE_LIST_DIRECTORY);
    const auto result=NtCreateFile(&out,access,&a,&io,nullptr,0,leaf?FILE_SHARE_READ:FILE_SHARE_READ|FILE_SHARE_WRITE,
        open_existing,synchronous|open_reparse,nullptr,0);
    Handle h(out);if(result<0)return {};return h;
}
bool safe(HANDLE h,bool directory)noexcept{
    FILE_ATTRIBUTE_TAG_INFO a{};
    return GetFileType(h)==FILE_TYPE_DISK&&GetFileInformationByHandleEx(h,FileAttributeTagInfo,&a,sizeof(a))&&
        (a.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_DEVICE|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_RECALL_ON_OPEN))==0&&
        ((a.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)==directory;
}
Handle root(std::wstring_view p)noexcept{
    wchar_t drive[]{p[0],L':',L'\\',L'\0'};
    drive[2]=L'\0';wchar_t target[256]{};
    if(!QueryDosDeviceW(drive,target,static_cast<DWORD>(std::size(target))))return {};
    std::wstring_view t(target);constexpr std::wstring_view prefix=L"\\Device\\HarddiskVolume";
    if(!t.starts_with(prefix)||t.size()==prefix.size())return {};
    for(auto ch:t.substr(prefix.size()))if(ch<L'0'||ch>L'9')return {};
    // Resolve drive alias once; only a kernel volume object is accepted.
    wchar_t nt[257]{};std::copy(t.begin(),t.end(),nt);nt[t.size()]=L'\\';
    auto h=open_one(nullptr,std::wstring_view(nt,t.size()+1),false);
    wchar_t fs[32]{};
    if(!h||!safe(h.h,true)||!GetVolumeInformationByHandleW(h.h,nullptr,0,nullptr,nullptr,nullptr,fs,static_cast<DWORD>(std::size(fs)))||!eq(fs,L"NTFS"))return {};
    return h;
}
struct Metadata {
    BY_HANDLE_FILE_INFORMATION info{};FILE_BASIC_INFO basic{};
};
bool metadata(HANDLE h,Metadata& m)noexcept{
    return safe(h,false)&&GetFileInformationByHandle(h,&m.info)&&m.info.nNumberOfLinks==1&&
        GetFileInformationByHandleEx(h,FileBasicInfo,&m.basic,sizeof(m.basic));
}
std::uint64_t size(const Metadata& m)noexcept{return (static_cast<std::uint64_t>(m.info.nFileSizeHigh)<<32)|m.info.nFileSizeLow;}
bool identical(const Metadata& a,const Metadata& b)noexcept{
    return a.info.dwVolumeSerialNumber==b.info.dwVolumeSerialNumber&&a.info.nFileIndexHigh==b.info.nFileIndexHigh&&a.info.nFileIndexLow==b.info.nFileIndexLow&&
        size(a)==size(b)&&a.basic.ChangeTime.QuadPart==b.basic.ChangeTime.QuadPart&&a.basic.LastWriteTime.QuadPart==b.basic.LastWriteTime.QuadPart&&
        a.basic.FileAttributes==b.basic.FileAttributes;
}
bool duplicate(const Metadata& a,const Metadata& b)noexcept{
    return a.info.dwVolumeSerialNumber==b.info.dwVolumeSerialNumber&&a.info.nFileIndexHigh==b.info.nFileIndexHigh&&a.info.nFileIndexLow==b.info.nFileIndexLow;
}
bool archive(std::span<const std::byte> bytes)noexcept{
    // Reject ZIP and common executable/container signatures. Raw .bin
    // remains untrusted; M06 exact content matching is still mandatory.
    if(bytes.size()<4)return false;
    const auto n=[&](std::size_t i){return std::to_integer<unsigned>(bytes[i]);};
    return (n(0)==0x50&&n(1)==0x4b&&((n(2)==3&&n(3)==4)||(n(2)==5&&n(3)==6)||(n(2)==7&&n(3)==8)))||
        (n(0)==0x4d&&n(1)==0x5a)||(n(0)==0x7f&&n(1)==0x45&&n(2)==0x4c&&n(3)==0x46)||
        (n(0)==0x37&&n(1)==0x7a&&n(2)==0xbc&&n(3)==0xaf)||(n(0)==0x52&&n(1)==0x61&&n(2)==0x72&&n(3)==0x21);
}
// Shared handle traversal for package and explicit diagnostic capture.
Result<Handle> open_local(std::wstring_view path,const core::CancellationToken& token,Metadata& before)noexcept{
    auto dir=root(path);if(!dir)return std::unexpected(Error::unsafe);
    BY_HANDLE_FILE_INFORMATION volume{};if(!GetFileInformationByHandle(dir.h,&volume))return std::unexpected(Error::unsafe);
    const auto p=path;std::size_t start=3;
    for(;;){
        const auto end=p.find(L'\\',start);
        if(end==p.npos)break;
        if(token.cancelled())return std::unexpected(Error::cancelled);
        auto next=open_one(dir.h,p.substr(start,end-start),false);
        if(!next||!safe(next.h,true))return std::unexpected(Error::unsafe);
        dir=std::move(next);start=end+1;
    }
    auto file=open_one(dir.h,p.substr(start),true);
    if(!file||!metadata(file.h,before)||before.info.dwVolumeSerialNumber!=volume.dwVolumeSerialNumber)return std::unexpected(Error::unsafe);
    return file;
}
Result<std::vector<std::byte>> read_twice(HANDLE handle,const Metadata& before,std::size_t cap,
    const core::CancellationToken& token){
    const auto bytes=size(before);
    if(bytes>cap)return std::unexpected(Error::size);
    std::array<std::byte,65536> scratch{};
    std::vector<std::byte> data(static_cast<std::size_t>(bytes));
    for(unsigned pass=0;pass<2;++pass){
        LARGE_INTEGER zero{};if(!SetFilePointerEx(handle,zero,nullptr,FILE_BEGIN))return std::unexpected(Error::io);
        for(std::size_t off=0;off<data.size();){
            if(token.cancelled())return std::unexpected(Error::cancelled);
            const auto n=std::min(scratch.size(),data.size()-off);DWORD got{};
            auto* dest=pass?scratch.data():data.data()+off;
            if(!ReadFile(handle,dest,static_cast<DWORD>(n),&got,nullptr)||got!=n)return std::unexpected(Error::changed);
            if(pass&&!std::equal(scratch.begin(),scratch.begin()+static_cast<std::ptrdiff_t>(n),data.begin()+static_cast<std::ptrdiff_t>(off)))return std::unexpected(Error::changed);
            off+=n;
        }
        DWORD got{};std::byte extra{};
        if(!ReadFile(handle,&extra,1,&got,nullptr)||got!=0)return std::unexpected(Error::changed);
        Metadata after{};if(!metadata(handle,after)||!identical(before,after))return std::unexpected(Error::changed);
    }
    if(token.cancelled())return std::unexpected(Error::cancelled);
    return data;
}
}
Result<Selection> select(std::span<const std::wstring> paths)noexcept{
    if(paths.empty()||paths.size()>file_cap)return std::unexpected(Error::count);
    try{
        std::vector<std::wstring> out;out.reserve(paths.size());
        for(const auto& p:paths){
            if(!absolute(p))return std::unexpected(Error::path);
            if(!supported(name(p)))return std::unexpected(Error::unsupported);
            for(const auto& q:out)if(eq(p,q)||eq(name(p),name(q)))return std::unexpected(Error::duplicate);
            out.push_back(p);
        }
        return Selection(std::move(out));
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    catch(const std::length_error&){return std::unexpected(Error::allocation);}
}
Result<Capture> capture(const Selection& selection,const core::CancellationToken& token,CaptureLimits limits)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!limits.images||limits.images>image_cap||!limits.total||limits.total>total_cap)return std::unexpected(Error::size);
    if(selection.paths().empty()||selection.paths().size()>file_cap)return std::unexpected(Error::count);
    try{
        std::vector<File> out;out.reserve(selection.paths().size());
        std::array<Metadata,file_cap> identities{};
        std::size_t total=0;
        for(const auto& path:selection.paths()){
            if(token.cancelled())return std::unexpected(Error::cancelled);
            Metadata before{};auto file=open_local(path,token,before);
            if(!file)return std::unexpected(file.error());
            const std::wstring_view p(path);
            for(std::size_t i=0;i<out.size();++i)if(duplicate(before,identities[i]))return std::unexpected(Error::duplicate);
            const auto bytes=size(before);const auto cap=manifest(name(p))?manifest_cap:image_cap;
            if(!bytes||bytes>cap||bytes>total_cap-total||(!manifest(name(p))&&bytes>limits.images)||bytes>limits.total-total)return std::unexpected(Error::size);
            auto read=read_twice(file->h,before,cap,token);
            if(!read)return std::unexpected(read.error());
            auto data=std::move(*read);
            if(archive(data))return std::unexpected(Error::unsupported);
            total+=data.size();identities[out.size()]=before;
            out.push_back(File(std::wstring(name(p)),std::move(data)));
        }
        if(token.cancelled())return std::unexpected(Error::cancelled);
        return Capture(std::move(out));
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    catch(const std::length_error&){return std::unexpected(Error::allocation);}
}
Result<void> validate_crash_path(std::wstring_view path)noexcept{
    if(!absolute(path))return std::unexpected(Error::path);
    const auto leaf=name(path);
    const auto dot=leaf.rfind(L'.');
    if(dot==leaf.npos||dot==0)return std::unexpected(Error::unsupported);
    const auto ext=leaf.substr(dot);
    if(!eq(ext,L".elf")&&!eq(ext,L".dump")&&!eq(ext,L".bin"))return std::unexpected(Error::unsupported);
    return {};
}
Result<std::vector<std::byte>> capture_crash_file(std::wstring_view path,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    const auto validated=validate_crash_path(path);
    if(!validated)return std::unexpected(validated.error());
    try{
        Metadata before{};auto file=open_local(path,token,before);
        if(!file)return std::unexpected(file.error());
        auto data=read_twice(file->h,before,crash_file_cap,token);
        if(!data)return std::unexpected(data.error());
        // ELF is permitted only on this separate path. Reject other known
        // executable/container signatures; the explicit M15 parser still
        // decides structural validity. No resource mapping or decompression.
        constexpr std::array elf{std::byte{0x7f},std::byte{0x45},std::byte{0x4c},std::byte{0x46}};
        if(archive(*data)&&!std::equal(elf.begin(),elf.end(),data->begin()))return std::unexpected(Error::unsupported);
        if(token.cancelled())return std::unexpected(Error::cancelled);
        return data;
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    catch(const std::length_error&){return std::unexpected(Error::allocation);}
}
}
