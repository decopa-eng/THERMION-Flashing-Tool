#pragma once
#include <thermion/core/core.hpp>
#include <string>
#include <string_view>
namespace thermion::platform::intake {
inline constexpr std::size_t path_cap=1024,depth_cap=16,file_cap=64,image_cap=8u*1024u*1024u,total_cap=32u*1024u*1024u,manifest_cap=2048;
// Optional tighter caller budgets; the platform hard ceilings always apply.
struct CaptureLimits {std::size_t images=image_cap,total=total_cap;};
enum class Error : std::uint8_t {path,count,duplicate,unsupported,unsafe,io,changed,size,cancelled,allocation};
template<class T>using Result=std::expected<T,Error>;
class Selection final {
    std::vector<std::wstring> paths_;
    explicit Selection(std::vector<std::wstring> p)noexcept:paths_(std::move(p)){}
    friend Result<Selection> select(std::span<const std::wstring>)noexcept;
public:
    Selection(Selection&&)noexcept=default;Selection& operator=(Selection&&)noexcept=default;
    Selection(const Selection&)=delete;Selection& operator=(const Selection&)=delete;
    [[nodiscard]] std::span<const std::wstring> paths()const & noexcept{return paths_;}
    std::span<const std::wstring> paths()const &&=delete;
};
// Lexical only: no filesystem, network, device or archive operation.
[[nodiscard]] Result<Selection> select(std::span<const std::wstring>)noexcept;
class Capture;
class File final {
    std::wstring name_;std::vector<std::byte> bytes_;
    File(std::wstring n,std::vector<std::byte> b)noexcept:name_(std::move(n)),bytes_(std::move(b)){}
    friend Result<Capture> capture(const Selection&,const core::CancellationToken&,CaptureLimits)noexcept;
public:
    File(File&&)noexcept=default;File& operator=(File&&)noexcept=default;
    File(const File&)=delete;File& operator=(const File&)=delete;
    [[nodiscard]] std::wstring_view name()const & noexcept{return name_;}
    std::wstring_view name()const &&=delete;
    [[nodiscard]] std::span<const std::byte> bytes()const & noexcept{return bytes_;}
    std::span<const std::byte> bytes()const &&=delete;
};
class Capture final {
    std::vector<File> files_;
    explicit Capture(std::vector<File> f)noexcept:files_(std::move(f)){}
    friend Result<Capture> capture(const Selection&,const core::CancellationToken&,CaptureLimits)noexcept;
public:
    Capture(Capture&&)noexcept=default;Capture& operator=(Capture&&)noexcept=default;
    Capture(const Capture&)=delete;Capture& operator=(const Capture&)=delete;
    [[nodiscard]] std::span<const File> files()const & noexcept{return files_;}
    std::span<const File> files()const &&=delete;
};
// Worker only, local NTFS; handle-relative one-component reads.
// Captured bytes are untrusted until separate M06 catalog validation.
[[nodiscard]] Result<Capture> capture(const Selection&,const core::CancellationToken&,CaptureLimits limits={})noexcept;
// Separate single-file, local diagnostic capture. Never a package Selection
// or Capture. The caller must select a parser profile explicitly; no execution,
// persistence, automatic classification or package authority.
inline constexpr std::size_t crash_file_cap=4u*1024u*1024u;
// Lexical only, also used at request admission; capture rechecks it.
[[nodiscard]] Result<void> validate_crash_path(std::wstring_view)noexcept;
[[nodiscard]] Result<std::vector<std::byte>> capture_crash_file(std::wstring_view,const core::CancellationToken&)noexcept;
}
