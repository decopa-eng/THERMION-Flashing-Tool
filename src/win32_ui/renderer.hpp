#pragma once
#include <thermion/ui/window.hpp>
#include <d2d1.h>
#include <dwrite.h>
#include <wrl/client.h>
namespace thermion::ui {
class Renderer final {
    using Factory=Microsoft::WRL::ComPtr<ID2D1Factory>;
    Factory factory_;
    Microsoft::WRL::ComPtr<IDWriteFactory> write_;
    Microsoft::WRL::ComPtr<IDWriteTextFormat> format_;
    Microsoft::WRL::ComPtr<ID2D1HwndRenderTarget> target_;
    Microsoft::WRL::ComPtr<ID2D1SolidColorBrush> brush_;
    Microsoft::WRL::ComPtr<ID2D1Bitmap> logo_;
    bool software_only_{},hardware_target_{},prefer_software_{};
    bool resources(HWND,UINT)noexcept;
    void gdi(HDC,const RECT&,UINT,const p::View&,bool high_contrast)noexcept;
public:
    explicit Renderer(bool software)noexcept:software_only_(software){}
    RenderStats stats{};
    void discard()noexcept;
    // Native EndDraw/Resize errors converge here; next external paint rebuilds.
    bool result(HRESULT)noexcept;
    void resize(UINT,UINT,UINT)noexcept;
    void draw(HWND,HDC,UINT,const p::View&,bool high_contrast)noexcept;
};
}
