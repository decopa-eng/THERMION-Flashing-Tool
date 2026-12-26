#include "renderer.hpp"
#include <algorithm>
namespace thermion::ui {
namespace {
// Brand samples from the approved original WebP; safety map colors stay unchanged.
constexpr UINT32 background=0x070d14,foreground=0xebeaef,brand_accent=0x00ecf5,unknown=0x626a74,planned=0xe5a94d,retained=0x527f88;
// Fixed opaque 128x128 BGRA, link-time resource, never an external input.
constexpr UINT logo_size=128,logo_pitch=logo_size*4,logo_bytes=logo_pitch*logo_size;
const void* logo_pixels()noexcept{
    const auto module=GetModuleHandleW(nullptr);
    if(!module)return nullptr;
    const auto resource=FindResourceW(module,MAKEINTRESOURCEW(102),RT_RCDATA);
    if(!resource||SizeofResource(module,resource)!=logo_bytes)return nullptr;
    const auto block=LoadResource(module,resource);
    return block?LockResource(block):nullptr;
}
UINT32 color(p::d::Mark m)noexcept{
    return m==p::d::Mark::planned_write?planned:m==p::d::Mark::expected_retained?retained:unknown;
}
int scale(int n,UINT dpi)noexcept{return MulDiv(n,static_cast<int>(dpi),96);}
std::wstring_view heading(const p::View& v)noexcept{
    return v.language==p::Language::tr?L"THERMION | Kurtarma":L"THERMION | Recovery";
}
std::wstring_view phase(const p::View& v)noexcept{
    if(v.stream_error)return p::help(v.language,p::Help::stream_error).visible;
    return v.available?p::label(v.language,v.phase).visible:p::fact(v.language,p::d::Fact::unknown).visible;
}
}
void Renderer::discard()noexcept{
    if(target_)++stats.discards;
    logo_.Reset();brush_.Reset();target_.Reset();hardware_target_=false;
}
bool Renderer::result(HRESULT hr)noexcept{
    if(SUCCEEDED(hr))return true;
    if(hr==D2DERR_RECREATE_TARGET)++stats.losses;
    if(hardware_target_)prefer_software_=true;
    discard();return false;
}
bool Renderer::resources(HWND hwnd,UINT dpi)noexcept{
    if(target_&&brush_)return true;
    if(!factory_&&FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED,factory_.GetAddressOf())))return false;
    if(!write_&&FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED,__uuidof(IDWriteFactory),reinterpret_cast<IUnknown**>(write_.GetAddressOf()))))return false;
    if(!format_&&FAILED(write_->CreateTextFormat(L"Segoe UI",nullptr,DWRITE_FONT_WEIGHT_SEMI_BOLD,
        DWRITE_FONT_STYLE_NORMAL,DWRITE_FONT_STRETCH_NORMAL,19.0f,L"",format_.GetAddressOf())))return false;
    RECT bounds{};if(!GetClientRect(hwnd,&bounds)||bounds.right<=0||bounds.bottom<=0)return false;
    const auto size=D2D1::SizeU(static_cast<UINT>(bounds.right),static_cast<UINT>(bounds.bottom));
    const auto props=D2D1::HwndRenderTargetProperties(hwnd,size);
    const auto create=[&](D2D1_RENDER_TARGET_TYPE type){
        auto rp=D2D1::RenderTargetProperties(type,D2D1::PixelFormat(),static_cast<float>(dpi),static_cast<float>(dpi));
        return factory_->CreateHwndRenderTarget(rp,props,target_.ReleaseAndGetAddressOf());
    };
    HRESULT hr=E_FAIL;
    if(!software_only_&&!prefer_software_){++stats.hardware_attempts;hr=create(D2D1_RENDER_TARGET_TYPE_HARDWARE);hardware_target_=SUCCEEDED(hr);}
    if(FAILED(hr)){++stats.software_attempts;hr=create(D2D1_RENDER_TARGET_TYPE_SOFTWARE);hardware_target_=false;}
    if(FAILED(hr)||!target_){discard();return false;}
    if(FAILED(target_->CreateSolidColorBrush(D2D1::ColorF(foreground),brush_.ReleaseAndGetAddressOf()))){discard();return false;}
    if(const auto pixels=logo_pixels()){
        const auto properties=D2D1::BitmapProperties(D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM,D2D1_ALPHA_MODE_IGNORE),96.0f,96.0f);
        if(FAILED(target_->CreateBitmap(D2D1::SizeU(logo_size,logo_size),pixels,logo_pitch,properties,logo_.GetAddressOf())))logo_.Reset();
    }
    return true;
}
void Renderer::resize(UINT width,UINT height,UINT dpi)noexcept{
    if(!target_)return;
    if(!width||!height){discard();return;}
    target_->SetDpi(static_cast<float>(dpi),static_cast<float>(dpi));
    (void)result(target_->Resize(D2D1::SizeU(width,height)));
}
void Renderer::gdi(HDC dc,const RECT& bounds,UINT dpi,const p::View& v,bool high_contrast)noexcept{
    ++stats.gdi_frames;
    FillRect(dc,&bounds,GetSysColorBrush(COLOR_WINDOW));
    const auto previous=SetTextColor(dc,GetSysColor(COLOR_WINDOWTEXT));const auto old=SetBkMode(dc,TRANSPARENT);
    int left=20;
    if(!high_contrast&&bounds.right>=scale(520,dpi)){
        if(const auto pixels=logo_pixels()){
            BITMAPINFO info{};info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
            info.bmiHeader.biWidth=static_cast<LONG>(logo_size);
            info.bmiHeader.biHeight=-static_cast<LONG>(logo_size);
            info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
            const auto n=StretchDIBits(dc,scale(16,dpi),scale(16,dpi),scale(128,dpi),scale(128,dpi),
                0,0,static_cast<int>(logo_size),static_cast<int>(logo_size),pixels,&info,DIB_RGB_COLORS,SRCCOPY);
            if(n>0){left=160;++stats.brand_frames;}
        }
    }
    RECT text{scale(left,dpi),scale(18,dpi),bounds.right-scale(188,dpi),scale(54,dpi)};
    const auto title=heading(v);DrawTextW(dc,title.data(),static_cast<int>(title.size()),&text,DT_SINGLELINE|DT_NOPREFIX|DT_END_ELLIPSIS);
    text.top=scale(62,dpi);text.bottom=scale(152,dpi);const auto state=phase(v);
    DrawTextW(dc,state.data(),static_cast<int>(state.size()),&text,DT_WORDBREAK|DT_NOPREFIX);
    // System color + distinct patterns via text status/legend; no color-only meaning.
    const auto start=bounds.right-scale(178,dpi);
    for(std::size_t i=0;i<v.map.marks.size();++i){
        const int x=static_cast<int>(i%32),y=static_cast<int>(i/32);
        RECT cell{start+scale(x*4,dpi),scale(18+y*4,dpi),start+scale(x*4+3,dpi),scale(18+y*4+3,dpi)};
        const auto m=v.map.marks[i];const int index=m==p::d::Mark::planned_write?COLOR_HIGHLIGHT:m==p::d::Mark::expected_retained?COLOR_WINDOWTEXT:COLOR_GRAYTEXT;
        if(m==p::d::Mark::expected_retained)FrameRect(dc,&cell,GetSysColorBrush(index));
        else{if(m==p::d::Mark::unknown){cell.right=cell.left+1;cell.bottom=cell.top+1;}FillRect(dc,&cell,GetSysColorBrush(index));}
    }
    SetBkMode(dc,old);SetTextColor(dc,previous);
}
void Renderer::draw(HWND hwnd,HDC dc,UINT dpi,const p::View& v,bool high_contrast)noexcept{
    ++stats.paints;RECT bounds{};if(!GetClientRect(hwnd,&bounds)||bounds.right<=0||bounds.bottom<=0)return;
    if(high_contrast||!resources(hwnd,dpi)){gdi(dc,bounds,dpi,v,high_contrast);return;}
    const auto width=target_->GetSize().width;
    target_->BeginDraw();target_->Clear(D2D1::ColorF(background));
    brush_->SetColor(D2D1::ColorF(foreground));
    const bool branded=logo_&&width>=520.0f;
    if(branded)target_->DrawBitmap(logo_.Get(),D2D1::RectF(16,16,144,144),1.0f,D2D1_BITMAP_INTERPOLATION_MODE_LINEAR);
    const float left=branded?160.0f:20.0f;
    const auto title=heading(v),state=phase(v);
    brush_->SetColor(D2D1::ColorF(brand_accent));
    target_->DrawText(title.data(),static_cast<UINT32>(title.size()),format_.Get(),D2D1::RectF(left,18,width-188,56),brush_.Get(),D2D1_DRAW_TEXT_OPTIONS_CLIP);
    brush_->SetColor(D2D1::ColorF(foreground));
    target_->DrawText(state.data(),static_cast<UINT32>(state.size()),format_.Get(),D2D1::RectF(left,62,width-188,152),brush_.Get(),D2D1_DRAW_TEXT_OPTIONS_CLIP);
    const float start=width-178.0f;
    for(std::size_t i=0;i<v.map.marks.size();++i){
        const float x=start+static_cast<float>(i%32)*4.0f,y=18.0f+static_cast<float>(i/32)*4.0f;
        brush_->SetColor(D2D1::ColorF(color(v.map.marks[i])));
        if(v.map.marks[i]==p::d::Mark::expected_retained)target_->DrawRectangle(D2D1::RectF(x+0.5f,y+0.5f,x+2.5f,y+2.5f),brush_.Get(),0.75f);
        else if(v.map.marks[i]==p::d::Mark::unknown)target_->FillRectangle(D2D1::RectF(x,y,x+1,y+1),brush_.Get());
        else target_->FillRectangle(D2D1::RectF(x,y,x+3,y+3),brush_.Get());
    }
    if(result(target_->EndDraw())){if(branded)++stats.brand_frames;++stats.d2d_frames;if(hardware_target_)++stats.hardware_frames;else ++stats.software_frames;}
    else gdi(dc,bounds,dpi,v,high_contrast);
}
}
