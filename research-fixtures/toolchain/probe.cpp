// Synthetic compile/link/run probe. No port, device, network or flash access.
#include <windows.h>
#include <bcrypt.h>
#include <d2d1.h>
#include <dwrite.h>
#include <objbase.h>
#include <setupapi.h>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <functional>
#include <span>
#include <utility>
#if !defined(_MSC_VER) || !defined(_M_X64)
#error Native MSVC x64 required
#endif
static_assert(sizeof(void*) == 8);
static_assert(__cplusplus >= 202302L || _MSVC_LANG >= 202302L);
static_assert(std::byteswap(std::uint32_t{0x11223344u}) == 0x44332211u);
enum class Marker : unsigned { value = 23 };
static_assert(std::to_underlying(Marker::value) == 23u);
int main() {
    std::expected<int, int> value{23};
    std::move_only_function<int()> action = [&value] { return *value; };
    if (action() != 23) return 1;
    std::array<unsigned char, 32> digest{};
    std::array<unsigned char, 3> input{'a','b','c'};
    std::span bytes{input};
    constexpr std::array<unsigned char, 32> expected{
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    BCRYPT_ALG_HANDLE alg{};
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return 2;
    const auto rc = BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()),
                               digest.data(), static_cast<ULONG>(digest.size()));
    const auto close_rc = BCryptCloseAlgorithmProvider(alg, 0);
    if (rc < 0 || close_rc < 0 || digest != expected) return 3;
    const auto co = OleInitialize(nullptr);
    if (FAILED(co)) return 4;
    ID2D1Factory* d2d{};
    const auto d2 = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2d);
    if (FAILED(d2)) { OleUninitialize(); return 5; }
    d2d->Release();
    IDWriteFactory* dw{};
    const auto d = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, __uuidof(IDWriteFactory),
                                       reinterpret_cast<IUnknown**>(&dw));
    if (FAILED(d)) { OleUninitialize(); return 6; }
    dw->Release();
    OleUninitialize();
    // Empty info set: no device enumeration, opening or reset.
    const auto set = SetupDiCreateDeviceInfoList(nullptr, nullptr);
    if (set == INVALID_HANDLE_VALUE) return 7;
    if (!SetupDiDestroyDeviceInfoList(set)) return 8;
    (void)GetSystemMetrics(SM_CXSCREEN);
    std::printf("PROBE_PASS MSVC=%d MSVC_LANG=%ld CPP=%ld PTR=%zu\n",
        _MSC_VER, static_cast<long>(_MSVC_LANG), static_cast<long>(__cplusplus), sizeof(void*));
    return 0;
}
