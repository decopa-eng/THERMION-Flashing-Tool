#include <thermion/core/core.hpp>
#include <array>
#include <cstdlib>
#include <iostream>
#include <thread>
#include <type_traits>

using namespace thermion::core;
#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL line " << __LINE__ << ": " << #x << '\n'; std::abort(); } } while(false)
template<class T> concept RvalueView = requires(T&& t) { std::move(t).view(); };
static_assert(contract_version == 1);
static_assert(!Unsigned<bool>);
static_assert(!Unsigned<const bool>);
static_assert(!Unsigned<const std::uint32_t>);
static_assert(!Unsigned<volatile std::uint32_t>);
static_assert(!Unsigned<int>);
static_assert(!std::is_copy_constructible_v<OwnedBytes>);
static_assert(!std::is_move_assignable_v<OwnedBytes>);
static_assert(!RvalueView<OwnedBytes>);
static_assert(!std::is_copy_constructible_v<CancellationSource>);
static_assert(!std::is_default_constructible_v<CancellationSource>);
static_assert(!std::is_default_constructible_v<ByteRange>);
static_assert(!std::is_default_constructible_v<Deadline>);
static_assert(add(std::uint32_t{1},std::uint32_t{2}).value() == 3);

void arithmetic() {
    for (unsigned a=0; a<256; ++a) for (unsigned b=0; b<256; ++b) {
        const auto x=static_cast<std::uint8_t>(a), y=static_cast<std::uint8_t>(b);
        const auto sum=add(x,y), diff=sub(x,y), product=mul(x,y);
        CHECK(sum.has_value() == (a+b<=255));
        CHECK(diff.has_value() == (a>=b));
        CHECK(product.has_value() == (a*b<=255));
        if (sum) CHECK(*sum==a+b); else CHECK(sum.error()==Error::overflow);
        if (diff) CHECK(*diff==a-b); else CHECK(diff.error()==Error::underflow);
        if (product) CHECK(*product==a*b); else CHECK(product.error()==Error::overflow);
    }
    constexpr auto m=std::numeric_limits<std::uint64_t>::max();
    CHECK(add(m,std::uint64_t{0})==m);
    CHECK(!add(m,std::uint64_t{1}));
    CHECK(!sub(std::uint64_t{0},m));
    CHECK(mul(m,std::uint64_t{1})==m);
    CHECK(!mul(m,std::uint64_t{2}));
    CHECK(mul(m,std::uint64_t{0})==0);
    CHECK(narrow<std::uint8_t>(std::uint16_t{255})==255);
    CHECK(!narrow<std::uint8_t>(std::uint16_t{256}));
    CHECK(narrow<std::uint64_t>(std::uint8_t{255})==255);
    CHECK(!narrow<std::uint32_t>(m));
    std::cout << "CORE_CASE arithmetic 65536 operand pairs\n";
}
void alignment() {
    for (unsigned a=0; a<256; ++a) for (unsigned b=0; b<256; ++b) {
        const auto x=static_cast<std::uint8_t>(a), y=static_cast<std::uint8_t>(b);
        const auto up=align_up(x,y), down=align_down(x,y);
        if (b==0) {
            CHECK(!up && up.error()==Error::invalid_argument);
            CHECK(!down && down.error()==Error::invalid_argument);
        } else {
            const unsigned expected=((a+b-1)/b)*b;
            CHECK(up.has_value()==(expected<=255));
            if (up) CHECK(*up==expected); else CHECK(up.error()==Error::overflow);
            CHECK(down && *down==(a/b)*b);
        }
    }
    CHECK(align_up(std::uint64_t{4097},std::uint64_t{4096})==8192);
    CHECK(!align_up(std::numeric_limits<std::uint64_t>::max(),std::uint64_t{4096}));
    std::cout << "CORE_CASE alignment 65536 operand pairs\n";
}
void ranges() {
    unsigned tested=0;
    for (std::uint64_t limit=0; limit<=16; ++limit)
        for (std::uint64_t start=0; start<=17; ++start)
            for (std::uint64_t size=0; size<=17; ++size) {
                const auto r=ByteRange::make(start,size,limit);
                CHECK(r.has_value()==(start+size<=limit));
                if(r) CHECK(r->begin()==start && r->end()==start+size && r->size()==size);
                else CHECK(r.error()==Error::out_of_bounds);
                ++tested;
            }
    const auto left=ByteRange::make(0,4,8).value();
    const auto right=ByteRange::make(4,4,8).value();
    const auto middle=ByteRange::make(2,4,8).value();
    const auto empty=ByteRange::make(4,0,8).value();
    CHECK(!left.overlaps(right) && !right.overlaps(left));
    CHECK(left.overlaps(middle) && middle.overlaps(right));
    CHECK(left.contains(empty) && !left.overlaps(empty) && !empty.overlaps(middle));
    CHECK(!left.contains(middle));
    constexpr auto m=std::numeric_limits<std::uint64_t>::max();
    CHECK(ByteRange::make(m,0,m));
    CHECK(!ByteRange::make(m,1,m));
    CHECK(!ByteRange::make(m-1,2,m));
    std::cout << "CORE_CASE ranges " << tested << " triples\n";
}
void ownership() {
    std::array input{std::byte{1},std::byte{2},std::byte{3}};
    auto copy=OwnedBytes::copy_of(input,input.size());
    CHECK(copy && copy->view().size()==3);
    input[0]=std::byte{9};
    CHECK(copy->view()[0]==std::byte{1});
    CHECK(!OwnedBytes::copy_of(input,2));
    CHECK(OwnedBytes::copy_of(input,2).error()==Error::limit_exceeded);
    auto zero=OwnedBytes::copy_of({},0);
    CHECK(zero && zero->view().empty());
    auto moved=std::move(*copy);
    CHECK(moved.view().size()==3 && moved.view()[2]==std::byte{3});
    std::cout << "CORE_CASE ownership\n";
}
void cancellation() {
    CHECK(CancellationToken{}.cancelled());
    CancellationToken orphan;
    {
        auto source=CancellationSource::create();
        CHECK(source);
        orphan=source->token();
        CHECK(!orphan.cancelled());
    }
    CHECK(orphan.cancelled());
    auto created=CancellationSource::create();
    CHECK(created);
    auto source=std::move(*created);
    CHECK(created->token().cancelled());
    const auto token=source.token();
    auto copied=token;
    CHECK(!token.cancelled());
    std::thread worker([&source] { CHECK(source.request_cancel()); });
    worker.join();
    CHECK(token.cancelled() && copied.cancelled());
    CHECK(!source.request_cancel());
    std::cout << "CORE_CASE cancellation\n";
}
class FakeClock final : public Clock {
public:
    Tick value=0;
    bool failed=false;
    Result<Tick> now() const noexcept override {
        if(failed) return std::unexpected(Error::invalid_argument);
        return value;
    }
};
void time_contract() {
    const auto d=Deadline::make(100,50).value();
    CHECK(d.start()==100 && d.end()==150);
    CHECK(d.remaining(100)==50 && d.remaining(149)==1);
    CHECK(d.remaining(150)==0 && d.remaining(151)==0);
    CHECK(!d.remaining(99) && d.remaining(99).error()==Error::clock_regression);
    const auto immediate=Deadline::make(0,0);
    CHECK(immediate && immediate->remaining(0)==0);
    CHECK(!Deadline::make(std::numeric_limits<Tick>::max(),1));
    FakeClock clock;
    ClockCursor cursor(10);
    clock.value=20; CHECK(cursor.sample(clock)==20);
    clock.value=19; CHECK(!cursor.sample(clock));
    clock.failed=true; CHECK(cursor.sample(clock).error()==Error::invalid_argument);
    clock.failed=false; clock.value=20; CHECK(cursor.sample(clock)==20);
    clock.value=21; CHECK(cursor.sample(clock)==21);
    std::cout << "CORE_CASE deadlines and monotonic cursor\n";
}
int main() {
#ifdef _MSC_VER
    std::cout << "CORE_PROFILE MSVC=" << _MSC_FULL_VER << " CPP=" << _MSVC_LANG << '\n';
#else
    std::cout << "CORE_PROFILE CPP=" << __cplusplus << " GCC=" << __VERSION__ << '\n';
#endif
    arithmetic(); alignment(); ranges(); ownership(); cancellation(); time_contract();
    std::cout << "P02_01_CORE_PASS groups=6\n";
}
