#include <gtest/gtest.h>

#include <memlib/hook.h>
#include <memlib/c_api.h>
#include <memlib/inline_hook.hpp>
#include <memlib/memory.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <memory>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#else
#include <sys/mman.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#endif

namespace
{
    extern "C" int detour_value() { return 99; }

    using test_function = int (*)();

#if defined(_M_X64) || defined(__x86_64__)
    // Memory at fixed addresses, for tests that need a known layout around a hook. Releases every piece it
    // took; a trampoline MemLib put into a gap between them stays an allocation of its own.
    class placed_memory
    {
    public:
        placed_memory() = default;
        placed_memory(const placed_memory&) = delete;
        placed_memory& operator=(const placed_memory&) = delete;
        ~placed_memory()
        {
            for (std::size_t i = 0; i < m_count; ++i) unmap(m_pieces[i].address, m_pieces[i].size);
        }

        // Returns the start of a free range of `size` bytes, or 0 when there is none.
        static std::uintptr_t find_free(std::size_t size)
        {
#if defined(_WIN32)
            void* range = VirtualAlloc(nullptr, size, MEM_RESERVE, PAGE_NOACCESS);
            if (!range) return 0;
#else
            void* range = mmap(nullptr, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            if (range == MAP_FAILED) return 0;
#endif
            unmap(range, size);
            return reinterpret_cast<std::uintptr_t>(range);
        }

        // Takes [address, address + size): readable, writable and executable when `usable`, otherwise only
        // reserved, so that nothing else is placed there. Returns false when the range is not free.
        bool take(std::uintptr_t address, std::size_t size, bool usable)
        {
            if (m_count == m_pieces.size()) return false;
            auto* wanted = reinterpret_cast<void*>(address);
#if defined(_WIN32)
            void* result = VirtualAlloc(wanted, size, usable ? MEM_RESERVE | MEM_COMMIT : MEM_RESERVE,
                usable ? PAGE_EXECUTE_READWRITE : PAGE_NOACCESS);
            if (!result) return false;
#else
            void* result = mmap(wanted, size, usable ? PROT_READ | PROT_WRITE | PROT_EXEC : PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
            if (result == MAP_FAILED) return false;
#endif
            if (result != wanted)
            {
                unmap(result, size);
                return false;
            }
            m_pieces[m_count++] = {result, size};
            return true;
        }

    private:
        struct piece
        {
            void* address{};
            std::size_t size{};
        };

        static void unmap(void* address, [[maybe_unused]] std::size_t size)
        {
#if defined(_WIN32)
            VirtualFree(address, 0, MEM_RELEASE);
#else
            munmap(address, size);
#endif
        }

        std::array<piece, 8> m_pieces{};
        std::size_t m_count{};
    };
#endif

    class HookFixture : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            memory = static_cast<std::uint8_t*>(memlib::alloc(256, memlib::prot::r | memlib::prot::w | memlib::prot::x));
            ASSERT_NE(memory, nullptr);
            std::memset(memory, 0x90, 256);
        }

        void TearDown() override
        {
            if (hook)
            {
                EXPECT_EQ(memlib_inline_hook_reset(hook), MEMLIB_HOOK_OK);
            }
            if (mid_hook)
            {
                EXPECT_EQ(memlib_mid_hook_reset(mid_hook), MEMLIB_HOOK_OK);
            }
            if (memory)
            {
                EXPECT_TRUE(memlib::free(memory));
            }
        }

        void write_code(std::initializer_list<std::uint8_t> bytes, std::size_t offset = 0)
        {
            std::memcpy(memory + offset, bytes.begin(), bytes.size());
            memlib::flush_icache(memory + offset, bytes.size());
        }

        std::uint8_t* memory{};
        memlib_inline_hook* hook{};
        memlib_mid_hook* mid_hook{};
    };

    TEST(MemLibHookStatus, RejectsInvalidCreateArguments)
    {
        memlib_inline_hook* hook = nullptr;
        EXPECT_EQ(memlib_inline_hook_create(nullptr, reinterpret_cast<void*>(&detour_value), 0, &hook), MEMLIB_HOOK_INVALID_TARGET);
        EXPECT_EQ(memlib_inline_hook_create(reinterpret_cast<void*>(&detour_value), nullptr, 0, &hook), MEMLIB_HOOK_INVALID_DESTINATION);
        EXPECT_EQ(memlib_inline_hook_create(reinterpret_cast<void*>(&detour_value), reinterpret_cast<void*>(&detour_value), 0, &hook), MEMLIB_HOOK_INVALID_DESTINATION);
        EXPECT_EQ(memlib_inline_hook_create(reinterpret_cast<void*>(&detour_value), reinterpret_cast<void*>(&detour_value), 0, nullptr), MEMLIB_HOOK_INVALID_HOOK);
        memlib_mid_hook* mid = nullptr;
        EXPECT_EQ(memlib_mid_hook_create(nullptr, reinterpret_cast<void*>(&detour_value), 0, &mid), MEMLIB_HOOK_INVALID_TARGET);
    }

    TEST_F(HookFixture, StartsDisabledAndRestoresOriginalCode)
    {
        write_code({0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3});
        const auto function = reinterpret_cast<test_function>(memory);
        ASSERT_EQ(function(), 7);

        ASSERT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(memlib_inline_hook_target(hook), memory);
        EXPECT_EQ(memlib_inline_hook_destination(hook), reinterpret_cast<void*>(&detour_value));
        EXPECT_EQ(memlib_inline_hook_enabled(hook), 0);
        EXPECT_EQ(function(), 7);

        ASSERT_EQ(memlib_inline_hook_enable(hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 99);
        EXPECT_EQ(memlib_inline_hook_enabled(hook), 1);
        ASSERT_EQ(memlib_inline_hook_disable(hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 7);
    }

#if defined(_WIN32)
    TEST_F(HookFixture, EnablesWhileAThreadThatHasExitedIsStillOpen)
    {
        // Windows keeps listing a thread that has exited while a handle to it is open, and refuses to suspend it.
        const std::unique_ptr<void, decltype(&CloseHandle)> exited(
            CreateThread(nullptr, 0, [](LPVOID) -> DWORD { return 0; }, nullptr, 0, nullptr), &CloseHandle);
        ASSERT_NE(exited.get(), nullptr);
        ASSERT_EQ(WaitForSingleObject(exited.get(), 5000), WAIT_OBJECT_0);

        write_code({0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3});
        const auto function = reinterpret_cast<test_function>(memory);
        ASSERT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &hook), MEMLIB_HOOK_OK);
        ASSERT_EQ(memlib_inline_hook_enable(hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 99);
        ASSERT_EQ(memlib_inline_hook_disable(hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 7);
    }
#endif

    TEST_F(HookFixture, StartsEnabledByDefault)
    {
        write_code({0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3});
        const auto function = reinterpret_cast<test_function>(memory);
        ASSERT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), 0, &hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(memlib_inline_hook_enabled(hook), 1);
        EXPECT_EQ(function(), 99);
    }

    TEST_F(HookFixture, ExposesAWorkingOriginalTrampoline)
    {
        write_code({0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3});
        ASSERT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &hook), MEMLIB_HOOK_OK);
        memlib_hook_allocation trampoline{};
        ASSERT_EQ(memlib_inline_hook_trampoline(hook, &trampoline), MEMLIB_HOOK_OK);
        ASSERT_NE(trampoline.address, nullptr);
        ASSERT_GT(trampoline.size, 0u);
        EXPECT_EQ(reinterpret_cast<test_function>(trampoline.address)(), 7);
    }

    TEST_F(HookFixture, RelocatesRelativeCallInTheTrampoline)
    {
        // call +32; ret; followed by a local helper: mov eax, 11; ret.
        write_code({0xE8, 0x1B, 0x00, 0x00, 0x00, 0xC3}, 0);
        write_code({0xB8, 0x0B, 0x00, 0x00, 0x00, 0xC3}, 32);
        const auto function = reinterpret_cast<test_function>(memory);
        ASSERT_EQ(function(), 11);
        ASSERT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &hook), MEMLIB_HOOK_OK);
        ASSERT_EQ(memlib_inline_hook_enable(hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 99);
        ASSERT_EQ(memlib_inline_hook_disable(hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 11);
    }

#if defined(_M_X64) || defined(__x86_64__)
    // UE4SS's detour (PolyHook2) writes "jmp [rip+X]" over a function and keeps the jump's address up to
    // 2 GB away. MemLib took the nearest free page for the trampoline even when the copied jump could not
    // reach that address from there, so a hook on top of UE4SS's failed (PalDefender on UGameEngine::Tick).
    TEST(MemLibInlineHook, PlacesTheTrampolineWhereACopiedRipRelativeOperandStillReaches)
    {
        constexpr std::uintptr_t granularity = 0x10000;
        // From the function to the jump's address: just under the 2 GB a 32-bit displacement reaches.
        constexpr std::uintptr_t holder_distance = 0x7FFF0000;
        constexpr std::uintptr_t blocked_below_code = 0x1000000;
        const auto start = placed_memory::find_free(holder_distance + 2 * granularity);
        ASSERT_NE(start, 0u);

        // holder | reserved | free page in reach | reserved | code | free page nearer the code but out of reach
        const std::uintptr_t holder = start;
        const std::uintptr_t code = start + holder_distance;
        const std::uintptr_t page_in_reach = code - blocked_below_code - granularity;
        placed_memory layout;
        ASSERT_TRUE(layout.take(holder, granularity, true));
        ASSERT_TRUE(layout.take(holder + granularity, page_in_reach - holder - granularity, false));
        ASSERT_TRUE(layout.take(code - blocked_below_code, blocked_below_code, false));
        ASSERT_TRUE(layout.take(code, granularity, true));

        // jmp [rip+X] through the holder to "mov eax, 7; ret" at code + 16.
        auto* bytes = reinterpret_cast<std::uint8_t*>(code);
        const auto displacement = static_cast<std::int32_t>(static_cast<std::int64_t>(holder) - static_cast<std::int64_t>(code + 6));
        const std::uint8_t jump[] = {0xFF, 0x25};
        const std::uint8_t return_seven[] = {0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};
        const std::uintptr_t jump_target = code + 16;
        std::memcpy(bytes, jump, sizeof(jump));
        std::memcpy(bytes + 2, &displacement, sizeof(displacement));
        std::memset(bytes + 6, 0xCC, 10);
        std::memcpy(bytes + 16, return_seven, sizeof(return_seven));
        std::memcpy(reinterpret_cast<void*>(holder), &jump_target, sizeof(jump_target));
        memlib::flush_icache(bytes, 32);

        const auto function = reinterpret_cast<test_function>(code);
        ASSERT_EQ(function(), 7);

        memlib_inline_hook* created = nullptr;
        ASSERT_EQ(memlib_inline_hook_create(bytes, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &created), MEMLIB_HOOK_OK);
        const std::unique_ptr<memlib_inline_hook, decltype(&memlib_inline_hook_reset)> hook(created, &memlib_inline_hook_reset);
        memlib_hook_allocation trampoline{};
        ASSERT_EQ(memlib_inline_hook_trampoline(hook.get(), &trampoline), MEMLIB_HOOK_OK);
        EXPECT_LT(reinterpret_cast<std::uintptr_t>(trampoline.address), code);
        EXPECT_EQ(reinterpret_cast<test_function>(trampoline.address)(), 7);

        ASSERT_EQ(memlib_inline_hook_enable(hook.get()), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 99);
        ASSERT_EQ(memlib_inline_hook_disable(hook.get()), MEMLIB_HOOK_OK);
        EXPECT_EQ(function(), 7);
    }
#endif

    TEST_F(HookFixture, SupportsAnArbitraryFunctionEntryOffset)
    {
        // The hook starts at the second instruction, after xor eax,eax.
        write_code({0x31, 0xC0, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3});
        const auto function = reinterpret_cast<test_function>(memory);
        ASSERT_EQ(function(), 7);
        ASSERT_EQ(memlib_mid_hook_create(memory + 2, reinterpret_cast<void*>(&detour_value), 0, &mid_hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(memlib_mid_hook_enabled(mid_hook), 1);
        EXPECT_EQ(function(), 99);
    }

    TEST_F(HookFixture, RejectsDuplicateAndOverlappingHooks)
    {
        write_code({0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3});
        ASSERT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &hook), MEMLIB_HOOK_OK);
        memlib_inline_hook* duplicate = nullptr;
        EXPECT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &duplicate), MEMLIB_HOOK_ALREADY_HOOKED);
        EXPECT_EQ(duplicate, nullptr);
    }

    TEST_F(HookFixture, ResetIsIdempotentThroughTheCHandle)
    {
        write_code({0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3});
        ASSERT_EQ(memlib_inline_hook_create(memory, reinterpret_cast<void*>(&detour_value), MEMLIB_HOOK_START_DISABLED, &hook), MEMLIB_HOOK_OK);
        EXPECT_EQ(memlib_inline_hook_reset(hook), MEMLIB_HOOK_OK);
        hook = nullptr;
        EXPECT_EQ(memlib_inline_hook_reset(nullptr), MEMLIB_HOOK_INVALID_HOOK);
        EXPECT_EQ(reinterpret_cast<test_function>(memory)(), 7);
    }

    TEST(MemLibCppWrapper, ReturnsEnumStatuses)
    {
        memlib::inl_hook hook;
        EXPECT_EQ(memlib::inl_hook::create(nullptr, reinterpret_cast<void*>(&detour_value), memlib::inl_hook::Default, &hook), memlib::hook_status::invalid_target);
        EXPECT_EQ(hook.reset(), memlib::hook_status::ok);
    }

    TEST(MemLibCApi, ExposesMemoryAndPatternOperations)
    {
        auto* memory = static_cast<std::uint8_t*>(memlib_alloc(64, static_cast<uint32_t>(memlib::prot::r | memlib::prot::w | memlib::prot::x)));
        ASSERT_NE(memory, nullptr);
        const std::uint8_t bytes[] = {0x90, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
        std::memcpy(memory, bytes, sizeof(bytes));
        memlib_flush_icache(memory, sizeof(bytes));

        memlib_region_info region{};
        EXPECT_EQ(memlib_query(memory, &region), 1);
        EXPECT_EQ(region.start, reinterpret_cast<uintptr_t>(memory));
        EXPECT_EQ(memlib_is_readable(memory, sizeof(bytes)), 1);
        EXPECT_EQ(memlib_is_executable(memory, sizeof(bytes)), 1);

        memlib_scan_pattern pattern{};
        ASSERT_EQ(memlib_parse_pattern("B8 2A 00 00 00", &pattern), 1);
        EXPECT_EQ(memlib_find(&pattern, reinterpret_cast<uintptr_t>(memory), reinterpret_cast<uintptr_t>(memory + sizeof(bytes)), 0), reinterpret_cast<uintptr_t>(memory + 1));
        EXPECT_EQ(memlib_address_resolve_relative(reinterpret_cast<uintptr_t>(memory), 4, 5), reinterpret_cast<uintptr_t>(memory + 9));
        EXPECT_EQ(memlib_free(memory), 1);
    }

    TEST(MemLibCApi, RejectsNullAndInvalidArguments)
    {
        memlib_region_info region{};
        memlib_module_info module_info{};
        memlib_scan_pattern pattern{};
        EXPECT_EQ(memlib_query(nullptr, &region), 0);
        EXPECT_EQ(memlib_query(nullptr, nullptr), 0);
        EXPECT_EQ(memlib_parse_pattern(nullptr, &pattern), 0);
        EXPECT_EQ(memlib_parse_pattern("not a pattern", &pattern), 0);
        EXPECT_EQ(memlib_parse_pattern("90", nullptr), 0);
        EXPECT_EQ(memlib_find(nullptr, 1, 2, 0), 0u);
        EXPECT_EQ(memlib_find_combo(nullptr, 1, 2, 0), 0u);
        EXPECT_EQ(memlib_find_all(nullptr, 1, 2, nullptr, 0), 0u);
        EXPECT_EQ(memlib_find_all_combo("90", 1, 2, nullptr, 1), 0u);
        EXPECT_EQ(memlib_read(nullptr, &region, sizeof(region)), 0);
        EXPECT_EQ(memlib_write(nullptr, &region, sizeof(region)), 0);
        EXPECT_EQ(memlib_read(&region, nullptr, sizeof(region)), 0);
        EXPECT_EQ(memlib_write(&region, nullptr, sizeof(region)), 0);
        EXPECT_EQ(memlib_address_valid(0), 0);
        EXPECT_EQ(memlib_address_region(0, &region), 0);
        EXPECT_EQ(memlib_address_section(0, nullptr), 0);
        EXPECT_EQ(memlib_address_module(0, &module_info), 0);
        EXPECT_EQ(memlib_module_valid(nullptr), 0);
        EXPECT_EQ(memlib_module_base(nullptr), 0u);
        EXPECT_EQ(memlib_module_size(nullptr), 0u);
        EXPECT_EQ(memlib_module_get_info(nullptr, nullptr), 0);
        EXPECT_EQ(memlib_module_section(nullptr, 0, nullptr), 0);
        EXPECT_EQ(memlib_module_contains(nullptr, 0, -1), 0);
        EXPECT_EQ(memlib_module_find(nullptr, "90", 0, 0), 0u);
        EXPECT_EQ(memlib_module_find_all(nullptr, "90", 0, nullptr, 0), 0u);
    }

    TEST(MemLibCApi, ProtectsMemoryAndReportsOldProtection)
    {
        constexpr auto read_write = static_cast<uint32_t>(memlib::prot::r | memlib::prot::w);
        auto* memory = static_cast<std::uint8_t*>(memlib_alloc(64, read_write));
        ASSERT_NE(memory, nullptr);
        const std::uint32_t value = 0x12345678;
        std::uint32_t read_back = 0;
        EXPECT_EQ(memlib_write(memory, &value, sizeof(value)), 1);
        EXPECT_EQ(memlib_read(memory, &read_back, sizeof(read_back)), 1);
        EXPECT_EQ(read_back, value);

        uint32_t old_protection = 0;
        ASSERT_EQ(memlib_protect(memory, 64, static_cast<uint32_t>(memlib::prot::r), &old_protection), 1);
        EXPECT_EQ(memlib_write(memory, &value, sizeof(value)), 0);
        EXPECT_EQ(memlib_protect(memory, 64, read_write, nullptr), 1);
        EXPECT_EQ(memlib_free(memory), 1);
    }

    // On Linux the kernel merges neighbouring allocations with the same protection into one
    // region; free() used that merged region's size and unmapped the neighbour as well.
    TEST(MemLibMemory, FreeReleasesOnlyItsOwnAllocation)
    {
        constexpr std::size_t size = 4096;
        auto* first = static_cast<std::uint8_t*>(memlib::alloc(size, memlib::prot::r | memlib::prot::w));
        auto* second = static_cast<std::uint8_t*>(memlib::alloc(size, memlib::prot::r | memlib::prot::w));
        ASSERT_NE(first, nullptr);
        ASSERT_NE(second, nullptr);

        EXPECT_TRUE(memlib::free(first));
        EXPECT_TRUE(memlib::is_readable(second, size));
        second[size - 1] = 0x42;
        EXPECT_EQ(second[size - 1], 0x42);
        EXPECT_TRUE(memlib::free(second));
        EXPECT_FALSE(memlib::free(second));
    }

    TEST(MemLibMemory, QueryRegionsListsAnAllocationWithItsProtection)
    {
        constexpr std::size_t size = 4096;
        auto* memory = static_cast<std::uint8_t*>(memlib::alloc(size, memlib::prot::r | memlib::prot::w));
        ASSERT_NE(memory, nullptr);

        const auto regions = memlib::query_regions();
        const auto address = reinterpret_cast<uintptr_t>(memory);
        const auto found = std::find_if(regions.begin(), regions.end(), [address](const memlib::region_info& region) {
            return region.start <= address && address + size <= region.end;
        });
        ASSERT_NE(found, regions.end());
        EXPECT_TRUE(memlib::prot_has(found->protection, memlib::prot::r));
        EXPECT_TRUE(memlib::prot_has(found->protection, memlib::prot::w));
        EXPECT_TRUE(std::is_sorted(regions.begin(), regions.end(), [](const memlib::region_info& left, const memlib::region_info& right) {
            return left.start < right.start;
        }));
        EXPECT_TRUE(memlib::free(memory));
    }

    TEST(MemLibCApi, TruncatesFindResultsWithoutWritingPastCapacity)
    {
        auto* memory = static_cast<std::uint8_t*>(memlib_alloc(64, static_cast<uint32_t>(memlib::prot::r | memlib::prot::w)));
        ASSERT_NE(memory, nullptr);
        std::memset(memory, 0x90, 64);
        memlib_scan_pattern pattern{};
        ASSERT_EQ(memlib_parse_pattern("90", &pattern), 1);
        uintptr_t result = 0;
        EXPECT_EQ(memlib_find_all(&pattern, reinterpret_cast<uintptr_t>(memory), reinterpret_cast<uintptr_t>(memory + 64), &result, 1), 1u);
        EXPECT_EQ(result, reinterpret_cast<uintptr_t>(memory));
        EXPECT_EQ(memlib_find_all(&pattern, reinterpret_cast<uintptr_t>(memory), reinterpret_cast<uintptr_t>(memory + 64), nullptr, 0), 1u);
        EXPECT_EQ(memlib_find_all(&pattern, reinterpret_cast<uintptr_t>(memory), reinterpret_cast<uintptr_t>(memory + 64), nullptr, 1), 0u);
        EXPECT_EQ(memlib_free(memory), 1);
    }

    TEST(MemLibCApi, OpensAndClosesTheCurrentModule)
    {
        auto* module = memlib_module_open(nullptr);
        ASSERT_NE(module, nullptr);
        EXPECT_EQ(memlib_module_valid(module), 1);
        EXPECT_NE(memlib_module_base(module), 0u);
        EXPECT_GT(memlib_module_size(module), 0u);
        memlib_module_info info{};
        EXPECT_EQ(memlib_module_get_info(module, &info), 1);
        EXPECT_NE(info.base, 0u);
        EXPECT_NE(info.name[0], '\0');
        EXPECT_EQ(memlib_module_contains(module, info.base + 1, -1), 1);
        memlib_module_close(module);
    }
}
