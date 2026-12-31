#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../kernel/include/kp_compat.h"
#include "../kernel/patch/include/avc_compat.h"

static int legacy_calls;
static uint64_t legacy_base, legacy_size;
static int legacy_ret;

static int four_calls;
static uint64_t four_base, four_size;
static int four_nid;
static uint32_t four_flags;
static int four_ret;

static int fake_legacy_reserve(uint64_t base, uint64_t size)
{
    legacy_calls++;
    legacy_base = base;
    legacy_size = size;
    return legacy_ret;
}

static int fake_four_reserve(uint64_t base, uint64_t size, int nid, uint32_t flags)
{
    four_calls++;
    four_base = base;
    four_size = size;
    four_nid = nid;
    four_flags = flags;
    return four_ret;
}

static int fake_phys_free(uint64_t base, uint64_t size)
{
    legacy_calls++;
    legacy_base = base;
    legacy_size = size;
    return legacy_ret;
}

static void test_page_geometry(void)
{
    // 4K pages
    assert(kp_map_page_level(39, 12) == 3);
    assert(kp_map_page_level(42, 12) == 4);
    assert(kp_map_page_level(48, 12) == 4);
    assert(kp_map_top_shift(12, 3) == 30);
    assert(kp_map_top_shift(12, 4) == 39);
    assert(kp_map_top_half(39, 30) == 0);
    assert(kp_map_top_half(48, 39) == 256);

    // 16K pages: top level shift must follow the page shift, not hard-coded 12
    assert(kp_map_page_level(39, 14) == 3);
    assert(kp_map_top_shift(14, 3) == 36);
    assert(kp_map_top_shift(14, 4) == 47);
    assert(kp_map_top_half(39, 36) == 0);
    assert(kp_map_top_half(48, 47) == 1);

    // 64K pages
    assert(kp_map_page_level(39, 16) == 2);
    assert(kp_map_top_shift(16, 2) == 29);
    assert(kp_map_top_half(39, 29) == 0);
}

static void test_new_era(void)
{
    // raw little-endian setup_preset version bytes: [_][patch][minor][major]
    assert(kp_map_new_era(0x06121500u) == 1); // 6.18.21
    assert(kp_map_new_era(0x06010000u) == 1); // 6.1.0
    assert(kp_map_new_era(0x050f0000u) == 0); // 5.15
    assert(kp_map_new_era(0x040e0000u) == 0); // 4.14
    assert(kp_map_new_era(0u) == 0);
}

static void test_pac_bti(void)
{
    assert(kp_pac_rewrite_insn(KP_PACIASP) == KP_BTI_C);
    assert(kp_pac_rewrite_insn(KP_PACIBSP) == KP_BTI_C);
    assert(kp_pac_rewrite_insn(0xD50323BFu) == KP_NOP); // AUTIASP family
    assert(kp_pac_rewrite_insn(KP_NOP) == KP_NOP);
    assert(kp_pac_rewrite_insn(0x14000000u) == 0x14000000u);

    // 39-bit scratch tables/descriptors
    assert(KP_SCRATCH_DESC_TABLE == 3u);
    assert((KP_SCRATCH_DESC_PAGE & 0x3u) == 0x3u);
    assert((KP_SCRATCH_DESC_BLOCK & 0x3u) == 0x1u);
    assert((KP_SCRATCH_DESC_BLOCK & 0x2u) == 0u);
    assert(KP_SCRATCH_DESC_PAGE == 0x0068000000000703ULL);
}

static void test_pac_boundaries(void)
{
    assert(kp_pac_boundary_update(1000, 'd', 900, 1200) == 1200);
    assert(kp_pac_boundary_update(899, 't', 900, 1200) == 1200);
    assert(kp_pac_boundary_update(900, 't', 900, 1200) == 900);
    assert(kp_pac_boundary_update(1100, 'T', 900, 1200) == 1100);
    assert(kp_pac_boundary_update(1100, 'w', 900, 1200) == 1100);
    assert(kp_pac_boundary_update(1100, 'W', 900, 1200) == 1100);
    assert(kp_pac_boundary_update(1200, 't', 900, 1200) == 1200);
    assert(kp_pac_boundary_update(1300, 't', 900, 1200) == 1200);
}

static void test_memblock_selection_and_calls(void)
{
    assert(kp_select_memblock_reserve(1, 1) == (int)KP_MEMBLOCK_RESERVE_LEGACY);
    assert(kp_select_memblock_reserve(1, 0) == (int)KP_MEMBLOCK_RESERVE_LEGACY);
    assert(kp_select_memblock_reserve(0, 1) == (int)KP_MEMBLOCK_RESERVE_FOUR_ARG);
    assert(kp_select_memblock_reserve(0, 0) == -1);

    assert(kp_select_memblock_free(1, 1) == (int)KP_MEMBLOCK_FREE_PHYS);
    assert(kp_select_memblock_free(1, 0) == (int)KP_MEMBLOCK_FREE_PHYS);
    assert(kp_select_memblock_free(0, 1) == (int)KP_MEMBLOCK_FREE_LEGACY);
    assert(kp_select_memblock_free(0, 0) == -1);

    legacy_calls = four_calls = 0;
    legacy_ret = 7;
    assert(kp_call_memblock_reserve((uint64_t)(uintptr_t)fake_legacy_reserve, 0x1000, 0x2000,
                                    KP_MEMBLOCK_RESERVE_LEGACY) == 7);
    assert(legacy_calls == 1 && four_calls == 0);
    assert(legacy_base == 0x1000 && legacy_size == 0x2000);

    legacy_calls = four_calls = 0;
    four_ret = 3;
    assert(kp_call_memblock_reserve((uint64_t)(uintptr_t)fake_four_reserve, 0x3000, 0x4000,
                                    KP_MEMBLOCK_RESERVE_FOUR_ARG) == 3);
    assert(four_calls == 1 && legacy_calls == 0);
    assert(four_base == 0x3000 && four_size == 0x4000);
    assert(four_nid == KP_NUMA_NO_NODE);
    assert(four_flags == KP_MEMBLOCK_RESERVE_FLAGS);

    legacy_calls = 0;
    legacy_ret = 5;
    assert(kp_call_memblock_free((uint64_t)(uintptr_t)fake_phys_free, 0x5000, 0x6000,
                                 KP_MEMBLOCK_FREE_PHYS) == 5);
    assert(legacy_calls == 1 && legacy_base == 0x5000 && legacy_size == 0x6000);
}

static void test_restore_windows(void)
{
    assert(kp_restore_copy_start(0x2000, 0x2020) == 0x2020);
    assert(kp_restore_copy_start(0x2000, 0x1ff0) == 0x2000);
    assert(kp_restore_copy_start(0x2000, 0x2000) == 0x2000);
    assert(kp_restore_copy_end(0x3000, 0x2ff0) == 0x2ff0);
    assert(kp_restore_copy_end(0x3000, 0x3800) == 0x3000);
    assert(kp_restore_copy_end(0x3000, 0x3000) == 0x3000);

    // Unaligned anchor crossing a page boundary: every byte copied once,
    // no byte outside [start, end) touched.
    const uint64_t page = 0x1000;
    const uint64_t start = 0x2ff0;
    const uint64_t end = 0x3020;
    int copied[1024] = { 0 };
    uint64_t total = 0;
    for (uint64_t i = (start & ~(page - 1)); i < end; i += page) {
        uint64_t copy_start = kp_restore_copy_start(i, start);
        uint64_t copy_end = kp_restore_copy_end(i + page, end);
        assert(copy_start >= start && copy_end <= end && copy_start < copy_end);
        assert(copy_start >= i && copy_end <= i + page);
        for (uint64_t j = copy_start; j < copy_end; j += 8) {
            assert(j >= start && j < end);
            copied[(j - 0x2000) / 8]++;
            total++;
        }
    }
    assert(total == (end - start) / 8); // 6 qwords
    for (int i = 0; i < 1024; i++) assert(copied[i] <= 1);

    // Backup bytes map back to the right offset across the page boundary.
    assert(kp_restore_copy_start(0x2000, start) == start);
    assert(kp_restore_copy_end(0x3000, end) == 0x3000);
    assert(kp_restore_copy_start(0x3000, start) == 0x3000);
    assert(kp_restore_copy_end(0x4000, end) == end);
}

static void test_avc_abi(void)
{
    char avd8, avd9a, avd9b;
    // 8-arg stateless: arg0 is 32-bit ssid, arg7 is avd pointer.
    assert(kp_avc_denied_avd((void *)0x1234, (void *)&avd8, NULL) == &avd8);
    // 9-arg stateful: arg0 is state pointer, arg7 is 32-bit flags, arg8 is avd.
    assert(kp_avc_denied_avd((void *)0xffffffc012345000ULL, (void *)0x1, (void *)&avd9a) == &avd9a);
    // 9-arg stateless: arg0 is 32-bit ssid, arg7 is 32-bit flags, arg8 is avd.
    assert(kp_avc_denied_avd((void *)0x1234, (void *)0x1, (void *)&avd9b) == &avd9b);
}

int main(void)
{
    test_page_geometry();
    test_new_era();
    test_pac_bti();
    test_pac_boundaries();
    test_memblock_selection_and_calls();
    test_restore_windows();
    test_avc_abi();
    printf("test_kp_compat: all host unit tests passed\n");
    return 0;
}
