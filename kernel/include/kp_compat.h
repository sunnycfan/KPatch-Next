/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Shared pure helpers for the 6.18 compatibility backport in the
 * pyb110-6.18.21-r1 KPatch-Next branch.
 *
 * The helpers are freestanding so the same definitions are compiled into
 * kpimg (kernel side) and into host unit tests.
 */
#ifndef _KP_COMPAT_H_
#define _KP_COMPAT_H_

#include <stdint.h>

/* map_symbol metadata: how the patcher resolved memblock helpers. */
#define KP_MEMBLOCK_RESERVE_LEGACY 0u /* memblock_reserve(base, size) */
#define KP_MEMBLOCK_RESERVE_FOUR_ARG 1u /* __memblock_reserve(base, size, nid, flags) */
#define KP_MEMBLOCK_FREE_LEGACY 0u /* memblock_free(phys_addr_t, phys_addr_t) */
#define KP_MEMBLOCK_FREE_PHYS 1u /* memblock_phys_free(phys_addr_t, phys_addr_t) */

#define KP_NUMA_NO_NODE (-1)
#define KP_MEMBLOCK_RESERVE_FLAGS 0u

/* 6.15+ early paging (39-bit VA verified on 6.18.21) */
#define KP_MAP_MAX_SIZE 0x1000ULL
#define KP_SCRATCH_MAX_SLOTS 5
#define KP_SCRATCH_DESC_TABLE 0x3ULL
/*
 * Linux arm64 PIE permission index bits: WRITE(DBM)|PXN|UXN selects
 * PAGE_KERNEL's index 0xe; under the legacy permission ABI this is still
 * writable, non-executable kernel memory.
 */
#define KP_SCRATCH_DESC_PAGE 0x0068000000000703ULL
#define KP_SCRATCH_DESC_BLOCK (KP_SCRATCH_DESC_PAGE & ~2ULL)

/* kptools PAC/BTI rewriting constants. */
#define KP_NOP 0xD503201Fu
#define KP_BTI_C 0xD503245Fu
#define KP_PAC_MASK 0xFFFFFD1Fu
#define KP_PAC_PATTERN 0xD503211Fu
#define KP_PACIASP 0xD503233Fu
#define KP_PACIBSP 0xD503237Fu

static inline uint32_t kp_map_page_level(uint32_t va_bits, uint32_t page_shift)
{
    return (va_bits - 4u) / (page_shift - 3u);
}

static inline uint32_t kp_map_top_shift(uint32_t page_shift, uint32_t page_level)
{
    return page_shift + (page_shift - 3u) * (page_level - 1u);
}

static inline uint64_t kp_map_top_half(uint32_t va_bits, uint32_t top_shift)
{
    if (va_bits <= 39u) return 0;
    return 1ULL << (va_bits - 1u - top_shift);
}

/*
 * The stored kernel_version is the raw setup_preset kernel_version bytes,
 * little-endian [_][patch][minor][major]: major = kv >> 24.
 */
static inline int kp_map_new_era(uint32_t kernel_version_raw)
{
    return ((kernel_version_raw >> 24) & 0xFFu) > 5;
}

/* Rewrite one PACIASP/PACIBSP/AUTIASP-family instruction; keep BTI landing pads. */
static inline uint32_t kp_pac_rewrite_insn(uint32_t insn)
{
    if ((insn & KP_PAC_MASK) != KP_PAC_PATTERN) return insn;
    if (insn == KP_PACIASP || insn == KP_PACIBSP) return KP_BTI_C;
    return KP_NOP;
}

/*
 * PAC rewrite range: the hole may end inside a function; the same text/weak
 * symbol's instructions after the hole are rewritten too. A symbol starting
 * exactly at hole_end belongs to the next function and must stay untouched.
 */
static inline int32_t kp_pac_boundary_update(int32_t offset, char type, int32_t hole_end, int32_t symbol_end)
{
    if (type != 't' && type != 'T' && type != 'w' && type != 'W') return symbol_end;
    if (offset >= hole_end && offset < symbol_end) return offset;
    return symbol_end;
}

/* memblock helper selection (checked before calls). */
static inline int kp_select_memblock_reserve(int has_legacy, int has_four_arg)
{
    if (has_legacy) return (int)KP_MEMBLOCK_RESERVE_LEGACY;
    if (has_four_arg) return (int)KP_MEMBLOCK_RESERVE_FOUR_ARG;
    return -1;
}

static inline int kp_select_memblock_free(int has_phys_free, int has_legacy_free)
{
    if (has_phys_free) return (int)KP_MEMBLOCK_FREE_PHYS;
    if (has_legacy_free) return (int)KP_MEMBLOCK_FREE_LEGACY;
    return -1;
}

/* Actual call ABI dispatch used by map.c. */
static inline int kp_call_memblock_reserve(uint64_t relo, uint64_t base, uint64_t size, uint64_t kind)
{
    if (kind == KP_MEMBLOCK_RESERVE_FOUR_ARG) {
        typedef int (*fn_t)(uint64_t, uint64_t, int, uint32_t);
        return ((fn_t)(uintptr_t)relo)(base, size, KP_NUMA_NO_NODE, KP_MEMBLOCK_RESERVE_FLAGS);
    }
    typedef int (*legacy_fn_t)(uint64_t, uint64_t);
    return ((legacy_fn_t)(uintptr_t)relo)(base, size);
}

static inline int kp_call_memblock_free(uint64_t relo, uint64_t base, uint64_t size, uint64_t kind)
{
    (void)kind; /* both memblock_phys_free and legacy physical memblock_free take (base, size) */
    typedef int (*fn_t)(uint64_t, uint64_t);
    return ((fn_t)(uintptr_t)relo)(base, size);
}

/* Page-aligned restore window helpers (no cross-page writes while read-only). */
static inline uint64_t kp_restore_copy_start(uint64_t page_va, uint64_t start)
{
    return page_va > start ? page_va : start;
}

static inline uint64_t kp_restore_copy_end(uint64_t page_end, uint64_t end)
{
    return page_end < end ? page_end : end;
}

#endif /* _KP_COMPAT_H_ */
