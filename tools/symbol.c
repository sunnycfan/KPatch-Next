/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2024 bmax121. All Rights Reserved.
 */

#include "symbol.h"
#include "common.h"
#include "../kernel/include/kp_compat.h"

struct on_each_symbol_struct
{
    const char *symbol;
    uint64_t addr;
};

static int32_t on_each_symbol_callbackup(int32_t index, char type, const char *symbol, int32_t offset, void *userdata)
{
    struct on_each_symbol_struct *data = (struct on_each_symbol_struct *)userdata;
    int len = strlen(data->symbol);
    if (strstr(symbol, data->symbol) == symbol && (symbol[len] == '.' || symbol[len] == '$') &&
        !strstr(symbol, ".cfi_jt")) {
        tools_logi("%s -> %s: type: %c, offset: 0x%08x\n", data->symbol, symbol, type, offset);
        data->addr = offset;
        return 1;
    }
    return 0;
}

int32_t find_suffixed_symbol(kallsym_t *kallsym, char *img_buf, const char *symbol)
{
    struct on_each_symbol_struct udata = { symbol, 0 };
    on_each_symbol(kallsym, img_buf, &udata, on_each_symbol_callbackup);
    return udata.addr;
}

int32_t get_symbol_offset_zero(kallsym_t *info, char *img, char *symbol)
{
    int32_t offset = get_symbol_offset(info, img, symbol);
    return offset > 0 ? offset : 0;
}

int32_t get_symbol_offset_exit(kallsym_t *info, char *img, char *symbol)
{
    int32_t offset = get_symbol_offset(info, img, symbol);
    if (offset >= 0) {
        return offset;
    } else {
        tools_loge_exit("no symbol %s\n", symbol);
    }
}

int32_t try_get_symbol_offset_zero(kallsym_t *info, char *img, char *symbol)
{
    int32_t offset = get_symbol_offset(info, img, symbol);
    if (offset > 0) return offset;
    return find_suffixed_symbol(info, img, symbol);
}

struct exact_symbol_lookup
{
    const char *name;
    int32_t addr;
};

static int32_t exact_symbol_cb(int32_t index, char type, const char *symbol, int32_t offset, void *userdata)
{
    struct exact_symbol_lookup *lookup = (struct exact_symbol_lookup *)userdata;
    if (!strcmp(symbol, lookup->name)) {
        lookup->addr = offset;
        return 1;
    }
    return 0;
}

// Quiet exact-name lookup: probes for optional/legacy names
// (memblock fallbacks, printk alias, CFI slowpath aliases) should not emit
// "no symbol" noise while another preferred candidate succeeds.
static int32_t find_exact_symbol_offset(kallsym_t *kallsym, char *img_buf, const char *symbol)
{
    struct exact_symbol_lookup lookup = { symbol, -1 };
    on_each_symbol(kallsym, img_buf, &lookup, exact_symbol_cb);
    return lookup.addr;
}

int32_t get_exact_symbol_offset_zero(kallsym_t *kallsym, char *img_buf, const char *symbol)
{
    int32_t offset = find_exact_symbol_offset(kallsym, img_buf, symbol);
    return offset > 0 ? offset : 0;
}

bool is_usable_symbol_offset(int32_t offset, int imglen)
{
    return imglen >= 0x1000 && offset > 0 && offset <= imglen - 0x1000;
}

int32_t get_usable_symbol_offset_try(kallsym_t *kallsym, char *img_buf, int imglen, const char *symbol)
{
    int32_t offset = find_exact_symbol_offset(kallsym, img_buf, symbol);
    if (is_usable_symbol_offset(offset, imglen)) return offset;
    offset = find_suffixed_symbol(kallsym, img_buf, symbol);
    if (is_usable_symbol_offset(offset, imglen)) return offset;
    return 0;
}

static int32_t get_map_anchor_offset(kallsym_t *kallsym, char *img_buf, int imglen, const char **selected)
{
    static const char *map_anchor_candidates[] = {
        "tcp_init_sock", "udp_init_sock", "inet_create", "inet_release", "sock_init_data",
        "sk_alloc",      "input_handle_event", "slow_avc_audit", "avc_denied", "nmi_panic",
        "panic",         "kern_addr_valid", "set_memory_rw", "set_memory_ro", "free_initmem",
    };

    for (int i = 0; i < (int)(sizeof(map_anchor_candidates) / sizeof(map_anchor_candidates[0])); i++) {
        const char *name = map_anchor_candidates[i];
        int32_t offset = get_usable_symbol_offset_try(kallsym, img_buf, imglen, name);
        if (offset) {
            if (selected) *selected = name;
            return offset;
        }
    }

    if (selected) *selected = 0;
    return 0;
}

struct map_pac_boundary
{
    int32_t hole_end;
    int32_t symbol_end;
};

static int32_t map_pac_boundary_cb(int32_t index, char type, const char *symbol, int32_t offset, void *userdata)
{
    struct map_pac_boundary *range = (struct map_pac_boundary *)userdata;
    range->symbol_end = kp_pac_boundary_update(offset, type, range->hole_end, range->symbol_end);
    return 0;
}

int32_t select_map_area(kallsym_t *kallsym, char *image_buf, int32_t imglen, int32_t *map_start, int32_t *max_size)
{
    const char *selected = 0;
    int32_t addr = get_map_anchor_offset(kallsym, image_buf, imglen, &selected);
    if (!addr) {
        tools_loge_exit("no usable map anchor symbol\n");
    }
    tools_logi("select map anchor: %s, offset: 0x%08x\n", selected, addr);

    // The hole must hold the whole map section (map_data + map code,
    // currently ~0xf10 with the scratch machinery) so the map_prepare copy
    // never spills over the NOP-synced area into untouched kernel code.
    // start_prepare backs up and restore_map restores exactly map_max_size
    // bytes, so every NOPed byte comes back.
#ifdef MAP_HOLE_OVERRIDE
    int32_t hole_size = MAP_HOLE_OVERRIDE;
#else
    int32_t hole_size = MAP_MAX_SIZE;
#endif
    *map_start = align_floor(addr, 16);
    *max_size = hole_size;

    if (hole_size <= 0 || *map_start > imglen - hole_size || (addr & 3)) {
        tools_loge_exit("map hole exceeds kernel image\n");
    }
    /* A map hole may end inside a function. Complete the same symbol's
     * rewrite, not a guessed PAC/AUT pair: noreturn functions and multiple
     * epilogues invalidate a global instruction-count parity check.
     * A symbol starting exactly at hole_end belongs to the next function
     * and must remain untouched. Do not enlarge the backed-up map hole. */
    struct map_pac_boundary range = { *map_start + hole_size, imglen };
    on_each_symbol(kallsym, image_buf, &range, map_pac_boundary_cb);
    if (range.symbol_end == imglen || (range.symbol_end & 3)) {
        tools_loge_exit("no bounded text symbol end for map PAC rewrite\n");
    }

    uint32_t count = 0;
    for (int32_t offset = addr; offset + (int32_t)sizeof(uint32_t) <= range.symbol_end; offset += sizeof(uint32_t)) {
        uint32_t insn;
        memcpy(&insn, image_buf + offset, sizeof(insn));
        insn = u32le(insn);
        if ((insn & KP_PAC_MASK) == KP_PAC_PATTERN) {
            count++;
            /* PACIASP/PACIBSP also act as BTI landing pads. Keep a landing
             * pad after disabling signing; authentication becomes NOP. */
            insn = u32le(kp_pac_rewrite_insn(insn));
            memcpy(image_buf + offset, &insn, sizeof(insn));
        }
    }
    tools_logi("rewrote %u PAC hints through text symbol boundary: 0x%08x\n", count, range.symbol_end);
    return range.symbol_end;
}

int fillin_map_symbol(kallsym_t *kallsym, char *img_buf, map_symbol_t *symbol, int32_t target_is_be)
{
    memset(symbol, 0, sizeof(*symbol));

    // 6.18 made memblock_reserve() a static inline wrapper around
    // __memblock_reserve(base, size, nid, flags). Prefer the legacy symbol
    // when it exists and record which ABI map.c must call.
    int32_t legacy_reserve = find_exact_symbol_offset(kallsym, img_buf, "memblock_reserve");
    int32_t modern_reserve = 0;
    if (legacy_reserve < 0) modern_reserve = find_exact_symbol_offset(kallsym, img_buf, "__memblock_reserve");
    int reserve_kind = kp_select_memblock_reserve(legacy_reserve >= 0, modern_reserve >= 0);
    if (reserve_kind < 0) tools_loge_exit("no symbol memblock_reserve or __memblock_reserve\n");
    symbol->memblock_reserve_relo = (reserve_kind == (int)KP_MEMBLOCK_RESERVE_LEGACY) ? legacy_reserve : modern_reserve;
    symbol->memblock_reserve_kind = (uint64_t)reserve_kind;
    if (reserve_kind == (int)KP_MEMBLOCK_RESERVE_FOUR_ARG) {
        tools_logi("use __memblock_reserve (four-arg kind=%d)\n", reserve_kind);
    } else {
        tools_logi("use memblock_reserve (legacy kind=%d)\n", reserve_kind);
    }

    /* map.c releases a physical address. New kernels reserve memblock_free
     * for virtual pointers and expose the physical ABI under this name. */
    int32_t phys_free = find_exact_symbol_offset(kallsym, img_buf, "memblock_phys_free");
    int32_t legacy_free = 0;
    if (phys_free < 0) legacy_free = find_exact_symbol_offset(kallsym, img_buf, "memblock_free");
    int free_kind = kp_select_memblock_free(phys_free >= 0, legacy_free >= 0);
    if (free_kind < 0) tools_loge_exit("no symbol memblock_phys_free or memblock_free\n");
    symbol->memblock_free_relo = (free_kind == (int)KP_MEMBLOCK_FREE_PHYS) ? phys_free : legacy_free;
    symbol->memblock_free_kind = (uint64_t)free_kind;
    tools_logi("use %s (kind=%d)\n", free_kind == (int)KP_MEMBLOCK_FREE_PHYS ? "memblock_phys_free" : "memblock_free",
               free_kind);

    symbol->memblock_mark_nomap_relo = get_symbol_offset_zero(kallsym, img_buf, "memblock_mark_nomap");

    /*
     * map.c calls the physical allocator with the 3-argument ABI
     * memblock_phys_alloc_try_nid(size, align, nid). It must be resolved
     * exactly; memblock_alloc_try_nid uses the 5-argument virtual ABI and
     * must never be substituted here (that would corrupt the call ABI).
     */
    /* map_symbol fields are unsigned; keep the -1 sentinel in signed locals. */
    int32_t phys_alloc = find_exact_symbol_offset(kallsym, img_buf, "memblock_phys_alloc_try_nid");
    if (phys_alloc <= 0) tools_loge_exit("no symbol memblock_phys_alloc_try_nid\n");
    symbol->memblock_phys_alloc_relo = (uint64_t)phys_alloc;
    tools_logi("use memblock_phys_alloc_try_nid (three-arg physical ABI)\n");

    /*
     * map.c only invokes memblock_virt_alloc_relo with the 5-argument ABI
     * (size, align, min_addr, max_addr, nid): memblock_virt_alloc_try_nid on
     * older kernels. When that symbol is absent (6.18),
     * memblock_alloc_try_nid is the equivalent 5-argument virtual probe.
     */
    int32_t virt_alloc = find_exact_symbol_offset(kallsym, img_buf, "memblock_virt_alloc_try_nid");
    if (virt_alloc > 0) {
        tools_logi("use memblock_virt_alloc_try_nid (five-arg virtual ABI)\n");
    } else {
        virt_alloc = find_exact_symbol_offset(kallsym, img_buf, "memblock_alloc_try_nid");
        if (virt_alloc > 0)
            tools_logi("memblock_virt_alloc_try_nid absent; use memblock_alloc_try_nid (five-arg virtual probe)\n");
    }
    if (virt_alloc <= 0) tools_loge_exit("no symbol memblock_virt_alloc_try_nid or memblock_alloc_try_nid\n");
    symbol->memblock_virt_alloc_relo = (uint64_t)virt_alloc;

    if ((is_be() ^ target_is_be)) {
        for (int64_t *pos = (int64_t *)symbol; pos < (int64_t *)((char *)symbol + sizeof(*symbol)); pos++) {
            *pos = i64swp(*pos);
        }
    }
    return 0;
}

static int get_cand_arr_symbol_offset_zero(kallsym_t *kallsym, char *img_buf, char **cand_arr, int cand_num)
{
    int offset = 0;
    for (int i = 0; i < cand_num; i++) {
        offset = get_symbol_offset_zero(kallsym, img_buf, cand_arr[i]);
        if (offset) break;
    }
    return offset;
}

int fillin_patch_config(kallsym_t *kallsym, char *img_buf, int imglen, patch_config_t *symbol, int32_t target_is_be)
{
    symbol->panic = get_symbol_offset_zero(kallsym, img_buf, "panic");
    // panic exists on every kernel; without it the KP core cannot attach its
    // bootlog dump and a patched image that misses it is almost always broken
    if (!symbol->panic) tools_loge_exit("no symbol panic (KP core cannot hook panic, patch aborted)\n");

    symbol->rest_init = try_get_symbol_offset_zero(kallsym, img_buf, "rest_init");
    if (!symbol->rest_init) symbol->cgroup_init = try_get_symbol_offset_zero(kallsym, img_buf, "cgroup_init");
    if (!symbol->rest_init && !symbol->cgroup_init) tools_loge_exit("no symbol rest_init\n");

    symbol->kernel_init = try_get_symbol_offset_zero(kallsym, img_buf, "kernel_init");
    if (!symbol->kernel_init) tools_logw("no symbol kernel_init (KPM event timing degraded)\n");

    symbol->report_cfi_failure = get_symbol_offset_zero(kallsym, img_buf, "report_cfi_failure");
    // 6.18 GKI only keeps report_cfi_failure; probe the legacy slowpath
    // aliases without spamming "no symbol" when the preferred handler exists.
    symbol->__cfi_slowpath_diag = get_exact_symbol_offset_zero(kallsym, img_buf, "__cfi_slowpath_diag");
    symbol->__cfi_slowpath = get_exact_symbol_offset_zero(kallsym, img_buf, "__cfi_slowpath");
    if (!symbol->report_cfi_failure && !symbol->__cfi_slowpath_diag && !symbol->__cfi_slowpath) {
        tools_logw("no CFI failure handler symbol (report_cfi_failure / __cfi_slowpath_diag / __cfi_slowpath)\n");
        tools_logw("if the kernel has CONFIG_CFI_CLANG (Android 13+ GKI common), every kCFI mismatch on KP memory will panic -> random reboots; the KP core will retry resolution via kallsyms at boot\n");
    }

    symbol->copy_process = try_get_symbol_offset_zero(kallsym, img_buf, "copy_process");
    if (!symbol->copy_process) symbol->cgroup_post_fork = get_symbol_offset_zero(kallsym, img_buf, "cgroup_post_fork");
    if (!symbol->copy_process && !symbol->cgroup_post_fork) tools_loge_exit("no symbol copy_process\n");

    //  gcc -fipa-sra eg: avc_denied.isra.5
    symbol->avc_denied = try_get_symbol_offset_zero(kallsym, img_buf, "avc_denied");
    if (!symbol->avc_denied) tools_loge_exit("no symbol avc_denied");

    symbol->slow_avc_audit = try_get_symbol_offset_zero(kallsym, img_buf, "slow_avc_audit");

    symbol->input_handle_event = get_symbol_offset_zero(kallsym, img_buf, "input_handle_event");

    if ((is_be() ^ target_is_be)) {
        for (int64_t *pos = (int64_t *)symbol; pos <= (int64_t *)symbol; pos++) {
            *pos = i64swp(*pos);
        }
    }
    return 0;
}
