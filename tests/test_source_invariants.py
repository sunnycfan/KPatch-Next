#!/usr/bin/env python3
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class SourceInvariants(unittest.TestCase):
    def test_kp_compat_helpers(self):
        src = read("kernel/include/kp_compat.h")
        self.assertIn("page_shift + (page_shift - 3u) * (page_level - 1u)", src)
        self.assertNotIn("12u + (page_shift - 3u)", src)
        self.assertIn("KP_SCRATCH_DESC_PAGE", src)
        self.assertIn("0x0068000000000703ULL", src)
        self.assertIn("if (va_bits <= 39u) return 0;", src)
        self.assertIn("KP_MEMBLOCK_RESERVE_FOUR_ARG", src)
        self.assertIn("KP_MEMBLOCK_RESERVE_FLAGS", src)

    def test_map_mem_proc_copy_and_explicit_relocation(self):
        src = read("kernel/base/map.c")
        self.assertIn("static __noinline void copy_map_data(map_data_t *dst)", src)
        self.assertIn("volatile unsigned char *d", src)
        self.assertIn("copy_map_data(data);", src)
        self.assertNotIn("map_symbol_addr", src)
        # kind markers must not be relocated as pointers
        for field in (
            "memblock_reserve_relo",
            "memblock_free_relo",
            "memblock_phys_alloc_relo",
            "memblock_virt_alloc_relo",
            "memblock_mark_nomap_relo",
        ):
            self.assertIn(f"if (data->map_symbol.{field}) data->map_symbol.{field} += kernel_va;", src)
        self.assertNotIn("memblock_reserve_kind) data->map_symbol", src)
        self.assertNotIn("memblock_free_kind) data->map_symbol.memblock_free_kind +=", src)
        self.assertIn("if (data->map_symbol.memblock_virt_alloc_relo) {", src)
        self.assertIn("__builtin_trap();", src)
        self.assertIn("kp_call_memblock_reserve(data->map_symbol.memblock_reserve_relo", src)
        self.assertIn("data->map_symbol.memblock_reserve_kind", src)
        self.assertIn("kp_call_memblock_free(data->map_symbol.memblock_free_relo", src)
        self.assertIn("data->map_symbol.memblock_free_kind", src)

    def test_map_39bit_early_paging(self):
        src = read("kernel/base/map.c")
        self.assertIn("int nslots = (int)page_level;", src)
        self.assertNotIn("page_level + 1", src)
        self.assertIn("kp_map_page_level", src)
        self.assertIn("kp_map_top_shift", src)
        self.assertIn("kp_map_top_half", src)
        self.assertIn("KP_SCRATCH_DESC_PAGE", src)
        self.assertIn("KP_SCRATCH_DESC_TABLE", src)
        self.assertIn("static uint64_t install_kp_linear", src)
        self.assertIn("ram_base = data->kernel_pa & ~((1ull << 30) - 1)", src)
        self.assertIn("static void scratch_teardown", src)
        self.assertIn("static void scan_level", src)
        self.assertIn("for (uint64_t i = half; i < n_top; i++)", src)
        # new_era must be driven by the raw kernel_version bytes, not va_bits
        self.assertIn("int new_era = kp_map_new_era(data->kernel_version);", src)
        self.assertNotIn("new_era = data->va1_bits", src)

    def test_start_restore_map_and_tail_return(self):
        src = read("kernel/base/start.c")
        self.assertIn("static int map_restored = 0;", src)
        self.assertIn("if (map_restored) return;", src)
        self.assertIn("for (uint64_t i = align_floor(start, page_size); i < end; i += page_size)", src)
        self.assertIn("kp_restore_copy_start(i, start)", src)
        self.assertIn("kp_restore_copy_end(i + page_size, end)", src)
        self.assertIn("if (kver >= VERSION(5, 4, 0)) {", src)
        self.assertIn("add sp, x10, #0x290", src)
        self.assertIn("frame 0x2a0 with x29 = sp + 0x10", src)
        self.assertIn("__builtin_unreachable();", src)
        # Old kernels must still take a normal return after the version gate.
        i_if = src.index("if (kver >= VERSION(5, 4, 0)) {")
        i_ret = src.index("return rc;", i_if)
        self.assertLess(src.index("__builtin_unreachable();", i_if), i_ret)
        self.assertNotIn("(void)rc;", src)

    def test_setup_assembly_timing_and_bti(self):
        src = read("kernel/base/setup1.S")
        self.assertIn("ldr w11, [x10, #setup_kernel_version_offset]", src)
        self.assertIn("str w11, [x9, #map_kernel_version_offset]", src)
        self.assertIn("ldr x3, [x10, #setup_map_max_size_offset]", src)
        # backup_len = max(.setup.map size, setup_preset.map_max_size)
        self.assertIn("cmp x2, x3\n    b.hs 91f\n    mov x2, x3\n91:", src)
        self.assertIn("mov w12, #0x245F", src)
        self.assertIn("movk w12, #0xD503, lsl#16", src)
        self.assertIn("mov x3, #start_patch_config_offset", src)
        preset = read("kernel/include/preset.h")
        self.assertIn("#define MAP_MAX_SIZE 0x1000", preset)
        self.assertIn("#define MAP_SYMBOL_NUM (7)", preset)
        self.assertIn("uint64_t memblock_reserve_kind;", preset)
        self.assertIn("uint64_t memblock_free_kind;", preset)
        lds = read("kernel/kpimg.lds")
        self.assertIn('ASSERT(SIZEOF(.setup.map) < 0x1000, "Size too large of .setup.map!")', lds)

    def test_avc_6_18_abi(self):
        avc = read("kernel/patch/include/avc_compat.h")
        acc = read("kernel/patch/common/accctl.c")
        self.assertIn("kp_avc_denied_avd", avc)
        self.assertIn("base_perm", avc)
        self.assertIn("#include <avc_compat.h>", acc)
        self.assertIn("kp_avc_denied_avd(_state, _flags, _avd)", acc)

    def test_kcfi_runtime_fallback(self):
        src = read("kernel/patch/common/secpass.c")
        self.assertIn('kallsyms_lookup_name("report_cfi_failure")', src)
        self.assertIn('kallsyms_lookup_name("__cfi_slowpath_diag")', src)
        self.assertIn('kallsyms_lookup_name("cfi_handler")', src)
        self.assertIn("int cfi_bypass = 0;", src)
        self.assertIn("cfi_bypass = 1;", src)

    def test_slab_noprof_and_misc(self):
        slab = read("kernel/linux/include/linux/slab.h")
        misc = read("kernel/patch/ksyms/misc.c")
        self.assertIn("kfunc_def(__kmalloc_noprof)", slab)
        self.assertIn("kfunc_call(__kmalloc_noprof, size, flags);", slab)
        self.assertIn("if (kfunc(kfree))", slab)
        self.assertIn("kfunc_def(__kmalloc_noprof)(size_t size, gfp_t flags) = 0;", misc)
        self.assertIn("kfunc_match(__kmalloc_noprof, name, addr);", misc)

    def test_task_cred_6_18(self):
        src = read("kernel/patch/ksyms/task_cred.c")
        self.assertIn("static int live_cred_scan_len(const struct cred *cred)", src)
        self.assertIn("static bool mte_tag_access_enabled(void)", src)
        self.assertIn("static uint8_t mte_alloc_tag(uintptr_t addr)", src)
        self.assertIn("scan_len = live_cred_scan_len(new_cred);", src)
        self.assertIn("stack size inferred from init_thread_union", src)
        self.assertIn("if (!thread_size) {\n        thread_size = 0x4000;", src)
        self.assertIn("i + (int)sizeof(kernel_cap_t) <= CRED_MAX_SIZE", src)
        self.assertIn("i + sizeof(uintptr_t) <= (uintptr_t)init_task + TASK_STRUCT_MAX_SIZE", src)

    def test_tools_symbol_selection_and_pac(self):
        src = read("tools/symbol.c")
        # old memblock_reserve first, then __memblock_reserve
        i_old = src.index('find_exact_symbol_offset(kallsym, img_buf, "memblock_reserve")')
        i_new = src.index('find_exact_symbol_offset(kallsym, img_buf, "__memblock_reserve")')
        self.assertLess(i_old, i_new)
        self.assertIn("kp_select_memblock_reserve(legacy_reserve >= 0, modern_reserve >= 0)", src)
        self.assertIn("symbol->memblock_reserve_kind = (uint64_t)reserve_kind;", src)
        # memblock_phys_free preferred over legacy memblock_free
        i_phys = src.index('find_exact_symbol_offset(kallsym, img_buf, "memblock_phys_free")')
        i_free = src.index('find_exact_symbol_offset(kallsym, img_buf, "memblock_free")')
        self.assertLess(i_phys, i_free)
        self.assertIn("kp_select_memblock_free(phys_free >= 0, legacy_free >= 0)", src)
        self.assertIn("symbol->memblock_free_kind = (uint64_t)free_kind;", src)
        # panic fail hard + CFI warning
        self.assertIn('if (!symbol->panic) tools_loge_exit("no symbol panic', src)
        self.assertIn("no CFI failure handler symbol", src)
        # symbol-boundary PAC rewrite, no parity lookahead
        self.assertIn("kp_pac_boundary_update", src)
        self.assertIn("kp_pac_rewrite_insn", src)
        self.assertNotIn("count % 2", src)
        self.assertNotIn("second_pos", src)
        self.assertIn("int32_t select_map_area(kallsym_t *kallsym, char *image_buf, int32_t imglen", src)
        self.assertIn("return range.symbol_end;", src)
        # BE swap covers the whole map_symbol, including kinds
        self.assertIn("pos < (int64_t *)((char *)symbol + sizeof(*symbol))", src)

    def test_task_ext_slot_table(self):
        cur = read("kernel/linux/arch/arm64/include/asm/current.h")
        self.assertIn("struct task_ext *kf_get_task_ext(const struct task_struct *task);", cur)
        self.assertIn("struct task_ext *kf_task_ext_ensure(struct task_struct *task);", cur)
        self.assertIn("return kf_get_task_ext(task);", cur)
        self.assertNotIn("return (struct task_ext *)(end_of_stack(task) + 1);", cur)

        src = read("kernel/patch/common/taskob.c")
        self.assertIn("#define TASK_EXT_SLOT_NUM 1024", src)
        self.assertIn("static struct task_ext_slot task_ext_slots[TASK_EXT_SLOT_NUM];", src)
        self.assertIn("static struct task_ext task_ext_invalid;", src)
        self.assertIn("static spinlock_t task_ext_lock;", src)
        self.assertIn("static atomic_t task_ext_active_count = ATOMIC_INIT(0);", src)
        self.assertIn("struct task_ext *kf_get_task_ext(const struct task_struct *task)", src)
        self.assertIn("struct task_ext *kf_task_ext_ensure(struct task_struct *task)", src)
        self.assertIn("for (int i = 0; i < TASK_EXT_SLOT_NUM; i++)", src)
        self.assertIn("if (task_ext_slots[i].task == task) return &task_ext_slots[i].ext;", src)
        self.assertIn("lib_memset(ext, 0, sizeof(*ext));", src)
        self.assertIn("spin_lock_irqsave(&task_ext_lock)", src)
        self.assertIn("spin_unlock_irqrestore(&task_ext_lock, flags)", src)
        self.assertIn("atomic_inc(&task_ext_active_count);", src)
        self.assertIn("atomic_dec(&task_ext_active_count);", src)
        self.assertIn("static void before_do_exit(hook_fargs1_t *args, void *udata)", src)
        self.assertIn("task_ext_free(current);", src)
        self.assertIn('kallsyms_lookup_name("do_exit")', src)
        self.assertIn("hook_wrap1((void *)do_exit_addr, before_do_exit, 0, 0)", src)
        self.assertIn("spin_lock_init(&task_ext_lock);", src)
        # No debug log file side effect, and no stack-tail write path.
        self.assertNotIn("kp_dbg.log", src)
        self.assertNotIn("kp_debug_write", src)
        self.assertNotIn("end_of_stack(task)", src)

        acc = read("kernel/patch/common/accctl.c")
        self.assertIn("struct task_ext *ext = kf_task_ext_ensure(task);", acc)
        self.assertEqual(acc.count("kf_task_ext_ensure"), 2)
        self.assertNotIn("get_task_ext(", acc)
        acch = read("kernel/patch/include/accctl.h")
        self.assertIn("struct task_ext *ext = kf_task_ext_ensure(task);", acch)
        self.assertIn("if (!ext || !task_ext_valid(ext)) return;", acch)
        self.assertNotIn("get_task_ext(task)", acch)

    def test_tools_memblock_alloc_abi(self):
        src = read("tools/symbol.c")
        # physical allocator must be the exact 3-arg symbol, never the 5-arg one
        i_phys = src.index(
            'int32_t phys_alloc = find_exact_symbol_offset(kallsym, img_buf, "memblock_phys_alloc_try_nid");'
        )
        i_phys_exit = src.index('tools_loge_exit("no symbol memblock_phys_alloc_try_nid\\n");', i_phys)
        i_virt = src.index(
            'int32_t virt_alloc = find_exact_symbol_offset(kallsym, img_buf, "memblock_virt_alloc_try_nid");'
        )
        self.assertLess(i_phys_exit, i_virt)
        # memblock_alloc_try_nid may only appear as the 5-arg virt fallback
        i_fallback = src.index(
            'virt_alloc = find_exact_symbol_offset(kallsym, img_buf, "memblock_alloc_try_nid");',
            i_virt,
        )
        self.assertGreater(i_fallback, i_virt)
        self.assertNotIn("symbol->memblock_phys_alloc_relo = memblock_alloc_try_nid", src)
        self.assertNotIn("if (!symbol->memblock_phys_alloc_relo) symbol->memblock_phys_alloc_relo", src)
        self.assertNotIn("symbol->memblock_phys_alloc_relo = find_exact_symbol_offset", src)
        self.assertNotIn("symbol->memblock_virt_alloc_relo = find_exact_symbol_offset", src)
        self.assertIn("five-arg virtual ABI", src)
        self.assertIn('tools_loge_exit("no symbol memblock_virt_alloc_try_nid or memblock_alloc_try_nid\\n");', src)
        self.assertIn("symbol->memblock_phys_alloc_relo = (uint64_t)phys_alloc;", src)
        self.assertIn("symbol->memblock_virt_alloc_relo = (uint64_t)virt_alloc;", src)

        map_src = read("kernel/base/map.c")
        # map.c keeps the 3-argument physical allocator calls
        self.assertIn(
            "((memblock_phys_alloc_try_nid_f)data->map_symbol.memblock_phys_alloc_relo)(all_size, page_size, 0);",
            map_src,
        )
        self.assertIn(
            "page_size, page_size, 0);",
            map_src,
        )
        self.assertNotIn("memblock_alloc_try_nid_f", map_src)

    def test_tools_patch_sync_growth_restore(self):
        src = read("tools/patch.c")
        self.assertIn("static void restore_header_image_size", src)
        self.assertIn("restore_header_image_size((char *)kimg, kimg_len, old_preset)", src)
        self.assertIn("restore_header_image_size(kernel_file.kimg, kernel_file.kimg_len, preset)", src)
        self.assertIn("int image_size = align_ceil(start_offset + kpimg_len + extra_size, SZ_4K);", src)
        self.assertIn("kernel_resize(kinfo, out_kernel_file.kimg, image_size);", src)
        self.assertIn("select_map_area(&kallsym, kallsym_kimg, pimg.ori_kimg_len, &map_start, &map_max_size)", src)
        self.assertIn("int sync_size = pac_end > sync_start ? pac_end - sync_start : 0;", src)
        self.assertNotIn("tcp_init_sock_offset = get_symbol_offset_exit", src)
        self.assertNotIn("map_max_size * 2", src)

    def test_preset_headers_in_sync(self):
        kernel_preset = read("kernel/include/preset.h")
        tools_preset = read("tools/preset.h")
        # make hdr copies kernel/include/preset.h to tools/preset.h
        self.assertEqual(kernel_preset, tools_preset)


if __name__ == "__main__":
    unittest.main(verbosity=2)
