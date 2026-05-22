#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#include <dwarf.h>
#include <elfutils/libdwelf.h>
#include <elfutils/libdwfl.h>
#include <fuse3/fuse.h>
#include <gelf.h>
#include <libelf.h>
#include <uthash.h>

#define MAX_SYMS_DEFAULT 65536
#define MAX_DBGDIRS      16
#define TYPE_MAX         4096
#define SYM_NAME_MAX     256
#define MEM_STR0_LIMIT   4096

typedef enum objsymfs_num_kind_e objsymfs_num_kind;
typedef enum objsymfs_path_kind_e objsymfs_path_kind;
typedef struct objsymfs_sym_s objsymfs_sym;
typedef struct objsymfs_find_ctx_s objsymfs_find_ctx;
typedef struct objsymfs_opts_s objsymfs_opts;

enum objsymfs_num_kind_e {
    OBJSYMFS_NUM_NONE = 0,
    OBJSYMFS_NUM_SINT,
    OBJSYMFS_NUM_UINT,
    OBJSYMFS_NUM_FLOAT,
};

enum objsymfs_path_kind_e {
    OBJSYMFS_PATH_BAD = -1,
    OBJSYMFS_PATH_ROOT = 0,
    OBJSYMFS_PATH_SYMDIR,
    OBJSYMFS_PATH_MEM,
    OBJSYMFS_PATH_MEM_NUM,
    OBJSYMFS_PATH_MEM_STR0,
    OBJSYMFS_PATH_ADDR,
    OBJSYMFS_PATH_SIZE,
    OBJSYMFS_PATH_TYPE,
    OBJSYMFS_PATH_MODULE,
};

struct objsymfs_sym_s {
    char name[SYM_NAME_MAX];
    uint64_t addr;
    size_t size;
    char type_str[TYPE_MAX];
    int type_resolved;
    char lib[PATH_MAX];
    int from_main_exe;
    objsymfs_num_kind num_kind;
    int is_str_ptr;
    UT_hash_handle hh;
};

struct objsymfs_find_ctx_s {
    char *sym_name;
    char *buf;
    int bufsz;
    int found;
    objsymfs_num_kind num_kind;
    int is_str_ptr;
};

struct objsymfs_opts_s {
    int include_funcs;
    int max_syms;
    regex_t sym_re;
    regex_t lib_inc_re;
    regex_t lib_exc_re;
};

// clang-format off
static void                objsymfs_inner_type(Dwarf_Die *die, char *buf, int bufsz, int depth);
static Dwarf_Die          *objsymfs_resolve_alias(Dwarf_Die *die, Dwarf_Die *scratch);
static void                objsymfs_fmt_type(Dwarf_Die *die, char *buf, int bufsz, int depth);
static int                 objsymfs_fmt_struct_fields(Dwarf_Die *die, char *buf, int bufsz, int depth);
static objsymfs_num_kind   objsymfs_base_num_kind(Dwarf_Die *die);
static int                 objsymfs_is_charptr(Dwarf_Die *die);
static int                 objsymfs_search_cu(Dwarf_Die *cu, objsymfs_find_ctx *ctx);
static int                 objsymfs_type_mod_cb(Dwfl_Module *mod, void **data, const char *name, Dwarf_Addr start, void *arg);
static void                objsymfs_resolve_type(objsymfs_sym *s);
static int                 objsymfs_find_in_dbgdirs(Dwfl_Module *mod, char **debuginfo_file_name);
static int                 objsymfs_find_debuginfo(Dwfl_Module *mod, void **userdata, const char *modname, Dwarf_Addr base, const char *file_name, const char *debuglink_file, GElf_Word debuglink_crc, char **debuginfo_file_name);
static int                 objsymfs_sym_exists(char *name);
static void                objsymfs_push_sym(char *name, uint64_t addr, size_t size, char *lib);
static void                objsymfs_scan_elf(char *path, uint64_t base);
static void                objsymfs_load_symbols(pid_t pid);
static objsymfs_path_kind  objsymfs_parse_path(const char *path, char *name);
static objsymfs_sym       *objsymfs_find_sym(char *name);
static int                 objsymfs_raw_to_sint(uint8_t *raw, size_t sz, int64_t *out);
static int                 objsymfs_sint_to_raw(int64_t v, uint8_t *raw, size_t sz);
static int                 objsymfs_raw_to_uint(uint8_t *raw, size_t sz, uint64_t *out);
static int                 objsymfs_uint_to_raw(uint64_t v, uint8_t *raw, size_t sz);
static int                 objsymfs_read_text(char *src, int len, char *buf, size_t sz, off_t ofs);
static int                 objsymfs_read_mem_num(objsymfs_sym *s, char *buf, size_t sz, off_t ofs);
static int                 objsymfs_write_mem_num(objsymfs_sym *s, const char *buf, size_t sz);
static int                 objsymfs_vm_xfer(objsymfs_sym *s, void *buf, size_t sz, off_t ofs, int write);
static int                 objsymfs_read_mem_str0(objsymfs_sym *s, char *buf, size_t sz, off_t ofs);
static int                 objsymfs_getattr(const char *path, struct stat *st, struct fuse_file_info *fi);
static int                 objsymfs_readlink(const char *path, char *buf, long unsigned int sz);
static int                 objsymfs_readdir(const char *path, void *buf, fuse_fill_dir_t filler, off_t offset, struct fuse_file_info *fi, enum fuse_readdir_flags flags);
static int                 objsymfs_open(const char *path, struct fuse_file_info *fi);
static int                 objsymfs_create(const char *path, mode_t mode, struct fuse_file_info *fi);
static int                 objsymfs_read(const char *path, char *buf, size_t sz, off_t ofs, struct fuse_file_info *fi);
static int                 objsymfs_write(const char *path, const char *buf, size_t sz, off_t ofs, struct fuse_file_info *fi);
static void                objsymfs_usage(char *prog);
static int                 objsymfs_compile_regex(regex_t *re, const char *pat, char *flag);
static int                 objsymfs_check_dwarf_cb(Dwfl_Module *mod, void **data, const char *name, Dwarf_Addr start, void *arg);
static void                objsymfs_load_debug_info(void);
static int                 objsymfs_parse_argv(int argc, char **argv, struct fuse_args *fa);
// clang-format on

static struct fuse_operations objsymfs_ops = {
    .getattr = objsymfs_getattr,
    .readlink = objsymfs_readlink,
    .readdir = objsymfs_readdir,
    .open = objsymfs_open,
    .create = objsymfs_create,
    .read = objsymfs_read,
    .write = objsymfs_write,
};

static pid_t g_pid;
static char g_exe_path[PATH_MAX];
static objsymfs_sym *g_syms;
static objsymfs_sym *g_syms_map = NULL;
static int g_nsyms;
static objsymfs_opts g_opts;
static Dwfl *g_dwfl;
static char g_dbgdirs[MAX_DBGDIRS][PATH_MAX];
static int g_ndbgdirs;

static const char *g_default_sym_filter = ".+";
static const char *g_default_lib_inc = ".+";
static const char *g_default_lib_exc =
    "/(libc|ld-linux-[^\\.]+)\\.so(\\.[0-9]+)?$";

int main(int argc, char **argv) {
    struct fuse_args fa = FUSE_ARGS_INIT(0, NULL);

    if (objsymfs_parse_argv(argc, argv, &fa) < 0) return 1;

    elf_version(EV_CURRENT);

    g_syms = calloc((size_t)g_opts.max_syms, sizeof(*g_syms));
    if (!g_syms) {
        perror("calloc");
        return 1;
    }

    objsymfs_load_debug_info();
    objsymfs_load_symbols(g_pid);
    fprintf(stderr, "[objsymfs] %d symbols loaded\n", g_nsyms);

    int ret = fuse_main(fa.argc, fa.argv, &objsymfs_ops, NULL);

    fuse_opt_free_args(&fa);
    regfree(&g_opts.sym_re);
    regfree(&g_opts.lib_inc_re);
    regfree(&g_opts.lib_exc_re);
    if (g_dwfl) dwfl_end(g_dwfl);
    HASH_CLEAR(hh, g_syms_map);
    free(g_syms);
    return ret;
}

static void objsymfs_inner_type(Dwarf_Die *die, char *buf, int bufsz,
    int depth) {
    strcpy(buf, "void");
    Dwarf_Attribute at;
    Dwarf_Die td;
    if (dwarf_attr(die, DW_AT_type, &at) && dwarf_formref_die(&at, &td))
        objsymfs_fmt_type(&td, buf, bufsz, depth);
}

static Dwarf_Die *objsymfs_resolve_alias(Dwarf_Die *die, Dwarf_Die *scratch) {
    *scratch = *die;
    for (int i = 0; i < 16; i++) {
        int tag = dwarf_tag(scratch);
        if (tag != DW_TAG_typedef && tag != DW_TAG_const_type &&
            tag != DW_TAG_volatile_type && tag != DW_TAG_restrict_type)
            return scratch;
        Dwarf_Attribute at;
        Dwarf_Die next;
        if (!dwarf_attr(scratch, DW_AT_type, &at) ||
            !dwarf_formref_die(&at, &next))
            return scratch;
        *scratch = next;
    }
    return scratch;
}

static void objsymfs_fmt_type(Dwarf_Die *die, char *buf, int bufsz,
    int depth) {
    if (depth > 8 || bufsz <= 1) {
        if (bufsz > 0) buf[0] = '\0';
        return;
    }
    int tag = dwarf_tag(die);
    const char *nm = dwarf_diename(die);
    Dwarf_Attribute at;
    char inner[256];

    switch (tag) {
        case DW_TAG_base_type:
            snprintf(buf, bufsz, "%s", nm ? nm : "?");
            break;
        case DW_TAG_pointer_type:
            objsymfs_inner_type(die, inner, sizeof(inner), depth + 1);
            snprintf(buf, bufsz, "%s *", inner);
            break;
        case DW_TAG_const_type:
            objsymfs_inner_type(die, inner, sizeof(inner), depth + 1);
            snprintf(buf, bufsz, "const %s", inner);
            break;
        case DW_TAG_volatile_type:
            objsymfs_inner_type(die, inner, sizeof(inner), depth + 1);
            snprintf(buf, bufsz, "volatile %s", inner);
            break;
        case DW_TAG_restrict_type:
            objsymfs_inner_type(die, inner, sizeof(inner), depth + 1);
            snprintf(buf, bufsz, "__restrict %s", inner);
            break;
        case DW_TAG_typedef:
            snprintf(buf, bufsz, "%s", nm ? nm : "typedef");
            break;
        case DW_TAG_structure_type:
            if (nm) {
                snprintf(buf, bufsz, "struct %s", nm);
                break;
            }
            int pos = snprintf(buf, bufsz, "struct{");
            Dwarf_Die member;
            if (dwarf_child(die, &member) == 0) {
                do {
                    if (dwarf_tag(&member) != DW_TAG_member) continue;
                    const char *fn = dwarf_diename(&member);
                    char ft[128] = "?";
                    Dwarf_Attribute ma;
                    Dwarf_Die mt;
                    if (dwarf_attr(&member, DW_AT_type, &ma) &&
                        dwarf_formref_die(&ma, &mt))
                        objsymfs_fmt_type(&mt, ft, sizeof(ft), depth + 1);
                    pos += snprintf(buf + pos, bufsz - pos, "%s %s;", ft,
                        fn ? fn : "?");
                    if (pos >= bufsz - 2) break;
                } while (dwarf_siblingof(&member, &member) == 0);
            }
            if (pos < bufsz - 1) {
                buf[pos] = '}';
                buf[pos + 1] = '\0';
            }
            break;
        case DW_TAG_union_type:
            snprintf(buf, bufsz, "union %s", nm ? nm : "?");
            break;
        case DW_TAG_array_type:
            objsymfs_inner_type(die, inner, sizeof(inner), depth + 1);
            char dim[32] = "?";
            Dwarf_Die sub;
            if (dwarf_child(die, &sub) == 0 &&
                dwarf_tag(&sub) == DW_TAG_subrange_type)
            {
                Dwarf_Word ub;
                if (dwarf_attr(&sub, DW_AT_upper_bound, &at) &&
                    dwarf_formudata(&at, &ub) == 0)
                    snprintf(dim, sizeof(dim), "%lu", (unsigned long)(ub + 1));
                else if (dwarf_attr(&sub, DW_AT_count, &at) &&
                         dwarf_formudata(&at, &ub) == 0)
                    snprintf(dim, sizeof(dim), "%lu", (unsigned long)ub);
            }
            snprintf(buf, bufsz, "%s[%s]", inner, dim);
            break;
        case DW_TAG_enumeration_type:
            snprintf(buf, bufsz, "enum %s", nm ? nm : "?");
            break;
        case DW_TAG_subroutine_type:
            snprintf(buf, bufsz, "func(...)");
            break;
        default:
            snprintf(buf, bufsz, "%s", nm ? nm : "?");
            break;
    }
}

static int objsymfs_fmt_struct_fields(Dwarf_Die *die, char *buf, int bufsz,
    int depth) {
    Dwarf_Die member;
    if (dwarf_child(die, &member) != 0) return 0;

    int ind = depth * 4;
    if (ind > 32) ind = 32;

    int pos = 0;
    do {
        if (dwarf_tag(&member) != DW_TAG_member) continue;
        const char *fn = dwarf_diename(&member);
        char ft[128] = "?";
        Dwarf_Word byte_off = 0;
        Dwarf_Attribute at;
        if (dwarf_attr(&member, DW_AT_data_member_location, &at))
            dwarf_formudata(&at, &byte_off);
        Dwarf_Die mt;
        if (dwarf_attr(&member, DW_AT_type, &at) &&
            dwarf_formref_die(&at, &mt))
        {
            objsymfs_fmt_type(&mt, ft, sizeof(ft), 0);
            Dwarf_Die resolved;
            Dwarf_Die *base = objsymfs_resolve_alias(&mt, &resolved);
            int base_tag = dwarf_tag(base);
            if ((base_tag == DW_TAG_structure_type ||
                    base_tag == DW_TAG_union_type) &&
                depth < 6)
            {
                pos += snprintf(buf + pos, bufsz - pos,
                    "%*s/* +%-4lu */ %s %s {\n", ind, "",
                    (unsigned long)byte_off, ft, fn ? fn : "?");
                pos += objsymfs_fmt_struct_fields(base, buf + pos, bufsz - pos,
                    depth + 1);
                pos += snprintf(buf + pos, bufsz - pos, "%*s};\n", ind, "");
                continue;
            }
        }
        pos += snprintf(buf + pos, bufsz - pos, "%*s/* +%-4lu */ %s %s;\n",
            ind, "", (unsigned long)byte_off, ft, fn ? fn : "?");
        if (pos >= bufsz - 2) break;
    } while (dwarf_siblingof(&member, &member) == 0);
    return pos;
}

static objsymfs_num_kind objsymfs_base_num_kind(Dwarf_Die *die) {
    Dwarf_Die scratch;
    Dwarf_Die *base = objsymfs_resolve_alias(die, &scratch);
    if (dwarf_tag(base) != DW_TAG_base_type) return OBJSYMFS_NUM_NONE;
    Dwarf_Attribute at;
    Dwarf_Word enc;
    if (!dwarf_attr(base, DW_AT_encoding, &at) ||
        dwarf_formudata(&at, &enc) != 0)
        return OBJSYMFS_NUM_NONE;
    switch ((int)enc) {
        case DW_ATE_signed:
        case DW_ATE_signed_char:
            return OBJSYMFS_NUM_SINT;
        case DW_ATE_unsigned:
        case DW_ATE_unsigned_char:
        case DW_ATE_boolean:
            return OBJSYMFS_NUM_UINT;
        case DW_ATE_float:
            return OBJSYMFS_NUM_FLOAT;
        default:
            return OBJSYMFS_NUM_NONE;
    }
}

static int objsymfs_is_charptr(Dwarf_Die *die) {
    Dwarf_Die scratch;
    Dwarf_Die *p = objsymfs_resolve_alias(die, &scratch);
    if (dwarf_tag(p) != DW_TAG_pointer_type) return 0;
    Dwarf_Attribute at;
    Dwarf_Die target;
    if (!dwarf_attr(p, DW_AT_type, &at) || !dwarf_formref_die(&at, &target))
        return 0;
    Dwarf_Die tscratch;
    Dwarf_Die *base = objsymfs_resolve_alias(&target, &tscratch);
    if (dwarf_tag(base) != DW_TAG_base_type) return 0;
    const char *n = dwarf_diename(base);
    return n && (strcmp(n, "char") == 0 || strcmp(n, "signed char") == 0 ||
                    strcmp(n, "unsigned char") == 0);
}

static int objsymfs_search_cu(Dwarf_Die *cu, objsymfs_find_ctx *ctx) {
    Dwarf_Die child;
    if (dwarf_child(cu, &child) != 0) return 0;
    do {
        int tag = dwarf_tag(&child);
        if (tag != DW_TAG_variable && tag != DW_TAG_subprogram) continue;
        const char *n = dwarf_diename(&child);
        if (!n || strcmp(n, ctx->sym_name) != 0) continue;
        Dwarf_Attribute at;
        Dwarf_Die td;
        if (!dwarf_attr(&child, DW_AT_type, &at) ||
            !dwarf_formref_die(&at, &td))
            continue;

        int pos = 0;
        char type_head[256];
        objsymfs_fmt_type(&td, type_head, sizeof(type_head), 0);
        pos += snprintf(ctx->buf + pos, ctx->bufsz - pos, "%s", type_head);

        Dwarf_Die resolved;
        Dwarf_Die *base = objsymfs_resolve_alias(&td, &resolved);
        int base_tag = dwarf_tag(base);
        if (base_tag == DW_TAG_structure_type || base_tag == DW_TAG_union_type)
        {
            pos += snprintf(ctx->buf + pos, ctx->bufsz - pos, " {\n");
            pos += objsymfs_fmt_struct_fields(base, ctx->buf + pos,
                ctx->bufsz - pos, 1);
            snprintf(ctx->buf + pos, ctx->bufsz - pos, "}");
        }

        ctx->num_kind = objsymfs_base_num_kind(&td);
        ctx->is_str_ptr = objsymfs_is_charptr(&td);
        return 1;
    } while (dwarf_siblingof(&child, &child) == 0);
    return 0;
}

static int objsymfs_type_mod_cb(Dwfl_Module *mod, void **data,
    const char *name, Dwarf_Addr start, void *arg) {
    (void)data;
    (void)name;
    (void)start;
    objsymfs_find_ctx *ctx = arg;
    if (ctx->found) return DWARF_CB_OK;
    Dwarf_Addr bias;
    Dwarf *dw = dwfl_module_getdwarf(mod, &bias);
    if (!dw) return DWARF_CB_OK;
    Dwarf_Off off = 0, nxt;
    size_t hdr;
    while (dwarf_nextcu(dw, off, &nxt, &hdr, NULL, NULL, NULL) == 0) {
        Dwarf_Die cu;
        if (dwarf_offdie(dw, off + hdr, &cu) && objsymfs_search_cu(&cu, ctx)) {
            ctx->found = 1;
            return DWARF_CB_ABORT;
        }
        off = nxt;
    }
    return DWARF_CB_OK;
}

static void objsymfs_resolve_type(objsymfs_sym *s) {
    if (s->type_resolved) return;
    s->type_resolved = 1;
    if (!g_dwfl) {
        strcpy(s->type_str, "no-dwarf");
        return;
    }
    objsymfs_find_ctx ctx = {
        .sym_name = s->name,
        .buf = s->type_str,
        .bufsz = sizeof(s->type_str),
        .found = 0,
        .num_kind = OBJSYMFS_NUM_NONE,
    };
    dwfl_getmodules(g_dwfl, objsymfs_type_mod_cb, &ctx, 0);
    if (!ctx.found) strcpy(s->type_str, "unknown");
    s->num_kind = ctx.num_kind;
    s->is_str_ptr = ctx.is_str_ptr;
}

static int objsymfs_find_in_dbgdirs(Dwfl_Module *mod,
    char **debuginfo_file_name) {
    Dwarf_Addr bias;
    Elf *elf = dwfl_module_getelf(mod, &bias);
    const void *bid = NULL;
    ssize_t bid_len = 0;
    if (elf) bid_len = dwelf_elf_gnu_build_id(elf, &bid);

    const char *modfile = NULL;
    dwfl_module_info(mod, NULL, NULL, NULL, NULL, NULL, &modfile, NULL);

    for (int i = 0; i < g_ndbgdirs; i++) {
        char *dir = g_dbgdirs[i];
        char path[PATH_MAX];

        if (bid_len > 1) {
            const uint8_t *b = bid;
            int pos =
                snprintf(path, sizeof(path), "%s/.build-id/%02x/", dir, b[0]);
            for (ssize_t j = 1; j < bid_len && pos < (int)sizeof(path) - 8;
                j++)
                pos += snprintf(path + pos, sizeof(path) - pos, "%02x", b[j]);
            snprintf(path + pos, sizeof(path) - pos, ".debug");
            int fd = open(path, O_RDONLY);
            if (fd >= 0) {
                *debuginfo_file_name = strdup(path);
                return fd;
            }
        }

        if (modfile && modfile[0] == '/') {
            snprintf(path, sizeof(path), "%s%s", dir, modfile);
            int fd = open(path, O_RDONLY);
            if (fd >= 0) {
                *debuginfo_file_name = strdup(path);
                return fd;
            }
            int rv = snprintf(path, sizeof(path), "%s%s.debug", dir, modfile);
            if (rv < 0 || rv >= (int)sizeof(path)) return -1;
            fd = open(path, O_RDONLY);
            if (fd >= 0) {
                *debuginfo_file_name = strdup(path);
                return fd;
            }
        }
    }
    return -1;
}

static int objsymfs_find_debuginfo(Dwfl_Module *mod, void **userdata,
    const char *modname, Dwarf_Addr base, const char *file_name,
    const char *debuglink_file, GElf_Word debuglink_crc,
    char **debuginfo_file_name) {
    if (g_ndbgdirs > 0) {
        int fd = objsymfs_find_in_dbgdirs(mod, debuginfo_file_name);
        if (fd >= 0) return fd;
    }
    return dwfl_standard_find_debuginfo(mod, userdata, modname, base,
        file_name, debuglink_file, debuglink_crc, debuginfo_file_name);
}

static int objsymfs_sym_exists(char *name) {
    return objsymfs_find_sym(name) != NULL;
}

static void objsymfs_push_sym(char *name, uint64_t addr, size_t size,
    char *lib) {
    char *l = lib ? lib : "";
    if (regexec(&g_opts.lib_inc_re, l, 0, NULL, 0) != 0) return;
    if (regexec(&g_opts.lib_exc_re, l, 0, NULL, 0) == 0) return;
    if (regexec(&g_opts.sym_re, name, 0, NULL, 0) != 0) return;
    if (strchr(name, '.')) return;
    if (!addr || !size || g_nsyms >= g_opts.max_syms) return;
    if (objsymfs_sym_exists(name)) return;
    objsymfs_sym *s = &g_syms[g_nsyms++];
    strncpy(s->name, name, sizeof(s->name) - 1);
    HASH_ADD_STR(g_syms_map, name, s);
    s->addr = addr;
    s->size = size;
    s->type_str[0] = '\0';
    s->type_resolved = 0;
    strncpy(s->lib, lib ? lib : "", sizeof(s->lib) - 1);
    s->from_main_exe = (g_exe_path[0] && strcmp(l, g_exe_path) == 0);
    s->num_kind = OBJSYMFS_NUM_NONE;
}

static void objsymfs_scan_elf(char *path, uint64_t base) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;

    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        close(fd);
        return;
    }

    GElf_Ehdr ehdr;
    gelf_getehdr(elf, &ehdr);
    int pie = (ehdr.e_type == ET_DYN);

    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        gelf_getshdr(scn, &shdr);
        if (shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM) continue;

        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data) continue;

        size_t n = shdr.sh_size / shdr.sh_entsize;
        for (size_t i = 0; i < n; i++) {
            GElf_Sym sym;
            gelf_getsym(data, i, &sym);

            int stype = GELF_ST_TYPE(sym.st_info);
            if (stype == STT_FUNC && !g_opts.include_funcs) continue;
            if (stype != STT_OBJECT && stype != STT_FUNC) continue;
            if (!sym.st_value || !sym.st_size) continue;

            char *nm = elf_strptr(elf, shdr.sh_link, sym.st_name);
            if (!nm || !nm[0]) continue;

            char name[SYM_NAME_MAX];
            strncpy(name, nm, sizeof(name) - 1);
            name[sizeof(name) - 1] = '\0';
            char *at = strchr(name, '@');
            if (at) *at = '\0';

            uint64_t addr = sym.st_value + (pie ? base : 0);
            objsymfs_push_sym(name, addr, (size_t)sym.st_size, path);
        }
    }

    elf_end(elf);
    close(fd);
}

static void objsymfs_load_symbols(pid_t pid) {
    char proc_exe[PATH_MAX];
    snprintf(proc_exe, sizeof(proc_exe), "/proc/%d/exe", pid);
    ssize_t n = readlink(proc_exe, g_exe_path, sizeof(g_exe_path) - 1);
    if (n > 0) g_exe_path[n] = '\0';

    char maps_path[PATH_MAX];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
    FILE *f = fopen(maps_path, "r");
    if (!f) {
        perror("open maps");
        return;
    }

    char line[PATH_MAX + 128], prev[PATH_MAX] = "";
    while (fgets(line, sizeof(line), f)) {
        uint64_t seg_start, seg_end;
        unsigned long off, inode;
        char perms[8], dev[16], path[PATH_MAX] = "";
        if (sscanf(line, "%lx-%lx %4s %lx %15s %lu %4095s", &seg_start,
                &seg_end, perms, &off, dev, &inode, path) < 6)
            continue;
        if (path[0] != '/') continue;
        if (off != 0) continue;
        if (strcmp(path, prev) == 0) continue;
        strncpy(prev, path, sizeof(prev) - 1);
        objsymfs_scan_elf(path, seg_start);
    }
    fclose(f);
}

static objsymfs_path_kind objsymfs_parse_path(const char *path, char *name) {
    name[0] = '\0';
    if (!strcmp(path, "/")) return OBJSYMFS_PATH_ROOT;
    if (path[0] != '/') return OBJSYMFS_PATH_BAD;
    const char *p = path + 1;
    char *slash = strchr(p, '/');
    if (!slash) {
        strncpy(name, p, SYM_NAME_MAX - 1);
        return OBJSYMFS_PATH_SYMDIR;
    }
    size_t nlen = (size_t)(slash - p);
    if (nlen >= SYM_NAME_MAX) return OBJSYMFS_PATH_BAD;
    memcpy(name, p, nlen);
    name[nlen] = '\0';
    char *ent = slash + 1;
    if (strchr(ent, '/')) return OBJSYMFS_PATH_BAD;
    if (!strcmp(ent, "mem")) return OBJSYMFS_PATH_MEM;
    if (!strcmp(ent, "mem_num")) return OBJSYMFS_PATH_MEM_NUM;
    if (!strcmp(ent, "mem_str0")) return OBJSYMFS_PATH_MEM_STR0;
    if (!strcmp(ent, "addr")) return OBJSYMFS_PATH_ADDR;
    if (!strcmp(ent, "size")) return OBJSYMFS_PATH_SIZE;
    if (!strcmp(ent, "type")) return OBJSYMFS_PATH_TYPE;
    if (!strcmp(ent, "module")) return OBJSYMFS_PATH_MODULE;
    return OBJSYMFS_PATH_BAD;
}

static objsymfs_sym *objsymfs_find_sym(char *name) {
    objsymfs_sym *sym = NULL;
    HASH_FIND_STR(g_syms_map, name, sym);
    return sym;
}

static int objsymfs_raw_to_sint(uint8_t *raw, size_t sz, int64_t *out) {
    switch (sz) {
        case 1: {
            int8_t x;
            memcpy(&x, raw, 1);
            *out = x;
            return 0;
        }
        case 2: {
            int16_t x;
            memcpy(&x, raw, 2);
            *out = x;
            return 0;
        }
        case 4: {
            int32_t x;
            memcpy(&x, raw, 4);
            *out = x;
            return 0;
        }
        case 8:
            memcpy(out, raw, 8);
            return 0;
        default:
            return -1;
    }
}

static int objsymfs_sint_to_raw(int64_t v, uint8_t *raw, size_t sz) {
    switch (sz) {
        case 1: {
            int8_t x = (int8_t)v;
            memcpy(raw, &x, 1);
            return 0;
        }
        case 2: {
            int16_t x = (int16_t)v;
            memcpy(raw, &x, 2);
            return 0;
        }
        case 4: {
            int32_t x = (int32_t)v;
            memcpy(raw, &x, 4);
            return 0;
        }
        case 8:
            memcpy(raw, &v, 8);
            return 0;
        default:
            return -1;
    }
}

static int objsymfs_raw_to_uint(uint8_t *raw, size_t sz, uint64_t *out) {
    switch (sz) {
        case 1: {
            uint8_t x;
            memcpy(&x, raw, 1);
            *out = x;
            return 0;
        }
        case 2: {
            uint16_t x;
            memcpy(&x, raw, 2);
            *out = x;
            return 0;
        }
        case 4: {
            uint32_t x;
            memcpy(&x, raw, 4);
            *out = x;
            return 0;
        }
        case 8:
            memcpy(out, raw, 8);
            return 0;
        default:
            return -1;
    }
}

static int objsymfs_uint_to_raw(uint64_t v, uint8_t *raw, size_t sz) {
    switch (sz) {
        case 1: {
            uint8_t x = (uint8_t)v;
            memcpy(raw, &x, 1);
            return 0;
        }
        case 2: {
            uint16_t x = (uint16_t)v;
            memcpy(raw, &x, 2);
            return 0;
        }
        case 4: {
            uint32_t x = (uint32_t)v;
            memcpy(raw, &x, 4);
            return 0;
        }
        case 8:
            memcpy(raw, &v, 8);
            return 0;
        default:
            return -1;
    }
}

static int objsymfs_read_text(char *src, int len, char *buf, size_t sz,
    off_t ofs) {
    if (ofs >= len) return 0;
    size_t avail = (size_t)(len - ofs);
    if (sz > avail) sz = avail;
    memcpy(buf, src + ofs, sz);
    return (int)sz;
}

static int objsymfs_read_mem_num(objsymfs_sym *s, char *buf, size_t sz,
    off_t ofs) {
    uint8_t raw[16] = {0};
    size_t rsz = s->size < sizeof(raw) ? s->size : sizeof(raw);
    struct iovec lv = {raw, rsz};
    struct iovec rv = {(void *)(uintptr_t)s->addr, rsz};
    if (process_vm_readv(g_pid, &lv, 1, &rv, 1, 0) < 0) return -errno;

    char tmp[64];
    int len;
    switch (s->num_kind) {
        case OBJSYMFS_NUM_SINT: {
            int64_t v;
            if (objsymfs_raw_to_sint(raw, rsz, &v) < 0) return -EINVAL;
            len = snprintf(tmp, sizeof(tmp), "%lld\n", (long long)v);
            break;
        }
        case OBJSYMFS_NUM_UINT: {
            uint64_t v;
            if (objsymfs_raw_to_uint(raw, rsz, &v) < 0) return -EINVAL;
            len = snprintf(tmp, sizeof(tmp), "%llu\n", (unsigned long long)v);
            break;
        }
        case OBJSYMFS_NUM_FLOAT:
            if (s->size == sizeof(float)) {
                float v;
                memcpy(&v, raw, sizeof(float));
                len = snprintf(tmp, sizeof(tmp), "%.9g\n", (double)v);
            } else if (s->size == sizeof(double)) {
                double v;
                memcpy(&v, raw, sizeof(double));
                len = snprintf(tmp, sizeof(tmp), "%.17g\n", v);
            } else {
                long double v = 0.0L;
                size_t ldsz =
                    sizeof(long double) < rsz ? sizeof(long double) : rsz;
                memcpy(&v, raw, ldsz);
                len = snprintf(tmp, sizeof(tmp), "%.20Lg\n", v);
            }
            break;
        default:
            return -EINVAL;
    }
    return objsymfs_read_text(tmp, len, buf, sz, ofs);
}

static int objsymfs_write_mem_num(objsymfs_sym *s, const char *buf,
    size_t sz) {
    char tmp[64];
    size_t tsz = sz < sizeof(tmp) - 1 ? sz : sizeof(tmp) - 1;
    memcpy(tmp, buf, tsz);
    tmp[tsz] = '\0';

    size_t wsz = s->size;
    uint8_t raw[16] = {0};

    switch (s->num_kind) {
        case OBJSYMFS_NUM_SINT:
            if (objsymfs_sint_to_raw(strtoll(tmp, NULL, 10), raw, wsz) < 0)
                return -EINVAL;
            break;
        case OBJSYMFS_NUM_UINT:
            if (objsymfs_uint_to_raw(strtoull(tmp, NULL, 10), raw, wsz) < 0)
                return -EINVAL;
            break;
        case OBJSYMFS_NUM_FLOAT:
            if (wsz == sizeof(float)) {
                float v = strtof(tmp, NULL);
                memcpy(raw, &v, sizeof(float));
            } else if (wsz == sizeof(double)) {
                double v = strtod(tmp, NULL);
                memcpy(raw, &v, sizeof(double));
            } else {
                long double v = strtold(tmp, NULL);
                size_t ldsz =
                    wsz < sizeof(long double) ? wsz : sizeof(long double);
                memcpy(raw, &v, ldsz);
            }
            break;
        default:
            return -EINVAL;
    }

    struct iovec lv = {raw, wsz};
    struct iovec rv = {(void *)(uintptr_t)s->addr, wsz};
    ssize_t r = process_vm_writev(g_pid, &lv, 1, &rv, 1, 0);
    return r < 0 ? -errno : (int)sz;
}

static int objsymfs_vm_xfer(objsymfs_sym *s, void *buf, size_t sz, off_t ofs,
    int write) {
    if (ofs >= (off_t)s->size) return write ? -ENOSPC : 0;
    size_t avail = s->size - (size_t)ofs;
    if (sz > avail) sz = avail;
    struct iovec lv = {buf, sz};
    struct iovec rv = {(void *)(uintptr_t)(s->addr + (uint64_t)ofs), sz};
    ssize_t r = write ? process_vm_writev(g_pid, &lv, 1, &rv, 1, 0)
                      : process_vm_readv(g_pid, &lv, 1, &rv, 1, 0);
    return r < 0 ? -errno : (int)r;
}

static int objsymfs_read_mem_str0(objsymfs_sym *s, char *buf, size_t sz,
    off_t ofs) {
    uint8_t raw[8] = {0};
    size_t psz = s->size < sizeof(raw) ? s->size : sizeof(raw);
    struct iovec lv = {raw, psz};
    struct iovec rv = {(void *)(uintptr_t)s->addr, psz};
    if (process_vm_readv(g_pid, &lv, 1, &rv, 1, 0) < 0) return -errno;

    uint64_t ptr = 0;
    objsymfs_raw_to_uint(raw, psz, &ptr);

    if (!ptr) {
        char null_str[] = "(null)\n";
        return objsymfs_read_text(null_str, (int)(sizeof(null_str) - 1), buf,
            sz, ofs);
    }

    char strbuf[MEM_STR0_LIMIT + 2];
    int slen = 0;
    int found_null = 0;
    while (slen < MEM_STR0_LIMIT && !found_null) {
        int chunk = 64;
        if (slen + chunk > MEM_STR0_LIMIT) chunk = MEM_STR0_LIMIT - slen;
        lv = (struct iovec){strbuf + slen, (size_t)chunk};
        rv = (struct iovec){(void *)(uintptr_t)(ptr + (uint64_t)slen),
            (size_t)chunk};
        ssize_t r = process_vm_readv(g_pid, &lv, 1, &rv, 1, 0);
        if (r <= 0) break;
        for (ssize_t i = 0; i < r; i++) {
            if (strbuf[slen + i] == '\0') {
                slen += (int)i;
                found_null = 1;
                break;
            }
        }
        if (!found_null) slen += (int)r;
    }
    strbuf[slen++] = '\n';
    return objsymfs_read_text(strbuf, slen, buf, sz, ofs);
}

static int objsymfs_getattr(const char *path, struct stat *st,
    struct fuse_file_info *fi) {
    (void)fi;
    memset(st, 0, sizeof(*st));
    char name[SYM_NAME_MAX];
    objsymfs_sym *s;
    switch (objsymfs_parse_path(path, name)) {
        case OBJSYMFS_PATH_ROOT:
            st->st_mode = S_IFDIR | 0755;
            st->st_nlink = 2;
            return 0;
        case OBJSYMFS_PATH_SYMDIR:
            if (!objsymfs_find_sym(name)) return -ENOENT;
            st->st_mode = S_IFDIR | 0755;
            st->st_nlink = 2;
            return 0;
        case OBJSYMFS_PATH_MEM:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            st->st_mode = S_IFREG | 0644;
            st->st_nlink = 1;
            st->st_size = (off_t)s->size;
            return 0;
        case OBJSYMFS_PATH_MEM_NUM:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            objsymfs_resolve_type(s);
            if (s->num_kind == OBJSYMFS_NUM_NONE) return -ENOENT;
            st->st_mode = S_IFREG | 0644;
            st->st_nlink = 1;
            st->st_size = 32;
            return 0;
        case OBJSYMFS_PATH_MEM_STR0:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            objsymfs_resolve_type(s);
            if (!s->is_str_ptr) return -ENOENT;
            st->st_mode = S_IFREG | 0444;
            st->st_nlink = 1;
            st->st_size = MEM_STR0_LIMIT + 1;
            return 0;
        case OBJSYMFS_PATH_ADDR:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            st->st_mode = S_IFREG | 0444;
            st->st_nlink = 1;
            st->st_size =
                snprintf(NULL, 0, "0x%016lx\n", (unsigned long)s->addr);
            return 0;
        case OBJSYMFS_PATH_SIZE:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            st->st_mode = S_IFREG | 0444;
            st->st_nlink = 1;
            st->st_size = snprintf(NULL, 0, "%zu\n", s->size);
            return 0;
        case OBJSYMFS_PATH_TYPE:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            objsymfs_resolve_type(s);
            st->st_mode = S_IFREG | 0444;
            st->st_nlink = 1;
            st->st_size = (off_t)(strlen(s->type_str) + 1);
            return 0;
        case OBJSYMFS_PATH_MODULE:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            st->st_mode = S_IFLNK | 0777;
            st->st_nlink = 1;
            if (s->from_main_exe) {
                char tmp[64];
                st->st_size =
                    snprintf(tmp, sizeof(tmp), "/proc/%d/exe", (int)g_pid);
            } else {
                st->st_size = (off_t)strlen(s->lib);
            }
            return 0;
        default:
            return -ENOENT;
    }
}

static int objsymfs_readlink(const char *path, char *buf,
    long unsigned int sz) {
    char name[SYM_NAME_MAX];
    if (objsymfs_parse_path(path, name) != OBJSYMFS_PATH_MODULE)
        return -EINVAL;
    objsymfs_sym *s = objsymfs_find_sym(name);
    if (!s) return -ENOENT;
    if (s->from_main_exe)
        snprintf(buf, sz, "/proc/%d/exe", (int)g_pid);
    else
        snprintf(buf, sz, "%s", s->lib);
    return 0;
}

static int objsymfs_readdir(const char *path, void *buf,
    fuse_fill_dir_t filler, off_t offset, struct fuse_file_info *fi,
    enum fuse_readdir_flags flags) {
    (void)offset;
    (void)fi;
    (void)flags;
    char name[SYM_NAME_MAX];
    objsymfs_path_kind kind = objsymfs_parse_path(path, name);

    filler(buf, ".", NULL, 0, 0);
    filler(buf, "..", NULL, 0, 0);

    if (kind == OBJSYMFS_PATH_ROOT) {
        for (int i = 0; i < g_nsyms; i++)
            filler(buf, g_syms[i].name, NULL, 0, 0);
        return 0;
    }
    if (kind == OBJSYMFS_PATH_SYMDIR) {
        objsymfs_sym *s = objsymfs_find_sym(name);
        if (!s) return -ENOENT;
        filler(buf, "mem", NULL, 0, 0);
        filler(buf, "addr", NULL, 0, 0);
        filler(buf, "size", NULL, 0, 0);
        filler(buf, "type", NULL, 0, 0);
        filler(buf, "module", NULL, 0, 0);
        objsymfs_resolve_type(s);
        if (s->num_kind != OBJSYMFS_NUM_NONE)
            filler(buf, "mem_num", NULL, 0, 0);
        if (s->is_str_ptr) filler(buf, "mem_str0", NULL, 0, 0);
        return 0;
    }
    return -ENOTDIR;
}

static int objsymfs_open(const char *path, struct fuse_file_info *fi) {
    char name[SYM_NAME_MAX];
    objsymfs_path_kind kind = objsymfs_parse_path(path, name);
    objsymfs_sym *s;
    switch (kind) {
        case OBJSYMFS_PATH_MEM:
        case OBJSYMFS_PATH_ADDR:
        case OBJSYMFS_PATH_SIZE:
        case OBJSYMFS_PATH_TYPE:
            if (!objsymfs_find_sym(name)) return -ENOENT;
            fi->direct_io = 1;
            return 0;
        case OBJSYMFS_PATH_MEM_NUM:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            objsymfs_resolve_type(s);
            if (s->num_kind == OBJSYMFS_NUM_NONE) return -ENOENT;
            fi->direct_io = 1;
            return 0;
        case OBJSYMFS_PATH_MEM_STR0:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            objsymfs_resolve_type(s);
            if (!s->is_str_ptr) return -ENOENT;
            fi->direct_io = 1;
            return 0;
        default:
            return -ENOENT;
    }
}

static int objsymfs_create(const char *path, mode_t mode,
    struct fuse_file_info *fi) {
    (void)path;
    (void)mode;
    (void)fi;
    return -EACCES;
}

static int objsymfs_read(const char *path, char *buf, size_t sz, off_t ofs,
    struct fuse_file_info *fi) {
    (void)fi;
    char name[SYM_NAME_MAX];
    char tmp[64];
    int len;
    objsymfs_sym *s;
    switch (objsymfs_parse_path(path, name)) {
        case OBJSYMFS_PATH_MEM:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            return objsymfs_vm_xfer(s, buf, sz, ofs, 0);
        case OBJSYMFS_PATH_MEM_NUM:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            return objsymfs_read_mem_num(s, buf, sz, ofs);
        case OBJSYMFS_PATH_MEM_STR0:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            return objsymfs_read_mem_str0(s, buf, sz, ofs);
        case OBJSYMFS_PATH_ADDR:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            len = snprintf(tmp, sizeof(tmp), "0x%016lx\n",
                (unsigned long)s->addr);
            return objsymfs_read_text(tmp, len, buf, sz, ofs);
        case OBJSYMFS_PATH_SIZE:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            len = snprintf(tmp, sizeof(tmp), "%zu\n", s->size);
            return objsymfs_read_text(tmp, len, buf, sz, ofs);
        case OBJSYMFS_PATH_TYPE:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            objsymfs_resolve_type(s);
            int tlen = (int)strlen(s->type_str);
            char tbuf[TYPE_MAX + 2];
            memcpy(tbuf, s->type_str, tlen);
            tbuf[tlen++] = '\n';
            return objsymfs_read_text(tbuf, tlen, buf, sz, ofs);
        default:
            return -ENOENT;
    }
}

static int objsymfs_write(const char *path, const char *buf, size_t sz,
    off_t ofs, struct fuse_file_info *fi) {
    (void)fi;
    char name[SYM_NAME_MAX];
    objsymfs_sym *s;
    switch (objsymfs_parse_path(path, name)) {
        case OBJSYMFS_PATH_MEM:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            return objsymfs_vm_xfer(s, (void *)(uintptr_t)buf, sz, ofs, 1);
        case OBJSYMFS_PATH_MEM_NUM:
            s = objsymfs_find_sym(name);
            if (!s) return -ENOENT;
            return objsymfs_write_mem_num(s, buf, sz);
        default:
            return -EACCES;
    }
}

static void objsymfs_usage(char *prog) {
    fprintf(stderr,
        "Usage: %s <pid> <mountpoint> [options] [-- fuse-opts]\n"
        "\n"
        "symbol filters (ERE):\n"
        "  -f <regex> symbol name must match        (default: %s)\n"
        "  -I <regex> library path must match       (default: %s)\n"
        "  -E <regex> library path must not match   (default: %s)\n"
        "  -F         also include function symbols (default: variables "
        "only)\n"
        "  -n <num>   max symbols to load           (default: %d)\n"
        "\n"
        "debug symbols:\n"
        "  -d <dir>   extra debug-symbol directory (repeatable)\n"
        "             tried before /usr/lib/debug; supports:\n"
        "               <dir>/.build-id/XX/YY....debug  (Debian dbgsym)\n"
        "               <dir><original-path>[.debug]    (path mirror)\n"
        "\n"
        "mountpoint layout (per symbol):\n"
        "  <mnt>/<sym>/mem      raw bytes (read/write)\n"
        "  <mnt>/<sym>/mem_num  numeric string (read/write, scalar types "
        "only)\n"
        "  <mnt>/<sym>/mem_str0 null-terminated string (read-only, max size "
        "4kb)\n"
        "  <mnt>/<sym>/addr     address as hex string (read-only)\n"
        "  <mnt>/<sym>/size     size in bytes as decimal string (read-only)\n"
        "  <mnt>/<sym>/type     DWARF type string (read-only)\n"
        "  <mnt>/<sym>/module   symlink to parent ELF module (read-only)\n",
        prog, g_default_sym_filter, g_default_lib_inc, g_default_lib_exc,
        MAX_SYMS_DEFAULT);
}

static int objsymfs_compile_regex(regex_t *re, const char *pat, char *flag) {
    if (regcomp(re, pat, REG_EXTENDED | REG_NOSUB) != 0) {
        fprintf(stderr, "bad regex for %s: %s\n", flag, pat);
        return -1;
    }
    return 0;
}

static int objsymfs_check_dwarf_cb(Dwfl_Module *mod, void **data,
    const char *name, Dwarf_Addr start, void *arg) {
    (void)data;
    (void)name;
    (void)start;
    Dwarf_Addr bias;
    if (dwfl_module_getdwarf(mod, &bias)) {
        *(int *)arg = 1;
        return DWARF_CB_ABORT;
    }
    return DWARF_CB_OK;
}

static void objsymfs_load_debug_info(void) {
    static Dwfl_Callbacks cbs = {
        .find_elf = dwfl_linux_proc_find_elf,
        .find_debuginfo = objsymfs_find_debuginfo,
    };
    g_dwfl = dwfl_begin(&cbs);
    if (!g_dwfl) return;
    dwfl_linux_proc_report(g_dwfl, g_pid);
    dwfl_report_end(g_dwfl, NULL, NULL);

    int has_dwarf = 0;
    dwfl_getmodules(g_dwfl, objsymfs_check_dwarf_cb, &has_dwarf, 0);
    if (!has_dwarf)
        fprintf(stderr,
            "[objsymfs] warning: no debug symbols found; type info "
            "unavailable\n");
}

static int objsymfs_parse_argv(int argc, char **argv, struct fuse_args *fa) {
    if (argc < 3) {
        objsymfs_usage(argv[0]);
        return -1;
    }

    g_pid = (pid_t)atoi(argv[1]);
    if (g_pid <= 0) {
        fprintf(stderr, "error: invalid pid '%s'\n", argv[1]);
        return -1;
    }

    fuse_opt_add_arg(fa, argv[0]);
    fuse_opt_add_arg(fa, argv[2]);

    const char *sym_filter = g_default_sym_filter;
    const char *lib_inc = g_default_lib_inc;
    const char *lib_exc = g_default_lib_exc;
    g_opts.max_syms = MAX_SYMS_DEFAULT;

    optind = 3;
    int opt;
    while ((opt = getopt(argc, argv, "f:I:E:Fd:n:")) != -1) {
        switch (opt) {
            case 'f':
                sym_filter = optarg;
                break;
            case 'I':
                lib_inc = optarg;
                break;
            case 'E':
                lib_exc = optarg;
                break;
            case 'F':
                g_opts.include_funcs = 1;
                break;
            case 'd':
                if (g_ndbgdirs < MAX_DBGDIRS)
                    strncpy(g_dbgdirs[g_ndbgdirs++], optarg, PATH_MAX - 1);
                else
                    fprintf(stderr, "warning: max debug dirs (%d) reached\n",
                        MAX_DBGDIRS);
                break;
            case 'n':
                g_opts.max_syms = atoi(optarg);
                if (g_opts.max_syms <= 0) {
                    fprintf(stderr, "error: invalid -n value '%s'\n", optarg);
                    return -1;
                }
                break;
            default:
                objsymfs_usage(argv[0]);
                return -1;
        }
    }

    for (int i = optind; i < argc; i++)
        fuse_opt_add_arg(fa, argv[i]);

    if (objsymfs_compile_regex(&g_opts.sym_re, sym_filter, "-f") < 0)
        return -1;
    if (objsymfs_compile_regex(&g_opts.lib_inc_re, lib_inc, "-I") < 0)
        return -1;
    if (objsymfs_compile_regex(&g_opts.lib_exc_re, lib_exc, "-E") < 0)
        return -1;

    fprintf(stderr, "[objsymfs] pid=%d dbgdirs=%d exc=%s inc=%s sym=%s\n",
        (int)g_pid, g_ndbgdirs, lib_exc, lib_inc, sym_filter);
    return 0;
}
