/*
 * loadimg — Williams/Midway arcade image loader replacement
 * Reads .lod scripts + .img containers, outputs .tbl/.asm/.glo/.irw files
 * for TMS34020 GSP DMA2 hardware (Mortal Kombat, NBA Jam, etc.)
 *
 * Reverse-engineered from LOADW.EXE (5/25/94, Borland C++ 4.5).
 * Targets byte-exact match with LOADW output for all test datasets.
 *
 * Key reverse-engineering sources:
 *   - Ghidra decompilation of LOADW.EXE (16-bit segmented x86)
 *   - DMA2.DOC hardware spec (Keep Enterprises, Jan 1992)
 *   - IT/wmpstruc.inc — Midway asset struct definitions
 *   - COFF debug symbols: _packbits, _do_zcom, _create_point_table, etc.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <ctype.h>
#include <math.h>

#define VERSION "0.98"

#ifdef _WIN32
#include <direct.h>
#define PATH_SEP '\\'
#else
#include <sys/stat.h>
#define PATH_SEP '/'
#endif

/* =========================================================================
 * Constants
 *
 * MAX_IMAGES — must be large enough for the biggest LOD (BBMUG.LOD ~2790)
 * IRW_HDR_SIZE — 0x44-byte IRW file header (date, image count, bpp, flags, size)
 * IRW_DATE_STR — "03/14/95" (date of this tool; LOADW uses "5/25/94")
 * NUMDEFPAL — 3 default hardware palettes skipped when indexing into IMG palette table
 * ========================================================================= */

#define MAX_IMAGES      4096
#define MAX_PALETTES    2000
#define MAX_IMGFILES    64
#define MAX_PATH        512
#define MAX_NAME        16
#define PAL_NAME_LEN    10
#define IRW_HDR_SIZE    0x44
#define IRW_DATE_STR    "03/14/95"
#define NUMDEFPAL       3

/* =========================================================================
 * IMG container format structures
 *
 * LIB_HDR (28 bytes, pack(2)): file header for .IMG containers
 *   oset — offset from start of file to IMAGE record array
 *   version — 0x634 (old), 0x63e, 0x64e (new); temp=0xabcd marks new format
 *   The data section (pixels/palettes) precedes the IMAGE records.
 *
 * IMG_REC (42 bytes old / 50 bytes new): each IMAGE record
 *   name — 16-byte space-padded name. '!' prefix = special record (palette stand-in)
 *   pttblnum — index into PTTBL array; -1 = no point table
 *   LOADW uses the LAST record when two share the same name (hash-table overwrite).
 *
 * PAL_REC (26 bytes): palette record (10-byte name + flags + bpp + colors + oset)
 *   colors stored inline at pal->oset as RGB565 16-bit values.
 *
 * PTTBL (12-byte file entries, read as 40-byte structs at 40-byte stride):
 *   Stored densely in the file as 6 int16 fields (flags, x1, x2, X, Y, Z).
 *   LOADW reads them as 40-byte structs at 40-byte intervals — the overlapping
 *   12-byte data happens to produce correct field values at 40-byte alignment.
 *   See bbb.md / bdd.md / agents.md for full field documentation.
 * ========================================================================= */

#pragma pack(push, 2)

typedef struct {
    uint16_t imgcnt;
    uint16_t palcnt;
    uint32_t oset;
    uint16_t version;
    uint16_t seqcnt;
    uint16_t scrcnt;
    uint16_t damcnt;
    uint16_t temp;
    uint8_t  bufscr[4];
    uint16_t spare1, spare2, spare3;
} LIB_HDR;

/* IMG_REC struct may have padding — file format uses 50-byte records */
#define IMG_REC_SIZE 50
/* IMG files always use 4-byte aligned row stride */
#define IMG_STRIDE(w) (((w) + 3) & ~3)
/* Output stride: follows /P flag (padded if set, raw otherwise), minimum 3 */
#define OUT_STRIDE(w) (g.pad4bits ? (((w) + 3) & ~3) : (g.old_mode ? ((w) > 0 ? (w) : 1) : ((w) > 2 ? (w) : 3)))

typedef struct {
    char     name[MAX_NAME];
    uint16_t flags;
    int16_t  anix;
    int16_t  aniy;
    uint16_t w;
    uint16_t h;
    uint16_t palnum;
    uint32_t oset;
    uint32_t data_p;
    uint16_t lib;
    int16_t  anix2;
    int16_t  aniy2;
    int16_t  aniz2;
    uint16_t frm;
    int16_t  pttblnum;
    uint16_t opals;
} IMG_REC;

typedef struct {
    char     name[PAL_NAME_LEN];
    uint8_t  flags;
    uint8_t  bitspix;
    uint16_t numc;
    uint32_t oset;
    uint16_t data_p;
    uint16_t lib;
    uint8_t  colind;
    uint8_t  cmap;
    uint16_t spare;
} PAL_REC;

#pragma pack(pop)

#pragma pack(push, 1)
/* PTTBL: 12-byte entries stored after palette records.
 * Layout (all fields are 1-based in LOADW docs, 0-based in code):
 *   BOX[1] = box[0]: primary bounding box (w = compression width)
 *   BOX[2] = box[1]: secondary bounding box
 *   BOX[3] = box[2]: tertiary bounding box
 * When x1 is non-zero, the first 6 bytes are x1/x2/x3 instead. */
typedef struct { uint8_t x, y, w, h; } PTBOX;

typedef struct {
    uint16_t flags;
    int16_t  x1, x2, x3;
    int16_t  X, Y, Z;
    uint16_t id;
    PTBOX    box[5];
    PTBOX    cbox;
} PTTBL;
#pragma pack(pop)

/* =========================================================================
 * IHDR field definitions
 * ========================================================================= */

#define IHDR_SIZX   0
#define IHDR_SIZY   1
#define IHDR_SAG    2
#define IHDR_CTRL   3
#define IHDR_ANIX   4
#define IHDR_ANIY   5
#define IHDR_PAL    6
#define IHDR_ALT    7
#define IHDR_PT0X   8
#define IHDR_PT0Y   9
#define IHDR_PT1X   10
#define IHDR_PT1Y   11
#define IHDR_PT2X   12
#define IHDR_PT2Y   13
#define IHDR_PT3X   14
#define IHDR_PT3Y   15
#define IHDR_PT4X   16
#define IHDR_PT4Y   17
#define IHDR_PT5X   18
#define IHDR_PT5Y   19
#define IHDR_PWRD1  20
#define IHDR_PWRD2  21
#define IHDR_PWRD3  22
#define IHDR_MAX    23

typedef enum { SZ_B=1, SZ_W=2, SZ_L=4 } FieldSize;

typedef struct {
    int      field;
    FieldSize size;
} IhdrField;

/* =========================================================================
 * Image entry (per-image state)
 *
 * Each image processed from a ---- directive creates one ImageEntry.
 * sizx/sizy — TBL output SIZX/SIZY (from rec->w/h or PTTBL BOX[1].W+1)
 * sag — bit offset in IRW stream (base_addr + bank*0x2000000 + sag)
 * ctrl — DMA2 CTRL word: [bpp:12][TM:10][LM:8][CMP:7][CLP:6][VFL:5][HFL:4][OPS:3-0]
 * pwrd1/2/3 — from IMG_REC anix2/aniy2/aniz2 (Power Words)
 * pt3y — fallback value for PT3Y field
 * extra_pts[8] — 4 animation point pairs (PT1..PT4) from PTTBL or geometry
 * pttbl/pttbl_shared/pttbl_pt0x — PTTBL pointers for own entry and shared entries
 *
 * FUN_1000_6f20 (LM/TM selection) per-row results are stored transiently in
 * CompParams during analyze_image(), not persisted per-image.
 * ========================================================================= */

typedef struct {
    char     name[MAX_NAME];
    int      anix, aniy;
    int      w, h;
    int      palnum;
    int      sizx, sizy;
    uint32_t sag;
    uint16_t ctrl;
    char     pal_name[PAL_NAME_LEN];
    int      pwrd1, pwrd2, pwrd3;
    int      pt3y;
    int      extra_pts[8];
    int      n_extra_pts;
    PTTBL   *pttbl;
    PTTBL   *pttbl_shared;
    PTTBL   *pttbl_pt0x;
    uint32_t scale_sags[4];
    uint16_t scale_ctrls[4];
    int      n_scales;
    uint32_t checksum;
    int      sag_is_cached;
    int      ite_pttbl;
    /* MON>: parts of a multipart image after the first.  BON>: collision box */
    int      part_count;           /* 0: no MON>, no count line */
    struct { int sizx, sizy, anix, aniy, sag_is_cached; uint32_t sag; uint16_t ctrl; } part[4];
    PTTBL   *box_entry;            /* the entry at its true position */
    int      has_cbox, cbox_x, cbox_y, cbox_w, cbox_h;
} ImageEntry;

typedef struct {
    char     name[PAL_NAME_LEN];
    int      numc;
    int      bitspix;
    uint16_t *colors;
    int      written;
} PaletteEntry;

/* =========================================================================
 * Config (global runtime state)
 *
 * Most fields correspond to LOADW state at known global addresses:
 *   dedup  — 0x5b60 (CON>/COF> flag, default ON = 1)
 *   zon    — ZON>/ZOF> compression toggle
 *   xon    — XON>/XOF> extra zero pixel column toggle
 *   pon    — PON>/POF> palette output toggle
 *   ppp    — PPP> bits-per-pixel override
 *   base_addr / bank — ***> address
 *
 * File pointers:
 *   asm_fp  — current TBL assembly output (redirected by ASM>)
 *   glo_fp  — current GLO output (IMGTBL.GLO by default, redirected by GLO>)
 *   pal_fp  — IMGPAL.ASM (always the main palette file)
 *   bgnd_fp / bgndpal_fp / bgndequ_fp — BGNDTBL/PAL/EQU (BBB> output)
 * ========================================================================= */

typedef struct {
    int      zon;
    int      mon;         /* MON>/MOF>: one record part per point table box */
    int      bon;         /* BON>/BOF>: collision box line */
    int      dedup;  /* 1 = CON> (checksums ON), 0 = COF> (checksums OFF) */
    int      pon;
    int      xon;
    int      verbose;
    int      build_tables;
    int      build_raw;
    int      raw_headerless;    /* /R flag: omit IRW header */
    int      dual_bank;
    int      load2;       /* /LOAD2: tables as LOAD2.EXE (03/14/95) writes them */
    int      glo_on;      /* /LOAD2: a GLO> is in effect, images get .global */
    int      limit3scales;
    int      pad4bits;
    int      align16;
    int      bpp_from_pal;
    int      append;
    int      ppp;
    int      ite_pttbl;  /* 1 if IT.EXE PTTBL position was selected (A3X = own->X) */
    int      old_mode;   /* 1=/OLD (LOAD.EXE 4.50), 2=/OLD2 (LOAD.EXE 4.65): legacy output */
    int      intel_hex;  /* 1 if /H: output Intel hex (0XXXXH) instead of Motorola (>XXXX) */
    int      sagpal_combined; /* 1: SAG,PAL on one .long line (NARC), 0: separate lines (Trog) */
    int      rlc;        /* 1 if RLC> active: 2bpp run-length encoding */

    char     imgdir[MAX_PATH];
    char     tbldir[MAX_PATH];
    char     rawdir[MAX_PATH];
    char     loddir[MAX_PATH];

    uint32_t base_addr;
    uint32_t end_addr;
    int      bank;
    int      has_bank;   /* the last ***> line named one */

    IhdrField ihdr[IHDR_MAX];
    int      n_ihdr;

    char     asm_file[MAX_PATH];
    char     asm_path[MAX_PATH];      /* current TBL file path for append matching */
    char     tbl_files[32][MAX_PATH]; /* all opened TBL files for final .TEXT write */
    int      n_tbl_files;
    char     glo_file[MAX_PATH];
    char     pal_file[MAX_PATH];
    char     raw_file[MAX_PATH];
    char     main_glo_path[MAX_PATH]; /* path to IMGTBL.GLO for ASM> reset */
    char     main_pal_path[MAX_PATH]; /* path to IMGPAL.ASM for PAL> reset */
    int      n_pal_files;
    char     pal_files[64][64];       /* PAL filenames opened this session */

    FILE     *asm_fp;
    FILE     *glo_fp;
    FILE     *pal_fp;
    FILE     *bgnd_fp;     /* BGNDTBL.ASM */
    FILE     *bgndpal_fp;  /* BGNDPAL.ASM */
    FILE     *bgndequ_fp;  /* BGNDEQU.H */
    FILE     *bgndtbl_glo_fp; /* BGNDTBL.GLO */

    ImageEntry images[MAX_IMAGES];
    int      n_images;

    PaletteEntry palettes[MAX_PALETTES];
    int      n_palettes;

    uint32_t irw_bit;

    uint8_t  *irw_data;
    size_t   irw_size;
    size_t   irw_alloc;

    int      global_bpp;
    int      global_max_pixel;
    int      n_small_uncompressed;    /* images <10px not zero-compressed */
    int      bgnd_dedup_bytes;        /* bytes saved by BGND checksum matches */
    int      bgnd_dedup_matches;      /* count of BGND checksum matches */
    int      has_bbb;                 /* 1 if LOD has BBB> directives (preserve dedup across IMGs) */
    int      n_glo_files;
    char     glo_files[64][64];
} State;

static State g;

/* =========================================================================
 * Utility functions
 * ========================================================================= */

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "ERROR: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    exit(1);
}

static void upcase(char *s) {
    for (; *s; s++) *s = (char)toupper((unsigned char)*s);
}

static void str_trim(char *s) {
    int len = (int)strlen(s);
    while (len > 0 && (s[len-1] == '\r' || s[len-1] == '\n' || s[len-1] == ' '))
        s[--len] = 0;
}

static void path_cat(char *dst, const char *dir, const char *file, size_t dstsz) {
    if (dir[0] && dir[strlen(dir)-1] != '/' && dir[strlen(dir)-1] != '\\')
        snprintf(dst, dstsz, "%s%c%s", dir, PATH_SEP, file);
    else
        snprintf(dst, dstsz, "%s%s", dir, file);
}

static const char *basename_p(const char *path) {
    const char *p = path + strlen(path);
    while (p > path && p[-1] != '/' && p[-1] != '\\') p--;
    return p;
}

static void change_ext(char *dst, const char *src, const char *ext, size_t dstsz) {
    const char *dot = strrchr(src, '.');
    if (dot) {
        size_t base_len = (size_t)(dot - src);
        if (base_len >= dstsz) base_len = dstsz - 1;
        strncpy(dst, src, base_len);
        dst[base_len] = 0;
    } else {
        strncpy(dst, src, dstsz-1);
        dst[dstsz-1] = 0;
    }
    strncat(dst, ext, dstsz - strlen(dst) - 1);
}

/* =========================================================================
 * IRW bit stream writer
 *
 * LOADW's _load_bits (0x1000:737c) uses LSB-first packing:
 *   irw_write_bits(val, nbits) appends nbits of val to the bit stream.
 *   The stream is byte-oriented: bytes are packed MSB-to-LSB within each byte.
 *
 * SAG values in the TBL are BIT offsets from the IRAM base address
 * (data section start at offset 0x44 in the IRW file).
 * ========================================================================= */

static void irw_ensure(size_t need_bytes) {
    if (g.irw_size + need_bytes > g.irw_alloc) {
        g.irw_alloc = (g.irw_alloc + need_bytes) * 2;
        g.irw_data = (uint8_t*)realloc(g.irw_data, g.irw_alloc);
        if (!g.irw_data) die("out of memory");
        memset(g.irw_data + g.irw_size, 0, g.irw_alloc - g.irw_size);
    }
}

/*
 * LOADW FUN_1854_35fc — 16-bit wrapping checksum.
 *
 * Matches LOADW's Borland C 16-bit int addition.
 * sum wraps at 65536, matching LOADW's `int sum` on 16-bit x86.
 *
 * The dedup key is {sum, max_val, sizx, sizy, ctrl}. For sprites,
 * checksum covers stride-padded pixel data (matching FUN_1854_35fc).
 * For backgrounds, checksum covers raw w*h bytes only.
 */
static uint16_t loadw_checksum(uint8_t *pix, int stride, int w, int h, uint16_t *out_max) {
    uint16_t sum = 0, max_val = 0;
    int n_words = (stride * h) / 2;
    /* FUN_1854_35fc's loop pre-decrements the 32-bit word count and breaks
     * when it reaches 0, so it reads count-1 words: the final word is NOT
     * included in the sum/max. This is observable in UMK3 (SBZAP14E vs
     * SBZAP14F collide on the full 6-word sum but not on the 5-word sum,
     * and the reference encodes 14F instead of deduping it). */
    if (n_words > 0) n_words--;
    uint16_t *wp = (uint16_t*)pix;
    for (int i = 0; i < n_words; i++) {
        uint16_t v = wp[i];
        sum = (uint16_t)(sum + v);
        uint8_t lo = (uint8_t)(v & 0xff);
        uint8_t hi = (uint8_t)(v >> 8);
        if (lo > max_val) max_val = lo;
        if (hi > max_val) max_val = hi;
    }
    *out_max = max_val;
    return sum;
}

#define MAX_DEDUP 4096
typedef struct {
    uint16_t sum, max_val, sum2;  /* word sum + byte sum for collision disambiguation */
    int sizx, sizy;
    uint16_t ctrl;
    int16_t anix, aniy;          /* animation offsets (LOAD.EXE 4.65 includes in dedup key) */
    uint32_t sag;
    int sag_idx;
    uint8_t *pix;                /* pixel data pointer (for byte-per-byte verification) */
    int pix_stride, pix_h;       /* stride and height for memcmp */
    uint8_t *img_data;           /* IMG data base (stale detection across IMG reloads) */
} DedupEntry;
static DedupEntry dedup_table[MAX_DEDUP];
static int n_dedup = 0;

/* LOADW FUN_1000_7af7 — the bit accumulator.
 *
 * Bits are ORed into a 16-bit register (acc) at the current bit offset (bc).
 * Whenever bc exceeds 15 the whole 16-bit register is written out as a
 * little-endian 16-bit word, bc is reduced by 16, and the bits of the value
 * that did not fit are carried into the next register. Because the value is
 * shifted into a 16-bit register, a value wider than `nbits` leaks its high
 * bits into the following fields — this is observable in UMK3 when PPP> forces
 * bpp=6 yet a sprite contains out-of-range pixels (0xFF). */
static uint16_t irw_acc = 0;
static int      irw_bc = 0;        /* pending bit count, 0..15 */
static uint32_t irw_word = 0;      /* byte offset of the next 16-bit output word */

static void irw_flush_word(void) {
    size_t need = irw_word + 2;
    if (need > g.irw_size) {
        irw_ensure(need - g.irw_size + 16);
        g.irw_size = need;
    }
    g.irw_data[irw_word]     = (uint8_t)(irw_acc & 0xff);
    g.irw_data[irw_word + 1] = (uint8_t)((irw_acc >> 8) & 0xff);
    irw_word += 2;
}

static void irw_write_bits(uint32_t val, int nbits) {
    irw_acc = (uint16_t)(irw_acc | (uint16_t)((val << (irw_bc & 0x1f)) & 0xffff));
    irw_bc += nbits;
    if (irw_bc > 15) {
        irw_flush_word();
        irw_bc -= 16;
        if (irw_bc == 0)
            val = 0;
        else
            val = (val >> ((nbits - irw_bc) & 0x1f)) & 0xffff;
        irw_acc = (uint16_t)val;
    }
    g.irw_bit = irw_word * 8u + (uint32_t)irw_bc;
}

/* Flush the final partial word so the pending bits land in g.irw_data. */
/* /L: start the next image at a 16-bit aligned image-ROM address (the section
 * base plus the position within the section) */
static uint32_t section_base_bit;
static void irw_align(void) {
    while (g.align16 && ((g.base_addr + g.irw_bit - section_base_bit) & 15))
        irw_write_bits(0, 1);
}

static void irw_finalize(void) {
    if (irw_bc > 0)
        irw_flush_word();
}

static void irw_write_byte(uint8_t val) {
    irw_write_bits(val, 8);
}

/* =========================================================================
 * IMG file reader
 * ========================================================================= */

typedef struct {
    uint8_t  *data;
    size_t    size;
    char      path[MAX_PATH];
    IMG_REC  *images;
    IMG_REC  *norm_images;  /* allocated for old-format conversion */
    PAL_REC  *pals;
    PTTBL    *pttbls;
    int       n_images;
    int       n_palettes;
    int       n_pttbls;
    int       n_special;
    int       ite_pttbl;  /* IT.EXE PTTBL position flag (saved from g.ite_pttbl) */
    int       orig_seqcnt; /* original seqcnt before old-format zeroing */
    int       orig_scrcnt; /* original scrcnt before old-format zeroing */
    LIB_HDR   hdr;
} ImgFile;

static ImgFile* img_load(const char *path);

static ImgFile* img_load_try(const char *dir, const char *fname) {
    char path[MAX_PATH];
    char upper[MAX_PATH], lower[MAX_PATH];
    strncpy(upper, fname, MAX_PATH-1); upcase(upper);
    strncpy(lower, fname, MAX_PATH-1);
    for (int i = 0; lower[i]; i++) lower[i] = (char)tolower((unsigned char)lower[i]);

    /* LOADW does NOT fall back to basename when DOS-style path has a directory
     * separator — e.g. "COURT\UGROUND2.IMG" fails entirely in DOSBox. */
    int has_dir_sep = 0;
    for (const char *p = fname; *p; p++) {
        if (*p == '\\' || *p == '/' || *p == ':') { has_dir_sep = 1; break; }
    }
    const char *base = fname;
    for (const char *p = fname; *p; p++) {
        if (*p == '\\' || *p == '/' || *p == ':') base = p + 1;
    }
    char base_upper[MAX_PATH], base_lower[MAX_PATH];
    strncpy(base_upper, base, MAX_PATH-1); upcase(base_upper);
    strncpy(base_lower, base, MAX_PATH-1);
    for (int i = 0; base_lower[i]; i++) base_lower[i] = (char)tolower((unsigned char)base_lower[i]);

    const char *tries[10];
    char p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], p4[MAX_PATH], p5[MAX_PATH], p6[MAX_PATH];
    int n = 0;
    if (dir && dir[0]) {
        path_cat(p1, dir, fname, MAX_PATH);  tries[n++] = p1;
        path_cat(p2, dir, upper, MAX_PATH);  tries[n++] = p2;
        path_cat(p3, dir, lower, MAX_PATH);  tries[n++] = p3;
        if (!has_dir_sep) {
            path_cat(p4, dir, base, MAX_PATH);   tries[n++] = p4;
            path_cat(p5, dir, base_upper, MAX_PATH); tries[n++] = p5;
            path_cat(p6, dir, base_lower, MAX_PATH); tries[n++] = p6;
        }
    }
    tries[n++] = fname;
    tries[n++] = upper;
    tries[n++] = lower;
    if (!has_dir_sep) {
        tries[n++] = base;
        tries[n++] = base_upper;
        tries[n++] = base_lower;
    }
    (void)path;

    for (int i = 0; i < n; i++) {
        ImgFile *img = img_load(tries[i]);
        if (img) return img;
    }
    fprintf(stderr, "WARNING: cannot open %s (tried %d paths)\n", fname, n);
    return NULL;
}

static ImgFile* img_load(const char *path) {
    g.ite_pttbl = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    fseek(f, 0, SEEK_END);
    size_t sz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);

    ImgFile *img = (ImgFile*)calloc(1, sizeof(ImgFile));
    img->data = (uint8_t*)malloc(sz);
    if (!img->data) die("out of memory");
    img->size = sz;
    fread(img->data, 1, sz, f);
    fclose(f);
    strncpy(img->path, path, MAX_PATH-1);

    memcpy(&img->hdr, img->data, sizeof(LIB_HDR));

    if (img->hdr.temp != 0xabcd) {
        /* Old pre-WimpV5 format: 42-byte IMG_REC (pack 1).
         * Convert to normalized 50-byte IMG_REC table.
         * Layout: +0 name[16] +16 xoff(sw) +18 yoff(sw) +20 xsize(w) +22 ysize(w)
         *         +24 palind(b) +25 flags(b) +26 oset(dd) +30 data(dd)
         *         +34 lib(sw) +36 pword1(sw) +38 pword2(sw) +40 frame(b) +41 spare(b) */
        int n = img->hdr.imgcnt;
        uint32_t old_oset = img->hdr.oset;
        if (n <= 0 || old_oset + (uint32_t)n * 42 > (uint32_t)sz) {
            fprintf(stderr, "WARNING: %s: old format but table OOB, skipping\n", path);
            free(img->data); free(img); return NULL;
        }
        IMG_REC *norm = (IMG_REC*)calloc(n, sizeof(IMG_REC));
        if (!norm) die("out of memory");
        for (int i = 0; i < n; i++) {
            const uint8_t *o = img->data + old_oset + i * 42;
            IMG_REC *r = &norm[i];
            memcpy(r->name, o, 16);
            r->anix    = (int16_t) (o[16] | (o[17] << 8));
            r->aniy    = (int16_t) (o[18] | (o[19] << 8));
            r->w       = (uint16_t)(o[20] | (o[21] << 8));
            r->h       = (uint16_t)(o[22] | (o[23] << 8));
            r->palnum  = (uint16_t)(o[24]);
            r->flags   = (uint16_t)(o[25]);
            r->oset    = (uint32_t)(o[26]|(o[27]<<8)|(o[28]<<16)|(o[29]<<24));
            if (r->oset >= (uint32_t)sz) r->oset = 0;
            r->data_p  = (uint32_t)(o[30]|(o[31]<<8)|(o[32]<<16)|(o[33]<<24));
            r->lib     = (uint16_t)(o[34] | (o[35] << 8));
            r->anix2   = (int16_t) (o[36] | (o[37] << 8));
            r->aniy2   = (int16_t) (o[38] | (o[39] << 8));
            r->frm     = (uint16_t)(o[40]);
            r->pttblnum = -1;
            r->opals    = (uint16_t)0xffff;
        }
        img->norm_images = norm;
        /* Keep original oset pointing to the old-format records.
         * Palette offset will use 42-byte record size for old format. */
        img->hdr.oset = old_oset;
        /* Save original seq/scrcnt before zeroing (needed for SEQ output) */
        img->orig_seqcnt = img->hdr.seqcnt;
        img->orig_scrcnt = img->hdr.scrcnt;
        /* Patch hdr so rest of img_load works */
        img->hdr.temp    = 0xabcd;
        img->hdr.version = 0x634;
        img->hdr.seqcnt  = 0;
        img->hdr.scrcnt  = 0;
    }

    uint32_t oset = img->hdr.oset;
    int is_old_fmt = (img->norm_images != NULL);

    /* Old-format IMGs have no !-prefixed special records */
    int n_special = 0;
    if (!is_old_fmt) {
        for (int i = 0; i < 10; i++) {
            IMG_REC *rec = (IMG_REC*)(img->data + oset + i * (int)IMG_REC_SIZE);
            if (rec->name[0] == '!') n_special++;
            else break;
        }
    }

    img->n_special = n_special;
    if (img->norm_images)
        img->images = img->norm_images + n_special;
    else
        img->images = (IMG_REC*)(img->data + oset + n_special * IMG_REC_SIZE);
    img->n_images = img->hdr.imgcnt - n_special;

    /* Palette records: stored with 3 defaults prepended.
     * Old format uses 42-byte records, not IMG_REC_SIZE (50). */
    int rec_size = is_old_fmt ? 42 : (int)IMG_REC_SIZE;
    uint32_t pal_ofs = oset + (uint32_t)img->hdr.imgcnt * (uint32_t)rec_size;
    img->pals = (PAL_REC*)(img->data + pal_ofs);
    img->n_palettes = img->hdr.palcnt;

    /*
     * PTTBL offset: after palette records + 6-byte gap + sequences/scripts.
     *
     * PTTBL entries are stored in the file as 12-byte dense entries (6 int16 fields:
     * flags, x1, x2, X, Y, Z). However, LOADW reads them as 40-byte structs at
     * 40-byte stride — reading across 12-byte entry boundaries. The overlapping data
     * at 40-byte alignment happens to produce the correct field values (the file format
     * is DESIGNED for 40-byte stride access over the 12-byte dense data).
     *
     * The +2 fudge factor in max_fit allows LOADW's boundary entry access (entries
     * whose 40-byte read extends slightly past the file). This is needed because
     * some IMG files have images referencing PTTBL entries at the exact boundary.
     * Reading past the file reads uninitialized malloc memory and is undefined
     * behavior — but LOADW on DOS memory layout happens to produce useful values.
     *
     * n_pttbls is capped to max_pttbl + 1 (the highest referenced entry index).
     * The shared entry (pttblnum - 2) and pt0x entry (pttblnum - 3) are used for
     * PT field computation (PT2X/PT2Y and PT0X respectively).
     */
    /* PTTBL position: try standard base first, then IT.EXE base.
     * IT.EXE position = pal_ofs + (palcnt-3)*26, then skip SEQ/SCR WITH frame data.
     * Standard position = same base + 84 bytes (= 3*26+6), skip SEQ headers only.
     *
     * When standard position has bad X/Z, try IT. For n_seqscr=0, also try IT when
     * standard has bad entries AND the IT position has non-trivial x1 data (avoids
     * picking IT for files like NBA_MSC1 where IT sits within zeroed palette area). */
    int n_seqscr = (int)img->hdr.seqcnt + (int)img->hdr.scrcnt;
    uint32_t pttbl_ofs;
    uint32_t std_ofs = pal_ofs + (uint32_t)img->n_palettes * sizeof(PAL_REC) + 6;
    int tried_std = 0;

    if (n_seqscr > 0 && img->hdr.version < 0x654) {
        std_ofs += (uint32_t)n_seqscr * 98;
        tried_std = 1;
    }
    if (img->hdr.version < 0x654 && img->n_palettes > 3) {
        /* Check if standard position has bad X/Z */
        int std_bad = 0;
        for (int ei = 0; ei < 10 && std_ofs + 40 <= img->size; ei++) {
            int16_t X = *(int16_t*)(img->data + std_ofs + (uint32_t)ei * 40 + 8);
            int16_t Z = *(int16_t*)(img->data + std_ofs + (uint32_t)ei * 40 + 12);
            uint16_t id = *(uint16_t*)(img->data + std_ofs + (uint32_t)ei * 40 + 14);
            if (X > 1000 || X < -1000 || Z > 1000 || Z < -1000 || id > 1000)
                std_bad++;
        }
        if (std_bad > 0 || !tried_std) {
            /* Compute IT.EXE position */
            uint32_t it_base = pal_ofs + (uint32_t)(img->n_palettes - 3) * sizeof(PAL_REC);
            uint32_t p = it_base;
            int ok = 1;
            for (int i = 0; i < n_seqscr; i++) {
                if (p + 20 > img->size) { ok = 0; break; }
                uint16_t num = *(uint16_t*)(img->data + p + 18);
                if (num > 255) { ok = 0; break; }
                p += 98 + (uint32_t)num * 18;
            }
            if (ok && p + 40 <= img->size) {
                /* Verify IT position has non-trivial x1 data (entries past NUMDEFPAL) */
                int it_valid = 0;
                for (int ei = 3; ei < 8 && p + (uint32_t)ei * 40 + 2 <= img->size; ei++) {
                    int16_t x1 = *(int16_t*)(img->data + p + (uint32_t)ei * 40);
                    if (x1 != 0 && x1 != -1) { it_valid = 1; break; }
                }
                if (it_valid) {
                    int it_bad = 0;
                    for (int ei = 0; ei < 10 && p + 40 <= img->size; ei++) {
                        int16_t X = *(int16_t*)(img->data + p + (uint32_t)ei * 40 + 8);
                        int16_t Z = *(int16_t*)(img->data + p + (uint32_t)ei * 40 + 12);
                        uint16_t id = *(uint16_t*)(img->data + p + (uint32_t)ei * 40 + 14);
                        if (X > 1000 || X < -1000 || Z > 1000 || Z < -1000 || id > 1000)
                            it_bad++;
                    }
                    if (it_bad < std_bad) { pttbl_ofs = p; g.ite_pttbl = 1; img->ite_pttbl = 1; }
                    else pttbl_ofs = std_ofs;
                } else pttbl_ofs = std_ofs;
            } else pttbl_ofs = std_ofs;
        } else pttbl_ofs = std_ofs;
        if (tried_std && !pttbl_ofs) pttbl_ofs = std_ofs;
    } else
        pttbl_ofs = std_ofs;

    /* Compute max PTTBL index */
    int max_pttbl = -1;
    for (int i = 0; i < img->hdr.imgcnt; i++) {
        IMG_REC *rec = (IMG_REC*)(img->data + oset + i * (int)IMG_REC_SIZE);
        if (rec->pttblnum >= 0 && rec->pttblnum > max_pttbl)
            max_pttbl = rec->pttblnum;
    }
    img->n_pttbls = (max_pttbl >= 0) ? max_pttbl + 1 : 0;

    /* Clamp to what fits in the file (allow 2 extra for shared entry access past boundary) */
    int max_fit = (int)((img->size - pttbl_ofs) / sizeof(PTTBL)) + 2;
    if (img->n_pttbls > max_fit) img->n_pttbls = max_fit;
    if (img->n_pttbls > 0)
        img->pttbls = (PTTBL*)(img->data + pttbl_ofs);
    else
        img->pttbls = NULL;

    return img;
}

/* MON>: the part being encoded has its own copy of the pixels */
static const IMG_REC *part_rec_ptr;
static uint8_t *part_pix;
/* LOADW loads every image into one buffer that it never clears, so a box that
 * reaches below its image picks up what an earlier, larger image left there */
static uint8_t load_buf[1u << 20];

static uint8_t* img_pixels(ImgFile *img, IMG_REC *rec) {
    if (rec == part_rec_ptr) return part_pix;
    if (rec->oset == 0 || rec->oset >= (uint32_t)img->size) return NULL;
    return img->data + rec->oset;
}

static uint16_t* img_pal_colors(ImgFile *img, PAL_REC *pal) {
    if (pal->oset == 0 || pal->oset >= (uint32_t)img->size) return NULL;
    return (uint16_t*)(img->data + pal->oset);
}

/* =========================================================================
 * Pixel analysis
 * ========================================================================= */

static int img_max_pixel(ImgFile *img, IMG_REC *rec) {
    uint8_t *pix = img_pixels(img, rec);
    if (!pix) return 0;
    int stride = IMG_STRIDE(rec->w);
    int max_val = 0;
    for (int y = 0; y < rec->h; y++) {
        for (int x = 0; x < stride; x++) {
            int v = pix[y * stride + x];
            if (v > max_val) max_val = v;
        }
    }
    return max_val;
}

static int bpp_for_max(int max_val) {
    if (max_val <= 0) return 1;
    int bpp = 1;
    while ((1 << bpp) <= max_val) bpp++;
    return bpp;
}

/* =========================================================================
 * DMA2 CTRL word bit layout (from DMA2.DOC — Keep Enterprises, Jan 1992)
 *
 * Bit [15]    DGO  — DMA Go (always 0 in TBL)
 * Bits[14-12] PIX — pixel size (0=8bpp, 1-7=bpp value)
 * Bits[11-10] TM  — trailing-zero multiplier (0=x1, 1=x2, 2=x4, 3=x8)
 * Bits[9-8]   LM  — leading-zero multiplier (0=x1, 1=x2, 2=x4, 3=x8)
 * Bit [7]     CMP — compression enable (1=ZON, 0=ZOF)
 * Bit [6]     CLP — clip enable
 * Bits[5-4]   VFL/HFL — vertical/horizontal flip
 * Bits[3-0]   OPS — pixel ops
 *
 * Per-row header byte (ZON mode): [trail_n:4][lead_n:4]
 *   lead_c = lead_n * lm_mult    — leading zero pixels skipped
 *   trail_c = trail_n * tm_mult  — trailing zero pixels skipped
 *   stored = sizx - lead_c - trail_c  — pixels in bitstream
 * ========================================================================= */

static int choose_mult(int max_zeros) {
    if (max_zeros <= 15) return 0;
    if (max_zeros <= 30) return 1;
    if (max_zeros <= 60) return 2;
    return 3;
}

static int mult_value(int m) {
    return 1 << m;
}

static uint16_t compute_ctrl(int bpp, int lm, int tm, int cmp) {
    uint16_t pix = (bpp == 8) ? 0 : (uint16_t)bpp;
    uint16_t ctrl = (uint16_t)((pix << 12) | (tm << 10) | (lm << 8) | (cmp ? 0x80 : 0));
    return ctrl;
}

/* =========================================================================
 * Analyze image
 * ========================================================================= */

typedef struct {
    int lm, tm;
    int lm_mult, tm_mult;
    int      sizx, sizy;
    uint16_t ctrl;
    int      ctrl_zero;
    int      running_lead;
    int running_trail;
    int lookahead_lead;
    int lookahead_trail;
} CompParams;

/* Compute content-based SIZX: rightmost non-zero pixel + 1 */
static int compute_content_sizx(ImgFile *img, IMG_REC *rec) {
    uint8_t *pix = img_pixels(img, rec);
    if (!pix) return rec->w;
    int stride = IMG_STRIDE(rec->w);
    int max_x = 0;
    for (int y = 0; y < rec->h; y++) {
        for (int x = rec->w - 1; x >= 0; x--) {
            if (pix[y * stride + x] != 0) {
                if (x > max_x) max_x = x;
                break;
            }
        }
    }
    return max_x + 1;
}

/* Compute content-based SIZY: bottommost non-zero pixel row + 1 */
static int compute_content_sizy(ImgFile *img, IMG_REC *rec) {
    uint8_t *pix = img_pixels(img, rec);
    if (!pix) return rec->h;
    int stride = IMG_STRIDE(rec->w);
    for (int y = rec->h - 1; y >= 0; y--) {
        for (int x = 0; x < rec->w; x++) {
            if (pix[y * stride + x] != 0)
                return y + 1;
        }
    }
    return rec->h;
}

static CompParams analyze_image(ImgFile *img, IMG_REC *rec, int bpp, int pttbl_sizx) {
    int real_bpp = bpp;
    CompParams p;
    memset(&p, 0, sizeof(p));

    p.sizx = pttbl_sizx > 0 ? pttbl_sizx : OUT_STRIDE(rec->w);
    p.sizy = rec->h;
    if (g.xon) {
        /* LOAD2 pads the width once (31 -> 32), not before and after the extra pixel (31 -> 36) */
        int w = g.load2 && pttbl_sizx <= 0 ? rec->w : p.sizx;
        p.sizx = OUT_STRIDE(w + 1);
        p.sizy++;
    }
    if (p.sizx < 1) p.sizx = 1;
    if (p.sizy < 1) p.sizy = 1;
    p.ctrl_zero = (real_bpp & 0x100) ? 1 : 0;
    bpp = real_bpp & 0xff;

    if (!g.zon) {
        p.lm = p.tm = 0;
        p.lm_mult = p.tm_mult = 1;
        p.ctrl = compute_ctrl(bpp, 0, 0, 0);
        if (p.ctrl_zero) p.ctrl &= 0x0fff;
        return p;
    }

    /*
     * FUN_1000_6f20 error-minimizing LM/TM selection (Ghidra decomp verified).
     *
     * Lead counting (per-row, independent — no running minimum):
     *   Capped at 120 (0x78). Once lead hits 120 OR a non-zero pixel is found,
     *   lead_done is set and trail counting begins.
     *
     * Trail counting (per-row):
     *   Only counts after lead finishes, only when `sizx - 120 < x`
     *   (always true for sizx ≤ 120). Resets to 0 on non-zero pixel.
     *
     * Error accumulation:
     *   For each multiplier m (×1,×2,×4,×8):
     *     lead_waste += lead - min(lead/mult, 15)*mult
     *     trail_waste += trail - min(trail/mult, 15)*mult
     *
     * Selection:
     *   LM = m where lead_waste[m] is MINIMUM (< comparison, lower index on tie)
     *   TM = m where trail_waste[m] is MINIMUM (< comparison, lower index on tie)
     *   Note: sprite dedup uses <= for TM (keeps current on tie), background uses <.
     */
    uint8_t *pix = img_pixels(img, rec);
    int stride = IMG_STRIDE(rec->w);
     int lead_err[4] = {0}, trail_err[4] = {0};
    int lookahead_lead_min = 999;
    int rows = p.sizy;
    if (rows < 1) rows = 1;
    int la_window = rows < 4 ? rows : 4;
    int sizx = p.sizx;

        for (int y = 0; y < rows; y++) {
            uint8_t *row = (y < rec->h) ? pix + y * stride : NULL;
            int lead = 0, trail = 0, lead_done = 0;

            for (int x = 0; x < sizx; x++) {
                uint8_t px = (row && x < stride) ? row[x] : 0;
                if (!lead_done) {
                    if (lead == 120) {
                        lead_done = 1;
                    } else if (px == 0) {
                        lead++;
                    } else {
                        lead_done = 1;
                    }
                } else if (sizx - 120 < x) {
                    if (px == 0) trail++;
                    else trail = 0;
                }
            }

            if (rec && strcmp(rec->name, "nback9") == 0 && y < 5)
                fprintf(stderr, "  nback9 row%3d: lead=%4d trail=%4d sizx=%d\n", y, lead, trail, sizx);

            for (int m = 0; m < 4; m++) {
            int mult = 1 << m;
            int ln = lead / mult;
            if (ln > 15) ln = 15;
            lead_err[m] += lead - mult * ln;
            int tn = trail / mult;
            if (tn > 15) tn = 15;
            trail_err[m] += trail - mult * tn;
        }

        if (y < la_window && lead < lookahead_lead_min)
            lookahead_lead_min = lead;
    }

    if (lookahead_lead_min == 999) lookahead_lead_min = 0;

    {
        int best_lm = 0;
        for (int m = 1; m < 4; m++)
            if (lead_err[m] < lead_err[best_lm]) best_lm = m;
        int best_tm = 0;
        for (int m = 1; m < 4; m++)
            if (trail_err[m] < trail_err[best_tm]) best_tm = m;
        p.lm = best_lm;
        p.tm = best_tm;
    }
    p.lm_mult = mult_value(p.lm);
    p.tm_mult = mult_value(p.tm);

    p.running_lead = lookahead_lead_min;
    p.running_trail = 0;
    p.lookahead_lead = lookahead_lead_min;
    p.lookahead_trail = 0;

    /*
     * FUN_1000_6f20 space check: if compressed size >= raw size, CMP=0.
     * Two conditions must both hold for CMP=1:
     *   1. sizx >= 10 — "Need 10 non-zero pixels minimum"; images narrower
     *      than 10 pixels have the min_stored=10 adjustment consume the row.
     *   2. comp_bits < raw_bits — strict less-than (<= comparison). If equal,
     *      compression is disabled (not worth encoding).
     *
     * Second pass: after LM/TM selection, compute per-row header bytes with
     * minimum stored = 10 adjustment (see encode_row for the exact FUN_1000_6f20
     * algorithm). Accumulates comp_bits from the adjusted header+stored values.
     */
    int raw_bits = sizx * rows * bpp;
    int comp_bits = 0;
    for (int y = 0; y < rows; y++) {
        uint8_t *row = (y < rec->h) ? pix + y * stride : NULL;
        int lead = 0, trail = 0, lead_done = 0;
        for (int x = 0; x < sizx; x++) {
            uint8_t px = (row && x < stride) ? row[x] : 0;
            if (!lead_done) {
                if (lead == 120) { lead_done = 1; }
                else if (px == 0) { lead++; }
                else { lead_done = 1; }
            } else if (sizx - 120 < x) {
                if (px == 0) trail++;
                else trail = 0;
            }
        }
        int lead_n = lead / p.lm_mult;
        if (lead_n > 15) lead_n = 15;
        int lead_c = lead_n * p.lm_mult;
        int trail_n = trail / p.tm_mult;
        if (trail_n > 15) trail_n = 15;
        int trail_c = trail_n * p.tm_mult;
        if (lead_c + trail_c > sizx) trail_c = sizx - lead_c;
        int stored = sizx - lead_c - trail_c;
        if (stored < 0) stored = 0;
        if (stored < 10) {
            int iVar6 = lead_c;
            int iVar7 = sizx - trail_c - 1;
            if ((iVar7 - iVar6) + 1 < 10) {
                int local_2c = (iVar6 - iVar7) + 9;
                int iVar9 = local_2c;
                if (iVar6 < local_2c) {
                    iVar9 = local_2c - iVar6;
                    local_2c = iVar6;
                }
                lead_n = p.lm_mult > 0 ? (lead_c - local_2c) / p.lm_mult : 0;
                if (((iVar7 - (lead_c - local_2c)) + 1) < 10)
                    trail_n = p.tm_mult > 0 ? (trail_c - iVar9) / p.tm_mult : 0;
                lead_c = lead_n * p.lm_mult;
                trail_c = trail_n * p.tm_mult;
                if (lead_c + trail_c > sizx) trail_c = sizx - lead_c;
                stored = sizx - lead_c - trail_c;
                if (stored < 0) stored = 0;
            }
        }
        comp_bits += 8 + stored * bpp;
    }
    int do_cmp = (sizx >= 10 && comp_bits <= raw_bits) ? 1 : 0;
    if (sizx < 10) g.n_small_uncompressed++;

    p.ctrl = compute_ctrl(bpp, p.lm, p.tm, do_cmp);
    if (p.ctrl_zero) p.ctrl &= 0x0fff;  /* zero the bpp nibble, preserve LM/TM/CMP */

    return p;
}

/* =========================================================================
 * Encode one image row to IRW bit stream
 * ========================================================================= */

static void encode_row(uint8_t *row, int w, int sizx, int bpp,
                       int lm_mult, int tm_mult, int *running_lead)
{
    int lim = sizx;
    if (lim < 1) lim = 1;

    int lead = 0, trail = 0, lead_done = 0;
    for (int x = 0; x < lim; x++) {
        uint8_t px = (x < w) ? row[x] : 0;
            if (!lead_done) {
                if (lead == 120) {
                    lead_done = 1;
                } else if (px == 0) {
                    lead++;
                } else {
                    lead_done = 1;
                }
            } else if (sizx - 120 < x) {
                if (px == 0) trail++;
                else trail = 0;
            }
    }

    /*
     * LOADW _packbits: per-row lead, no running minimum.
     * FUN_1000_6f20 second pass computes each row's lead_n directly.
     *
     * lead_n = min(lead / lm_mult, 15)
     * trail_n = min(trail / tm_mult, 15)
     * lead_c = lead_n * lm_mult (clamped to sizx)
     * trail_c = trail_n * tm_mult (clipped if lead_c+trail_c > sizx)
     * stored = max(0, sizx - lead_c - trail_c)
     */
    int lead_n = lead / lm_mult;
    if (lead_n > 15) lead_n = 15;
    int lead_c = lead_n * lm_mult;
    if (lead_c > sizx) lead_c = sizx;

    int trail_n = trail / tm_mult;
    if (trail_n > 15) trail_n = 15;
    int trail_c = trail_n * tm_mult;
    if (lead_c + trail_c > sizx) trail_c = sizx - lead_c;
    int stored = sizx - lead_c - trail_c;
    if (stored < 0) stored = 0;

    /* FUN_1000_6f20 second pass: minimum 10 stored pixels.
     * Exact algorithm from Ghidra decompilation:
     *   iVar6 = lead_c
     *   iVar7 = sizx - trail_c - 1  (= -1 - (trail_c - sizx))
     *   if ((iVar7 - iVar6) + 1 < 10) { // stored < 10
     *       local_2c = iVar6 - iVar7 + 9  (= need)
     *       iVar9 = local_2c
     *       if (iVar6 < local_2c) { iVar9 = local_2c - iVar6; local_2c = iVar6; }
     *       lead_n = (lead_c - local_2c) / lm_mult
     *       if ((iVar7 - lead_c + local_2c) + 1 < 10)
     *           trail_n = (trail_c - iVar9) / tm_mult
     *   } */
    if (stored < 10) {
        int iVar6 = lead_c;
        int iVar7 = sizx - trail_c - 1;
        if ((iVar7 - iVar6) + 1 < 10) {
            int local_2c = (iVar6 - iVar7) + 9;
            int iVar9 = local_2c;
            if (iVar6 < local_2c) {
                iVar9 = local_2c - iVar6;
                local_2c = iVar6;
            }
            lead_n = lm_mult > 0 ? (lead_c - local_2c) / lm_mult : 0;
            if (((iVar7 - (lead_c - local_2c)) + 1) < 10)
                trail_n = tm_mult > 0 ? (trail_c - iVar9) / tm_mult : 0;
            lead_c = lead_n * lm_mult;
            trail_c = trail_n * tm_mult;
            if (lead_c + trail_c > sizx)
                trail_c = sizx - lead_c;
            stored = sizx - lead_c - trail_c;
            if (stored < 0) stored = 0;
        }
    }

    uint8_t header = (uint8_t)((trail_n << 4) | (lead_n & 0xf));
    irw_write_byte(header);

    for (int i = 0; i < stored; i++) {
        int px_idx = lead_c + i;
        uint8_t px = (px_idx < w) ? row[px_idx] : 0;
        irw_write_bits(px, bpp);
    }
}

static uint8_t zero_row_buf[4096];

/* =========================================================================
 * RLC (Run-Length Code) encoder for LOAD.EXE 4-color images
 *
 * Encodes 8-bit pixel data into 2bpp RLE format:
 *   [1][rrrrr][cc]  = run of N pixels of 2-bit color cc
 *     r=0   → 68 pixels
 *     r=1-31 → 4-34 pixels (= r+3)
 *   [00][c2][c1][c0] = 3 literal 2-bit pixels (c0,c1,c2)
 *
 * The encoder reads stride-width 8-bit pixels, reduces to 2bpp
 * (low 2 bits), and produces RLC-compressed bytes to the IRW.
 * ========================================================================= */

static void rlc_encode(uint8_t *pix, int w, int h, int stride) {
    /* Convert row to 2bpp pixels, then RLE encode */
    int total_pixels = w * h;
    uint8_t *p2 = (uint8_t*)malloc(total_pixels);
    for (int y = 0; y < h; y++) {
        uint8_t *row = pix + y * stride;
        for (int x = 0; x < w; x++)
            p2[y * w + x] = row[x] & 3;
    }
    int pos = 0;
    while (pos < total_pixels) {
        uint8_t cur = p2[pos];
        int run = 0;
        while (pos + run < total_pixels && p2[pos + run] == cur)
            run++;
        if (run >= 4) {
            while (run >= 4) {
                int this_run;
                if (run >= 68) {
                    this_run = 68;
                } else if (run > 34) {
                    this_run = 34;
                } else {
                    this_run = run;
                }
                int r = this_run >= 68 ? 0 : this_run - 3;
                irw_write_byte(0x80 | ((r & 0x1f) << 2) | (cur & 3));
                pos += this_run;
                run -= this_run;
            }
            /* Any remainder < 4 falls through to the literal branch next iteration */
        } else {
            int remaining = total_pixels - pos;
            int n_lit = remaining >= 3 ? 3 : remaining;
            uint8_t lit_byte = 0;
            for (int li = 0; li < n_lit; li++)
                lit_byte |= (p2[pos + li] << (li * 2));
            irw_write_byte(lit_byte);
            pos += n_lit;
        }
    }
    free(p2);
}

/* =========================================================================
 * Encode one image to IRW
 * ========================================================================= */

static uint32_t encode_image(ImgFile *img, IMG_REC *rec, CompParams *cp, int bpp) {
    irw_align();
    uint32_t sag = g.irw_bit;
    uint8_t *pix = img_pixels(img, rec);
    int img_stride = IMG_STRIDE(rec->w);
    int sizx = cp->sizx;
    if (sizx < 1) sizx = 1;

    /* LOADW _do_sclpad: create internal buffer with stride = SIZX.
     * Pixel data copied from IMG buffer, zero-padded beyond rec->w. */
    int scl_stride = sizx;
    int rows = cp->sizy;
    if (rows < 1) rows = 1;
    uint8_t *scl_buf = NULL;
    if (g.zon && rows > 0) {
        scl_buf = (uint8_t*)calloc((size_t)scl_stride * rows, 1);
        for (int y = 0; y < rows && y < rec->h; y++) {
            uint8_t *src = pix + y * img_stride;
            uint8_t *dst = scl_buf + y * scl_stride;
            int copy = scl_stride < img_stride ? scl_stride : img_stride;
            memcpy(dst, src, copy);
        }
    }

    int running_lead = cp->lookahead_lead;

    /*
     * CMP=0 raw pixel mode:
     *  - /P flag: uses OUT_STRIDE(w) (4-byte aligned stride)
     *  - Without /P: uses rec->w (tight packing)
     *  - XON mode: BOTH CMP=0 and CMP=1 use OUT_STRIDE(w + XON) as the output width.
     *    This matches LOADW's behavior (confirmed via BB.LOD SAG cascade fix).
     *    LOADW tests: ewing1 (w=24, XON) CMP=0 output = 28 * 34 * 6 bits.
     *    Without OUT_STRIDE: would be 25 * 34 * 6 bits (wrong — SAG cascade).
     *
     * For CMP=1 compressed mode:
     *   encode_row uses sizx = scl_stride = cp->sizx, which for XON mode is
     *   OUT_STRIDE(OUT_STRIDE(w) + 1) = OUT_STRIDE(w + 1) for stride-aligned widths.
     *   (XON applied BEFORE stride alignment.)
     */
    int do_cmp = (cp->ctrl & 0x80) ? 1 : 0;

    /* RLC mode: use 2bpp run-length encoding for legacy DMA1 images */
    if (g.rlc) {
        rlc_encode((g.zon && do_cmp) ? NULL : pix, rec->w, rec->h, img_stride);
        free(scl_buf);
        return sag;
    }

    for (int y = 0; y < rows; y++) {
        uint8_t *row = (g.zon && do_cmp) ? scl_buf + y * scl_stride : pix + y * img_stride;
        if (g.zon && do_cmp) {
            encode_row(row, scl_stride, scl_stride, bpp, cp->lm_mult, cp->tm_mult, &running_lead);
        } else {
            /* LOADW clamps the image width to a minimum of 3 (FUN_1000_550a:
             * "if (w < 3) w = 3;"), so CMP=0 output width is always
             * OUT_STRIDE(rec->w) — not raw rec->w. Without /P modern mode this
             * is max(w,3); with /P it is 4-byte aligned. */
            int zw = g.old_mode ? IMG_STRIDE(rec->w) : OUT_STRIDE(rec->w);
            if (g.xon && (!g.zon || !do_cmp)) zw = OUT_STRIDE(rec->w + 1);
            if (zw < 1) zw = 1;
            for (int x = 0; x < zw; x++)
                irw_write_bits(x < rec->w && (!g.load2 || y < rec->h) ? row[x] : 0, bpp);
        }
    }

    free(scl_buf);
    return sag;
}

/* =========================================================================
 * Encode one scaled-sub-image row to IRW bit stream
 * ========================================================================= */

static uint32_t encode_scaled(ImgFile *img, IMG_REC *rec, int bpp, int denom) {
    int sw = rec->w / denom;
    int sh = rec->h / denom;
    if (sw < 1) sw = 1;
    if (sh < 1) sh = 1;

    int stride = IMG_STRIDE(rec->w);
    uint8_t *pix = img_pixels(img, rec);
    uint8_t *sbuf = (uint8_t*)calloc(sw, 1);
    irw_align();
    uint32_t sag = g.irw_bit;

    for (int y = 0; y < sh; y++) {
        int src_y = y * denom;
        uint8_t *src_row = pix + src_y * stride;
        for (int x = 0; x < sw; x++) {
            int src_x = x * denom;
            sbuf[x] = src_row[src_x];
        }
        for (int x = 0; x < sw; x++)
            irw_write_bits(sbuf[x], bpp);
    }
    free(sbuf);
    return sag;
}

/* =========================================================================
 * TBL/PAL/GLO output
 * ========================================================================= */

static void write_tbl_header(FILE *fp) {
    fprintf(fp, "\t.DATA\r\n");
}

static void write_pal_header(FILE *fp) {
    if (g.old_mode)
        fprintf(fp, "\t.FILE 'imgpal.asm'\r\n");
    else
        fprintf(fp, "\t.FILE \"imgpal.asm\"\r\n");
    fprintf(fp, "\t.OPTION B,D,L,T\r\n");
    fprintf(fp, "\r\n");
    fprintf(fp, "\t.include imgtbl.glo\r\n");
    fprintf(fp, "\t.DATA\r\n");
    fprintf(fp, "\t.even\r\n\r\n");
}

static int ihdr_has(int field) {
    for (int i = 0; i < g.n_ihdr; i++)
        if (g.ihdr[i].field == field) return 1;
    return 0;
}

/* /A: palettes already in IMGPAL.ASM are not written again, and one blank line
 * separates the new ones from the old */
static char **old_pals;
static int n_old_pals, pal_need_sep;

static void read_old_pals(FILE *fp) {
    char line[256];
    long size;
    fseek(fp, 0, SEEK_SET);
    while (fgets(line, sizeof line, fp)) {
        size_t n = strcspn(line, ":\r\n");
        if (n == 0 || line[n] != ':' || line[0] == '\t' || line[0] == ' ') continue;
        line[n] = 0;
        old_pals = realloc(old_pals, (n_old_pals + 1) * sizeof *old_pals);
        if (!old_pals || !(old_pals[n_old_pals] = strdup(line))) die("out of memory");
        n_old_pals++;
    }
    fseek(fp, 0, SEEK_END);
    size = ftell(fp);
    pal_need_sep = size > 0;
}

static int pal_in_old_file(const char *name) {
    for (int i = 0; i < n_old_pals; i++)
        if (!strcmp(old_pals[i], name)) return 1;
    return 0;
}

static void write_palette(PaletteEntry *pe, ImgFile *img, int palnum, int actual_idx) {
    if (pe->written) return;
    pe->written = 1;

    if (actual_idx < 0 || actual_idx >= img->n_palettes) return;
    PAL_REC *prec = &img->pals[actual_idx];
    uint16_t *colors = img_pal_colors(img, prec);
    if (!colors) return;

    FILE *fp = g.pal_fp;
    if (!fp) return;
    if (pal_in_old_file(pe->name)) goto globals;
    if (pal_need_sep) {
        fprintf(fp, "\r\n");
        pal_need_sep = 0;
    }
    fprintf(fp, "%s:\r\n", pe->name);
    if (g.old_mode && !g.intel_hex)
        fprintf(fp, "\t.word\t%3d\r\n", pe->numc);
    else if (g.old_mode)
        fprintf(fp, "\t.word    %2d\r\n", pe->numc);
    else
        fprintf(fp, "\t.word\t%3d\r\n", pe->numc);

    int per_line = 8;
    const char *word_pre = (g.old_mode && !g.intel_hex) ? "\t.word\t" : (g.old_mode ? "\t.word   " : "\t.word\t");
    for (int i = 0; i < pe->numc; i++) {
        if (i % per_line == 0) fprintf(fp, "%s", word_pre);
        uint16_t v = colors[i];
        if (g.old_mode && !g.intel_hex)
            fprintf(fp, ">%X", v);
        else if (v < 0x10)
            fprintf(fp, "%02XH", v);
        else if (v < 0x100)
            fprintf(fp, "%03XH", v);
        else if (v < 0x1000)
            fprintf(fp, "%04XH", v);
        else
            fprintf(fp, "%05XH", v);
        if (i % per_line == per_line-1 || i == pe->numc-1)
            fprintf(fp, "\r\n");
        else
            fprintf(fp, ",");
    }

    /* Palette file blank line separator between entries */
    if (g.pal_fp)
        fprintf(g.pal_fp, "\r\n");

globals:
    if (g.glo_fp && g.load2 && g.glo_on && strcmp(g.glo_file, g.main_glo_path)) {
        FILE *m = fopen(g.main_glo_path, "a");
        if (m) { fprintf(m, "\t.globl\t%s\r\n", pe->name); fclose(m); }
    } else if (g.glo_fp)
        fprintf(g.glo_fp, "\t.globl\t%s\r\n", pe->name);
}

/* Get the value for an IHDR field for a given scale */
static int get_ihdr_word_value(ImageEntry *ie, int field, int denom) {
    int sanix = ie->anix / denom;
    int saniy = ie->aniy / denom;
    int ssizx = ie->sizx / denom;
    int ssizy = ie->sizy / denom;

    switch (field) {
    case IHDR_SIZX: return ssizx;
    case IHDR_SIZY: return ssizy;
    case IHDR_ANIX: return sanix;
    case IHDR_ANIY: return saniy;
    case IHDR_PWRD1: return ie->pwrd1;
    case IHDR_PWRD2: return ie->pwrd2;
    case IHDR_PWRD3: return ie->pwrd3;
    /* PT IHDR fields: LOADW tries shared PTTBL header fields first, then own entry's
     * box[0]/box[1] fields as fallback (when header fields are all zero).
     * When g.ite_pttbl is set, use own entry fields per IT.EXE (itimg.asm:2338-2351). */
     case IHDR_PT0X: { if (ie->ite_pttbl) { if (!ie->pttbl) return -1; return (int16_t)ie->pttbl->flags; } PTTBL *p = ie->pttbl_pt0x ? ie->pttbl_pt0x : ie->pttbl; if (!p) return -1; return (int16_t)((uint16_t)(uint8_t)p->cbox.x | ((uint16_t)(uint8_t)p->cbox.y << 8)); }
    case IHDR_PT2X: {
        if (ie->pttbl && g.ite_pttbl) return (int)ie->pttbl->X;
        if (ie->pttbl_shared && ie->pttbl_shared->x2) return (int)ie->pttbl_shared->x2;
        if (ie->pttbl) return (int)ie->pttbl->id;
        return -1;
    }
    case IHDR_PT2Y: {
        if (ie->pttbl && g.ite_pttbl) return (int)ie->pttbl->Y;
        if (ie->pttbl_shared && ie->pttbl_shared->x3) return (int)ie->pttbl_shared->x3;
        if (ie->pttbl) return (int)(int8_t)ie->pttbl->box[0].x;
        return -1;
    }
    case IHDR_PT3X: {
        if (ie->pttbl && g.ite_pttbl) return (int)ie->pttbl->Z;
        if (ie->pttbl_shared && ie->pttbl_shared->X) return (int)ie->pttbl_shared->X;
        if (ie->pttbl) return (int)(int8_t)ie->pttbl->box[0].w;
        return 0;
    }
    case IHDR_PT3Y: {
        if (g.load2 && !g.ite_pttbl) return ie->box_entry ? (int)ie->box_entry->id : 0;
        if (ie->box_entry) return (int)ie->box_entry->id;
        if (ie->pttbl && g.ite_pttbl) return (int)ie->pttbl->id;
        if (ie->pttbl_shared && ie->pttbl_shared->Y) return (int)ie->pttbl_shared->Y;
        if (ie->pttbl) return (int)(int8_t)ie->pttbl->box[1].x;
        return 0;
    }
    case IHDR_PT5X: return 0;
    default: return -1;
    }
}

/* Section base bit offset for ***> address changes */
static uint32_t section_base_bit = 0;

/* /SEQ: animation sequence tables, as Williams' WWFLD wrote them.  Images named
 * <seq><two digits>[letter] form sequence <seq>: a .long 0, then one entry per
 * frame number from 1 up to the highest, 0 where there is no such image. */
static int want_seq;
static char (*seq_names)[64];
static int n_seq_names;

static void seq_collect(const char *s) {
    while (*s) {
        while (*s == ' ' || *s == '\t' || *s == ',') s++;
        char nm[64];
        int n = 0;
        while (*s && !strchr(" \t,\r\n:*;", *s)) {
            if (n < 63) nm[n++] = *s;
            s++;
        }
        nm[n] = 0;
        while (*s && *s != ',') s++;      /* options after the name */
        if (!n) continue;
        seq_names = realloc(seq_names, (n_seq_names + 1) * sizeof *seq_names);
        if (!seq_names) die("out of memory");
        strcpy(seq_names[n_seq_names++], nm);
    }
}

/* length of the sequence name and the frame number, 0 if the name has none */
static int seq_split(const char *nm, int *frame) {
    int n = (int)strlen(nm);
    if (n && isalpha((unsigned char)nm[n - 1])) n--;
    if (n < 3 || !isdigit((unsigned char)nm[n - 1]) || !isdigit((unsigned char)nm[n - 2])) return 0;
    *frame = (nm[n - 2] - '0') * 10 + (nm[n - 1] - '0');
    return n - 2;
}

static void seq_write(const char *path) {
    FILE *fp = fopen(path, "w");
    if (!fp) die("cannot create: %s", path);
    for (int i = 0; i < n_seq_names; i++) {
        int frame, f, len = seq_split(seq_names[i], &frame), max = 0, seen = 0;
        const char *at[100] = {0};
        if (!len) continue;
        for (int j = 0; j < n_seq_names; j++) {
            if (seq_split(seq_names[j], &f) != len || strncmp(seq_names[i], seq_names[j], len)) continue;
            if (j < i) { seen = 1; break; }
            at[f] = seq_names[j];
            if (f > max) max = f;
        }
        if (seen || !max) continue;
        fprintf(fp, "%.*s:\r\n\t.long 0\r\n", len, seq_names[i]);
        for (f = 1; f <= max; f++)
            fprintf(fp, "%s%s%s", (f - 1) % 8 ? "," : "\t.long ", at[f] ? at[f] : "0",
                    f % 8 == 0 || f == max ? "\r\n" : "");
        fprintf(fp, "\r\n");
    }
    fclose(fp);
}

/* Write one image entry to TBL file, following the IHDR> directive exactly.
 * Fields are output in IHDR order. SZ_W fields are comma-separated on .word lines;
 * SZ_L fields get their own .long line. The line breaks follow the IHDR spec:
 * consecutive SZ_W fields share a line, SZ_L fields force a new line.
 * All skipped fields (PAL when POF>) are omitted entirely. */
/* /LOAD2: a name already in the current table file is not listed again, though its
 * data is still written (LOAD2.EXE warns about "images named [X]" in several libraries) */
static int load2_listed(const char *table, const char *name) {
    static char **seen;
    static int n;
    static char cur[MAX_PATH];
    if (strcmp(cur, table)) {
        while (n) free(seen[--n]);
        snprintf(cur, sizeof cur, "%s", table);
    }
    for (int i = 0; i < n; i++)
        if (!strcmp(seen[i], name)) return 1;
    seen = realloc(seen, (n + 1) * sizeof *seen);
    if (!seen || !(seen[n] = strdup(name))) die("out of memory");
    n++;
    return 0;
}

static void write_image_fields(FILE *fp, ImageEntry *ie);

static void write_image_tbl(FILE *fp, ImageEntry *ie) {
    if (ie->part_count) fprintf(fp, "\t.word\t%d\r\n", ie->part_count);
    fprintf(fp, "%s:\r\n", ie->name);
    write_image_fields(fp, ie);
    if (ie->has_cbox)
        fprintf(fp, "\t.word\t%d,%d,%d,%d\r\n", ie->cbox_x, ie->cbox_y, ie->cbox_w, ie->cbox_h);

    /* further parts carry only size, anim point, address and DMA control */
    if (ie->part_count > 1) {
        IhdrField all[sizeof g.ihdr / sizeof g.ihdr[0]];
        int n_all = g.n_ihdr, n = 0;
        memcpy(all, g.ihdr, sizeof all);
        for (int i = 0; i < n_all; i++) {
            int f = all[i].field;
            if (f == IHDR_SIZX || f == IHDR_SIZY || f == IHDR_ANIX || f == IHDR_ANIY
                    || f == IHDR_SAG || f == IHDR_CTRL)
                g.ihdr[n++] = all[i];
        }
        g.n_ihdr = n;
        for (int k = 0; k < ie->part_count - 1; k++) {
            ImageEntry p = *ie;
            p.sizx = ie->part[k].sizx;   p.sizy = ie->part[k].sizy;
            p.anix = ie->part[k].anix;   p.aniy = ie->part[k].aniy;
            p.sag = ie->part[k].sag;     p.ctrl = ie->part[k].ctrl;
            p.sag_is_cached = ie->part[k].sag_is_cached;
            write_image_fields(fp, &p);
        }
        memcpy(g.ihdr, all, sizeof all);
        g.n_ihdr = n_all;
    }
}

static void write_image_fields(FILE *fp, ImageEntry *ie) {

    int have_pal = (g.pon && ie->pal_name[0]);

    for (int i = 0; i < g.n_ihdr; i++) {
        int f = g.ihdr[i].field;
        FieldSize sz = g.ihdr[i].size;

        /* Skip PAL entirely when POF> active */
        if (f == IHDR_PAL && !g.pon) continue;

        if (sz == SZ_L) {
            if (g.old_mode && !g.intel_hex)
                fprintf(fp, "\t.long\t");
            else
                fprintf(fp, "\t.long   ");
            if (f == IHDR_SAG) {
                uint32_t base = g.base_addr;
                if (g.dual_bank) {
                    if (g.load2) base += (uint32_t)g.bank * 0x4000000u - 0x2000000u;
                    else {
                        int dbank = g.base_addr >= 0x2000000 ? (int)((g.base_addr - 0x2000000) / 0x4000000) : 0;
                    base += (uint32_t)dbank * 0x2000000;
                    }
                }
                /* Check if PAL:L immediately follows (combine for normal, separate for /OLD) */
                int next_is_pal = 0;
                for (int ni = i + 1; ni < g.n_ihdr; ni++) {
                    int nf = g.ihdr[ni].field;
                    if (nf == IHDR_PAL && !g.pon) continue;
                    if (nf == IHDR_PAL && g.ihdr[ni].size == SZ_L) next_is_pal = 1;
                    break;
                }
                const char *hx = g.old_mode && !g.intel_hex ? ">%X" : (g.intel_hex ? "0%xH" : "0%xH");
                const char *hx_comma = g.old_mode && !g.intel_hex ? ">%X," : (g.intel_hex ? "0%xH," : "0%xH,");
                if (next_is_pal && g.old_mode && !g.sagpal_combined) {
                    /* /OLD: SAG and PAL on separate .long lines (Trog style) */
                    if (ie->sag_is_cached)
                        fprintf(fp, hx, ie->sag);
                    else
                        fprintf(fp, hx, base + (ie->sag - section_base_bit));
                    fprintf(fp, "\r\n");
                } else if (next_is_pal) {
                    /* Combined: SAG and PAL on one line (normal mode or NARC /OLD) */
                    if (ie->sag_is_cached) {
                        if (have_pal)
                            fprintf(fp, hx_comma, ie->sag);
                        else
                            fprintf(fp, hx_comma, ie->sag);
                    } else {
                        if (have_pal)
                            fprintf(fp, hx_comma, base + (ie->sag - section_base_bit));
                        else
                            fprintf(fp, hx_comma, base + (ie->sag - section_base_bit));
                    }
                    if (have_pal)
                        fprintf(fp, "%s\r\n", ie->pal_name);
                    else
                        fprintf(fp, "-1\r\n");
                    /* Skip PAL field after combining */
                    for (int ni = i + 1; ni < g.n_ihdr; ni++) {
                        if (g.ihdr[ni].field == IHDR_PAL) { i = ni; break; }
                    }
                } else {
                    /* SAG only (no PAL after it) */
                    if (ie->sag_is_cached)
                        fprintf(fp, hx, ie->sag);
                    else
                        fprintf(fp, hx, base + (ie->sag - section_base_bit));
                    fprintf(fp, "\r\n");
                }
            } else if (f == IHDR_PAL) {
                if (have_pal)
                    fprintf(fp, "%s\r\n", ie->pal_name);
                else
                    fprintf(fp, "-1\r\n");
            } else {
                fprintf(fp, "-1\r\n");
            }
        } else {
            /* SZ_W field: output values comma-separated on one .word line.
             * Peek ahead: find the run of consecutive SZ_W fields (skipping
             * PAL when POF> active), then output them all on one line with
             * per-field formatting. */
            int n = 0;
            int vals[32];
            int is_ctrl[32];
            int j = i;
            while (j < g.n_ihdr) {
                int fj = g.ihdr[j].field;
                FieldSize szj = g.ihdr[j].size;
                if (fj == IHDR_PAL && !g.pon) { j++; continue; }
                if (szj != SZ_W) break;
                is_ctrl[n] = (fj == IHDR_CTRL);
                vals[n] = is_ctrl[n] ? (int)(int16_t)ie->ctrl : get_ihdr_word_value(ie, fj, 1);
                n++;
                j++;
                if (n >= 32) break;
            }
            if (n > 0) {
                if (g.old_mode && !g.intel_hex)
                    fprintf(fp, "\t.word\t");
                else
                    fprintf(fp, "\t.word   ");
                for (int k = 0; k < n; k++) {
                    if (k > 0) fputc(',', fp);
                    if (is_ctrl[k])
                        fprintf(fp, "0%xH", vals[k]);
                    else
                        fprintf(fp, "%d", vals[k]);
                }
                fprintf(fp, "\r\n");
            }
            i = j - 1;
        }
    }

}

/* /LOAD2: ".globl palette" once in each GLO> file */
static void glo_palette(const char *name) {
    static char (*seen)[MAX_PATH + PAL_NAME_LEN + 1];
    static int n, cap;
    char key[MAX_PATH + PAL_NAME_LEN + 1];
    snprintf(key, sizeof key, "%s\n%.*s", g.glo_file, PAL_NAME_LEN, name);
    for (int i = 0; i < n; i++)
        if (!strcmp(seen[i], key)) return;
    if (n == cap) {
        cap = cap ? cap * 2 : 256;
        seen = realloc(seen, cap * sizeof *seen);
        if (!seen) die("out of memory");
    }
    strcpy(seen[n++], key);
    fprintf(g.glo_fp, "\t.globl\t%s\r\n", name);
}

/* /LOAD2: one copy of a background palette however many backgrounds use it */
static int bgnd_pal_seen(const char *name) {
    static char **seen;
    static int n;
    for (int i = 0; i < n; i++)
        if (!strcmp(seen[i], name)) return 1;
    seen = realloc(seen, (n + 1) * sizeof *seen);
    if (!seen || !(seen[n] = strdup(name))) die("out of memory");
    n++;
    return 0;
}

        static void write_global(const char *name) {
     if (!g.glo_fp) return;
     fprintf(g.glo_fp, "\t.%s\t%s\r\n",
             strcmp(name, "ENDMARKER") == 0 ? "global" : "globl", name);
 }

/* =========================================================================
 * LOD parser
 * ========================================================================= */

typedef struct {
    char     imgpath[MAX_PATH];
    ImgFile  *imgfile;
} CurrentImg;

static void parse_ihdr(const char *line) {
    g.n_ihdr = 0;
    const char *p = line + 5;
    while (*p && g.n_ihdr < IHDR_MAX) {
        char fname[32] = {0};
        char fsize[4] = {0};
        int fi = 0, si = 0;
        while (*p && *p != ':') fname[fi++] = (char)toupper((unsigned char)*p++);
        if (*p == ':') p++;
        while (*p && *p != ',' && *p != '\r' && *p != '\n') fsize[si++] = *p++;
        if (*p == ',') p++;

        IhdrField *f = &g.ihdr[g.n_ihdr];
        if (!strcmp(fname, "SIZX")) f->field = IHDR_SIZX;
        else if (!strcmp(fname, "SIZY")) f->field = IHDR_SIZY;
        else if (!strcmp(fname, "SAG"))  f->field = IHDR_SAG;
        else if (!strcmp(fname, "CTRL")) f->field = IHDR_CTRL;
        else if (!strcmp(fname, "ANIX")) f->field = IHDR_ANIX;
        else if (!strcmp(fname, "ANIY")) f->field = IHDR_ANIY;
        else if (!strcmp(fname, "PAL"))  f->field = IHDR_PAL;
        else if (!strcmp(fname, "ALT"))  f->field = IHDR_ALT;
        else if (!strcmp(fname, "PWRD1")) f->field = IHDR_PWRD1;
        else if (!strcmp(fname, "PWRD2")) f->field = IHDR_PWRD2;
        else if (!strcmp(fname, "PWRD3")) f->field = IHDR_PWRD3;
        else if (!strcmp(fname, "PT3Y"))  f->field = IHDR_PT3Y;
        else if (!strncmp(fname, "PT", 2)) {
            int pt_idx = fname[2] - '0';
            int is_y = (fname[3] == 'Y');
            if (pt_idx >= 0 && pt_idx <= 5)
                f->field = IHDR_PT0X + pt_idx * 2 + (is_y ? 1 : 0);
            else
                f->field = IHDR_PT0X;
        }
        else { p++; continue; }

        if (fsize[0] == 'B') f->size = SZ_B;
        else if (fsize[0] == 'L') f->size = SZ_L;
        else f->size = SZ_W;

        g.n_ihdr++;
    }
}

static void parse_addr(const char *line) {
    unsigned long addr = 0, end = 0;
    int bank = 0;
    g.has_bank = 0;
    /* LOD syntax is `***> addr[,bank]` (the second field is the bank number,
     * written to IRW header offset 0x3C). */
    {
        const char *p = line + 4;
        while (*p == ' ' || *p == '\t') p++;
        char *endp = NULL;
        addr = strtoul(p, &endp, 16);
        while (endp && (*endp == ' ' || *endp == '\t')) endp++;
        if (endp && *endp == ',') {
            bank = (int)strtol(endp + 1, NULL, 10);
            g.has_bank = 1;
        }
    }
    fprintf(stderr, "PARSE_ADDR: line=[%s] addr=0x%lx end=0x%lx bank=%d\n", line+4, addr, end, bank);
    g.base_addr = (uint32_t)addr;
    g.end_addr = (uint32_t)end;
    g.bank = bank;
    /* IRW is continuous; SAG = base + (irw_bit - section_base_bit).
     * Each ***> saves the current irw_bit as the section base. */
    section_base_bit = g.irw_bit;
}

/* Find palette by adjusting for defaults */
static PAL_REC* find_user_palette(ImgFile *img, int stored_palnum) {
    int idx = stored_palnum;
    if (idx >= NUMDEFPAL && idx < img->n_palettes)
        idx -= NUMDEFPAL;
    if (idx < 0 || idx >= img->n_palettes)
        return NULL;
    return &img->pals[idx];
}

/* /B: bits per pixel from the palette's declared size, 0 if not asked or unknown */
static int palette_bpp(ImgFile *img, int stored_palnum) {
    if (!g.bpp_from_pal) return 0;
    PAL_REC *p = find_user_palette(img, stored_palnum);
    return p && p->bitspix >= 1 && p->bitspix <= 8 ? p->bitspix : 0;
}

/* MON>/BON>: an image's point table entry.  The table follows the palette
 * records (three default palettes are not stored) and the sequences and scripts,
 * each a 98-byte header with num 18-byte entries. */
static PTTBL *box_entry(ImgFile *img, int num) {
    if (num < 0 || img->norm_images) return NULL;
    size_t ofs = (size_t)img->hdr.oset + (size_t)img->hdr.imgcnt * IMG_REC_SIZE;
    if (img->hdr.palcnt > NUMDEFPAL) ofs += (size_t)(img->hdr.palcnt - NUMDEFPAL) * sizeof(PAL_REC);
    for (int i = 0; i < img->hdr.seqcnt + img->hdr.scrcnt; i++) {
        uint16_t entries;
        if (ofs + 98 > img->size) return NULL;
        memcpy(&entries, img->data + ofs + 18, 2);
        ofs += 98 + (size_t)entries * 18;
    }
    ofs += (size_t)num * sizeof(PTTBL);
    return ofs + sizeof(PTTBL) <= img->size ? (PTTBL*)(img->data + ofs) : NULL;
}

static void parse_imglist(const char *line, CurrentImg *cur, int n_scales_override) {
    /* Track image names already processed within the current IMG file.
     * LOADW skips duplicate name references in ---> lines. */
    static char seen_names[4096][64];
    static int n_seen = 0;
    static int line_dedup_start = 0;  /* per-line dedup scope */
    /* Use imgpath (file path string) for identity, not the ImgFile pointer
     * which may be recycled by calloc after free. */
    static char last_imgpath[MAX_PATH] = "";
    if (strcmp(cur->imgpath, last_imgpath) != 0) {
        n_seen = 0;
        strncpy(last_imgpath, cur->imgpath, MAX_PATH-1);
        last_imgpath[MAX_PATH-1] = 0;
    }
    line_dedup_start = n_dedup;
    /* +META suffix cache: GLOBAL — same suffix = same SAG across entire LOD.
     * The +META modifier is a display parameter, independent of which IMG
     * provides the base image (e.g., ELSTP0+STP0L shares SPSTP0+STP0L's SAG). */
    static char sag_suffix_cache[MAX_IMAGES][64];
    static uint32_t sag_suffix_sags[MAX_IMAGES];
    static int n_sag_suffix = 0;

    const char *p = line + 5;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p || *p == '\r' || *p == '\n') break;

        char name[64];
        int ni = 0;
        int scale_n = 1;

        while (*p && *p != ':' && *p != '*' && *p != ',' && *p != '\r' && *p != '\n')
            name[ni++] = *p++;
        name[ni] = 0;

        /* Skip duplicate names (LOADW only processes first occurrence per IMG) */
        int dup = 0;
        for (int si = 0; si < n_seen; si++)
            if (strcmp(seen_names[si], name) == 0) { dup = 1; break; }
        if (!dup && n_seen < 4096) strncpy(seen_names[n_seen++], name, MAX_NAME-1);
        if (dup && !g.load2) {   /* LOADW stores a repeated image again, unless CON> finds it */
            while (*p && *p != ',' && *p != '\r' && *p != '\n') p++;
            continue;
        }

        if (*p == ':') { p++; (void)strtol(p, (char**)&p, 16); }
        if (*p == '*') { p++; scale_n = (int)strtol(p, (char**)&p, 10); }
        if (n_scales_override > 0) scale_n = n_scales_override;
        if (g.limit3scales && scale_n > 3) scale_n = 3;

        if (!cur->imgfile) {
            fprintf(stderr, "WARNING: no IMG file loaded for image %s\n", name);
            continue;
        }

        /* NAME+META (e.g. SPSTP0+STP0L): strip +META for IMG lookup and label.
         * LOAD.EXE uses the base name only, treating the suffix as metadata.
         * +META entries sharing the same suffix reuse the first's SAG (size 0). */
        char base_name[64];
        strncpy(base_name, name, 63);
        char *plus = strchr(base_name, '+');
        char suffix[64];
        suffix[0] = 0;
        if (plus) {
            strncpy(suffix, plus, 63);
            *plus = 0;
        }
        /* Check if same +META suffix was already encoded (reuse SAG) */
        int cache_hit = 0;
        uint32_t reuse_sag = 0;
        if (suffix[0]) {
            for (int sci = 0; sci < n_sag_suffix; sci++) {
                if (strcmp(sag_suffix_cache[sci], suffix) == 0) {
                    reuse_sag = sag_suffix_sags[sci];
                    cache_hit = 1;
                    break;
                }
            }
        }
        IMG_REC *rec = NULL;
        for (int i = 0; i < cur->imgfile->n_images; i++) {
            char n[MAX_NAME];
            strncpy(n, cur->imgfile->images[i].name, MAX_NAME-1);
            n[MAX_NAME-1] = 0;
            for (int j = 0; j < MAX_NAME; j++) if (!n[j]) break;
             if (strcmp(n, base_name) == 0)
                 rec = &cur->imgfile->images[i];  /* LOADW uses LAST matching record */
         }
         if (!rec) {
             fprintf(stderr, "WARNING: image %s not found in %s\n", name, cur->imgpath);
             continue;
         }

        /* MON>: one part for each box of the image's point table entry */
        PTTBL *entry = g.mon || g.bon || g.load2 ? box_entry(cur->imgfile, rec->pttblnum) : NULL;
        PTBOX boxes[5];
        int n_boxes = 0;
        for (int k = 0; g.mon && entry && k < 5; k++)
            if (entry->box[k].w || entry->box[k].h) boxes[n_boxes++] = entry->box[k];
        IMG_REC *whole = rec, part_rec;
        uint8_t *whole_pix = img_pixels(cur->imgfile, whole);
        ImageEntry *head = NULL, *ie = NULL;
        if (g.load2 && whole_pix) {
            size_t len = (size_t)IMG_STRIDE(whole->w) * whole->h;
            size_t avail = cur->imgfile->data + cur->imgfile->size - whole_pix;
            if (len > avail) len = avail;
            if (len <= sizeof load_buf) memcpy(load_buf, whole_pix, len);
        }
        int n_parts = n_boxes && whole_pix ? n_boxes : 1;
        const uint8_t *cut_pix[5];
        size_t cut_len[5];
        int n_cut = 0;

        for (int part = 0; part < n_parts; part++) {
        if (n_boxes && whole_pix) {
            int bw = boxes[part].w + 1, bh = boxes[part].h + 1;
            part_rec = *whole;
            part_rec.w = (uint16_t)bw;
            part_rec.h = (uint16_t)bh;
            part_rec.anix = (int16_t)(whole->anix - boxes[part].x);
            part_rec.aniy = (int16_t)(whole->aniy - boxes[part].y);
            /* the second anim point moves with the box; -1 means none */
            if (whole->anix2 != -1) part_rec.anix2 = (int16_t)(whole->anix2 - boxes[part].x);
            if (whole->aniy2 != -1) part_rec.aniy2 = (int16_t)(whole->aniy2 - boxes[part].y);
            part_pix = calloc((size_t)IMG_STRIDE(bw), (size_t)bh);   /* kept: dedup compares it */
            if (!part_pix) die("out of memory");
            /* LOADW does not clip a box to the image: it reads on, into the
             * next row or below the image */
            for (int y = 0; y < bh; y++) {
                size_t from = (size_t)(boxes[part].y + y) * IMG_STRIDE(whole->w) + boxes[part].x;
                if (from + bw <= sizeof load_buf)
                    memcpy(part_pix + y * IMG_STRIDE(bw), load_buf + from, bw);
            }
            cut_pix[n_cut] = part_pix;
            cut_len[n_cut++] = (size_t)IMG_STRIDE(bw) * bh;
            rec = &part_rec;
            part_rec_ptr = rec;
        }

        /* Determine SIZX from PTTBL: SIZX = PTTBL[pttblnum - n_special].BOX[1].W */
        int pttbl_sizx = 0;
        if (!g.load2 && rec->pttblnum >= 0 && cur->imgfile->pttbls) {
            if (rec->pttblnum >= 0 && rec->pttblnum < cur->imgfile->n_pttbls) {
                PTTBL *pt = &cur->imgfile->pttbls[rec->pttblnum];
                /* LOADW uses BOX[1].W (= box[0].w) as compression width.
                 * Minimum 10 pixels: narrower widths disable compression anyway,
                 * and small values from STAND2 special entries (pttblnum=0)
                 * are not meaningful compression windows. */
                int bw = pt->box[0].w;
                if (bw >= 10 && bw < rec->w)
                    pttbl_sizx = bw;
            }
        }

        int bpp;
        if (g.ppp > 0) {
            bpp = g.ppp;
            /* Check if palette has more colors than 2^bpp can address.
             * LOADW outputs CTRL=0 for bpp in TBL but still compresses using
             * the palette's bitspix (not the forced PP bpp). */
            int bpp_overflow = 0;
            PAL_REC *pal_rec = find_user_palette(cur->imgfile, rec->palnum);
            if (pal_rec && pal_rec->numc > 1 && pal_rec->numc <= 256 &&
                (int)pal_rec->numc > (1 << bpp)) {
                bpp_overflow = 1;
                if (pal_rec->bitspix >= 1 && pal_rec->bitspix <= 8 && pal_rec->bitspix > bpp)
                    bpp = pal_rec->bitspix;  /* use palette bitspix for compression, not forced bpp */
                if (g.verbose)
                    fprintf(stderr, "[%s] Can't fit into %d bits per pixel (palette has %d colors).\n",
                            name, g.ppp, pal_rec->numc);
            }
             /* Auto pixel packing: LOADW only reduces bpp below PPP when PPP=0 (auto mode).
               * When PPP>0 forces a specific bpp, it is never reduced — only the
               * bpp overflow check above applies. */
            if (bpp_overflow) bpp |= 0x100;  /* flag for ctrl_zero */
        } else if (g.old_mode) {
            bpp = 8;  /* /OLD mode defaults to 8bpp (LOAD.EXE behavior) */
        } else if (palette_bpp(cur->imgfile, rec->palnum)) {
            bpp = palette_bpp(cur->imgfile, rec->palnum);   /* /B */
        } else {
               /* Auto pixel packing: select bpp per image */
              uint8_t *pix = img_pixels(cur->imgfile, rec);
              if (pix) {
                 int pstride = IMG_STRIDE(rec->w);
                  uint32_t maxpx = 0;
                  for (int y = 0; y < rec->h; y++)
                      for (int x = 0; x < pstride; x++) {
                          uint8_t px = pix[y * pstride + x];
                          if (px > maxpx) maxpx = px;
                      }
                  int per_bpp = bpp_for_max(maxpx);
                  if (per_bpp >= 1 && per_bpp <= 8) bpp = per_bpp;
                  else bpp = g.global_bpp;
                  /* When maxpx exceeds what any reasonable palette can
                   * index (>127, high bit set), the pixel data likely
                   * contains garbage bytes. Cap to palette bitspix. */
                  if (maxpx > 127) {
                      PAL_REC *pal_rec = find_user_palette(cur->imgfile, rec->palnum);
                      if (pal_rec && pal_rec->bitspix >= 1 && pal_rec->bitspix <= 8 &&
                          pal_rec->numc > 1 && pal_rec->numc <= 256 &&
                          (int)maxpx >= (int)pal_rec->numc &&
                          pal_rec->bitspix < bpp) {
                          bpp = pal_rec->bitspix;
                      }
                  }
             } else {
                 bpp = g.global_bpp;
             }
          }
        CompParams cp = analyze_image(cur->imgfile, rec, bpp, pttbl_sizx);

        if (g.n_images >= MAX_IMAGES) die("too many images");
        ie = &g.images[g.n_images++];
        memset(ie, 0, sizeof(*ie));
        /* Use IMG record name (preserving case) for TBL label */
        {
            char n[MAX_NAME];
            strncpy(n, rec->name, MAX_NAME-1);
            n[MAX_NAME-1] = 0;
            strncpy(ie->name, n, MAX_NAME-1);
        }
        ie->anix = rec->anix;
        ie->aniy = rec->aniy;
        ie->w = OUT_STRIDE(rec->w);
        ie->h = rec->h;
        /* TBL SIZX/SIZY: LOADW outputs rec->w/rec->h (with XON) regardless of PTTBL compression width.
         * LOAD.EXE 4.65 (/OLD2) uses stride-aligned width. */
        ie->sizx = (g.old_mode == 2) ? IMG_STRIDE(rec->w) : OUT_STRIDE(rec->w);
        ie->sizy = rec->h;
        if (g.xon) { ie->sizx = OUT_STRIDE(rec->w + 1); ie->sizy++; }
        if (ie->sizx < 1) ie->sizx = 1;
        if (ie->sizy < 1) ie->sizy = 1;
        ie->ctrl = cp.ctrl;
        if (g.verbose && (strcmp(name, "smfirebone3") == 0 || strcmp(name, "smfirebone6") == 0 || strcmp(name, "nback9") == 0)) {
            uint8_t *dpix = img_pixels(cur->imgfile, rec);
            int dstride = IMG_STRIDE(rec->w);
            int dsizx = cp.sizx;
            fprintf(stderr, "\nDBG %s: sizx=%d sizy=%d bpp=%d ctrl=0x%04x lm=%d tm=%d\n",
                    name, dsizx, rec->h, bpp, cp.ctrl, cp.lm, cp.tm);
            int dlead_err[4]={0}, dtrail_err[4]={0};
            for (int dy = 0; dy < cp.sizy; dy++) {
                uint8_t *drow = (dy < rec->h) ? dpix + dy * dstride : NULL;
                int dlead=0, dtrail=0, dlead_done=0;
                for (int dx = 0; dx < dsizx; dx++) {
                    uint8_t dpx = (drow && dx < dstride) ? drow[dx] : 0;
                    if (!dlead_done) {
                        if (dlead == 120) dlead_done = 1;
                        else if (dpx == 0) dlead++;
                        else dlead_done = 1;
                    } else if (dsizx - 120 < dx) {
                        if (dpx == 0) dtrail++;
                        else dtrail = 0;
                    }
                }
                for (int dm = 0; dm < 4; dm++) {
                    int dmult = 1 << dm;
                    int dln = dlead / dmult; if (dln > 15) dln = 15;
                    dlead_err[dm] += dlead - dmult * dln;
                    int dtn = dtrail / dmult; if (dtn > 15) dtn = 15;
                    dtrail_err[dm] += dtrail - dmult * dtn;
                }
                if (dy < 3 || dy >= rec->h-1 || (dy >= rec->h && dy < rec->h+2))
                    fprintf(stderr, "  row%3d: lead=%4d trail=%4d\n", dy, dlead, dtrail);
            }
            fprintf(stderr, "  LEAD_ERR: %d %d %d %d\n", dlead_err[0], dlead_err[1], dlead_err[2], dlead_err[3]);
            fprintf(stderr, "  TRAIL_ERR: %d %d %d %d\n", dtrail_err[0], dtrail_err[1], dtrail_err[2], dtrail_err[3]);
            int dblm=0; for(int dm=1;dm<4;dm++) if(dlead_err[dm]<dlead_err[dblm]) dblm=dm;
            int dbtm=0; for(int dm=1;dm<4;dm++) if(!(dtrail_err[dbtm]<=dtrail_err[dm])) dbtm=dm;
            fprintf(stderr, "  best_lm=%d best_tm=%d\n", dblm, dbtm);
        }
        if (g.verbose && strcmp(name, "dcslogo") == 0) {
            uint8_t *pix = img_pixels(cur->imgfile, rec);
            int stride = IMG_STRIDE(rec->w);
            int sizx = cp.sizx;
            fprintf(stderr, "\n=== dcslogo analyse ===\n");
            int lead_err2[4]={0}, trail_err2[4]={0};
            for (int y = 0; y < rec->h && y < 88; y++) {
                uint8_t *row = pix + y * stride;
                int lead=0, trail=0, lead_done=0;
                for (int x=0; x < sizx; x++) {
                    uint8_t px = (x < stride) ? row[x] : 0;
                    if (!lead_done) {
                        if (lead == 120) {lead_done=1;}
                        else if (px==0) lead++;
                        else lead_done=1;
                    } else if (sizx-120 < x) {
                        if (px==0) trail++;
                        else trail=0;
                    }
                }
                for (int m=0;m<4;m++) {
                    int mult=1<<m;
                    int ln = lead/mult; if(ln>15)ln=15;
                    lead_err2[m] += lead - mult*ln;
                    int tn = trail/mult; if(tn>15)tn=15;
                    trail_err2[m] += trail - mult*tn;
                }
                fprintf(stderr, "row%3d: lead=%4d trail=%4d\n", y, lead, trail);
            }
            fprintf(stderr, "lead_err: %d %d %d %d\n", lead_err2[0],lead_err2[1],lead_err2[2],lead_err2[3]);
            fprintf(stderr, "trail_err: %d %d %d %d\n", trail_err2[0],trail_err2[1],trail_err2[2],trail_err2[3]);
            int best_lm=0;
            for(int m=1;m<4;m++) if(lead_err2[m] < lead_err2[best_lm]) best_lm=m;
            int best_tm=0;
            for(int m=1;m<4;m++) if(trail_err2[m] < trail_err2[best_tm]) best_tm=m;
            fprintf(stderr, "best_lm=%d best_tm=%d\n", best_lm, best_tm);
        }
        ie->n_scales = scale_n;
        ie->pwrd1 = rec->anix2;
        ie->pwrd2 = rec->aniy2;
        ie->pwrd3 = rec->aniz2;
        ie->pt3y = 0;

        /* PT pairs from PTTBL fields or computed from box geometry.
         * PTTBL entries are 12 bytes: three PTBOXes (box[0], box[1], box[2]).
         * LOADW interprets the 12 bytes as 6 int16 fields (x1..z_anipt3)
         * when non-zero, or falls back to box geometry when x1==x2==0.
         * PTTBL index = pttblnum (not adjusted by n_special — the PTTBL
         * array includes entries for all IMG records including !-prefixed). */
        /* Set PTTBL pointers: own entry, shared entries for PT2 and PT0 fields.
          * LOADW allows shared entries even when the own entry is out of bounds
          * (e.g. PTTBL count doesn't include trailing entries past file limit). */
          if (cur->imgfile->pttbls) {
              /* Allow entry if at least the header fields (16 bytes) are within the file.
               * LOADW reads 40-byte structs at 40-byte stride from 12-byte dense data;
               * the tail of the struct (box/cbox at bytes 16-39) may extend past the file
               * but the PT fields (x1/x2/X/Y/Z at bytes 0-15) must be valid. */
              size_t file_size = cur->imgfile->size;
              #define PTTBL_HDR_SIZE 16
               if (rec->pttblnum >= 0 && rec->pttblnum < cur->imgfile->n_pttbls) {
                   size_t entry_off = (uint8_t*)&cur->imgfile->pttbls[rec->pttblnum] - cur->imgfile->data;
                   if (entry_off + PTTBL_HDR_SIZE <= file_size)
                       ie->pttbl = &cur->imgfile->pttbls[rec->pttblnum];
              }
              /* LOADW accesses pttbls[pttblnum-2] and pttbls[pttblnum-3] unconditionally
               * (no >= 2 / >= 3 guard), so pttblnum=0,1 reach into the palette data area
               * before pttbls[0]. Match this behavior: use signed arithmetic to allow
               * negative offsets as long as the result stays within the file buffer. */
              {
                  ptrdiff_t pttbls_off = (uint8_t*)cur->imgfile->pttbls - cur->imgfile->data;
                  ptrdiff_t sh_off  = pttbls_off + (ptrdiff_t)(rec->pttblnum - 2) * (ptrdiff_t)sizeof(PTTBL);
                  ptrdiff_t pt0_off = pttbls_off + (ptrdiff_t)(rec->pttblnum - 3) * (ptrdiff_t)sizeof(PTTBL);
                  if (sh_off >= 0 && sh_off + PTTBL_HDR_SIZE <= (ptrdiff_t)file_size)
                      ie->pttbl_shared = (PTTBL*)(cur->imgfile->data + sh_off);
                  if (pt0_off >= 0 && pt0_off + PTTBL_HDR_SIZE <= (ptrdiff_t)file_size)
                      ie->pttbl_pt0x = (PTTBL*)(cur->imgfile->data + pt0_off);
              }
              if (!ie->pttbl_pt0x) ie->pttbl_pt0x = ie->pttbl_shared ? ie->pttbl_shared : ie->pttbl;
              ie->ite_pttbl = cur->imgfile->ite_pttbl;
          }
        if (ie->pttbl) {
            PTTBL *pt = ie->pttbl;
            PTTBL *pt0 = cur->imgfile->pttbls ? &cur->imgfile->pttbls[0] : NULL;
            /* Read stored PT fields from PTTBL header fields */
                int16_t px1 = pt->x1;
                int16_t px2 = pt->x2;
                int16_t px3 = pt->x3;
                int16_t pax3 = pt->X;
                int16_t pay3 = pt->Y;
                int16_t paz3 = pt->Z;
                
                ie->extra_pts[0] = px1;
                ie->extra_pts[1] = px2;
                ie->extra_pts[2] = px3;
                ie->extra_pts[3] = pax3;
                ie->extra_pts[4] = pay3;
                ie->extra_pts[5] = paz3;
                ie->extra_pts[6] = 0;
                ie->extra_pts[7] = 0;
                ie->n_extra_pts = 6;
                
                /* If stored fields are zero, compute 4 PT pairs from geometry */
                if (px1 == 0 && px2 == 0) {
                    /* PT1 from CBOX */
                    ie->extra_pts[0] = (int)(int8_t)pt->cbox.x - ie->anix + pt->cbox.w;
                    ie->extra_pts[1] = (int)(int8_t)pt->cbox.y - ie->aniy + pt->cbox.h;
                    
                    /* PT2 from shared PTTBL[0] (!STAND2):
                       (BOX[1].W + CBOX.W - CBOX.H - 1, BOX[1].Y - CBOX.W - 1) */
                    ie->extra_pts[2] = pt0->box[0].w + pt0->cbox.w - pt0->cbox.h - 1;
                    ie->extra_pts[3] = pt0->box[0].y - pt0->cbox.w - 1;
                    
                    /* PT3 = (BOX[2].X + 1, ANIY - BOX[1].H + shared_CBOX.H) */
                    ie->extra_pts[4] = pt->box[1].x + 1;
                    ie->extra_pts[5] = ie->aniy - pt->box[0].h + pt0->cbox.h;
                    
                    /* PT4 = (ANIX - BOX[1].W, ANIY - BOX[1].H) */
                    ie->extra_pts[6] = ie->anix - pt->box[0].w;
                    ie->extra_pts[7] = ie->aniy - pt->box[0].h;
                    
                    ie->n_extra_pts = 8;
                }
            }

        /* Palette: stored palnum includes 3 defaults */
        PAL_REC *prec = find_user_palette(cur->imgfile, rec->palnum);
        if (prec && g.pon && (!g.load2 || ihdr_has(IHDR_PAL))) {
            char pname[PAL_NAME_LEN+1];
            strncpy(pname, prec->name, PAL_NAME_LEN);
            pname[PAL_NAME_LEN] = 0;
            for (int j = PAL_NAME_LEN-1; j >= 0; j--) {
                if (!isprint((unsigned char)pname[j]) || pname[j] == ' ') pname[j] = 0;
                else break;
            }
            if (pname[0]) {
                strncpy(ie->pal_name, pname, PAL_NAME_LEN-1);
                int found = 0;
                for (int pi = 0; pi < g.n_palettes; pi++) {
                    if (!strcmp(g.palettes[pi].name, pname)) { found = 1; break; }
                }
                if (!found && g.n_palettes < MAX_PALETTES) {
                    PaletteEntry *pe = &g.palettes[g.n_palettes++];
                    memset(pe, 0, sizeof(*pe));
                    strncpy(pe->name, pname, PAL_NAME_LEN-1);
                    pe->numc = prec->numc;
                    pe->bitspix = prec->bitspix;
                    uint16_t *cols = img_pal_colors(cur->imgfile, prec);
                    if (cols && pe->numc > 0) {
                        pe->colors = (uint16_t*)malloc(pe->numc * sizeof(uint16_t));
                        memcpy(pe->colors, cols, pe->numc * sizeof(uint16_t));
                    }
                    int pal_actual = rec->palnum;
                    if (pal_actual >= NUMDEFPAL && pal_actual < cur->imgfile->n_palettes)
                        pal_actual -= NUMDEFPAL;
                    write_palette(pe, cur->imgfile, rec->palnum, pal_actual);
                }
            }
        }

          /* CON> dedup: check if identical image already encoded */
        int dedup_idx = -1;
         if (g.dedup) {
             uint8_t *pix_data = img_pixels(cur->imgfile, rec);
             int pstride = IMG_STRIDE(rec->w);
             int pix_bytes = pstride * rec->h;
             uint16_t max_val;
             uint16_t ck = loadw_checksum(pix_data, pstride, rec->w, rec->h, &max_val);
             uint16_t ck2 = 0;
             for (int i = 0; i < pix_bytes; i++)
                 ck2 = (uint16_t)(ck2 + pix_data[i]);
              for (int di = 0; di < n_dedup; di++) {
                  if (dedup_table[di].sum == ck && dedup_table[di].max_val == max_val &&
                      dedup_table[di].sizx == cp.sizx && dedup_table[di].sizy == cp.sizy &&
                      dedup_table[di].ctrl == cp.ctrl &&
                      (g.load2 || dedup_table[di].sum2 == ck2) &&
                      (!g.old_mode || dedup_table[di].anix == rec->anix) &&
                     (g.old_mode == 0 || g.old_mode == 2 || dedup_table[di].aniy == rec->aniy)) {
                       /* Verify with byte-per-byte comparison.
                        * Modern mode: allow checksum-only dedup when pix is NULL (original behavior).
                        * /OLD modes: require memcmp — skip on stale pointers (IMG buffer realloc'd). */
                       {
                           int dedup_match = 0;
                           if (g.old_mode) {
                               /* /OLD: require stride/h matching + memcmp */
                               if (dedup_table[di].pix && dedup_table[di].pix_stride == pstride &&
                                   dedup_table[di].pix_h == rec->h) {
                                   int pix_stale = (dedup_table[di].img_data &&
                                                    cur->imgfile && dedup_table[di].img_data != cur->imgfile->data);
                                   if (!pix_stale &&
                                       memcmp(dedup_table[di].pix, pix_data, (size_t)pstride * rec->h) == 0)
                                       dedup_match = 1;
                               }
                           } else {
                               /* Modern: checksum-only (original LOADW behavior, no memcmp needed) */
                               dedup_match = 1;
                           }
                           if (dedup_match) {
                               dedup_idx = di; break;
                           }
                       }
                   }
               }
        }

          if (cache_hit) {
              /* Cache stores final TBL SAG (base + relative); use directly */
              ie->sag = reuse_sag;
              ie->sag_is_cached = 1;
          } else if (dedup_idx >= 0) {
              ie->sag = dedup_table[dedup_idx].sag;
              if (g.verbose)
                  printf("  Checksum match on image [%s] (dedup[%d]: sum=0x%04X max=0x%04X "
                         "sizx=%d sizy=%d ctrl=0x%04X sum2=0x%04X)\n",
                         name, dedup_idx,
                         dedup_table[dedup_idx].sum, dedup_table[dedup_idx].max_val,
                         dedup_table[dedup_idx].sizx, dedup_table[dedup_idx].sizy,
                         dedup_table[dedup_idx].ctrl, dedup_table[dedup_idx].sum2);
          } else {
              ie->sag = encode_image(cur->imgfile, rec, &cp, bpp & 0xff);
              /* Cache final TBL SAG (base + relative) for same-suffix reuse.
               * Stores the full output value so cache hits in different
               * ***> sections get the correct base address. */
              if (suffix[0] && n_sag_suffix < MAX_IMAGES) {
                  strncpy(sag_suffix_cache[n_sag_suffix], suffix, 63);
                  sag_suffix_sags[n_sag_suffix] = g.base_addr + (ie->sag - section_base_bit);
                  n_sag_suffix++;
              }
              if (g.dedup && n_dedup < MAX_DEDUP) {
                uint8_t *pix_data = img_pixels(cur->imgfile, rec);
                int pstride = IMG_STRIDE(rec->w);
                int pix_bytes = pstride * rec->h;
                uint16_t max_val;
                dedup_table[n_dedup].sum = loadw_checksum(pix_data, pstride, rec->w, rec->h, &max_val);
                dedup_table[n_dedup].max_val = max_val;
                uint16_t ck2 = 0;
                for (int i = 0; i < pix_bytes; i++)
                    ck2 = (uint16_t)(ck2 + pix_data[i]);
                dedup_table[n_dedup].sum2 = ck2;
                dedup_table[n_dedup].sizx = cp.sizx;
                dedup_table[n_dedup].sizy = cp.sizy;
                dedup_table[n_dedup].ctrl = cp.ctrl;
                dedup_table[n_dedup].anix = rec->anix;
                dedup_table[n_dedup].aniy = rec->aniy;
                dedup_table[n_dedup].pix = pix_data;
                dedup_table[n_dedup].pix_stride = pstride;
                dedup_table[n_dedup].pix_h = rec->h;
                dedup_table[n_dedup].img_data = cur->imgfile ? cur->imgfile->data : NULL;
                dedup_table[n_dedup].sag = ie->sag;
                dedup_table[n_dedup].sag_idx = -1;
                if (g.verbose && n_dedup < 64)
                    printf("  DEDUP_ADD[%d] %s: ck=0x%04X ck2=0x%04X max=0x%04X sizx=%d sizy=%d ctrl=0x%04x sag=%u\n",
                           n_dedup, name, dedup_table[n_dedup].sum, dedup_table[n_dedup].sum2,
                           dedup_table[n_dedup].max_val,
                           dedup_table[n_dedup].sizx, dedup_table[n_dedup].sizy,
                           dedup_table[n_dedup].ctrl, dedup_table[n_dedup].sag);
                n_dedup++;
            }
        }
        ie->scale_sags[0] = ie->sag;
        ie->scale_ctrls[0] = cp.ctrl;
        for (int s = 1; s < scale_n; s++) {
            ie->scale_sags[s] = ie->sag;
            ie->scale_ctrls[s] = cp.ctrl;
        }

        if (!part) head = ie;
        else if (part <= 4) {
            head->part[part - 1].sizx = ie->sizx;
            head->part[part - 1].sizy = ie->sizy;
            head->part[part - 1].anix = ie->anix;
            head->part[part - 1].aniy = ie->aniy;
            head->part[part - 1].sag = ie->sag;
            head->part[part - 1].ctrl = ie->ctrl;
            head->part[part - 1].sag_is_cached = ie->sag_is_cached;
            g.n_images--;
        }
        }   /* parts */
        for (int k = 0; k < n_cut; k++)     /* the finished parts end up in the buffer too */
            if (cut_len[k] <= sizeof load_buf) memcpy(load_buf, cut_pix[k], cut_len[k]);
        part_rec_ptr = NULL;
        rec = whole;
        ie = head;
        ie->part_count = g.mon ? n_parts : 0;
        ie->box_entry = entry;
        ie->has_cbox = g.bon;       /* zeros without a point table entry */
        if (g.bon && entry) {
            ie->cbox_x = (int8_t)entry->cbox.x - whole->anix;
            ie->cbox_y = (int8_t)entry->cbox.y - whole->aniy;
            ie->cbox_w = entry->cbox.w;
            ie->cbox_h = entry->cbox.h;
        }

          int listed = g.load2 && g.build_tables && g.asm_fp
                       && load2_listed(g.asm_path, ie->name[0] ? ie->name : name);
          if (listed)
              fprintf(stderr, "WARNING! images named [%s] in more than one .img library, listed once\n", name);
          else if (g.build_tables && g.asm_fp)
              write_image_tbl(g.asm_fp, ie);

          /* Write .globl for each image. /OLD mode only: use the TBL label
           * name (without +META suffix) and only for main IMGTBL.ASM entries;
           * per-game TBL images don't get .globl in IMGTBL.GLO. */
          if (g.glo_fp && g.load2 && g.glo_on && g.build_tables && g.pon && ie->pal_name[0]
              && strcmp(g.glo_file, g.main_glo_path))
              glo_palette(ie->pal_name);

          if (g.glo_fp && g.load2 && g.build_tables && !listed
              && ((g.glo_on && strcmp(g.glo_file, g.main_glo_path))
                  || strstr(g.asm_path, "IMGTBL.ASM")))
              fprintf(g.glo_fp, "\t.global\t%s\r\n", ie->name[0] ? ie->name : name);

          if (g.glo_fp && g.old_mode) {
              if (g.asm_path[0] && strstr(g.asm_path, "IMGTBL") != NULL) {
                  const char *globl_name = ie->name[0] ? ie->name : name;
                  write_global(globl_name);
              }
          }
    }
}

/* Scan all images to determine global bpp */
static void scan_bpp(const char *lod_path) {
    FILE *f = fopen(lod_path, "r");
    if (!f) die("cannot open LOD file: %s", lod_path);

    char line[1024];
    char imgdir[MAX_PATH];
    strncpy(imgdir, g.imgdir, MAX_PATH-1);
    CurrentImg cur;
    memset(&cur, 0, sizeof(cur));

    g.global_max_pixel = 0;
    int saved_ppp = g.ppp;

    while (fgets(line, sizeof(line), f)) {
        str_trim(line);
        if (!line[0] || line[0] == ';' || line[0] == '/') continue;

        char upper[1024];
        strncpy(upper, line, sizeof(upper)-1);
        upcase(upper);

        if (!strncmp(upper, "PPP>", 4)) {
            g.ppp = atoi(line + 4);
        }
        else if (strstr(upper, ".IMG")) {
            char fname[MAX_PATH];
            sscanf(line, "%s", fname);
            if (cur.imgfile) { free(cur.imgfile->norm_images); free(cur.imgfile->data); free(cur.imgfile); }
            cur.imgfile = img_load_try(imgdir, fname);
        }
        else if (!strncmp(upper, "POF>", 4)) {
            g.sagpal_combined = 0; /* POF> present: Trog-style separate SAG+PAL */
        }
        else if (!strncmp(upper, "--->", 4) && cur.imgfile) {
            const char *s = line + 5;
            while (*s) {
                while (*s == ' ' || *s == ',') s++;
                if (!*s || *s == '\r' || *s == '\n') break;
                char nm[MAX_NAME]; int ni = 0;
                while (*s && *s != ':' && *s != '*' && *s != ',' && *s != '\r' && *s != '\n')
                    nm[ni++] = (char)toupper((unsigned char)*s++);
                nm[ni] = 0;
                if (*s == ':') while (*s && *s != ',' && *s != '*') s++;
                if (*s == '*') { s++; while (*s >= '0' && *s <= '9') s++; }
                for (int i = 0; i < cur.imgfile->n_images; i++) {
                    char n[MAX_NAME];
                    strncpy(n, cur.imgfile->images[i].name, MAX_NAME-1);
                    n[MAX_NAME-1] = 0;
                    for (int j = 0; j < MAX_NAME; j++) if (!n[j]) break;
                    if (strcmp(n, nm) == 0) {
                        int mv = img_max_pixel(cur.imgfile, &cur.imgfile->images[i]);
                        if (mv > g.global_max_pixel) g.global_max_pixel = mv;
                        break;
                    }
                }
            }
        }
    }
    fclose(f);
    if (cur.imgfile) { free(cur.imgfile->norm_images); free(cur.imgfile->data); free(cur.imgfile); }

    g.ppp = saved_ppp;

    if (g.ppp > 0)
        g.global_bpp = g.ppp;
    else {
        g.global_bpp = bpp_for_max(g.global_max_pixel);
        if (g.global_bpp < 1) g.global_bpp = 1;
        if (g.global_bpp > 8) g.global_bpp = 8;
    }

    if (g.verbose)
        printf("Global max pixel=%d, bpp=%d\n", g.global_max_pixel, g.global_bpp);
}

/* Pre-scan: determine if LOD has BBB> directives (preserves dedup across IMG changes) */
static void scan_for_bbb(const char *lod_path) {
    FILE *f = fopen(lod_path, "r");
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char upper[1024];
        strncpy(upper, line, sizeof(upper)-1);
        for (int i = 0; upper[i]; i++) upper[i] = (char)toupper((unsigned char)upper[i]);
        if (strstr(upper, "BBB>")) { g.has_bbb = 1; break; }
    }
    fclose(f);
}

static int bgnd_comment = 1, bgnd_count_files;

/* Main LOD processing pass */
static void process_lod(const char *lod_path) {
    FILE *f = fopen(lod_path, "r");
    if (!f) die("cannot open LOD file: %s", lod_path);

    char line[1024];
    CurrentImg cur;
    memset(&cur, 0, sizeof(cur));

    /* LOAD2 starts at the bottom of image memory when there is no ***> line */
    if (g.load2 && !g.base_addr) g.base_addr = 0x2000000;

    if (g.load2)
        parse_ihdr("IHDR SIZX:W,SIZY:W,SAG:L,ANIX:W,ANIY:W,CTRL:W,PAL:L");
    else if (g.old_mode)
        parse_ihdr("IHDR SIZX:W,SIZY:W,ANIX:W,ANIY:W,SAG:L,PAL:L");
    else
        parse_ihdr("IHDR SIZX:W,SIZY:W,ANIX:W,ANIY:W,SAG:L,CTRL:W,PAL:L,PWRD1:W,PWRD2:W,PWRD3:W,PT3Y:W");

    while (fgets(line, sizeof(line), f)) {
        str_trim(line);
        if (!line[0] || line[0] == ';' || line[0] == '/') continue;

        char upper[1024];
        strncpy(upper, line, sizeof(upper)-1);
        upcase(upper);

        /* LOAD2 features this loader does not have */
        if (!strncmp(upper, "UNI>", 4) || !strncmp(upper, "UFN>", 4) || !strncmp(upper, "UGL>", 4))
            die("universe files are not supported: %s", line);
        if (!strncmp(upper, "MPB>", 4)
            || !strncmp(upper, "ZAL>", 4))
            fprintf(stderr, "WARNING: directive not supported, ignored: %s\n", line);

        if (!strncmp(upper, "ASM>", 4)) {
            char fname[MAX_PATH];
            sscanf(line + 4, " %255s", fname);
            char *comma = strchr(fname, ',');
            if (comma) *comma = 0;
            upcase(fname);  /* DOS filenames are case-insensitive */
              if (g.build_tables) {
                 char full[MAX_PATH];
                 if (g.tbldir[0]) path_cat(full, g.tbldir, fname, MAX_PATH);
                 else strncpy(full, fname, MAX_PATH-1);
                  /* Check if same file — LOADW appends without .DATA/.TEXT separators */
                  if (g.asm_fp) {
                      /* Simple filename comparison */
                      if (strcmp(g.asm_path, full) != 0) {
                          /* Different file: close old WITHOUT trailer (written at end) */
                         /* Different file: close old WITHOUT trailer (written at end) */
                         fclose(g.asm_fp);
                         g.asm_fp = NULL;
                     }
                 }
                 if (!g.asm_fp) {
                     g.asm_fp = fopen(full, "a");
                     if (!g.asm_fp) die("cannot create %s", full);
                     strncpy(g.asm_path, full, MAX_PATH-1);
                     fseek(g.asm_fp, 0, SEEK_END);
                     /* ASM> switch: reset current GLO to IMGTBL.GLO */
                     if (g.build_tables && g.main_glo_path[0] && !g.load2) {
                         if (g.glo_fp) fclose(g.glo_fp);
                         g.glo_fp = fopen(g.main_glo_path, "a");
                         if (!g.glo_fp) die("cannot reopen: %s", g.main_glo_path);
                     }
                      if (ftell(g.asm_fp) == 0) {
                          if (g.load2 && strstr(fname, "IMGTBL.ASM")) {
                              fprintf(g.asm_fp, "\t.FILE \"imgtbl.asm\"\r\n\t.OPTION B,D,L,T\r\n\r\n"
                                                "\t.include imgtbl.glo\r\n\t.DATA\r\n\t.even\r\n");
                          } else if (g.old_mode) {
                              char *fn = basename_p(full);
                              int is_main = (strstr(fn, "IMGTBL") != NULL);
                              if (is_main) {
                                  fprintf(g.asm_fp, "\t.FILE 'imgtbl.asm'\r\n");
                                  fprintf(g.asm_fp, "\t.OPTION B,D,L,T\r\n");
                                  fprintf(g.asm_fp, "\r\n");
                                  fprintf(g.asm_fp, "\t.include imgtbl.glo\r\n");
                                  fprintf(g.asm_fp, "\t.DATA\r\n");
                                  fprintf(g.asm_fp, "\t.even\r\n");
                              } else {
                                  write_tbl_header(g.asm_fp);
                              }
                          } else {
                              write_tbl_header(g.asm_fp);
                          }
                      }
                     /* Track file for final .TEXT write */
                     if (g.n_tbl_files < 32) {
                         int found = 0;
                         for (int ft = 0; ft < g.n_tbl_files; ft++)
                             if (strcmp(g.tbl_files[ft], full) == 0) { found = 1; break; }
                         if (!found)
                             strncpy(g.tbl_files[g.n_tbl_files++], full, MAX_PATH-1);
                     }
                 }
             }
        }
        else if (!strncmp(upper, "GLO>", 4)) {
            char fname[MAX_PATH];
            sscanf(line + 4, " %255s", fname);
            if (g.build_tables) {
                if (g.glo_fp) fclose(g.glo_fp);
                char full[MAX_PATH];
                if (g.tbldir[0]) path_cat(full, g.tbldir, fname, MAX_PATH);
                else strncpy(full, fname, MAX_PATH-1);
                /* First open this session: truncate unless /A; subsequent: append */
                {
                    int first = 1;
                    for (int gi = 0; gi < g.n_glo_files; gi++)
                        if (strcmp(g.glo_files[gi], fname) == 0) { first = 0; break; }
                    if (g.load2 && !strcasecmp(fname, "IMGTBL.GLO") && g.main_glo_path[0]) {
                        strncpy(full, g.main_glo_path, MAX_PATH-1);
                        first = 0;
                    }
                    g.glo_fp = fopen(full, (!g.append && first) ? "w" : "a");
                }
                if (!g.glo_fp) die("cannot create %s", full);
                g.glo_on = 1;
                strncpy(g.glo_file, full, MAX_PATH-1);
                /* Track GLO filename for IMGTBL.ASM generation (deduplicate) */
                if (g.n_glo_files < 64) {
                    int dup = 0;
                    for (int gi = 0; gi < g.n_glo_files; gi++)
                        if (strcmp(g.glo_files[gi], fname) == 0) { dup = 1; break; }
                    if (!dup) {
                        strncpy(g.glo_files[g.n_glo_files], fname, 63);
                        g.glo_files[g.n_glo_files][63] = 0;
                        g.n_glo_files++;
                    }
                }
            }
        }
        else if (!strncmp(upper, "PAL>", 4)) {
            char fname[MAX_PATH];
            sscanf(line + 4, " %255s", fname);
            if (g.build_tables) {
                if (g.pal_fp) fclose(g.pal_fp);
                char full[MAX_PATH];
                if (g.tbldir[0]) path_cat(full, g.tbldir, fname, MAX_PATH);
                else strncpy(full, fname, MAX_PATH-1);
                /* First open this session: truncate unless /A; subsequent: append */
                {
                    int first = 1;
                    for (int pi = 0; pi < g.n_pal_files; pi++)
                        if (strcmp(g.pal_files[pi], fname) == 0) { first = 0; break; }
                    g.pal_fp = fopen(full, (!g.append && first) ? "w" : "a");
                    if (first && g.n_pal_files < 64) {
                        strncpy(g.pal_files[g.n_pal_files], fname, 63);
                        g.pal_files[g.n_pal_files][63] = 0;
                        g.n_pal_files++;
                    }
                }
                if (!g.pal_fp) die("cannot create: %s", full);
                fseek(g.pal_fp, 0, SEEK_END);
                if (ftell(g.pal_fp) == 0)
                    write_pal_header(g.pal_fp);
            }
        }
        else if (!strncmp(upper, "***>", 4)) parse_addr(line);
        else if (!strncmp(upper, "IHDR", 4)) parse_ihdr(line);
        else if (!strncmp(upper, "ZON>", 4)) { if (!g.old_mode) g.zon = 1; }
        else if (!strncmp(upper, "ZOF>", 4)) { if (!g.old_mode) g.zon = 0; }
        else if (!strncmp(upper, "PON>", 4)) g.pon = 1;
        else if (!strncmp(upper, "POF>", 4)) g.pon = 0;
        else if (!strncmp(upper, "XON>", 4)) g.xon = 1;
        else if (!strncmp(upper, "XOF>", 4)) g.xon = 0;
        else if (!strncmp(upper, "CON>", 4)) g.dedup = 1;
        else if (!strncmp(upper, "COF>", 4)) g.dedup = 0;
        else if (!strncmp(upper, "PPP>", 4)) g.ppp = atoi(line+4);
        else if (!strncmp(upper, "FRM>", 4)) {
            char fname[MAX_PATH];
            sscanf(line + 4, " %255s", fname);
            /* Try locating the .BIN file */
            char binpath[MAX_PATH];
            FILE *bf = NULL;
            if (g.imgdir[0]) {
                snprintf(binpath, MAX_PATH, "%s%c%s.BIN", g.imgdir, PATH_SEP, fname);
                bf = fopen(binpath, "rb");
            }
            if (!bf) {
                snprintf(binpath, MAX_PATH, "%s.BIN", fname);
                bf = fopen(binpath, "rb");
            }
            if (bf) {
                fseek(bf, 0, SEEK_END);
                long bsz = ftell(bf);
                fseek(bf, 0, SEEK_SET);
                /* FRM files always start on an even byte address (word-aligned).
                 * First byte-align, then word-align to even byte boundary. */
                if (g.irw_bit & 7) irw_write_bits(0, 8 - (g.irw_bit & 7));
                if ((g.irw_bit / 8) & 1) irw_write_byte(0);
                if (g.build_tables && g.asm_fp) {
                    fprintf(g.asm_fp, "%s\t.set\t0%xh\r\n", fname, g.base_addr + g.irw_bit);
                }
                uint32_t sag = g.irw_bit;
                uint8_t *buf = (uint8_t*)malloc(bsz);
                if (buf) {
                    fread(buf, 1, bsz, bf);
                    for (long i = 0; i < bsz; i++)
                        irw_write_byte(buf[i]);
                    free(buf);
                }
                fclose(bf);
                /* LOADW word-aligns FRM entries: pad to even byte after data if odd */
                if ((g.irw_bit / 8) & 1) irw_write_byte(0);
                if (g.verbose)
                    printf("  FRM %s at bit %u (%ld bytes)\n", fname, sag, bsz);
            } else {
                fprintf(stderr, "WARNING: cannot open .BIN file: %s.BIN\n", fname);
            }
        }
                else if (!strncmp(upper, "BBB>", 4)) {
            char bgname[MAX_PATH];
            sscanf(line + 4, " %255s", bgname);
            const char *base = bgname;
            for (const char *p = bgname; *p; p++)
                if (*p == '\\' || *p == '/' || *p == ':') base = p + 1;
            if (!base[0]) continue;

            if (g.build_tables && !g.bgnd_fp) {
                g.bgnd_fp = fopen("BGNDTBL.ASM", "w");
                if (g.bgnd_fp) {
                    fprintf(g.bgnd_fp, "\t.OPTION\tB,D,L,T\r\n");
                    fprintf(g.bgnd_fp, "\t.include\t\"BGNDTBL.GLO\"\r\n");
                    fprintf(g.bgnd_fp, "\t.DATA\r\n\r\n");
                }
                g.bgndpal_fp = fopen("BGNDPAL.ASM", "w");
                if (g.bgndpal_fp) {
                    fprintf(g.bgndpal_fp, "\t.OPTION\tB,D,L,T\r\n");
                    fprintf(g.bgndpal_fp, "\t.include\t\"BGNDTBL.GLO\"\r\n");
                    fprintf(g.bgndpal_fp, g.load2 ? "\t.DATA\r\n" : "\t.DATA\r\n\r\n");
                }
                g.bgndequ_fp = fopen("BGNDEQU.H", "w");
                g.bgndtbl_glo_fp = fopen("BGNDTBL.GLO", "w");
                /* Insert .include BGNDTBL.GLO into IMGTBL.ASM after header */
                if (g.asm_fp && g.old_mode) {
                    fprintf(g.asm_fp, "\r\n\t.include BGNDTBL.GLO\r\n");
                }
            }

            char bdb_path[MAX_PATH], bdd_path[MAX_PATH];
            FILE *bdb_f = NULL, *bdd_f = NULL;
            const char *dirs[] = { g.imgdir, "." };
            char base_up[64], base_lo[64];
            {
                int i;
                for (i = 0; base[i] && i < 63; i++) base_up[i] = (char)toupper((unsigned char)base[i]);
                base_up[i] = 0;
                for (i = 0; base[i] && i < 63; i++) base_lo[i] = (char)tolower((unsigned char)base[i]);
                base_lo[i] = 0;
            }
            const char *cases[] = { base, base_up, base_lo, NULL };
            for (int di = 0; di < 2 && !bdb_f; di++) {
                if (!dirs[di][0]) continue;
                for (int ci = 0; cases[ci] && !bdb_f; ci++) {
                    snprintf(bdb_path, MAX_PATH, "%s%c%s.BDB", dirs[di], PATH_SEP, cases[ci]);
                    bdb_f = fopen(bdb_path, "rb");
                }
            }
            for (int di = 0; di < 2 && !bdd_f; di++) {
                if (!dirs[di][0]) continue;
                for (int ci = 0; cases[ci] && !bdd_f; ci++) {
                    snprintf(bdd_path, MAX_PATH, "%s%c%s.BDD", dirs[di], PATH_SEP, cases[ci]);
                    bdd_f = fopen(bdd_path, "rb");
                }
            }
            if (!bdb_f) { fprintf(stderr, "WARNING: cannot open %s.BDB\n", base); continue; }
            if (!bdd_f) { fclose(bdb_f); fprintf(stderr, "WARNING: cannot open %s.BDD\n", base); continue; }

            char bdb_buf[65536];
            size_t bdb_len = fread(bdb_buf, 1, sizeof(bdb_buf)-1, bdb_f);
            bdb_buf[bdb_len] = 0;
            fclose(bdb_f);

            fseek(bdd_f, 0, SEEK_END);
            long bdd_sz = ftell(bdd_f);
            fseek(bdd_f, 0, SEEK_SET);
            uint8_t *bdd_data = (uint8_t*)malloc(bdd_sz);
            if (!bdd_data) { fclose(bdd_f); continue; }
            fread(bdd_data, 1, bdd_sz, bdd_f);
            fclose(bdd_f);

            char *bp = bdb_buf;
            while (*bp == '\r' || *bp == '\n') bp++;
            char *nl = strchr(bp, '\n');
            if (!nl) { free(bdd_data); continue; }
            *nl = 0;
            char bdb_name[64]; int bdb_w = 0, bdb_h = 0;
            int bdb_md = 0, bdb_nm = 0, bdb_np = 0, bdb_no = 0;
            sscanf(bp, "%63s %d %d %d %d %d %d", bdb_name, &bdb_w, &bdb_h,
                   &bdb_md, &bdb_nm, &bdb_np, &bdb_no);
            bp = nl + 1;

            /* HDRS label: last 2 chars of BDB header name + "HDRS" */
            int bdb_nlen = (int)strlen(bdb_name);
            /* HDRS/PALS suffix: chars from index 4 to end of padded 8-char DOS name,
             * trimmed of trailing spaces. "NUPOOL" → "OL", "TOMB" → "", "FOREST2" → "st2". */
            char bdb8[9]; int idx;
            for (idx = 0; idx < 8 && idx < bdb_nlen; idx++) bdb8[idx] = bdb_name[idx];
            while (idx < 8) bdb8[idx++] = ' ';
            bdb8[8] = 0;
            char hdr_buf[8]; int hi = 0;
            for (int ci = 4; ci < 8; ci++)
                if (bdb8[ci] != ' ') hdr_buf[hi++] = bdb8[ci];
            hdr_buf[hi] = 0;
             const char *hdr_suffix = hdr_buf;
            char cur_hdrs[64] = "";
            if (g.bgnd_fp) {
                snprintf(cur_hdrs, sizeof(cur_hdrs), "%sHDRS", hdr_suffix);
                /* LOADW: a blank line between backgrounds, comments on each first header */
                if (g.load2 && bgnd_count_files++) fputs("\r\n", g.bgnd_fp);
                bgnd_comment = 1;
                fprintf(g.bgnd_fp, "%s:\r\n", cur_hdrs);
            }
             if (g.bgndtbl_glo_fp) {
                fprintf(g.bgndtbl_glo_fp, "\t.globl\t%sPALS\r\n", hdr_suffix);
            }

#define MAX_GLOBJ 4096
            struct { char name[64]; int is_mod; int wx, dp, sy, ii, fl; } gobjs[MAX_GLOBJ];
            int ng = 0;
            char cur_mod[64] = "";

            while (*bp && ng < MAX_GLOBJ) {
                while (*bp == '\r' || *bp == '\n') { bp++; if (!*bp) break; }
                if (!*bp) break;
                char *eol = strchr(bp, '\n');
                if (!eol) eol = bp + strlen(bp);
                char tmp[256]; int tlen = (int)(eol - bp);
                if (tlen > 255) tlen = 255;
                memcpy(tmp, bp, tlen); tmp[tlen] = 0;

                int wx_t, dp_t, sy_t, ii_t, fl_t; char modname[64];
                /* Image line = 5 fields, first hex, ii hex (same convention as BDD idx) */
                if (sscanf(tmp, "%x %d %d %x %d", &wx_t, &dp_t, &sy_t, &ii_t, &fl_t) == 5) {
                    strncpy(gobjs[ng].name, cur_mod, 63);
                    gobjs[ng].is_mod = 0;
                    gobjs[ng].wx = wx_t; gobjs[ng].dp = dp_t; gobjs[ng].sy = sy_t;
                    gobjs[ng].ii = ii_t; gobjs[ng].fl = fl_t; ng++;
                } else if (sscanf(tmp, "%63s", modname) == 1) {
                    char *endp = modname;
                    strtol(modname, &endp, 16);
                    int is_hex = (*endp == 0 && endp > modname);
                    if (!is_hex) {
                        strncpy(cur_mod, modname, 63);
                        strncpy(gobjs[ng].name, modname, 63);
                        gobjs[ng].is_mod = 1;
                        /* Module params: NAME w x y z (all decimal in BDB) */
                        int wxt, dpt, syt, iit;
                        if (sscanf(tmp, "%*s %d %d %d %d", &wxt, &dpt, &syt, &iit) >= 4) {
                            gobjs[ng].wx = wxt; gobjs[ng].dp = dpt;
                            gobjs[ng].sy = syt; gobjs[ng].ii = iit;
                        }
                        ng++;
                    }
                }
                bp = *eol ? eol + 1 : eol;
            }

            /* Byte-level BDD parser */
            long bdp = 0;
            while (bdp < bdd_sz && bdd_data[bdp] != 0x0a && bdd_data[bdp] != 0x0d) bdp++;
            int n_bdd = atoi((char*)bdd_data);
            while (bdp < bdd_sz && (bdd_data[bdp] == 0x0a || bdd_data[bdp] == 0x0d)) bdp++;

            struct { int idx, w, h, fl; uint8_t *pix; } bdds[256];
            int n_bdds = 0;
            for (int i = 0; i < n_bdd && n_bdds < 256; i++) {
                long hs = bdp;
                while (bdp < bdd_sz && bdd_data[bdp] != 0x0a && bdd_data[bdp] != 0x0d) bdp++;
                char hl[128]; int hlen = (int)(bdp - hs);
                if (hlen > 127) hlen = 127; memcpy(hl, bdd_data + hs, hlen); hl[hlen] = 0;
                /* skip line ending: handle both \n and \r\n */
                if (bdp < bdd_sz && bdd_data[bdp] == 0x0d) { bdp++; if (bdp < bdd_sz && bdd_data[bdp] == 0x0a) bdp++; }
                else if (bdp < bdd_sz && bdd_data[bdp] == 0x0a) bdp++;
                int idx = 0, w = 0, h = 0, f = 0;
                int nf = sscanf(hl, "%x %d %d %d", &idx, &w, &h, &f);
                if (nf < 4 || w <= 0 || h <= 0) { bdp = hs; break; } /* end of image data, restore bdp */
                if (w > 4096 || h > 4096 || bdp + w * h > bdd_sz) {
                    if (g.verbose) printf("  BDD skip: idx=%x w=%d h=%d pix=%d bdp=%ld sz=%ld\n", idx, w, h, w*h, bdp, bdd_sz);
                    continue;
                }
                bdds[n_bdds].idx = idx; bdds[n_bdds].w = w; bdds[n_bdds].h = h;
                bdds[n_bdds].fl = f; bdds[n_bdds].pix = (w > 0 && h > 0) ? bdd_data + bdp : NULL;
                n_bdds++; bdp += (w * h > 0) ? w * h : 0;
            }


            /* Palettes */
            struct { char name[64]; int cnt; uint16_t *colors; } pals[64];
            int np = 0;
            while (bdp < bdd_sz && np < 64) {
                while (bdp < bdd_sz && (bdd_data[bdp] == 0x0a || bdd_data[bdp] == 0x0d)) bdp++;
                if (bdp >= bdd_sz) break;
                long ns = bdp;
                while (bdp < bdd_sz && bdd_data[bdp] != 0x0a && bdd_data[bdp] != 0x0d && bdd_data[bdp] != 0x20) bdp++;
                long ne = bdp;
                if (bdp < bdd_sz && bdd_data[bdp] == 0x20) bdp++;
                long cs = bdp;
                while (bdp < bdd_sz && bdd_data[bdp] != 0x0a && bdd_data[bdp] != 0x0d) bdp++;
                char cs2[32]; int cl2 = (int)(bdp - cs);
                if (cl2 > 31) cl2 = 31; memcpy(cs2, bdd_data + cs, cl2); cs2[cl2] = 0;
                while (bdp < bdd_sz && (bdd_data[bdp] == 0x0a || bdd_data[bdp] == 0x0d)) bdp++;
                int cnt = atoi(cs2);
                if (cnt <= 0 || cnt > 256 || bdp + cnt * 2 > bdd_sz) break;
                int nlen = (int)(ne - ns); if (nlen > 63) nlen = 63;
                memcpy(pals[np].name, bdd_data + ns, nlen); pals[np].name[nlen] = 0;
                pals[np].cnt = cnt; pals[np].colors = (uint16_t*)(bdd_data + bdp);
                np++; bdp += cnt * 2;
            }

            int img_written[256] = {0};
            uint32_t img_sags[256] = {0};
            int img_lm[256] = {0}, img_tm[256] = {0}, img_bpp[256] = {0}, img_cmp[256] = {0};
            char bmod_list[64][64];
            int n_bmod = 0, mod_obj_count[64] = {0};
            int img_module[256]; /* which module index owns each BDD image */
            for (int i = 0; i < 256; i++) img_module[i] = -1;
            for (int mi = 0; mi < 64; mi++) mod_obj_count[mi] = 0;
            int mod_ds[64], mod_de[64], mod_ys[64], mod_ye[64]; /* module depth/sy ranges */
            int mod_first_depth[64]; /* depth of first object in BDB file order */
            for (int i = 0; i < 64; i++) mod_first_depth[i] = -1;

            /*
             * Phase 1: Output module BLKS labels and build module list.
             *
             * Objects are assigned to modules using FIRST-FIT by BDB file order.
             * Each module defines a rectangle [DEPTH_BASE, SCROLL_X] × [SY_BASE, SY_BASE+SY_SPAN].
             * An object belongs to the FIRST module whose rectangle contains (DEPTH, SY).
             *
             * LOADW's FUN_1854_1a49 uses INCLUSIVE bounds for matching:
             *   ds <= dp && ys <= sy && dp + w - 1 <= de && sy + h - 1 <= ye
             * (confirmed from Ghidra decompilation, lines 442-450 of FUN_1854_1a49).
             *
             * Module ys is ADJUSTED to the minimum sy of all matching objects
             * (first loop in FUN_1854_1a49, lines 434-475). The Y offset formula is:
             *   y = sy - adjusted_ys
             * (not y = sy - original_ys - K). Verified against reference BGNDTBL.ASM.
             */
            for (int gi = 0; gi < ng; gi++) {
                if (gobjs[gi].is_mod) {
                    const char *mn = gobjs[gi].name;
                    if (n_bmod < 64) {
                        strncpy(bmod_list[n_bmod], mn, 63);
                        mod_ds[n_bmod] = gobjs[gi].wx;
                        mod_de[n_bmod] = gobjs[gi].dp;
                        mod_ys[n_bmod] = gobjs[gi].sy;
                        mod_ye[n_bmod] = gobjs[gi].ii;
                        n_bmod++;
                    }
                    continue;
                }
                /* Assign object to module by depth/sy range */
                int obj_ds = gobjs[gi].dp, obj_sy = gobjs[gi].sy;
                int mi = n_bmod; /* default: no match */
                for (int mj = 0; mj < n_bmod; mj++)
                    if (obj_ds >= mod_ds[mj] && obj_ds <= mod_de[mj] &&
                        obj_sy >= mod_ys[mj] && obj_sy <= mod_ye[mj])
                        { mi = mj; mod_obj_count[mj]++; break; }
                /* Track first object depth per module (BDB file order) */
                if (mi < n_bmod && mod_first_depth[mi] < 0)
                    mod_first_depth[mi] = obj_ds;
                /* Map each BDD image to its module via first-referencing GOBJ */
                int ii = gobjs[gi].ii;
                for (int di = 0; di < n_bdds; di++) {
                    if (bdds[di].idx == ii && img_module[di] < 0) {
                        if (mi < n_bmod) img_module[di] = mi;
                        break;
                    }
                }
            }

            /*
             * Phase 2: Process BDD images in FILE ORDER (only GOBJ-referenced).
             *
             * Each BDD image is compressed using the same FUN_1000_6f20 algorithm
             * as regular sprites. Background compression differs from sprites in
             * a few ways:
             *   - No PTTBL (compression width = OUT_STRIDE(w), not BOX[1].W+1)
             *   - Per-image auto bpp from max pixel (or g.ppp override)
             *   - Unique-color bpp bump: increases bpp when >64 unique colors
             *   - Dedup uses shared dedup_table with sprites (persistent across LOD)
             *   - Checksum dedup matches on {sum, max_val, ctrl} only (no sizx/sizy)
             *
             * The LOADW per-row lead/trail loop for backgrounds uses the RAW width w
             * (not sizx_a), matching FUN_1854_1a49's lead/trail counting. The
             * minimum-stored=10 adjustment formula matches the sprite encode_row path.
             */
            int bgnd_count = 0;
            for (int di = 0; di < n_bdds; di++) {
                 bgnd_count++; 
                  int w = bdds[di].w, h = bdds[di].h;
                  uint8_t *pix = bdds[di].pix;
                  int sizx_a = ((w + 3) & ~3) > 0 ? ((w + 3) & ~3) : 1;
                  int mod_i = img_module[di]; /* -1 if unreferenced */
                 int bg_dedup_idx = -1;

                  if (!img_written[di]) {
                      img_written[di] = 1;
                      irw_align();
                      img_sags[di] = g.irw_bit;

                        int per_bpp;
                        if (g.ppp > 0) {
                            per_bpp = g.ppp;
                        } else if (g.old_mode) {
                            per_bpp = 8;  /* /OLD: LOAD.EXE always outputs 8bpp */
                        } else {
                            uint32_t maxpx = 0;
                            if (pix && w > 0 && h > 0)
                                for (int pi = 0; pi < w * h; pi++)
                                    if (pix[pi] > maxpx) maxpx = pix[pi];
                            per_bpp = bpp_for_max(maxpx);
                            if (per_bpp < 1 || per_bpp > 8) per_bpp = 4;
                        }
                       /* Increase bpp if unique colors exceed capacity */
                       if (!g.old_mode && pix && w > 0 && h > 0) {
                           uint8_t seen[256] = {0};
                           int nunique = 0;
                           for (int pi = 0; pi < w * h; pi++) {
                               if (!seen[pix[pi]]) { seen[pix[pi]] = 1; nunique++; }
                           }
                           while (nunique > (1 << per_bpp) && per_bpp < 8) per_bpp++;
                      }

                    int best_lm = 0, best_tm = 0, do_cmp = 0;
                    int lmm = 1, tmm = 1;
                    if (w > 0 && h > 0) {
                        /* Per-image LM/TM selection */
                        int64_t lead_err[4] = {0}, trail_err[4] = {0};
                        for (int row = 0; row < h; row++) {
                            uint8_t *rp = pix + row * w;
                            int lead = 0, trail = 0, lead_done = 0;
                            for (int x = 0; x < w; x++) {
                                uint8_t px2 = rp[x];
                                if (!lead_done) {
                                    if (lead == 120) { lead_done = 1; }
                                    else if (px2 == 0) { lead++; }
                                    else { lead_done = 1; }
                                } else if (w - 120 < x) {
                                    if (px2 == 0) trail++;
                                    else trail = 0;
                                }
                            }
                            for (int m = 0; m < 4; m++) {
                                int mult = 1 << m;
                                int ln = lead / mult; if (ln > 15) ln = 15;
                                int tn = trail / mult; if (tn > 15) tn = 15;
                                lead_err[m] += lead - ln * mult;
                                trail_err[m] += trail - tn * mult;
                            }
                        }

                        for (int m = 1; m < 4; m++) {
                            if (lead_err[m] < lead_err[best_lm]) best_lm = m;
                            if (!(trail_err[best_tm] <= trail_err[m])) best_tm = m;
                        }

                        /* Per-image CMP decision */
                        lmm = 1 << best_lm; tmm = 1 << best_tm;
                        int64_t comp_bits = 0, raw_bits = (int64_t)h * sizx_a * per_bpp;
                            for (int row = 0; row < h; row++) {
                                uint8_t *rp = pix + row * w;
                                 int lead = 0, trail = 0, lead_done2 = 0;
                                 for (int x = 0; x < sizx_a; x++) {
                                     uint8_t px2 = (x < w) ? rp[x] : 0;
                                     if (!lead_done2) {
                                         if (lead == 120) { lead_done2 = 1; }
                                         else if (px2 == 0) { lead++; }
                                         else { lead_done2 = 1; }
                                     } else if (sizx_a - 120 < x) {
                                         if (px2 == 0) trail++;
                                         else trail = 0;
                                     }
                                 }
                                 int ln = lead / lmm; if (ln > 15) ln = 15;
                             int tn = trail / tmm; if (tn > 15) tn = 15;
                            int lc = ln * lmm, tc = tn * tmm;
                            if (lc + tc > sizx_a) tc = sizx_a - lc;
                            int stored = sizx_a - lc - tc;
                            if (stored < 0) stored = 0;
                            if (stored < 10) {
                                int i6 = lc, i7 = sizx_a - tc - 1;
                                if ((i7 - i6) + 1 < 10) {
                                    int l2c = (i6 - i7) + 9, i9 = l2c;
                                    if (i6 < l2c) { i9 = l2c - i6; l2c = i6; }
                                    ln = lmm > 0 ? (lc - l2c) / lmm : 0;
                                    if (((i7 - (lc - l2c)) + 1) < 10)
                                        tn = tmm > 0 ? (tc - i9) / tmm : 0;
                                    lc = ln * lmm; tc = tn * tmm;
                                    if (lc + tc > sizx_a) tc = sizx_a - lc;
                                    stored = sizx_a - lc - tc;
                                    if (stored < 0) stored = 0;
                                }
                            }
                             comp_bits += 8 + stored * per_bpp;
                         }
                           do_cmp = (g.zon && sizx_a >= 10 && comp_bits <= raw_bits) ? 1 : 0;
                          /* Images smaller than 10 pixels wide/tall are never compressed */
                          if (w < 10 || (h < 10 && !g.load2)) { do_cmp = 0; g.n_small_uncompressed++; }
                          /* When not compressing, LM/TM are irrelevant — reset to 0 */
                          if (!do_cmp) { best_lm = 0; best_tm = 0; }
                          img_bpp[di] = per_bpp; img_cmp[di] = do_cmp;
                          img_lm[di] = best_lm; img_tm[di] = best_tm;

                          /* Dedup check before encoding */
                          if (g.dedup && pix && w > 0 && h > 0) {
                              uint16_t max_val;
                              uint16_t ck = loadw_checksum(pix, w, w, h, &max_val);
                              uint16_t bg_ctrl = (uint16_t)((per_bpp << 12) | (best_tm << 10) |
                                                            (best_lm << 8) | (do_cmp ? 0x80 : 0));
                              for (int di2 = 0; di2 < n_dedup; di2++) {
                                  if (dedup_table[di2].sum == ck && dedup_table[di2].max_val == max_val &&
                                      dedup_table[di2].ctrl == bg_ctrl &&
                                      (!g.load2 || (dedup_table[di2].sizx == sizx_a && dedup_table[di2].sizy == h))) {
                                      bg_dedup_idx = di2; break;
                                  }
                              }
                              if (g.verbose)
                                  printf("  BGND %s/0x%02X (%dx%d) ck=%u max=%u ctrl=0x%04x dedup=%s",
                                         bdb_name, bdds[di].idx, w, h, ck, max_val, bg_ctrl,
                                         bg_dedup_idx >= 0 ? "HIT" : "MISS");
                              if (g.verbose && bg_dedup_idx < 0 && ck == 39578)
                                  for (int di2 = 0; di2 < n_dedup; di2++)
                                      printf(" [tbl[%d]: ck=%u max=%u ctrl=0x%04x sag=%u]",
                                             di2, dedup_table[di2].sum, dedup_table[di2].max_val,
                                             dedup_table[di2].ctrl, dedup_table[di2].sag);
                              if (g.verbose) printf("\n");
                          }

                           if (bg_dedup_idx >= 0) {
                               img_sags[di] = dedup_table[bg_dedup_idx].sag;
                               g.bgnd_dedup_bytes += (w * h * per_bpp + 7) / 8;
                               g.bgnd_dedup_matches++;
                               if (g.verbose)
                                   printf("  BGND %s/0x%02X (%dx%d) cksum match at bit=%u (orig BDD 0x%02X)\n",
                                          bdb_name, bdds[di].idx, w, h, dedup_table[bg_dedup_idx].sag,
                                          dedup_table[bg_dedup_idx].sag_idx);
                         } else {

                         if (do_cmp) {
                          for (int row = 0; row < h; row++) {
                              uint8_t *rp = pix + row * w;
                              int lead = 0, trail = 0, lead_done3 = 0;
                              for (int x = 0; x < w; x++) {
                                  uint8_t px2 = rp[x];
                                  if (!lead_done3) {
                                      if (lead == 120) { lead_done3 = 1; }
                                      else if (px2 == 0) { lead++; }
                                      else { lead_done3 = 1; }
                                  } else if (w - 120 < x) {
                                      if (px2 == 0) trail++;
                                      else trail = 0;
                                  }
                              }
                                 int ln = lead / lmm; if (ln > 15) ln = 15;
                                int tn = trail / tmm; if (tn > 15) tn = 15;
                                int lc = ln * lmm, tc = tn * tmm;
                                if (lc + tc > sizx_a) tc = sizx_a - lc;
                                int stored = sizx_a - lc - tc;
                                if (stored < 0) stored = 0;
                                if (stored < 10) {
                                    int i6 = lc, i7 = sizx_a - tc - 1;
                                if ((i7 - i6) + 1 < 10) {
                                    int l2c = (i6 - i7) + 9, i9 = l2c;
                                    if (i6 < l2c) { i9 = l2c - i6; l2c = i6; }
                                    ln = lmm > 0 ? (lc - l2c) / lmm : 0;
                                    if (((i7 - (lc - l2c)) + 1) < 10)
                                        tn = tmm > 0 ? (tc - i9) / tmm : 0;
                                    lc = ln * lmm; tc = tn * tmm;
                                    if (lc + tc > sizx_a) tc = sizx_a - lc;
                                    stored = sizx_a - lc - tc;
                                    if (stored < 0) stored = 0;
                                }
                            }
                            irw_write_byte((uint8_t)((tn << 4) | (ln & 0xf)));
                            for (int si = 0; si < stored; si++)
                                irw_write_bits((lc + si < w) ? rp[lc + si] : 0, per_bpp);
                        }
                    } else {
                        for (int row = 0; row < h; row++) {
                            uint8_t *rp = pix + row * w;
                            for (int x = 0; x < sizx_a; x++)
                                irw_write_bits(x < w ? rp[x] : 0, per_bpp);
                        }
                    }
                     }
                     }
                      /* Add to dedup table */
                      if (g.dedup && bg_dedup_idx < 0 && n_dedup < MAX_DEDUP) {
                          uint16_t max_val;
                          uint16_t ck = loadw_checksum(pix, w, w, h, &max_val);
                         uint16_t bg_ctrl = (uint16_t)((per_bpp << 12) | (best_tm << 10) |
                                                       (best_lm << 8) | (do_cmp ? 0x80 : 0));
                         dedup_table[n_dedup].sum = ck;
                         dedup_table[n_dedup].max_val = max_val;
                         dedup_table[n_dedup].sizx = sizx_a;
                         dedup_table[n_dedup].sizy = h;
                         dedup_table[n_dedup].ctrl = bg_ctrl;
                         dedup_table[n_dedup].sag = img_sags[di];
                         dedup_table[n_dedup].sag_idx = bdds[di].idx;
                         n_dedup++;
                     }
                     if (g.verbose) printf("  BGND 0x%02X (%dx%d) bit=%u bpp=%d LM=%d TM=%d CMP=%d\n",
                           bdds[di].idx, w, h, img_sags[di], per_bpp, best_lm, best_tm, do_cmp);
                }

                if (g.bgnd_fp) {
                    uint16_t ctrl = (uint16_t)(((img_bpp[di] == 8 ? 0 : img_bpp[di]) << 12) | (img_tm[di] << 10) |
                                                (img_lm[di] << 8) | (img_cmp[di] ? 0x80 : 0));
                    int first_bgnd = bgnd_comment;
                    const char *hx = g.old_mode && !g.intel_hex ? ">%X" : g.load2 ? "0%XH" : "0%xH";
                    fprintf(g.bgnd_fp, "\t.word\t%d,%d%s\r\n", w, h, first_bgnd ? "\t;x size, y size" : "");
                    fprintf(g.bgnd_fp, "\t.long\t");
                    fprintf(g.bgnd_fp, hx, g.base_addr + img_sags[di]
                        + (g.load2 && g.dual_bank ? (uint32_t)g.bank * 0x4000000u - 0x2000000u : 0u));
                    fprintf(g.bgnd_fp, "%s\r\n", first_bgnd ? "\t;address" : "");
                    if (!g.old_mode)
                        fprintf(g.bgnd_fp, "\t.word\t0%XH%s\r\n", ctrl, first_bgnd ? "\t;dma ctrl" : "");
                    bgnd_comment = 0;
                }
            }

            /*
             * Phase 3: Output BLKS map layout (after image entries, before BMOD).
             *
             * First pass: compute min_sy per module (LOADW adjusts module ys to
             * the minimum sy of all matching objects — confirmed from FUN_1854_1a49
             * Ghidra decomp, first loop lines 434-475). Then use adjusted ys for
             * the Y offset formula: y = osy - mod_min_sy[mi].
             *
             * Object-to-module matching uses first-fit by BDB file order (not
             * spatial partition). Inclusive bounds check using image dimensions:
             *   od + w - 1 <= de  &&  osy + h - 1 <= ye
             *
             * BLKS wx encoding:
             *   High byte: from BDB WX_hex (parallax scroll rate)
             *   Bit 6 (CLP): always set
             *   Bits 5-4: VFL/HFL from BDB WX_hex
             *   Bits 3-0 (OPS): from BDB fl field (palette index)
             */
            if (g.bgnd_fp && n_bmod > 0) {
                  /* First pass: compute min_sy per module (LOUDW adjusts ys to min sy of matching objects) */
                  int mod_min_sy[64];
                  for (int mi = 0; mi < n_bmod; mi++) {
                      mod_min_sy[mi] = 99999;
                      for (int gi = 0; gi < ng; gi++) {
                          if (gobjs[gi].is_mod) continue;
                          int od = gobjs[gi].dp, osy = gobjs[gi].sy;
                          int ii = gobjs[gi].ii;
                          int w = 0, h = 0;
                          for (int di = 0; di < n_bdds; di++) {
                              if (bdds[di].idx == ii) { w = bdds[di].w; h = bdds[di].h; break; }
                          }
                          if (od >= mod_ds[mi] && od <= mod_de[mi] &&
                              osy >= mod_ys[mi] && osy <= mod_ye[mi] &&
                              od + (w > 0 ? w - 1 : 0) <= mod_de[mi] &&
                              osy + (h > 0 ? h - 1 : 0) <= mod_ye[mi]) {
                              if (osy < mod_min_sy[mi]) mod_min_sy[mi] = osy;
                          }
                      }
                      if (mod_min_sy[mi] == 99999) mod_min_sy[mi] = mod_ys[mi];
                  }
                 for (int mi = 0; mi < n_bmod; mi++) {
                     const char *mn = bmod_list[mi];
                     fprintf(g.bgnd_fp, "%sBLKS:\r\n", mn);
                     /* Collect objects for this module, convert to module-local coords */
                     struct { int wx, x, y, ii; } blk_objs[2048];
                     int n_blk = 0;
                      for (int gi = 0; gi < ng; gi++) {
                          if (gobjs[gi].is_mod) continue;
                          int od = gobjs[gi].dp, osy = gobjs[gi].sy;
                          /* First-fit: check all modules in file order to see which one claims this object */
                          int assigned_mi = -1;
                          for (int ti = 0; ti < n_bmod; ti++) {
                              if (od >= mod_ds[ti] && od <= mod_de[ti] &&
                                  osy >= mod_ys[ti] && osy <= mod_ye[ti]) {
                                  assigned_mi = ti;
                                  break;
                              }
                          }
                          if (assigned_mi != mi) continue;
                           int wx_blks = gobjs[gi].wx;
                          int ii = gobjs[gi].ii;
                           int hdr_idx = 0;
                           for (int di = 0; di < n_bdds; di++) {
                               if (bdds[di].idx == ii) {
                                    wx_blks = (wx_blks & 0xFFF0) | 0x0040 | (gobjs[gi].fl & 0x0F);
                   hdr_idx = g.load2 ? di | ((gobjs[gi].fl >> 4) & 3) << 12 : di * 2;
                    break;
                               }
                           }
                          blk_objs[n_blk].wx = wx_blks;
                         /* Module-local coordinates: x relative to first object, y relative to sy_base */
                         int first_d = mod_first_depth[mi];
                         blk_objs[n_blk].x = od - (first_d >= 0 ? first_d : mod_ds[mi]);
                          blk_objs[n_blk].y = osy - mod_min_sy[mi];
                         blk_objs[n_blk].ii = hdr_idx;
                         n_blk++;
                     }
                       /* Output in BDB file order (no sorting) */
                        const char *hx2 = g.old_mode && !g.intel_hex ? ">%X" : g.load2 ? "0%XH" : "0%xH";
                        for (int bi = 0; bi < n_blk; bi++) {
                             if (bi == 0) {
                                fprintf(g.bgnd_fp, "\t.word\t");
                                fprintf(g.bgnd_fp, hx2, blk_objs[bi].wx);
                                fprintf(g.bgnd_fp, "\t;flags\r\n");
                                fprintf(g.bgnd_fp, "\t.word\t%d,%d ;x,y\r\n", blk_objs[bi].x, blk_objs[bi].y);
                                fprintf(g.bgnd_fp, "\t.word\t");
                                fprintf(g.bgnd_fp, hx2, blk_objs[bi].ii);
                                fprintf(g.bgnd_fp, "\t;pal5,pal4,hdr13-0\r\n");
                            } else {
                                fprintf(g.bgnd_fp, "\t.word\t");
                                fprintf(g.bgnd_fp, hx2, blk_objs[bi].wx);
                                fprintf(g.bgnd_fp, ",%d,%d,", blk_objs[bi].x, blk_objs[bi].y);
                                fprintf(g.bgnd_fp, hx2, blk_objs[bi].ii);
                                fprintf(g.bgnd_fp, "\r\n");
                           }
                       }
                       fprintf(g.bgnd_fp, "\t.word\t0FFFFH\t;End Marker\r\n");
                 }
             }

            /* BMOD sections (after all BLKS sections) */
            if (g.verbose) {
                printf("  BMOD enter ng=%d n_bmod=%d bmod[0]='%s'\n", ng, n_bmod, n_bmod>0?bmod_list[0]:"?");
                for (int z = 0; z < ng && z < 8; z++)
                    printf("  ][%d] is_mod=%d name='%s'\n", z, gobjs[z].is_mod, gobjs[z].name);
            }
            if (g.bgnd_fp && n_bmod > 0) {
                for (int mi = 0; mi < n_bmod; mi++) {
                    const char *mn = bmod_list[mi];
                    int mw = 0, mh = 0;
                    /* Compute bounding box from object positions + image sizes */
                    int min_d = 99999, max_de = 0, min_sy = 99999, max_se = 0;
                    int found_any = 0;
                     for (int gj = 0; gj < ng; gj++) {
                         if (gobjs[gj].is_mod) continue;
                         int od = gobjs[gj].dp, osy = gobjs[gj].sy;
                         /* First-fit: check all modules in file order */
                         int assigned_mi = -1;
                         for (int ti = 0; ti < n_bmod; ti++) {
                             if (od >= mod_ds[ti] && od <= mod_de[ti] &&
                                 osy >= mod_ys[ti] && osy <= mod_ye[ti]) {
                                 assigned_mi = ti;
                                 break;
                             }
                         }
                         if (assigned_mi != mi) continue;
                         int ii = gobjs[gj].ii;
                        int iw = 0, ih = 0;
                        for (int di = 0; di < n_bdds; di++)
                            if (bdds[di].idx == ii) { iw = bdds[di].w; ih = bdds[di].h; break; }
                        if (od < min_d) min_d = od;
                        if (od + iw > max_de) max_de = od + iw;
                        if (osy < min_sy) min_sy = osy;
                        if (osy + ih > max_se) max_se = osy + ih;
                        found_any = 1;
                    }
                    if (found_any) {
                        mw = max_de - min_d;
                        mh = max_se - min_sy;
                    } else {
                        mw = mod_de[mi] - mod_ds[mi];
                        mh = mod_ye[mi] - mod_ys[mi];
                    }
                    if (g.bgndequ_fp && mod_obj_count[mi] > 0) {
                        fprintf(g.bgndequ_fp, "W%s .EQU\t%d\r\n", mn, mw);
                        fprintf(g.bgndequ_fp, "H%s .EQU\t%d\r\n", mn, mh);
                    }
                fprintf(g.bgnd_fp, "%sBMOD:\r\n", mn);
                fprintf(g.bgnd_fp, "\t.word\t%d,%d,%d\t;x size, y size, #blocks\r\n", mw, mh, mod_obj_count[mi]);
                fprintf(g.bgnd_fp, "\t.long\t%sBLKS, %s, %sPALS\r\n", mn, cur_hdrs, hdr_suffix);
                }
            }
            if (g.bgndtbl_glo_fp) {
                for (int pi = 0; pi < np; pi++)
                    fprintf(g.bgndtbl_glo_fp, "\t.globl\t%s\r\n", pals[pi].name);
                for (int bi = 0; bi < n_bmod; bi++)
                    fprintf(g.bgndtbl_glo_fp, "\t.globl\t%sBMOD\r\n", bmod_list[bi]);
            }

            if (g.bgndpal_fp)
                for (int pi = 0; pi < np; pi++) {
                    /* Skip palettes already defined in IMGPAL.ASM */
                    int already_written = 0;
                    for (int pi2 = 0; pi2 < g.n_palettes; pi2++)
                        if (g.palettes[pi2].written && strcmp(g.palettes[pi2].name, pals[pi].name) == 0)
                            { already_written = 1; break; }
                    if (g.load2 && bgnd_pal_seen(pals[pi].name)) already_written = 1;
                    if (already_written) continue;
                    fprintf(g.bgndpal_fp, "%s:\t;PAL #%d\r\n", pals[pi].name, pi);
                    fprintf(g.bgndpal_fp, "\t.word\t%d\t;pal size\r\n", pals[pi].cnt);
                    if (!g.load2) fputs("\t.word\t", g.bgndpal_fp);
                    const char *hx3 = g.old_mode && !g.intel_hex ? ">%X" : "%04XH";
                    for (int ci = 0; ci < pals[pi].cnt; ci++) {
                        if (g.load2) {      /* ten to a line, zero-prefixed hex */
                            fprintf(g.bgndpal_fp, "%s0%XH", ci % 10 ? "," : "\t.word ", pals[pi].colors[ci]);
                            if (ci % 10 == 9 || ci == pals[pi].cnt - 1) fputs("\r\n", g.bgndpal_fp);
                            continue;
                        }
                        fprintf(g.bgndpal_fp, hx3, pals[pi].colors[ci]);
                        if (ci < pals[pi].cnt - 1) fputc(',', g.bgndpal_fp);
                    }
                    if (!g.load2) fputs("\r\n\r\n", g.bgndpal_fp);
                }

            /* LOAD2 lists each background's palettes after the new ones */
            if (g.load2 && g.bgndpal_fp && np > 0) {
                fprintf(g.bgndpal_fp, "\r\n%sPALS:\r\n", hdr_suffix);
                for (int pi = 0; pi < np; pi++)
                    fprintf(g.bgndpal_fp, "\t.long\t%s\r\n", pals[pi].name);
            }

            if (g.verbose) printf("  %s: %d BDD images, %d BGND output, %d palettes\n", bdb_name, n_bdds, bgnd_count, np);
            free(bdd_data);
        }

        else if (!strncmp(upper, "MON>", 4)) g.mon = 1;
        else if (!strncmp(upper, "MOF>", 4)) g.mon = 0;
        else if (!strncmp(upper, "BON>", 4)) g.bon = 1;
        else if (!strncmp(upper, "BOF>", 4)) g.bon = 0;
        else if (!strncmp(upper, "ROM>", 4)) { }
        else if (!strncmp(upper, "RLC>", 4)) { g.rlc = !g.rlc; }
        else if (!strncmp(upper, "--->", 4)) {
            if (want_seq) seq_collect(upper + 4);
            if (cur.imgfile) parse_imglist(line, &cur, 0);
        }
        else if (strstr(upper, ".IMG")) {
            char fname[MAX_PATH];
            sscanf(line, "%s", fname);
            upcase(fname);
            if (cur.imgfile) { free(cur.imgfile->norm_images); free(cur.imgfile->data); free(cur.imgfile); }
            cur.imgfile = img_load_try(g.imgdir, fname);
            if (!cur.imgfile)
                fprintf(stderr, "WARNING: cannot load IMG file: %s\n", fname);
            else {
                strncpy(cur.imgpath, fname, MAX_PATH-1);
                if (g.verbose) printf("Loaded: %s (%d images)\n", fname, cur.imgfile->n_images);
                /* /OLD mode: SEQ output (IMGASEQ.ASM) — structure differs from
                 * documented format for old-format IMGs; needs more research */
            }
        }
    }

    fclose(f);
    if (g.asm_fp) { fclose(g.asm_fp); g.asm_fp = NULL; }
    /* Write .TEXT/^Z trailer to all opened TBL files (LOADW writes trailer only at end) */
    for (int ft = 0; ft < g.n_tbl_files; ft++) {
        const char *ext = strrchr(g.tbl_files[ft], '.');
        if (g.old_mode && ext && (strcmp(ext, ".ASM") == 0 || strcmp(ext, ".GLO") == 0))
            continue; /* /OLD: skip .TEXT for ASM/GLO files */
        if (g.load2 && strstr(g.tbl_files[ft], "IMGTBL.ASM"))
            continue; /* LOAD2 ends it with the .include lines */
        FILE *tf = fopen(g.tbl_files[ft], "r+");
        if (tf) {
            fseek(tf, 0, SEEK_END);
            fprintf(tf, "\t.TEXT\r\n");
            if (g.old_mode == 2) {
                fputc(0x1a, tf);
                fprintf(tf, "\r\n");
                fputc(0x1a, tf);
            } else if (!g.old_mode) {
                fputc(0x1a, tf);
            }
            fclose(tf);
        }
    }
    g.n_tbl_files = 0;
    if (cur.imgfile) { free(cur.imgfile->norm_images); free(cur.imgfile->data); free(cur.imgfile); }
}

/* =========================================================================
 * IRW file writer
 * ========================================================================= */

static void write_irw(const char *path) {
    uint8_t hdr[IRW_HDR_SIZE];
    memset(hdr, 0, sizeof(hdr));
    strncpy((char*)hdr, IRW_DATE_STR, 8);

    /* LOADW emits the bit stream as whole 16-bit words, so the data section is
     * padded up to a 16-bit boundary (irw_word already counts the flushed
     * words, including the final partial one). */
    uint32_t data_bytes = irw_word ? irw_word : (uint32_t)((g.irw_bit + 7) / 8);
    /* magic constants at 0x20-0x23 */
    hdr[0x20] = 0x94; hdr[0x21] = 0x01;  /* 0x0194 */
    hdr[0x22] = 0x64; hdr[0x23] = 0x00;  /* 0x0064 */
    /* base_addr from ***> at 0x2C (uint32 LE) */
    uint32_t base = g.base_addr;
    if (g.dual_bank) {
        if (g.load2) ;
                    else {
                        int dbank = g.base_addr >= 0x2000000 ? (int)((g.base_addr - 0x2000000) / 0x4000000) : 0;
        base += (uint32_t)dbank * 0x2000000;
                    }
    }
    hdr[0x2C] = (uint8_t)((base >> 0) & 0xff);
    hdr[0x2D] = (uint8_t)((base >> 8) & 0xff);
    hdr[0x2E] = (uint8_t)((base >> 16) & 0xff);
    hdr[0x2F] = (uint8_t)((base >> 24) & 0xff);
    /* data section size at 0x30 (uint32 LE, header-exclusive) */
    hdr[0x30] = (uint8_t)(data_bytes & 0xff);
    hdr[0x31] = (uint8_t)((data_bytes >> 8) & 0xff);
    hdr[0x32] = (uint8_t)((data_bytes >> 16) & 0xff);
    hdr[0x33] = (uint8_t)((data_bytes >> 24) & 0xff);
    /* uint16 LE sum checksum at 0x34 (discard trailing odd byte) */
    {
        uint32_t sum = 0;
        for (uint32_t i = 0; i + 1 < data_bytes; i += 2) {
            uint16_t w = (uint16_t)g.irw_data[i] | ((uint16_t)g.irw_data[i + 1] << 8);
            sum = (sum + w) & 0xFFFFFFFF;
        }
        hdr[0x34] = (uint8_t)(sum & 0xff);
        hdr[0x35] = (uint8_t)((sum >> 8) & 0xff);
        hdr[0x36] = (uint8_t)((sum >> 16) & 0xff);
        hdr[0x37] = (uint8_t)((sum >> 24) & 0xff);
    }
    /* always 4 at 0x38 */
    hdr[0x38] = 0x04;
    /* flags at 0x3C: 0xFFFF for /OLD, otherwise the ***> bank number */
    if (g.old_mode) {
        hdr[0x3C] = 0xFF; hdr[0x3D] = 0xFF;
    } else {
        hdr[0x3C] = (uint8_t)(g.bank & 0xff);
        hdr[0x3D] = (uint8_t)((g.bank >> 8) & 0xff);
        if (g.load2 && !g.has_bank) hdr[0x3C] = hdr[0x3D] = 0xFF;
    }

    FILE *f = fopen(path, "wb");
    if (!f) die("cannot create IRW file: %s", path);
    if (!g.raw_headerless)
        fwrite(hdr, 1, sizeof(hdr), f);
    fwrite(g.irw_data, 1, data_bytes, f);
    fclose(f);

    {
        uint32_t magic = (uint32_t)hdr[0x20] | ((uint32_t)hdr[0x21]<<8)
                       | ((uint32_t)hdr[0x22]<<16) | ((uint32_t)hdr[0x23]<<24);
        uint32_t dsize = (uint32_t)hdr[0x30] | ((uint32_t)hdr[0x31]<<8)
                       | ((uint32_t)hdr[0x32]<<16) | ((uint32_t)hdr[0x33]<<24);
        uint32_t cksum = (uint32_t)hdr[0x34] | ((uint32_t)hdr[0x35]<<8)
                       | ((uint32_t)hdr[0x36]<<16) | ((uint32_t)hdr[0x37]<<24);
        uint32_t f38   = (uint32_t)hdr[0x38] | ((uint32_t)hdr[0x39]<<8)
                       | ((uint32_t)hdr[0x3A]<<16) | ((uint32_t)hdr[0x3B]<<24);
        uint32_t f3c   = (uint32_t)hdr[0x3C] | ((uint32_t)hdr[0x3D]<<8);
        printf("Size: %u bytes\n", IRW_HDR_SIZE + data_bytes);
        printf("Version: %.8s\n", (char*)hdr);
        printf("Magic: 0x%08X\n", magic);
        printf("Addr:  0x%08X\n", base);
        printf("Dsize: %u (actual payload: %u)\n", dsize, data_bytes);
        printf("Cksum: 0x%08X\n", cksum);
        printf("0x38:  0x%08X\n", f38);
        printf("0x3C:  0x%04X\n", f3c);
    }

    if (g.verbose)
        printf("Wrote IRW: %s (%u bytes data, %u bits)%s\n",
               path, data_bytes, g.irw_bit,
               g.raw_headerless ? " [headerless]" : "");
}

/* =========================================================================
 * Command line
 * ========================================================================= */

/* copy a directory name, accepting DOS separators on other systems */
static void set_dir(char *dst, const char *src) {
    snprintf(dst, MAX_PATH, "%s", src ? src : "");
    for (char *p = dst; *p; p++)
        if (*p == '\\') *p = PATH_SEP;
    size_t n = strlen(dst);
    while (n > 1 && (dst[n-1] == '/' || dst[n-1] == '\\')) dst[--n] = 0;
}

/* The LOD file: ".LOD" is added if there is no extension, and a bare name is
 * looked for in `dir`.  Other spellings of the case are tried too. */
static void find_lod(char *path, const char *dir) {
    char name[MAX_PATH], full[MAX_PATH];
    const char *base = basename_p(path);
    int bare = base == path;
    for (int pass = 0; pass < 3; pass++) {
        snprintf(name, MAX_PATH, "%s", path);
        char *b = name + (base - path);
        if (pass == 1) upcase(b);
        if (pass == 2) for (char *q = b; *q; q++) *q = (char)tolower((unsigned char)*q);
        if (!strchr(b, '.') && strlen(name) + 5 < MAX_PATH)
            strcat(name, pass == 2 ? ".lod" : ".LOD");
        if (bare && dir[0]) path_cat(full, dir, name, MAX_PATH);
        else snprintf(full, MAX_PATH, "%s", name);
        FILE *f = fopen(full, "r");
        if (f) { fclose(f); break; }
        if (pass == 2) return;                       /* not found: report what was typed */
    }
    snprintf(path, MAX_PATH, "%s", full);
}

static void print_directives(void) {
    fputs(
    ".LOD file directives (one per line; lines starting ; or / are comments):\n"
    "\n"
    "  name.img            image library to read from\n"
    "  ---> A,B,C          images to load from it (NAME:xx, NAME*n scales)\n"
    "  BBB> NAME           load a background from NAME.BDB / .BDD\n"
    "  FRM> NAME           load a raw frame file, NAME.BIN\n"
    "  ***> addr[,bank]    image memory address (hex) and bank\n"
    "  ASM> FILE           table file for the images that follow\n"
    "  GLO> FILE           file for their global labels\n"
    "  IHDR FIELD:size,..  layout of an image header\n"
    "  PPP> n              bits per pixel, 0 = from the pixels\n"
    "  PON> / POF>         palettes on / off\n"
    "  ZON> / ZOF>         zero compression on / off\n"
    "  MON> / MOF>         multipart images on / off (one part per point table box)\n"
    "  BON> / BOF>         collision box line on / off\n"
    "  CON> / COF>         share identical images on / off\n"
    "  XON> / XOF>         extra zero pixel column and row on / off\n"
    "  RLC>                run-length coding on / off (/OLD)\n"
    "\n"
    "Not supported: UNI>, UFN>, UGL> (universe files), MPB>, ZAL>.\n",
    stdout);
}

static void print_usage(const char *arg) {
    printf("loadimg v%s - Williams/Midway arcade image loader (replaces LOAD.EXE / LOAD2.EXE)\n", VERSION);
    fputs(
    "Usage: loadimg <lod_file> [flags]\n"
    "\n"
    "  lod_file   the load list; \".LOD\" is added if missing.  A name without a\n"
    "             directory is taken from IMGDIR if that is set (see /D)\n"
    "\n"
    "Output:\n"
    "  /T[=DIR]   write the table files (.TBL, .ASM, .GLO), in DIR if given\n"
    "  /TI        write the table files into the image directory\n"
    "  /F=DIR     directory for the .IRW image file (the .IRW is always written)\n"
    "  /FI        write the .IRW into the image directory\n"
    "  /R[=DIR]   write the .IRW without its 0x44-byte header, in DIR if given\n"
    "  /A         append to existing table files instead of overwriting them\n"
    "\n"
    "Input:\n"
    "  /I=DIR     directory of the .IMG and .BIN files (/O=DIR is the same);\n"
    "             the default is the IMGDIR environment variable\n"
    "  /D=DIR     directory of the LOD file\n"
    "  /DI /DS /DC   LOD file in IMGDIR, in SRCDIR, in the current directory\n"
    "\n"
    "Image data and tables:\n"
    "  /E         dual-banked image memory (bank from the ***> line)\n"
    "  /P         pad each row to a multiple of 4 pixels\n"
    "  /L         start every image on a 16-bit boundary\n"
    "  /B         bits per pixel from the palette's size, not from the pixels\n"
    "  /3         at most 3 scales per image\n"
    "  /LOAD2     write tables as LOAD2.EXE did (NBA Hangtime); use with /E\n"
    "\n"
    "Old loaders:\n"
    "  /OLD       LOAD.EXE 4.50, 4/27/90 (Narc, Trog)\n"
    "  /OLD2      LOAD.EXE 4.65, 9/3/91 (Total Carnage)\n"
    "             both: >XXXX hex, no CTRL field, RLC> run-length coding, 8 bpp\n"
    "  /H         with /OLD or /OLD2, write 0XXXXH hex instead;\n"
    "             without a LOD file, explain the .LOD directives\n"
    "\n"
    "Other:\n"
    "  /V         verbose\n"
    "  /X         accepted for old batch files (nothing is ever downloaded)\n"
    "  /SEQ       write <lod>.SEQ, animation tables built from the image names\n"
    "             (in the /T directory), as Williams' WWFLD did\n"
    "  -v         print the version (also --version)\n"
    "  /?, -?     show this help (also --help, or no arguments)\n"
    "\n"
    "Not supported from LOAD2: /S and /U (universe files), and /I without a\n"
    "directory (background data in image ROM).\n"
    "\n"
    "Flags are not case sensitive.\n"
    "\n"
    "Examples:\n"
    "  loadimg MK2MIL /P /T=C:\\TMP\n"
    "  loadimg MK2MIL.LOD /P /T /V\n"
    "  loadimg MK2MIL /R=/tmp/out      (headerless raw file)\n",
    stdout);
    if (arg) printf("\nUnknown argument: %s\n", arg);
}

int main(int argc, char *argv[]) {
    if (argc < 2) { print_usage(NULL); return 1; }

    memset(&g, 0, sizeof(g));
    g.dedup = 1;  /* CON> (checksums ON) by default, matching LOADW */
    g.pon = 1;
    g.build_raw = 1;
    g.build_tables = 0;

    char lod_file[MAX_PATH] = {0};
    char tbl_dir[MAX_PATH] = {0};
    char raw_dir[MAX_PATH] = {0};
    char lod_dir_flag = 0;                  /* the letter or '=' after /D */

    set_dir(g.imgdir, getenv("IMGDIR"));

    for (int i = 1; i < argc; i++) {
        char *a = argv[i];
        if (strcmp(a, "-?") == 0 || strcmp(a, "--help") == 0) { print_usage(NULL); return 0; }
        if (strcmp(a, "--version") == 0 || strcmp(a, "-v") == 0) {
            printf("loadimg v%s\n", VERSION);
            return 0;
        }
        if (a[0] == '/') {
            /* Multi-char flags before single-char switch */
            { char abuf[64]; strncpy(abuf, a, 63); abuf[63] = 0; upcase(abuf);
              if (strcmp(abuf, "/OLD") == 0) { g.old_mode = 1; continue; }
              if (strcmp(abuf, "/OLD2") == 0) { g.old_mode = 2; continue; }
              if (strcmp(abuf, "/H") == 0) { g.intel_hex = 1; continue; }
              if (strcmp(abuf, "/LOAD2") == 0) { g.load2 = 1; continue; }
              if (strcmp(abuf, "/SEQ") == 0) { want_seq = 1; continue; } }

            char flag = (char)toupper((unsigned char)a[1]);
            char *val = a + 2;

            if (flag == 'S' || flag == 'U') {
                fprintf(stderr, "%s: LOAD2's universe file options (/S, /U) are not supported\n", a);
                return 1;
            }
            if (flag == 'I' && !*val) {
                fprintf(stderr, "%s: give a directory (/I=DIR). LOAD2's /I, background data in image ROM,"
                                " is not supported\n", a);
                return 1;
            }

            switch (flag) {
            case 'T':
                g.build_tables = 1;
                if (*val == '=') strncpy(tbl_dir, val+1, MAX_PATH-1);
                else if (toupper((unsigned char)*val) == 'I') strncpy(tbl_dir, g.imgdir, MAX_PATH-1);
                else if (toupper((unsigned char)*val) == 'S') set_dir(tbl_dir, getenv("SRCDIR"));
                break;
            case 'F':
                g.build_raw = 1;
                if (*val == '=') strncpy(raw_dir, val+1, MAX_PATH-1);
                else if (toupper((unsigned char)*val) == 'I') strncpy(raw_dir, g.imgdir, MAX_PATH-1);
                else if (toupper((unsigned char)*val) == 'S') set_dir(raw_dir, getenv("SRCDIR"));
                break;
            case 'I': strncpy(g.imgdir, val[0]=='='?val+1:val, MAX_PATH-1); break;
            case 'D':
                lod_dir_flag = (char)toupper((unsigned char)*val);
                if (lod_dir_flag == '=') set_dir(g.loddir, val + 1);
                else if (!lod_dir_flag || !strchr("ISC", lod_dir_flag) || val[1]) {
                    fprintf(stderr, "Unknown flag: %s\n", a);
                    print_usage(a);
                    return 1;
                }
                break;
            case 'O': strncpy(g.imgdir, val[0]=='='?val+1:val, MAX_PATH-1); break;
            case 'V': g.verbose = 1; break;
            case 'E': g.dual_bank = 1; break;
            case 'P': g.pad4bits = 1; break;
            case 'R':
                g.raw_headerless = 1;
                g.build_raw = 1;
                if (*val == '=') strncpy(raw_dir, val+1, MAX_PATH-1);
                break;
            case 'L': g.align16 = 1; break;
            case 'B': g.bpp_from_pal = 1; break;
            case 'X': break;                        /* "do not download": there is no board */
            case '3': g.limit3scales = 1; break;
            case 'A': g.append = 1; break;
            case '?': print_usage(NULL); return 0;
            default:
                fprintf(stderr, "Unknown flag: %s\n", a);
                print_usage(a);
                return 1;
            }
        } else {
            strncpy(lod_file, a, MAX_PATH-1);
        }
    }

    if (!lod_file[0]) {
        if (g.intel_hex) { print_directives(); return 0; }      /* /H on its own, as LOAD2 */
        fprintf(stderr, "No LOD file specified.\n"); return 1;
    }

    if (lod_dir_flag == 'S') set_dir(g.loddir, getenv("SRCDIR"));
    else if (!lod_dir_flag || lod_dir_flag == 'I') snprintf(g.loddir, MAX_PATH, "%s", g.imgdir);
    else if (lod_dir_flag == 'C') g.loddir[0] = 0;
    find_lod(lod_file, g.loddir);

    if (g.old_mode == 1) g.dedup = 0;  /* /OLD1: most LOAD.EXE 4.50 builds lack sprite dedup */
    /* /OLD2 (LOAD.EXE 4.65): dedup on with per-line scoping + ANIX/ANIY + memcmp verification */

    if (tbl_dir[0]) strncpy(g.tbldir, tbl_dir, MAX_PATH-1);

    char lod_base[MAX_PATH];
    change_ext(lod_base, basename_p(lod_file), "", MAX_PATH);
    int bl = (int)strlen(lod_base);
    if (bl > 0 && lod_base[bl-1] == '.') lod_base[bl-1] = 0;

    char asm_path[MAX_PATH], glo_path[MAX_PATH], pal_path[MAX_PATH], irw_path[MAX_PATH];
    char lod_base_upper[MAX_PATH];
    strncpy(lod_base_upper, lod_base, MAX_PATH-1);
    upcase(lod_base_upper);

    char tbl_name[MAX_PATH];
    snprintf(tbl_name, MAX_PATH, "%sIMG.TBL", lod_base_upper);

    if (tbl_dir[0]) {
        path_cat(asm_path, tbl_dir, tbl_name, MAX_PATH);
        path_cat(glo_path, tbl_dir, "IMGTBL.GLO", MAX_PATH);
        path_cat(pal_path, tbl_dir, "IMGPAL.ASM", MAX_PATH);
    } else {
        if (g.old_mode)
            strncpy(asm_path, "IMGTBL.ASM", MAX_PATH-1);
        else
            strncpy(asm_path, tbl_name, MAX_PATH-1);
        strncpy(glo_path, "IMGTBL.GLO", MAX_PATH-1);
        strncpy(pal_path, "IMGPAL.ASM", MAX_PATH-1);
    }

    char irw_name[MAX_PATH];
    snprintf(irw_name, MAX_PATH, "%s.IRW", lod_base_upper);
    if (raw_dir[0])
        path_cat(irw_path, raw_dir, irw_name, MAX_PATH);
    else
        strncpy(irw_path, irw_name, MAX_PATH-1);

    if (g.build_tables) {
        g.asm_fp = fopen(asm_path, g.append ? "a" : "w");
        if (!g.asm_fp) die("cannot create: %s", asm_path);
        if (!g.append) {
            if (g.old_mode && !g.intel_hex) {
                fprintf(g.asm_fp, "\t.FILE 'imgtbl.asm'\r\n");
                fprintf(g.asm_fp, "\t.OPTION B,D,L,T\r\n");
                fprintf(g.asm_fp, "\r\n");
                fprintf(g.asm_fp, "\t.include imgtbl.glo\r\n");
                fprintf(g.asm_fp, "\t.DATA\r\n");
                fprintf(g.asm_fp, "\t.even\r\n");
            } else {
                write_tbl_header(g.asm_fp);
            }
        }
        strncpy(g.main_glo_path, glo_path, MAX_PATH-1);
        strncpy(g.main_pal_path, pal_path, MAX_PATH-1);
        g.glo_fp = fopen(glo_path, g.append ? "a" : "w");
        if (!g.glo_fp) die("cannot create: %s", glo_path);
        g.pal_fp = fopen(pal_path, g.append ? "a+" : "w+");
        if (!g.pal_fp) die("cannot create: %s", pal_path);
        if (!g.append)
            write_pal_header(g.pal_fp);
        else
            read_old_pals(g.pal_fp);
    }

    g.irw_alloc = 1024 * 1024;
    g.irw_data = (uint8_t*)calloc(1, g.irw_alloc);
    g.irw_size = 0;
    g.irw_bit = 0;
    irw_acc = 0;
    irw_bc = 0;
    irw_word = 0;
    g.sagpal_combined = 1; /* default: combined SAG+PAL (NARC style); POF> sets to 0 */

    scan_bpp(lod_file);
    scan_for_bbb(lod_file);
    process_lod(lod_file);

    irw_finalize();
    if (g.build_raw) write_irw(irw_path);

    /* Generate IMGTBL.ASM wrapper (includes all GLO files) */
    if (g.build_tables && g.pal_fp) {
        char imgasm_path[MAX_PATH];
        if (g.tbldir[0])
            path_cat(imgasm_path, g.tbldir, "IMGTBL.ASM", MAX_PATH);
        else
            strncpy(imgasm_path, "IMGTBL.ASM", MAX_PATH-1);
        /* Check if already written (via ASM> directive) */
        int need_write = 1;
        if (g.asm_path[0]) {
            char up_asm[64]; strncpy(up_asm, g.asm_path, 63); upcase(up_asm);
            char up_img[64]; strncpy(up_img, "IMGTBL.ASM", 63); upcase(up_img);
            if (strstr(up_asm, up_img)) {
                if (g.old_mode) {
                    /* /OLD: IMGTBL.ASM was written via ASM> directives. The final
                     * header wrapper is not needed (data already appended). */
                    need_write = 0;
                } else {
                    need_write = 0;
                }
            }
        }
        if (need_write) {
            FILE *imgasm_fp = fopen(imgasm_path, g.append ? "a" : "w");
            if (imgasm_fp) {
                if (!g.append) {
                    if (g.old_mode) {
                        fprintf(imgasm_fp, "\t.FILE 'imgtbl.asm'\r\n");
                        fprintf(imgasm_fp, "\t.OPTION B,D,L,T\r\n");
                        fprintf(imgasm_fp, "\r\n");
                        fprintf(imgasm_fp, "\t.include imgtbl.glo\r\n");
                        fprintf(imgasm_fp, "\t.DATA\r\n");
                        fprintf(imgasm_fp, "\t.even\r\n");
                    } else {
                        fprintf(imgasm_fp, "\t.FILE \"imgtbl.asm\"\r\n");
                        fprintf(imgasm_fp, "\t.OPTION B,D,L,T\r\n");
                        fprintf(imgasm_fp, "\r\n");
                        fprintf(imgasm_fp, "\t.include imgtbl.glo\r\n");
                        fprintf(imgasm_fp, "\t.DATA\r\n");
                        fprintf(imgasm_fp, "\t.even\r\n");
                    }
                }
                if (!g.old_mode && g.n_glo_files > 0)
                    fprintf(imgasm_fp, "\r\n");
                if (!g.old_mode && !g.load2) {     /* /LOAD2 appends them below */
                    for (int gi = 0; gi < g.n_glo_files; gi++) {
                        fprintf(imgasm_fp, "\t.include %s\r\n", g.glo_files[gi]);
                        if (gi < g.n_glo_files - 1)
                            fprintf(imgasm_fp, "\r\n");
                    }
                }
                fclose(imgasm_fp);
            }
        }
        /* If IMGTBL.ASM was written via ASM> (need_write=0), insert GLO includes
         * right after the header (.even line), not at the end.
         * Skip for /OLD mode: header already has .include imgtbl.glo and
         * BGNDTBL.GLO is handled by the BBB handler. */
        if (!need_write && g.n_glo_files > 0 && !g.old_mode && !g.load2) {
            FILE *imgasm_fp = fopen(imgasm_path, "r");
            if (imgasm_fp) {
                char buf[65536];
                size_t len = fread(buf, 1, sizeof(buf), imgasm_fp);
                fclose(imgasm_fp);
                /* Find ".even" line and insert GLO includes after it */
                char *even_pos = strstr(buf, ".even");
                if (even_pos) {
                    char *after_even = even_pos + 5; /* past ".even" */
                    while (*after_even == '\r' || *after_even == '\n') after_even++;
                    char suffix[4096];
                    int slen = 0;
                    for (int gi = 0; gi < g.n_glo_files; gi++) {
                        slen += snprintf(suffix + slen, sizeof(suffix) - slen,
                            "\r\n\t.include %s", g.glo_files[gi]);
                    }
                    slen += snprintf(suffix + slen, sizeof(suffix) - slen, "\r\n");
                    size_t before_len = (size_t)(after_even - buf);
                    size_t after_len = len - before_len;
                    imgasm_fp = fopen(imgasm_path, "w");
                    if (imgasm_fp) {
                        fwrite(buf, 1, before_len, imgasm_fp);
                        fwrite(suffix, 1, slen, imgasm_fp);
                        fwrite(after_even, 1, after_len, imgasm_fp);
                        fclose(imgasm_fp);
                    }
                }
            }
        }
    }

    if (g.load2 && g.build_tables) {
        /* LOAD2 ends IMGTBL.ASM with the other global files */
        char path[MAX_PATH];
        if (g.tbldir[0]) path_cat(path, g.tbldir, "IMGTBL.ASM", MAX_PATH);
        else strncpy(path, "IMGTBL.ASM", MAX_PATH-1);
        if (g.asm_fp) fflush(g.asm_fp);
        FILE *f = g.n_glo_files ? fopen(path, "a") : NULL;
        for (int gi = 0; f && gi < g.n_glo_files; gi++)
            if (strcasecmp(g.glo_files[gi], "IMGTBL.GLO"))
                fprintf(f, "\t.include %s\r\n\r\n", g.glo_files[gi]);
        if (f) fclose(f);
    }

    if (g.asm_fp && !(g.load2 && strstr(g.asm_path, "IMGTBL.ASM"))) {
        fprintf(g.asm_fp, "\t.TEXT\r\n");
        if (g.old_mode == 2) {
            fputc(0x1a, g.asm_fp);
            fprintf(g.asm_fp, "\r\n");
            fputc(0x1a, g.asm_fp);
        } else if (!g.old_mode) {
            fputc(0x1a, g.asm_fp);
        }
        fclose(g.asm_fp);
    }
    if (want_seq) {
        char name[MAX_PATH], path[MAX_PATH];
        snprintf(name, sizeof name, "%s.SEQ", lod_base_upper);
        if (g.tbldir[0]) path_cat(path, g.tbldir, name, MAX_PATH);
        else strncpy(path, name, MAX_PATH-1), path[MAX_PATH-1] = 0;
        seq_write(path);
    }
    if (g.glo_fp) fclose(g.glo_fp);
    if (g.pal_fp) {
        fseek(g.pal_fp, 0, SEEK_END);
        long pos = ftell(g.pal_fp);
        fprintf(stderr, "PAL_TRUNC: pos=%ld\n", pos);
        if (pos >= 4) {    /* drop the blank line after the last palette, nothing else */
            char tail[4];
            fseek(g.pal_fp, pos - 4, SEEK_SET);
            if (fread(tail, 1, 4, g.pal_fp) == 4 && !memcmp(tail, "\r\n\r\n", 4)
                    && ftruncate(fileno(g.pal_fp), pos - 2))
                die("cannot trim: %s", pal_path);
        }
        fclose(g.pal_fp);
    }
    if (g.bgnd_fp) fclose(g.bgnd_fp);
    if (g.bgndpal_fp) fclose(g.bgndpal_fp);
    if (g.bgndequ_fp) fclose(g.bgndequ_fp);
    if (g.bgndtbl_glo_fp) fclose(g.bgndtbl_glo_fp);
    free(g.irw_data);

    {
        uint32_t total_bytes = g.irw_bit ? ((g.irw_bit + 7) / 8) : 0;
        printf("\nBytes Written to Raw File...\n");
        printf("\tIn IMAGE RAM records        %u dec\t   %X hex\n", total_bytes, total_bytes);
        printf("\n");
        printf("\tTOTAL bytes written         %u dec\t   %X hex, in %d records.\n",
               total_bytes, total_bytes, g.n_images > 0 ? g.n_images : 1);
        printf("\n");
        printf("Bytes Represented in Tables ... %u dec %X hex\n", total_bytes, total_bytes);
        printf("\n");
        if (g.n_small_uncompressed > 0)
            printf("%d images were NOT zero-compressed because they are\n"
                   "\tsmaller than 10 pixels wide.\n", g.n_small_uncompressed);
        if (g.bgnd_dedup_matches > 0)
            printf("Skipped %d duplicate bytes in %d background checksum matches.\n",
                   g.bgnd_dedup_bytes, g.bgnd_dedup_matches);
    }

    printf("Done. %d images processed.\n", g.n_images);
    return 0;
}
