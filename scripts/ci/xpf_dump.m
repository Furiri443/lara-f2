// xpf_dump -- run XPF against a kernelcache and dump every offset it resolves
// as JSON, so CI can map them into a lara offsets profile. macOS only (links
// the arm64/arm64e libxpf.dylib); built and run on the macos CI runner.
//
//   clang -arch arm64 -fobjc-arc xpf_dump.m -I lara/headers \
//         lara/lib/libxpf.dylib -o xpf_dump
//   ./xpf_dump <kernelcache> > raw_xpf.json
//
// The output is a flat JSON object of { "<xpf item name>": <uint64>, ... }
// for the base/translation/struct sets. scripts/xpf_to_lara.py maps those into
// lara_offsets / carrier_offsets.
#import <Foundation/Foundation.h>
#import <xpc/xpc.h>
#include <stdio.h>

// xpf.h is not self-contained (it pulls in XPF's private Fat.h / PatchFinder.h
// etc., which are not shipped here), so declare just the C ABI entry points we
// call. These are exported by lara/lib/libxpf.dylib.
extern int xpf_start_with_kernel_path(const char *kernelPath);
extern xpc_object_t xpf_construct_offset_dictionary(const char *sets[]);
extern const char *xpf_get_error(void);
extern void xpf_print_all_items(void);
extern void xpf_stop(void);

static void emit_json_string(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') { fputc('\\', f); fputc(*p, f); }
        else if (*p < 0x20) fprintf(f, "\\u%04x", *p);
        else fputc(*p, f);
    }
    fputc('"', f);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) { fprintf(stderr, "usage: xpf_dump <kernelcache>\n"); return 2; }
        if (xpf_start_with_kernel_path(argv[1]) != 0) {
            fprintf(stderr, "xpf start error: %s\n", xpf_get_error());
            return 1;
        }
        // Log the full catalogue of resolvable items to stderr for reference.
        xpf_print_all_items();

        const char *sets[] = { "base", "translation", "struct", NULL };
        xpc_object_t dict = xpf_construct_offset_dictionary(sets);
        if (!dict) {
            fprintf(stderr, "xpf dictionary failed: %s\n", xpf_get_error());
            xpf_stop();
            return 1;
        }

        FILE *out = stdout;
        fputc('{', out);
        __block bool first = true;
        xpc_dictionary_apply(dict, ^bool(const char *key, xpc_object_t value) {
            unsigned long long v = 0;
            xpc_type_t t = xpc_get_type(value);
            if (t == XPC_TYPE_UINT64) v = xpc_uint64_get_value(value);
            else if (t == XPC_TYPE_INT64) v = (unsigned long long)xpc_int64_get_value(value);
            else return true;  // skip non-integer entries
            if (!first) fputc(',', out);
            first = false;
            fputc('\n', out); fputs("  ", out);
            emit_json_string(out, key);
            fprintf(out, ": %llu", v);
            return true;
        });
        fputs("\n}\n", out);

        xpf_stop();
        return 0;
    }
}
