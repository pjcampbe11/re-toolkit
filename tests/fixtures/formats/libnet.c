/*
 * tests/fixtures/formats/libnet.c
 *
 * A stand-in for a native networking library inside an app package (think
 * lib/arm64-v8a/libnet.so in an APK). It's compiled during the tests so the
 * binary-string path of match_source.py runs on a real ELF file, and the URL
 * pieces end up where a real compiler puts them: in .rodata, at an offset
 * Ghidra/IDA/Hopper can resolve to the function that uses them.
 *
 * Nothing here is ever run by the tests.
 */
#include <stdio.h>

/* ASCII strings, as C stores them. */
static const char *TELEMETRY_HOST = "telemetry.demo.test";
static const char *COLLECT_PATH = "/v1/collect";

/* A UTF-16LE string, the way Windows / .NET / Android resources store text. */
static const unsigned short CRASH_PATH_W[] = {
    '/', 'a', 'p', 'i', '/', 'c', 'r', 'a', 's', 'h', '-', 'r', 'e', 'p', 'o', 'r', 't', 's', 0
};

int build_collect_url(char *out, size_t len, const char *device_id) {
    /* device_id appears as a format key, as many native SDKs write it. */
    return snprintf(out, len, "https://%s%s?device_id=%s", TELEMETRY_HOST, COLLECT_PATH, device_id);
}

const unsigned short *crash_path(void) { return CRASH_PATH_W; }
