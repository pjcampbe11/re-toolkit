/*
 * tests/fixtures/native/beacon.c
 *
 * A small native client used as a test target. It links OpenSSL and has the same
 * endpoint strings the demo app's telemetry uses, so the tests can check that:
 *   - match_source.py finds the endpoint in a compiled binary (binary@0xOFFSET),
 *   - rules/yara/tls_libraries.yar identifies OpenSSL (-> ecapture "tls" module).
 * It's never run by the tests; it only needs to exist as a real ELF.
 *
 * Build: cc -O2 -o beacon beacon.c -lssl -lcrypto
 */
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

static const char *HOST = "telemetry.demo.test";
static const char *PATH = "/v1/collect";
static const char *BODY_FMT = "{\"device_id\":\"%s\",\"install_id\":\"%s\",\"events\":[]}";

int send_beacon(SSL *ssl, const char *device_id) {
    char body[256], req[512];
    snprintf(body, sizeof body, BODY_FMT, device_id, "inst-native");
    int n = snprintf(req, sizeof req,
        "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
        "x-sdk-version: 4.2.0\r\nContent-Length: %zu\r\n\r\n%s",
        PATH, HOST, strlen(body), body);
    return SSL_write(ssl, req, n);
}

int main(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    printf("beacon fixture, ctx=%p\n", (void *)ctx);
    SSL_CTX_free(ctx);
    return 0;
}
