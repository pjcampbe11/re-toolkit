// tests/fixtures/native/beacon.go
//
// Go version of the native test target. Go programs don't use libssl: they carry
// crypto/tls inside the binary, so ecapture needs its gotls module. The tests check
// that rules/yara/tls_libraries.yar says so (TLS_Lib_Go_crypto_tls) and that
// match_source.py finds the endpoint strings in the compiled binary.
//
// Never run by the tests. Build: go build -o beacon-go beacon.go
package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
)

const telemetryURL = "https://telemetry.demo.test/v1/collect"

func send(deviceID string) error {
	body := fmt.Sprintf(`{"device_id":%q,"install_id":"inst-go","events":[]}`, deviceID)
	req, err := http.NewRequest("POST", telemetryURL, bytes.NewBufferString(body))
	if err != nil {
		return err
	}
	req.Header.Set("x-sdk-version", "4.2.0")
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	_, err = client.Do(req)
	return err
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "send" {
		_ = send("dev-go")
	}
	fmt.Println("beacon-go fixture")
}
