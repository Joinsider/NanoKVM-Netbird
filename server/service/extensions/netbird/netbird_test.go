package netbird

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateLogin(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		key      string
		hostname string
		want     error
	}{
		{"empty", "", "", "", nil},
		{"cloud key", "", "A1B2C3D4-E5F6-7890-ABCD-EF1234567890", "nanokvm", nil},
		{"self hosted", "https://netbird.example.com:443", "", "", nil},
		{"http", "http://10.0.0.2:33073", "", "", nil},
		{"scheme", "ftp://netbird.example.com", "", "", ErrInvalidManagementURL},
		{"no host", "https://", "", "", ErrInvalidManagementURL},
		{"credentials", "https://user:pw@netbird.example.com", "", "", ErrInvalidManagementURL},
		{"query", "https://netbird.example.com/?a=b", "", "", ErrInvalidManagementURL},
		{"flag injection", "--setup-key=x", "", "", ErrInvalidManagementURL},
		{"hostname space", "", "", "nano kvm", ErrInvalidHostname},
		{"hostname dash", "", "", "-nanokvm", ErrInvalidHostname},
		{"hostname flag", "", "", "--disable-dns", ErrInvalidHostname},
		{"key short", "", "abc", "", ErrInvalidSetupKey},
		{"key shell", "", "abcdefgh;reboot", "", ErrInvalidSetupKey},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ValidateLogin(c.url, c.key, c.hostname); !errors.Is(got, c.want) {
				t.Fatalf("ValidateLogin(%q, %q, %q) = %v, want %v", c.url, c.key, c.hostname, got, c.want)
			}
		})
	}
}

func TestLoginArgs(t *testing.T) {
	args := loginArgs("https://netbird.example.com:443", "nanokvm")
	want := []string{
		"up", "--disable-dns", "--disable-client-routes", "--disable-server-routes",
		"--wireguard-port", "51821", "--no-browser",
		"--management-url", "https://netbird.example.com:443",
		"--hostname", "nanokvm",
	}
	if len(args) != len(want) {
		t.Fatalf("loginArgs = %v, want %v", args, want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("loginArgs = %v, want %v", args, want)
		}
	}
}

func TestStripPrefixLen(t *testing.T) {
	for in, want := range map[string]string{
		"100.92.1.2/16": "100.92.1.2",
		"100.92.1.2":    "100.92.1.2",
		"":              "",
	} {
		if got := stripPrefixLen(in); got != want {
			t.Errorf("stripPrefixLen(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStateMapCoversDaemonStates(t *testing.T) {
	for _, state := range []string{"Idle", "Connecting", "Connected", "NeedsLogin", "LoginFailed", "SessionExpired"} {
		if _, ok := StateMap[state]; !ok {
			t.Errorf("daemon state %q is not mapped", state)
		}
	}
}

// fakeELF writes a minimal ELF64 little-endian header for the given machine.
func fakeELF(t *testing.T, machine elf.Machine) []byte {
	t.Helper()

	header := elf.Header64{
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Ehsize:    64,
		Phentsize: 56,
		Shentsize: 64,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCheckRiscv64(t *testing.T) {
	dir := t.TempDir()

	riscv := filepath.Join(dir, "riscv")
	if err := os.WriteFile(riscv, fakeELF(t, elf.EM_RISCV), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkRiscv64(riscv); err != nil {
		t.Fatalf("riscv64 binary rejected: %v", err)
	}

	arm := filepath.Join(dir, "arm")
	if err := os.WriteFile(arm, fakeELF(t, elf.EM_AARCH64), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkRiscv64(arm); !errors.Is(err, ErrNotRiscv64) {
		t.Fatalf("aarch64 binary accepted: %v", err)
	}

	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nreboot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkRiscv64(script); !errors.Is(err, ErrNotRiscv64) {
		t.Fatalf("shell script accepted: %v", err)
	}
}

func writeTarGz(t *testing.T, path string, files map[string][]byte) {
	t.Helper()

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExtractBinary(t *testing.T) {
	dir := t.TempDir()
	content := []byte("netbird-binary")

	archive := filepath.Join(dir, "pkg.tar.gz")
	writeTarGz(t, archive, map[string][]byte{
		"LICENSE":              []byte("license"),
		"../../etc/evil":       []byte("evil"),
		"netbird_0.84/netbird": content,
	})

	gz, err := isGzip(archive)
	if err != nil || !gz {
		t.Fatalf("isGzip = %v, %v", gz, err)
	}

	target := filepath.Join(dir, "out")
	if err := extractBinary(archive, target); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("extracted %q, want %q", got, content)
	}
	if _, err := os.Stat(filepath.Join(dir, "..", "..", "etc", "evil")); err == nil {
		t.Fatal("archive wrote outside the workspace")
	}

	empty := filepath.Join(dir, "empty.tar.gz")
	writeTarGz(t, empty, map[string][]byte{"README": []byte("x")})
	if err := extractBinary(empty, filepath.Join(dir, "out2")); !errors.Is(err, ErrNoBinaryInPkg) {
		t.Fatalf("extractBinary without netbird = %v", err)
	}
}

func TestStatusJSON(t *testing.T) {
	raw := []byte(`{"peers":{"total":2,"connected":1,"details":[
		{"fqdn":"mac.netbird.cloud","netbirdIp":"100.92.0.5","status":"Connected","connectionType":"P2P"},
		{"fqdn":"phone.netbird.cloud","netbirdIp":"100.92.0.6","status":"Idle","connectionType":"-"}]},
		"daemonVersion":"0.84.1","daemonStatus":"Connected",
		"management":{"url":"https://netbird.example.com:443","connected":true},
		"netbirdIp":"100.92.0.9/16","fqdn":"nanokvm.netbird.cloud","usesKernelInterface":true}`)

	status, err := parseStatus(append([]byte("WARN something\n"), raw...))
	if err != nil {
		t.Fatal(err)
	}
	if status.DaemonStatus != "Connected" || !status.KernelInterface || status.Management.URL == "" ||
		len(status.Peers.Details) != 2 || status.Peers.Details[0].ConnectionType != "P2P" {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a       string
		b       string
		want    int
		wantErr bool
	}{
		{"0.84.1", "0.84.1", 0, false},
		{"v0.84.1", "0.84.1", 0, false},
		{"0.85.0", "0.84.1", 1, false},
		{"0.84.1", "0.85.0", -1, false},
		{"1.0.0", "0.99.99", 1, false},
		{"0.100.0", "0.84.1", 1, false},
		{"0.84.1", "0.100.0", -1, false},
		{"0.85.0", "0.85.0-rc.1", 1, false},
		{"0.85.0-rc.1", "0.85.0", -1, false},
		{"0.85.0-rc.2", "0.85.0-rc.10", -1, false},
		{"0.85.0-rc.10", "0.85.0-rc.2", 1, false},
		{"0.85.0-1", "0.85.0-alpha", -1, false},
		{"not-a-version", "0.84.1", 0, true},
		{"0.84.1", "0.84", 0, true},
	}

	for _, tc := range cases {
		got, err := compareVersions(tc.a, tc.b)
		if (err != nil) != tc.wantErr {
			t.Fatalf("compareVersions(%q, %q) err = %v, wantErr = %v", tc.a, tc.b, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("compareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestValidateManifest(t *testing.T) {
	validSum := strings.Repeat("a", 64)
	httpsSource := "https://github.com/Joinsider/NanoKVM-Netbird/releases/download/netbird-latest/netbird-latest.json"

	t.Run("valid https url", func(t *testing.T) {
		m := NetbirdManifest{
			Version:   "v0.85.0",
			URL:       "https://github.com/Joinsider/NanoKVM-Netbird/releases/download/netbird-v0.85.0/netbird_0.85.0_linux_riscv64.tar.gz",
			SHA256:    strings.ToUpper(validSum),
			SizeBytes: 15_000_000,
		}
		gotURL, err := validateManifest(&m, httpsSource)
		if err != nil {
			t.Fatalf("validateManifest returned unexpected error: %v", err)
		}
		if gotURL != m.URL || m.Version != "0.85.0" || m.SHA256 != validSum {
			t.Fatalf("unexpected normalized manifest: %+v, url=%s", m, gotURL)
		}
	})

	t.Run("valid relative name resolution", func(t *testing.T) {
		m := NetbirdManifest{
			Version: "0.85.0",
			Name:    "netbird_0.85.0_linux_riscv64.tar.gz",
			SHA256:  validSum,
		}
		gotURL, err := validateManifest(&m, httpsSource+"?now=123")
		if err != nil {
			t.Fatalf("validateManifest returned unexpected error: %v", err)
		}
		want := "https://github.com/Joinsider/NanoKVM-Netbird/releases/download/netbird-latest/netbird_0.85.0_linux_riscv64.tar.gz"
		if gotURL != want {
			t.Fatalf("resolved URL = %q, want %q", gotURL, want)
		}
	})

	badCases := []struct {
		name     string
		manifest NetbirdManifest
	}{
		{
			name: "https downgrade to http",
			manifest: NetbirdManifest{
				Version: "0.85.0",
				URL:     "http://example.com/netbird_0.85.0_linux_riscv64.tar.gz",
				SHA256:  validSum,
			},
		},
		{
			name: "missing sha256",
			manifest: NetbirdManifest{
				Version: "0.85.0",
				URL:     "https://example.com/netbird_0.85.0_linux_riscv64.tar.gz",
			},
		},
		{
			name: "invalid sha256",
			manifest: NetbirdManifest{
				Version: "0.85.0",
				URL:     "https://example.com/netbird_0.85.0_linux_riscv64.tar.gz",
				SHA256:  "zzzz",
			},
		},
		{
			name: "invalid version",
			manifest: NetbirdManifest{
				Version: "latest",
				URL:     "https://example.com/netbird_0.85.0_linux_riscv64.tar.gz",
				SHA256:  validSum,
			},
		},
		{
			name: "size exceeds maxPackageBytes",
			manifest: NetbirdManifest{
				Version:   "0.85.0",
				URL:       "https://example.com/netbird_0.85.0_linux_riscv64.tar.gz",
				SHA256:    validSum,
				SizeBytes: uint64(maxPackageBytes) + 1,
			},
		},
		{
			name: "name path traversal",
			manifest: NetbirdManifest{
				Version: "0.85.0",
				Name:    "netbird_.._evil.tar.gz",
				SHA256:  validSum,
			},
		},
		{
			name: "embedded credentials in url",
			manifest: NetbirdManifest{
				Version: "0.85.0",
				URL:     "https://user:pass@example.com/netbird_0.85.0_linux_riscv64.tar.gz",
				SHA256:  validSum,
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.manifest
			if _, err := validateManifest(&m, httpsSource); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("validateManifest(%s) = %v, want ErrInvalidManifest", tc.name, err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func withManifestHandler(t *testing.T, handler http.HandlerFunc) {
	t.Helper()

	old := manifestClient
	manifestClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler(rec, req)
			resp := rec.Result()
			resp.Request = req
			return resp, nil
		}),
	}
	t.Cleanup(func() {
		manifestClient = old
	})
}

func TestFetchManifest(t *testing.T) {
	validSum := strings.Repeat("b", 64)
	baseURL := "https://github.com/Joinsider/NanoKVM-Netbird/releases/download/netbird-latest"

	t.Run("valid manifest", func(t *testing.T) {
		withManifestHandler(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"version":"0.85.0","name":"netbird_0.85.0_linux_riscv64.tar.gz","url":"%s/pkg.tar.gz","sha256":"%s","size_bytes":1234}`, baseURL, validSum)
		})

		m, pkgURL, err := fetchManifest(baseURL + "/netbird-latest.json")
		if err != nil {
			t.Fatalf("fetchManifest error: %v", err)
		}
		if m.Version != "0.85.0" || m.SHA256 != validSum || m.SizeBytes != 1234 || pkgURL != baseURL+"/pkg.tar.gz" {
			t.Fatalf("unexpected manifest %+v, pkgURL=%q", m, pkgURL)
		}
	})

	t.Run("http 404", func(t *testing.T) {
		withManifestHandler(t, func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		if _, _, err := fetchManifest(baseURL + "/missing.json"); !errors.Is(err, ErrManifestUnavailable) {
			t.Fatalf("fetchManifest(404) = %v, want ErrManifestUnavailable", err)
		}
	})

	t.Run("oversized body", func(t *testing.T) {
		withManifestHandler(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("a"), int(maxManifestBytes)+10))
		})

		if _, _, err := fetchManifest(baseURL + "/huge.json"); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("fetchManifest(oversized) = %v, want ErrInvalidManifest", err)
		}
	})

	t.Run("malformed json", func(t *testing.T) {
		withManifestHandler(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "{not-json")
		})

		if _, _, err := fetchManifest(baseURL + "/bad.json"); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("fetchManifest(malformed) = %v, want ErrInvalidManifest", err)
		}
	})
}
