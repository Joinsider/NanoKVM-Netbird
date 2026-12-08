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
	"slices"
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
	oldPath := optionsPath
	optionsPath = filepath.Join(t.TempDir(), "netbird-options.json")
	t.Cleanup(func() { optionsPath = oldPath })

	args := loginArgs("https://netbird.example.com:443", "nanokvm")
	want := []string{
		"up", "--disable-dns=true", "--disable-client-routes=true", "--disable-server-routes=true",
		"--wireguard-port", "51821", "--no-browser",
		"--hostname", "nanokvm",
		"--management-url", "https://netbird.example.com:443",
	}
	if !slices.Equal(args, want) {
		t.Fatalf("loginArgs = %v, want %v", args, want)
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

func TestParseSupportedUpFlags(t *testing.T) {
	help := []byte(`Connect to the NetBird network.

Usage:
  netbird up [flags]

Flags:
      --allow-server-ssh                    Allow SSH server on peer
      --disable-dns                         Disable DNS
      --enable-pq-mlkem                     [Experimental] Enable ML-KEM
  -h, --help                                help for up
  -n, --hostname string                     Sets a custom hostname
      --mtu uint16                          Set MTU (default 1280)
      --wireguard-port uint16               WireGuard listening port

Global Flags:
      --daemon-addr string   Daemon service address
  -l, --log-level string     sets NetBird log level
`)

	got := parseSupportedUpFlags(help)
	for _, want := range []string{"allow-server-ssh", "disable-dns", "enable-pq-mlkem", "help", "hostname", "mtu", "wireguard-port"} {
		if !got[want] {
			t.Fatalf("expected flag %q to be parsed from help output", want)
		}
	}
	for _, globalFlag := range []string{"daemon-addr", "log-level"} {
		if got[globalFlag] {
			t.Fatalf("global flag %q should not be in supported up flags", globalFlag)
		}
	}
}

func TestBuildUpArgsVersionCompatibility(t *testing.T) {
	opts := defaultNetbirdOptions()
	opts.AllowServerSSH = true
	opts.EnableSSHRoot = true
	opts.Hostname = "saved-host"
	opts.ExtraFlags = `--extra-dns-labels "lab1,lab2"`

	// 0.84.1 does not support enable-pq-mlkem, pq-mlkem-strict, or force-relay.
	v084Supported := map[string]bool{
		"disable-dns":           true,
		"disable-client-routes": true,
		"disable-server-routes": true,
		"allow-server-ssh":      true,
		"enable-ssh-root":       true,
		"mtu":                   true,
		"wireguard-port":        true,
		"hostname":              true,
	}
	args84, err := buildUpArgs(opts, v084Supported, "")
	if err != nil {
		t.Fatalf("buildUpArgs(0.84.1) error: %v", err)
	}
	joined84 := strings.Join(args84, " ")
	if strings.Contains(joined84, "enable-pq-mlkem") || strings.Contains(joined84, "force-relay") {
		t.Fatalf("0.84.1 args unexpectedly included unsupported flag: %v", args84)
	}
	want84 := []string{
		"up", "--disable-dns=true", "--disable-client-routes=true", "--disable-server-routes=true",
		"--allow-server-ssh=true", "--enable-ssh-root=true",
		"--wireguard-port", "51821", "--mtu", "1280", "--no-browser",
		"--hostname", "saved-host", "--extra-dns-labels", "lab1,lab2",
	}
	if !slices.Equal(args84, want84) {
		t.Fatalf("args84 = %v, want %v", args84, want84)
	}

	// 0.85.0 includes enable-pq-mlkem, pq-mlkem-strict, and force-relay; explicit
	// =true/=false ensures toggling flags off clears saved NetBird config state.
	v085Supported := map[string]bool{
		"disable-dns":           true,
		"disable-client-routes": true,
		"disable-server-routes": true,
		"force-relay":           true,
		"enable-pq-mlkem":       true,
		"pq-mlkem-strict":       true,
		"allow-server-ssh":      true,
		"enable-ssh-root":       true,
		"mtu":                   true,
		"wireguard-port":        true,
		"hostname":              true,
	}
	opts.EnablePQMlkem = true
	args85, err := buildUpArgs(opts, v085Supported, "login-override")
	if err != nil {
		t.Fatalf("buildUpArgs(0.85.0) error: %v", err)
	}
	want85 := []string{
		"up", "--disable-dns=true", "--disable-client-routes=true", "--disable-server-routes=true",
		"--force-relay=false", "--enable-pq-mlkem=true", "--pq-mlkem-strict=false",
		"--allow-server-ssh=true", "--enable-ssh-root=true",
		"--wireguard-port", "51821", "--mtu", "1280", "--no-browser",
		"--hostname", "login-override", "--extra-dns-labels", "lab1,lab2",
	}
	if !slices.Equal(args85, want85) {
		t.Fatalf("args85 = %v, want %v", args85, want85)
	}
}

func TestValidateOptions(t *testing.T) {
	v084Supported := map[string]bool{
		"disable-dns":           true,
		"disable-client-routes": true,
		"disable-server-routes": true,
		"allow-server-ssh":      true,
	}
	v085Supported := map[string]bool{
		"disable-dns":           true,
		"disable-client-routes": true,
		"disable-server-routes": true,
		"enable-pq-mlkem":       true,
		"pq-mlkem-strict":       true,
		"allow-server-ssh":      true,
		"extra-dns-labels":      true,
	}

	t.Run("rejects unsupported enablePqMlkem on 0.84.1", func(t *testing.T) {
		opts := defaultNetbirdOptions()
		opts.EnablePQMlkem = true
		if _, err := validateOptions(&opts, v084Supported); !errors.Is(err, ErrUnsupportedFlag) {
			t.Fatalf("validateOptions = %v, want ErrUnsupportedFlag", err)
		}
	})

	t.Run("accepts enablePqMlkem on 0.85.0 and normalizes dependent toggles", func(t *testing.T) {
		opts := defaultNetbirdOptions()
		opts.EnablePQMlkem = false
		opts.PQMlkemStrict = true
		opts.AllowServerSSH = false
		opts.EnableSSHRoot = true
		opts.Hostname = " nanokvm-1 "
		opts.ExtraFlags = " --extra-dns-labels lab "
		if _, err := validateOptions(&opts, v085Supported); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.PQMlkemStrict || opts.EnableSSHRoot || opts.Hostname != "nanokvm-1" || opts.ExtraFlags != "--extra-dns-labels lab" {
			t.Fatalf("unexpected normalized options: %+v", opts)
		}
	})

	t.Run("rejects unsupported extra flag", func(t *testing.T) {
		opts := defaultNetbirdOptions()
		opts.ExtraFlags = "--nonexistent-netbird-flag"
		if _, err := validateOptions(&opts, v085Supported); !errors.Is(err, ErrUnsupportedFlag) {
			t.Fatalf("unsupported extra flag = %v, want ErrUnsupportedFlag", err)
		}
	})

	t.Run("rejects invalid port mtu hostname", func(t *testing.T) {
		badPort := defaultNetbirdOptions()
		badPort.WireguardPort = 70000
		if _, err := validateOptions(&badPort, nil); !errors.Is(err, ErrInvalidWireguardPort) {
			t.Fatalf("bad port = %v, want ErrInvalidWireguardPort", err)
		}

		badMTU := defaultNetbirdOptions()
		badMTU.MTU = 100
		if _, err := validateOptions(&badMTU, nil); !errors.Is(err, ErrInvalidMTU) {
			t.Fatalf("bad mtu = %v, want ErrInvalidMTU", err)
		}

		badHost := defaultNetbirdOptions()
		badHost.Hostname = "--bad"
		if _, err := validateOptions(&badHost, nil); !errors.Is(err, ErrInvalidHostname) {
			t.Fatalf("bad hostname = %v, want ErrInvalidHostname", err)
		}
	})
}

func TestParseExtraFlags(t *testing.T) {
	tokens, names, err := parseExtraFlags(`--dns-resolver-address 127.0.0.1:5053 --extra-dns-labels="a,b" --enable-local-metrics`)
	if err != nil {
		t.Fatalf("parseExtraFlags returned error: %v", err)
	}
	wantTokens := []string{"--dns-resolver-address", "127.0.0.1:5053", "--extra-dns-labels=a,b", "--enable-local-metrics"}
	wantNames := []string{"dns-resolver-address", "extra-dns-labels", "enable-local-metrics"}
	if !slices.Equal(tokens, wantTokens) || !slices.Equal(names, wantNames) {
		t.Fatalf("got tokens=%v names=%v", tokens, names)
	}

	emptyTokens, _, err := parseExtraFlags(`--extra-dns-labels ""`)
	if err != nil || !slices.Equal(emptyTokens, []string{"--extra-dns-labels", ""}) {
		t.Fatalf("empty quoted arg = %v, %v", emptyTokens, err)
	}

	badCases := []struct {
		name string
		raw  string
		want error
	}{
		{"short flag", "-F", ErrInvalidExtraFlags},
		{"blocked config", "--config /tmp/x", ErrBlockedFlag},
		{"blocked setup key", "--setup-key=secret", ErrBlockedFlag},
		{"managed flag", "--enable-pq-mlkem", ErrManagedFlag},
		{"managed disable dns", "--disable-dns=false", ErrManagedFlag},
		{"leading positional", "extra-arg --enable-local-metrics", ErrInvalidExtraFlags},
		{"positional after equals", "--enable-local-metrics=true extra-arg", ErrInvalidExtraFlags},
		{"consecutive positional", "--dns-resolver-address 127.0.0.1:5053 extra-arg", ErrInvalidExtraFlags},
		{"unclosed quote", `--extra-dns-labels "abc`, ErrInvalidExtraFlags},
		{"control char", "--enable-local-metrics\n--allow-server-vnc", ErrInvalidExtraFlags},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseExtraFlags(tc.raw); !errors.Is(err, tc.want) {
				t.Fatalf("parseExtraFlags(%q) = %v, want %v", tc.raw, err, tc.want)
			}
		})
	}
}

func TestOptionsPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netbird-options.json")

	// Missing file returns defaults.
	opts, err := loadOptionsFromPath(path)
	if err != nil {
		t.Fatalf("loadOptionsFromPath missing error: %v", err)
	}
	if !opts.DisableDNS || !opts.DisableClientRoutes || !opts.DisableServerRoutes ||
		opts.WireguardPort != WireguardPort || opts.MTU != DefaultMTU {
		t.Fatalf("unexpected default options: %+v", opts)
	}

	// Roundtrip save and load.
	opts.EnablePQMlkem = true
	opts.AllowServerSSH = true
	opts.EnableSSHRoot = true
	opts.WireguardPort = 51822
	opts.MTU = 1420
	opts.Hostname = "nanokvm-lab"
	opts.ExtraFlags = "--enable-local-metrics"
	if err := saveOptionsToPath(path, opts); err != nil {
		t.Fatalf("saveOptionsToPath error: %v", err)
	}
	loaded, err := loadOptionsFromPath(path)
	if err != nil {
		t.Fatalf("loadOptionsFromPath error: %v", err)
	}
	if loaded != opts {
		t.Fatalf("loaded %+v, want %+v", loaded, opts)
	}

	// Partial JSON keeps default true fields intact.
	partial := filepath.Join(t.TempDir(), "partial.json")
	if err := os.WriteFile(partial, []byte(`{"enablePqMlkem":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pOpts, err := loadOptionsFromPath(partial)
	if err != nil {
		t.Fatalf("loadOptionsFromPath partial error: %v", err)
	}
	if !pOpts.DisableDNS || !pOpts.DisableClientRoutes || !pOpts.DisableServerRoutes || !pOpts.EnablePQMlkem ||
		pOpts.WireguardPort != WireguardPort || pOpts.MTU != DefaultMTU {
		t.Fatalf("partial JSON did not preserve defaults: %+v", pOpts)
	}
}
