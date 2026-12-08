package netbird

import (
	"NanoKVM-Server/proto"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	OptionsFile = "/etc/kvm/netbird-options.json"
	DefaultMTU  = 1280

	maxExtraFlagsLen   = 1024
	maxExtraFlagTokens = 32
)

var (
	ErrInvalidWireguardPort = errors.New("wireguard port must be between 1 and 65535")
	ErrInvalidMTU           = errors.New("mtu must be between 576 and 65535")
	ErrInvalidExtraFlags    = errors.New("invalid extra flags")
	ErrBlockedFlag          = errors.New("blocked netbird flag")
	ErrManagedFlag          = errors.New("flag is already managed by structured options")
	ErrUnsupportedFlag      = errors.New("unsupported netbird flag in installed version")

	optionsMu   sync.Mutex
	optionsPath = OptionsFile

	supportedFlagsMu    sync.Mutex
	supportedFlagsCache struct {
		modTime time.Time
		size    int64
		flags   map[string]bool
	}

	helpFlagPattern = regexp.MustCompile(`^\s+(?:-[A-Za-z],\s+)?--([a-z][a-z0-9-]+)(?:\s|$)`)
	flagNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

	// blockedExtraFlags cannot be overridden from the UI because they alter
	// daemon paths, credentials, logging targets, or interactive flows.
	blockedExtraFlags = map[string]bool{
		"config":          true,
		"daemon-addr":     true,
		"foreground-mode": true,
		"help":            true,
		"log-file":        true,
		"management-url":  true,
		"no-browser":      true,
		"preshared-key":   true,
		"profile":         true,
		"qr":              true,
		"setup-key":       true,
		"setup-key-file":  true,
		"version":         true,
	}

	// managedUpFlags have dedicated structured fields in NetbirdOptions and must
	// not be duplicated in extraFlags.
	managedUpFlags = map[string]bool{
		"allow-remote-jobs":                  true,
		"allow-server-ssh":                   true,
		"block-inbound":                      true,
		"block-lan-access":                   true,
		"disable-client-routes":              true,
		"disable-dns":                        true,
		"disable-firewall":                   true,
		"disable-ipv6":                       true,
		"disable-server-routes":              true,
		"enable-pq-mlkem":                    true,
		"enable-ssh-local-port-forwarding":   true,
		"enable-ssh-remote-port-forwarding":  true,
		"enable-ssh-root":                    true,
		"enable-ssh-sftp":                    true,
		"force-relay":                        true,
		"hostname":                           true,
		"mtu":                                true,
		"network-monitor":                    true,
		"pq-mlkem-strict":                    true,
		"wireguard-port":                     true,
	}
)

type boolFlagBinding struct {
	name  string
	value *bool
}

func defaultNetbirdOptions() proto.NetbirdOptions {
	return proto.NetbirdOptions{
		DisableDNS:          true,
		DisableClientRoutes: true,
		DisableServerRoutes: true,
		WireguardPort:       WireguardPort,
		MTU:                 DefaultMTU,
	}
}

func coreBoolFlags(opts *proto.NetbirdOptions) []boolFlagBinding {
	return []boolFlagBinding{
		{"disable-dns", &opts.DisableDNS},
		{"disable-client-routes", &opts.DisableClientRoutes},
		{"disable-server-routes", &opts.DisableServerRoutes},
	}
}

func optionalBoolFlags(opts *proto.NetbirdOptions) []boolFlagBinding {
	return []boolFlagBinding{
		{"disable-firewall", &opts.DisableFirewall},
		{"disable-ipv6", &opts.DisableIPv6},
		{"block-lan-access", &opts.BlockLANAccess},
		{"block-inbound", &opts.BlockInbound},
		{"force-relay", &opts.ForceRelay},
		{"network-monitor", &opts.NetworkMonitor},
		{"enable-pq-mlkem", &opts.EnablePQMlkem},
		{"pq-mlkem-strict", &opts.PQMlkemStrict},
		{"allow-server-ssh", &opts.AllowServerSSH},
		{"enable-ssh-root", &opts.EnableSSHRoot},
		{"enable-ssh-sftp", &opts.EnableSSHSFTP},
		{"enable-ssh-local-port-forwarding", &opts.EnableSSHLocalPortForwarding},
		{"enable-ssh-remote-port-forwarding", &opts.EnableSSHRemotePortForwarding},
		{"allow-remote-jobs", &opts.AllowRemoteJobs},
	}
}

func loadOptions() (proto.NetbirdOptions, error) {
	optionsMu.Lock()
	defer optionsMu.Unlock()

	return loadOptionsFromPath(optionsPath)
}

func loadOptionsFromPath(path string) (proto.NetbirdOptions, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultNetbirdOptions(), nil
		}
		return proto.NetbirdOptions{}, err
	}

	// Start from defaults so newly added default-true flags do not silently flip
	// to false when reading an older options file.
	opts := defaultNetbirdOptions()
	if err := json.Unmarshal(data, &opts); err != nil {
		return proto.NetbirdOptions{}, fmt.Errorf("decode netbird options: %w", err)
	}
	if opts.WireguardPort == 0 {
		opts.WireguardPort = WireguardPort
	}
	if opts.MTU == 0 {
		opts.MTU = DefaultMTU
	}
	opts.Hostname = strings.TrimSpace(opts.Hostname)
	opts.ExtraFlags = strings.TrimSpace(opts.ExtraFlags)
	return opts, nil
}

func saveOptions(opts proto.NetbirdOptions) error {
	optionsMu.Lock()
	defer optionsMu.Unlock()

	return saveOptionsToPath(optionsPath, opts)
}

func saveOptionsToPath(path string, opts proto.NetbirdOptions) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create netbird options directory: %w", err)
	}

	data, err := json.MarshalIndent(opts, "", "  ")
	if err != nil {
		return fmt.Errorf("encode netbird options: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".netbird-options.json.*")
	if err != nil {
		return fmt.Errorf("create temporary netbird options: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set netbird options permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write netbird options: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync netbird options: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close netbird options: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace netbird options: %w", err)
	}

	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

// supportedUpFlags inspects `netbird up --help` for the currently installed
// binary and caches the result by binary mtime and size. Returns nil when
// NetBird is not installed or its help output cannot be read.
func supportedUpFlags() map[string]bool {
	info, err := os.Stat(NetbirdPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}

	supportedFlagsMu.Lock()
	defer supportedFlagsMu.Unlock()

	if supportedFlagsCache.flags != nil &&
		supportedFlagsCache.modTime.Equal(info.ModTime()) &&
		supportedFlagsCache.size == info.Size() {
		return supportedFlagsCache.flags
	}

	out, err := execOutput(NetbirdPath, "up", "--help")
	if err != nil {
		return nil
	}

	flags := parseSupportedUpFlags(out)
	if len(flags) == 0 {
		return nil
	}

	supportedFlagsCache.modTime = info.ModTime()
	supportedFlagsCache.size = info.Size()
	supportedFlagsCache.flags = flags
	return flags
}

func parseSupportedUpFlags(out []byte) map[string]bool {
	flags := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "Global Flags:") {
			break
		}
		if matches := helpFlagPattern.FindStringSubmatch(line); matches != nil {
			flags[matches[1]] = true
		}
	}
	return flags
}

func sortedFlagNames(flags map[string]bool) []string {
	names := make([]string, 0, len(flags))
	for name := range flags {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func splitFlagTokens(raw string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() error {
		if !inToken {
			return nil
		}
		tokens = append(tokens, cur.String())
		cur.Reset()
		inToken = false
		if len(tokens) > maxExtraFlagTokens {
			return fmt.Errorf("%w: exceeds %d arguments", ErrInvalidExtraFlags, maxExtraFlagTokens)
		}
		return nil
	}

	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 0 || c == '\n' || c == '\r' || (c < 0x20 && c != '\t') || c == 0x7f {
			return nil, fmt.Errorf("%w: contains control character", ErrInvalidExtraFlags)
		}

		if escaped {
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}

		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}

		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			default:
				cur.WriteByte(c)
			}
			continue
		}

		switch c {
		case ' ', '\t':
			if err := flush(); err != nil {
				return nil, err
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			escaped = true
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}

	if escaped {
		return nil, fmt.Errorf("%w: trailing escape", ErrInvalidExtraFlags)
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("%w: unclosed quote", ErrInvalidExtraFlags)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return tokens, nil
}

func parseExtraFlags(raw string) ([]string, []string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil, nil
	}
	if len(raw) > maxExtraFlagsLen {
		return nil, nil, fmt.Errorf("%w: exceeds %d characters", ErrInvalidExtraFlags, maxExtraFlagsLen)
	}

	tokens, err := splitFlagTokens(raw)
	if err != nil {
		return nil, nil, err
	}

	var flagNames []string
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if !strings.HasPrefix(tok, "--") {
			return nil, nil, fmt.Errorf("%w: expected --flag, got %q", ErrInvalidExtraFlags, tok)
		}

		name, _, hasEq := strings.Cut(tok[2:], "=")
		if !flagNamePattern.MatchString(name) {
			return nil, nil, fmt.Errorf("%w: invalid flag %q", ErrInvalidExtraFlags, tok)
		}
		if blockedExtraFlags[name] {
			return nil, nil, fmt.Errorf("%w: --%s", ErrBlockedFlag, name)
		}
		if managedUpFlags[name] {
			return nil, nil, fmt.Errorf("%w: --%s", ErrManagedFlag, name)
		}

		flagNames = append(flagNames, name)

		// Consume a single following value token for `--flag value`.
		if !hasEq && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
			i++
		}
	}

	return tokens, flagNames, nil
}

func validateOptions(opts *proto.NetbirdOptions, supported map[string]bool) ([]string, error) {
	opts.Hostname = strings.TrimSpace(opts.Hostname)
	opts.ExtraFlags = strings.TrimSpace(opts.ExtraFlags)

	if !opts.EnablePQMlkem {
		opts.PQMlkemStrict = false
	}
	if !opts.AllowServerSSH {
		opts.EnableSSHRoot = false
		opts.EnableSSHSFTP = false
		opts.EnableSSHLocalPortForwarding = false
		opts.EnableSSHRemotePortForwarding = false
	}

	if opts.WireguardPort < 1 || opts.WireguardPort > 65535 {
		return nil, ErrInvalidWireguardPort
	}
	if opts.MTU < 576 || opts.MTU > 65535 {
		return nil, ErrInvalidMTU
	}
	if opts.Hostname != "" && !hostnamePattern.MatchString(opts.Hostname) {
		return nil, ErrInvalidHostname
	}

	extraTokens, extraNames, err := parseExtraFlags(opts.ExtraFlags)
	if err != nil {
		return nil, err
	}

	if supported != nil {
		for _, entry := range optionalBoolFlags(opts) {
			if *entry.value && !supported[entry.name] {
				return nil, fmt.Errorf("%w: --%s", ErrUnsupportedFlag, entry.name)
			}
		}
		for _, name := range extraNames {
			if !supported[name] {
				return nil, fmt.Errorf("%w: --%s", ErrUnsupportedFlag, name)
			}
		}
	}

	return extraTokens, nil
}

func buildUpArgs(opts proto.NetbirdOptions, supported map[string]bool, overrideHostname string) ([]string, error) {
	extraTokens, _, err := parseExtraFlags(opts.ExtraFlags)
	if err != nil {
		return nil, err
	}

	args := []string{"up"}

	for _, entry := range coreBoolFlags(&opts) {
		if supported == nil || supported[entry.name] {
			args = append(args, fmt.Sprintf("--%s=%t", entry.name, *entry.value))
		}
	}

	for _, entry := range optionalBoolFlags(&opts) {
		if supported != nil {
			if supported[entry.name] {
				args = append(args, fmt.Sprintf("--%s=%t", entry.name, *entry.value))
			}
		} else if *entry.value {
			args = append(args, fmt.Sprintf("--%s=true", entry.name))
		}
	}

	wgPort := opts.WireguardPort
	if wgPort == 0 {
		wgPort = WireguardPort
	}
	args = append(args, "--wireguard-port", strconv.Itoa(wgPort))

	if opts.MTU > 0 && ((supported != nil && supported["mtu"]) || (supported == nil && opts.MTU != DefaultMTU)) {
		args = append(args, "--mtu", strconv.Itoa(opts.MTU))
	}

	args = append(args, "--no-browser")

	host := strings.TrimSpace(overrideHostname)
	if host == "" {
		host = strings.TrimSpace(opts.Hostname)
	}
	if host != "" {
		args = append(args, "--hostname", host)
	}

	args = append(args, extraTokens...)
	return args, nil
}

func sshOptionsChanged(a, b proto.NetbirdOptions) bool {
	return a.AllowServerSSH != b.AllowServerSSH ||
		a.EnableSSHRoot != b.EnableSSHRoot ||
		a.EnableSSHSFTP != b.EnableSSHSFTP ||
		a.EnableSSHLocalPortForwarding != b.EnableSSHLocalPortForwarding ||
		a.EnableSSHRemotePortForwarding != b.EnableSSHRemotePortForwarding
}

func privilegedOptionsChanged(a, b proto.NetbirdOptions) bool {
	return a.AllowRemoteJobs != b.AllowRemoteJobs ||
		strings.TrimSpace(a.ExtraFlags) != strings.TrimSpace(b.ExtraFlags)
}
