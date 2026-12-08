package netbird

import (
	"NanoKVM-Server/config"
	"NanoKVM-Server/utils"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	DefaultManifestURL = "https://github.com/Joinsider/NanoKVM-Netbird/releases/download/netbird-latest/netbird-latest.json"

	maxManifestBytes int64 = 64 << 10
)

var (
	ErrManifestUnavailable = errors.New("netbird update manifest unavailable")
	ErrInvalidManifest     = errors.New("invalid netbird update manifest")
	ErrPackageSizeMismatch = errors.New("netbird package size mismatch")

	manifestClient     = utils.NewUpdateHTTPClient(15 * time.Second)
	defaultManifestURL = DefaultManifestURL

	semverPattern       = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?$`)
	manifestNamePattern = regexp.MustCompile(`^netbird_[0-9A-Za-z._-]+\.tar\.gz$`)
)

// NetbirdManifest describes the latest prebuilt linux/riscv64 NetBird client
// published by CI (netbird-latest.json).
type NetbirdManifest struct {
	Version   string `json:"version"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	SizeBytes uint64 `json:"size_bytes,omitempty"`
}

// readNetbirdConfig reads /etc/kvm/server.yaml on demand so manifest or URL
// overrides take effect without restarting NanoKVM-Server.
func readNetbirdConfig() config.NetBird {
	if conf, err := config.Read(); err == nil && conf != nil {
		return conf.NetBird
	}
	return config.GetInstance().NetBird
}

func manifestURL(conf config.NetBird) string {
	if raw := strings.TrimSpace(conf.ManifestURL); raw != "" {
		return raw
	}
	return defaultManifestURL
}

func fetchManifest(rawURL string) (*NetbirdManifest, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, "", ErrInvalidManifest
	}

	req, err := utils.NewAuthenticatedRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", ErrInvalidManifest
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := manifestClient.Do(req)
	if err != nil {
		log.Errorf("failed to fetch netbird manifest from %s: %s", parsed.Redacted(), err)
		return nil, "", ErrManifestUnavailable
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		log.Errorf("netbird manifest %s returned status %d", parsed.Redacted(), resp.StatusCode)
		return nil, "", ErrManifestUnavailable
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
	if err != nil {
		log.Errorf("failed to read netbird manifest: %s", err)
		return nil, "", ErrManifestUnavailable
	}
	if int64(len(body)) > maxManifestBytes {
		return nil, "", ErrInvalidManifest
	}

	var manifest NetbirdManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		log.Errorf("failed to decode netbird manifest: %s", err)
		return nil, "", ErrInvalidManifest
	}

	pkgURL, err := validateManifest(&manifest, parsed.String())
	if err != nil {
		return nil, "", err
	}
	return &manifest, pkgURL, nil
}

func validateManifest(m *NetbirdManifest, sourceURL string) (string, error) {
	if m == nil {
		return "", ErrInvalidManifest
	}

	m.Version = normalizeVersion(m.Version)
	if !semverPattern.MatchString(m.Version) {
		return "", ErrInvalidManifest
	}

	sum, err := parseSHA256Hex(m.SHA256)
	if err != nil {
		return "", ErrInvalidManifest
	}
	m.SHA256 = sum

	if m.SizeBytes > uint64(maxPackageBytes) {
		return "", ErrInvalidManifest
	}

	sourceParsed, err := url.Parse(strings.TrimSpace(sourceURL))
	if err != nil || (sourceParsed.Scheme != "http" && sourceParsed.Scheme != "https") || sourceParsed.Host == "" {
		return "", ErrInvalidManifest
	}

	if raw := strings.TrimSpace(m.URL); raw != "" {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
			return "", ErrInvalidManifest
		}
		// Never downgrade an HTTPS manifest to an unencrypted package URL.
		if sourceParsed.Scheme == "https" && parsed.Scheme != "https" {
			return "", ErrInvalidManifest
		}
		return parsed.String(), nil
	}

	name := strings.TrimSpace(m.Name)
	if name == "" || strings.Contains(name, "..") || !manifestNamePattern.MatchString(name) {
		return "", ErrInvalidManifest
	}

	resolved := *sourceParsed
	resolved.RawQuery = ""
	resolved.Fragment = ""
	resolved.Path = path.Join("/", path.Dir(resolved.Path), name)
	return resolved.String(), nil
}

func parseSHA256Hex(raw string) (string, error) {
	sum := strings.ToLower(strings.TrimSpace(raw))
	if len(sum) != sha256.Size*2 {
		return "", ErrNoChecksum
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", ErrNoChecksum
	}
	return sum, nil
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(v string) (parsedSemver, error) {
	matches := semverPattern.FindStringSubmatch(normalizeVersion(v))
	if matches == nil {
		return parsedSemver{}, fmt.Errorf("invalid version %q", v)
	}

	major, err := strconv.Atoi(matches[1])
	if err != nil {
		return parsedSemver{}, err
	}
	minor, err := strconv.Atoi(matches[2])
	if err != nil {
		return parsedSemver{}, err
	}
	patch, err := strconv.Atoi(matches[3])
	if err != nil {
		return parsedSemver{}, err
	}

	return parsedSemver{
		major: major,
		minor: minor,
		patch: patch,
		pre:   matches[4],
	}, nil
}

// compareVersions compares two SemVer strings, returning -1 if a < b, 0 if equal,
// and +1 if a > b.
func compareVersions(a, b string) (int, error) {
	va, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}

	for _, pair := range [][2]int{{va.major, vb.major}, {va.minor, vb.minor}, {va.patch, vb.patch}} {
		if pair[0] < pair[1] {
			return -1, nil
		}
		if pair[0] > pair[1] {
			return 1, nil
		}
	}

	return comparePrerelease(va.pre, vb.pre), nil
}

func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}

	partsA := strings.Split(a, ".")
	partsB := strings.Split(b, ".")
	limit := min(len(partsA), len(partsB))

	for i := range limit {
		if cmp := comparePrereleaseID(partsA[i], partsB[i]); cmp != 0 {
			return cmp
		}
	}

	if len(partsA) < len(partsB) {
		return -1
	}
	if len(partsA) > len(partsB) {
		return 1
	}
	return 0
}

func comparePrereleaseID(a, b string) int {
	if a == b {
		return 0
	}

	numA := isASCIIAllDigits(a)
	numB := isASCIIAllDigits(b)
	if numA && numB {
		ia, errA := strconv.ParseUint(a, 10, 64)
		ib, errB := strconv.ParseUint(b, 10, 64)
		if errA == nil && errB == nil {
			if ia < ib {
				return -1
			}
			return 1
		}
	}
	if numA != numB {
		if numA {
			return -1
		}
		return 1
	}

	return strings.Compare(a, b)
}

func isASCIIAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
