package netbird

import (
	"NanoKVM-Server/utils"
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	log "github.com/sirupsen/logrus"
)

const (
	NetbirdPath = "/usr/bin/netbird"

	// Workspace lives on the SD card: /tmp is RAM on this device and a ~40 MB
	// client would eat more than half of what is left.
	Workspace = "/root/.netbird"

	// maxPackageBytes caps a download or upload. The riscv64 client is ~40 MB
	// uncompressed.
	maxPackageBytes int64 = 96 << 20
	// minFreeBytes is what an install needs on the SD card: the archive
	// (~15 MB), the extracted binary (~40 MB), a second copy of it if the
	// move to /usr/bin crosses filesystems, and some headroom.
	minFreeBytes uint64 = 128 << 20
)

var (
	ErrNoDownloadURL   = errors.New("no netbird download url configured")
	ErrNoChecksum      = errors.New("netbird download url has no sha256")
	ErrChecksum        = errors.New("netbird package checksum mismatch")
	ErrNotRiscv64      = errors.New("not a linux riscv64 executable")
	ErrNoBinaryInPkg   = errors.New("archive holds no netbird binary")
	ErrNotEnoughSpace  = errors.New("not enough free space")
	ErrPackageTooLarge = fmt.Errorf("package exceeds %d bytes", maxPackageBytes)
)

func isInstalled() bool {
	info, err := os.Stat(NetbirdPath)
	return err == nil && info.Mode().IsRegular()
}

func downloadAvailable() bool {
	conf := readNetbirdConfig()
	return strings.TrimSpace(conf.DownloadURL) != "" || manifestURL(conf) != ""
}

func prepareWorkspace() error {
	_ = os.RemoveAll(Workspace)
	if err := os.MkdirAll(Workspace, 0o700); err != nil {
		return err
	}

	_, available, err := utils.Statfs(Workspace)
	if err != nil {
		return err
	}
	if available < minFreeBytes {
		return ErrNotEnoughSpace
	}
	return nil
}

// installFromConfig fetches the client from a pinned DownloadURL if configured
// in server.yaml, or otherwise from the configured/default update manifest.
func installFromConfig() (string, string, error) {
	conf := readNetbirdConfig()
	if rawURL := strings.TrimSpace(conf.DownloadURL); rawURL != "" {
		if _, err := parseSHA256Hex(conf.SHA256); err != nil {
			return "", "", ErrNoChecksum
		}
		return downloadAndInstall(rawURL, conf.SHA256, 0)
	}

	manifest, pkgURL, err := fetchManifest(manifestURL(conf))
	if err != nil {
		return "", "", err
	}
	return downloadAndInstall(pkgURL, manifest.SHA256, manifest.SizeBytes)
}

// downloadAndInstall fetches a package and installs it only when its SHA256
// (and optional byte size) matches the expected values.
func downloadAndInstall(pkgURL, expectedSHA256 string, expectedSize uint64) (string, string, error) {
	want, err := parseSHA256Hex(expectedSHA256)
	if err != nil {
		return "", "", ErrNoChecksum
	}

	if err := prepareWorkspace(); err != nil {
		return "", "", err
	}
	defer func() {
		_ = os.RemoveAll(Workspace)
	}()

	req, err := utils.NewAuthenticatedRequest(http.MethodGet, pkgURL, nil)
	if err != nil {
		return "", "", err
	}

	pkg := filepath.Join(Workspace, "package")
	info, err := utils.Download(req, pkg, maxPackageBytes, nil)
	if err != nil {
		return "", "", err
	}
	if expectedSize > 0 && uint64(info.Written) != expectedSize {
		return "", "", ErrPackageSizeMismatch
	}

	got, err := fileSHA256(pkg)
	if err != nil {
		return "", "", err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		log.Errorf("netbird package sha256 %s, expected %s", got, want)
		return "", "", ErrChecksum
	}

	version, err := installPackage(pkg)
	if err != nil {
		return "", "", err
	}
	return version, got, nil
}

// receivePackage streams one uploaded package into the workspace and returns
// its path and SHA256. The caller installs it with installPackage once the
// whole request has been read.
func receivePackage(r io.Reader) (string, string, error) {
	pkg := filepath.Join(Workspace, "package")
	out, err := os.OpenFile(pkg, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", err
	}

	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(out, hash), io.LimitReader(r, maxPackageBytes+1))
	closeErr := out.Close()
	if err != nil {
		return "", "", err
	}
	if closeErr != nil {
		return "", "", closeErr
	}
	if written > maxPackageBytes {
		return "", "", ErrPackageTooLarge
	}

	return pkg, hex.EncodeToString(hash.Sum(nil)), nil
}

func installPackage(pkg string) (string, error) {
	binary := pkg
	gz, err := isGzip(pkg)
	if err != nil {
		return "", err
	}
	if gz {
		binary = filepath.Join(Workspace, "netbird")
		if err := extractBinary(pkg, binary); err != nil {
			return "", err
		}
		_ = os.Remove(pkg)
	}

	if err := checkRiscv64(binary); err != nil {
		return "", err
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		return "", err
	}

	// Run it once from the workspace: a binary that does not start here would
	// otherwise only fail later inside the init script.
	version, err := runVersion(binary)
	if err != nil {
		return "", fmt.Errorf("netbird binary does not run: %w", err)
	}

	if err := utils.MoveFile(binary, NetbirdPath); err != nil {
		return "", err
	}

	normalized := normalizeVersion(version)
	log.Infof("installed netbird %s", normalized)
	return normalized, nil
}

func runVersion(binary string) (string, error) {
	out, err := execOutput(binary, "version")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func isGzip(file string) (bool, error) {
	f, err := os.Open(file)
	if err != nil {
		return false, err
	}
	defer func() {
		_ = f.Close()
	}()

	magic := make([]byte, 2)
	if _, err := io.ReadFull(f, magic); err != nil {
		return false, err
	}
	return bytes.Equal(magic, []byte{0x1f, 0x8b}), nil
}

// extractBinary copies the regular file named "netbird" out of a .tar.gz. It
// writes nothing else and ignores entry paths, so a crafted archive cannot
// place files outside the workspace.
func extractBinary(archive, target string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
	}()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer func() {
		_ = gr.Close()
	}()

	tr := tar.NewReader(gr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return ErrNoBinaryInPkg
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || path.Base(header.Name) != "netbird" {
			continue
		}
		if header.Size > maxPackageBytes {
			return ErrPackageTooLarge
		}

		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, io.LimitReader(tr, maxPackageBytes))
		closeErr := out.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
}

func checkRiscv64(binary string) error {
	f, err := elf.Open(binary)
	if err != nil {
		return ErrNotRiscv64
	}
	defer func() {
		_ = f.Close()
	}()

	if f.Class != elf.ELFCLASS64 || f.Machine != elf.EM_RISCV || f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return ErrNotRiscv64
	}
	return nil
}

func fileSHA256(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = f.Close()
	}()

	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
