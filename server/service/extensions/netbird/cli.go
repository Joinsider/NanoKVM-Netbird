package netbird

import (
	"NanoKVM-Server/proto"
	"NanoKVM-Server/utils"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	ScriptPath       = "/etc/init.d/S98netbird"
	ScriptBackupPath = "/kvmapp/system/init.d/S98netbird"

	// WireguardPort stays off 51820 so a second WireGuard peer behind the
	// same NAT (a NAS, a router) keeps its port mapping.
	WireguardPort = 51821

	commandTimeout = 30 * time.Second
	loginTimeout   = 90 * time.Second
	ssoTimeout     = 10 * time.Minute
)

var (
	hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	setupKeyPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,128}$`)
	urlPattern      = regexp.MustCompile(`https?://\S+`)

	ErrInvalidManagementURL = errors.New("invalid management url")
	ErrInvalidHostname      = errors.New("invalid hostname")
	ErrInvalidSetupKey      = errors.New("invalid setup key")
)

type Cli struct{}

// NbStatus is the part of `netbird status --json` the extension reads.
type NbStatus struct {
	DaemonStatus    string `json:"daemonStatus"`
	DaemonVersion   string `json:"daemonVersion"`
	NetbirdIP       string `json:"netbirdIp"`
	FQDN            string `json:"fqdn"`
	KernelInterface bool   `json:"usesKernelInterface"`

	Management struct {
		URL       string `json:"url"`
		Connected bool   `json:"connected"`
	} `json:"management"`

	Peers struct {
		Details []struct {
			FQDN           string `json:"fqdn"`
			NetbirdIP      string `json:"netbirdIp"`
			Status         string `json:"status"`
			ConnectionType string `json:"connectionType"`
		} `json:"details"`
	} `json:"peers"`
}

func NewCli() *Cli {
	return &Cli{}
}

func run(timeout time.Duration, args ...string) ([]byte, error) {
	return execWithTimeout(timeout, NetbirdPath, args...)
}

func execOutput(binary string, args ...string) ([]byte, error) {
	return execWithTimeout(commandTimeout, binary, args...)
}

func execWithTimeout(timeout time.Duration, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("netbird %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func runScript(action string) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	return exec.CommandContext(ctx, ScriptPath, action).Run()
}

func installScript() error {
	data, err := os.ReadFile(ScriptBackupPath)
	if err != nil {
		return err
	}
	return os.WriteFile(ScriptPath, data, 0o755)
}

// isEnabled reports whether the boot script is in place, i.e. NetBird was
// started from the UI and comes back after a reboot.
func isEnabled() bool {
	_, err := os.Stat(ScriptPath)
	return err == nil
}

func (c *Cli) Start() error {
	if err := utils.EnsurePermission(NetbirdPath, 0o100); err != nil {
		return err
	}
	if err := installScript(); err != nil {
		return err
	}
	return runScript("start")
}

func (c *Cli) Restart() error {
	if err := installScript(); err != nil {
		return err
	}
	return runScript("restart")
}

// Stop halts the daemon and drops the boot script, so NetBird stays off after
// the next reboot too.
func (c *Cli) Stop() error {
	if !isEnabled() {
		return nil
	}
	if err := runScript("stop"); err != nil {
		return err
	}
	return os.Remove(ScriptPath)
}

// upArgs builds `netbird up` arguments from the saved options file and the
// flags supported by the installed client binary.
func upArgs() []string {
	opts, err := loadOptions()
	if err != nil {
		log.Warnf("failed to load netbird options, using defaults: %s", err)
		opts = defaultNetbirdOptions()
	}
	args, err := buildUpArgs(opts, supportedUpFlags(), "")
	if err != nil {
		log.Warnf("failed to build netbird up args, using defaults: %s", err)
		args, _ = buildUpArgs(defaultNetbirdOptions(), supportedUpFlags(), "")
	}
	return args
}

func (c *Cli) Up() error {
	_, err := run(loginTimeout, upArgs()...)
	return err
}

func (c *Cli) UpWithOptions(opts proto.NetbirdOptions) error {
	args, err := buildUpArgs(opts, supportedUpFlags(), "")
	if err != nil {
		return err
	}
	_, err = run(loginTimeout, args...)
	return err
}

func (c *Cli) Down() error {
	_, err := run(commandTimeout, "down")
	return err
}

// Logout removes this peer from the management server.
func (c *Cli) Logout() error {
	_, err := run(commandTimeout, "deregister")
	return err
}

func (c *Cli) Status() (*NbStatus, error) {
	out, err := run(commandTimeout, "status", "--json")
	if err != nil {
		return nil, err
	}
	return parseStatus(out)
}

func parseStatus(out []byte) (*NbStatus, error) {
	// The client may print a warning line ahead of the JSON document.
	if i := bytes.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}

	var status NbStatus
	if err := json.Unmarshal(out, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

func (c *Cli) Version() (string, error) {
	out, err := run(commandTimeout, "version")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func ValidateLogin(managementURL, setupKey, hostname string) error {
	if managementURL != "" {
		u, err := url.Parse(managementURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return ErrInvalidManagementURL
		}
	}
	if hostname != "" && !hostnamePattern.MatchString(hostname) {
		return ErrInvalidHostname
	}
	if setupKey != "" && !setupKeyPattern.MatchString(setupKey) {
		return ErrInvalidSetupKey
	}
	return nil
}

func loginArgs(managementURL, hostname string) []string {
	opts, err := loadOptions()
	if err != nil {
		log.Warnf("failed to load netbird options, using defaults: %s", err)
		opts = defaultNetbirdOptions()
	}
	args, err := buildUpArgs(opts, supportedUpFlags(), hostname)
	if err != nil {
		log.Warnf("failed to build netbird login args, using defaults: %s", err)
		args, _ = buildUpArgs(defaultNetbirdOptions(), supportedUpFlags(), hostname)
	}
	if managementURL != "" {
		args = append(args, "--management-url", managementURL)
	}
	return args
}

// LoginWithSetupKey registers the peer. The key goes through a 0600 file in
// the workspace rather than argv, so it never shows up in the process list,
// and the file is removed as soon as the command returns.
func (c *Cli) LoginWithSetupKey(managementURL, setupKey, hostname string) error {
	if err := ValidateLogin(managementURL, setupKey, hostname); err != nil {
		return err
	}
	if setupKey == "" {
		return ErrInvalidSetupKey
	}

	if err := os.MkdirAll(Workspace, 0o700); err != nil {
		return err
	}
	keyFile, err := os.CreateTemp(Workspace, "setup-key-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(keyFile.Name())
	}()

	if _, err := keyFile.WriteString(setupKey); err != nil {
		_ = keyFile.Close()
		return err
	}
	if err := keyFile.Close(); err != nil {
		return err
	}

	args := append(loginArgs(managementURL, hostname), "--setup-key-file", keyFile.Name())
	_, err = run(loginTimeout, args...)
	return err
}

// LoginWithSSO starts an interactive login and returns the URL to open. The
// command keeps waiting for the browser login in the background and is killed
// after ssoTimeout.
func (c *Cli) LoginWithSSO(managementURL, hostname string) (string, error) {
	if err := ValidateLogin(managementURL, "", hostname); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), ssoTimeout)

	cmd := exec.CommandContext(ctx, NetbirdPath, loginArgs(managementURL, hostname)...)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		cancel()
		return "", err
	}

	urlCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(pr)
		found := false
		for scanner.Scan() {
			if found {
				continue
			}
			if u := urlPattern.FindString(scanner.Text()); u != "" {
				found = true
				urlCh <- u
			}
		}
		close(urlCh)
	}()

	go func() {
		err := cmd.Wait()
		_ = pw.Close()
		cancel()
		if err != nil {
			log.Debugf("netbird sso login finished: %s", err)
		}
	}()

	select {
	case u, ok := <-urlCh:
		if !ok {
			return "", errors.New("netbird exited without a login url")
		}
		return u, nil
	case <-time.After(commandTimeout):
		cancel()
		return "", errors.New("timed out waiting for a login url")
	}
}
