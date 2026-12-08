package netbird

import (
	"NanoKVM-Server/authn"
	"NanoKVM-Server/middleware"
	"NanoKVM-Server/proto"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

type Service struct{}

var StateMap = map[string]proto.NetbirdState{
	"NeedsLogin":     proto.NetbirdNotLogin,
	"LoginFailed":    proto.NetbirdNotLogin,
	"SessionExpired": proto.NetbirdNotLogin,
	"Idle":           proto.NetbirdStopped,
	"Connecting":     proto.NetbirdRunning,
	"Connected":      proto.NetbirdRunning,
}

// installMu keeps two installs from sharing the workspace.
var (
	installMu      sync.Mutex
	applyMu        sync.Mutex
	applyErrMu     sync.Mutex
	lastApplyError string
)

func getLastApplyError() string {
	applyErrMu.Lock()
	defer applyErrMu.Unlock()
	return lastApplyError
}

func setLastApplyError(msg string) {
	applyErrMu.Lock()
	defer applyErrMu.Unlock()
	lastApplyError = msg
}

func NewService() *Service {
	return &Service{}
}

// Install fetches the client from the URL or update manifest configured in server.yaml.
func (s *Service) Install(c *gin.Context) {
	var rsp proto.Response

	if !installMu.TryLock() {
		rsp.ErrRsp(c, -2, "install in progress")
		return
	}
	defer installMu.Unlock()

	if !isInstalled() {
		if _, _, err := installFromConfig(); err != nil {
			log.Errorf("failed to install netbird: %s", err)
			rsp.ErrRsp(c, -1, installErrMsg(err))
			return
		}
	}

	if err := NewCli().Start(); err != nil {
		log.Errorf("failed to start netbird: %s", err)
	}

	rsp.OkRsp(c)
	log.Debugf("install netbird successfully")
}

// Upload installs or updates a client sent from the browser: the bare binary or
// a .tar.gz holding it, with an optional sha256 field to check it against.
func (s *Service) Upload(c *gin.Context) {
	var rsp proto.Response

	if !installMu.TryLock() {
		rsp.ErrRsp(c, -2, "install in progress")
		return
	}
	asyncRestart := false
	defer func() {
		if !asyncRestart {
			installMu.Unlock()
		}
	}()

	maxRequestBytes := maxPackageBytes + (1 << 20)
	if c.Request.ContentLength > maxRequestBytes {
		rsp.ErrRsp(c, -1, ErrPackageTooLarge.Error())
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBytes)

	if err := prepareWorkspace(); err != nil {
		log.Errorf("failed to prepare netbird workspace: %s", err)
		rsp.ErrRsp(c, -1, installErrMsg(err))
		return
	}
	defer func() {
		_ = os.RemoveAll(Workspace)
	}()

	reader, err := c.Request.MultipartReader()
	if err != nil {
		rsp.ErrRsp(c, -1, "invalid multipart data")
		return
	}

	var pkg, sum, expected string
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			rsp.ErrRsp(c, -1, "invalid multipart data")
			return
		}

		switch part.FormName() {
		case "sha256":
			value, _ := io.ReadAll(io.LimitReader(part, 128))
			expected = strings.ToLower(strings.TrimSpace(string(value)))
		case "file":
			if pkg != "" {
				_ = part.Close()
				rsp.ErrRsp(c, -1, "only one file allowed")
				return
			}
			pkg, sum, err = receivePackage(part)
			if err != nil {
				_ = part.Close()
				log.Errorf("failed to receive netbird package: %s", err)
				rsp.ErrRsp(c, -1, installErrMsg(err))
				return
			}
		}
		_ = part.Close()
	}

	if pkg == "" {
		rsp.ErrRsp(c, -1, "no file uploaded")
		return
	}
	if expected != "" {
		parsedExpected, err := parseSHA256Hex(expected)
		if err != nil {
			rsp.ErrRsp(c, -1, "invalid sha256 checksum")
			return
		}
		if subtle.ConstantTimeCompare([]byte(parsedExpected), []byte(sum)) != 1 {
			rsp.ErrRsp(c, -1, ErrChecksum.Error())
			return
		}
	}

	wasInstalled := isInstalled()

	// The running daemon keeps its old inode while the new binary is renamed
	// into place, so a failed install leaves a working NetBird behind. It is
	// only restarted once the new binary is in place and has run.
	version, err := installPackage(pkg)
	if err != nil {
		log.Errorf("failed to install netbird: %s", err)
		rsp.ErrRsp(c, -1, installErrMsg(err))
		return
	}

	asyncRestart = finishInstall(c, &rsp, wasInstalled, version, sum)
	log.Debugf("upload netbird successfully, version %s, sha256 %s", version, sum)
}

// CheckUpdate fetches the configured or default release manifest and compares it
// with the currently installed NetBird version.
func (s *Service) CheckUpdate(c *gin.Context) {
	var rsp proto.Response

	manifest, _, err := fetchManifest(manifestURL(readNetbirdConfig()))
	if err != nil {
		log.Errorf("failed to check netbird update: %s", err)
		rsp.ErrRsp(c, -1, installErrMsg(err))
		return
	}

	current := ""
	if isInstalled() {
		if ver, err := NewCli().Version(); err == nil {
			current = normalizeVersion(ver)
		} else {
			log.Debugf("failed to read current netbird version: %s", err)
		}
	}

	updateAvailable := false
	if current != "" {
		if cmp, err := compareVersions(manifest.Version, current); err == nil {
			updateAvailable = cmp > 0
		} else {
			log.Warnf("failed to compare netbird versions %q vs %q: %s", manifest.Version, current, err)
		}
	}

	rsp.OkRspWithData(c, &proto.CheckNetbirdUpdateRsp{
		Current:         current,
		Latest:          manifest.Version,
		UpdateAvailable: updateAvailable,
		SHA256:          manifest.SHA256,
		SizeBytes:       manifest.SizeBytes,
	})
}

// Update downloads and installs the NetBird client from the configured URL or
// release manifest, restarting an active daemon asynchronously after responding.
func (s *Service) Update(c *gin.Context) {
	var rsp proto.Response

	if !installMu.TryLock() {
		rsp.ErrRsp(c, -2, "install in progress")
		return
	}
	asyncRestart := false
	defer func() {
		if !asyncRestart {
			installMu.Unlock()
		}
	}()

	wasInstalled := isInstalled()
	version, sum, err := installFromConfig()
	if err != nil {
		log.Errorf("failed to update netbird: %s", err)
		rsp.ErrRsp(c, -1, installErrMsg(err))
		return
	}

	asyncRestart = finishInstall(c, &rsp, wasInstalled, version, sum)
	log.Debugf("update netbird successfully, version %s, sha256 %s", version, sum)
}

// finishInstall starts NetBird after an initial install or schedules an async
// restart after an in-place update so an HTTP response over NetBird flushes
// before the tunnel bounces. Returns true when a background goroutine owns
// installMu and will unlock it after restarting.
func finishInstall(c *gin.Context, rsp *proto.Response, wasInstalled bool, version, sum string) bool {
	cli := NewCli()
	if !wasInstalled {
		if err := cli.Start(); err != nil {
			log.Errorf("failed to start netbird: %s", err)
		}
		rsp.OkRspWithData(c, &proto.UpdateNetbirdRsp{
			Version:    version,
			SHA256:     sum,
			Restarting: false,
		})
		return false
	}

	restarting := isEnabled()
	rsp.OkRspWithData(c, &proto.UpdateNetbirdRsp{
		Version:    version,
		SHA256:     sum,
		Restarting: restarting,
	})
	if !restarting {
		return false
	}

	go func() {
		defer installMu.Unlock()
		// Let the HTTP response reach the client before bouncing the NetBird tunnel.
		time.Sleep(1 * time.Second)
		if err := cli.Restart(); err != nil {
			log.Errorf("failed to restart netbird after update: %s", err)
		}
	}()
	return true
}

// Uninstall stops the daemon and removes the binary. /etc/netbird stays, so a
// reinstall reconnects as the same peer; Logout removes the peer for good.
func (s *Service) Uninstall(c *gin.Context) {
	var rsp proto.Response

	_ = NewCli().Stop()
	_ = os.Remove(NetbirdPath)

	rsp.OkRsp(c)
	log.Debugf("uninstall netbird successfully")
}

func (s *Service) Start(c *gin.Context) {
	var rsp proto.Response

	if err := NewCli().Start(); err != nil {
		rsp.ErrRsp(c, -1, "start failed")
		log.Errorf("failed to run netbird start: %s", err)
		return
	}

	rsp.OkRsp(c)
	log.Debugf("netbird start successfully")
}

func (s *Service) Restart(c *gin.Context) {
	var rsp proto.Response

	if err := NewCli().Restart(); err != nil {
		rsp.ErrRsp(c, -1, "restart failed")
		log.Errorf("failed to run netbird restart: %s", err)
		return
	}

	rsp.OkRsp(c)
	log.Debugf("netbird restart successfully")
}

func (s *Service) Stop(c *gin.Context) {
	var rsp proto.Response

	if err := NewCli().Stop(); err != nil {
		rsp.ErrRsp(c, -1, "stop failed")
		log.Errorf("failed to run netbird stop: %s", err)
		return
	}

	rsp.OkRsp(c)
	log.Debugf("netbird stop successfully")
}

func (s *Service) Up(c *gin.Context) {
	var rsp proto.Response

	if err := NewCli().Up(); err != nil {
		rsp.ErrRsp(c, -1, "netbird up failed")
		log.Errorf("failed to run netbird up: %s", err)
		return
	}

	rsp.OkRsp(c)
	log.Debugf("run netbird up successfully")
}

func (s *Service) Down(c *gin.Context) {
	var rsp proto.Response

	if err := NewCli().Down(); err != nil {
		rsp.ErrRsp(c, -1, "netbird down failed")
		log.Errorf("failed to run netbird down: %s", err)
		return
	}

	rsp.OkRsp(c)
	log.Debugf("run netbird down successfully")
}

// Login registers the device. With a setup key it finishes here; without one
// it returns the SSO URL to open in the browser.
func (s *Service) Login(c *gin.Context) {
	var req proto.LoginNetbirdReq
	var rsp proto.Response

	if err := proto.ParseFormRequest(c, &req); err != nil {
		rsp.ErrRsp(c, -1, "invalid arguments")
		return
	}

	req.ManagementURL = strings.TrimSpace(req.ManagementURL)
	req.SetupKey = strings.TrimSpace(req.SetupKey)
	req.Hostname = strings.TrimSpace(req.Hostname)

	if err := ValidateLogin(req.ManagementURL, req.SetupKey, req.Hostname); err != nil {
		rsp.ErrRsp(c, -1, err.Error())
		return
	}

	cli := NewCli()
	status, err := cli.Status()
	if err != nil {
		_ = cli.Start()
		status, err = cli.Status()
	}
	if err != nil {
		log.Errorf("failed to get netbird status: %s", err)
		rsp.ErrRsp(c, -1, "unknown status")
		return
	}

	if status.DaemonStatus == "Connected" && req.SetupKey == "" {
		rsp.OkRspWithData(c, &proto.LoginNetbirdRsp{})
		return
	}

	if req.SetupKey != "" {
		if err := cli.LoginWithSetupKey(req.ManagementURL, req.SetupKey, req.Hostname); err != nil {
			log.Errorf("failed to run netbird login: %s", err)
			rsp.ErrRsp(c, -2, "login failed")
			return
		}
		rsp.OkRspWithData(c, &proto.LoginNetbirdRsp{})
		log.Debugf("netbird login with setup key successfully")
		return
	}

	url, err := cli.LoginWithSSO(req.ManagementURL, req.Hostname)
	if err != nil {
		log.Errorf("failed to run netbird sso login: %s", err)
		rsp.ErrRsp(c, -2, "login failed")
		return
	}

	rsp.OkRspWithData(c, &proto.LoginNetbirdRsp{Url: url})
	log.Debugf("netbird login url: %s", url)
}

func (s *Service) Logout(c *gin.Context) {
	var rsp proto.Response

	if err := NewCli().Logout(); err != nil {
		rsp.ErrRsp(c, -1, "logout failed")
		log.Errorf("failed to run netbird logout: %s", err)
		return
	}

	rsp.OkRsp(c)
	log.Debugf("netbird logout successfully")
}

func (s *Service) GetStatus(c *gin.Context) {
	var rsp proto.Response

	data := proto.GetNetbirdStatusRsp{
		TailscaleRunning:  isTailscaleRunning(),
		DownloadAvailable: downloadAvailable(),
		Peers:             []proto.NetbirdPeer{},
	}

	if !isInstalled() {
		data.State = proto.NetbirdNotInstall
		rsp.OkRspWithData(c, &data)
		return
	}

	status, err := NewCli().Status()
	if err != nil {
		log.Debugf("failed to get netbird status: %s", err)
		data.State = proto.NetbirdNotRunning
		if ver, verErr := NewCli().Version(); verErr == nil {
			data.Version = normalizeVersion(ver)
		}
		rsp.OkRspWithData(c, &data)
		return
	}

	state, ok := StateMap[status.DaemonStatus]
	if !ok {
		log.Errorf("unknown netbird state: %s", status.DaemonStatus)
		rsp.ErrRsp(c, -1, "unknown state")
		return
	}

	data.State = state
	data.Name = status.FQDN
	data.IP = stripPrefixLen(status.NetbirdIP)
	data.ManagementURL = status.Management.URL
	data.ManagementConnected = status.Management.Connected
	data.KernelInterface = status.KernelInterface
	data.Version = normalizeVersion(status.DaemonVersion)

	for _, peer := range status.Peers.Details {
		connected := peer.Status == "Connected"
		connType := ""
		if connected {
			connType = peer.ConnectionType
		}
		data.Peers = append(data.Peers, proto.NetbirdPeer{
			Name:      peer.FQDN,
			IP:        stripPrefixLen(peer.NetbirdIP),
			Connected: connected,
			ConnType:  connType,
		})
	}

	rsp.OkRspWithData(c, &data)
	log.Debugf("get netbird status successfully")
}

// GetOptions returns the persisted NetBird `up` options, the flags supported
// by the installed NetBird binary, and any last async apply error.
func (s *Service) GetOptions(c *gin.Context) {
	var rsp proto.Response

	opts, err := loadOptions()
	if err != nil {
		log.Errorf("failed to load netbird options: %s", err)
		rsp.ErrRsp(c, -1, "failed to load netbird options")
		return
	}

	rsp.OkRspWithData(c, &proto.GetNetbirdOptionsRsp{
		Options:        opts,
		SupportedFlags: sortedFlagNames(supportedUpFlags()),
		LastApplyError: getLastApplyError(),
	})
}

// SetOptions validates and persists NetBird `up` options. When NetBird is
// currently connected or connecting, it cycles `down` then `up` asynchronously
// after responding so changes over NetBird itself do not drop the HTTP reply.
func (s *Service) SetOptions(c *gin.Context) {
	var req proto.NetbirdOptions
	var rsp proto.Response

	if err := c.ShouldBindJSON(&req); err != nil {
		rsp.ErrRsp(c, -1, "invalid arguments")
		return
	}

	if !applyMu.TryLock() {
		rsp.ErrRsp(c, -2, "apply in progress")
		return
	}
	asyncApply := false
	defer func() {
		if !asyncApply {
			applyMu.Unlock()
		}
	}()

	prev, err := loadOptions()
	if err != nil {
		log.Errorf("failed to load previous netbird options: %s", err)
		rsp.ErrRsp(c, -1, "failed to load netbird options")
		return
	}

	principal, ok := middleware.CurrentPrincipal(c)
	if sshOptionsChanged(prev, req) && (!ok || !principal.Has(authn.PermDevice)) {
		c.AbortWithStatusJSON(http.StatusForbidden, "forbidden")
		return
	}
	if privilegedOptionsChanged(prev, req) && (!ok || !principal.Has(authn.PermTerminal)) {
		c.AbortWithStatusJSON(http.StatusForbidden, "forbidden")
		return
	}

	if _, err := validateOptions(&req, supportedUpFlags()); err != nil {
		rsp.ErrRsp(c, -1, err.Error())
		return
	}

	if err := saveOptions(req); err != nil {
		log.Errorf("failed to save netbird options: %s", err)
		rsp.ErrRsp(c, -1, "failed to save netbird options")
		return
	}
	setLastApplyError("")

	applying := false
	if isInstalled() {
		if status, err := NewCli().Status(); err == nil &&
			(status.DaemonStatus == "Connected" || status.DaemonStatus == "Connecting") {
			applying = true
		}
	}

	rsp.OkRspWithData(c, &proto.SetNetbirdOptionsRsp{
		Options:  req,
		Applying: applying,
	})

	if !applying {
		return
	}

	asyncApply = true
	go func() {
		defer applyMu.Unlock()
		// Let the HTTP response reach the client before bouncing the NetBird tunnel.
		time.Sleep(1 * time.Second)

		cli := NewCli()
		_ = cli.Down()
		if err := cli.UpWithOptions(req); err != nil {
			log.Errorf("failed to apply netbird options: %s; rolling back", err)
			setLastApplyError(err.Error())
			if saveErr := saveOptions(prev); saveErr != nil {
				log.Errorf("failed to restore previous netbird options: %s", saveErr)
			}
			if rbErr := cli.UpWithOptions(prev); rbErr != nil {
				log.Errorf("failed to reconnect netbird after rollback: %s", rbErr)
			}
			return
		}
		setLastApplyError("")
	}()
}

// stripPrefixLen turns "100.92.1.2/16" into "100.92.1.2".
func stripPrefixLen(address string) string {
	if ip, _, err := net.ParseCIDR(address); err == nil {
		return ip.String()
	}
	return address
}

// isTailscaleRunning lets the UI warn when both VPN daemons share the
// device's ~70 MB of free memory.
func isTailscaleRunning() bool {
	return exec.Command("pidof", "tailscaled").Run() == nil
}

func installErrMsg(err error) string {
	switch {
	case errors.Is(err, ErrNoDownloadURL), errors.Is(err, ErrNoChecksum),
		errors.Is(err, ErrChecksum), errors.Is(err, ErrNotRiscv64),
		errors.Is(err, ErrNoBinaryInPkg), errors.Is(err, ErrNotEnoughSpace),
		errors.Is(err, ErrPackageTooLarge), errors.Is(err, ErrManifestUnavailable),
		errors.Is(err, ErrInvalidManifest), errors.Is(err, ErrPackageSizeMismatch):
		return err.Error()
	default:
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return ErrPackageTooLarge.Error()
		}
		return "install failed"
	}
}
