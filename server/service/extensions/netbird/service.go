package netbird

import (
	"NanoKVM-Server/proto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"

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
var installMu sync.Mutex

func NewService() *Service {
	return &Service{}
}

// Install fetches the client from the URL configured in server.yaml.
func (s *Service) Install(c *gin.Context) {
	var rsp proto.Response

	if !installMu.TryLock() {
		rsp.ErrRsp(c, -2, "install in progress")
		return
	}
	defer installMu.Unlock()

	if !isInstalled() {
		if err := installFromURL(); err != nil {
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

// Upload installs a client sent from the browser: the bare binary or a
// .tar.gz holding it, with an optional sha256 field to check it against.
func (s *Service) Upload(c *gin.Context) {
	var rsp proto.Response

	if !installMu.TryLock() {
		rsp.ErrRsp(c, -2, "install in progress")
		return
	}
	defer installMu.Unlock()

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
		if _, err := hex.DecodeString(expected); err != nil || len(expected) != sha256.Size*2 {
			rsp.ErrRsp(c, -1, "invalid sha256 checksum")
			return
		}
		if expected != sum {
			rsp.ErrRsp(c, -1, ErrChecksum.Error())
			return
		}
	}

	// The running daemon keeps its old inode while the new binary is renamed
	// into place, so a failed install leaves a working NetBird behind. It is
	// only restarted once the new binary is in place and has run.
	if err := installPackage(pkg); err != nil {
		log.Errorf("failed to install netbird: %s", err)
		rsp.ErrRsp(c, -1, installErrMsg(err))
		return
	}

	cli := NewCli()
	if isEnabled() {
		err = cli.Restart()
	} else {
		err = cli.Start()
	}
	if err != nil {
		log.Errorf("failed to start netbird: %s", err)
	}

	rsp.OkRspWithData(c, &struct {
		SHA256 string `json:"sha256"`
	}{SHA256: sum})
	log.Debugf("upload netbird successfully, sha256 %s", sum)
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
	data.Version = status.DaemonVersion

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
		errors.Is(err, ErrPackageTooLarge):
		return err.Error()
	default:
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return ErrPackageTooLarge.Error()
		}
		return "install failed"
	}
}
