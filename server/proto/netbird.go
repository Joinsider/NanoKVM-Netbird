package proto

type NetbirdState string

const (
	NetbirdNotInstall NetbirdState = "notInstall"
	NetbirdNotRunning NetbirdState = "notRunning"
	NetbirdNotLogin   NetbirdState = "notLogin"
	NetbirdStopped    NetbirdState = "stopped"
	NetbirdRunning    NetbirdState = "running"
)

// NetbirdPeer is one remote peer as this device sees it. ConnType is "P2P" or
// "Relayed" while connected; a relayed connection costs this single-core device
// noticeably more CPU, so the UI surfaces it.
type NetbirdPeer struct {
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Connected bool   `json:"connected"`
	ConnType  string `json:"connType"`
}

type GetNetbirdStatusRsp struct {
	State               NetbirdState  `json:"state"`
	Name                string        `json:"name"`
	IP                  string        `json:"ip"`
	ManagementURL       string        `json:"managementUrl"`
	ManagementConnected bool          `json:"managementConnected"`
	KernelInterface     bool          `json:"kernelInterface"`
	Version             string        `json:"version"`
	Peers               []NetbirdPeer `json:"peers"`
	TailscaleRunning    bool          `json:"tailscaleRunning"`
	DownloadAvailable   bool          `json:"downloadAvailable"`
}

// LoginNetbirdReq registers this device. With a setup key the login finishes
// on the device; without one the response carries an SSO URL to open.
type LoginNetbirdReq struct {
	ManagementURL string `json:"managementUrl" form:"managementUrl"`
	SetupKey      string `json:"setupKey" form:"setupKey"`
	Hostname      string `json:"hostname" form:"hostname"`
}

type LoginNetbirdRsp struct {
	Url string `json:"url"`
}

type CheckNetbirdUpdateRsp struct {
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	UpdateAvailable bool   `json:"updateAvailable"`
	SHA256          string `json:"sha256"`
	SizeBytes       uint64 `json:"sizeBytes"`
}

type UpdateNetbirdRsp struct {
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	Restarting bool   `json:"restarting"`
}

type NetbirdOptions struct {
	DisableDNS                    bool   `json:"disableDns"`
	DisableClientRoutes           bool   `json:"disableClientRoutes"`
	DisableServerRoutes           bool   `json:"disableServerRoutes"`
	DisableFirewall               bool   `json:"disableFirewall"`
	DisableIPv6                   bool   `json:"disableIpv6"`
	BlockLANAccess                bool   `json:"blockLanAccess"`
	BlockInbound                  bool   `json:"blockInbound"`
	ForceRelay                    bool   `json:"forceRelay"`
	NetworkMonitor                bool   `json:"networkMonitor"`
	EnablePQMlkem                 bool   `json:"enablePqMlkem"`
	PQMlkemStrict                 bool   `json:"pqMlkemStrict"`
	AllowServerSSH                bool   `json:"allowServerSsh"`
	EnableSSHRoot                 bool   `json:"enableSshRoot"`
	EnableSSHSFTP                 bool   `json:"enableSshSftp"`
	EnableSSHLocalPortForwarding  bool   `json:"enableSshLocalPortForwarding"`
	EnableSSHRemotePortForwarding bool   `json:"enableSshRemotePortForwarding"`
	AllowRemoteJobs               bool   `json:"allowRemoteJobs"`
	WireguardPort                 int    `json:"wireguardPort"`
	MTU                           int    `json:"mtu"`
	Hostname                      string `json:"hostname"`
	ExtraFlags                    string `json:"extraFlags"`
}

type GetNetbirdOptionsRsp struct {
	Options        NetbirdOptions `json:"options"`
	SupportedFlags []string       `json:"supportedFlags"`
	LastApplyError string         `json:"lastApplyError,omitempty"`
}

type SetNetbirdOptionsRsp struct {
	Options  NetbirdOptions `json:"options"`
	Applying bool           `json:"applying"`
}
