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
