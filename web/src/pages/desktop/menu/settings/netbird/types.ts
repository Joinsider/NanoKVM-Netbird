export type State = 'notInstall' | 'notRunning' | 'notLogin' | 'stopped' | 'running';

export type Peer = {
  name: string;
  ip: string;
  connected: boolean;
  // "P2P" or "Relayed" while connected, empty otherwise.
  connType: string;
};

export type Status = {
  state: State;
  name: string;
  ip: string;
  managementUrl: string;
  managementConnected: boolean;
  kernelInterface: boolean;
  version: string;
  peers: Peer[];
  tailscaleRunning: boolean;
  downloadAvailable: boolean;
};

// isViaNetbird reports whether this page was opened through the NetBird
// address, so stopping NetBird would cut the connection in use.
export function isViaNetbird(status: Status | undefined) {
  if (!status) return false;
  const host = window.location.hostname;
  return host !== '' && (host === status.ip || host === status.name);
}
