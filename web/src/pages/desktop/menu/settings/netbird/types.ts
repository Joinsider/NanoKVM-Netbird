import type { TFunction } from 'i18next';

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

export function normalizeVersion(version: string) {
  return version.trim().replace(/^v/, '');
}

export function formatNetbirdError(
  msg: string | undefined,
  t: TFunction,
  fallbackKey: string
): string {
  const lower = msg?.toLowerCase() ?? '';
  if (lower.includes('checksum mismatch')) return t('settings.netbird.checksumMismatch');
  if (lower.includes('riscv64')) return t('settings.netbird.notRiscv64');
  if (lower.includes('free space')) return t('settings.netbird.noSpace');
  if (lower.includes('in progress')) return t('settings.netbird.installInProgress');
  if (lower.includes('manifest unavailable')) return t('settings.netbird.manifestUnavailable');
  if (lower.includes('invalid netbird update manifest')) return t('settings.netbird.invalidManifest');
  if (lower.includes('size mismatch')) return t('settings.netbird.sizeMismatch');
  if (lower.includes('exceeds')) return t('settings.netbird.packageTooLarge');
  return msg || t(fallbackKey);
}
