import type { TFunction } from 'i18next';

import * as api from '@/api/extensions/netbird.ts';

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
  if (lower.includes('blocked netbird flag')) return t('settings.netbird.blockedFlagError');
  if (lower.includes('managed by structured options')) return t('settings.netbird.managedFlagError');
  if (lower.includes('unsupported netbird flag')) return t('settings.netbird.unsupportedFlagError');
  if (lower.includes('invalid extra flags')) return t('settings.netbird.invalidExtraFlagsError');
  if (lower.includes('wireguard port')) return t('settings.netbird.invalidPortError');
  if (lower.includes('mtu')) return t('settings.netbird.invalidMtuError');
  if (lower.includes('invalid hostname')) return t('settings.netbird.invalidHostname');
  if (lower.includes('apply in progress')) return t('settings.netbird.applyInProgress');
  return msg || t(fallbackKey);
}

const POLL_INITIAL_DELAY_MS = 2500;
const POLL_INTERVAL_MS = 2000;
const POLL_STATUS_TIMEOUT_MS = 5000;
const POLL_MAX_ATTEMPTS = 20;

export function pollNetbirdStatus(params: {
  initialDelayMs?: number;
  isReady: (status: Status, attempt: number) => boolean;
  onReady: (status: Status) => void;
  onTimeout: () => void;
  isCancelled: () => boolean;
}): () => void {
  const {
    initialDelayMs = POLL_INITIAL_DELAY_MS,
    isReady,
    onReady,
    onTimeout,
    isCancelled
  } = params;

  let timerId: number | null = null;
  let stopped = false;

  const cancel = () => {
    stopped = true;
    if (timerId !== null) {
      window.clearTimeout(timerId);
      timerId = null;
    }
  };

  const scheduleNext = (attempt: number) => {
    if (stopped || isCancelled()) return;
    if (attempt >= POLL_MAX_ATTEMPTS) {
      onTimeout();
      return;
    }
    timerId = window.setTimeout(() => poll(attempt + 1), POLL_INTERVAL_MS);
  };

  const poll = (attempt: number) => {
    if (stopped || isCancelled()) return;

    api
      .getStatus(POLL_STATUS_TIMEOUT_MS)
      .then((rsp) => {
        if (stopped || isCancelled()) return;
        const next = rsp.code === 0 ? (rsp.data as Status | undefined) : undefined;
        if (next && isReady(next, attempt)) {
          onReady(next);
          return;
        }
        scheduleNext(attempt);
      })
      .catch(() => {
        if (stopped || isCancelled()) return;
        scheduleNext(attempt);
      });
  };

  timerId = window.setTimeout(() => poll(1), initialDelayMs);
  return cancel;
}
