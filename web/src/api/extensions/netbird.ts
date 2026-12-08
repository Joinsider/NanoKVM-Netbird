import { http } from '@/lib/http.ts';

// `netbird up` with a setup key waits for the management server, and an
// upload moves ~40 MB over a possibly slow link: both outlast the default.
const LOGIN_TIMEOUT = 2 * 60 * 1000;
const UPLOAD_TIMEOUT = 15 * 60 * 1000;

export type LoginRequest = {
  managementUrl?: string;
  setupKey?: string;
  hostname?: string;
};

export type UpdateCheckData = {
  current: string;
  latest: string;
  updateAvailable: boolean;
  sha256: string;
  sizeBytes: number;
};

export type UpdateResultData = {
  version: string;
  sha256: string;
  restarting: boolean;
};

export type NetbirdOptions = {
  disableDns: boolean;
  disableClientRoutes: boolean;
  disableServerRoutes: boolean;
  disableFirewall: boolean;
  disableIpv6: boolean;
  blockLanAccess: boolean;
  blockInbound: boolean;
  forceRelay: boolean;
  networkMonitor: boolean;
  enablePqMlkem: boolean;
  pqMlkemStrict: boolean;
  allowServerSsh: boolean;
  enableSshRoot: boolean;
  enableSshSftp: boolean;
  enableSshLocalPortForwarding: boolean;
  enableSshRemotePortForwarding: boolean;
  allowRemoteJobs: boolean;
  wireguardPort: number;
  mtu: number;
  hostname: string;
  extraFlags: string;
};

export type GetOptionsData = {
  options: NetbirdOptions;
  supportedFlags: string[];
  lastApplyError?: string;
};

export type SetOptionsData = {
  options: NetbirdOptions;
  applying: boolean;
};

// install netbird from the download url configured on the device
export function install() {
  return http.post('/api/extensions/netbird/install', undefined, { timeout: UPLOAD_TIMEOUT });
}

// upload and install a netbird riscv64 binary (or a .tar.gz holding it)
export function upload(file: File, sha256 = '') {
  const form = new FormData();
  if (sha256) form.append('sha256', sha256);
  form.append('file', file);
  return http.post('/api/extensions/netbird/upload', form, { timeout: UPLOAD_TIMEOUT });
}

// uninstall netbird
export function uninstall() {
  return http.post('/api/extensions/netbird/uninstall');
}

// get netbird status
export function getStatus(timeout?: number) {
  if (timeout) {
    return http.request({ method: 'get', url: '/api/extensions/netbird/status', timeout });
  }
  return http.get('/api/extensions/netbird/status');
}

// check for netbird client updates
export function checkUpdate() {
  return http.get('/api/extensions/netbird/update');
}

// download and install the latest netbird client from the configured manifest or url
export function update() {
  return http.post('/api/extensions/netbird/update', undefined, { timeout: UPLOAD_TIMEOUT });
}

// start netbird
export function start() {
  return http.post('/api/extensions/netbird/start');
}

// restart netbird
export function restart() {
  return http.post('/api/extensions/netbird/restart');
}

// stop netbird
export function stop() {
  return http.post('/api/extensions/netbird/stop');
}

// run netbird up
export function up() {
  return http.post('/api/extensions/netbird/up', undefined, { timeout: LOGIN_TIMEOUT });
}

// run netbird down
export function down() {
  return http.post('/api/extensions/netbird/down');
}

// login with a setup key, or start an sso login when no key is given
export function login(data: LoginRequest) {
  return http.post('/api/extensions/netbird/login', data, { timeout: LOGIN_TIMEOUT });
}

// remove this device from the netbird network
export function logout() {
  return http.post('/api/extensions/netbird/logout');
}

// get saved netbird `up` flags and supported flags
export function getOptions() {
  return http.get('/api/extensions/netbird/options');
}

// save and apply netbird `up` flags
export function setOptions(options: NetbirdOptions) {
  return http.post('/api/extensions/netbird/options', options, { timeout: LOGIN_TIMEOUT });
}
