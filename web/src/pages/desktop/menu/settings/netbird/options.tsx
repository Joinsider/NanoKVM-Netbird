import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useAuth } from '@/contexts/auth.ts';
import { Button, Divider, Input, InputNumber, Modal, Switch, Tooltip } from 'antd';
import { LoaderCircleIcon, RotateCcwIcon, SlidersHorizontalIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

import { formatNetbirdError, pollNetbirdStatus, type Status } from './types.ts';

type OptionsModalProps = {
  open: boolean;
  status: Status;
  setIsLocked: (isLocked: boolean) => void;
  onClose: () => void;
  onSuccess: () => void;
};

type SavingState = '' | 'saving' | 'applying';

const HOSTNAME_PATTERN = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;

const DEFAULT_OPTIONS: api.NetbirdOptions = {
  disableDns: true,
  disableClientRoutes: true,
  disableServerRoutes: true,
  disableFirewall: false,
  disableIpv6: false,
  blockLanAccess: false,
  blockInbound: false,
  forceRelay: false,
  networkMonitor: false,
  enablePqMlkem: false,
  pqMlkemStrict: false,
  allowServerSsh: false,
  enableSshRoot: false,
  enableSshSftp: false,
  enableSshLocalPortForwarding: false,
  enableSshRemotePortForwarding: false,
  allowRemoteJobs: false,
  wireguardPort: 51821,
  mtu: 1280,
  hostname: '',
  extraFlags: ''
};

type FlagSwitchRowProps = {
  label: string;
  flag: string;
  description?: string;
  warning?: string;
  checked: boolean;
  disabled?: boolean;
  tooltip?: string;
  indented?: boolean;
  onChange: (checked: boolean) => void;
};

const FlagSwitchRow = ({
  label,
  flag,
  description,
  warning,
  checked,
  disabled,
  tooltip,
  indented,
  onChange
}: FlagSwitchRowProps) => {
  const control = (
    <Switch size="small" checked={checked} disabled={disabled} onChange={onChange} />
  );

  return (
    <div
      className={`flex items-start justify-between gap-4 ${indented ? 'border-l border-neutral-800 pl-3' : ''}`}
    >
      <div className="flex flex-col space-y-0.5">
        <div className="flex flex-wrap items-center gap-x-2">
          <span className={disabled ? 'text-sm text-neutral-500' : 'text-sm'}>{label}</span>
          <code className="text-[11px] text-neutral-500">{flag}</code>
        </div>
        {description && <span className="text-xs text-neutral-500">{description}</span>}
        {warning && <span className="text-xs text-red-400">{warning}</span>}
      </div>
      {tooltip ? <Tooltip title={tooltip}>{control}</Tooltip> : control}
    </div>
  );
};

export const OptionsModal = ({
  open,
  status,
  setIsLocked,
  onClose,
  onSuccess
}: OptionsModalProps) => {
  const { t } = useTranslation();
  const { hasPermission } = useAuth();
  const canDevice = hasPermission('device');
  const canTerminal = hasPermission('terminal');

  const mountedRef = useRef(true);
  const loadSeqRef = useRef(0);
  const pollSeqRef = useRef(0);
  const cancelPollRef = useRef<(() => void) | null>(null);

  const [loading, setLoading] = useState(false);
  const [savingState, setSavingState] = useState<SavingState>('');
  const [form, setForm] = useState<api.NetbirdOptions>(DEFAULT_OPTIONS);
  const [supportedFlags, setSupportedFlags] = useState<string[]>([]);
  const [errMsg, setErrMsg] = useState('');
  const [reconnectNote, setReconnectNote] = useState(false);

  const clearPoll = useCallback(() => {
    cancelPollRef.current?.();
    cancelPollRef.current = null;
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      pollSeqRef.current += 1;
      clearPoll();
    };
  }, [clearPoll]);

  const loadOptions = useCallback(() => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setErrMsg('');
    setReconnectNote(false);

    api
      .getOptions()
      .then((rsp) => {
        if (!mountedRef.current || seq !== loadSeqRef.current) return;
        if (rsp.code !== 0 || !rsp.data) {
          setErrMsg(formatNetbirdError(rsp.msg, t, 'settings.netbird.optionsLoadFailed'));
          return;
        }
        const data = rsp.data as api.GetOptionsData;
        setForm({ ...DEFAULT_OPTIONS, ...data.options });
        setSupportedFlags(Array.isArray(data.supportedFlags) ? data.supportedFlags : []);
        if (data.lastApplyError) {
          setErrMsg(formatNetbirdError(data.lastApplyError, t, 'settings.netbird.optionsApplyFailed'));
        }
      })
      .catch((err) => {
        if (!mountedRef.current || seq !== loadSeqRef.current) return;
        setErrMsg(formatNetbirdError(err?.message, t, 'settings.netbird.optionsLoadFailed'));
      })
      .finally(() => {
        if (mountedRef.current && seq === loadSeqRef.current) {
          setLoading(false);
        }
      });
  }, [t]);

  useEffect(() => {
    if (!open) {
      loadSeqRef.current += 1;
      pollSeqRef.current += 1;
      clearPoll();
      return;
    }
    loadOptions();
  }, [open, loadOptions, clearPoll]);

  const supportedSet = useMemo(() => new Set(supportedFlags), [supportedFlags]);
  const hasSupportedInfo = supportedFlags.length > 0;
  const isFlagSupported = (flag: string) => !hasSupportedInfo || supportedSet.has(flag);
  const unsupportedTooltip = (flag: string) =>
    isFlagSupported(flag) ? undefined : t('settings.netbird.options.unsupportedFlagTip', { flag: `--${flag}` });

  const busy = savingState !== '';

  const waitForApply = useCallback(() => {
    const pollSeq = ++pollSeqRef.current;
    clearPoll();

    cancelPollRef.current = pollNetbirdStatus({
      initialDelayMs: 3000,
      isReady: (next, attempt) => next.state === 'running' || (next.state !== 'notRunning' && attempt >= 6),
      onReady: () => {
        api
          .getOptions()
          .then((optRsp) => {
            if (!mountedRef.current || pollSeq !== pollSeqRef.current) return;
            if (optRsp.code === 0 && optRsp.data) {
              const data = optRsp.data as api.GetOptionsData;
              if (data.lastApplyError) {
                setForm({ ...DEFAULT_OPTIONS, ...data.options });
                setErrMsg(
                  formatNetbirdError(data.lastApplyError, t, 'settings.netbird.optionsApplyFailed')
                );
                setSavingState('');
                setIsLocked(false);
                return;
              }
            }
            setSavingState('');
            setIsLocked(false);
            onSuccess();
          })
          .catch(() => {
            if (!mountedRef.current || pollSeq !== pollSeqRef.current) return;
            setSavingState('');
            setIsLocked(false);
            onSuccess();
          });
      },
      onTimeout: () => {
        setSavingState('');
        setIsLocked(false);
        setReconnectNote(true);
      },
      isCancelled: () => !mountedRef.current || pollSeq !== pollSeqRef.current
    });
  }, [clearPoll, onSuccess, setIsLocked, t]);

  function handleResetDefaults() {
    if (busy || loading) return;
    setErrMsg('');
    setForm((prev) => ({
      ...DEFAULT_OPTIONS,
      ...(canDevice
        ? {}
        : {
            allowServerSsh: prev.allowServerSsh,
            enableSshRoot: prev.enableSshRoot,
            enableSshSftp: prev.enableSshSftp,
            enableSshLocalPortForwarding: prev.enableSshLocalPortForwarding,
            enableSshRemotePortForwarding: prev.enableSshRemotePortForwarding
          }),
      ...(canTerminal
        ? {}
        : {
            allowRemoteJobs: prev.allowRemoteJobs,
            extraFlags: prev.extraFlags
          })
    }));
  }

  function handleSave() {
    if (busy || loading) return;
    setErrMsg('');
    setReconnectNote(false);

    const trimmedHost = form.hostname.trim();
    if (trimmedHost && !HOSTNAME_PATTERN.test(trimmedHost)) {
      setErrMsg(t('settings.netbird.invalidHostname'));
      return;
    }
    if (!Number.isInteger(form.wireguardPort) || form.wireguardPort < 1 || form.wireguardPort > 65535) {
      setErrMsg(t('settings.netbird.invalidPortError'));
      return;
    }
    if (!Number.isInteger(form.mtu) || form.mtu < 576 || form.mtu > 65535) {
      setErrMsg(t('settings.netbird.invalidMtuError'));
      return;
    }

    const payload: api.NetbirdOptions = {
      ...form,
      hostname: trimmedHost,
      extraFlags: form.extraFlags.trim()
    };

    setSavingState('saving');
    setIsLocked(true);

    api
      .setOptions(payload)
      .then((rsp) => {
        if (!mountedRef.current) return;
        if (rsp.code !== 0) {
          setErrMsg(formatNetbirdError(rsp.msg, t, 'settings.netbird.optionsSaveFailed'));
          setSavingState('');
          setIsLocked(false);
          return;
        }

        const data = rsp.data as api.SetOptionsData | undefined;
        if (data?.applying) {
          setSavingState('applying');
          waitForApply();
          return;
        }

        setSavingState('');
        setIsLocked(false);
        onSuccess();
      })
      .catch((err) => {
        if (!mountedRef.current) return;
        const msg = err?.response?.status === 403 ? t('settings.netbird.optionsForbidden') : err?.message;
        setErrMsg(formatNetbirdError(msg, t, 'settings.netbird.optionsSaveFailed'));
        setSavingState('');
        setIsLocked(false);
      });
  }

  const title = (
    <div className="flex items-center space-x-2">
      <SlidersHorizontalIcon size={18} />
      <span>{t('settings.netbird.optionsTitle')}</span>
    </div>
  );

  return (
    <Modal
      title={title}
      open={open}
      centered={true}
      width={600}
      footer={null}
      closable={!busy}
      maskClosable={!busy}
      keyboard={!busy}
      onCancel={() => {
        if (!busy) onClose();
      }}
    >
      {loading ? (
        <div className="flex items-center justify-center space-x-2 py-10 text-neutral-400">
          <LoaderCircleIcon size={18} className="animate-spin" />
          <span>{t('settings.netbird.loading')}</span>
        </div>
      ) : (
        <div className="flex flex-col space-y-4 pt-2">
          {status.state === 'running' && (
            <div className="rounded bg-yellow-500/10 px-3 py-2 text-xs text-yellow-500">
              {t('settings.netbird.optionsApplyWarning')}
            </div>
          )}

          <div className="flex max-h-[60vh] flex-col space-y-4 overflow-y-auto pr-1">
            {/* Group 1: Network & Routing */}
            <div className="flex flex-col space-y-3 rounded-lg border border-neutral-800 p-4">
              <span className="font-medium">{t('settings.netbird.options.networkSection')}</span>
              <FlagSwitchRow
                label={t('settings.netbird.options.disableDns')}
                flag="--disable-dns"
                description={t('settings.netbird.options.disableDnsDesc')}
                checked={form.disableDns}
                disabled={busy}
                onChange={(v) => setForm((f) => ({ ...f, disableDns: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.disableClientRoutes')}
                flag="--disable-client-routes"
                description={t('settings.netbird.options.disableClientRoutesDesc')}
                checked={form.disableClientRoutes}
                disabled={busy}
                onChange={(v) => setForm((f) => ({ ...f, disableClientRoutes: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.disableServerRoutes')}
                flag="--disable-server-routes"
                description={t('settings.netbird.options.disableServerRoutesDesc')}
                checked={form.disableServerRoutes}
                disabled={busy}
                onChange={(v) => setForm((f) => ({ ...f, disableServerRoutes: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.disableFirewall')}
                flag="--disable-firewall"
                checked={form.disableFirewall}
                disabled={busy || !isFlagSupported('disable-firewall')}
                tooltip={unsupportedTooltip('disable-firewall')}
                onChange={(v) => setForm((f) => ({ ...f, disableFirewall: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.disableIpv6')}
                flag="--disable-ipv6"
                checked={form.disableIpv6}
                disabled={busy || !isFlagSupported('disable-ipv6')}
                tooltip={unsupportedTooltip('disable-ipv6')}
                onChange={(v) => setForm((f) => ({ ...f, disableIpv6: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.blockLanAccess')}
                flag="--block-lan-access"
                checked={form.blockLanAccess}
                disabled={busy || !isFlagSupported('block-lan-access')}
                tooltip={unsupportedTooltip('block-lan-access')}
                onChange={(v) => setForm((f) => ({ ...f, blockLanAccess: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.blockInbound')}
                flag="--block-inbound"
                warning={
                  form.blockInbound ? t('settings.netbird.options.blockInboundWarning') : undefined
                }
                checked={form.blockInbound}
                disabled={busy || !isFlagSupported('block-inbound')}
                tooltip={unsupportedTooltip('block-inbound')}
                onChange={(v) => setForm((f) => ({ ...f, blockInbound: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.forceRelay')}
                flag="--force-relay"
                description={t('settings.netbird.options.forceRelayDesc')}
                checked={form.forceRelay}
                disabled={busy || !isFlagSupported('force-relay')}
                tooltip={unsupportedTooltip('force-relay')}
                onChange={(v) => setForm((f) => ({ ...f, forceRelay: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.networkMonitor')}
                flag="--network-monitor"
                checked={form.networkMonitor}
                disabled={busy || !isFlagSupported('network-monitor')}
                tooltip={unsupportedTooltip('network-monitor')}
                onChange={(v) => setForm((f) => ({ ...f, networkMonitor: v }))}
              />
            </div>

            {/* Group 2: Post-Quantum Encryption (ML-KEM) */}
            <div className="flex flex-col space-y-3 rounded-lg border border-neutral-800 p-4">
              <span className="font-medium">{t('settings.netbird.options.pqSection')}</span>
              <FlagSwitchRow
                label={t('settings.netbird.options.enablePqMlkem')}
                flag="--enable-pq-mlkem"
                description={t('settings.netbird.options.enablePqMlkemDesc')}
                checked={form.enablePqMlkem}
                disabled={busy || !isFlagSupported('enable-pq-mlkem')}
                tooltip={unsupportedTooltip('enable-pq-mlkem')}
                onChange={(v) =>
                  setForm((f) => ({
                    ...f,
                    enablePqMlkem: v,
                    pqMlkemStrict: v ? f.pqMlkemStrict : false
                  }))
                }
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.pqMlkemStrict')}
                flag="--pq-mlkem-strict"
                description={t('settings.netbird.options.pqMlkemStrictDesc')}
                checked={form.pqMlkemStrict}
                indented={true}
                disabled={busy || !form.enablePqMlkem || !isFlagSupported('pq-mlkem-strict')}
                tooltip={unsupportedTooltip('pq-mlkem-strict')}
                onChange={(v) => setForm((f) => ({ ...f, pqMlkemStrict: v }))}
              />
            </div>

            {/* Group 3: NetBird SSH & Remote */}
            <div className="flex flex-col space-y-3 rounded-lg border border-neutral-800 p-4">
              <span className="font-medium">{t('settings.netbird.options.sshSection')}</span>
              <FlagSwitchRow
                label={t('settings.netbird.options.allowServerSsh')}
                flag="--allow-server-ssh"
                description={t('settings.netbird.options.allowServerSshDesc')}
                checked={form.allowServerSsh}
                disabled={busy || !canDevice || !isFlagSupported('allow-server-ssh')}
                tooltip={
                  !canDevice
                    ? t('settings.netbird.options.requiresDevicePerm')
                    : unsupportedTooltip('allow-server-ssh')
                }
                onChange={(v) =>
                  setForm((f) => ({
                    ...f,
                    allowServerSsh: v,
                    enableSshRoot: v ? f.enableSshRoot : false,
                    enableSshSftp: v ? f.enableSshSftp : false,
                    enableSshLocalPortForwarding: v ? f.enableSshLocalPortForwarding : false,
                    enableSshRemotePortForwarding: v ? f.enableSshRemotePortForwarding : false
                  }))
                }
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.enableSshRoot')}
                flag="--enable-ssh-root"
                description={t('settings.netbird.options.enableSshRootDesc')}
                checked={form.enableSshRoot}
                indented={true}
                disabled={
                  busy || !canDevice || !form.allowServerSsh || !isFlagSupported('enable-ssh-root')
                }
                tooltip={unsupportedTooltip('enable-ssh-root')}
                onChange={(v) => setForm((f) => ({ ...f, enableSshRoot: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.enableSshSftp')}
                flag="--enable-ssh-sftp"
                checked={form.enableSshSftp}
                indented={true}
                disabled={
                  busy || !canDevice || !form.allowServerSsh || !isFlagSupported('enable-ssh-sftp')
                }
                tooltip={unsupportedTooltip('enable-ssh-sftp')}
                onChange={(v) => setForm((f) => ({ ...f, enableSshSftp: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.enableSshLocalPortForwarding')}
                flag="--enable-ssh-local-port-forwarding"
                checked={form.enableSshLocalPortForwarding}
                indented={true}
                disabled={
                  busy ||
                  !canDevice ||
                  !form.allowServerSsh ||
                  !isFlagSupported('enable-ssh-local-port-forwarding')
                }
                tooltip={unsupportedTooltip('enable-ssh-local-port-forwarding')}
                onChange={(v) => setForm((f) => ({ ...f, enableSshLocalPortForwarding: v }))}
              />
              <FlagSwitchRow
                label={t('settings.netbird.options.enableSshRemotePortForwarding')}
                flag="--enable-ssh-remote-port-forwarding"
                checked={form.enableSshRemotePortForwarding}
                indented={true}
                disabled={
                  busy ||
                  !canDevice ||
                  !form.allowServerSsh ||
                  !isFlagSupported('enable-ssh-remote-port-forwarding')
                }
                tooltip={unsupportedTooltip('enable-ssh-remote-port-forwarding')}
                onChange={(v) => setForm((f) => ({ ...f, enableSshRemotePortForwarding: v }))}
              />
              <Divider className="my-1 opacity-40" />
              <FlagSwitchRow
                label={t('settings.netbird.options.allowRemoteJobs')}
                flag="--allow-remote-jobs"
                checked={form.allowRemoteJobs}
                disabled={busy || !canTerminal || !isFlagSupported('allow-remote-jobs')}
                tooltip={
                  !canTerminal
                    ? t('settings.netbird.options.requiresTerminalPerm')
                    : unsupportedTooltip('allow-remote-jobs')
                }
                onChange={(v) => setForm((f) => ({ ...f, allowRemoteJobs: v }))}
              />
            </div>

            {/* Group 4: Connection */}
            <div className="flex flex-col space-y-3 rounded-lg border border-neutral-800 p-4">
              <span className="font-medium">{t('settings.netbird.options.connectionSection')}</span>
              <div className="grid grid-cols-2 gap-3">
                <div className="flex flex-col space-y-1">
                  <span className="text-xs text-neutral-400">
                    {t('settings.netbird.options.wireguardPort')}
                  </span>
                  <InputNumber
                    className="w-full"
                    min={1}
                    max={65535}
                    precision={0}
                    value={form.wireguardPort}
                    disabled={busy}
                    onChange={(v) => setForm((f) => ({ ...f, wireguardPort: v ?? 51821 }))}
                  />
                </div>
                <div className="flex flex-col space-y-1">
                  <span className="text-xs text-neutral-400">
                    {t('settings.netbird.options.mtu')}
                  </span>
                  <InputNumber
                    className="w-full"
                    min={576}
                    max={65535}
                    precision={0}
                    value={form.mtu}
                    disabled={busy || !isFlagSupported('mtu')}
                    onChange={(v) => setForm((f) => ({ ...f, mtu: v ?? 1280 }))}
                  />
                </div>
              </div>
              <div className="flex flex-col space-y-1">
                <span className="text-xs text-neutral-400">
                  {t('settings.netbird.options.hostname')}
                </span>
                <Input
                  value={form.hostname}
                  maxLength={63}
                  placeholder="nanokvm"
                  disabled={busy}
                  onChange={(e) => setForm((f) => ({ ...f, hostname: e.target.value }))}
                />
              </div>
            </div>

            {/* Group 5: Extra Flags (Expert) */}
            <div className="flex flex-col space-y-2 rounded-lg border border-neutral-800 p-4">
              <div className="flex items-center justify-between">
                <span className="font-medium">{t('settings.netbird.options.extraFlagsSection')}</span>
                {!canTerminal && (
                  <span className="text-xs text-neutral-500">
                    {t('settings.netbird.options.requiresTerminalPerm')}
                  </span>
                )}
              </div>
              <Input.TextArea
                className="font-mono text-xs"
                autoSize={{ minRows: 2, maxRows: 4 }}
                maxLength={1024}
                value={form.extraFlags}
                disabled={busy || !canTerminal}
                placeholder="--dns-resolver-address 127.0.0.1:5053 --enable-local-metrics"
                onChange={(e) => setForm((f) => ({ ...f, extraFlags: e.target.value }))}
              />
              <span className="text-xs text-neutral-500">
                {t('settings.netbird.options.extraFlagsTip')}
              </span>
            </div>
          </div>

          {savingState === 'applying' && (
            <div className="flex items-center space-x-2 rounded bg-blue-500/10 px-3 py-2 text-xs text-blue-400">
              <LoaderCircleIcon size={15} className="shrink-0 animate-spin" />
              <span>{t('settings.netbird.reconnectingAfterApply')}</span>
            </div>
          )}

          {reconnectNote && (
            <div className="rounded bg-yellow-500/10 px-3 py-2 text-xs text-yellow-500">
              {t('settings.netbird.applyTimeout')}
            </div>
          )}

          {errMsg && <span className="text-center text-sm text-red-500">{errMsg}</span>}

          <div className="flex items-center justify-between pt-1">
            <Button
              icon={<RotateCcwIcon size={14} />}
              disabled={busy}
              onClick={handleResetDefaults}
            >
              {t('settings.netbird.options.reset')}
            </Button>

            <div className="flex items-center space-x-2">
              <Button disabled={busy} onClick={onClose}>
                {t('settings.netbird.options.cancel')}
              </Button>
              <Button type="primary" loading={busy} onClick={handleSave}>
                {savingState === 'applying'
                  ? t('settings.netbird.options.applying')
                  : t('settings.netbird.options.save')}
              </Button>
            </div>
          </div>
        </div>
      )}
    </Modal>
  );
};
