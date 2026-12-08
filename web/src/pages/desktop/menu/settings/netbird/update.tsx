import { useCallback, useEffect, useRef, useState } from 'react';
import { DownloadOutlined, UploadOutlined } from '@ant-design/icons';
import { Button, Divider, Input, Modal, Tag } from 'antd';
import { ArrowUpCircleIcon, LoaderCircleIcon, RotateCwIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

import { formatNetbirdError, normalizeVersion, type Status } from './types.ts';

type UpdateModalProps = {
  open: boolean;
  status: Status;
  setIsLocked: (isLocked: boolean) => void;
  onClose: () => void;
  onSuccess: () => void;
};

type CheckState = 'idle' | 'checking' | 'ready' | 'error';
type ActionState = '' | 'updating' | 'uploading' | 'restarting';

const POLL_INITIAL_DELAY_MS = 2500;
const POLL_INTERVAL_MS = 2000;
const POLL_STATUS_TIMEOUT_MS = 5000;
const POLL_MAX_ATTEMPTS = 20;

function formatSize(bytes: number) {
  if (!bytes || bytes <= 0) return '';
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export const UpdateModal = ({
  open,
  status,
  setIsLocked,
  onClose,
  onSuccess
}: UpdateModalProps) => {
  const { t } = useTranslation();

  const inputRef = useRef<HTMLInputElement | null>(null);
  const mountedRef = useRef(true);
  const checkSeqRef = useRef(0);
  const pollSeqRef = useRef(0);
  const pollTimerRef = useRef<number | null>(null);

  const [checkState, setCheckState] = useState<CheckState>('idle');
  const [checkData, setCheckData] = useState<api.UpdateCheckData | null>(null);
  const [checkErr, setCheckErr] = useState('');
  const [actionState, setActionState] = useState<ActionState>('');
  const [sha256, setSha256] = useState('');
  const [errMsg, setErrMsg] = useState('');
  const [restartingNote, setRestartingNote] = useState(false);

  const clearPollTimer = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      pollSeqRef.current += 1;
      clearPollTimer();
    };
  }, [clearPollTimer]);

  const checkForUpdate = useCallback(() => {
    const seq = ++checkSeqRef.current;
    setCheckState('checking');
    setCheckErr('');

    api
      .checkUpdate()
      .then((rsp) => {
        if (!mountedRef.current || seq !== checkSeqRef.current) return;
        if (rsp.code !== 0 || !rsp.data) {
          setCheckState('error');
          setCheckErr(formatNetbirdError(rsp.msg, t, 'settings.netbird.manifestUnavailable'));
          return;
        }
        setCheckData(rsp.data as api.UpdateCheckData);
        setCheckState('ready');
      })
      .catch((err) => {
        if (!mountedRef.current || seq !== checkSeqRef.current) return;
        setCheckState('error');
        setCheckErr(formatNetbirdError(err?.message, t, 'settings.netbird.manifestUnavailable'));
      });
  }, [t]);

  useEffect(() => {
    if (!open) {
      checkSeqRef.current += 1;
      pollSeqRef.current += 1;
      clearPollTimer();
      return;
    }

    setErrMsg('');
    setRestartingNote(false);
    checkForUpdate();
  }, [open, checkForUpdate, clearPollTimer]);

  const waitForRestart = useCallback(
    (targetVersion: string) => {
      const pollSeq = ++pollSeqRef.current;
      clearPollTimer();

      const poll = (attempt: number) => {
        if (!mountedRef.current || pollSeq !== pollSeqRef.current) return;

        api
          .getStatus(POLL_STATUS_TIMEOUT_MS)
          .then((rsp) => {
            if (!mountedRef.current || pollSeq !== pollSeqRef.current) return;

            const next = rsp.code === 0 ? (rsp.data as Status | undefined) : undefined;
            const currentVer = normalizeVersion(next?.version || '');
            const versionMatches =
              !targetVersion || currentVer === targetVersion || attempt >= 8;

            if (next && next.state !== 'notRunning' && versionMatches) {
              setActionState('');
              setIsLocked(false);
              onSuccess();
              return;
            }

            scheduleNext(attempt);
          })
          .catch(() => {
            if (!mountedRef.current || pollSeq !== pollSeqRef.current) return;
            scheduleNext(attempt);
          });
      };

      const scheduleNext = (attempt: number) => {
        if (attempt >= POLL_MAX_ATTEMPTS) {
          setActionState('');
          setIsLocked(false);
          setRestartingNote(true);
          return;
        }
        pollTimerRef.current = window.setTimeout(() => poll(attempt + 1), POLL_INTERVAL_MS);
      };

      pollTimerRef.current = window.setTimeout(() => poll(1), POLL_INITIAL_DELAY_MS);
    },
    [clearPollTimer, onSuccess, setIsLocked]
  );

  function runUpdate(
    action: 'updating' | 'uploading',
    request: () => ReturnType<typeof api.update>
  ) {
    if (actionState !== '') return;
    setActionState(action);
    setErrMsg('');
    setRestartingNote(false);
    setIsLocked(true);

    request()
      .then((rsp) => {
        if (!mountedRef.current) return;
        if (rsp.code !== 0) {
          setErrMsg(formatNetbirdError(rsp.msg, t, 'settings.netbird.updateFailed'));
          setActionState('');
          setIsLocked(false);
          return;
        }

        const data = rsp.data as api.UpdateResultData | undefined;
        if (data?.restarting) {
          setActionState('restarting');
          waitForRestart(normalizeVersion(data.version || ''));
          return;
        }

        setActionState('');
        setIsLocked(false);
        onSuccess();
      })
      .catch((err) => {
        if (!mountedRef.current) return;
        setErrMsg(formatNetbirdError(err?.message, t, 'settings.netbird.updateFailed'));
        setActionState('');
        setIsLocked(false);
      });
  }

  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    const checksum = sha256.trim().toLowerCase();
    if (checksum && !/^[a-f0-9]{64}$/.test(checksum)) {
      setErrMsg(t('settings.netbird.invalidChecksum'));
      return;
    }

    runUpdate('uploading', () => api.upload(file, checksum));
  }

  const busy = actionState !== '';
  const installedVersion = normalizeVersion(status.version || '') || '-';
  const latestSize = checkData?.sizeBytes ? formatSize(checkData.sizeBytes) : '';

  const title = (
    <div className="flex items-center space-x-2">
      <ArrowUpCircleIcon size={18} />
      <span>{t('settings.netbird.updateTitle')}</span>
    </div>
  );

  return (
    <Modal
      title={title}
      open={open}
      centered={true}
      footer={null}
      closable={!busy}
      maskClosable={!busy}
      keyboard={!busy}
      onCancel={() => {
        if (!busy) onClose();
      }}
    >
      <div className="flex flex-col space-y-4 pt-3">
        <div className="flex items-center justify-between text-sm">
          <span className="text-neutral-400">{t('settings.netbird.currentVersion')}</span>
          <span className="font-mono">{installedVersion}</span>
        </div>

        {status.state !== 'notRunning' && (
          <div className="rounded bg-yellow-500/10 px-3 py-2 text-xs text-yellow-500">
            {t('settings.netbird.updateRestartWarning')}
          </div>
        )}

        {/* Section 1: Online update from GitHub Release manifest */}
        <div className="flex flex-col space-y-3 rounded-lg border border-neutral-800 p-4">
          <div className="flex items-center justify-between">
            <span className="font-medium">{t('settings.netbird.onlineUpdate')}</span>
            <Button
              type="text"
              size="small"
              icon={<RotateCwIcon size={14} className={checkState === 'checking' ? 'animate-spin' : ''} />}
              disabled={busy || checkState === 'checking'}
              onClick={checkForUpdate}
            >
              {t('settings.netbird.checkUpdate')}
            </Button>
          </div>

          {checkState === 'checking' && (
            <div className="flex items-center space-x-2 text-sm text-neutral-400">
              <LoaderCircleIcon size={16} className="animate-spin" />
              <span>{t('settings.netbird.checkingUpdate')}</span>
            </div>
          )}

          {checkState === 'ready' && checkData && (
            <div className="flex flex-col space-y-3">
              <div className="flex items-center justify-between text-sm">
                <span className="text-neutral-400">{t('settings.netbird.latestVersion')}</span>
                <div className="flex items-center space-x-2">
                  <span className="font-mono">{checkData.latest}</span>
                  {latestSize && <span className="text-xs text-neutral-500">({latestSize})</span>}
                  {checkData.updateAvailable ? (
                    <Tag color="blue" className="mr-0">
                      {t('settings.netbird.updateAvailable')}
                    </Tag>
                  ) : (
                    <Tag className="mr-0">{t('settings.netbird.upToDate')}</Tag>
                  )}
                </div>
              </div>

              {checkData.sha256 && (
                <div className="break-all font-mono text-[11px] text-neutral-500">
                  sha256 {checkData.sha256}
                </div>
              )}

              {checkData.updateAvailable ? (
                <Button
                  type="primary"
                  icon={<DownloadOutlined />}
                  loading={actionState === 'updating'}
                  disabled={busy}
                  onClick={() => runUpdate('updating', api.update)}
                >
                  {actionState === 'updating'
                    ? t('settings.netbird.updating')
                    : t('settings.netbird.updateToVersion', { version: checkData.latest })}
                </Button>
              ) : (
                <span className="text-xs text-neutral-500">{t('settings.netbird.upToDate')}</span>
              )}
            </div>
          )}

          {checkState === 'error' && checkErr && (
            <span className="text-xs text-red-400">{checkErr}</span>
          )}
        </div>

        <Divider className="my-0 opacity-50" />

        {/* Section 2: Manual binary / .tar.gz upload */}
        <div className="flex flex-col space-y-2 rounded-lg border border-neutral-800 p-4">
          <span className="font-medium">{t('settings.netbird.updateUploadTitle')}</span>
          <span className="text-xs text-neutral-400">{t('settings.netbird.updateUploadDesc')}</span>
          <Input
            value={sha256}
            maxLength={64}
            disabled={busy}
            placeholder={t('settings.netbird.checksumPlaceholder')}
            onChange={(e) => setSha256(e.target.value)}
          />
          <input ref={inputRef} type="file" className="hidden" onChange={handleFileChange} />
          <Button
            icon={<UploadOutlined />}
            loading={actionState === 'uploading'}
            disabled={busy}
            onClick={() => inputRef.current?.click()}
          >
            {actionState === 'uploading'
              ? t('settings.netbird.uploading')
              : t('settings.netbird.upload')}
          </Button>
        </div>

        {actionState === 'restarting' && (
          <div className="flex items-center space-x-2 rounded bg-blue-500/10 px-3 py-2 text-xs text-blue-400">
            <LoaderCircleIcon size={15} className="shrink-0 animate-spin" />
            <span>{t('settings.netbird.restartingAfterUpdate')}</span>
          </div>
        )}

        {restartingNote && (
          <div className="rounded bg-yellow-500/10 px-3 py-2 text-xs text-yellow-500">
            {t('settings.netbird.restartTimeout')}
          </div>
        )}

        {errMsg && <span className="text-center text-sm text-red-500">{errMsg}</span>}
      </div>
    </Modal>
  );
};
