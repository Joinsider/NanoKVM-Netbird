import { useEffect, useState } from 'react';
import { Divider } from 'antd';
import { LoaderCircleIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

import { Device } from './device.tsx';
import { Header } from './header.tsx';
import { Install } from './install.tsx';
import { Login } from './login.tsx';
import { OptionsModal } from './options.tsx';
import { Run } from './run.tsx';
import type { Status } from './types.ts';
import { UpdateModal } from './update.tsx';

type NetbirdProps = {
  setIsLocked: (isLocked: boolean) => void;
};

export const Netbird = ({ setIsLocked }: NetbirdProps) => {
  const { t } = useTranslation();

  const [isLoading, setIsLoading] = useState(false);
  const [status, setStatus] = useState<Status>();
  const [errMsg, setErrMsg] = useState('');
  const [isOptionsOpen, setIsOptionsOpen] = useState(false);
  const [isUpdateOpen, setIsUpdateOpen] = useState(false);

  useEffect(() => {
    getStatus();
  }, []);

  function getStatus() {
    if (isLoading) return;
    setIsLoading(true);
    setErrMsg('');

    api
      .getStatus()
      .then((rsp) => {
        if (rsp.code !== 0) {
          setErrMsg(rsp.msg);
          return;
        }

        setStatus(rsp.data);
      })
      .catch((err) => {
        setErrMsg(err?.message || 'Failed to get status');
      })
      .finally(() => {
        setIsLoading(false);
      });
  }

  return (
    <>
      <Header
        status={status}
        onSuccess={getStatus}
        onOpenOptions={() => setIsOptionsOpen(true)}
        onOpenUpdate={() => setIsUpdateOpen(true)}
      />
      <Divider className="opacity-50" />

      {isLoading ? (
        <div className="flex w-full items-center justify-center space-x-2 pt-5 text-neutral-500">
          <LoaderCircleIcon className="animate-spin" size={18} />
          <span>{t('settings.netbird.loading')}</span>
        </div>
      ) : (
        <>
          {status?.tailscaleRunning && status.state !== 'notInstall' && (
            <div className="mb-5 rounded bg-yellow-500/10 px-3 py-2 text-sm text-yellow-500">
              {t('settings.netbird.tailscaleRunning')}
            </div>
          )}

          {status?.state === 'notInstall' && (
            <Install
              downloadAvailable={status.downloadAvailable}
              setIsLocked={setIsLocked}
              onSuccess={getStatus}
            />
          )}

          {status?.state === 'notRunning' && <Run onSuccess={getStatus} />}

          {status?.state === 'notLogin' && <Login onSuccess={getStatus} />}

          {(status?.state === 'stopped' || status?.state === 'running') && (
            <Device
              status={status}
              onChange={getStatus}
              onOpenUpdate={() => setIsUpdateOpen(true)}
            />
          )}

          {errMsg && <div className="pt-5 text-red-500">{errMsg}</div>}
        </>
      )}

      {status && status.state !== 'notInstall' && (
        <>
          <OptionsModal
            open={isOptionsOpen}
            status={status}
            setIsLocked={setIsLocked}
            onClose={() => setIsOptionsOpen(false)}
            onSuccess={() => {
              setIsOptionsOpen(false);
              getStatus();
            }}
          />
          <UpdateModal
            open={isUpdateOpen}
            status={status}
            setIsLocked={setIsLocked}
            onClose={() => setIsUpdateOpen(false)}
            onSuccess={() => {
              setIsUpdateOpen(false);
              getStatus();
            }}
          />
        </>
      )}
    </>
  );
};
