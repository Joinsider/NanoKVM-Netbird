import { useState } from 'react';
import { useAuth } from '@/contexts/auth.ts';
import { Popconfirm, Popover, Tooltip } from 'antd';
import {
  CircleStopIcon,
  EllipsisIcon,
  LoaderIcon,
  RotateCwIcon,
  SlidersHorizontalIcon
} from 'lucide-react';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

import { Memory } from '../tailscale/memory.tsx';
import { Swap } from '../tailscale/swap.tsx';
import { isViaNetbird, type Status } from './types.ts';
import { Uninstall } from './uninstall.tsx';

type HeaderProps = {
  status: Status | undefined;
  onSuccess: () => void;
  onOpenOptions: () => void;
  onOpenUpdate: () => void;
};

type Loading = '' | 'restarting' | 'stopping';

export const Header = ({ status, onSuccess, onOpenOptions, onOpenUpdate }: HeaderProps) => {
  const { t } = useTranslation();
  const { hasPermission } = useAuth();

  const [loading, setLoading] = useState<Loading>('');
  const [popoverOpen, setPopoverOpen] = useState(false);

  const state = status?.state;
  const viaNetbird = isViaNetbird(status);

  function restart() {
    if (loading !== '') return;
    setLoading('restarting');

    api.restart().finally(() => {
      setLoading('');
      onSuccess();
    });
  }

  function stop() {
    if (loading !== '') return;
    setLoading('stopping');

    api.stop().finally(() => {
      setLoading('');
      onSuccess();
    });
  }

  return (
    <div className="flex items-center justify-between">
      <span className="text-base">{t('settings.netbird.title')}</span>

      <div className="flex items-center space-x-2">
        {state && ['notLogin', 'stopped', 'running'].includes(state) && (
          <>
            {/* restart button */}
            <Popconfirm
              title={t('settings.netbird.restart')}
              description={viaNetbird ? t('settings.netbird.restartViaNetbird') : undefined}
              onConfirm={restart}
              okText={t('settings.netbird.okBtn')}
              cancelText={t('settings.netbird.cancelBtn')}
              placement="bottom"
              disabled={loading !== ''}
            >
              <div className="flex cursor-pointer rounded p-1 text-green-500 hover:bg-neutral-600 hover:text-green-500/80">
                {loading === 'restarting' ? (
                  <LoaderIcon className="animate-spin" size={18} />
                ) : (
                  <RotateCwIcon size={18} />
                )}
              </div>
            </Popconfirm>

            {/* stop button */}
            <Popconfirm
              title={t('settings.netbird.stop')}
              description={
                <div className="max-w-[260px]">
                  <p>{t('settings.netbird.stopDesc')}</p>
                  {viaNetbird && (
                    <p className="pt-1 text-red-500">{t('settings.netbird.lockoutWarning')}</p>
                  )}
                </div>
              }
              onConfirm={stop}
              okText={t('settings.netbird.okBtn')}
              cancelText={t('settings.netbird.cancelBtn')}
              placement="bottom"
              disabled={loading !== ''}
            >
              <div className="flex cursor-pointer rounded p-1 text-red-500 hover:bg-neutral-600 hover:text-red-500/80">
                {loading === 'stopping' ? (
                  <LoaderIcon className="animate-spin" size={18} />
                ) : (
                  <CircleStopIcon size={18} />
                )}
              </div>
            </Popconfirm>
          </>
        )}

        {/* options button & more menu */}
        {state && state !== 'notInstall' && (
          <>
            <Tooltip title={t('settings.netbird.optionsMenu')}>
              <div
                className="flex cursor-pointer rounded p-1 text-neutral-300 hover:bg-neutral-700/50 hover:text-white"
                onClick={onOpenOptions}
              >
                <SlidersHorizontalIcon size={18} />
              </div>
            </Tooltip>

            <Popover
              open={popoverOpen}
              onOpenChange={setPopoverOpen}
              content={
                <div className="flex min-w-[250px] flex-col">
                  {/* Memory and swap are device settings, which netbird alone does not reach. */}
                  {hasPermission('device') && (
                    <>
                      <Memory />
                      <Swap />
                    </>
                  )}
                  <div
                    className="flex h-[30px] cursor-pointer items-center space-x-1 rounded px-2 py-1 text-neutral-300 hover:bg-neutral-700/70"
                    onClick={() => {
                      setPopoverOpen(false);
                      onOpenOptions();
                    }}
                  >
                    <span>{t('settings.netbird.optionsMenu')}</span>
                  </div>
                  {hasPermission('update') && (
                    <div
                      className="flex h-[30px] cursor-pointer items-center space-x-1 rounded px-2 py-1 text-neutral-300 hover:bg-neutral-700/70"
                      onClick={() => {
                        setPopoverOpen(false);
                        onOpenUpdate();
                      }}
                    >
                      <span>{t('settings.netbird.update')}</span>
                    </div>
                  )}
                  <Uninstall viaNetbird={viaNetbird} onSuccess={onSuccess} />
                </div>
              }
              placement="bottom"
              trigger="click"
            >
              <div className="flex cursor-pointer rounded p-1 text-white hover:bg-neutral-700/50">
                <EllipsisIcon size={18} />
              </div>
            </Popover>
          </>
        )}
      </div>
    </div>
  );
};
