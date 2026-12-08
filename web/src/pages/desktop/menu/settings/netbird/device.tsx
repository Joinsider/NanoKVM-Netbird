import { useEffect, useState } from 'react';
import { useAuth } from '@/contexts/auth.ts';
import { LogoutOutlined } from '@ant-design/icons';
import { Button, Divider, Popconfirm, Switch, Tag, Tooltip } from 'antd';
import { CircleHelpIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

import { isViaNetbird, type Status } from './types.ts';

type DeviceProps = {
  status: Status;
  onChange: () => void;
  onOpenUpdate: () => void;
};

export const Device = ({ status, onChange, onOpenUpdate }: DeviceProps) => {
  const { t } = useTranslation();
  const { hasPermission } = useAuth();

  const [isRunning, setIsRunning] = useState(false);
  const [isUpdating, setIsUpdating] = useState(false);
  const [isLogging, setIsLogging] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  const viaNetbird = isViaNetbird(status);
  const connectedPeers = status.peers.filter((peer) => peer.connected);
  const hasRelayed = connectedPeers.some((peer) => peer.connType === 'Relayed');

  useEffect(() => {
    setIsRunning(status.state === 'running');
  }, [status]);

  async function update() {
    if (isUpdating) return;
    setIsUpdating(true);
    setErrMsg('');

    try {
      const rsp = isRunning ? await api.down() : await api.up();
      if (rsp.code !== 0) {
        setErrMsg(rsp.msg);
        return;
      }

      setIsRunning(!isRunning);
      onChange();
    } catch (err: any) {
      setErrMsg(err?.message || 'Failed to update netbird');
    } finally {
      setIsUpdating(false);
    }
  }

  function logout() {
    if (isLogging) return;
    setIsLogging(true);

    api
      .logout()
      .then((rsp) => {
        if (rsp.code !== 0) {
          setErrMsg(rsp.msg);
          return;
        }

        onChange();
      })
      .catch((err) => {
        setErrMsg(err?.message || 'Failed to logout');
      })
      .finally(() => {
        setIsLogging(false);
      });
  }

  const lockout = viaNetbird ? (
    <p className="max-w-[260px] pt-1 text-red-500">{t('settings.netbird.lockoutWarning')}</p>
  ) : undefined;

  return (
    <div className="flex flex-col space-y-6 pt-5">
      <div className="flex justify-between">
        <span>{t('settings.netbird.enable')}</span>
        {isRunning ? (
          <Popconfirm
            title={t('settings.netbird.downConfirm')}
            description={lockout}
            okText={t('settings.netbird.okBtn')}
            cancelText={t('settings.netbird.cancelBtn')}
            placement="bottomRight"
            onConfirm={update}
          >
            <Switch checked={isRunning} loading={isUpdating} />
          </Popconfirm>
        ) : (
          <Switch checked={isRunning} loading={isUpdating} onClick={update} />
        )}
      </div>

      <div className="flex justify-between">
        <span>{t('settings.netbird.deviceName')}</span>
        <span className="break-all">{status.name}</span>
      </div>

      <div className="flex justify-between">
        <span>{t('settings.netbird.deviceIP')}</span>
        <span>{status.ip}</span>
      </div>

      <div className="flex justify-between space-x-4">
        <span className="shrink-0">{t('settings.netbird.management')}</span>
        <span className="flex items-center space-x-2 break-all">
          <span
            className={`inline-block h-2 w-2 shrink-0 rounded-full ${
              status.managementConnected ? 'bg-green-500' : 'bg-red-500'
            }`}
          />
          <span>{status.managementUrl}</span>
        </span>
      </div>

      <div className="flex justify-between">
        <span>{t('settings.netbird.mode')}</span>
        <span>
          {status.kernelInterface
            ? t('settings.netbird.modeKernel')
            : t('settings.netbird.modeUser')}
        </span>
      </div>

      {(status.version || hasPermission('update')) && (
        <div className="flex items-center justify-between">
          <span>{t('settings.netbird.version')}</span>
          <div className="flex items-center space-x-2">
            <span>{status.version || '-'}</span>
            {hasPermission('update') && (
              <Button type="link" size="small" className="h-auto p-0" onClick={onOpenUpdate}>
                {t('settings.netbird.updateBtn')}
              </Button>
            )}
          </div>
        </div>
      )}

      <Divider className="my-0" />

      <div className="flex flex-col space-y-3">
        <div className="flex items-center space-x-2">
          <span>
            {t('settings.netbird.peers')} ({connectedPeers.length}/{status.peers.length})
          </span>
          <Tooltip title={t('settings.netbird.peersTip')} className="cursor-pointer">
            <CircleHelpIcon size={15} className="text-neutral-500" />
          </Tooltip>
        </div>

        {status.peers.length === 0 && (
          <span className="text-sm text-neutral-500">{t('settings.netbird.noPeers')}</span>
        )}

        {status.peers.map((peer) => (
          <div key={peer.ip || peer.name} className="flex items-center justify-between text-sm">
            <div className="flex flex-col">
              <span className={peer.connected ? '' : 'text-neutral-500'}>
                {peer.name.split('.')[0] || peer.ip}
              </span>
              <span className="text-xs text-neutral-500">{peer.ip}</span>
            </div>
            {peer.connected ? (
              <Tag color={peer.connType === 'P2P' ? 'green' : 'orange'}>
                {peer.connType === 'P2P' ? 'P2P' : t('settings.netbird.relayed')}
              </Tag>
            ) : (
              <Tag>{t('settings.netbird.offline')}</Tag>
            )}
          </div>
        ))}

        {hasRelayed && (
          <span className="text-xs text-orange-400">{t('settings.netbird.relayedTip')}</span>
        )}
      </div>

      <Divider className="my-0" />

      <div className="flex justify-center pt-3">
        <Popconfirm
          placement="bottom"
          title={t('settings.netbird.logoutDesc')}
          description={lockout}
          okText={t('settings.netbird.okBtn')}
          cancelText={t('settings.netbird.cancelBtn')}
          onConfirm={logout}
        >
          <Button
            danger
            type="primary"
            size="large"
            shape="round"
            icon={<LogoutOutlined />}
            loading={isLogging}
          >
            {t('settings.netbird.logout')}
          </Button>
        </Popconfirm>
      </div>

      {errMsg && <span className="text-red-500">{errMsg}</span>}
    </div>
  );
};
