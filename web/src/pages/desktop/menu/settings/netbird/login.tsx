import { useState } from 'react';
import { KeyOutlined, UserSwitchOutlined } from '@ant-design/icons';
import { Button, Card, Input } from 'antd';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

type LoginProps = {
  onSuccess: () => void;
};

const HOSTNAME_PATTERN = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;

export const Login = ({ onSuccess }: LoginProps) => {
  const { t } = useTranslation();

  const [managementUrl, setManagementUrl] = useState('');
  const [setupKey, setSetupKey] = useState('');
  const [hostname, setHostname] = useState('');
  const [loading, setLoading] = useState<'' | 'key' | 'sso'>('');
  const [loginUrl, setLoginUrl] = useState('');
  const [errMsg, setErrMsg] = useState('');

  function validate() {
    const url = managementUrl.trim();
    if (url) {
      try {
        const parsed = new URL(url);
        if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error();
      } catch {
        setErrMsg(t('settings.netbird.invalidUrl'));
        return false;
      }
    }
    if (hostname.trim() && !HOSTNAME_PATTERN.test(hostname.trim())) {
      setErrMsg(t('settings.netbird.invalidHostname'));
      return false;
    }
    return true;
  }

  function login(withKey: boolean) {
    if (loading !== '') return;
    setErrMsg('');
    if (withKey && !setupKey.trim()) {
      setErrMsg(t('settings.netbird.setupKeyRequired'));
      return;
    }
    if (!validate()) return;

    setLoading(withKey ? 'key' : 'sso');

    api
      .login({
        managementUrl: managementUrl.trim(),
        hostname: hostname.trim(),
        setupKey: withKey ? setupKey.trim() : ''
      })
      .then((rsp) => {
        if (rsp.code !== 0) {
          setErrMsg(rsp.msg || t('settings.netbird.loginFailed'));
          return;
        }

        setSetupKey('');
        const url = rsp.data?.url;
        if (!url) {
          onSuccess();
          return;
        }

        setLoginUrl(url);
        window.open(url, '_blank');
        setTimeout(() => setLoginUrl(''), 10 * 60 * 1000);
      })
      .catch((err) => {
        setErrMsg(err?.message || t('settings.netbird.loginFailed'));
      })
      .finally(() => {
        setLoading('');
      });
  }

  if (loginUrl) {
    return (
      <div className="flex w-full flex-col items-center justify-center space-y-5 pt-5">
        <Button type="link" href={loginUrl} target="_blank" className="whitespace-normal break-all">
          {loginUrl}
        </Button>

        <span className="text-xs text-neutral-600">{t('settings.netbird.urlPeriod')}</span>

        <Button type="primary" size="large" shape="round" onClick={onSuccess}>
          {t('settings.netbird.loginSuccess')}
        </Button>
      </div>
    );
  }

  return (
    <div className="flex flex-col space-y-5">
      <Card>{t('settings.netbird.notLogin')}</Card>

      <div className="flex flex-col space-y-1">
        <span>{t('settings.netbird.managementUrl')}</span>
        <Input
          value={managementUrl}
          placeholder="https://api.netbird.io:443"
          disabled={loading !== ''}
          onChange={(e) => setManagementUrl(e.target.value)}
        />
        <span className="text-xs text-neutral-500">{t('settings.netbird.managementUrlTip')}</span>
      </div>

      <div className="flex flex-col space-y-1">
        <span>{t('settings.netbird.setupKey')}</span>
        <Input.Password
          value={setupKey}
          autoComplete="off"
          disabled={loading !== ''}
          onChange={(e) => setSetupKey(e.target.value)}
        />
        <span className="text-xs text-neutral-500">{t('settings.netbird.setupKeyTip')}</span>
      </div>

      <div className="flex flex-col space-y-1">
        <span>{t('settings.netbird.hostname')}</span>
        <Input
          value={hostname}
          placeholder="nanokvm"
          maxLength={63}
          disabled={loading !== ''}
          onChange={(e) => setHostname(e.target.value)}
        />
      </div>

      <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
        <Button
          type="primary"
          shape="round"
          icon={<KeyOutlined />}
          loading={loading === 'key'}
          disabled={loading === 'sso'}
          onClick={() => login(true)}
        >
          {t('settings.netbird.loginWithKey')}
        </Button>
        <Button
          shape="round"
          icon={<UserSwitchOutlined />}
          loading={loading === 'sso'}
          disabled={loading === 'key'}
          onClick={() => login(false)}
        >
          {t('settings.netbird.loginWithSso')}
        </Button>
      </div>

      {errMsg && <span className="text-center text-red-500">{errMsg}</span>}
    </div>
  );
};
