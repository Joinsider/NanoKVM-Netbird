import { useRef, useState } from 'react';
import { DownloadOutlined, UploadOutlined } from '@ant-design/icons';
import { Button, Card, Input, Result } from 'antd';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

type InstallProps = {
  downloadAvailable: boolean;
  setIsLocked: (isLocked: boolean) => void;
  onSuccess: () => void;
};

type InstallState = '' | 'installing' | 'uploading';

export const Install = ({ downloadAvailable, setIsLocked, onSuccess }: InstallProps) => {
  const { t } = useTranslation();

  const inputRef = useRef<HTMLInputElement | null>(null);
  const [state, setState] = useState<InstallState>('');
  const [sha256, setSha256] = useState('');
  const [uploadedSum, setUploadedSum] = useState('');
  const [errMsg, setErrMsg] = useState('');

  function run(action: InstallState, request: () => ReturnType<typeof api.install>) {
    if (state !== '') return;
    setState(action);
    setErrMsg('');
    setIsLocked(true);

    request()
      .then((rsp) => {
        if (rsp.code !== 0) {
          setErrMsg(errorText(rsp.msg));
          return;
        }

        if (rsp.data?.sha256) setUploadedSum(rsp.data.sha256);
        onSuccess();
      })
      .catch((err) => {
        setErrMsg(err?.message || t('settings.netbird.failed'));
      })
      .finally(() => {
        setState('');
        setIsLocked(false);
      });
  }

  function errorText(msg: string) {
    if (msg?.includes('checksum mismatch')) return t('settings.netbird.checksumMismatch');
    if (msg?.includes('riscv64')) return t('settings.netbird.notRiscv64');
    if (msg?.includes('free space')) return t('settings.netbird.noSpace');
    return msg || t('settings.netbird.failed');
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

    run('uploading', () => api.upload(file, checksum));
  }

  const busy = state !== '';

  return (
    <Card>
      <Result
        icon={<DownloadOutlined />}
        subTitle={t('settings.netbird.notInstall')}
        extra={
          <div className="flex flex-col items-center space-y-4">
            {downloadAvailable && (
              <Button
                type="primary"
                loading={state === 'installing'}
                disabled={busy}
                onClick={() => run('installing', api.install)}
              >
                {state === 'installing'
                  ? t('settings.netbird.installing')
                  : t('settings.netbird.install')}
              </Button>
            )}

            <div className="flex w-full max-w-[420px] flex-col space-y-2 text-left">
              <span className="text-sm text-neutral-400">{t('settings.netbird.uploadDesc')}</span>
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
                type={downloadAvailable ? 'default' : 'primary'}
                loading={state === 'uploading'}
                disabled={busy}
                onClick={() => inputRef.current?.click()}
              >
                {state === 'uploading'
                  ? t('settings.netbird.uploading')
                  : t('settings.netbird.upload')}
              </Button>
            </div>

            {uploadedSum && (
              <span className="break-all font-mono text-xs text-neutral-500">
                sha256 {uploadedSum}
              </span>
            )}
            {errMsg && <span className="text-red-500">{errMsg}</span>}
          </div>
        }
      />
    </Card>
  );
};
