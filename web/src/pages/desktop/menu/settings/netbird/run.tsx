import { useState } from 'react';
import { PauseCircleOutlined } from '@ant-design/icons';
import { Button, Card, Result } from 'antd';
import { useTranslation } from 'react-i18next';

import * as api from '@/api/extensions/netbird.ts';

type RunProps = {
  onSuccess: () => void;
};

export const Run = ({ onSuccess }: RunProps) => {
  const { t } = useTranslation();

  const [isLoading, setIsLoading] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  function run() {
    if (isLoading) return;
    setIsLoading(true);

    api
      .start()
      .then((rsp) => {
        if (rsp.code !== 0) {
          setErrMsg(rsp.msg);
          return;
        }

        onSuccess();
      })
      .catch((err) => {
        setErrMsg(err?.message || 'Failed to run netbird');
      })
      .finally(() => {
        setIsLoading(false);
      });
  }

  return (
    <Card>
      <Result
        icon={<PauseCircleOutlined />}
        subTitle={t('settings.netbird.notRunning')}
        extra={
          <Button key="run" type="primary" loading={isLoading} onClick={run}>
            {t('settings.netbird.run')}
          </Button>
        }
      />

      <div className="flex justify-center">
        {errMsg && <span className="text-red-500">{errMsg}</span>}
      </div>
    </Card>
  );
};
