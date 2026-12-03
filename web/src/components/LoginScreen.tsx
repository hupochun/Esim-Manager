import React, { useEffect, useState } from 'react';
import { Cpu, Eye, EyeOff, Globe, KeyRound, Moon, ShieldCheck, Sun } from 'lucide-react';
import {
  api,
  ApiError,
  hasKsuBridge,
  isLoopbackHost,
  isManagerWebviewOrigin,
} from '../api/client';
import { useI18n } from '../i18n/translations';
import type { HealthStatus } from '../types/domain';

interface LoginScreenProps {
  health: HealthStatus | null;
  ksuAutoAttempting: boolean;
  onAuthenticated: () => void;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({
  health,
  ksuAutoAttempting,
  onAuthenticated,
}) => {
  const { t, locale, setLocale, resolvedTheme, setTheme } = useI18n();
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [retryCountdown, setRetryCountdown] = useState<number>(0);

  const canKsuLogin = hasKsuBridge() && (isLoopbackHost() || isManagerWebviewOrigin());

  useEffect(() => {
    if (retryCountdown <= 0) return;
    const id = window.setInterval(() => {
      setRetryCountdown((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [retryCountdown]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password.trim() || submitting || retryCountdown > 0) return;
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await api.login(password);
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429 && err.retryAfterSec) {
          setRetryCountdown(err.retryAfterSec);
        }
        setErrorMsg(err.message);
      } else {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleManualKsu = async () => {
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const outcome = await api.tryKsuAutoLogin();
      if (outcome === 'authenticated') {
        onAuthenticated();
      } else if (outcome === 'failed') {
        setErrorMsg('KernelSU / APatch local nonce exchange failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-topbar">
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={() => setLocale(locale === 'zh-CN' ? 'en-US' : 'zh-CN')}
        >
          <Globe size={15} />
          <span>{locale === 'zh-CN' ? 'EN' : '中文'}</span>
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={() => setTheme(resolvedTheme === 'dark' ? 'light' : 'dark')}
        >
          {resolvedTheme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
        </button>
      </div>

      <div className="login-card">
        <div className="login-brand">
          <div className="brand-logo-lg">
            <Cpu size={28} />
          </div>
          <h1>{t('appTitle')}</h1>
          <p className="muted-text">{t('loginSubtitle')}</p>
          <div className="badge-row center">
            {health && (
              <span className="badge badge-neutral">
                {health.version || 'v1.0.0'}
              </span>
            )}
            {health?.mockMode && (
              <span className="badge badge-warn">{t('mockModeBadge')}</span>
            )}
            {hasKsuBridge() && (
              <span className="badge badge-info">{t('ksuModeBadge')}</span>
            )}
          </div>
        </div>

        {ksuAutoAttempting ? (
          <div className="banner banner-info">
            <ShieldCheck size={18} />
            <span>{t('loginKsuAutoTrying')}</span>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="form-stack">
            {retryCountdown > 0 && (
              <div className="banner banner-danger">
                <span>{t('loginRateLimited', { sec: retryCountdown })}</span>
              </div>
            )}
            {errorMsg && retryCountdown === 0 && (
              <div className="banner banner-danger">
                <span>{errorMsg}</span>
              </div>
            )}

            <label className="field-label" htmlFor="login-password">
              {t('loginPasswordLabel')}
            </label>
            <div className="input-with-action">
              <input
                id="login-password"
                type={showPw ? 'text' : 'password'}
                className="text-input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t('loginPasswordPlaceholder')}
                autoComplete="current-password"
                autoFocus
                disabled={submitting || retryCountdown > 0}
              />
              <button
                type="button"
                className="icon-btn"
                onClick={() => setShowPw((v) => !v)}
                aria-label="Toggle password visibility"
              >
                {showPw ? <EyeOff size={17} /> : <Eye size={17} />}
              </button>
            </div>

            <button
              type="submit"
              className="btn btn-primary btn-block"
              disabled={!password.trim() || submitting || retryCountdown > 0}
            >
              <KeyRound size={17} />
              <span>{submitting ? t('loginLoggingIn') : t('loginSubmit')}</span>
            </button>

            {canKsuLogin && (
              <button
                type="button"
                className="btn btn-secondary btn-block"
                onClick={handleManualKsu}
                disabled={submitting}
              >
                <ShieldCheck size={17} />
                <span>{t('loginKsuRetry')}</span>
              </button>
            )}
          </form>
        )}
      </div>
    </div>
  );
};
