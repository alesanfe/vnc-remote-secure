import { useEffect, useState } from 'react';
import ConfirmDialog from './ConfirmDialog';
import { api, ApiError } from '../api';
import { useI18n } from '../i18n';

interface Props {
  open: boolean;
  /** What the operator is about to do — shown verbatim. */
  operation: string;
  /** Affected resource (session, operator, passkey…). */
  resource?: string;
  /** Catalog operation id — binds the grant to THIS action on THIS
      resource, consumed once by the use case. Omit for legacy
      recent-auth gates. */
  operationId?: string;
  onVerified: () => void;
  onCancel: () => void;
}

/**
 * Step-up authentication dialog: collects the operator password and
 * POSTs /api/v1/step-up — the server records a ~5 min recent-auth
 * mark that step-up-gated routes check. On success the caller retries
 * the originally blocked operation.
 */
export default function StepUpDialog({
  open,
  operation,
  resource,
  operationId,
  onVerified,
  onCancel,
}: Props) {
  const { t } = useI18n();
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  // The component stays mounted between opens — a cancelled attempt
  // must not leave a half-typed password waiting in the field.
  useEffect(() => {
    if (open) {
      setPassword('');
      setTotp('');
      setError('');
    }
  }, [open]);

  const submit = async () => {
    setBusy(true);
    setError('');
    try {
      await api.stepUp(
        password,
        operationId ? { operation: operationId,
                        resource: resource ?? '' } : undefined,
        totp);
      setPassword('');
      setTotp('');
      onVerified();
    } catch (e) {
      setError(
        e instanceof ApiError
          ? e.message
          : t('stepup.failed'),
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <ConfirmDialog
      open={open}
      title={t('stepup.title')}
      danger
      busy={busy}
      confirmLabel={t('stepup.verify')}
      onCancel={onCancel}
      onConfirm={() => void submit()}
    >
      <p>
        {t('stepup.reason')}
        <strong> {operation}</strong>
        {/* Some operations name the resource themselves ('rotación
            del secreto X') — repeating it as 'sobre X' reads as a
            duplication bug. */}
        {resource && !operation.includes(resource) ? (
          <>
            {' '}{t('stepup.onResource')} <code>{resource}</code>
          </>
        ) : null}
        .
      </p>
      <div className="row">
        <label htmlFor="stepup-pass">{t('stepup.password')}</label>
        <input
          id="stepup-pass"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && password) void submit();
          }}
        />
      </div>
      <div className="row">
        <label htmlFor="stepup-totp">{t('stepup.totp')}</label>
        <input
          id="stepup-totp"
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          placeholder="000000"
          value={totp}
          onChange={(e) => setTotp(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && password) void submit();
          }}
        />
      </div>
      {error && (
        <div className="error-box" role="alert">{error}</div>
      )}
      <p className="muted">
        {operationId ? t('stepup.boundNote') : t('stepup.genericNote')}
      </p>
    </ConfirmDialog>
  );
}
