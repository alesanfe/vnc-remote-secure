import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api, type Posture } from '../api';
import { useI18n } from '../i18n';

/** First-access checklist (UX-001): a new operator landing on the
    console sees at a glance whether the install is ready and what the
    recommended first actions are. Every item derives from real
    backend state — nothing shows "done" on a cached guess. */
export default function SetupChecklist() {
  const { t } = useI18n();

  const health = useQuery({
    queryKey: ['health'],
    queryFn: () => api.health(),
    refetchInterval: 30_000,
    retry: false,
  });
  const posture = useQuery({
    queryKey: ['posture'],
    queryFn: () => api.get<Posture>('security/posture'),
    refetchInterval: 60_000,
    retry: false,
  });
  const portal = useQuery({
    queryKey: ['portal'],
    queryFn: () => api.portal(),
    retry: false,
  });

  const hs = health.data?.services;
  const servicesOk = !!hs && hs.status === 'healthy'
    && hs.services_up === hs.services_total;
  const postureOk = !!posture.data
    && posture.data.blocking_findings.length === 0;
  const https = !!portal.data
    && (portal.data.protocol === 'https' || portal.data.use_ssl === true);
  const firstSession = (portal.data?.sessions?.length ?? 0) > 0;
  const desktopUp = !!portal.data
    && (portal.data.vnc_direct?.running === true
        || portal.data.services.some(
          (s) => /vnc|novnc/i.test(s.name) && s.running));

  type Step = { ok: boolean | null; label: string; hint?: string; to?: string };
  const steps: Step[] = [
    {
      ok: health.data ? servicesOk : null,
      label: t('setup.services'),
      hint: servicesOk ? t('setup.services.ok', {
        up: hs?.services_up ?? 0, total: hs?.services_total ?? 0 })
        : t('setup.services.pending'),
      to: '/operations/doctor',
    },
    {
      ok: posture.data ? postureOk : null,
      label: t('setup.posture'),
      hint: postureOk ? t('setup.posture.ok', { score: posture.data?.score ?? 0 })
        : t('setup.posture.pending'),
      to: '/security',
    },
    {
      ok: portal.data ? https : null,
      label: t('setup.https'),
      hint: https ? t('setup.https.ok') : t('setup.https.pending'),
      to: '/config',
    },
    {
      ok: desktopUp ? desktopUp : null,
      label: t('setup.desktop'),
      hint: desktopUp ? t('setup.desktop.ok') : t('setup.desktop.pending'),
      to: '/remote',
    },
    {
      ok: firstSession,
      label: t('setup.invite'),
      hint: firstSession ? t('setup.invite.ok') : t('setup.invite.pending'),
      to: '/access',
    },
  ];

  return (
    <div className="card" data-testid="setup-checklist">
      <h3 style={{ marginTop: 0 }}>{t('setup.title')}</h3>
      <p className="muted" style={{ marginTop: 0 }}>{t('setup.subtitle')}</p>
      <ul className="wizard-steps" style={{ flexDirection: 'column', gap: '.5rem' }}>
        {steps.map((s, i) => (
          <li key={i} className={s.ok ? 'done' : ''}>
            <span className={`badge ${s.ok === null ? 'dim' : s.ok ? 'ok' : 'warn'}`}>
              {s.ok === null ? '…' : s.ok ? '✓' : '!'}
            </span>
            <span>
              <strong>{s.label}</strong>
              {s.hint && <span className="muted"> — {s.hint}</span>}
              {s.to && !s.ok && (
                <> · <Link to={s.to}>{t('setup.open')}</Link></>
              )}
            </span>
          </li>
        ))}
      </ul>
      <p className="muted" style={{ marginBottom: 0, fontSize: '.85rem' }}>
        {t('setup.dismiss')}
      </p>
    </div>
  );
}
