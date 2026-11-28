import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api, errText, type RecordingMeta } from '../api';
import { useI18n } from '../i18n';
import { RelativeTime, StatusBadge } from '../components/bits';
import ChatPanel from '../components/ChatPanel';
import {
  Camera,
  CircleStop,
  Disc,
  Expand,
  Film,
  FolderOpen,
  Maximize2,
  MessageSquare,
  PictureInPicture2,
} from 'lucide-react';
import { desktopUrl } from './GuestPage';

/** Embedded noVNC frame — cookie auth ignores the port, so the
    ephemeral/operator cookie reaches both the same-origin /vnc/ path
    and the direct novnc port. An overlay covers the black framebuffer
    until the frame reports a load, so a slow/failed connect does not
    look like a broken render.

    When the service cookie is missing the frame lands a bare JSON
    401 — the session-rescue cookie can arrive seconds later, so an
    unauthorized document is retried a few times before surfacing an
    actionable error instead of raw JSON. */
function DesktopFrame({ url, frameRef, loadingLabel, retryLabel,
                        authFailedLabel, onUnauthorized }: {
  url: string;
  frameRef: React.RefObject<HTMLIFrameElement | null>;
  loadingLabel: string;
  retryLabel: string;
  authFailedLabel: string;
  /** Called once when the frame lands an unauthorized document — the
      parent fires an API query so the response can mint a fresh
      service cookie before the next frame retry. */
  onUnauthorized?: () => void;
}) {
  const [loaded, setLoaded] = useState(false);
  const [authFail, setAuthFail] = useState(false);
  const retries = useRef(0);
  const { t } = useI18n();

  // null = can't inspect (cross-origin) → assume fine; '' = the
  // document committed but its text isn't laid out yet — an error
  // JSON can hit this window, so an empty body is "undecided",
  // not "loaded".
  const frameText = (): string | null => {
    try {
      const doc = frameRef.current?.contentDocument;
      if (!doc) return null;
      return doc.body?.innerText ||
        doc.documentElement?.textContent || '';
    } catch {
      return null;
    }
  };

  const reloadFrame = () => {
    try {
      frameRef.current?.contentWindow?.location.reload();
    } catch { /* ignore */ }
  };

  const emptyChecks = useRef(0);
  const onFrameLoad = () => {
    const text = frameText();
    if (text === null) {
      retries.current = 0;
      setAuthFail(false);
      setLoaded(true); // cross-origin embed — nothing to inspect
      return;
    }
    if (!text) {
      // The document loaded but shows no text yet — recheck a couple
      // of times before lifting the overlay, otherwise an error JSON
      // briefly visible at commit time would stay on screen.
      if (emptyChecks.current < 3) {
        emptyChecks.current += 1;
        window.setTimeout(onFrameLoad, 300);
        return;
      }
    }
    emptyChecks.current = 0;
    if (text.includes('"unauthorized"')) {
      if (retries.current === 0) onUnauthorized?.();
      if (retries.current < 4) {
        retries.current += 1;
        window.setTimeout(reloadFrame, 1500);
      } else {
        setAuthFail(true);
      }
      return; // keep `loaded` false — the overlay covers the JSON
    }
    retries.current = 0;
    setAuthFail(false);
    setLoaded(true);
  };

  const manualRetry = () => {
    retries.current = 0;
    emptyChecks.current = 0;
    setAuthFail(false);
    setLoaded(false);
    reloadFrame();
  };

  if (authFail) {
    return (
      <div className="error-box" role="alert" style={{ flex: 1 }}>
        <strong>{authFailedLabel}</strong>
        <p style={{ marginBottom: 0 }}>
          <button type="button" className="ghost" onClick={manualRetry}>
            {retryLabel}
          </button>
        </p>
      </div>
    );
  }

  return (
    <div style={{ position: 'relative', flex: 1, minHeight: 420 }}>
      <iframe
        ref={frameRef}
        src={url}
        title={t('remote.frameTitle')}
        allow="fullscreen"
        allowFullScreen
        onLoad={onFrameLoad}
        style={{
          border: 0, minHeight: 420,
          borderRadius: 8, background: '#000', width: '100%',
          height: '100%', position: 'absolute',
        }}
      />
      {!loaded && (
        <div className="desktop-loading" role="status">
          {loadingLabel}
        </div>
      )}
    </div>
  );
}

/** Unified remote console — MeshCentral-style device view: the noVNC
    desktop embedded with product chrome around it instead of a raw
    vnc.html link.

    Admin mode (`/remote`): screenshot (server-side PNG), session
    recording start/stop, jump links to files/terminal/recordings.
    Guest mode (`/desktop`): the share-link recipient's desktop with
    the session chat alongside — view-only/expiry context stays
    visible while the desktop fills the page. */
export default function RemoteConsole({ guest = false }: {
  guest?: boolean;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const frameRef = useRef<HTMLIFrameElement>(null);
  const [error, setError] = useState('');
  const [chatOpen, setChatOpen] = useState(false);
  // Immersive mode: chrome collapses to a floating restore button so
  // the desktop owns the viewport (MeshCentral's "fullscreen" feel).
  const [immersive, setImmersive] = useState(false);

  const portal = useQuery({
    queryKey: ['portal'],
    queryFn: () => api.portal(),
    retry: false,
  });
  const ctx = useQuery({
    queryKey: ['session-context'],
    queryFn: () => api.sessionContext(),
    retry: false,
    enabled: guest,
  });
  const recordings = useQuery({
    queryKey: ['recordings'],
    queryFn: () => api.recordings(),
    enabled: !guest,
    refetchInterval: (q) =>
      q.state.data?.recordings.some((r) => r.running) ? 2500 : 15000,
  });

  const url = desktopUrl(portal.data);
  const running: RecordingMeta | undefined =
    recordings.data?.recordings.find((r) => r.running);

  const startRec = useMutation({
    mutationFn: () => api.recordingStart(),
    onError: (e) => setError(errText(e, t, 'rec.startError')),
    onSuccess: () => {
      setError('');
      qc.invalidateQueries({ queryKey: ['recordings'] });
    },
  });
  const stopRec = useMutation({
    mutationFn: (id: string) => api.recordingStop(id),
    onError: (e) => setError(errText(e, t, 'rec.stopError')),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['recordings'] }),
  });
  const screenshot = useMutation({
    mutationFn: () => api.desktopScreenshot(),
    onError: (e) => setError(errText(e, t, 'rec.shotError')),
    onSuccess: (blob) => {
      setError('');
      const a = document.createElement('a');
      const url = URL.createObjectURL(blob);
      a.href = url;
      a.download = 'screenshot.png';
      a.click();
      // Revoking synchronously races the download handoff — Chrome
      // reports "El sitio no estaba disponible". Give the browser a
      // window to claim the blob before releasing it.
      window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
    },
  });

  const fullscreen = () => {
    const el = frameRef.current;
    if (!el) return;
    if (document.fullscreenElement) document.exitFullscreen();
    else el.requestFullscreen?.();
  };

  const gctx = ctx.data;
  const guestFlags: string[] = [];
  if (guest && gctx?.ephemeral) {
    if (gctx.view_only) guestFlags.push(t('share.flag.viewOnly'));
    if (gctx.single_use) guestFlags.push(t('share.flag.singleUse'));
  }

  return (
    <main className={`portal remote-console${immersive
      ? ' console-immersive' : ''}`}
          style={{ maxWidth: '100%' }}>
      <div className="toolbar console-toolbar"
           style={{ alignItems: 'center' }}>
        <strong>{guest ? t('guest.console')
          : t('remote.title')}</strong>
        {guest && gctx?.expires_at ? (
          <span className="muted">
            {t('guest.expires')}{' '}
            <RelativeTime epoch={gctx.expires_at} />
          </span>
        ) : null}
        {guestFlags.map((f) => (
          <span key={f} className="badge warn">{f}</span>
        ))}
        {running && (
          <StatusBadge status="warn" label={t('rec.live')} />
        )}
        <span className="spacer" />
        {/* Action groups: View | Capture | Communicate | More — flat
            same-weight buttons would bury the important actions. */}
        {!guest && (
          <>
            <span className="toolbar-group"
                  aria-label={t('remote.group.capture')}>
              <button type="button" className="ghost"
                      onClick={() => screenshot.mutate()}
                      disabled={screenshot.isPending}>
                <Camera size={14} aria-hidden="true" />
                {t('rec.screenshot')}
              </button>
              {running ? (
                <button type="button" className="ghost"
                        onClick={() => stopRec.mutate(running.id)}
                        disabled={stopRec.isPending}>
                  <CircleStop size={14} aria-hidden="true" />
                  {t('rec.stop')}
                </button>
              ) : (
                <button type="button" className="ghost"
                        onClick={() => startRec.mutate()}
                        disabled={startRec.isPending}>
                  <Disc size={14} aria-hidden="true" />
                  {t('rec.record')}
                </button>
              )}
              <Link to="/security/recordings" className="btn ghost"
                    role="button">
                <Film size={14} aria-hidden="true" />
                {t('nav.recordings')}
              </Link>
            </span>
            <span className="toolbar-sep" aria-hidden="true" />
            <Link to="/files" className="btn ghost" role="button">
              <FolderOpen size={14} aria-hidden="true" />
              {t('nav.files')}
            </Link>
          </>
        )}
        {guest && (
          <button type="button" className="ghost"
                  aria-pressed={chatOpen}
                  onClick={() => setChatOpen((o) => !o)}>
            <MessageSquare size={14} aria-hidden="true" />
            {t('remote.chat')}
          </button>
        )}
        <span className="toolbar-sep" aria-hidden="true" />
        <span className="toolbar-group"
              aria-label={t('remote.group.view')}>
          <button type="button" className="ghost" onClick={fullscreen}
                  aria-label={t('remote.fullscreen')}>
            <Maximize2 size={14} aria-hidden="true" />
            {t('remote.fullscreen')}
          </button>
          <button type="button" className="ghost"
                  onClick={() => setImmersive(true)}
                  aria-label={t('remote.immersive')}>
            <Expand size={14} aria-hidden="true" />
            {t('remote.immersive')}
          </button>
          <a className="btn ghost" href={url} target="_blank"
             rel="noreferrer">
            <PictureInPicture2 size={14} aria-hidden="true" />
            {t('remote.popout')}
          </a>
        </span>
      </div>
      {error && <div className="error-box" role="alert">{error}</div>}
      {immersive && (
        <button type="button" className="immersive-exit"
                onClick={() => setImmersive(false)}
                aria-label={t('remote.immersiveExit')}>
          {t('remote.immersiveExit')}
        </button>
      )}

      <div className="console-view">
        {portal.data && portal.data.vnc_direct?.running === false ? (
          /* framebuffer negro sin servicio = parece render roto —
             el portal conoce el estado del proceso; dilo */
          <div className="error-box" role="status"
               style={{ flex: 1 }}>
            <strong>{t('remote.offline')}</strong>
            <p className="muted" style={{ marginBottom: 0 }}>
              {t('remote.offlineHint')}
            </p>
          </div>
        ) : (
          <DesktopFrame url={url} frameRef={frameRef}
                        loadingLabel={t('common.loading')}
                        retryLabel={t('remote.retry')}
                        authFailedLabel={t('remote.authFailed')}
                        onUnauthorized={
                          guest
                            ? () => qc.invalidateQueries({
                                queryKey: ['session-context'],
                              })
                            : () => qc.invalidateQueries()
                        } />
        )}
        {guest && chatOpen && (
          <aside style={{ width: 320, flexShrink: 0 }}
                 aria-label={t('remote.chat')}>
            <ChatPanel />
          </aside>
        )}
      </div>
    </main>
  );
}
