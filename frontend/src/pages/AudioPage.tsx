import { useEffect, useRef, useState } from 'react';
import { Volume2 } from 'lucide-react';
import { api, type PortalData } from '../api';
import { useI18n } from '../i18n';

type ConnState = 'disconnected' | 'connecting' | 'connected' | 'error';

/**
 * Audio receiver — WebSocket client ported from the legacy
 * audio_receiver.html template. The WS endpoint comes from the
 * portal read-model (proxied /audio/ path behind nginx, direct
 * host:port otherwise, wss when the page is TLS).
 */
export default function AudioPage() {
  const { t } = useI18n();
  const [state, setState] = useState<ConnState>('disconnected');
  const [info, setInfo] = useState(() => t('audio.info.initial'));
  const [volume, setVolume] = useState(80);
  const [wsUrl, setWsUrl] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const msRef = useRef<MediaSource | null>(null);
  const sbRef = useRef<SourceBuffer | null>(null);
  const queueRef = useRef<ArrayBuffer[]>([]);
  const objUrlRef = useRef<string | null>(null);
  const chaseRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // The WS delivers arbitrary-size slices of a continuous MP3 stream —
  // decodeAudioData cannot parse partial frames (it needs a complete
  // file), so every chunk used to be dropped in silence. MSE takes the
  // raw stream as-is: the browser pipeline handles MP3 frame alignment
  // and gapless playback.
  const flushQueue = () => {
    const sb = sbRef.current;
    if (!sb || sb.updating) return;
    const chunk = queueRef.current.shift();
    if (!chunk) return;
    try {
      sb.appendBuffer(chunk);
    } catch {
      // QuotaExceeded or transient state — drop the chunk rather than
      // wedge the pipeline; live audio tolerates a gap better than a
      // stall.
    }
  };

  // Live streams never end — without pruning, the SourceBuffer grows
  // until the browser kills the tab. Keep at most ~30s behind the
  // playhead; sequence mode timestamps append monotonically.
  const pruneBuffer = () => {
    const sb = sbRef.current;
    const audio = audioRef.current;
    if (!sb || sb.updating || !audio) return;
    try {
      if (sb.buffered.length > 0) {
        const behind = audio.currentTime - sb.buffered.start(0);
        if (behind > 30) {
          sb.remove(sb.buffered.start(0), audio.currentTime - 10);
        }
      }
    } catch {
      /* pruning is best-effort */
    }
  };

  // Latency control for a live stream: the capture clock (ffmpeg on
  // the host) and the browser audio clock drift apart, and network
  // jitter arrives in bursts — the buffer AHEAD of the playhead only
  // ever grows, and the user hears the desktop seconds late. Chase
  // the live edge: nudge playbackRate for moderate drift (inaudible
  // catch-up), hard-seek when too far behind for a gentle correction.
  // The pause toggle freezes the playhead by design — chasing only
  // applies while actually playing.
  const chaseLiveEdge = () => {
    const sb = sbRef.current;
    const audio = audioRef.current;
    if (!sb || sb.updating || !audio || audio.paused) return;
    try {
      if (sb.buffered.length === 0) return;
      const edge = sb.buffered.end(sb.buffered.length - 1);
      const ahead = edge - audio.currentTime;
      if (ahead > 2.5) {
        audio.currentTime = Math.max(0, edge - 0.3);
        if (audio.playbackRate !== 1) audio.playbackRate = 1;
      } else if (ahead > 0.6) {
        if (audio.playbackRate === 1) audio.playbackRate = 1.08;
      } else if (audio.playbackRate !== 1) {
        audio.playbackRate = 1;
      }
    } catch {
      /* best-effort — a transient state must never wedge playback */
    }
  };

  const teardownMedia = () => {
    queueRef.current = [];
    sbRef.current = null;
    if (chaseRef.current) {
      clearInterval(chaseRef.current);
      chaseRef.current = null;
    }
    if (msRef.current) {
      try {
        if (msRef.current.readyState === 'open') msRef.current.endOfStream();
      } catch {
        /* already closed */
      }
      msRef.current = null;
    }
    if (audioRef.current) {
      audioRef.current.pause();
      audioRef.current.removeAttribute('src');
      audioRef.current.load();
    }
    if (objUrlRef.current) {
      URL.revokeObjectURL(objUrlRef.current);
      objUrlRef.current = null;
    }
  };

  useEffect(() => {
    api
      .get<PortalData>('portal')
      .then((p) => {
        setWsUrl(p.audio_ws ?? null);
        // Link lacks the audio permission: say why Conectar stays
        // disabled instead of leaving the "press Connect" hint up.
        if (!p.audio_ws) setInfo(t('audio.noService'));
      })
      .catch(() => setInfo(t('audio.unauthorized')));
    return () => {
      wsRef.current?.close();
      wsRef.current = null;
      teardownMedia();
    };
  }, []);

  useEffect(() => {
    if (audioRef.current) audioRef.current.volume = volume / 100;
  }, [volume]);

  const connect = async () => {
    if (!wsUrl) return;
    setState('connecting');
    setInfo(t('audio.connectingTo', { url: wsUrl }));
    try {
      if (!MediaSource.isTypeSupported('audio/mpeg')) {
        setState('error');
        setInfo(t('audio.error.conn'));
        return;
      }
      teardownMedia();
      const ms = new MediaSource();
      msRef.current = ms;
      const audio = new Audio();
      audioRef.current = audio;
      audio.volume = volume / 100;
      const objUrl = URL.createObjectURL(ms);
      objUrlRef.current = objUrl;
      audio.src = objUrl;
      ms.addEventListener('sourceopen', () => {
        if (msRef.current !== ms) return;
        try {
          const sb = ms.addSourceBuffer('audio/mpeg');
          sb.mode = 'sequence';
          sbRef.current = sb;
          sb.addEventListener('updateend', () => {
            pruneBuffer();
            flushQueue();
            chaseLiveEdge();
          });
          flushQueue();
          // Drift correction must also run when no appends happen
          // (silent desktop = no incoming chunks = no updateend).
          if (chaseRef.current) clearInterval(chaseRef.current);
          chaseRef.current = setInterval(chaseLiveEdge, 500);
          void audio.play().catch(() => {
            // Autoplay policy — Connect is a user gesture so this
            // should not fire, but never wedge the pipeline on it.
          });
        } catch {
          setState('error');
        }
      });

      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      ws.onopen = () => {
        setState('connected');
        setInfo(t('audio.receiving'));
      };
      ws.onmessage = (event) => {
        if (typeof event.data === 'string') {
          try {
            const msg = JSON.parse(event.data);
            if (msg.type === 'status') {
              setInfo(
                t('audio.status', {
                  clients: msg.clients,
                  device: msg.device,
                  bitrate: msg.bitrate,
                }),
              );
            }
          } catch {
            /* control message parse — best effort */
          }
          return;
        }
        queueRef.current.push(event.data as ArrayBuffer);
        flushQueue();
      };
      ws.onerror = () => {
        setState('error');
        setInfo(t('audio.error.conn'));
      };
      ws.onclose = () => {
        setState('disconnected');
        setInfo(t('audio.closed'));
        wsRef.current = null;
        teardownMedia();
      };
    } catch (e) {
      setState('error');
      setInfo(t('audio.error', {
        msg: e instanceof Error ? e.message : String(e),
      }));
    }
  };

  const disconnect = () => {
    wsRef.current?.close();
    wsRef.current = null;
    teardownMedia();
    setState('disconnected');
  };

  const label =
    state === 'connected'
      ? t('audio.state.streaming')
      : state === 'connecting'
        ? t('audio.state.connecting')
        : state === 'error'
          ? t('audio.state.error')
          : t('audio.state.disconnected');

  return (
    <main className="share-wrap">
      <div className="card share-card">
        <h1><Volume2 size={20} aria-hidden="true" /> {t('audio.title')}</h1>
        <div
          className={`status status-${state}`}
          role="status"
          aria-live="polite"
        >
          {label}
        </div>
        <div className="row" style={{ justifyContent: 'center' }}>
          <button
            type="button"
            disabled={
              !wsUrl || state === 'connecting' || state === 'connected'
            }
            title={!wsUrl ? t('audio.noService') : undefined}
            onClick={() => void connect()}
          >
            {t('audio.connect')}
          </button>
          <button
            type="button"
            className="ghost"
            disabled={state !== 'connected'}
            onClick={disconnect}
          >
            {t('audio.disconnect')}
          </button>
        </div>
        <div className="row">
          <label htmlFor="audio-vol">{t('audio.volume')}</label>
          <input
            id="audio-vol"
            type="range"
            min={0}
            max={100}
            value={volume}
            onChange={(e) => setVolume(Number(e.target.value))}
          />
          <span>{volume}%</span>
        </div>
        <div className="info-box">
          <h3>{t('audio.bt.title')}</h3>
          <p>
            {t('audio.bt.desc')}
          </p>
        </div>
        <p className="muted">{info}</p>
      </div>
    </main>
  );
}
