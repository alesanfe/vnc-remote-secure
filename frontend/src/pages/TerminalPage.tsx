import { useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { SearchAddon } from '@xterm/addon-search';
import { ClipboardAddon } from '@xterm/addon-clipboard';
import { SerializeAddon } from '@xterm/addon-serialize';
import {
  ChevronDown,
  ChevronUp,
  Download,
  RefreshCw,
  Search,
  SquareTerminal,
  X,
} from 'lucide-react';
import '@xterm/xterm/css/xterm.css';
import { api, type PortalData } from '../api';
import { useI18n } from '../i18n';
import StepUpDialog from '../components/StepUpDialog';

type ConnState = 'connecting' | 'connected' | 'disconnected' | 'error';

/**
 * Web terminal — xterm.js client ported from the legacy
 * static/terminal.html page. The WS endpoint comes from the portal
 * read-model (proxied /terminal/ws behind nginx, host:port/ws
 * otherwise). Same line-editing protocol: command/interrupt/
 * complete JSON messages, history buffer, busy gating.
 */
export default function TerminalPage() {
  const { t } = useI18n();
  const termRef = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<ConnState>('connecting');
  const [wsUrl, setWsUrl] = useState<string | null>(null);
  const [authError, setAuthError] = useState(false);
  // Bumping this re-runs the connection effect — the only way back
  // after a 1008 policy close, where automatic retry is refused.
  const [retryNonce, setRetryNonce] = useState(0);
  // Operator sessions need a recent step-up to open a shell — a
  // 1008 close whose reason names step-up opens the dialog instead
  // of a dead "unauthorized" state.
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const isOperatorRef = useRef(false);
  const wsRef = useRef<WebSocket | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);
  const serializeRef = useRef<SerializeAddon | null>(null);
  const [findOpen, setFindOpen] = useState(false);
  const [findText, setFindText] = useState('');
  const findInputRef = useRef<HTMLInputElement>(null);
  const termObj = useRef<{
    term: Terminal;
    busy: boolean;
    input: string;
    history: string[];
    historyIndex: number;
    prompt: string;
  } | null>(null);

  useEffect(() => {
    api
      .get<PortalData>('portal')
      .then((p) => {
        isOperatorRef.current = !!p.is_operator;
        setWsUrl(p.terminal_ws ?? null);
      })
      .catch(() => setAuthError(true));
  }, []);

  useEffect(() => {
    if (!termRef.current || !wsUrl) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily:
        '"Cascadia Code", "JetBrains Mono", "Fira Code", Consolas, "Courier New", monospace',
      theme: {
        background: '#1e1e1e',
        foreground: '#cccccc',
        cursor: '#ffffff',
        selectionBackground: 'rgba(255,255,255,0.3)',
      },
      scrollback: 5000,
      allowProposedApi: true,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.loadAddon(new WebLinksAddon());
    const search = new SearchAddon();
    term.loadAddon(search);
    searchRef.current = search;
    // ClipboardAddon: Ctrl+C copies when text is selected and only
    // interrupts when it isn't; Ctrl+V inserts the clipboard —
    // without it every \x03 became a SIGINT and copy was impossible.
    term.loadAddon(new ClipboardAddon());
    const serialize = new SerializeAddon();
    term.loadAddon(serialize);
    serializeRef.current = serialize;
    term.open(termRef.current);
    fit.fit();

    const st = {
      term,
      busy: false,
      input: '',
      history: [] as string[],
      historyIndex: -1,
      prompt: '>',
    };
    termObj.current = st;

    let reconnectTimer: number | undefined;
    let attempts = 0;
    let dead = false;

    const redraw = (input: string) => {
      term.write(`\r\x1b[K${st.prompt}${input}`);
    };

    const handleCompletion = (suggestions: string[], input: string) => {
      if (!suggestions?.length) return;
      if (suggestions.length === 1) {
        const parts = input.split(' ');
        parts[parts.length - 1] = suggestions[0];
        st.input = parts.join(' ');
        redraw(st.input);
      } else {
        term.write(`\r\n${suggestions.join('  ')}\r\n${st.prompt}${st.input}`);
      }
    };

    const connect = () => {
      if (dead) return;
      setState('connecting');
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      ws.onopen = () => {
        attempts = 0;
        setState('connected');
      };
      ws.onmessage = (event) => {
        if (event.data instanceof ArrayBuffer) {
          term.write(new Uint8Array(event.data));
          return;
        }
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === 'busy') {
            st.busy = msg.value;
          } else if (msg.type === 'completion') {
            handleCompletion(msg.suggestions, msg.input);
          } else if (msg.type === 'prompt' && typeof msg.value === 'string') {
            st.prompt = msg.value;
          }
        } catch {
          term.write(event.data);
        }
      };
      ws.onerror = () => setState('error');
      ws.onclose = (ev) => {
        wsRef.current = null;
        // 1008 = policy violation (auth failed / session revoked) —
        // retrying cannot succeed without a fresh credential.
        if (ev.code === 1008) {
          dead = true;
          setState('error');
          if (isOperatorRef.current && /step.?up/i.test(ev.reason ?? '')) {
            setStepUpOpen(true);
          } else {
            setAuthError(true);
          }
          return;
        }
        setState('disconnected');
        attempts += 1;
        // Exponential backoff capped at 30s — a dead service should
        // not get hammered every 3s forever.
        const delay = Math.min(3000 * 2 ** (attempts - 1), 30000);
        reconnectTimer = window.setTimeout(connect, delay);
      };
    };
    connect();

    const dataSub = term.onData((data) => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN || st.busy) return;
      if (data === '\r') {
        term.write('\r\n');
        if (st.input.trim()) {
          st.history.push(st.input);
          if (st.history.length > 100) st.history.shift();
        }
        st.historyIndex = -1;
        ws.send(JSON.stringify({ type: 'command', cmd: st.input }));
        st.input = '';
        st.busy = true;
      } else if (data === '\x7f') {
        if (st.input.length > 0) {
          st.input = st.input.slice(0, -1);
          term.write('\b \b');
        }
      } else if (data === '\x03') {
        term.write('^C\r\n');
        ws.send(JSON.stringify({ type: 'interrupt' }));
        st.input = '';
        st.historyIndex = -1;
      } else if (data === '\x1b[A') {
        if (st.history.length > 0) {
          st.historyIndex =
            st.historyIndex === -1
              ? st.history.length - 1
              : Math.max(0, st.historyIndex - 1);
          st.input = st.history[st.historyIndex];
          redraw(st.input);
        }
      } else if (data === '\x1b[B') {
        if (st.historyIndex !== -1) {
          if (st.historyIndex < st.history.length - 1) {
            st.historyIndex++;
            st.input = st.history[st.historyIndex];
          } else {
            st.historyIndex = -1;
            st.input = '';
          }
          redraw(st.input);
        }
      } else if (data === '\x09') {
        if (st.input) {
          ws.send(JSON.stringify({ type: 'complete', input: st.input }));
        }
      } else if (data.length > 1) {
        // Bracketed paste / multichar data arrives as one chunk —
        // keep only printable chars so a pasted newline can't
        // smuggle commands; single chars take the path below.
        const text = data.replace(/[^\x20-\x7e]/g, '');
        if (text) {
          st.input += text;
          term.write(text);
        }
      } else if (data.charCodeAt(0) >= 32) {
        st.input += data;
        term.write(data);
      }
      // Arrow/Home/End keys: no cursor movement in this terminal.
    });

    const onResize = () => fit.fit();
    window.addEventListener('resize', onResize);

    return () => {
      dead = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      dataSub.dispose();
      window.removeEventListener('resize', onResize);
      wsRef.current?.close();
      wsRef.current = null;
      term.dispose();
      termObj.current = null;
      searchRef.current = null;
      serializeRef.current = null;
    };
  }, [wsUrl, retryNonce]);

  // Ctrl+F opens the scrollback find bar (xterm SearchAddon).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        setFindOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (findOpen) findInputRef.current?.focus();
    else {
      searchRef.current?.clearDecorations();
      termObj.current?.term.focus();
    }
  }, [findOpen]);

  const label =
    state === 'connected'
      ? t('terminal.state.connected')
      : state === 'connecting'
        ? t('terminal.state.connecting')
        : state === 'error'
          ? t('terminal.state.error')
          : t('terminal.state.disconnected');

  return (
    <main className="term-page">
      <header className="term-toolbar">
        <div className="term-toolbar-left">
          <SquareTerminal size={16} className="term-toolbar-icon" aria-hidden="true" />
          <span className="term-toolbar-title">{t('terminal.title')}</span>
          <span className="term-toolbar-host">{window.location.host}</span>
        </div>
        <div className="term-toolbar-right">
          <span
            className={`term-status term-status-${state}`}
            role="status"
            aria-live="polite"
          >
            <span className="term-dot" aria-hidden="true" />
            {authError ? t('terminal.unauthorized') : label}
          </span>
          <button
            type="button"
            className="ghost icon-btn"
            title={t('terminal.search')}
            aria-label={t('terminal.search')}
            onClick={() => setFindOpen(true)}
          >
            <Search size={14} aria-hidden="true" />
          </button>
          {state === 'connected' && (
            <button
              type="button"
              className="ghost icon-btn"
              aria-label={t('terminal.download')}
              title={t('terminal.download')}
              onClick={() => {
                const text = serializeRef.current?.serialize();
                if (!text) return;
                const blob = new Blob([text], { type: 'text/plain' });
                const a = document.createElement('a');
                a.href = URL.createObjectURL(blob);
                a.download = `vnc-terminal-${new Date()
                  .toISOString().slice(0, 16).replace(/[:T]/g, '-')}.txt`;
                a.click();
                URL.revokeObjectURL(a.href);
              }}
            >
              <Download size={14} aria-hidden="true" />
            </button>
          )}
          {(state === 'error' || state === 'disconnected') && (
            <button
              type="button"
              className="ghost icon-btn"
              title={t('terminal.reconnect')}
              aria-label={t('terminal.reconnect')}
              onClick={() => {
                setAuthError(false);
                setRetryNonce((n) => n + 1);
              }}
            >
              <RefreshCw size={14} aria-hidden="true" />
            </button>
          )}
        </div>
      </header>
      {findOpen && (
        <div className="term-find" role="search">
          <input
            ref={findInputRef}
            value={findText}
            placeholder={t('terminal.find')}
            aria-label={t('terminal.find')}
            onChange={(e) => {
              setFindText(e.target.value);
              if (e.target.value)
                searchRef.current?.findNext(e.target.value);
              else searchRef.current?.clearDecorations();
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && findText) {
                e.preventDefault();
                if (e.shiftKey)
                  searchRef.current?.findPrevious(findText);
                else searchRef.current?.findNext(findText);
              }
              if (e.key === 'Escape') setFindOpen(false);
            }}
          />
          <button type="button" className="ghost icon-btn"
                  aria-label={t('terminal.findPrev')}
                  onClick={() => findText &&
                    searchRef.current?.findPrevious(findText)}>
            <ChevronUp size={14} aria-hidden="true" />
          </button>
          <button type="button" className="ghost icon-btn"
                  aria-label={t('terminal.findNext')}
                  onClick={() => findText &&
                    searchRef.current?.findNext(findText)}>
            <ChevronDown size={14} aria-hidden="true" />
          </button>
          <button type="button" className="ghost icon-btn"
                  aria-label={t('common.close')}
                  onClick={() => setFindOpen(false)}>
            <X size={14} aria-hidden="true" />
          </button>
        </div>
      )}
      <div ref={termRef} className="term-host" />
      <StepUpDialog
        open={stepUpOpen}
        operation={t('sessions.res.terminal')}
        operationId="open_terminal"
        onVerified={() => {
          setStepUpOpen(false);
          setAuthError(false);
          setRetryNonce((n) => n + 1);
        }}
        onCancel={() => setStepUpOpen(false)}
      />
    </main>
  );
}
