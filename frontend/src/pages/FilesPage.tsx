import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Check, Clock, File as FileIcon, Folder, Loader2, Pencil,
  Trash2, X,
} from 'lucide-react';
import { api, ApiError, errText } from '../api';
import { useI18n } from '../i18n';
import { LoadState, RelativeTime } from '../components/bits';
import ConfirmDialog from '../components/ConfirmDialog';

function fmtSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/** Read a File as base64 without the data:URL prefix. */
function toBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => {
      const url = String(r.result ?? '');
      resolve(url.slice(url.indexOf(',') + 1));
    };
    r.onerror = () => reject(r.error);
    r.readAsDataURL(file);
  });
}

/** File share — the 'files' resource. Operators always reach it;
    guests only when their grant carries file_transfer (the server
    enforces both). Paths stay inside FILE_SHARE_ROOT server-side. */
interface Transfer {
  id: number;
  name: string;
  size: number;
  status: 'queued' | 'uploading' | 'done' | 'error';
  error?: string;
}
let transferSeq = 0;

export default function FilesPage() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [path, setPath] = useState('');
  const [error, setError] = useState('');
  const [newDir, setNewDir] = useState('');
  const [dragging, setDragging] = useState(false);
  // Persistent visual queue — each upload reports its own state so a
  // batch doesn't collapse into a single opaque spinner.
  const [transfers, setTransfers] = useState<Transfer[]>([]);
  const [busy, setBusy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const controllers = useRef(new Map<number, AbortController>());
  // Row actions: inline rename edits the name cell in place; delete
  // confirms through the shared dialog (recursive for directories).
  const [renaming, setRenaming] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [confirmDelete, setConfirmDelete] =
    useState<{ path: string; name: string; isDir: boolean } | null>(null);

  const list = useQuery({
    queryKey: ['files', path],
    queryFn: () => api.filesList(path),
    retry: false,
  });
  // The 'volver al portal' link only makes sense for an ephemeral
  // guest — operators have the sidebar; sending them to /guest lands
  // on the 'not a guest session' dead end.
  const sctx = useQuery({
    queryKey: ['session-context'],
    queryFn: () => api.sessionContext(),
    retry: false,
  });
  // Write controls only make sense inside a grant that carries
  // file_transfer — a guest without it would just hit the 403 gate.
  const canWrite = !sctx.data?.ephemeral ||
    (sctx.data?.permissions ?? []).includes('file_transfer');
  // Delete stays operator-only — file_transfer grants transfer, not
  // destruction; the endpoint 403s guests who try anyway.
  const canDelete = !sctx.data?.ephemeral;
  const forbidden =
    list.error instanceof ApiError && list.error.status === 403;

  const patch = (id: number, p: Partial<Transfer>) =>
    setTransfers((ts) => ts.map((x) => x.id === id ? { ...x, ...p } : x));

  const runUploads = async (files: FileList) => {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      for (const f of Array.from(files)) {
        const id = ++transferSeq;
        const item: Transfer = {
          id, name: f.name, size: f.size, status: 'queued',
        };
        setTransfers((ts) => [...ts, item]);
        if (list.data?.max_file_bytes &&
            f.size > list.data.max_file_bytes) {
          patch(id, { status: 'error', error: t('files.tooBig') });
          continue;
        }
        patch(id, { status: 'uploading' });
        const ctrl = new AbortController();
        controllers.current.set(id, ctrl);
        try {
          const b64 = await toBase64(f);
          await api.filesUpload(
            path ? `${path}/${f.name}` : f.name, b64, false,
            ctrl.signal);
          patch(id, { status: 'done' });
        } catch (e) {
          patch(id, {
            status: 'error',
            error: ctrl.signal.aborted ? t('files.st.cancelled')
                 : errText(e, t, 'files.uploadError'),
          });
        } finally {
          controllers.current.delete(id);
        }
      }
      void qc.invalidateQueries({ queryKey: ['files'] });
    } finally {
      setBusy(false);
    }
  };

  const clearDone = () =>
    setTransfers((ts) => ts.filter((x) => x.status !== 'done'));

  const mkdir = useMutation({
    mutationFn: (name: string) =>
      api.filesMkdir(path ? `${path}/${name}` : name),
    onSuccess: () => {
      setNewDir('');
      setError('');
      void qc.invalidateQueries({ queryKey: ['files'] });
    },
    onError: (e) =>
      setError(errText(e, t, 'files.mkdirError')),
  });

  const rename = useMutation({
    mutationFn: (args: { path: string; name: string }) =>
      api.filesRename(args.path, args.name),
    onSuccess: () => {
      setRenaming(null);
      setError('');
      void qc.invalidateQueries({ queryKey: ['files'] });
    },
    onError: (e) =>
      setError(errText(e, t, 'files.renameError')),
  });
  const del = useMutation({
    mutationFn: (p: string) => api.filesDelete(p),
    onSuccess: () => {
      setConfirmDelete(null);
      setError('');
      void qc.invalidateQueries({ queryKey: ['files'] });
    },
    onError: (e) =>
      setError(errText(e, t, 'files.deleteError')),
  });

  const submitRename = () => {
    const name = renameValue.trim();
    if (renaming && name) rename.mutate({ path: renaming, name });
    else setRenaming(null);
  };

  const crumbs = path ? path.split('/') : [];

  return (
    <main
      className={`main${dragging ? ' dropzone-active' : ''}`}
      style={{ maxWidth: 900, margin: '0 auto' }}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        if (canWrite && e.dataTransfer.files.length) {
          void runUploads(e.dataTransfer.files);
        }
      }}
    >
      <h1 className="page-title">{t('files.title')}</h1>
      <p className="muted">
        {t('files.subtitle')}{' '}
        {canWrite ? t('files.dropHint') : t('files.readOnlyHint')}
      </p>

      <div className="toolbar" aria-label={t('files.breadcrumb')}>
        <button
          type="button"
          className="ghost"
          onClick={() => setPath('')}
          disabled={!path}
          aria-label={t('files.rootDir')}
          title={t('files.rootDir')}
        >
          /
        </button>
        {crumbs.map((c, i) => (
          <button
            key={i}
            type="button"
            className="ghost"
            onClick={() => setPath(crumbs.slice(0, i + 1).join('/'))}
          >
            {c}
          </button>
        ))}
        <span className="spacer" />
        {canWrite && (
          <>
            <input
              type="file"
              ref={fileInput}
              multiple
              style={{ display: 'none' }}
              onChange={(e) => {
                if (e.target.files?.length) {
                  void runUploads(e.target.files);
                  e.target.value = '';
                }
              }}
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => fileInput.current?.click()}
            >
              {busy ? t('files.st.uploading') : t('files.upload')}
            </button>
            <input
              style={{ maxWidth: 140 }}
              aria-label={t('files.newDir')}
              placeholder={t('files.newDir')}
              value={newDir}
              onChange={(e) => setNewDir(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && newDir.trim()) {
                  mkdir.mutate(newDir.trim());
                }
              }}
            />
            <button
              type="button"
              className="ghost"
              disabled={!newDir.trim() || mkdir.isPending}
              onClick={() => mkdir.mutate(newDir.trim())}
            >
              {t('files.mkdir')}
            </button>
          </>
        )}
      </div>

      {transfers.length > 0 && (
        <div className="card transfer-queue" role="status"
             aria-label={t('files.queue')}>
          <div className="toolbar" style={{ marginBottom: '0.4rem' }}>
            <strong>{t('files.queue')}</strong>
            <span className="spacer" />
            {transfers.some((x) => x.status === 'done') && (
              <button type="button" className="ghost"
                      onClick={clearDone}>
                {t('files.clearDone')}
              </button>
            )}
          </div>
          <ul className="cap-list">
            {transfers.map((x) => (
              <li key={x.id}
                  className={
                    x.status === 'error' ? 'cap-no'
                    : x.status === 'done' ? 'cap-yes' : ''}>
                {x.status === 'done'
                  ? <Check size={13} aria-hidden="true" />
                  : x.status === 'error'
                    ? <X size={13} aria-hidden="true" />
                    : x.status === 'uploading'
                      ? <Loader2 size={13} className="spin"
                                 aria-hidden="true" />
                      : <Clock size={13} aria-hidden="true" />}{' '}
                {x.name}{' '}
                <span className="muted">
                  {fmtSize(x.size)} · {t(`files.st.${x.status}`)}
                  {x.error ? ` — ${x.error}` : ''}
                </span>
                {x.status === 'uploading' && (
                  <button type="button" className="ghost"
                          aria-label={t('files.cancelUpload')}
                          onClick={() => controllers.current.get(x.id)?.abort()}>
                    <X size={12} aria-hidden="true" />
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {error && <div className="error-box" role="alert">{error}</div>}
      <LoadState q={list}
                 error={forbidden ? t('files.forbidden')
                                  : t('files.loadError')}
                 hint={forbidden ? t('files.forbiddenHint') : undefined}>

      {list.data && (
        <div className="table-scroll"><table className="data">
          <thead>
            <tr>
              <th>{t('files.col.name')}</th>
              <th>{t('files.col.size')}</th>
              <th>{t('files.col.mtime')}</th>
              <th><span className="sr-only">{t('common.actions')}</span></th>
            </tr>
          </thead>
          <tbody>
            {list.data.entries.map((e) => (
              <tr key={e.path}>
                <td>
                  {e.is_dir
                    ? <Folder size={14} aria-hidden="true"
                              style={{ verticalAlign: '-2px' }} />
                    : <FileIcon size={14} aria-hidden="true"
                                style={{ verticalAlign: '-2px' }} />}{' '}
                  {renaming === e.path ? (
                    <span className="row" style={{ gap: '0.3rem' }}>
                      <input
                        autoFocus
                        value={renameValue}
                        aria-label={t('files.rename')}
                        disabled={rename.isPending}
                        onChange={(ev) => setRenameValue(ev.target.value)}
                        onKeyDown={(ev) => {
                          if (ev.key === 'Enter') submitRename();
                          if (ev.key === 'Escape') setRenaming(null);
                        }}
                        onBlur={submitRename}
                      />
                      <button
                        type="button"
                        className="ghost"
                        aria-label={t('common.confirm')}
                        disabled={rename.isPending}
                        onMouseDown={(ev) => ev.preventDefault()}
                        onClick={submitRename}
                      >
                        <Check size={13} aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        className="ghost"
                        aria-label={t('common.cancel')}
                        onMouseDown={(ev) => ev.preventDefault()}
                        onClick={() => setRenaming(null)}
                      >
                        <X size={13} aria-hidden="true" />
                      </button>
                    </span>
                  ) : e.is_dir ? (
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => setPath(e.path)}
                    >
                      {e.name}
                    </button>
                  ) : (
                    <a href={api.filesDownloadUrl(e.path)}>
                      {e.name}
                    </a>
                  )}
                </td>
                <td className="mono">{e.is_dir ? '—' : fmtSize(e.size)}</td>
                <td><RelativeTime epoch={e.mtime} kind="since" /></td>
                <td>
                  <span className="row" style={{ gap: '0.3rem' }}>
                    {!e.is_dir && (
                      <a href={api.filesDownloadUrl(e.path)}
                         aria-label={t('files.download')}
                         title={t('files.download')}>
                        {t('files.download')}
                      </a>
                    )}
                    {canWrite && (
                      <button
                        type="button"
                        className="ghost"
                        aria-label={t('files.rename')}
                        title={t('files.rename')}
                        disabled={renaming === e.path}
                        onClick={() => {
                          setRenaming(e.path);
                          setRenameValue(e.name);
                        }}
                      >
                        <Pencil size={13} aria-hidden="true" />
                      </button>
                    )}
                    {canDelete && (
                      <button
                        type="button"
                        className="ghost"
                        aria-label={t('files.delete')}
                        title={t('files.delete')}
                        onClick={() => setConfirmDelete({
                          path: e.path, name: e.name, isDir: e.is_dir,
                        })}
                      >
                        <Trash2 size={13} aria-hidden="true" />
                      </button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
            {list.data.entries.length === 0 && (
              <tr>
                <td colSpan={4} className="muted">{t('files.empty')}</td>
              </tr>
            )}
          </tbody>
        </table></div>
      )}
      {list.data?.truncated && (
        <p className="muted">{t('files.truncated')}</p>
      )}
      </LoadState>
      {sctx.data?.ephemeral && (
        <p className="muted">
          <a href="/guest">{t('guest.portalLink')}</a>
        </p>
      )}
      <ConfirmDialog
        open={confirmDelete !== null}
        title={
          confirmDelete?.isDir
            ? t('files.deleteDirTitle', { name: confirmDelete.name })
            : t('files.deleteTitle', { name: confirmDelete?.name ?? '' })
        }
        confirmLabel={t('files.delete')}
        danger
        busy={del.isPending}
        onConfirm={() => {
          if (confirmDelete) del.mutate(confirmDelete.path);
        }}
        onCancel={() => setConfirmDelete(null)}
      >
        {confirmDelete?.isDir
          ? t('files.deleteDirBody')
          : t('files.deleteBody')}
      </ConfirmDialog>
    </main>
  );
}
