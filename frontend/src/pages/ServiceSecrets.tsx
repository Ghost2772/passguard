import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Eye, EyeOff, KeyRound, Plus } from 'lucide-react';
import { ApiError, errorMessage } from '../api';
import { useAuth } from '../auth';
import { Alert, Button, dateTime, Empty, ErrorState, Loading, Modal, useResource } from '../components';
import type { RevealedServiceSecret, ServiceSecret, ServiceSecretList } from '../types';

export function ServiceSecrets({ data, error, loading, reload }: {
  data: ServiceSecretList | null; error: unknown; loading: boolean; reload: () => void;
}) {
  const { user, notify } = useAuth();
  const [dialog, setDialog] = useState<{ name: string | null } | null>(null);
  const isAdmin = user?.role === 'admin';

  function saved(message: string) {
    setDialog(null);
    reload();
    notify(message);
  }

  return <section className="card service-secrets-card">
    <div className="card-heading">
      <h2>Секреты сервисов</h2>
      {isAdmin && data && !error && <Button onClick={() => setDialog({ name: null })}><Plus size={16} />Добавить секрет</Button>}
    </div>
    {loading && !data ? <Loading /> : error ? <ErrorState error={error} retry={reload} /> :
      data?.items.length ? <div className="table-wrap"><table>
        <thead><tr><th>Имя в Vault</th><th aria-label="Сведения" /></tr></thead>
        <tbody>{data.items.map(name => <tr key={name}>
          <td><code className="break-all">{name}</code></td>
          <td><button className="text-button" aria-label={`Открыть секрет ${name}`} onClick={() => setDialog({ name })}>Открыть</button></td>
        </tr>)}</tbody>
      </table></div> : <Empty icon={<KeyRound size={25} />} title="Секретов сервисов пока нет" />}
    {dialog && <ServiceSecretDialog name={dialog.name} editable={isAdmin} onClose={() => setDialog(null)} onSaved={saved} />}
  </section>;
}

function ServiceSecretDialog({ name, editable, onClose, onSaved }: {
  name: string | null; editable: boolean; onClose: () => void; onSaved: (message: string) => void;
}) {
  const { api } = useAuth();
  const load = useCallback((signal: AbortSignal) => name
    ? api.request<ServiceSecret>(`/secrets/kv/${encodeURIComponent(name)}`, { signal })
    : Promise.resolve(null), [api, name]);
  const metadata = useResource(load);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [stale, setStale] = useState(false);
  const [revealing, setRevealing] = useState(false);
  const valueInput = useRef<HTMLInputElement>(null);
  const inFlight = useRef(false);
  const creating = name === null;

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editable || stale || inFlight.current || !valueInput.current || (!creating && !metadata.data)) return;
    const newName = creating ? new FormData(event.currentTarget).get('name') : null;
    const value = valueInput.current.value;
    valueInput.current.value = '';
    inFlight.current = true;
    setBusy(true);
    setError('');
    try {
      if (creating) {
        await api.request<ServiceSecret>('/secrets/kv', { method: 'POST', body: { name: newName, value } });
      } else {
        await api.request<ServiceSecret>(`/secrets/kv/${encodeURIComponent(name)}`, {
          method: 'PATCH', body: { value, expected_version: metadata.data!.version },
        });
      }
      onSaved(creating ? 'Секрет сохранён в Vault.' : 'Новая версия сохранена в Vault.');
    } catch (error) {
      setError(errorMessage(error));
      setStale(!creating && error instanceof ApiError && ['service_secret_conflict', 'service_secret_write_unknown'].includes(error.code));
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  return <Modal title={creating ? 'Добавить секрет' : editable && !revealing ? 'Обновить секрет' : 'Сведения о секрете'} onClose={onClose} busy={busy}>
    {!creating && (metadata.loading ? <Loading /> : metadata.error ? <ErrorState error={metadata.error} retry={metadata.reload} /> : metadata.data &&
      <dl className="details-list">
        <div><dt>Путь в Vault</dt><dd className="break-all"><code>passguard-kv/{name}</code></dd></div>
        <div><dt>Версия</dt><dd>{metadata.data.version}</dd></div>
        <div><dt>Обновлён</dt><dd>{dateTime(metadata.data.updated_at)}</dd></div>
      </dl>)}
    {editable && name && revealing && <SecretReveal name={name} onClose={() => setRevealing(false)} />}
    {editable && name && !revealing && metadata.data && !metadata.loading && !metadata.error && <div className="service-secret-reveal-action">
      <Button type="button" variant="secondary" onClick={() => setRevealing(true)} disabled={busy}><Eye size={16} />Показать значение</Button>
    </div>}
    {editable && (creating || (metadata.data && !metadata.loading && !metadata.error)) && <form className="form-stack service-secret-editor" hidden={revealing} onSubmit={save}>
      {error && <Alert>{error}</Alert>}
      {creating && <label>Имя секрета
        <input name="name" placeholder="santehnika7b-smtp" autoComplete="off" autoCapitalize="none" spellCheck={false}
          pattern="[a-z0-9][a-z0-9_\-]{0,63}" maxLength={64} required disabled={busy} />
        <span className="form-hint">Строчные латинские буквы, цифры, дефис или подчёркивание.</span>
      </label>}
      <label>{creating ? 'Значение секрета' : 'Новое значение'}
        <input ref={valueInput} type="password" autoComplete="new-password" maxLength={4096} required disabled={busy || stale} />
      </label>
      {!creating && <p className="form-hint">Введите значение, которое выдал внешний сервис.</p>}
      <div className="modal-footer">
        <Button type="button" variant="ghost" onClick={onClose} disabled={busy}>Закрыть</Button>
        <Button type="submit" busy={busy} disabled={stale}>Сохранить</Button>
      </div>
    </form>}
  </Modal>;
}

function SecretReveal({ name, onClose }: { name: string; onClose: () => void }) {
  const { api } = useAuth();
  const [secret, setSecret] = useState<RevealedServiceSecret | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const input = useRef<HTMLInputElement>(null);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  async function reveal(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current || !input.current) return;
    const password = input.current.value;
    input.current.value = '';
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError('');
    try {
      const result = await api.request<RevealedServiceSecret>(`/secrets/kv/${encodeURIComponent(name)}/reveal`, {
        method: 'POST', body: { password }, signal: controller.signal,
      });
      if (!controller.signal.aborted) setSecret(result);
    } catch (error) {
      if (!controller.signal.aborted) setError(errorMessage(error));
    } finally {
      pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  if (secret) return <div className="form-stack">
    <div className="operation-reference service-secret-value">
      <span>Сохранённое значение · версия {secret.version}</span>
      <code>{secret.value}</code>
    </div>
    <div className="modal-footer">
      <Button autoFocus variant="secondary" onClick={onClose}><EyeOff size={16} />Скрыть значение</Button>
    </div>
  </div>;

  return <form className="form-stack" onSubmit={reveal}>
    {error && <Alert>{error}</Alert>}
    <label>Пароль от PassGuard
      <input ref={input} type="password" autoComplete="current-password" maxLength={128} required disabled={busy} autoFocus />
    </label>
    <div className="modal-footer">
      <Button type="button" variant="ghost" onClick={onClose}>Отмена</Button>
      <Button type="submit" busy={busy}>Показать</Button>
    </div>
  </form>;
}
