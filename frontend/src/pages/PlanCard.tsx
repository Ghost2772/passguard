import { useEffect, useRef, useState } from 'react';
import { ListChecks } from 'lucide-react';
import { errorMessage } from '../api';
import { useAuth } from '../auth';
import { Alert, Badge, Button } from '../components';
import { kindNames } from '../types';
import type { Finding } from '../types';

interface ReplacementPlan {
  groups: { kind: Finding['kind']; findings_count: number; steps: string[] }[];
}

export function PlanCard({ reportId }: { reportId: string }) {
  const { api } = useAuth();
  const request = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [plan, setPlan] = useState<ReplacementPlan | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function generate() {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setPlan(null);
    setError('');
    try {
      const generated = await api.request<ReplacementPlan>(`/scans/${reportId}/plan`, {
        method: 'POST', signal: controller.signal, timeout: 130000,
      });
      if (!controller.signal.aborted) setPlan(generated);
    } catch (error) {
      if (!controller.signal.aborted) setError(errorMessage(error));
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <section className="card plan-card" aria-labelledby="plan-heading">
      <div className="card-heading">
        <div>
          <h2 id="plan-heading">ИИ-помощник</h2>
          <p>Локальная модель получает только типы и количество находок.</p>
        </div>
        <Button type="button" variant="secondary" busy={busy} onClick={generate}>
          {!busy && <ListChecks size={17} />}
          {busy ? 'Составляем план…' : 'Составить план замены'}
        </Button>
      </div>
      {error && <div className="plan-content"><Alert>{error}</Alert></div>}
      {plan && <div className="plan-content" aria-live="polite">
        <h3>План замены по находкам</h3>
        <p>Сначала подтвердите находки. Действия по замене выполняет ответственный сотрудник.</p>
        <ol className="plan-groups">
          {plan.groups.map(group => <li key={group.kind}>
            <h4>{kindNames[group.kind]} <Badge>Совпадения · {group.findings_count}</Badge></h4>
            <ol className="plan-steps">
              {group.steps.map((step, index) => <li key={index}>{step}</li>)}
            </ol>
          </li>)}
        </ol>
      </div>}
    </section>
  );
}
