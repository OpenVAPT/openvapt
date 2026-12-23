// The check field on the home page: one dot for every real OpenVAPT check, grouped by
// domain or severity. The data is in the page (built from the check registry); nothing is
// fetched, stored or sent. Without this script the page shows the group totals as text.
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type PointerEvent } from 'react';
import { createRoot } from 'react-dom/client';

type Dot = [title: string, severity: number, domain: number, id: string];
type Mode = 'domain' | 'severity';

const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const LABELS: Record<Mode, string[]> = {
  domain: ['Server', 'Network', 'Web Apps'],
  severity: ['Critical', 'High', 'Medium', 'Low', 'Info'],
};
const MODES: [Mode, string][] = [['domain', 'Domain'], ['severity', 'Severity']];

// Where every dot sits in a mode: groups side by side, dots packed in centred rows.
function layout(dots: Dot[], mode: Mode, width: number) {
  const names = LABELS[mode];
  const small = width < 640;
  const size = small ? 7 : 12, step = small ? 10 : 17, head = small ? 62 : 92, gap = small ? 8 : 28;
  const col = (width - gap * (names.length - 1)) / names.length;
  const perRow = Math.max(3, Math.min(Math.floor((col + step - size) / step), 20));
  const groups: number[][] = names.map(() => []);
  dots.forEach((d, i) => groups[mode === 'domain' ? d[2] : d[1]].push(i));
  const at: { x: number; y: number }[] = new Array(dots.length);
  let height = 0;
  groups.forEach((members, g) => {
    const left = g * (col + gap);
    if (mode === 'domain') members.sort((a, b) => dots[a][1] - dots[b][1]);
    members.forEach((dot, n) => {
      const row = Math.floor(n / perRow);
      const inRow = Math.min(perRow, members.length - row * perRow);
      const x = left + (col - (inRow * step - (step - size))) / 2 + (n % perRow) * step;
      at[dot] = { x, y: head + row * step };
      height = Math.max(height, head + (row + 1) * step);
    });
  });
  return { at, size, height, heads: names.map((name, g) => ({ name, n: groups[g].length, left: g * (col + gap), width: col })) };
}

function Field({ dots }: { dots: Dot[] }) {
  const plot = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState<Mode>('domain');
  const [width, setWidth] = useState(0);
  const [ready, setReady] = useState(false);
  const [at, setAt] = useState<number | null>(null);
  const [pin, setPin] = useState<number | null>(null); // a chosen dot stays, so its link can be reached

  useLayoutEffect(() => {
    const el = plot.current!;
    setWidth(el.clientWidth);
    const ro = new ResizeObserver(() => setWidth(el.clientWidth));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // The dots gather into their groups when the field is first seen.
  useEffect(() => {
    if (!width || ready) return;
    const io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) { io.disconnect(); setReady(true); } }, { threshold: 0.15 });
    io.observe(plot.current!);
    return () => io.disconnect();
  }, [width, ready]);

  const views = useMemo(() => width ? { domain: layout(dots, 'domain', width), severity: layout(dots, 'severity', width) } : null, [dots, width]);
  const view = views?.[mode];
  const height = views ? Math.max(views.domain.height, views.severity.height) : undefined;

  // The nearest dot, so nobody has to hit a 7 pixel target.
  const nearest = (e: PointerEvent) => {
    if (!view) return null;
    const box = plot.current!.getBoundingClientRect();
    const px = e.clientX - box.left - view.size / 2, py = e.clientY - box.top - view.size / 2;
    let best: number | null = null, d = 24 * 24;
    view.at.forEach((p, i) => { const q = (p.x - px) ** 2 + (p.y - py) ** 2; if (q < d) { d = q; best = i; } });
    return best;
  };
  const current = at === null ? null : dots[at];

  return (
    <>
      <div className="field-bar">
        <div className="seg" role="group" aria-label="Group Checks By">
          {MODES.map(([m, label]) => (
            <button key={m} type="button" aria-pressed={mode === m} onClick={() => { setMode(m); setAt(null); setPin(null); }}>{label}</button>
          ))}
        </div>
        <ul className="field-key" aria-label="Severity Colours">
          {LABELS.severity.map((name, s) => <li key={name}><i className={`sev-${SEV[s]}`} />{name}</li>)}
        </ul>
      </div>
      <div ref={plot} className="field-plot" style={{ height }}
        onPointerMove={(e) => { if (e.pointerType === 'mouse' && pin === null) setAt(nearest(e)); }}
        onPointerLeave={(e) => { if (e.pointerType === 'mouse') setAt(pin); }}
        onClick={(e) => { const n = nearest(e as unknown as PointerEvent); setPin(n); setAt(n); }}>
        {view?.heads.map((h) => (
          <div key={mode + h.name} className="field-head" style={{ left: h.left, width: h.width }}>
            <span className="field-n">{h.n}</span><span className="field-l">{h.name}</span>
          </div>
        ))}
        <div aria-hidden="true">
          {view && dots.map((d, i) => {
            const p = view.at[i];
            // Before the first view: a loose, repeatable cloud over the whole plot.
            const x = ready ? p.x : (i * 7919 % 1000) / 1000 * (width - view.size);
            const y = ready ? p.y : (i * 104729 % 1000) / 1000 * ((height ?? 0) - view.size);
            return <i key={d[3]} className={`field-dot sev-${SEV[d[1]]}${at === i ? ' is-at' : ''}`}
              style={{ width: view.size, height: view.size, opacity: ready ? 1 : 0.25, transform: `translate(${x}px,${y}px)`, transitionDelay: `${(i % 60) * 6}ms` }} />;
          })}
        </div>
      </div>
      <p className="field-read">
        {current
          ? <><span className={`tag tag-${SEV[current[1]]}`}>{LABELS.severity[current[1]]}</span><a href={`checks/${current[3]}.html`}>{current[0]}</a></>
          : <a href="checks/">Check Catalogue</a>}
      </p>
    </>
  );
}

const root = document.getElementById('field');
const data = document.getElementById('field-data');
if (root && data?.textContent && 'ResizeObserver' in window) createRoot(root).render(<Field dots={JSON.parse(data.textContent)} />);
