'use client';

import dynamic from 'next/dynamic';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

const AssetGlobeGL = dynamic(() => import('./AssetGlobeGL'), { ssr: false });

function webglAvailable(): boolean {
  try {
    const c = document.createElement('canvas');
    return !!(c.getContext('webgl2') || c.getContext('webgl'));
  } catch { return false; }
}

/**
 * The relationship globe: WebGL (three.js) when the browser has it, otherwise the 2D canvas renderer below. Both share the same
 * layout, so switching renderer never moves a node. Set localStorage `ui.globe = canvas` to force the 2D renderer.
 */
export function AssetGlobe(props: AssetGlobeProps) {
  const [mode, setMode] = useState<'pending' | 'gl' | 'canvas'>('pending');
  useEffect(() => {
    let forced = false;
    try { forced = window.localStorage.getItem('ui.globe') === 'canvas'; } catch { /* storage blocked */ }
    setMode(!forced && webglAvailable() ? 'gl' : 'canvas');
  }, []);
  if (mode === 'pending') return <div className={props.className} style={{ height: props.height ?? 420 }} aria-hidden />;
  return mode === 'gl' ? <AssetGlobeGL {...props} height={props.height ?? 420} /> : <AssetGlobeCanvas {...props} />;
}

export interface GlobeNode {
  id: string;
  label: string;
  color: string;
  /** Relative importance, 1 = normal. */
  size?: number;
}
export interface GlobeEdge {
  source: string;
  target: string;
}

interface AssetGlobeProps {
  nodes: GlobeNode[];
  edges: GlobeEdge[];
  height?: number;
  onNodeClick?: (node: GlobeNode) => void;
  className?: string;
  /** Text read by screen readers (the canvas itself is decorative). */
  summary?: string;
}

const TAU = Math.PI * 2;
const hash = (s: string) => {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return h >>> 0;
};
/** colour as an rgba() string with the given alpha. Accepts #rgb/#rrggbb and rgb(r g b) / rgb(r, g, b), which is what computed theme tokens look like. */
function withAlpha(colour: string, a: number): string {
  const c = colour.trim();
  if (c.startsWith('#')) {
    const h = c.length === 4 ? c.slice(1).split('').map((x) => x + x).join('') : c.slice(1, 7);
    return `rgba(${parseInt(h.slice(0, 2), 16)}, ${parseInt(h.slice(2, 4), 16)}, ${parseInt(h.slice(4, 6), 16)}, ${a})`;
  }
  const n = c.match(/[\d.]+/g);
  return n && n.length >= 3 ? `rgba(${n[0]}, ${n[1]}, ${n[2]}, ${a})` : c;
}

/** CSS colours may be var(--x): canvas needs a concrete value. */
function resolveColor(c: string, el: Element): string {
  const m = c.match(/^var\((--[\w-]+)\)$/);
  return m ? getComputedStyle(el).getPropertyValue(m[1]).trim() || '#2dd4bf' : c;
}

/**
 * A relationship globe: nodes are spread evenly over a sphere (Fibonacci lattice, order decided by a hash of the id so the layout
 * is stable between renders), connected nodes are joined by arcs that lift off the surface, and the whole thing turns slowly.
 * Drag to spin, hover to read a label, click to open. Plain 2D canvas with a perspective projection: no WebGL, no extra
 * dependency. Motion stops for visitors who ask for reduced motion. Position carries no meaning (it is not geography).
 */
export function AssetGlobeCanvas({ nodes, edges, height = 420, onNodeClick, className, summary }: AssetGlobeProps) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const state = useRef({ yaw: 0.6, pitch: -0.35, dragging: false, lastX: 0, lastY: 0, downX: 0, hover: -1, auto: true, w: 800 });
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null);

  // Stable unit-sphere positions; the id hash decides who sits where.
  const placed = useMemo(() => {
    const order = nodes.map((n, i) => ({ n, i, h: hash(n.id) })).sort((a, b) => a.h - b.h);
    const N = Math.max(order.length, 1);
    const pos = new Map<string, [number, number, number]>();
    order.forEach(({ n }, k) => {
      const y = 1 - (2 * (k + 0.5)) / N;
      const r = Math.sqrt(1 - y * y);
      const phi = k * Math.PI * (3 - Math.sqrt(5));
      pos.set(n.id, [Math.cos(phi) * r, y, Math.sin(phi) * r]);
    });
    return pos;
  }, [nodes]);
  const index = useMemo(() => new Map(nodes.map((n, i) => [n.id, i])), [nodes]);

  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const W = state.current.w;
    const H = height;
    if (canvas.width !== W * dpr || canvas.height !== H * dpr) { canvas.width = W * dpr; canvas.height = H * dpr; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const cx = W / 2, cy = H / 2, R = Math.min(W * 0.36, H * 0.43);
    const { yaw, pitch } = state.current;
    const cyw = Math.cos(yaw), syw = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch);
    const rot = (p: [number, number, number], s = 1): [number, number, number] => {
      const x1 = p[0] * cyw + p[2] * syw, z1 = -p[0] * syw + p[2] * cyw;
      const y2 = p[1] * cp - z1 * sp, z2 = p[1] * sp + z1 * cp;
      return [x1 * s, y2 * s, z2 * s];
    };
    const proj = (p: [number, number, number]) => { const f = 2.6 / (2.6 - p[2] * 0.55); return { x: cx + p[0] * R * f, y: cy - p[1] * R * f, z: p[2], f }; };
    const accent = resolveColor('var(--accent)', canvas);
    const border = resolveColor('var(--border-strong)', canvas);

    // atmosphere + sphere body
    const glow = ctx.createRadialGradient(cx, cy, R * 0.6, cx, cy, R * 1.35);
    glow.addColorStop(0, withAlpha(accent, 0.13)); glow.addColorStop(1, withAlpha(accent, 0));
    ctx.fillStyle = glow; ctx.beginPath(); ctx.arc(cx, cy, R * 1.35, 0, TAU); ctx.fill();
    const body = ctx.createRadialGradient(cx - R * 0.3, cy - R * 0.35, R * 0.1, cx, cy, R);
    body.addColorStop(0, withAlpha(accent, 0.15)); body.addColorStop(1, withAlpha(accent, 0.02));
    ctx.fillStyle = body; ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.fill();
    ctx.strokeStyle = withAlpha(accent, 0.4); ctx.lineWidth = 1.2; ctx.stroke();

    // graticule (latitude / longitude lines on the visible side)
    ctx.lineWidth = 0.6;
    for (let lat = -60; lat <= 60; lat += 30) {
      ctx.beginPath(); let pen = false;
      for (let lon = 0; lon <= 360; lon += 6) {
        const a = (lat * Math.PI) / 180, b = (lon * Math.PI) / 180;
        const q = proj(rot([Math.cos(a) * Math.cos(b), Math.sin(a), Math.cos(a) * Math.sin(b)]));
        if (q.z < 0) { pen = false; continue; }
        ctx.strokeStyle = `${border}`; pen ? ctx.lineTo(q.x, q.y) : ctx.moveTo(q.x, q.y); pen = true;
      }
      ctx.stroke();
    }
    for (let lon = 0; lon < 360; lon += 30) {
      ctx.beginPath(); let pen = false;
      for (let lat = -90; lat <= 90; lat += 6) {
        const a = (lat * Math.PI) / 180, b = (lon * Math.PI) / 180;
        const q = proj(rot([Math.cos(a) * Math.cos(b), Math.sin(a), Math.cos(a) * Math.sin(b)]));
        if (q.z < 0) { pen = false; continue; }
        ctx.strokeStyle = `${border}`; pen ? ctx.lineTo(q.x, q.y) : ctx.moveTo(q.x, q.y); pen = true;
      }
      ctx.stroke();
    }

    // arcs between related nodes: the midpoint is pushed off the surface so a link reads as an arc, not a chord
    const step = Math.max(1, Math.ceil(edges.length / 140));   // a dense graph is sampled so the arcs stay readable
    for (let ei = 0; ei < edges.length; ei += step) {
      const e = edges[ei];
      const a = placed.get(e.source), b = placed.get(e.target);
      if (!a || !b) continue;
      const mid: [number, number, number] = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2, (a[2] + b[2]) / 2];
      const len = Math.hypot(...mid) || 1;
      const lift = 1 + Math.min(0.22, Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]) * 0.11);
      const m: [number, number, number] = [(mid[0] / len) * lift, (mid[1] / len) * lift, (mid[2] / len) * lift];
      const pa = proj(rot(a)), pb = proj(rot(b)), pm = proj(rot(m));
      const depth = (pa.z + pb.z + pm.z) / 3;
      if (depth < -0.35) continue;
      ctx.strokeStyle = accent; ctx.globalAlpha = Math.max(0.03, 0.05 + 0.26 * (depth + 0.35)); ctx.lineWidth = 0.7;
      ctx.beginPath(); ctx.moveTo(pa.x, pa.y); ctx.quadraticCurveTo(pm.x * 2 - (pa.x + pb.x) / 2, pm.y * 2 - (pa.y + pb.y) / 2, pb.x, pb.y); ctx.stroke();
    }
    ctx.globalAlpha = 1;

    // nodes, back to front
    const pts = nodes.map((n, i) => { const p = placed.get(n.id)!; return { n, i, q: proj(rot(p)) }; }).sort((a, b) => a.q.z - b.q.z);
    for (const { n, i, q } of pts) {
      const front = q.z >= 0;
      const r = (2.4 + 2.2 * Math.min(2.5, n.size ?? 1)) * q.f * (front ? 1 : 0.7);
      ctx.globalAlpha = front ? 0.55 + 0.45 * q.z : 0.18;
      const col = resolveColor(n.color, canvas);
      ctx.fillStyle = col; ctx.shadowColor = col; ctx.shadowBlur = front ? 10 : 0;
      ctx.beginPath(); ctx.arc(q.x, q.y, state.current.hover === i ? r * 1.7 : r, 0, TAU); ctx.fill();
    }
    ctx.shadowBlur = 0; ctx.globalAlpha = 1;
    (canvas as any)._pts = pts;
  }, [edges, height, nodes, placed]);

  // size, animation loop, pointer handling
  useEffect(() => {
    const wrap = wrapRef.current, canvas = canvasRef.current;
    if (!wrap || !canvas) return;
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (reduce) state.current.auto = false;
    const ro = new ResizeObserver(() => { state.current.w = Math.max(320, wrap.clientWidth); draw(); });
    ro.observe(wrap);
    state.current.w = Math.max(320, wrap.clientWidth);
    let raf = 0, last = performance.now();
    const loop = (t: number) => {
      if (state.current.auto && !state.current.dragging) state.current.yaw += (t - last) * 0.00008;
      last = t;
      draw();
      raf = requestAnimationFrame(loop);
    };
    raf = reduce ? 0 : requestAnimationFrame(loop);
    if (reduce) draw();
    return () => { cancelAnimationFrame(raf); ro.disconnect(); };
  }, [draw]);

  const pick = (ev: React.PointerEvent) => {
    const canvas = canvasRef.current as any;
    const rect = canvasRef.current!.getBoundingClientRect();
    const x = ev.clientX - rect.left, y = ev.clientY - rect.top;
    let best = -1, bd = 14;
    for (const p of (canvas._pts ?? []) as { i: number; q: { x: number; y: number; z: number } }[]) {
      if (p.q.z < 0) continue;
      const d = Math.hypot(p.q.x - x, p.q.y - y);
      if (d < bd) { bd = d; best = p.i; }
    }
    return { best, x, y };
  };

  return (
    <div ref={wrapRef} className={className} style={{ position: 'relative', width: '100%', height }}>
      <canvas
        ref={canvasRef}
        role="img"
        aria-label={summary ?? `Relationship globe with ${nodes.length} nodes and ${edges.length} links`}
        style={{ width: '100%', height, display: 'block', cursor: state.current.hover >= 0 ? 'pointer' : 'grab', touchAction: 'none' }}
        onPointerDown={(e) => { state.current.dragging = true; state.current.downX = e.clientX; state.current.lastX = e.clientX; state.current.lastY = e.clientY; (e.target as Element).setPointerCapture(e.pointerId); }}
        onPointerUp={(e) => { state.current.dragging = false; const { best } = pick(e); if (best >= 0 && Math.abs(e.clientX - state.current.downX) < 4 && onNodeClick) onNodeClick(nodes[best]); }}
        onPointerLeave={() => { state.current.dragging = false; state.current.hover = -1; setTip(null); }}
        onPointerMove={(e) => {
          if (state.current.dragging) {
            state.current.yaw += (e.clientX - state.current.lastX) * 0.007;
            state.current.pitch = Math.max(-1.2, Math.min(1.2, state.current.pitch + (e.clientY - state.current.lastY) * 0.005));
            state.current.lastX = e.clientX; state.current.lastY = e.clientY; return;
          }
          const { best, x, y } = pick(e);
          if (best !== state.current.hover) { state.current.hover = best; setTip(best >= 0 ? { x, y, text: nodes[best].label } : null); }
          else if (best >= 0) setTip({ x, y, text: nodes[best].label });
        }}
      />
      {tip && <div className="pointer-events-none absolute z-10 max-w-[240px] truncate rounded border border-theme bg-[var(--surface)] px-2 py-1 text-xs text-text-primary shadow" style={{ left: tip.x + 12, top: tip.y + 12 }}>{tip.text}</div>}
      <span className="sr-only">{summary ?? `${nodes.length} nodes, ${edges.length} links`}</span>
    </div>
  );
}
