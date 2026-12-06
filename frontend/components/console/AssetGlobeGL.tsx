'use client';

import { useMemo, useRef, useState } from 'react';
import { Canvas } from '@react-three/fiber';
import { Html, OrbitControls, QuadraticBezierLine } from '@react-three/drei';
import * as THREE from 'three';
import type { GlobeEdge, GlobeNode } from './AssetGlobe';

/** CSS colours may be var(--x), hex or rgb(...): three.js needs a concrete colour. */
function toThree(c: string, el: Element): THREE.Color {
  const m = c.match(/^var\((--[\w-]+)\)$/);
  const v = (m ? getComputedStyle(el).getPropertyValue(m[1]).trim() : c) || '#2dd4bf';
  const col = new THREE.Color();
  if (v.startsWith('#')) return col.set(v);
  const n = v.match(/[\d.]+/g);
  return n && n.length >= 3 ? col.setRGB(+n[0] / 255, +n[1] / 255, +n[2] / 255) : col.set('#2dd4bf');
}

const hash = (s: string) => {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return h >>> 0;
};

interface Props {
  nodes: GlobeNode[];
  edges: GlobeEdge[];
  height: number;
  onNodeClick?: (node: GlobeNode) => void;
  className?: string;
  summary?: string;
}

/**
 * WebGL relationship globe (three.js via react-three-fiber). Same layout contract as the canvas version: a Fibonacci lattice whose
 * order comes from a hash of the node id (stable between renders), arcs lifted off the surface, drag to spin, hover for a label, click
 * to open. Position carries no meaning. Rotation stops for visitors who ask for reduced motion. AssetGlobe falls back to the 2D
 * canvas renderer when WebGL is unavailable.
 */
export default function AssetGlobeGL({ nodes, edges, height, onNodeClick, className, summary }: Props) {
  const wrap = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState(-1);
  const reduce = typeof window !== 'undefined' && !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

  const placed = useMemo(() => {
    const order = nodes.map((n, i) => ({ n, i, h: hash(n.id) })).sort((a, b) => a.h - b.h);
    const N = Math.max(order.length, 1);
    const pos = new Map<string, THREE.Vector3>();
    order.forEach(({ n }, k) => {
      const y = 1 - (2 * (k + 0.5)) / N;
      const r = Math.sqrt(1 - y * y);
      const phi = k * Math.PI * (3 - Math.sqrt(5));
      pos.set(n.id, new THREE.Vector3(Math.cos(phi) * r, y, Math.sin(phi) * r));
    });
    return pos;
  }, [nodes]);

  const palette = useMemo(() => {
    const el = wrap.current ?? (typeof document !== 'undefined' ? document.body : null);
    if (!el) return null;
    return { accent: toThree('var(--accent)', el), border: toThree('var(--border-strong)', el), nodes: nodes.map((n) => toThree(n.color, el)) };
  // wrap.current is set after the first commit; recompute once nodes arrive
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes, wrap.current]);

  const arcs = useMemo(() => {
    const step = Math.max(1, Math.ceil(edges.length / 140));
    const out: { a: THREE.Vector3; b: THREE.Vector3; c: THREE.Vector3 }[] = [];
    for (let i = 0; i < edges.length; i += step) {
      const a = placed.get(edges[i].source), b = placed.get(edges[i].target);
      if (!a || !b) continue;
      const mid = a.clone().add(b).multiplyScalar(0.5);
      const lift = 1 + Math.min(0.22, a.distanceTo(b) * 0.11);
      const m = mid.clone().normalize().multiplyScalar(lift);
      out.push({ a, b, c: m.clone().multiplyScalar(2).sub(a.clone().add(b).multiplyScalar(0.5)) });
    }
    return out;
  }, [edges, placed]);

  return (
    <div ref={wrap} className={className} style={{ position: 'relative', width: '100%', height }}>
      <Canvas
        role="img"
        aria-label={summary ?? `Relationship globe with ${nodes.length} nodes and ${edges.length} links`}
        camera={{ position: [0, 0.35, 3.3], fov: 38 }}
        dpr={[1, 2]}
        gl={{ antialias: true, alpha: true }}
        frameloop={reduce ? 'demand' : 'always'}
        style={{ width: '100%', height, touchAction: 'none', cursor: hover >= 0 ? 'pointer' : 'grab' }}
      >
        {palette && (
          <>
            {/* atmosphere + body */}
            <mesh scale={1.18}><sphereGeometry args={[1, 48, 32]} /><meshBasicMaterial color={palette.accent} transparent opacity={0.05} side={THREE.BackSide} depthWrite={false} /></mesh>
            <mesh><sphereGeometry args={[0.995, 48, 32]} /><meshBasicMaterial color={palette.accent} transparent opacity={0.07} depthWrite={false} /></mesh>
            <mesh><sphereGeometry args={[1, 24, 16]} /><meshBasicMaterial color={palette.border} wireframe transparent opacity={0.28} depthWrite={false} /></mesh>
            {arcs.map((e, i) => (
              <QuadraticBezierLine key={i} start={e.a} end={e.b} mid={e.c} color={palette.accent} lineWidth={0.8} transparent opacity={0.28} />
            ))}
            {nodes.map((n, i) => {
              const p = placed.get(n.id)!;
              const r = (0.012 + 0.011 * Math.min(2.5, n.size ?? 1)) * (hover === i ? 1.8 : 1);
              return (
                <mesh key={n.id} position={p} onPointerOver={(e) => { e.stopPropagation(); setHover(i); }} onPointerOut={() => setHover((h) => (h === i ? -1 : h))} onClick={(e) => { e.stopPropagation(); onNodeClick?.(n); }}>
                  <sphereGeometry args={[r, 12, 12]} />
                  <meshBasicMaterial color={palette.nodes[i]} />
                </mesh>
              );
            })}
            {hover >= 0 && nodes[hover] && (
              <Html position={placed.get(nodes[hover].id)!.clone().multiplyScalar(1.06)} style={{ pointerEvents: 'none' }}>
                <div className="max-w-[240px] -translate-y-6 truncate rounded border border-theme bg-[var(--surface)] px-2 py-1 text-xs text-text-primary shadow whitespace-nowrap">{nodes[hover].label}</div>
              </Html>
            )}
            <OrbitControls enablePan={false} enableZoom={false} autoRotate={!reduce} autoRotateSpeed={0.6} minPolarAngle={0.5} maxPolarAngle={Math.PI - 0.5} />
          </>
        )}
      </Canvas>
      <span className="sr-only">{summary ?? `${nodes.length} nodes, ${edges.length} links`}</span>
    </div>
  );
}
