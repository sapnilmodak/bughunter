'use client';

import { useEffect, useRef } from 'react';
import { motion } from 'framer-motion';
import { SEVERITY_HEX } from '@/lib/theme/severity';

interface RiskGaugeProps {
  value: number; // 0-100
  size?: number;
  className?: string;
}

export function RiskGauge({ value, size = 200, className }: RiskGaugeProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    // Validate size is a finite positive number
    const safeSize = isFinite(size) && size > 0 ? size : 200;
    
    const centerX = safeSize / 2;
    const centerY = safeSize / 2;
    const radius = safeSize * 0.35;
    const lineWidth = safeSize * 0.08;

    // Validate all calculated values are finite
    if (!isFinite(centerX) || !isFinite(centerY) || !isFinite(radius) || !isFinite(lineWidth)) {
      return;
    }

    // Clear canvas
    ctx.clearRect(0, 0, safeSize, safeSize);

    // Draw background arc
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, Math.PI, 0);
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.1)';
    ctx.lineWidth = lineWidth;
    ctx.stroke();

    // Draw value arc
    const safeValue = isNaN(value) ? 0 : Math.max(0, Math.min(100, value));
    const angle = (safeValue / 100) * Math.PI;
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, Math.PI, Math.PI - angle);
    ctx.strokeStyle =
      value >= 80
        ? SEVERITY_HEX.critical
        : value >= 60
        ? SEVERITY_HEX.high
        : value >= 40
        ? SEVERITY_HEX.medium
        : SEVERITY_HEX.low;
    ctx.lineWidth = lineWidth;
    ctx.lineCap = 'round';
    ctx.stroke();

    // Draw needle
    const needleAngle = Math.PI - angle;
    const needleLength = radius * 0.7;
    const needleX = centerX + Math.cos(needleAngle) * needleLength;
    const needleY = centerY - Math.sin(needleAngle) * needleLength;

    ctx.beginPath();
    ctx.moveTo(centerX, centerY);
    ctx.lineTo(needleX, needleY);
    ctx.strokeStyle = '#2dd4bf';
    ctx.lineWidth = 3;
    ctx.stroke();

    // Draw center dot
    ctx.beginPath();
    ctx.arc(centerX, centerY, 6, 0, Math.PI * 2);
    ctx.fillStyle = '#2dd4bf';
    ctx.fill();
  }, [value, size]);

  const safeSize = isFinite(size) && size > 0 ? size : 200;
  
  return (
    <div className={`relative ${className}`} style={{ width: safeSize, height: safeSize }}>
      <canvas ref={canvasRef} width={safeSize} height={safeSize} className="w-full h-full" />
      <div className="absolute inset-0 flex items-center justify-center">
        <div className="text-center">
          <motion.div
            initial={{ scale: 0 }}
            animate={{ scale: 1 }}
            transition={{ type: 'spring', stiffness: 200 }}
            className="text-4xl font-heading text-text-primary"
          >
            {value}
          </motion.div>
          <div className="text-sm text-text-secondary">Risk Score</div>
        </div>
      </div>
    </div>
  );
}

