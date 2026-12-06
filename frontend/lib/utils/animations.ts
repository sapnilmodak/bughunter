/**
 * Animation utilities and constants
 */

export const animationDurations = {
  fast: 150,
  normal: 300,
  slow: 500,
} as const;

export const easingFunctions = {
  easeInOut: 'cubic-bezier(0.4, 0, 0.2, 1)',
  easeOut: 'cubic-bezier(0, 0, 0.2, 1)',
  easeIn: 'cubic-bezier(0.4, 0, 1, 1)',
  spring: 'cubic-bezier(0.68, -0.55, 0.265, 1.55)',
} as const;

/**
 * Stagger delay for list animations
 */
export const staggerDelay = 50; // milliseconds

/**
 * Generate stagger delay for list items
 */
export function getStaggerDelay(index: number): number {
  return index * staggerDelay;
}

/**
 * Common animation variants for Framer Motion
 */
export const fadeIn = {
  initial: { opacity: 0 },
  animate: { opacity: 1 },
  exit: { opacity: 0 },
};

export const slideUp = {
  initial: { opacity: 0, y: 20 },
  animate: { opacity: 1, y: 0 },
  exit: { opacity: 0, y: -20 },
};

export const slideDown = {
  initial: { opacity: 0, y: -20 },
  animate: { opacity: 1, y: 0 },
  exit: { opacity: 0, y: 20 },
};

export const scaleIn = {
  initial: { opacity: 0, scale: 0.9 },
  animate: { opacity: 1, scale: 1 },
  exit: { opacity: 0, scale: 0.9 },
};

export const neonPulse = {
  animate: {
    boxShadow: [
      '0 0 20px rgba(0, 255, 255, 0.5)',
      '0 0 40px rgba(0, 255, 255, 0.8)',
      '0 0 20px rgba(0, 255, 255, 0.5)',
    ],
  },
  transition: {
    duration: 2,
    repeat: Infinity,
    ease: 'easeInOut',
  },
};

