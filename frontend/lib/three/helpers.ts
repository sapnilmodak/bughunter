import * as THREE from 'three';

/**
 * Create a basic Three.js scene with lighting
 */
export function createScene(): THREE.Scene {
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x0a0a0f);

  // Ambient light
  const ambientLight = new THREE.AmbientLight(0xffffff, 0.5);
  scene.add(ambientLight);

  // Directional light
  const directionalLight = new THREE.DirectionalLight(0x00ffff, 0.8);
  directionalLight.position.set(5, 5, 5);
  scene.add(directionalLight);

  // Point light for neon effect
  const pointLight = new THREE.PointLight(0x00ffff, 1, 100);
  pointLight.position.set(0, 0, 0);
  scene.add(pointLight);

  return scene;
}

/**
 * Create camera with default settings
 */
export function createCamera(width: number, height: number): THREE.PerspectiveCamera {
  const camera = new THREE.PerspectiveCamera(75, width / height, 0.1, 1000);
  camera.position.set(0, 0, 10);
  return camera;
}

/**
 * Create neon material
 */
export function createNeonMaterial(color: number = 0x00ffff): THREE.MeshStandardMaterial {
  return new THREE.MeshStandardMaterial({
    color,
    emissive: color,
    emissiveIntensity: 0.5,
    metalness: 0.8,
    roughness: 0.2,
  });
}

/**
 * Create glow effect
 */
export function createGlowMesh(
  geometry: THREE.BufferGeometry,
  color: number = 0x00ffff
): THREE.Mesh {
  const material = new THREE.MeshBasicMaterial({
    color,
    transparent: true,
    opacity: 0.3,
    side: THREE.BackSide,
  });
  const glow = new THREE.Mesh(geometry, material);
  glow.scale.multiplyScalar(1.1);
  return glow;
}

