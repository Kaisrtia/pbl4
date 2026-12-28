import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';

/**
 * CyberSec God-View — 3D Isometric Digital Twin Engine (WareTrack / dilum.dev inspired)
 * Runs 100% offline via vendored Three.js + OrbitControls.
 * Exposes window.CyberTopology3D for clean integration with app.js and instant 3D/2D toggling.
 */

const NODE_POS = {
  client: new THREE.Vector3(-5.6, 0, -1.1),
  server: new THREE.Vector3(4.8, 0, -0.7),
  hacker: new THREE.Vector3(-0.8, 0, 4.6),
};

const SHIELD_SPECS = {
  L1: { radius: 3.35, color: 0x10b981, hex: '#10B981', label: 'L1', baseOpacity: 0.11, wireOpacity: 0.22, angle: Math.PI * 0.78 },
  L2: { radius: 2.58, color: 0xd97706, hex: '#D97706', label: 'L2', baseOpacity: 0.13, wireOpacity: 0.24, angle: Math.PI * 0.96 },
  L3: { radius: 1.88, color: 0x1d4ed8, hex: '#1D4ED8', label: 'L3', baseOpacity: 0.15, wireOpacity: 0.26, angle: Math.PI * 1.14 },
};

const CAMERA_PRESETS = {
  iso: { pos: new THREE.Vector3(-12.5, 13.8, 15.2), target: new THREE.Vector3(0.0, 0.55, 0.45), zoom: 1.02 },
  top: { pos: new THREE.Vector3(0.0, 24.0, 2.2), target: new THREE.Vector3(0.0, 0.2, 0.5), zoom: 0.92 },
  target: { pos: new THREE.Vector3(-1.8, 7.6, 8.0), target: new THREE.Vector3(4.8, 1.0, -0.7), zoom: 1.48 },
};

const MAX_3D_PARTICLES = 96;
const MAX_3D_SPARKS = 80;
const MAX_3D_RIPPLES = 16;
const MAX_3D_LABELS = 12;

function createGlowTexture(colorStr) {
  const c = document.createElement('canvas');
  c.width = 64;
  c.height = 64;
  const g = c.getContext('2d');
  const grad = g.createRadialGradient(32, 32, 3, 32, 32, 30);
  grad.addColorStop(0, '#FFFFFF');
  grad.addColorStop(0.28, colorStr);
  grad.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = grad;
  g.fillRect(0, 0, 64, 64);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function createScreenTexture(variant) {
  const c = document.createElement('canvas');
  c.width = 256;
  c.height = 160;
  const g = c.getContext('2d');

  if (variant === 'client') {
    g.fillStyle = '#EFF6FF';
    g.fillRect(0, 0, 256, 160);
    // Header bar
    g.fillStyle = '#1D4ED8';
    g.fillRect(0, 0, 256, 24);
    g.fillStyle = '#FFFFFF';
    g.fillRect(10, 8, 56, 8);
    g.fillStyle = '#34D399';
    g.beginPath();
    g.arc(238, 12, 4, 0, Math.PI * 2);
    g.fill();
    // Telemetry cards
    g.fillStyle = '#FFFFFF';
    g.fillRect(12, 34, 110, 50);
    g.fillRect(132, 34, 112, 50);
    g.fillRect(12, 94, 232, 54);
    // Bar chart
    const bars = [26, 38, 22, 42, 31, 45, 34, 28];
    bars.forEach((h, idx) => {
      g.fillStyle = idx % 3 === 0 ? '#2563EB' : '#60A5FA';
      g.fillRect(22 + idx * 11, 78 - h * 0.85, 7, h * 0.85);
    });
    // Sparkline
    g.strokeStyle = '#10B981';
    g.lineWidth = 3;
    g.beginPath();
    g.moveTo(22, 134);
    g.lineTo(56, 118);
    g.lineTo(94, 126);
    g.lineTo(132, 108);
    g.lineTo(175, 116);
    g.lineTo(230, 104);
    g.stroke();
    // Status rows
    g.fillStyle = '#94A3B8';
    g.fillRect(142, 46, 70, 6);
    g.fillStyle = '#2563EB';
    g.fillRect(142, 60, 88, 8);
    g.fillStyle = '#10B981';
    g.fillRect(142, 72, 48, 6);
  } else {
    // Adversary dark terminal
    g.fillStyle = '#0F172A';
    g.fillRect(0, 0, 256, 160);
    g.fillStyle = '#1E293B';
    g.fillRect(0, 0, 256, 20);
    g.fillStyle = '#EF4444';
    g.beginPath();
    g.arc(14, 10, 4, 0, Math.PI * 2);
    g.fill();
    g.fillStyle = '#F59E0B';
    g.beginPath();
    g.arc(28, 10, 4, 0, Math.PI * 2);
    g.fill();
    const lines = [
      { w: 128, c: '#F87171' },
      { w: 176, c: '#94A3B8' },
      { w: 96, c: '#FBBF24' },
      { w: 194, c: '#EF4444' },
      { w: 140, c: '#64748B' },
      { w: 162, c: '#F87171' },
      { w: 112, c: '#F59E0B' },
      { w: 184, c: '#94A3B8' },
    ];
    lines.forEach((ln, i) => {
      g.fillStyle = ln.c;
      g.fillRect(14, 30 + i * 15, ln.w, 6);
    });
  }

  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function createFloorGridTexture() {
  const size = 512;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const g = c.getContext('2d');
  g.fillStyle = '#F7FAFE';
  g.fillRect(0, 0, size, size);

  // Subtle architectural tile lines (WareTrack floor look)
  g.strokeStyle = 'rgba(148, 163, 184, 0.22)';
  g.lineWidth = 1.5;
  const step = 64;
  for (let i = 0; i <= size; i += step) {
    g.beginPath();
    g.moveTo(i, 0);
    g.lineTo(i, size);
    g.stroke();
    g.beginPath();
    g.moveTo(0, i);
    g.lineTo(size, i);
    g.stroke();
  }
  // Tiny subtle crosshairs at major intersections
  g.strokeStyle = 'rgba(59, 130, 246, 0.25)';
  g.lineWidth = 2;
  for (let y = 0; y <= size; y += 256) {
    for (let x = 0; x <= size; x += 256) {
      g.beginPath();
      g.moveTo(x - 6, y);
      g.lineTo(x + 6, y);
      g.moveTo(x, y - 6);
      g.lineTo(x, y + 6);
      g.stroke();
    }
  }
  const tex = new THREE.CanvasTexture(c);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(6, 6);
  tex.anisotropy = 8;
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function createDashedRing(radius, colorHex, segments = 48) {
  const pts = [];
  for (let i = 0; i <= segments; i++) {
    const a = (i / segments) * Math.PI * 2;
    pts.push(new THREE.Vector3(Math.cos(a) * radius, 0.04, Math.sin(a) * radius));
  }
  const geo = new THREE.BufferGeometry().setFromPoints(pts);
  const mat = new THREE.LineDashedMaterial({
    color: colorHex,
    dashSize: 0.26,
    gapSize: 0.2,
    transparent: true,
    opacity: 0.34,
  });
  const line = new THREE.Line(geo, mat);
  line.computeLineDistances();
  return line;
}

export class CyberTopology3DEngine {
  constructor() {
    this.initialized = false;
    this.supported = false;
    this.active = false;
    this.wrapper = null;
    this.hostEl = null;
    this.overlayEl = null;
    this.hooks = null;

    this.scene = null;
    this.camera = null;
    this.renderer = null;
    this.controls = null;
    this.frustumSize = 14.2;

    this.rafId = null;
    this.clock = new THREE.Clock();
    this.elapsed = 0;

    // Camera animation state
    this.camTween = null;
    this.autoOrbit = false;
    this.activePreset = 'iso';

    // Scene actors
    this.clientGroup = null;
    this.serverGroup = null;
    this.hackerGroup = null;
    this.serverFans = [];
    this.serverBladeLeds = [];
    this.serverAlertBeacon = null;
    this.serverAlertLight = null;
    this.hackerBeaconOrb = null;
    this.hackerRadarRing = null;
    this.clientStatusLed = null;

    // Shields
    this.shields = {};
    this.shieldLabelEls = {};

    // Links
    this.linkGroup = null;
    this.normalLinksGroup = null;
    this.mitmLinksGroup = null;
    this.shellLinkGroup = null;
    this.shellTubeMesh = null;
    this.shellPulseBeads = [];
    this.shellIsSshChain = true;
    this.linkBadgeEls = {};

    // Dynamic entities
    this.particles = [];
    this.sparks = [];
    this.ripples = [];
    this.floatingLabels = [];
    this.particleGroup = null;
    this.sparkGroup = null;
    this.rippleGroup = null;

    // Shared geometries & materials
    this.sphereGeo = null;
    this.sparkGeo = null;
    this.glowTextures = {};
    this.tmpVec = new THREE.Vector3();

    // Perf tracking
    this.frameCount = 0;
    this.lastFpsCheck = performance.now();
  }

  init(wrapperEl, hooks) {
    if (this.initialized) return this.supported;
    this.wrapper = wrapperEl;
    this.hooks = hooks;
    this.initialized = true;

    try {
      const testCanvas = document.createElement('canvas');
      const gl = testCanvas.getContext('webgl2') || testCanvas.getContext('webgl');
      if (!gl) {
        this.supported = false;
        return false;
      }
    } catch (_err) {
      this.supported = false;
      return false;
    }

    this.hostEl = document.getElementById('topology-3d-host');
    this.overlayEl = document.getElementById('topology-3d-overlay');
    if (!this.hostEl || !this.overlayEl) {
      this.supported = false;
      return false;
    }

    try {
      this._buildRendererAndScene();
      this._buildLightingAndEnvironment();
      this._buildClientNode();
      this._buildServerNode();
      this._buildHackerNode();
      this._buildShieldDomes();
      this._buildNetworkConduits();
      this._buildDynamicPools();
      this._bindCameraToolbar();
      this.supported = true;
      return true;
    } catch (err) {
      console.error('[CyberTopology3D] Initialization failed, falling back to 2D:', err);
      this.supported = false;
      return false;
    }
  }

  _buildRendererAndScene() {
    this.scene = new THREE.Scene();
    this.scene.background = new THREE.Color('#EEF4FB');
    this.scene.fog = new THREE.Fog('#EEF4FB', 28, 56);

    const w = Math.max(1, this.wrapper.clientWidth);
    const h = Math.max(1, this.wrapper.clientHeight);
    const aspect = w / h;

    this.camera = new THREE.OrthographicCamera(
      (-this.frustumSize * aspect) / 2,
      (this.frustumSize * aspect) / 2,
      this.frustumSize / 2,
      -this.frustumSize / 2,
      0.1,
      120,
    );
    this.camera.position.copy(CAMERA_PRESETS.iso.pos);
    this.camera.zoom = CAMERA_PRESETS.iso.zoom;
    this.camera.updateProjectionMatrix();

    this.renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: false,
      powerPreference: 'high-performance',
    });
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    this.renderer.setSize(w, h, false);
    this.renderer.shadowMap.enabled = true;
    this.renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.06;
    this.renderer.domElement.className = 'topology-3d-canvas';

    this.hostEl.innerHTML = '';
    this.hostEl.appendChild(this.renderer.domElement);

    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.target.copy(CAMERA_PRESETS.iso.target);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.08;
    this.controls.enableRotate = true;
    this.controls.enableZoom = true;
    this.controls.enablePan = true;
    this.controls.minPolarAngle = 0.22;
    this.controls.maxPolarAngle = Math.PI / 2 - 0.14;
    this.controls.minZoom = 0.58;
    this.controls.maxZoom = 2.45;
    this.controls.screenSpacePanning = true;
    this.controls.update();

    // Cancel camera preset tween & dismiss subtle hint on manual drag/wheel
    this.controls.addEventListener('start', () => {
      this.camTween = null;
      const hint = document.getElementById('topo-3d-hint');
      if (hint) hint.classList.add('is-faded');
    });
  }

  _buildLightingAndEnvironment() {
    // WareTrack daylight studio lighting
    const hemi = new THREE.HemisphereLight('#FFFFFF', '#CBD5E1', 1.15);
    hemi.position.set(0, 20, 0);
    this.scene.add(hemi);

    const sun = new THREE.DirectionalLight('#FFFDF8', 1.32);
    sun.position.set(-10, 18, 12);
    sun.castShadow = true;
    sun.shadow.mapSize.width = 2048;
    sun.shadow.mapSize.height = 2048;
    sun.shadow.camera.near = 2;
    sun.shadow.camera.far = 52;
    const d = 14;
    sun.shadow.camera.left = -d;
    sun.shadow.camera.right = d;
    sun.shadow.camera.top = d;
    sun.shadow.camera.bottom = -d;
    sun.shadow.bias = -0.0005;
    sun.shadow.radius = 2.6;
    this.scene.add(sun);

    const rim = new THREE.DirectionalLight('#93C5FD', 0.48);
    rim.position.set(14, 9, -12);
    this.scene.add(rim);

    // Infinite soft floor receiver + raised architectural diorama slab
    const outerFloor = new THREE.Mesh(
      new THREE.PlaneGeometry(90, 90),
      new THREE.MeshStandardMaterial({ color: '#EEF4FB', roughness: 0.96, metalness: 0.0 }),
    );
    outerFloor.rotation.x = -Math.PI / 2;
    outerFloor.position.y = -0.18;
    this.scene.add(outerFloor);

    const gridTex = createFloorGridTexture();
    const slab = new THREE.Mesh(
      new THREE.BoxGeometry(20.5, 0.22, 14.8),
      [
        new THREE.MeshStandardMaterial({ color: '#DCE6F5', roughness: 0.8 }),
        new THREE.MeshStandardMaterial({ color: '#DCE6F5', roughness: 0.8 }),
        new THREE.MeshStandardMaterial({ map: gridTex, roughness: 0.88, metalness: 0.02 }),
        new THREE.MeshStandardMaterial({ color: '#CBD5E1', roughness: 0.9 }),
        new THREE.MeshStandardMaterial({ color: '#CBD5E1', roughness: 0.8 }),
        new THREE.MeshStandardMaterial({ color: '#CBD5E1', roughness: 0.8 }),
      ],
    );
    slab.position.set(0.0, -0.11, 0.9);
    slab.receiveShadow = true;
    this.scene.add(slab);

    // Subtle paved floor lane strip connecting Client <-> Target (WareTrack roadway vibe)
    const laneMat = new THREE.MeshStandardMaterial({
      color: '#E6EFFA',
      roughness: 0.9,
      metalness: 0.0,
    });
    const mainLane = new THREE.Mesh(new THREE.BoxGeometry(10.6, 0.02, 1.3), laneMat);
    mainLane.position.set(-0.4, 0.01, -0.9);
    mainLane.rotation.y = -0.038;
    mainLane.receiveShadow = true;
    this.scene.add(mainLane);

    // Subtle decorative perimeter corner bollards on the diorama slab
    const markerMat = new THREE.MeshStandardMaterial({ color: '#94A3B8', roughness: 0.5, metalness: 0.2 });
    const corners = [
      [-9.7, -6.0],
      [9.7, -6.0],
      [-9.7, 7.8],
      [9.7, 7.8],
    ];
    for (const [cx, cz] of corners) {
      const m = new THREE.Mesh(new THREE.BoxGeometry(0.18, 0.06, 0.18), markerMat);
      m.position.set(cx, 0.03, cz);
      this.scene.add(m);
    }
  }

  _buildClientNode() {
    const g = new THREE.Group();
    g.position.copy(NODE_POS.client);

    const whiteMat = new THREE.MeshStandardMaterial({ color: '#FFFFFF', roughness: 0.45, metalness: 0.08 });
    const slateMat = new THREE.MeshStandardMaterial({ color: '#E2E8F0', roughness: 0.55, metalness: 0.12 });
    const darkMat = new THREE.MeshStandardMaterial({ color: '#1E293B', roughness: 0.5, metalness: 0.25 });
    const accentMat = new THREE.MeshStandardMaterial({ color: '#2563EB', roughness: 0.35, metalness: 0.15 });

    // Raised octagonal-look plinth pad
    const plinth = new THREE.Mesh(new THREE.BoxGeometry(2.75, 0.22, 2.35), slateMat);
    plinth.position.y = 0.11;
    plinth.castShadow = true;
    plinth.receiveShadow = true;
    g.add(plinth);

    const plinthTop = new THREE.Mesh(new THREE.BoxGeometry(2.55, 0.04, 2.15), whiteMat);
    plinthTop.position.y = 0.24;
    plinthTop.receiveShadow = true;
    g.add(plinthTop);

    // Front blue accent bar on plinth
    const frontStrip = new THREE.Mesh(new THREE.BoxGeometry(1.4, 0.05, 0.06), accentMat);
    frontStrip.position.set(0, 0.14, 1.18);
    g.add(frontStrip);

    // Workstation desk / dock base
    const dock = new THREE.Mesh(new THREE.BoxGeometry(1.72, 0.14, 1.12), whiteMat);
    dock.position.set(0, 0.33, 0.18);
    dock.castShadow = true;
    dock.receiveShadow = true;
    g.add(dock);

    // Keyboard deck on dock
    const kb = new THREE.Mesh(
      new THREE.BoxGeometry(1.32, 0.04, 0.54),
      new THREE.MeshStandardMaterial({ color: '#CBD5E1', roughness: 0.6 }),
    );
    kb.position.set(0, 0.42, 0.32);
    g.add(kb);

    // Subtle key rows
    const keyMat = new THREE.MeshStandardMaterial({ color: '#64748B', roughness: 0.7 });
    for (let r = 0; r < 3; r++) {
      const row = new THREE.Mesh(new THREE.BoxGeometry(1.16, 0.025, 0.09), keyMat);
      row.position.set(0, 0.445, 0.18 + r * 0.14);
      g.add(row);
    }

    // Monitor stand + back chassis
    const stand = new THREE.Mesh(new THREE.BoxGeometry(0.32, 0.44, 0.14), slateMat);
    stand.position.set(0, 0.58, -0.34);
    stand.castShadow = true;
    g.add(stand);

    const screenBezel = new THREE.Mesh(new THREE.BoxGeometry(1.76, 1.06, 0.12), darkMat);
    screenBezel.position.set(0, 1.04, -0.26);
    screenBezel.rotation.x = -0.08;
    screenBezel.castShadow = true;
    g.add(screenBezel);

    // White aluminum shell back (WareTrack industrial design touch)
    const screenBack = new THREE.Mesh(new THREE.BoxGeometry(1.8, 1.1, 0.06), whiteMat);
    screenBack.position.set(0, 1.04, -0.32);
    screenBack.rotation.x = -0.08;
    screenBack.castShadow = true;
    g.add(screenBack);

    const screenFace = new THREE.Mesh(
      new THREE.PlaneGeometry(1.62, 0.92),
      new THREE.MeshBasicMaterial({ map: createScreenTexture('client') }),
    );
    screenFace.position.set(0, 1.04, -0.195);
    screenFace.rotation.x = -0.08;
    g.add(screenFace);

    // Compact tower / mini-PC beside laptop
    const miniPc = new THREE.Mesh(new THREE.BoxGeometry(0.42, 0.62, 0.82), whiteMat);
    miniPc.position.set(-1.02, 0.57, -0.1);
    miniPc.castShadow = true;
    miniPc.receiveShadow = true;
    g.add(miniPc);

    const ledMat = new THREE.MeshStandardMaterial({
      color: '#10B981',
      emissive: '#10B981',
      emissiveIntensity: 1.4,
      roughness: 0.2,
    });
    this.clientStatusLed = new THREE.Mesh(new THREE.SphereGeometry(0.065, 12, 12), ledMat);
    this.clientStatusLed.position.set(-1.02, 0.78, 0.32);
    g.add(this.clientStatusLed);

    // Orient slightly toward center-right
    g.rotation.y = 0.28;
    this.scene.add(g);
    this.clientGroup = g;
  }

  _buildServerNode() {
    const g = new THREE.Group();
    g.position.copy(NODE_POS.server);

    // WareTrack cobalt-blue & white data-center hub aesthetic
    const cobaltMat = new THREE.MeshStandardMaterial({ color: '#2563EB', roughness: 0.36, metalness: 0.14 });
    const deepCobaltMat = new THREE.MeshStandardMaterial({ color: '#1D4ED8', roughness: 0.42, metalness: 0.18 });
    const whiteMat = new THREE.MeshStandardMaterial({ color: '#F8FAFC', roughness: 0.42, metalness: 0.08 });
    const slateMat = new THREE.MeshStandardMaterial({ color: '#DBEAFE', roughness: 0.5, metalness: 0.1 });
    const darkRackMat = new THREE.MeshStandardMaterial({ color: '#0F172A', roughness: 0.55, metalness: 0.35 });

    // Raised data-center plinth
    const base = new THREE.Mesh(new THREE.BoxGeometry(3.0, 0.24, 2.7), slateMat);
    base.position.y = 0.12;
    base.castShadow = true;
    base.receiveShadow = true;
    g.add(base);

    const padTop = new THREE.Mesh(new THREE.BoxGeometry(2.76, 0.05, 2.46), whiteMat);
    padTop.position.y = 0.26;
    padTop.receiveShadow = true;
    g.add(padTop);

    // Cobalt edge trim
    const trim = new THREE.Mesh(new THREE.BoxGeometry(2.84, 0.06, 0.08), cobaltMat);
    trim.position.set(0, 0.15, 1.35);
    g.add(trim);

    // Twin Server Rack Cabinets (Primary ElectroShop + Telemetry/DB Cabinet)
    const rackOffsets = [-0.62, 0.62];
    this.serverBladeLeds = [];
    this.serverFans = [];

    for (const rx of rackOffsets) {
      // Main white cabinet shell
      const shell = new THREE.Mesh(new THREE.BoxGeometry(1.06, 2.15, 1.34), whiteMat);
      shell.position.set(rx, 1.36, 0);
      shell.castShadow = true;
      shell.receiveShadow = true;
      g.add(shell);

      // Signature WareTrack Cobalt Top Cap
      const roof = new THREE.Mesh(new THREE.BoxGeometry(1.12, 0.18, 1.4), cobaltMat);
      roof.position.set(rx, 2.49, 0);
      roof.castShadow = true;
      g.add(roof);

      // Front dark rack recess
      const frontRecess = new THREE.Mesh(new THREE.BoxGeometry(0.88, 1.84, 0.08), darkRackMat);
      frontRecess.position.set(rx, 1.34, 0.65);
      g.add(frontRecess);

      // 5 Server Blades + Animated Status LEDs per cabinet
      for (let b = 0; b < 5; b++) {
        const by = 0.62 + b * 0.35;
        const blade = new THREE.Mesh(
          new THREE.BoxGeometry(0.8, 0.24, 0.07),
          new THREE.MeshStandardMaterial({ color: '#1E293B', roughness: 0.45, metalness: 0.4 }),
        );
        blade.position.set(rx, by, 0.68);
        g.add(blade);

        // Glowing progress / activity bar on each blade
        const barColor = b === 4 ? 0x3b82f6 : 0x10b981;
        const ledMat = new THREE.MeshStandardMaterial({
          color: barColor,
          emissive: barColor,
          emissiveIntensity: 1.2,
          roughness: 0.2,
        });
        const led = new THREE.Mesh(new THREE.BoxGeometry(0.11, 0.07, 0.04), ledMat);
        led.position.set(rx - 0.28, by, 0.72);
        g.add(led);
        this.serverBladeLeds.push({ mesh: led, mat: ledMat, index: b, baseColor: barColor });

        // Metallic drive vent stripe
        const vent = new THREE.Mesh(
          new THREE.BoxGeometry(0.42, 0.04, 0.03),
          new THREE.MeshStandardMaterial({ color: '#64748B', roughness: 0.4, metalness: 0.5 }),
        );
        vent.position.set(rx + 0.1, by, 0.72);
        g.add(vent);
      }

      // Side cobalt intake louvers
      for (let s = 0; s < 3; s++) {
        const louver = new THREE.Mesh(new THREE.BoxGeometry(0.04, 0.22, 0.82), deepCobaltMat);
        louver.position.set(rx + (rx > 0 ? 0.54 : -0.54), 0.9 + s * 0.44, 0);
        g.add(louver);
      }

      // Rooftop cooling fan housing + spinning cross blade
      const fanRim = new THREE.Mesh(
        new THREE.CylinderGeometry(0.32, 0.34, 0.08, 20),
        new THREE.MeshStandardMaterial({ color: '#E2E8F0', roughness: 0.45 }),
      );
      fanRim.position.set(rx, 2.61, 0);
      g.add(fanRim);

      const fanGroup = new THREE.Group();
      fanGroup.position.set(rx, 2.66, 0);
      const bladeMat = new THREE.MeshStandardMaterial({ color: '#1E293B', roughness: 0.4, metalness: 0.3 });
      const b1 = new THREE.Mesh(new THREE.BoxGeometry(0.5, 0.02, 0.09), bladeMat);
      const b2 = new THREE.Mesh(new THREE.BoxGeometry(0.09, 0.02, 0.5), bladeMat);
      fanGroup.add(b1, b2);
      g.add(fanGroup);
      this.serverFans.push(fanGroup);
    }

    // Center overhead alert beacon bridge between the twin racks
    const bridge = new THREE.Mesh(new THREE.BoxGeometry(0.55, 0.14, 0.44), deepCobaltMat);
    bridge.position.set(0, 2.52, 0);
    g.add(bridge);

    const beaconMat = new THREE.MeshStandardMaterial({
      color: '#10B981',
      emissive: '#10B981',
      emissiveIntensity: 0.9,
      roughness: 0.2,
    });
    this.serverAlertBeacon = new THREE.Mesh(new THREE.CylinderGeometry(0.11, 0.13, 0.18, 16), beaconMat);
    this.serverAlertBeacon.position.set(0, 2.68, 0);
    g.add(this.serverAlertBeacon);

    this.serverAlertLight = new THREE.PointLight('#EF4444', 0, 7);
    this.serverAlertLight.position.set(0, 3.1, 0);
    g.add(this.serverAlertLight);

    // Orient slightly toward center-left
    g.rotation.y = -0.34;
    this.scene.add(g);
    this.serverGroup = g;
  }

  _buildHackerNode() {
    const g = new THREE.Group();
    g.position.copy(NODE_POS.hacker);

    const padMat = new THREE.MeshStandardMaterial({ color: '#E2E8F0', roughness: 0.6, metalness: 0.1 });
    const darkChassis = new THREE.MeshStandardMaterial({ color: '#1E293B', roughness: 0.45, metalness: 0.25 });
    const midSlate = new THREE.MeshStandardMaterial({ color: '#334155', roughness: 0.5, metalness: 0.2 });
    const roseAccent = new THREE.MeshStandardMaterial({ color: '#E11D48', roughness: 0.35, metalness: 0.15 });
    const softRose = new THREE.MeshStandardMaterial({ color: '#FECDD3', roughness: 0.5, metalness: 0.05 });

    // Raised platform with crisp rose warning edge
    const pad = new THREE.Mesh(new THREE.BoxGeometry(2.65, 0.2, 2.15), padMat);
    pad.position.y = 0.1;
    pad.castShadow = true;
    pad.receiveShadow = true;
    g.add(pad);

    const padTop = new THREE.Mesh(new THREE.BoxGeometry(2.45, 0.04, 1.95), softRose);
    padTop.position.y = 0.22;
    padTop.receiveShadow = true;
    g.add(padTop);

    const warnBar = new THREE.Mesh(new THREE.BoxGeometry(1.7, 0.05, 0.07), roseAccent);
    warnBar.position.set(0, 0.13, 1.08);
    g.add(warnBar);

    // Tactical Adversary Console Base
    const rigBase = new THREE.Mesh(new THREE.BoxGeometry(1.88, 0.52, 1.18), darkChassis);
    rigBase.position.set(0, 0.5, 0);
    rigBase.castShadow = true;
    rigBase.receiveShadow = true;
    g.add(rigBase);

    const rigTop = new THREE.Mesh(new THREE.BoxGeometry(1.76, 0.08, 1.06), midSlate);
    rigTop.position.set(0, 0.78, 0);
    g.add(rigTop);

    // Front crimson trim line
    const frontLedStrip = new THREE.Mesh(
      new THREE.BoxGeometry(1.4, 0.06, 0.04),
      new THREE.MeshStandardMaterial({ color: '#F43F5E', emissive: '#E11D48', emissiveIntensity: 0.9 }),
    );
    frontLedStrip.position.set(0, 0.56, 0.6);
    g.add(frontLedStrip);

    // Dual angled hacker terminal screens
    const termTex = createScreenTexture('hacker');
    for (const sx of [-0.46, 0.46]) {
      const bezel = new THREE.Mesh(new THREE.BoxGeometry(0.84, 0.58, 0.08), darkChassis);
      bezel.position.set(sx, 1.12, -0.18);
      bezel.rotation.y = sx < 0 ? 0.18 : -0.18;
      bezel.rotation.x = -0.12;
      bezel.castShadow = true;
      g.add(bezel);

      const face = new THREE.Mesh(
        new THREE.PlaneGeometry(0.74, 0.48),
        new THREE.MeshBasicMaterial({ map: termTex }),
      );
      face.position.set(sx, 1.12, -0.135);
      face.rotation.y = sx < 0 ? 0.18 : -0.18;
      face.rotation.x = -0.12;
      g.add(face);
    }

    // Rooftop comms antenna mast + glowing transmitter orb
    const mast = new THREE.Mesh(new THREE.CylinderGeometry(0.035, 0.05, 1.15, 10), darkChassis);
    mast.position.set(0.76, 1.32, -0.36);
    mast.castShadow = true;
    g.add(mast);

    const orbMat = new THREE.MeshStandardMaterial({
      color: '#64748B',
      emissive: '#EF4444',
      emissiveIntensity: 0.35,
      roughness: 0.2,
    });
    this.hackerBeaconOrb = new THREE.Mesh(new THREE.SphereGeometry(0.12, 16, 16), orbMat);
    this.hackerBeaconOrb.position.set(0.76, 1.94, -0.36);
    g.add(this.hackerBeaconOrb);

    // Expanding radar ring around antenna tip (visible during active attack)
    const radarMat = new THREE.MeshBasicMaterial({
      color: '#EF4444',
      transparent: true,
      opacity: 0,
      side: THREE.DoubleSide,
    });
    this.hackerRadarRing = new THREE.Mesh(new THREE.RingGeometry(0.18, 0.25, 24), radarMat);
    this.hackerRadarRing.rotation.x = -Math.PI / 2;
    this.hackerRadarRing.position.set(0.76, 1.94, -0.36);
    g.add(this.hackerRadarRing);

    g.rotation.y = 0.08;
    this.scene.add(g);
    this.hackerGroup = g;
  }

  _buildShieldDomes() {
    const center = NODE_POS.server;
    for (const [key, spec] of Object.entries(SHIELD_SPECS)) {
      const group = new THREE.Group();
      group.position.set(center.x, 0.02, center.z);

      // Subtle dashed floor perimeter guide (visible when shield OFF)
      const offRing = createDashedRing(spec.radius, spec.color, 56);
      group.add(offRing);

      // Translucent hemisphere shield dome (visible when shield ON)
      const domeGeo = new THREE.SphereGeometry(spec.radius, 36, 20, 0, Math.PI * 2, 0, Math.PI / 2);
      const domeMat = new THREE.MeshPhysicalMaterial({
        color: spec.color,
        transparent: true,
        opacity: 0,
        roughness: 0.15,
        metalness: 0.05,
        side: THREE.DoubleSide,
        depthWrite: false,
      });
      const domeMesh = new THREE.Mesh(domeGeo, domeMat);
      domeMesh.visible = false;
      group.add(domeMesh);

      // Geodesic lattice wireframe overlay
      const wireGeo = new THREE.SphereGeometry(spec.radius + 0.015, 20, 10, 0, Math.PI * 2, 0, Math.PI / 2);
      const wireMat = new THREE.MeshBasicMaterial({
        color: spec.color,
        wireframe: true,
        transparent: true,
        opacity: 0,
        depthWrite: false,
      });
      const wireMesh = new THREE.Mesh(wireGeo, wireMat);
      wireMesh.visible = false;
      group.add(wireMesh);

      // Glowing solid base energy ring on the floor
      const baseRingGeo = new THREE.TorusGeometry(spec.radius, 0.045, 10, 64);
      const baseRingMat = new THREE.MeshBasicMaterial({
        color: spec.color,
        transparent: true,
        opacity: 0,
      });
      const baseRing = new THREE.Mesh(baseRingGeo, baseRingMat);
      baseRing.rotation.x = Math.PI / 2;
      baseRing.position.y = 0.05;
      baseRing.visible = false;
      group.add(baseRing);

      // Floating horizontal scan ring that glides gently up/down
      const scanRingGeo = new THREE.TorusGeometry(spec.radius * 0.92, 0.022, 8, 56);
      const scanRingMat = new THREE.MeshBasicMaterial({
        color: spec.color,
        transparent: true,
        opacity: 0,
      });
      const scanRing = new THREE.Mesh(scanRingGeo, scanRingMat);
      scanRing.rotation.x = Math.PI / 2;
      scanRing.position.y = 0.45;
      scanRing.visible = false;
      group.add(scanRing);

      this.scene.add(group);

      // Floating HTML capsule badge (L1 / L2 / L3) synced via 3D projection
      const badgeEl = document.createElement('div');
      badgeEl.className = `topo-3d-pill topo-3d-shield-pill shield-pill-${key.toLowerCase()}`;
      badgeEl.textContent = spec.label;
      badgeEl.style.borderColor = spec.hex;
      badgeEl.style.display = 'none';
      this.overlayEl.appendChild(badgeEl);
      this.shieldLabelEls[key] = badgeEl;

      this.shields[key] = {
        spec,
        group,
        offRing,
        domeMesh,
        domeMat,
        wireMesh,
        wireMat,
        baseRing,
        baseRingMat,
        scanRing,
        scanRingMat,
        currentAlpha: 0,
        flash: 0,
      };
    }
  }

  _buildNetworkConduits() {
    this.linkGroup = new THREE.Group();
    this.scene.add(this.linkGroup);

    // 1. Normal mode conduits (Client <-> Target + curved Adversary -> Target)
    this.normalLinksGroup = new THREE.Group();
    this.linkGroup.add(this.normalLinksGroup);

    const cPos = NODE_POS.client;
    const sPos = NODE_POS.server;
    const hPos = NODE_POS.hacker;

    // Client -> Target primary fiber tube
    const directCurveFwd = new THREE.CatmullRomCurve3([
      new THREE.Vector3(cPos.x + 1.35, 0.08, cPos.z - 0.14),
      new THREE.Vector3((cPos.x + sPos.x) / 2, 0.08, (cPos.z + sPos.z) / 2 - 0.14),
      new THREE.Vector3(sPos.x - 1.45, 0.08, sPos.z - 0.14),
    ]);
    const directFwdMesh = new THREE.Mesh(
      new THREE.TubeGeometry(directCurveFwd, 24, 0.045, 8, false),
      new THREE.MeshStandardMaterial({ color: '#64748B', roughness: 0.4, metalness: 0.2 }),
    );
    this.normalLinksGroup.add(directFwdMesh);

    // Target -> Client return fiber tube
    const directCurveBack = new THREE.CatmullRomCurve3([
      new THREE.Vector3(sPos.x - 1.45, 0.06, sPos.z + 0.22),
      new THREE.Vector3((cPos.x + sPos.x) / 2, 0.06, (cPos.z + sPos.z) / 2 + 0.22),
      new THREE.Vector3(cPos.x + 1.35, 0.06, cPos.z + 0.22),
    ]);
    const directBackMesh = new THREE.Mesh(
      new THREE.TubeGeometry(directCurveBack, 24, 0.032, 8, false),
      new THREE.MeshStandardMaterial({ color: '#CBD5E1', roughness: 0.5 }),
    );
    this.normalLinksGroup.add(directBackMesh);

    // Adversary -> Target elbow conduit
    const atkCurve = new THREE.QuadraticBezierCurve3(
      new THREE.Vector3(hPos.x + 1.25, 0.08, hPos.z - 0.45),
      new THREE.Vector3(3.1, 0.08, 3.1),
      new THREE.Vector3(sPos.x - 0.55, 0.08, sPos.z + 1.35),
    );
    const atkTube = new THREE.Mesh(
      new THREE.TubeGeometry(atkCurve, 28, 0.04, 8, false),
      new THREE.MeshStandardMaterial({ color: '#94A3B8', roughness: 0.45, metalness: 0.15 }),
    );
    this.normalLinksGroup.add(atkTube);

    // 2. MITM bent amber relay conduits (hidden unless S2 ARP Spoofing active & L1 OFF)
    this.mitmLinksGroup = new THREE.Group();
    this.mitmLinksGroup.visible = false;
    this.linkGroup.add(this.mitmLinksGroup);

    const amberMat = new THREE.MeshStandardMaterial({
      color: '#F59E0B',
      emissive: '#D97706',
      emissiveIntensity: 0.65,
      roughness: 0.3,
    });
    const mitmLeg1 = new THREE.QuadraticBezierCurve3(
      new THREE.Vector3(cPos.x + 0.8, 0.16, cPos.z + 0.8),
      new THREE.Vector3(-4.0, 0.25, 2.7),
      new THREE.Vector3(hPos.x - 1.0, 0.16, hPos.z - 0.3),
    );
    const mitmLeg2 = new THREE.QuadraticBezierCurve3(
      new THREE.Vector3(hPos.x + 1.1, 0.16, hPos.z - 0.3),
      new THREE.Vector3(3.0, 0.25, 2.7),
      new THREE.Vector3(sPos.x - 0.7, 0.16, sPos.z + 1.1),
    );
    this.mitmLinksGroup.add(
      new THREE.Mesh(new THREE.TubeGeometry(mitmLeg1, 24, 0.07, 8, false), amberMat),
      new THREE.Mesh(new THREE.TubeGeometry(mitmLeg2, 24, 0.07, 8, false), amberMat),
    );

    // Bypassed direct dashed red line
    const bypassPts = [
      new THREE.Vector3(cPos.x + 1.4, 0.1, cPos.z),
      new THREE.Vector3(sPos.x - 1.5, 0.1, sPos.z),
    ];
    const bypassLine = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints(bypassPts),
      new THREE.LineDashedMaterial({ color: 0xdc2626, dashSize: 0.35, gapSize: 0.25, transparent: true, opacity: 0.65 }),
    );
    bypassLine.computeLineDistances();
    this.mitmLinksGroup.add(bypassLine);

    // 3. Active Shell 3D elevated crimson arc (S1 SSH Chain :22 or Reverse Shell :4444)
    this.shellLinkGroup = new THREE.Group();
    this.shellLinkGroup.visible = false;
    this.linkGroup.add(this.shellLinkGroup);

    this.shellCurve = new THREE.QuadraticBezierCurve3(
      new THREE.Vector3(hPos.x + 0.85, 1.05, hPos.z - 0.4),
      new THREE.Vector3(2.8, 3.3, 2.6),
      new THREE.Vector3(sPos.x - 0.65, 1.35, sPos.z + 0.65),
    );
    this.shellTubeMesh = new THREE.Mesh(
      new THREE.TubeGeometry(this.shellCurve, 32, 0.055, 8, false),
      new THREE.MeshStandardMaterial({
        color: '#DC2626',
        emissive: '#EF4444',
        emissiveIntensity: 0.85,
        roughness: 0.25,
      }),
    );
    this.shellLinkGroup.add(this.shellTubeMesh);

    const beadGeo = new THREE.SphereGeometry(0.13, 12, 12);
    const beadMat = new THREE.MeshBasicMaterial({ color: '#FCA5A5' });
    this.shellPulseBeads = [];
    for (let i = 0; i < 4; i++) {
      const b = new THREE.Mesh(beadGeo, beadMat);
      this.shellLinkGroup.add(b);
      this.shellPulseBeads.push({ mesh: b, offset: i * 0.25 });
    }

    // HTML overlay badges for MITM & Shell
    const makeLinkBadge = (key, cls, text) => {
      const el = document.createElement('div');
      el.className = `topo-3d-pill ${cls}`;
      el.textContent = text;
      el.style.display = 'none';
      this.overlayEl.appendChild(el);
      this.linkBadgeEls[key] = el;
    };
    makeLinkBadge('mitmBypass', 'topo-3d-pill-danger', '✕ DIRECT LINK BYPASSED');
    makeLinkBadge('mitmLeg1', 'topo-3d-pill-amber', '① MITM INTERCEPT');
    makeLinkBadge('mitmLeg2', 'topo-3d-pill-amber', '② RELAY TO TARGET');
    makeLinkBadge('shell', 'topo-3d-pill-danger', 'SSH CHAIN :22');
  }

  _buildDynamicPools() {
    this.particleGroup = new THREE.Group();
    this.sparkGroup = new THREE.Group();
    this.rippleGroup = new THREE.Group();
    this.scene.add(this.particleGroup, this.sparkGroup, this.rippleGroup);

    this.sphereGeo = new THREE.SphereGeometry(0.145, 14, 14);
    this.sparkGeo = new THREE.SphereGeometry(0.065, 8, 8);
    this.glowTextures = {
      '#10B981': createGlowTexture('rgba(16, 185, 129, 0.85)'),
      '#EF4444': createGlowTexture('rgba(239, 68, 68, 0.9)'),
      '#F59E0B': createGlowTexture('rgba(245, 158, 11, 0.9)'),
      '#D97706': createGlowTexture('rgba(217, 119, 6, 0.9)'),
      '#2563EB': createGlowTexture('rgba(37, 99, 235, 0.9)'),
    };
  }

  _bindCameraToolbar() {
    if (this._toolbarAbort) this._toolbarAbort.abort();
    this._toolbarAbort = new AbortController();
    const { signal } = this._toolbarAbort;
    const byId = (id) => document.getElementById(id);
    const on = (id, fn) => {
      const el = byId(id);
      if (el) el.addEventListener('click', fn, { signal });
    };

    on('btn-3d-zoom-in', () => this.zoomBy(1.2));
    on('btn-3d-zoom-out', () => this.zoomBy(1 / 1.2));
    on('btn-3d-preset-iso', () => this.setCameraPreset('iso'));
    on('btn-3d-preset-top', () => this.setCameraPreset('top'));
    on('btn-3d-preset-target', () => this.setCameraPreset('target'));
    on('btn-3d-orbit', () => {
      this.autoOrbit = !this.autoOrbit;
      const btn = byId('btn-3d-orbit');
      if (btn) btn.classList.toggle('is-active', this.autoOrbit);
    });
    on('btn-3d-reset', () => {
      this.autoOrbit = false;
      const btn = byId('btn-3d-orbit');
      if (btn) btn.classList.remove('is-active');
      this.setCameraPreset('iso');
    });
  }

  zoomBy(factor) {
    if (!this.camera) return;
    const nextZoom = Math.max(this.controls.minZoom, Math.min(this.controls.maxZoom, this.camera.zoom * factor));
    this.camTween = {
      startPos: this.camera.position.clone(),
      endPos: this.camera.position.clone(),
      startTarget: this.controls.target.clone(),
      endTarget: this.controls.target.clone(),
      startZoom: this.camera.zoom,
      endZoom: nextZoom,
      t: 0,
      duration: 0.26,
    };
  }

  setCameraPreset(name) {
    const preset = CAMERA_PRESETS[name] || CAMERA_PRESETS.iso;
    this.activePreset = name;
    this.camTween = {
      startPos: this.camera.position.clone(),
      endPos: preset.pos.clone(),
      startTarget: this.controls.target.clone(),
      endTarget: preset.target.clone(),
      startZoom: this.camera.zoom,
      endZoom: preset.zoom,
      t: 0,
      duration: 0.55,
    };
    for (const key of ['iso', 'top', 'target']) {
      const el = document.getElementById(`btn-3d-preset-${key}`);
      if (el) el.classList.toggle('is-active', key === name);
    }
  }

  setActive(enable) {
    if (!this.supported) return false;
    const next = Boolean(enable);
    if (this.active === next) return this.active;
    this.active = next;

    if (this.active) {
      this.wrapper.classList.add('mode-3d');
      this.resize();
      this.clock.getDelta();
      this._startLoop();
    } else {
      this.wrapper.classList.remove('mode-3d');
      this._stopLoop();
      this._resetNodeOverlayStyles();
      this.clearParticles();
    }
    return this.active;
  }

  _resetNodeOverlayStyles() {
    for (const id of ['node-client', 'node-server', 'node-hacker']) {
      const el = document.getElementById(id);
      if (!el) continue;
      el.style.left = '';
      el.style.top = '';
      el.style.right = '';
      el.style.bottom = '';
      el.style.transform = '';
    }
  }

  resize() {
    if (!this.supported || !this.wrapper || !this.renderer || !this.camera) return;
    const w = this.wrapper.clientWidth;
    const h = this.wrapper.clientHeight;
    if (w <= 0 || h <= 0) return;
    const aspect = w / h;
    this.camera.left = (-this.frustumSize * aspect) / 2;
    this.camera.right = (this.frustumSize * aspect) / 2;
    this.camera.top = this.frustumSize / 2;
    this.camera.bottom = -this.frustumSize / 2;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(w, h, false);
  }

  clearParticles() {
    for (const p of this.particles) this._disposeParticleMesh(p);
    this.particles = [];
    // Safety sweep: remove any orphaned meshes left in particleGroup
    while (this.particleGroup.children.length > 0) {
      this.particleGroup.remove(this.particleGroup.children[0]);
    }
    for (const s of this.sparks) {
      this.sparkGroup.remove(s.mesh);
      if (s.mat) s.mat.dispose();
    }
    this.sparks = [];
    while (this.sparkGroup.children.length > 0) {
      this.sparkGroup.remove(this.sparkGroup.children[0]);
    }
    for (const r of this.ripples) {
      this.rippleGroup.remove(r.mesh);
      r.mesh.geometry.dispose();
      r.mesh.material.dispose();
    }
    this.ripples = [];
    while (this.rippleGroup.children.length > 0) {
      this.rippleGroup.remove(this.rippleGroup.children[0]);
    }
    for (const lbl of this.floatingLabels) {
      if (lbl.el && lbl.el.parentNode) lbl.el.parentNode.removeChild(lbl.el);
    }
    this.floatingLabels = [];
  }

  purgeReverseShellParticles() {
    for (let i = this.particles.length - 1; i >= 0; i--) {
      if (this.particles[i].type === 'REVERSE_SHELL') {
        this._disposeParticleMesh(this.particles[i]);
        this.particles.splice(i, 1);
      }
    }
  }

  purgeMitmParticles() {
    for (let i = this.particles.length - 1; i >= 0; i--) {
      if (this.particles[i].mitmRelay) {
        this._disposeParticleMesh(this.particles[i]);
        this.particles.splice(i, 1);
      }
    }
  }

  _disposeParticleMesh(p) {
    if (p.group) this.particleGroup.remove(p.group);
    if (p.coreMat) p.coreMat.dispose();
    if (p.haloMat) p.haloMat.dispose();
  }

  _createParticleObj(opts) {
    if (this.particles.length >= MAX_3D_PARTICLES) {
      const oldest = this.particles.shift();
      this._disposeParticleMesh(oldest);
    }
    const group = new THREE.Group();
    const coreMat = new THREE.MeshStandardMaterial({
      color: opts.color,
      emissive: opts.color,
      emissiveIntensity: 0.75,
      roughness: 0.2,
    });
    const core = new THREE.Mesh(this.sphereGeo, coreMat);
    const scale = opts.scale || 1;
    core.scale.setScalar(scale);
    group.add(core);

    const glowTex = this.glowTextures[opts.color] || this.glowTextures['#EF4444'];
    const haloMat = new THREE.SpriteMaterial({
      map: glowTex,
      transparent: true,
      opacity: 0.72,
      depthWrite: false,
    });
    const halo = new THREE.Sprite(haloMat);
    halo.scale.set(0.68 * scale, 0.68 * scale, 1);
    group.add(halo);

    group.position.copy(opts.start);
    this.particleGroup.add(group);

    this.particles.push({
      group,
      coreMat,
      haloMat,
      start: opts.start.clone(),
      end: opts.end.clone(),
      finalEnd: opts.finalEnd ? opts.finalEnd.clone() : null,
      arcHeight: opts.arcHeight ?? 1.65,
      lateralSpread: opts.lateralSpread ?? 0,
      progress: 0,
      speed: opts.speed ?? 0.95,
      type: opts.type || 'NORMAL',
      tag: opts.tag || 'NORMAL',
      color: opts.color,
      mitmRelay: Boolean(opts.mitmRelay),
      capturedReal: Boolean(opts.capturedReal),
      hasCredentials: Boolean(opts.hasCredentials),
      leg: opts.leg || 1,
      recoil: Boolean(opts.recoil),
    });
  }

  _spawnFloatingLabel(worldPos, text, colorHex) {
    if (!this.overlayEl) return;
    if (this.floatingLabels.length >= MAX_3D_LABELS) {
      const old = this.floatingLabels.shift();
      if (old.el && old.el.parentNode) old.el.parentNode.removeChild(old.el);
    }
    const el = document.createElement('div');
    el.className = 'topo-3d-float-label';
    el.textContent = text;
    el.style.borderColor = colorHex;
    el.style.color = colorHex;
    this.overlayEl.appendChild(el);
    this.floatingLabels.push({
      el,
      pos: worldPos.clone(),
      alpha: 1,
    });
  }

  _spawnImpactRipple(worldPos, shieldLayerKey, colorHex) {
    if (this.ripples.length >= MAX_3D_RIPPLES) {
      const old = this.ripples.shift();
      this.rippleGroup.remove(old.mesh);
      old.mesh.geometry.dispose();
      old.mesh.material.dispose();
    }
    const ringGeo = new THREE.RingGeometry(0.14, 0.24, 24);
    const ringMat = new THREE.MeshBasicMaterial({
      color: colorHex,
      transparent: true,
      opacity: 0.92,
      side: THREE.DoubleSide,
      depthWrite: false,
    });
    const mesh = new THREE.Mesh(ringGeo, ringMat);
    mesh.position.copy(worldPos);
    // Orient outward from Target Server center
    const outward = worldPos.clone().sub(new THREE.Vector3(NODE_POS.server.x, 0.1, NODE_POS.server.z)).normalize();
    mesh.lookAt(worldPos.clone().add(outward));
    this.rippleGroup.add(mesh);
    this.ripples.push({ mesh, age: 0, maxAge: 0.55 });

    if (this.shields[shieldLayerKey]) {
      this.shields[shieldLayerKey].flash = 1.0;
    }
  }

  _spawnShieldDeflection(worldPos, shieldLayerKey, colorHex, labelText, originPos) {
    this._spawnImpactRipple(worldPos, shieldLayerKey, colorHex);

    // 3D spark burst
    for (let i = 0; i < 6; i++) {
      if (this.sparks.length >= MAX_3D_SPARKS) {
        const old = this.sparks.shift();
        this.sparkGroup.remove(old.mesh);
        if (old.mat) old.mat.dispose();
      }
      const mat = new THREE.MeshBasicMaterial({
        color: i % 2 === 0 ? colorHex : '#EF4444',
        transparent: true,
        opacity: 1,
      });
      const mesh = new THREE.Mesh(this.sparkGeo, mat);
      mesh.position.copy(worldPos);
      this.sparkGroup.add(mesh);
      this.sparks.push({
        mesh,
        mat,
        vel: new THREE.Vector3((Math.random() - 0.5) * 4.8, 1.6 + Math.random() * 2.6, (Math.random() - 0.5) * 4.8),
        life: 1,
      });
    }

    // 3D recoil bead bouncing off shield surface
    if (originPos && Math.random() > 0.28) {
      const dir = originPos.clone().sub(worldPos).normalize();
      const bounceEnd = worldPos
        .clone()
        .addScaledVector(dir, 2.2 + Math.random() * 1.4)
        .add(new THREE.Vector3((Math.random() - 0.5) * 1.4, 0, (Math.random() - 0.5) * 1.4));
      bounceEnd.y = 0.25;
      this._createParticleObj({
        start: worldPos,
        end: bounceEnd,
        arcHeight: 1.15,
        speed: 1.7 + Math.random() * 0.6,
        type: 'RECOIL',
        tag: 'DEFLECTED',
        color: '#2563EB',
        scale: 0.78,
        recoil: true,
      });
    }

    if (Math.random() > 0.35) {
      this._spawnFloatingLabel(worldPos.clone().add(new THREE.Vector3(0, 0.55, 0)), labelText, colorHex);
    }
  }

  spawnMitmBentParticles(opts = {}) {
    const snap = this.hooks.getState();
    if (snap.defenseL1Active) return;
    if (!opts.capturedReal && !snap.mitmActive) return;
    const isTargetToClient = opts.direction === 'target->client';
    const cPos = NODE_POS.client.clone().add(new THREE.Vector3(0, 0.9, 0));
    const hMid = NODE_POS.hacker.clone().add(new THREE.Vector3(0, 1.0, 0));
    const sPos = NODE_POS.server.clone().add(new THREE.Vector3(0, 1.25, 0));
    const startPos = isTargetToClient ? sPos : cPos;
    const finalPos = isTargetToClient ? cPos : sPos;
    const count = Math.max(1, Math.min(4, Number(opts.count) || 1));
    for (let i = 0; i < count; i++) {
      this._createParticleObj({
        start: startPos,
        end: hMid,
        finalEnd: finalPos,
        arcHeight: 1.1 + Math.random() * 0.45,
        lateralSpread: (Math.random() - 0.5) * 0.6,
        speed: 0.92 + Math.random() * 0.4,
        type: 'NORMAL',
        tag: 'MITM_SNIFFED',
        color: '#10B981',
        scale: 0.92,
        mitmRelay: true,
        capturedReal: Boolean(opts.capturedReal),
        hasCredentials: Boolean(opts.hasCredentials),
        leg: 1,
      });
    }
  }

  spawnReverseShellOutboundParticles(count = 5) {
    if (!this.active || document.hidden) return;
    const snap = this.hooks.getState();
    if (snap.defenseL2Active) return;
    const sStart = NODE_POS.server.clone().add(new THREE.Vector3(-0.3, 1.35, 0.4));
    const hEnd = NODE_POS.hacker.clone().add(new THREE.Vector3(0.4, 1.0, -0.2));
    for (let i = 0; i < count; i++) {
      this._createParticleObj({
        start: sStart,
        end: hEnd,
        arcHeight: 2.1 + Math.random() * 0.45,
        lateralSpread: (Math.random() - 0.5) * 0.7,
        speed: 0.85 + Math.random() * 0.45,
        type: 'REVERSE_SHELL',
        tag: 'REVERSE_SHELL',
        color: i % 2 === 0 ? '#EF4444' : '#D97706',
        scale: 1.0,
      });
    }
  }

  spawnPacketParticles(log) {
    if (!this.active || document.hidden) return;
    const snap = this.hooks.getState();

    const cStart = NODE_POS.client.clone().add(new THREE.Vector3(0.4, 0.95, 0));
    const sEnd = NODE_POS.server.clone().add(new THREE.Vector3(0, 1.25, 0));
    const hStart = NODE_POS.hacker.clone().add(new THREE.Vector3(0.4, 1.1, -0.2));
    const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));

    if (log.attack_tag === 'MITM_CAPTURED') {
      if (!snap.defenseL1Active) {
        this.spawnMitmBentParticles({
          direction: log.direction || 'client->target',
          count: Math.max(1, Math.min(4, Number(log.packet_count) || 1)),
          hasCredentials: Boolean(log.has_credentials),
          capturedReal: true,
        });
      }
      return;
    }

    if (log.attack_tag === 'ARP_SPOOF') {
      const targets = log.target_scope === 'BOTH' ? [cStart, sEnd] : [sEnd];
      for (const target of targets) {
        for (let i = 0; i < 4; i++) {
          this._createParticleObj({
            start: hStart,
            end: target,
            arcHeight: 1.55 + Math.random() * 0.4,
            lateralSpread: (Math.random() - 0.5) * 0.8,
            speed: 1.05 + Math.random() * 0.45,
            type: 'ARP_SPOOF',
            tag: 'ARP_SPOOF',
            color: '#EF4444',
            scale: 1.0,
          });
        }
      }
      this._spawnFloatingLabel(
        hStart.clone().add(new THREE.Vector3(0, 1.1, 0)),
        snap.defenseL1Active ? 'ARP SPOOF → BLOCKED [L1]' : 'ARP REPLY: SPOOFED MAC!',
        snap.defenseL1Active ? '#1D4ED8' : '#D97706',
      );
      return;
    }

    if (!this.hooks.isVisibleAttackTag(log.attack_tag)) return;

    if (log.attack_tag === 'COMMAND_INJECTION' || log.attack_tag === 'REVERSE_SHELL') {
      const isBlockedByL3 = Boolean(
        log.attack_tag !== 'REVERSE_SHELL' &&
          (snap.defenseL3Active ||
            log.defense_action === 'blocked' ||
            log.defense_action === 'sanitized' ||
            (typeof log.status_code === 'number' && log.status_code >= 400)),
      );
      for (let i = 0; i < 6; i++) {
        this._createParticleObj({
          start: hStart,
          end: sEnd,
          arcHeight: 1.7 + Math.random() * 0.5,
          lateralSpread: (Math.random() - 0.5) * 0.9,
          speed: 1.05 + Math.random() * 0.4,
          type: 'ATTACK',
          tag: log.attack_tag,
          color: '#EF4444',
          scale: 1.02,
        });
      }
      if (!isBlockedByL3 && !snap.defenseL2Active) {
        this.spawnReverseShellOutboundParticles(8);
        this._spawnFloatingLabel(
          new THREE.Vector3(2.0, 2.8, 1.9),
          'REVERSE SHELL: /bin/sh → HACKER:4444',
          '#DC2626',
        );
      }
      return;
    }

    if (isAttack) {
      const nowMs = performance.now();
      if (log.attack_tag === 'HEAVY_DOS') {
        // Throttle bursts during high-rate DDoS floods to avoid material/GC stalls
        if (this._lastDosSpawnAt && nowMs - this._lastDosSpawnAt < 90) return;
        this._lastDosSpawnAt = nowMs;
      }
      const count = log.attack_tag === 'HEAVY_DOS' ? 5 : 4;
      for (let i = 0; i < count; i++) {
        this._createParticleObj({
          start: hStart.clone().add(new THREE.Vector3((Math.random() - 0.5) * 0.4, 0, (Math.random() - 0.5) * 0.4)),
          end: sEnd.clone().add(new THREE.Vector3((Math.random() - 0.5) * 0.4, 0, (Math.random() - 0.5) * 0.4)),
          arcHeight: 1.45 + Math.random() * 0.95,
          lateralSpread: (Math.random() - 0.5) * 1.4,
          speed: 0.95 + Math.random() * 0.65,
          type: 'ATTACK',
          tag: log.attack_tag || 'ATTACK',
          color: '#EF4444',
          scale: 1.05,
        });
      }
      this.hooks.pulseHackerAlert();
    } else if (snap.mitmActive) {
      this.spawnMitmBentParticles({
        direction: 'client->target',
        count: 2,
        hasCredentials: Boolean(log.has_credentials),
      });
    } else {
      for (let i = 0; i < 3; i++) {
        this._createParticleObj({
          start: cStart,
          end: sEnd,
          arcHeight: 1.2 + Math.random() * 0.4,
          lateralSpread: (Math.random() - 0.5) * 0.7,
          speed: 0.78 + Math.random() * 0.35,
          type: 'NORMAL',
          tag: 'NORMAL',
          color: '#10B981',
          scale: 0.9,
        });
      }
    }
  }

  _startLoop() {
    if (this.rafId !== null) return;
    const tick = () => {
      if (!this.active) {
        this.rafId = null;
        return;
      }
      this.rafId = requestAnimationFrame(tick);
      if (document.hidden || !this.wrapper || this.wrapper.clientWidth === 0) return;

      const dt = Math.min(this.clock.getDelta(), 0.05);
      this.elapsed += dt;
      try {
        this._update(dt);
        this.renderer.render(this.scene, this.camera);
        this._syncHtmlOverlays();
      } catch (err) {
        console.error('[Topology3D] Frame error recovered:', err);
      }

      this.frameCount += 1;
      const now = performance.now();
      if (now - this.lastFpsCheck >= 1000) {
        this.hooks.reportFps(Math.min(60, Math.round((this.frameCount * 1000) / (now - this.lastFpsCheck))));
        this.frameCount = 0;
        this.lastFpsCheck = now;
      }
    };
    this.rafId = requestAnimationFrame(tick);
  }

  _stopLoop() {
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  _update(dt) {
    const snap = this.hooks.getState();

    // 1. Camera tween & optional subtle auto-orbit
    if (this.camTween) {
      this.camTween.t = Math.min(1, this.camTween.t + dt / this.camTween.duration);
      const ease = 1 - Math.pow(1 - this.camTween.t, 3);
      this.camera.position.lerpVectors(this.camTween.startPos, this.camTween.endPos, ease);
      this.controls.target.lerpVectors(this.camTween.startTarget, this.camTween.endTarget, ease);
      this.camera.zoom = THREE.MathUtils.lerp(this.camTween.startZoom, this.camTween.endZoom, ease);
      this.camera.updateProjectionMatrix();
      if (this.camTween.t >= 1) this.camTween = null;
    } else if (this.autoOrbit) {
      const angle = dt * 0.22;
      const offset = this.camera.position.clone().sub(this.controls.target);
      offset.applyAxisAngle(new THREE.Vector3(0, 1, 0), angle);
      this.camera.position.copy(this.controls.target).add(offset);
    }
    this.controls.update();

    // 2. Animate Server Fans, Blade LEDs & Alert Beacon based on real telemetry
    const loadFactor = Math.min(1, Math.max(snap.fdRatio || 0, (snap.synRecv || 0) / 120));
    const fanSpeed = 2.6 + loadFactor * 9.0 + (snap.serverCompromised ? 6.0 : 0);
    for (const fan of this.serverFans) {
      fan.rotation.y += dt * fanSpeed;
    }

    for (const blade of this.serverBladeLeds) {
      if (snap.serverCompromised) {
        const blink = Math.sin(this.elapsed * 14 + blade.index) > 0;
        blade.mat.color.setHex(blink ? 0xef4444 : 0x7f1d1d);
        blade.mat.emissive.setHex(0xef4444);
        blade.mat.emissiveIntensity = blink ? 2.2 : 0.4;
      } else if (loadFactor > 0.45 && blade.index < Math.ceil(loadFactor * 5)) {
        blade.mat.color.setHex(0xf59e0b);
        blade.mat.emissive.setHex(0xd97706);
        blade.mat.emissiveIntensity = 1.1 + Math.sin(this.elapsed * 6 + blade.index) * 0.4;
      } else {
        blade.mat.color.setHex(blade.baseColor);
        blade.mat.emissive.setHex(blade.baseColor);
        blade.mat.emissiveIntensity = 0.85 + Math.sin(this.elapsed * 3 + blade.index * 1.1) * 0.35;
      }
    }

    if (this.serverAlertBeacon) {
      if (snap.serverCompromised) {
        const pulse = 0.5 + 0.5 * Math.sin(this.elapsed * 12);
        this.serverAlertBeacon.material.color.setHex(0xef4444);
        this.serverAlertBeacon.material.emissive.setHex(0xef4444);
        this.serverAlertBeacon.material.emissiveIntensity = 1.0 + pulse * 2.2;
        this.serverAlertLight.intensity = 1.6 + pulse * 2.4;
        // Subtle distress vibration on server tower
        this.serverGroup.position.x = NODE_POS.server.x + Math.sin(this.elapsed * 42) * 0.03;
      } else {
        this.serverAlertBeacon.material.color.setHex(0x10b981);
        this.serverAlertBeacon.material.emissive.setHex(0x10b981);
        this.serverAlertBeacon.material.emissiveIntensity = 0.75 + Math.sin(this.elapsed * 2.4) * 0.2;
        this.serverAlertLight.intensity = 0;
        this.serverGroup.position.x = NODE_POS.server.x;
      }
    }

    // 3. Adversary antenna beacon & radar pulse
    if (this.hackerBeaconOrb && this.hackerRadarRing) {
      if (snap.hackerActive) {
        const p = (this.elapsed * 1.9) % 1;
        this.hackerBeaconOrb.material.color.setHex(0xef4444);
        this.hackerBeaconOrb.material.emissive.setHex(0xef4444);
        this.hackerBeaconOrb.material.emissiveIntensity = 2.4;
        this.hackerRadarRing.scale.setScalar(1 + p * 4.2);
        this.hackerRadarRing.material.opacity = (1 - p) * 0.78;
      } else {
        this.hackerBeaconOrb.material.color.setHex(0x94a3b8);
        this.hackerBeaconOrb.material.emissive.setHex(0xef4444);
        this.hackerBeaconOrb.material.emissiveIntensity = 0.22 + Math.sin(this.elapsed * 2) * 0.08;
        this.hackerRadarRing.material.opacity = 0;
      }
    }

    // Client LED gentle heartbeat
    if (this.clientStatusLed) {
      this.clientStatusLed.material.emissiveIntensity = 0.9 + Math.sin(this.elapsed * 2.6) * 0.35;
    }

    // 4. Update 3 Concentric Shield Domes
    const l3Any = Boolean(
      snap.defenseL3Active ||
        (snap.defenseL3Subflags && snap.defenseL3Subflags.rate_limit),
    );
    const activeMap = { L1: Boolean(snap.defenseL1Active), L2: Boolean(snap.defenseL2Active), L3: l3Any };

    for (const [key, sh] of Object.entries(this.shields)) {
      const targetA = activeMap[key] ? 1 : 0;
      sh.currentAlpha += (targetA - sh.currentAlpha) * Math.min(1, dt * 7);
      sh.flash = Math.max(0, sh.flash - dt * 2.8);

      const showDome = sh.currentAlpha > 0.02;
      sh.domeMesh.visible = showDome;
      sh.wireMesh.visible = showDome;
      sh.baseRing.visible = showDome;
      sh.scanRing.visible = showDome;
      sh.offRing.visible = !showDome;

      if (showDome) {
        const breathe = 1 + Math.sin(this.elapsed * 2.2 + sh.spec.radius) * 0.08;
        sh.domeMat.opacity = (sh.spec.baseOpacity * breathe + sh.flash * 0.22) * sh.currentAlpha;
        sh.wireMat.opacity = (sh.spec.wireOpacity + sh.flash * 0.3) * sh.currentAlpha;
        sh.baseRingMat.opacity = (0.78 + sh.flash * 0.22) * sh.currentAlpha;
        sh.wireMesh.rotation.y += dt * (key === 'L2' ? -0.14 : 0.11);

        // Gently rising/falling energy equator band
        const hNorm = (Math.sin(this.elapsed * 1.4 + sh.spec.radius) + 1) * 0.5;
        const yPos = 0.16 + hNorm * (sh.spec.radius * 0.58);
        const rRatio = Math.sqrt(Math.max(0.08, 1 - Math.pow(yPos / sh.spec.radius, 2)));
        sh.scanRing.position.y = yPos;
        sh.scanRing.scale.set(rRatio, rRatio, 1);
        sh.scanRingMat.opacity = (0.42 + sh.flash * 0.35) * sh.currentAlpha;
      }
    }

    // 5. Update Link visibility (Normal vs MITM + Active Shell arc)
    this.normalLinksGroup.visible = !snap.mitmActive;
    this.mitmLinksGroup.visible = Boolean(snap.mitmActive);

    const shellActive = Boolean(!snap.defenseL2Active && snap.reverseShell && snap.reverseShell.active);
    this.shellLinkGroup.visible = shellActive;
    this.shellIsSshChain = Boolean(snap.isSshChain);
    if (shellActive) {
      for (const b of this.shellPulseBeads) {
        const rawT = (this.elapsed * 0.55 + b.offset) % 1;
        const t = this.shellIsSshChain ? rawT : 1 - rawT;
        this.shellCurve.getPoint(t, b.mesh.position);
      }
    }

    // 6. Update 3D Packet Particles & Shield Collisions
    // Queue deflections and spawn them AFTER the loop so _createParticleObj()'s
    // shift() never corrupts indices or orphans meshes in this.particleGroup.
    const serverCenter = new THREE.Vector3(NODE_POS.server.x, 0.1, NODE_POS.server.z);
    const pendingDeflections = [];
    for (let i = this.particles.length - 1; i >= 0; i--) {
      const p = this.particles[i];
      p.age = (p.age || 0) + dt;
      p.progress += dt * p.speed;

      if (p.age > 8) {
        this._disposeParticleMesh(p);
        this.particles.splice(i, 1);
        continue;
      }

      if (p.progress >= 1) {
        if (p.mitmRelay && p.leg === 1) {
          if (snap.defenseL1Active || (!snap.mitmActive && !p.capturedReal)) {
            this._disposeParticleMesh(p);
            this.particles.splice(i, 1);
            continue;
          }
          p.leg = 2;
          p.progress = 0;
          p.start.copy(p.end);
          p.end.copy(p.finalEnd);
          p.color = '#F59E0B';
          p.coreMat.color.set('#F59E0B');
          p.coreMat.emissive.set('#F59E0B');
          p.haloMat.map = this.glowTextures['#F59E0B'];
          if (p.hasCredentials) {
            this._spawnFloatingLabel(p.start.clone().add(new THREE.Vector3(0, 0.9, 0)), 'SNIFFED CREDENTIALS', '#D97706');
          }
          continue;
        }

        const isMalicious = p.type === 'ATTACK' || p.type === 'ARP_SPOOF';
        if (isMalicious && !this.hooks.resolveBlockingShieldLayer(p.tag)) {
          this.hooks.triggerServerCompromisedVisual();
        }
        this._disposeParticleMesh(p);
        this.particles.splice(i, 1);
        continue;
      }

      const t = p.progress;
      const pos = p.group.position;
      pos.lerpVectors(p.start, p.end, t);
      pos.y += Math.sin(t * Math.PI) * p.arcHeight;
      if (p.lateralSpread) {
        pos.z += Math.sin(t * Math.PI) * p.lateralSpread;
      }

      if (p.recoil) {
        p.coreMat.opacity = Math.max(0.15, 1 - t);
        p.haloMat.opacity = Math.max(0.05, (1 - t) * 0.7);
        continue;
      }

      // 3D hemispherical collision check against active blocking shield dome
      const isMalicious = p.type === 'ATTACK' || p.type === 'ARP_SPOOF';
      if (isMalicious) {
        const match = this.hooks.resolveBlockingShieldLayer(p.tag);
        if (match && SHIELD_SPECS[match.layer]) {
          const r = SHIELD_SPECS[match.layer].radius;
          if (pos.distanceTo(serverCenter) <= r) {
            pendingDeflections.push({
              pos: pos.clone(),
              layer: match.layer,
              color: match.color,
              label: match.label,
              origin: p.start.clone(),
            });
            this._disposeParticleMesh(p);
            this.particles.splice(i, 1);
            continue;
          }
        }
      }

      if (p.type === 'REVERSE_SHELL' && snap.defenseL2Active) {
        const match = this.hooks.resolveBlockingShieldLayer('REVERSE_SHELL');
        if (match && pos.distanceTo(serverCenter) >= SHIELD_SPECS.L2.radius) {
          pendingDeflections.push({
            pos: pos.clone(),
            layer: 'L2',
            color: match.color,
            label: match.label,
            origin: serverCenter.clone(),
          });
          this._disposeParticleMesh(p);
          this.particles.splice(i, 1);
          continue;
        }
      }
    }

    for (const d of pendingDeflections) {
      this._spawnShieldDeflection(d.pos, d.layer, d.color, d.label, d.origin);
    }

    // 7. Update 3D Sparks
    for (let i = this.sparks.length - 1; i >= 0; i--) {
      const s = this.sparks[i];
      s.vel.y -= 9.5 * dt;
      s.mesh.position.addScaledVector(s.vel, dt);
      s.life -= dt * 2.1;
      s.mat.opacity = Math.max(0, s.life);
      if (s.life <= 0) {
        this.sparkGroup.remove(s.mesh);
        s.mat.dispose();
        this.sparks.splice(i, 1);
      }
    }

    // 8. Update 3D Impact Ripples
    for (let i = this.ripples.length - 1; i >= 0; i--) {
      const r = this.ripples[i];
      r.age += dt;
      const k = r.age / r.maxAge;
      if (k >= 1) {
        this.rippleGroup.remove(r.mesh);
        r.mesh.geometry.dispose();
        r.mesh.material.dispose();
        this.ripples.splice(i, 1);
        continue;
      }
      r.mesh.scale.setScalar(1 + k * 4.5);
      r.mesh.material.opacity = (1 - k) * 0.85;
    }

    // 9. Fade Floating Labels upward
    for (let i = this.floatingLabels.length - 1; i >= 0; i--) {
      const lbl = this.floatingLabels[i];
      lbl.pos.y += dt * 0.72;
      lbl.alpha -= dt * 0.78;
      if (lbl.alpha <= 0) {
        if (lbl.el && lbl.el.parentNode) lbl.el.parentNode.removeChild(lbl.el);
        this.floatingLabels.splice(i, 1);
      }
    }
  }

  _projectToScreen(worldVec) {
    const w = this.wrapper.clientWidth;
    const h = this.wrapper.clientHeight;
    this.tmpVec.copy(worldVec).project(this.camera);
    return {
      x: (this.tmpVec.x * 0.5 + 0.5) * w,
      y: (-this.tmpVec.y * 0.5 + 0.5) * h,
      visible: this.tmpVec.z >= -1 && this.tmpVec.z <= 1,
    };
  }

  _syncHtmlOverlays() {
    const snap = this.hooks.getState();

    // 1. Anchor existing DOM node pill cards (#node-client, #node-server, #node-hacker) under 3D rigs
    const anchors = [
      { id: 'node-client', pos: new THREE.Vector3(NODE_POS.client.x, -0.2, NODE_POS.client.z + 1.9) },
      { id: 'node-server', pos: new THREE.Vector3(NODE_POS.server.x, -0.2, NODE_POS.server.z + 2.2) },
      { id: 'node-hacker', pos: new THREE.Vector3(NODE_POS.hacker.x, -0.2, NODE_POS.hacker.z + 1.8) },
    ];
    for (const a of anchors) {
      const el = document.getElementById(a.id);
      if (!el) continue;
      const pt = this._projectToScreen(a.pos);
      el.style.left = `${pt.x.toFixed(1)}px`;
      el.style.top = `${pt.y.toFixed(1)}px`;
      el.style.right = 'auto';
      el.style.bottom = 'auto';
      el.style.transform = 'translate(-50%, 6%)';
    }

    // 2. Shield L1 / L2 / L3 capsule tags along active dome rims
    for (const [key, sh] of Object.entries(this.shields)) {
      const el = this.shieldLabelEls[key];
      if (!el) continue;
      if (sh.currentAlpha > 0.15) {
        const p = new THREE.Vector3(
          NODE_POS.server.x + Math.cos(sh.spec.angle) * sh.spec.radius,
          0.3,
          NODE_POS.server.z + Math.sin(sh.spec.angle) * sh.spec.radius,
        );
        const pt = this._projectToScreen(p);
        el.style.display = 'inline-flex';
        el.style.left = `${pt.x.toFixed(1)}px`;
        el.style.top = `${pt.y.toFixed(1)}px`;
        el.style.opacity = sh.currentAlpha.toFixed(2);
      } else {
        el.style.display = 'none';
      }
    }

    // 3. MITM & Shell callout pills
    const setBadge = (key, show, worldPos, text) => {
      const el = this.linkBadgeEls[key];
      if (!el) return;
      if (!show) {
        el.style.display = 'none';
        return;
      }
      if (text) el.textContent = text;
      const pt = this._projectToScreen(worldPos);
      el.style.display = 'inline-flex';
      el.style.left = `${pt.x.toFixed(1)}px`;
      el.style.top = `${pt.y.toFixed(1)}px`;
    };

    setBadge('mitmBypass', snap.mitmActive, new THREE.Vector3(-0.4, 0.55, -0.9));
    setBadge('mitmLeg1', snap.mitmActive, new THREE.Vector3(-3.6, 0.55, 2.3));
    setBadge('mitmLeg2', snap.mitmActive, new THREE.Vector3(2.6, 0.55, 2.3));

    const shellActive = Boolean(!snap.defenseL2Active && snap.reverseShell && snap.reverseShell.active);
    const port = (snap.reverseShell && snap.reverseShell.hacker_port) || (snap.isSshChain ? 22 : 4444);
    const shellText = snap.isSshChain ? `SSH CHAIN :${port}` : `REVERSE SHELL :${port}`;
    setBadge('shell', shellActive, new THREE.Vector3(2.5, 2.65, 2.25), shellText);

    // 4. Floating deflection/event popups
    for (const lbl of this.floatingLabels) {
      const pt = this._projectToScreen(lbl.pos);
      lbl.el.style.left = `${pt.x.toFixed(1)}px`;
      lbl.el.style.top = `${pt.y.toFixed(1)}px`;
      lbl.el.style.opacity = Math.max(0, lbl.alpha).toFixed(2);
    }
  }

  dispose() {
    this._stopLoop();
    if (this._toolbarAbort) {
      this._toolbarAbort.abort();
      this._toolbarAbort = null;
    }
    if (this.wrapper) {
      this.wrapper.classList.remove('mode-3d');
    }
    this._resetNodeOverlayStyles();
    if (this.supported) {
      try { this.clearParticles(); } catch (_e) {}
    }
    if (this.controls) {
      try { this.controls.dispose(); } catch (_e) {}
      this.controls = null;
    }
    if (this.renderer) {
      try { this.renderer.dispose(); } catch (_e) {}
      this.renderer = null;
    }
    if (this.hostEl) this.hostEl.innerHTML = '';
    if (this.overlayEl) this.overlayEl.innerHTML = '';
    this.active = false;
    this.initialized = false;
    this.supported = false;
  }
}
