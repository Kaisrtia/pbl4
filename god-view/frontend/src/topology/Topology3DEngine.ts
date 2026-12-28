import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import type { DefenseLayersState, TelemetryLog } from '../types/telemetry';
import {
  resolveBlockingShieldLayer,
  SHIELD_RING_SPECS,
  TOPOLOGY_NODES,
  type NodeId,
} from './topologyConfig';
import { isVisibleAttackTag } from '../lib/format';

export type CameraPreset = 'iso' | 'top' | 'target';

export interface ProjectedNodeCoord {
  x: number;
  y: number;
  visible: boolean;
}

export interface TopologySnapshot {
  defense: DefenseLayersState;
  mitmActive: boolean;
  sshActive: boolean;
  serverCompromised: boolean;
}

interface Particle3D {
  mesh: THREE.Mesh;
  start: THREE.Vector3;
  end: THREE.Vector3;
  arcHeight: number;
  lateral: number;
  progress: number;
  speed: number;
  isAttack: boolean;
  tag: string;
  mitmLeg?: 1 | 2;
  color: string;
}

interface FloatLabel3D {
  pos: THREE.Vector3;
  text: string;
  color: string;
  alpha: number;
  el: HTMLDivElement;
}

const CAMERA_PRESETS: Record<CameraPreset, { pos: THREE.Vector3; target: THREE.Vector3 }> = {
  iso: { pos: new THREE.Vector3(-12.5, 13.8, 15.2), target: new THREE.Vector3(0, 0.5, 0.4) },
  top: { pos: new THREE.Vector3(0, 24.0, 2.2), target: new THREE.Vector3(0, 0.2, 0.5) },
  target: { pos: new THREE.Vector3(-1.8, 7.6, 8.0), target: new THREE.Vector3(4.8, 1.0, -0.7) },
};

const MAX_PARTICLES = 96;
const MAX_LABELS = 10;

function createFloorGridTexture(): THREE.CanvasTexture {
  const size = 512;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const g = canvas.getContext('2d')!;
  g.fillStyle = '#F7FAFE';
  g.fillRect(0, 0, size, size);
  g.strokeStyle = 'rgba(148, 163, 184, 0.22)';
  g.lineWidth = 1.5;
  for (let i = 0; i <= size; i += 64) {
    g.beginPath();
    g.moveTo(i, 0);
    g.lineTo(i, size);
    g.stroke();
    g.beginPath();
    g.moveTo(0, i);
    g.lineTo(size, i);
    g.stroke();
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(6, 6);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function buildRoundedBox(w: number, h: number, d: number, color: number, edgeColor = 0x1e293b) {
  const group = new THREE.Group();
  const geo = new THREE.BoxGeometry(w, h, d);
  const mat = new THREE.MeshStandardMaterial({ color, roughness: 0.45, metalness: 0.12 });
  const mesh = new THREE.Mesh(geo, mat);
  mesh.castShadow = true;
  mesh.receiveShadow = true;
  group.add(mesh);

  const edges = new THREE.EdgesGeometry(geo);
  const line = new THREE.LineSegments(
    edges,
    new THREE.LineBasicMaterial({ color: edgeColor, transparent: true, opacity: 0.45 }),
  );
  group.add(line);
  return group;
}

export class Topology3DEngine {
  private host: HTMLElement;
  private overlay: HTMLElement;
  private onProject: (coords: Record<NodeId, ProjectedNodeCoord>) => void;
  private getSnapshot: () => TopologySnapshot;

  private renderer: THREE.WebGLRenderer | null = null;
  private scene: THREE.Scene;
  private camera: THREE.PerspectiveCamera;
  private controls: OrbitControls | null = null;
  private rafId: number | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private disposed = false;

  private nodePos: Record<NodeId, THREE.Vector3>;
  private shieldGroups: Record<'L1' | 'L2' | 'L3', THREE.Group>;
  private mitmLine: THREE.Line;
  private particles: Particle3D[] = [];
  private labels: FloatLabel3D[] = [];
  private sphereGeo = new THREE.SphereGeometry(0.16, 12, 12);
  private clock = new THREE.Clock();
  private lastDosSpawnAt = 0;

  private cameraTween: {
    startPos: THREE.Vector3;
    endPos: THREE.Vector3;
    startTarget: THREE.Vector3;
    endTarget: THREE.Vector3;
    t: number;
  } | null = null;

  constructor(opts: {
    host: HTMLElement;
    overlay: HTMLElement;
    getSnapshot: () => TopologySnapshot;
    onProject: (coords: Record<NodeId, ProjectedNodeCoord>) => void;
  }) {
    this.host = opts.host;
    this.overlay = opts.overlay;
    this.getSnapshot = opts.getSnapshot;
    this.onProject = opts.onProject;

    this.scene = new THREE.Scene();
    this.scene.background = new THREE.Color('#EEF4FB');

    const w = Math.max(1, this.host.clientWidth);
    const h = Math.max(1, this.host.clientHeight);
    this.camera = new THREE.PerspectiveCamera(36, w / h, 0.1, 120);
    this.camera.position.copy(CAMERA_PRESETS.iso.pos);

    this.nodePos = {
      client: new THREE.Vector3(),
      server: new THREE.Vector3(),
      hacker: new THREE.Vector3(),
    };
    for (const n of TOPOLOGY_NODES) {
      this.nodePos[n.id].set(n.pos3d.x, n.pos3d.y, n.pos3d.z);
    }

    this.shieldGroups = {
      L1: new THREE.Group(),
      L2: new THREE.Group(),
      L3: new THREE.Group(),
    };
    this.mitmLine = new THREE.Line();

    this.initRenderer(w, h);
    this.buildScene();
    this.startLoop();
  }

  private initRenderer(w: number, h: number) {
    const renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(w, h);
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    renderer.domElement.className = 'topology-3d-canvas';
    this.host.replaceChildren(renderer.domElement);
    this.renderer = renderer;

    const controls = new OrbitControls(this.camera, renderer.domElement);
    controls.target.copy(CAMERA_PRESETS.iso.target);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.minDistance = 7;
    controls.maxDistance = 36;
    controls.maxPolarAngle = Math.PI * 0.46;
    controls.update();
    this.controls = controls;

    this.resizeObserver = new ResizeObserver(() => this.resize());
    this.resizeObserver.observe(this.host);
  }

  private buildScene() {
    // Lights
    this.scene.add(new THREE.AmbientLight(0xffffff, 0.85));
    const dir = new THREE.DirectionalLight(0xffffff, 0.9);
    dir.position.set(10, 18, 12);
    dir.castShadow = true;
    dir.shadow.mapSize.set(1024, 1024);
    this.scene.add(dir);

    // Architectural drafting floor
    const floor = new THREE.Mesh(
      new THREE.PlaneGeometry(42, 32),
      new THREE.MeshStandardMaterial({ map: createFloorGridTexture(), roughness: 0.9 }),
    );
    floor.rotation.x = -Math.PI / 2;
    floor.receiveShadow = true;
    this.scene.add(floor);

    // Client Workstation Rig
    const clientRig = new THREE.Group();
    clientRig.position.copy(this.nodePos.client);
    const clientPlinth = buildRoundedBox(2.4, 0.32, 2.0, 0xf1f5f9);
    clientPlinth.position.y = 0.16;
    const laptopBase = buildRoundedBox(1.5, 0.12, 1.1, 0xe2e8f0);
    laptopBase.position.set(0, 0.38, 0.15);
    const laptopScreen = buildRoundedBox(1.5, 0.95, 0.1, 0xdbeafe, 0x1d4ed8);
    laptopScreen.position.set(0, 0.85, -0.35);
    laptopScreen.rotation.x = -0.18;
    clientRig.add(clientPlinth, laptopBase, laptopScreen);
    this.scene.add(clientRig);

    // Target Server Rack Rig
    const serverRig = new THREE.Group();
    serverRig.position.copy(this.nodePos.server);
    const serverBody = buildRoundedBox(2.0, 2.5, 1.8, 0xbfdbfe, 0x0b3aa8);
    serverBody.position.y = 1.25;
    serverRig.add(serverBody);
    for (let i = 0; i < 3; i++) {
      const bay = buildRoundedBox(1.65, 0.42, 0.12, 0xeff6ff, 0x1e293b);
      bay.position.set(0, 0.65 + i * 0.6, 0.92);
      const led = new THREE.Mesh(
        new THREE.SphereGeometry(0.06, 8, 8),
        new THREE.MeshBasicMaterial({ color: i === 2 ? 0x1d4ed8 : 0x10b981 }),
      );
      led.position.set(-0.62, 0.65 + i * 0.6, 1.0);
      serverRig.add(bay, led);
    }
    this.scene.add(serverRig);

    // Adversary Unit Rig
    const hackerRig = new THREE.Group();
    hackerRig.position.copy(this.nodePos.hacker);
    const hackerBase = buildRoundedBox(2.2, 0.9, 1.6, 0xfecaca, 0x991b1b);
    hackerBase.position.y = 0.45;
    const mast = new THREE.Mesh(
      new THREE.CylinderGeometry(0.04, 0.04, 1.4, 8),
      new THREE.MeshStandardMaterial({ color: 0x1e293b }),
    );
    mast.position.set(0.6, 1.4, -0.2);
    const beacon = new THREE.Mesh(
      new THREE.SphereGeometry(0.14, 10, 10),
      new THREE.MeshBasicMaterial({ color: 0xdc2626 }),
    );
    beacon.position.set(0.6, 2.15, -0.2);
    hackerRig.add(hackerBase, mast, beacon);
    this.scene.add(hackerRig);

    // 3 Concentric Defense Shield Domes around Target Server
    (['L1', 'L2', 'L3'] as const).forEach((layer) => {
      const spec = SHIELD_RING_SPECS[layer];
      const grp = new THREE.Group();
      grp.position.copy(this.nodePos.server);

      const domeGeo = new THREE.SphereGeometry(spec.radius3d, 32, 18, 0, Math.PI * 2, 0, Math.PI * 0.5);
      const domeMat = new THREE.MeshBasicMaterial({
        color: spec.color,
        transparent: true,
        opacity: 0.13,
        side: THREE.DoubleSide,
        depthWrite: false,
      });
      const dome = new THREE.Mesh(domeGeo, domeMat);

      const ringGeo = new THREE.RingGeometry(spec.radius3d - 0.05, spec.radius3d + 0.05, 48);
      const ringMat = new THREE.MeshBasicMaterial({
        color: spec.color,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.72,
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.rotation.x = -Math.PI / 2;
      ring.position.y = 0.04;

      grp.add(dome, ring);
      grp.visible = false;
      this.shieldGroups[layer] = grp;
      this.scene.add(grp);
    });

    // Baseline Network Lanes
    this.addLane(this.nodePos.client, this.nodePos.server, 0x94a3b8);
    this.addLane(this.nodePos.hacker, this.nodePos.server, 0xfca5a5);

    // MITM Redirection Dashed Path (Client -> Hacker -> Server)
    const mitmPts = [
      this.nodePos.client.clone().setY(0.14),
      this.nodePos.hacker.clone().setY(0.14),
      this.nodePos.server.clone().setY(0.14),
    ];
    const mitmGeo = new THREE.BufferGeometry().setFromPoints(mitmPts);
    this.mitmLine = new THREE.Line(
      mitmGeo,
      new THREE.LineBasicMaterial({ color: 0xd97706, transparent: true, opacity: 0.85 }),
    );
    this.mitmLine.visible = false;
    this.scene.add(this.mitmLine);
  }

  private addLane(from: THREE.Vector3, to: THREE.Vector3, color: number) {
    const geo = new THREE.BufferGeometry().setFromPoints([
      from.clone().setY(0.08),
      to.clone().setY(0.08),
    ]);
    const line = new THREE.Line(
      geo,
      new THREE.LineBasicMaterial({ color, transparent: true, opacity: 0.6 }),
    );
    this.scene.add(line);
  }

  public resize() {
    if (!this.renderer || this.disposed) return;
    const w = Math.max(1, this.host.clientWidth);
    const h = Math.max(1, this.host.clientHeight);
    this.camera.aspect = w / h;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(w, h);
  }

  public setPreset(preset: CameraPreset) {
    const target = CAMERA_PRESETS[preset];
    if (!target || !this.controls) return;
    this.cameraTween = {
      startPos: this.camera.position.clone(),
      endPos: target.pos.clone(),
      startTarget: this.controls.target.clone(),
      endTarget: target.target.clone(),
      t: 0,
    };
  }

  public zoom(factor: number) {
    if (!this.controls) return;
    const dir = this.camera.position.clone().sub(this.controls.target);
    const nextLen = Math.max(7, Math.min(36, dir.length() * factor));
    dir.setLength(nextLen);
    this.camera.position.copy(this.controls.target).add(dir);
    this.controls.update();
  }

  public setAutoOrbit(enabled: boolean) {
    if (!this.controls) return;
    this.controls.autoRotate = enabled;
    this.controls.autoRotateSpeed = 1.4;
  }

  public clearParticles() {
    for (const p of this.particles) {
      this.scene.remove(p.mesh);
      (p.mesh.material as THREE.Material).dispose();
    }
    this.particles = [];
    for (const lbl of this.labels) lbl.el.remove();
    this.labels = [];
  }

  public spawnFromLog(log: TelemetryLog) {
    if (this.disposed || document.hidden) return;
    const tag = String(log.attack_tag || 'NORMAL').toUpperCase();
    if (!isVisibleAttackTag(tag)) return;

    const snap = this.getSnapshot();
    const isAttack = Boolean(log.is_suspicious || tag !== 'NORMAL');

    if (tag === 'HEAVY_DOS') {
      const now = performance.now();
      if (now - this.lastDosSpawnAt < 110) return;
      this.lastDosSpawnAt = now;
    }

    const cPos = this.nodePos.client.clone().setY(1.1);
    const sPos = this.nodePos.server.clone().setY(1.3);
    const hPos = this.nodePos.hacker.clone().setY(1.2);

    if (!isAttack && snap.mitmActive && !snap.defense.l1_network) {
      this.pushParticle({
        start: cPos,
        end: hPos,
        arcHeight: 1.5,
        speed: 0.85,
        isAttack: false,
        tag: 'NORMAL',
        mitmLeg: 1,
        color: '#D97706',
      });
      return;
    }

    if (isAttack) {
      const count = tag === 'HEAVY_DOS' ? 4 : 2;
      const color = tag === 'ARP_SPOOF' ? '#D97706' : '#DC2626';
      for (let i = 0; i < count; i++) {
        this.pushParticle({
          start: hPos,
          end: sPos,
          arcHeight: 1.6 + Math.random() * 0.5,
          speed: 0.85 + Math.random() * 0.35,
          isAttack: true,
          tag,
          color,
        });
      }
    } else {
      this.pushParticle({
        start: cPos,
        end: sPos,
        arcHeight: 1.35,
        speed: 0.78,
        isAttack: false,
        tag: 'NORMAL',
        color: '#059669',
      });
    }
  }

  private pushParticle(cfg: Omit<Particle3D, 'mesh' | 'progress' | 'lateral'>) {
    if (this.particles.length >= MAX_PARTICLES) {
      const oldest = this.particles.shift();
      if (oldest) {
        this.scene.remove(oldest.mesh);
        (oldest.mesh.material as THREE.Material).dispose();
      }
    }
    const mat = new THREE.MeshBasicMaterial({ color: cfg.color });
    const mesh = new THREE.Mesh(this.sphereGeo, mat);
    mesh.position.copy(cfg.start);
    this.scene.add(mesh);
    this.particles.push({
      ...cfg,
      mesh,
      progress: 0,
      lateral: (Math.random() - 0.5) * 0.65,
    });
  }

  private spawnLabel(worldPos: THREE.Vector3, text: string, color: string) {
    if (this.labels.length >= MAX_LABELS) {
      const oldest = this.labels.shift();
      oldest?.el.remove();
    }
    const el = document.createElement('div');
    el.className = 'topo-3d-float-label';
    el.style.borderColor = color;
    el.style.color = color;
    el.textContent = text;
    this.overlay.appendChild(el);
    this.labels.push({ pos: worldPos.clone(), text, color, alpha: 1, el });
  }

  private projectPoint(world: THREE.Vector3, w: number, h: number): ProjectedNodeCoord {
    const v = world.clone().project(this.camera);
    return {
      x: (v.x * 0.5 + 0.5) * w,
      y: (-v.y * 0.5 + 0.5) * h,
      visible: v.z < 1,
    };
  }

  private startLoop() {
    const tick = () => {
      if (this.disposed) return;
      this.rafId = requestAnimationFrame(tick);
      if (document.hidden || !this.renderer || !this.controls) return;

      const dt = Math.min(0.05, this.clock.getDelta());
      const snap = this.getSnapshot();

      // Update shield dome visibility
      this.shieldGroups.L1.visible = Boolean(snap.defense.l1_network);
      this.shieldGroups.L2.visible = Boolean(snap.defense.l2_os);
      this.shieldGroups.L3.visible = Boolean(snap.defense.l3_app);
      this.mitmLine.visible = Boolean(snap.mitmActive && !snap.defense.l1_network);

      // Smooth camera preset tween
      if (this.cameraTween) {
        this.cameraTween.t = Math.min(1, this.cameraTween.t + dt * 3.2);
        const ease = 1 - Math.pow(1 - this.cameraTween.t, 3);
        this.camera.position.lerpVectors(this.cameraTween.startPos, this.cameraTween.endPos, ease);
        this.controls.target.lerpVectors(this.cameraTween.startTarget, this.cameraTween.endTarget, ease);
        if (this.cameraTween.t >= 1) this.cameraTween = null;
      }
      this.controls.update();

      // Update particles & shield deflections
      const serverCenter = this.nodePos.server;
      for (let i = this.particles.length - 1; i >= 0; i--) {
        const p = this.particles[i];
        p.progress += dt * p.speed;

        const pos = new THREE.Vector3().lerpVectors(p.start, p.end, Math.min(1, p.progress));
        pos.y += Math.sin(Math.min(1, p.progress) * Math.PI) * p.arcHeight;
        pos.z += Math.sin(Math.min(1, p.progress) * Math.PI) * p.lateral;
        p.mesh.position.copy(pos);

        if (p.isAttack) {
          const match = resolveBlockingShieldLayer(p.tag, snap.defense);
          if (match) {
            const radius = SHIELD_RING_SPECS[match.layer].radius3d;
            const dist = Math.hypot(pos.x - serverCenter.x, pos.z - serverCenter.z);
            if (dist <= radius) {
              this.spawnLabel(pos.clone().add(new THREE.Vector3(0, 0.6, 0)), match.label, match.color);
              this.scene.remove(p.mesh);
              (p.mesh.material as THREE.Material).dispose();
              this.particles.splice(i, 1);
              continue;
            }
          }
        }

        if (p.progress >= 1) {
          if (p.mitmLeg === 1 && snap.mitmActive && !snap.defense.l1_network) {
            p.mitmLeg = 2;
            p.start = this.nodePos.hacker.clone().setY(1.2);
            p.end = this.nodePos.server.clone().setY(1.3);
            p.progress = 0;
            continue;
          }
          this.scene.remove(p.mesh);
          (p.mesh.material as THREE.Material).dispose();
          this.particles.splice(i, 1);
        }
      }

      const w = this.host.clientWidth;
      const h = this.host.clientHeight;

      // Update floating labels
      for (let i = this.labels.length - 1; i >= 0; i--) {
        const lbl = this.labels[i];
        lbl.alpha -= dt * 0.9;
        lbl.pos.y += dt * 0.7;
        if (lbl.alpha <= 0) {
          lbl.el.remove();
          this.labels.splice(i, 1);
          continue;
        }
        const pt = this.projectPoint(lbl.pos, w, h);
        lbl.el.style.left = `${pt.x}px`;
        lbl.el.style.top = `${pt.y}px`;
        lbl.el.style.opacity = String(Math.max(0, lbl.alpha));
      }

      this.renderer.render(this.scene, this.camera);

      // Project live telemetry pills below each 3D rig
      this.onProject({
        client: this.projectPoint(this.nodePos.client.clone().add(new THREE.Vector3(0, -0.3, 1.6)), w, h),
        server: this.projectPoint(this.nodePos.server.clone().add(new THREE.Vector3(0, -0.3, 1.7)), w, h),
        hacker: this.projectPoint(this.nodePos.hacker.clone().add(new THREE.Vector3(0, -0.3, 1.5)), w, h),
      });
    };
    this.rafId = requestAnimationFrame(tick);
  }

  public dispose() {
    this.disposed = true;
    if (this.rafId !== null) cancelAnimationFrame(this.rafId);
    this.resizeObserver?.disconnect();
    this.clearParticles();
    this.sphereGeo.dispose();
    this.controls?.dispose();
    this.renderer?.dispose();
    this.host.replaceChildren();
  }
}
