// One renderer for the codex stage, the drawer thumbnails and the charm dock. Views are plain 2D canvases;
// the renderer draws into a canvas of its own and each view copies the corner it asked for, so a page holds
// a single GPU context. WebGPU first, WebGL2 when it is missing.
import {
  WebGPURenderer, Scene, PerspectiveCamera, Group, Mesh, MeshStandardNodeMaterial, MeshBasicNodeMaterial, ShadowNodeMaterial, DirectionalLight, DataTexture, Texture, CanvasTexture,
  Box3, Color, PlaneGeometry, TorusGeometry, CylinderGeometry, MirroredRepeatWrapping, LinearFilter, LinearMipmapLinearFilter, EquirectangularReflectionMapping, HalfFloatType,
  RGBAFormat, SRGBColorSpace, NoColorSpace, LinearSRGBColorSpace, NeutralToneMapping, PCFShadowMap, DoubleSide, pmremTexture,
} from "/vendor/three-0.188.0.04fec52b3a.min.js";
import { BUILDERS, REST, HANG, SLOTS, ATLAS, drawAtlas } from "./charm-models.js";
import { PBR } from "./charm-assets.js";

export const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
const frame = () => new Promise((resolve) => { let done = false; const go = () => { if (!done) { done = true; resolve(); } }; requestAnimationFrame(go); setTimeout(go, 250); });
const idle = () => new Promise((resolve) => (window.requestIdleCallback ? requestIdleCallback(() => resolve(), { timeout: 400 }) : setTimeout(resolve, 60)));
const visible = () => (document.hidden ? new Promise((resolve) => document.addEventListener("visibilitychange", resolve, { once: true })) : null);

function probeGpu() {
  const canvas = document.createElement("canvas");
  const gl = canvas.getContext("webgl2");
  if (!gl) return { webgl: false, software: false };
  const info = gl.getExtension("WEBGL_debug_renderer_info");
  const name = String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER));
  gl.getExtension("WEBGL_lose_context")?.loseContext();
  return { webgl: true, software: /swiftshader|llvmpipe|softpipe|software|basic render/i.test(name), name };
}

// The white backdrop of the studio panorama sits behind the reader, so flat steel mirrors it.
const LIGHT_TURN = 1.4;

// ---- light -----------------------------------------------------------------------------------
const toHalf = (() => {
  const f = new Float32Array(1); const u = new Uint32Array(f.buffer);
  return (v) => { f[0] = Math.min(v, 65504); const x = u[0]; const e = (x >> 23) & 255; return e < 113 ? 0 : e > 142 ? 31743 : ((e - 112) << 10) | ((x >> 13) & 1023); };
})();
function lightTexture(data, w, h) {
  const t = new DataTexture(data, w, h, RGBAFormat, HalfFloatType);
  t.mapping = EquirectangularReflectionMapping; t.colorSpace = LinearSRGBColorSpace; t.minFilter = LinearFilter; t.magFilter = LinearFilter; t.generateMipmaps = false; t.flipY = true; t.needsUpdate = true;
  return t;
}
// 64 x 32 texels: a pale room with a window and a lamp. It lights the first frame.
function roomLight() {
  const [w, h] = [64, 32]; const data = new Uint16Array(w * h * 4);
  for (let y = 0; y < h; y += 1) for (let x = 0; x < w; x += 1) {
    const [u, v] = [x / w, y / h];
    let l = v < 0.5 ? 0.75 - v * 0.7 : 0.5 + (v - 0.5) * 0.6;
    if (Math.abs(u - 0.68) < 0.07 && Math.abs(v - 0.34) < 0.12) l = 9;
    if (Math.abs(u - 0.2) < 0.05 && Math.abs(v - 0.3) < 0.16) l = 5;
    const i = (y * w + x) * 4;
    data[i] = toHalf(l * 1.02); data[i + 1] = toHalf(l); data[i + 2] = toHalf(l * 0.95); data[i + 3] = 15360;
  }
  return lightTexture(data, w, h);
}

// ---- materials -------------------------------------------------------------------------------
const CHANNEL_PROP = { albedo: "map", normal: "normalMap", roughness: "roughnessMap", metalness: "metalnessMap", ao: "aoMap" };
const configure = (t, srgb) => { t.colorSpace = srgb ? SRGBColorSpace : NoColorSpace; t.wrapS = MirroredRepeatWrapping; t.wrapT = MirroredRepeatWrapping; t.magFilter = LinearFilter; t.minFilter = LinearMipmapLinearFilter; t.generateMipmaps = true; t.anisotropy = 1; t.needsUpdate = true; return t; };
const flat = ([r, g, b], srgb) => { const d = new Uint8Array(64); for (let i = 0; i < 16; i += 1) d.set([r, g, b, 255], i * 4); return configure(new DataTexture(d, 4, 4, RGBAFormat), srgb); };

function makeMaterials(atlas) {
  const placeholders = {};
  for (const slot of Object.keys(PBR)) {
    if (slot === "light") continue;
    placeholders[slot] = Object.fromEntries(Object.keys(CHANNEL_PROP).map((c) => [c, flat(c === "normal" ? [128, 128, 255] : PBR[slot][c][2], c === "albedo")]));
  }
  const users = {};
  const scan = (slot, { tint, rough = 1, metal = 1, bump = 1, ao = 1, grain = 0.5, side }) => {
    const m = new MeshStandardNodeMaterial({ color: new Color(...tint), roughness: rough, metalness: metal, aoMapIntensity: ao });
    m.normalScale.set(bump, bump); if (side) m.side = side;
    for (const [c, prop] of Object.entries(CHANNEL_PROP)) m[prop] = placeholders[slot][c];
    m.userData.grain = grain; (users[slot] ??= []).push(m);
    return m;
  };
  const plain = (hex, rough, metal, extra = {}) => new MeshStandardNodeMaterial({ color: new Color(hex), roughness: rough, metalness: metal, ...extra });
  const print = (hex) => new MeshStandardNodeMaterial({ color: new Color(hex), roughness: 0.8, metalness: 0, map: atlas, transparent: true, alphaTest: 0.05, polygonOffset: true, polygonOffsetFactor: -1 });
  const glow = (hex) => new MeshStandardNodeMaterial({ color: new Color(hex), roughness: 0.3, metalness: 0, emissive: new Color(hex), emissiveIntensity: 0.25 });
  const mats = {
    steel: scan("steel", { tint: [3.5, 3.45, 3.3], rough: 1.7, bump: 2, ao: 0.6, grain: 0.42 }),
    foil: scan("steel", { tint: [4.6, 4.5, 4.2], rough: 2.6, bump: 5, ao: 0.8, grain: 1.1 }),
    brass: scan("brass", { tint: [8.6, 7.6, 4.4], rough: 0.62, bump: 1.6, ao: 0.8, grain: 0.44 }),
    copper: scan("brass", { tint: [9.5, 5.6, 4.2], rough: 0.6, bump: 1, grain: 0.44 }),
    enamel: scan("enamel", { tint: [1.15, 1.25, 1.6], rough: 0.78, metal: 0, bump: 2, ao: 0.8, grain: 0.3 }),
    black: scan("enamel", { tint: [0.3, 0.2, 0.52], rough: 1.15, metal: 0, bump: 1.4, ao: 0.7, grain: 0.62 }),
    leather: scan("leather", { tint: [0.95, 0.9, 0.85], rough: 1.05, metal: 0, bump: 1.6, ao: 0.45, grain: 0.42 }),
    gold: plain("#d9a441", 0.26, 1), ceramic: plain("#8d7f74", 0.72, 0), dark: plain("#23221d", 0.7, 0), die: plain("#262a38", 0.18, 0.6), paper: plain("#eeece4", 0.9, 0), wax: plain("#9c2b1c", 0.36, 0),
    thread: plain("#e2cfa4", 0.85, 0), feather: plain("#d99a1c", 0.82, 0), wing: plain("#8a7a3a", 0.85, 0), ferrite: plain("#3a3733", 0.42, 0.35),
    glass: plain("#dfe9ea", 0.06, 0, { transparent: true, opacity: 0.28 }),
    chalk: print("#f2f1ed"), ink: print("#1d1c17"), led: glow("#2fb37f"), ledRed: glow("#e0452c"),
  };
  mats.foil.side = DoubleSide;
  return { mats, users, placeholders };
}

// ---- engine ----------------------------------------------------------------------------------
class Engine {
  constructor(gpu) {
    this.gpu = gpu; this.software = gpu.software; this.dpr = gpu.software ? 1 : Math.min(devicePixelRatio || 1, 2);
    this.views = new Set(); this.models = new Map(); this.loaded = new Set(); this.bitmaps = new Map(); this.failed = false; this.running = false; this.last = 0; this.bytes = 0;
  }

  async init() {
    const atlasCanvas = document.createElement("canvas"); atlasCanvas.width = ATLAS.size; atlasCanvas.height = ATLAS.size;
    try { await Promise.race([document.fonts.load('500 64px "Red Hat Mono"'), new Promise((r) => setTimeout(r, 600))]); } catch { /* the fallback face draws the same glyphs */ }
    drawAtlas(atlasCanvas.getContext("2d"));
    await frame();
    this.renderer = new WebGPURenderer({ antialias: !this.software, alpha: true, forceWebGL: this.gpu.forceWebGL === true });
    this.renderer.setPixelRatio(1); this.renderer.setClearColor(0x000000, 0); this.renderer.toneMapping = NeutralToneMapping; this.renderer.toneMappingExposure = 1.05;
    this.renderer.shadowMap.enabled = !this.software; this.renderer.shadowMap.type = PCFShadowMap;
    this.size = [0, 0]; this.ensure(256, 256);
    await this.renderer.init();
    this.renderer.frameAutoUpdate = false;
    await frame();
    const atlas = new CanvasTexture(atlasCanvas); atlas.colorSpace = SRGBColorSpace; atlas.anisotropy = 4;
    Object.assign(this, makeMaterials(atlas));
    this.scene = new Scene();
    this.light = pmremTexture(roomLight());
    this.scene.environmentNode = this.light; this.scene.environmentIntensity = 0.9;
    this.scene.environmentRotation.y = LIGHT_TURN;
    this.camera = new PerspectiveCamera(24, 1, 0.5, 90);
    const sun = new DirectionalLight(0xfff4e4, 1.9); sun.position.set(-2.6, 5.2, 3.4);
    if (!this.software) { sun.castShadow = true; sun.shadow.mapSize.set(1024, 1024); Object.assign(sun.shadow.camera, { left: -2.2, right: 2.2, top: 2.2, bottom: -2.2, near: 1, far: 14 }); sun.shadow.bias = -0.0006; sun.shadow.normalBias = 0.012; sun.shadow.radius = 5; }
    const rimLight = new DirectionalLight(0xdfe8f2, 0.8); rimLight.position.set(4, 2.4, -3.5);
    this.scene.add(sun, rimLight);
    this.scene.add(this.floor = this.makeFloor());
    this.scene.add(this.bails = new Group());
    await frame();
  }

  // A soft contact shadow, always, and the cast shadow on top of it when the GPU has the room for one.
  makeFloor() {
    const n = 64; const d = new Uint8Array(n * n * 4);
    for (let y = 0; y < n; y += 1) for (let x = 0; x < n; x += 1) { const r = Math.hypot(x - 31.5, y - 31.5) / 31.5; const i = (y * n + x) * 4; d[i] = 38; d[i + 1] = 37; d[i + 2] = 30; d[i + 3] = 60 * Math.max(0, 1 - r) ** 2; }
    const t = new DataTexture(d, n, n, RGBAFormat); t.colorSpace = SRGBColorSpace; t.minFilter = LinearFilter; t.magFilter = LinearFilter; t.needsUpdate = true;
    const g = new Group();
    const blob = new Mesh(new PlaneGeometry(3.4, 2.4).rotateX(-Math.PI / 2), new MeshBasicNodeMaterial({ map: t, transparent: true, depthWrite: false })); g.add(blob);
    if (!this.software) { const s = new ShadowNodeMaterial({ opacity: 0.2, transparent: true, depthWrite: false }); s.color = new Color("#26251e"); const m = new Mesh(new PlaneGeometry(9, 9).rotateX(-Math.PI / 2), s); m.position.y = 0.002; m.receiveShadow = true; g.add(m); }
    return g;
  }

  // The split ring and cord a charm hangs from in the dock. The group's origin is where the ring touches the tool.
  bail(i) {
    while (this.bails.children.length <= i) {
      const g = new Group();
      const ringMesh = new Mesh(new TorusGeometry(0.17, 0.028, 8, 36), this.mats.gold); ringMesh.position.y = 0.1;
      const cord = new Mesh(new CylinderGeometry(0.03, 0.03, 4, 8), this.mats.dark); cord.position.y = 2.26;
      g.add(ringMesh, cord); this.bails.add(g);
    }
    return this.bails.children[i];
  }

  // Lowest and highest point of a tool in its resting pose, measured once.
  extent(m, hang) {
    const key = hang ? "hung" : "stood";
    if (!m[key]) {
      const [yaw, pitch] = REST[m.id];
      m.holder.position.set(0, 0, 0); m.holder.scale.setScalar(1); m.holder.rotation.set(hang ? 0 : pitch, 0, 0); m.root.rotation.set(0, yaw, hang ? HANG[m.id] || 0 : 0);
      m.holder.updateMatrixWorld(true);
      const box = new Box3().setFromObject(m.root); m[key] = [box.min.y, box.max.y];
    }
    return m[key];
  }

  ensure(w, h) {
    if (w <= this.size[0] && h <= this.size[1]) return;
    this.size = [Math.max(w, this.size[0]), Math.max(h, this.size[1])];
    this.renderer.setSize(...this.size, false);
  }

  model(id) {
    let m = this.models.get(id);
    if (!m) {
      const { root, pose } = BUILDERS[id](this.mats);
      const holder = new Group(); holder.add(root); holder.visible = false; this.scene.add(holder);
      this.models.set(id, m = { id, holder, root, pose, value: 0, state: undefined, at: 0 });
    }
    return m;
  }

  // Draws one arrangement and copies it to the view. items: [{ id, yaw, pitch, roll, x, y, scale }]
  draw(canvas, w, h, { items, zoom = 1, floor = true, distance = 7.4, hang = false }) {
    if (w < 2 || h < 2) return false;
    this.ensure(w, h);
    const [W, H] = this.size;
    for (const m of this.models.values()) m.holder.visible = false;
    for (const b of this.bails.children) b.visible = false;
    let ground = -1.22;
    items.forEach((it, i) => {
      const m = this.model(it.id); const [low, high] = this.extent(m, hang);
      let [x, y, scale] = [it.x || 0, it.y || 0, it.scale || 1];
      if (hang) {
        // Every charm hangs from the same height and swings about a point above the picture.
        scale = Math.min(scale, 2.35 / (high - low)); const [top, arm] = [0.92, 1.6]; const drop = arm + high * scale;
        const b = this.bail(i); b.visible = true; b.rotation.z = it.roll || 0; b.position.set(Math.sin(b.rotation.z) * arm, top + arm - Math.cos(b.rotation.z) * arm, 0);
        x = Math.sin(b.rotation.z) * drop; y = top + arm - Math.cos(b.rotation.z) * drop;
      } else ground = low * scale - 0.12 - Math.abs((it.pitch || 0) - REST[it.id][1]) * 0.7;
      m.holder.visible = true; m.holder.position.set(x, y, 0); m.holder.rotation.set(it.pitch || 0, 0, it.roll || 0); m.holder.scale.setScalar(scale);
      m.root.rotation.set(0, it.yaw || 0, hang ? HANG[it.id] || 0 : 0);
      m.pose(m.at, m.state);
    });
    this.floor.visible = floor; this.floor.position.y = ground;
    const cam = this.camera;
    cam.aspect = w / h; cam.position.set(0, floor ? 1.1 : 0, distance / zoom); cam.lookAt(0, floor ? -0.05 : 0, 0);
    // The view is the top-left corner of a larger picture, so no viewport or resize is needed.
    cam.setViewOffset(w, h, 0, 0, W, H);
    // Several views may draw inside one animation frame, and each needs its own shadow pass.
    this.renderer.updateFrame();
    this.renderer.render(this.scene, cam);
    // render() leaves a frame callback of its own running for good. The loop below is the only one here.
    this.renderer._animation?.stop();
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, w, h); ctx.drawImage(this.renderer.domElement, 0, 0, w, h, 0, 0, w, h);
    return true;
  }

  // Compiles one tool off the main thread before its first draw.
  async prepare(id) {
    const fresh = !this.models.has(id); const m = this.model(id);
    if (!fresh) return;
    for (const other of this.models.values()) other.holder.visible = other === m;
    try { if (this.renderer.compileAsync) await this.renderer.compileAsync(this.scene, this.camera); } catch { /* the first draw compiles instead */ }
  }

  // ---- loop: a frame runs only while some view asks for one, and never in a hidden tab
  view(tick) { const v = { tick, active: false }; this.views.add(v); return { wake: () => { v.active = true; this.start(); }, stop: () => { v.active = false; } }; }
  start() {
    if (this.running || document.hidden || this.failed) return;
    this.running = true; this.last = performance.now();
    const loop = (now) => {
      const dt = Math.min(0.05, Math.max(0.001, (now - this.last) / 1000)); this.last = now;
      let any = false;
      for (const v of this.views) if (v.active) { v.active = v.tick(dt, now) === true; any ||= v.active; }
      if (any && !document.hidden) requestAnimationFrame(loop); else this.running = false;
    };
    requestAnimationFrame(loop);
  }
  wakeAll() { for (const v of this.views) v.active = true; this.start(); }

  // ---- scans: one map at a time, decoded off the main thread, swapped into the slot it was drawn for
  put(slot, channel, texture) { for (const m of this.users[slot] || []) m[CHANNEL_PROP[channel]] = texture; }

  async bitmap(path, flip) {
    const res = await fetch(path, { priority: "low" });
    if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
    const blob = await res.blob(); this.bytes += blob.size;
    return createImageBitmap(blob, { imageOrientation: flip ? "flipY" : "none", colorSpaceConversion: "none", premultiplyAlpha: "none" });
  }

  async loadLight() {
    if (this.loaded.has("light")) return;
    const [path, , stops, gain] = PBR.light;
    const bmp = await this.bitmap(path, false);
    const { width: w, height: h } = bmp;
    const canvas = document.createElement("canvas"); canvas.width = w; canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true, colorSpace: "srgb" }); ctx.drawImage(bmp, 0, 0); bmp.close();
    const lut = Uint16Array.from({ length: 256 }, (_, i) => toHalf((2 ** (i / 255 * stops) - 1) / gain));
    const data = new Uint16Array(w * h * 4);
    for (let y = 0; y < h; y += 32) {
      const px = ctx.getImageData(0, y, w, Math.min(32, h - y)).data;
      for (let i = 0, o = y * w * 4; i < px.length; i += 4, o += 4) { data[o] = lut[px[i]]; data[o + 1] = lut[px[i + 1]]; data[o + 2] = lut[px[i + 2]]; data[o + 3] = 15360; }
      await frame();
    }
    await visible();
    this.light.value = lightTexture(data, w, h);
    this.loaded.add("light");
  }

  loadScans(slots, onStep = () => {}) {
    const want = slots.filter((s) => !this.loaded.has(s));
    this.queue = (this.queue || Promise.resolve()).catch(() => {}).then(async () => {
      let n = 0; const total = want.length * 5 + 1;
      await this.loadLight(); onStep(n += 1, total); this.wakeAll();
      for (const slot of want) {
        if (this.loaded.has(slot)) continue;
        for (const channel of Object.keys(CHANNEL_PROP)) {
          await idle(); await visible();
          const bmp = await this.bitmap(PBR[slot][channel][0], true);
          const t = new Texture(bmp); t.flipY = false; configure(t, channel === "albedo");
          await frame();
          this.renderer.initTexture(t);
          this.put(slot, channel, t);
          if (channel === "albedo") this.bitmaps.set(slot, bmp);
          onStep(n += 1, total); this.wakeAll();
        }
        this.loaded.add(slot);
      }
    });
    return this.queue;
  }
}

let booting;
// Resolves to the engine, or to null when the browser has neither WebGPU nor WebGL2.
export function getEngine() {
  return (booting ??= (async () => {
    const gpu = probeGpu();
    let adapter = null;
    if (!gpu.software && navigator.gpu) { try { adapter = await navigator.gpu.requestAdapter(); } catch { adapter = null; } }
    if (adapter && (adapter.info?.isFallbackAdapter || adapter.isFallbackAdapter || /swiftshader|software/i.test(`${adapter.info?.architecture} ${adapter.info?.description}`))) { gpu.software = true; adapter = null; }
    if (!adapter && !gpu.webgl) return null;
    const boot = async (forceWebGL) => {
      const e = new Engine({ ...gpu, forceWebGL });
      await e.init();
      // A browser may refuse to copy a WebGPU canvas into a 2D one. One small picture tells.
      const test = document.createElement("canvas");
      e.draw(test, 48, 48, { items: [{ id: "dice" }], floor: false });
      if (!test.getContext("2d").getImageData(0, 0, 48, 48).data.some((v, i) => i % 4 === 3 && v > 0)) throw new Error("blank frame");
      return e;
    };
    try { return await boot(!adapter); } catch (error) {
      if (!adapter || !gpu.webgl) { console.warn("charm engine:", error?.message); return null; }
      try { return await boot(true); } catch (again) { console.warn("charm engine:", again?.message); return null; }
    }
  })());
}

document.addEventListener("visibilitychange", () => { if (!document.hidden && booting) booting.then((e) => e?.wakeAll()); });
export { REST, SLOTS, frame, idle };
