// Twelve bench tools drawn in code. Each builder returns a Group about 2.4 units across, centred on the
// origin, and pose(v), which moves its mechanism. Parts are merged per material, so a tool costs a few draws.
import {
  Group, Mesh, InstancedMesh, Object3D, BufferGeometry, Float32BufferAttribute, Shape, Path, Vector2, Vector3, Matrix4, Quaternion, Euler,
  CatmullRomCurve3, ExtrudeGeometry, LatheGeometry, TubeGeometry, TorusGeometry, SphereGeometry, PlaneGeometry, CircleGeometry, CylinderGeometry,
  mergeGeometries, toCreasedNormals,
} from "/vendor/three-0.188.0.04fec52b3a.min.js";

const PI = Math.PI;
const TAU = PI * 2;
const HEX = "0123456789ABCDEF";
export const ATLAS = { size: 1024, cols: 8, cell: 128 };

const smooth = (t) => { const x = Math.min(1, Math.max(0, t)); return x * x * (3 - 2 * x); };
const span = (v, a, b) => smooth((v - a) / (b - a));

// ---- shapes ----------------------------------------------------------------------------------
function rrect(w, h, r, shape = new Shape()) {
  const [x, y] = [-w / 2, -h / 2];
  r = Math.min(r, w / 2 - 1e-4, h / 2 - 1e-4);
  shape.moveTo(x + r, y).lineTo(x + w - r, y).absarc(x + w - r, y + r, r, -PI / 2, 0).lineTo(x + w, y + h - r).absarc(x + w - r, y + h - r, r, 0, PI / 2)
    .lineTo(x + r, y + h).absarc(x + r, y + h - r, r, PI / 2, PI).lineTo(x, y + r).absarc(x + r, y + r, r, PI, PI * 1.5);
  return shape;
}
const poly = (points) => new Shape(points.map(([x, y]) => new Vector2(x, y)));
const hole = (shape, x, y, r) => { shape.holes.push(new Path().absarc(x, y, r, 0, TAU, true)); return shape; };
const slot = (shape, x, y, w, h, r = 0.01) => {
  const p = rrect(w, h, r, new Path());
  shape.holes.push(new Path(p.getPoints(4).map((q) => new Vector2(q.x + x, q.y + y)).reverse()));
  return shape;
};
// A plate of thickness d along z, centred, with a bevel b.
const plate = (shape, d, b = 0.015, seg = 8) => {
  b = Math.min(b, d / 2 - 1e-3);
  const g = new ExtrudeGeometry(shape, { depth: d - 2 * b, bevelEnabled: b > 0, bevelThickness: b, bevelSize: b, bevelOffset: -b, bevelSegments: 2, curveSegments: seg });
  return g.translate(0, 0, -(d - 2 * b) / 2);
};
const box = (w, h, d, r = 0.02, b = 0.012) => plate(rrect(w, h, r), d, b, 5);
// A turned part around y with chamfered ends.
const rod = (r, h, c = 0.012, seg = 32) => new LatheGeometry([[0, -h / 2], [r - c, -h / 2], [r, -h / 2 + c], [r, h / 2 - c], [r - c, h / 2], [0, h / 2]].map(([x, y]) => new Vector2(x, y)), seg);
const lathe = (points, seg = 40) => new LatheGeometry(points.map(([x, y]) => new Vector2(x, y)), seg);
const ring = (r, tube, seg = 48, t = 10, arc = TAU) => new TorusGeometry(r, tube, t, seg, arc);
const tube = (points, r, seg = 40, radial = 10, closed = false) => new TubeGeometry(new CatmullRomCurve3(points.map((p) => new Vector3(...p)), closed, "centripetal"), seg, r, radial, closed);
const spring = (r, h, turns, wire) => tube(Array.from({ length: turns * 10 + 1 }, (_, i) => [Math.cos(i * TAU / 10) * r, -h / 2 + h * i / (turns * 10), Math.sin(i * TAU / 10) * r]), wire, turns * 14, 6);

// ---- assembly --------------------------------------------------------------------------------
const m4 = new Matrix4();
const q4 = new Quaternion();
const e3 = new Euler();
const one = new Vector3(1, 1, 1);

// UVs come from the part's own size, not from its topology, so every scan keeps one grain size.
function boxUV(geo, scale) {
  const p = geo.attributes.position;
  const uv = new Float32Array(p.count * 2);
  const [a, b, c, n] = [new Vector3(), new Vector3(), new Vector3(), new Vector3()];
  for (let i = 0; i < p.count; i += 3) {
    a.fromBufferAttribute(p, i); b.fromBufferAttribute(p, i + 1); c.fromBufferAttribute(p, i + 2);
    n.subVectors(b, a).cross(c.clone().sub(a));
    const [x, y, z] = [Math.abs(n.x), Math.abs(n.y), Math.abs(n.z)];
    [a, b, c].forEach((v, k) => {
      const [s, t] = x >= y && x >= z ? [v.z, v.y] : y >= z ? [v.x, v.z] : [v.x, v.y];
      uv[(i + k) * 2] = s * scale + 0.37;
      uv[(i + k) * 2 + 1] = t * scale + 0.21;
    });
  }
  geo.setAttribute("uv", new Float32BufferAttribute(uv, 2));
  return geo;
}

class Kit {
  constructor(mats) { this.mats = mats; this.root = new Group(); this.bins = new Map(); this.groups = new Map([["", this.root]]); }
  part(name, parent = "", pos = [0, 0, 0], rot = [0, 0, 0]) {
    const g = new Group();
    g.position.set(...pos); g.rotation.set(...rot);
    this.groups.get(parent).add(g); this.groups.set(name, g);
    return g;
  }
  add(geo, mat, { at = [0, 0, 0], rot = [0, 0, 0], in: part = "", crease = 0.6, scale = null } = {}) {
    let g = geo.index ? geo.toNonIndexed() : geo;
    g.deleteAttribute("uv"); if (g.attributes.uv1) g.deleteAttribute("uv1");
    if (scale) g.scale(...scale);
    g = toCreasedNormals(g, crease);
    g.applyMatrix4(m4.compose(new Vector3(...at), q4.setFromEuler(e3.set(...rot)), one));
    const key = `${part}|${mat}`;
    if (!this.bins.has(key)) this.bins.set(key, []);
    this.bins.get(key).push(g);
    return this;
  }
  // One glyph of the print atlas on a small quad that faces +z before rotation.
  glyph(index, w, h, mat, { at, rot = [0, 0, 0], quat = null, in: part = "" }) {
    const g = new PlaneGeometry(w, h).toNonIndexed();
    const [cx, cy] = [index % ATLAS.cols, Math.floor(index / ATLAS.cols)];
    const uv = g.attributes.uv;
    for (let i = 0; i < uv.count; i += 1) uv.setXY(i, (cx + uv.getX(i)) / ATLAS.cols, 1 - (cy + 1 - uv.getY(i)) / ATLAS.cols);
    g.applyMatrix4(m4.compose(new Vector3(...at), quat || q4.setFromEuler(e3.set(...rot)), one));
    const key = `${part}|${mat}|atlas`;
    if (!this.bins.has(key)) this.bins.set(key, []);
    this.bins.get(key).push(g);
    return this;
  }
  done(pose = () => {}) {
    for (const [key, list] of this.bins) {
      const [part, mat, atlas] = key.split("|");
      const geo = mergeGeometries(list);
      if (!atlas) boxUV(geo, this.mats[mat].userData.grain || 0.5);
      const mesh = new Mesh(geo, this.mats[mat]);
      mesh.castShadow = !["glass", "ink", "chalk"].includes(mat); mesh.receiveShadow = mesh.castShadow;
      this.groups.get(part).add(mesh);
    }
    this.bins.clear();
    pose(0);
    return { root: this.root, pose };
  }
}
const screw = (k, at, rot = [0, 0, 0], r = 0.05, mat = "steel", part = "") => {
  const q = new Quaternion().setFromEuler(new Euler(...rot));
  const lift = (z) => new Vector3(0, 0, z).applyQuaternion(q).add(new Vector3(...at)).toArray();
  k.add(new CylinderGeometry(r, r * 1.08, 0.03, 20).rotateX(PI / 2), mat, { at: lift(0.01), rot, in: part });
  k.add(box(r * 1.5, r * 0.26, 0.01, 0.002, 0.002).rotateZ(at[0] * 7 + at[1] * 3), "dark", { at: lift(0.024), rot, in: part });
};
const APERTURE = 34; // atlas cell of the Vericull mark
const letterCell = (i) => (i < 18 ? 16 + i : 22 + i); // cells 16-33, then 40-47

// ---- 1 security key --------------------------------------------------------------------------
function key(mats) {
  const k = new Kit(mats);
  const body = hole(rrect(1.5, 0.74, 0.24), -0.52, 0, 0.13);
  k.add(plate(body, 0.17, 0.035, 14), "black", { at: [-0.32, 0, 0] });
  k.add(plate(hole(rrect(1.36, 0.6, 0.2), -0.52, 0, 0.17), 0.185, 0.008, 14), "black", { at: [-0.32, 0, 0] });
  k.add(ring(0.14, 0.022, 40, 8), "steel", { at: [-0.84, 0, 0.088] }).add(ring(0.14, 0.022, 40, 8), "steel", { at: [-0.84, 0, -0.088] });
  // USB-A tongue: polymer carrier, four contacts, a stop shoulder
  k.add(box(0.66, 0.5, 0.075, 0.03, 0.01), "black", { at: [0.72, 0, -0.02] });
  k.add(box(0.1, 0.56, 0.15, 0.03, 0.015), "steel", { at: [0.42, 0, 0] });
  [-0.165, -0.055, 0.055, 0.165].forEach((y, i) => {
    const long = i === 0 || i === 3 ? 0.46 : 0.38;
    k.add(box(long, 0.066, 0.012, 0.012, 0.004), "gold", { at: [1.02 - long / 2 - (long < 0.4 ? 0.06 : 0.01), y, 0.022] });
  });
  // touch plate
  k.add(ring(0.225, 0.02, 56, 10), "steel", { at: [0.02, 0, 0.088] });
  k.part("pad", "", [0.02, 0, 0.092]);
  k.add(lathe([[0, -0.012], [0.06, -0.012], [0.14, 0.002], [0.2, 0.014], [0.205, 0], [0.2, -0.03], [0, -0.03]], 48).rotateX(PI / 2), "gold", { in: "pad" });
  k.add(ring(0.17, 0.006, 48, 6), "dark", { in: "pad", at: [0, 0, 0.012] });
  k.add(ring(0.262, 0.012, 56, 8), "led", { at: [0.02, 0, 0.09] });
  k.glyph(APERTURE, 0.15, 0.15, "chalk", { at: [-0.42, 0.0, 0.0945] });
  k.glyph(APERTURE, 0.2, 0.2, "chalk", { at: [0, 0, -0.0945], rot: [0, PI, 0] });
  // split ring with a tag
  k.part("ring", "", [-0.84, 0, 0], [0.2, 0.5, 0.35]);
  k.add(ring(0.26, 0.019, 64, 8), "steel", { in: "ring", at: [-0.25, 0, 0.02] }).add(ring(0.26, 0.019, 64, 8), "steel", { in: "ring", at: [-0.25, 0, -0.02] });
  const pad = k.groups.get("pad");
  return k.done((v) => { const p = Math.sin(PI * Math.min(1, v % 1 || (v ? 1 : 0))); pad.position.z = 0.092 - 0.022 * p; mats.led.emissiveIntensity = 0.25 + 4 * p; });
}

// ---- 2 oscilloscope probe --------------------------------------------------------------------
function probe(mats) {
  const k = new Kit(mats);
  k.part("p", "", [0.08, 0.06, 0], [0, 0, -0.86]);
  const P = { in: "p" };
  k.add(lathe([[0, -0.62], [0.09, -0.62], [0.105, -0.58], [0.115, -0.3], [0.2, -0.26], [0.215, -0.22], [0.2, -0.18], [0.125, -0.14], [0.135, 0.1], [0.12, 0.42], [0.1, 0.5], [0, 0.5]], 48), "black", P);
  for (let i = 0; i < 7; i += 1) k.add(ring(0.128, 0.011, 40, 6).rotateX(PI / 2), "black", { ...P, at: [0, -0.06 + i * 0.055, 0] });
  k.add(lathe([[0, 0.5], [0.1, 0.5], [0.1, 0.53], [0.075, 0.56], [0.075, 0.68], [0.06, 0.7], [0, 0.7]], 36), "steel", P);
  k.add(rod(0.03, 0.04, 0.006, 20).rotateX(PI / 2), "brass", { ...P, at: [0, 0.32, 0.122] });
  k.add(box(0.04, 0.008, 0.01, 0.001, 0.001), "dark", { ...P, at: [0, 0.32, 0.143] });
  k.add(rod(0.022, 0.42, 0.006, 16), "steel", { ...P, at: [0, 0.86, 0] });
  k.add(tube([[0, 1.04, 0], [0, 1.13, 0], [0.02, 1.185, 0], [0.06, 1.19, 0], [0.075, 1.15, 0], [0.07, 1.115, 0]], 0.012, 28, 8), "gold", P);
  k.part("sleeve", "p");
  k.add(lathe([[0.03, 0.68], [0.07, 0.68], [0.082, 0.72], [0.078, 0.84], [0.055, 1.05], [0.042, 1.16], [0.032, 1.16], [0.03, 0.68]], 36), "enamel", { in: "sleeve" });
  k.add(ring(0.083, 0.012, 36, 6).rotateX(PI / 2), "enamel", { in: "sleeve", at: [0, 0.75, 0] });
  // strain relief, cable, BNC
  for (let i = 0; i < 6; i += 1) k.add(ring(0.062 - i * 0.004, 0.014, 28, 6).rotateX(PI / 2), "black", { ...P, at: [0, -0.65 - i * 0.045, 0] });
  k.add(tube([[-0.44, -0.4, 0], [-0.76, -0.68, 0.02], [-0.98, -0.62, 0.1], [-0.92, -0.2, 0.2], [-0.5, 0.05, 0.12], [-0.3, 0.42, -0.05], [-0.62, 0.72, -0.12], [-0.92, 0.72, -0.05]], 0.036, 110, 10), "black");
  k.part("bnc", "", [-1.02, 0.72, -0.03], [0.1, 0.25, PI / 2 + 0.02]);
  k.add(lathe([[0, -0.1], [0.06, -0.1], [0.07, 0], [0.13, 0.02], [0.145, 0.06], [0.145, 0.24], [0.13, 0.26], [0.1, 0.26], [0.1, 0.08], [0, 0.08]], 40), "steel", { in: "bnc" });
  for (let i = 0; i < 18; i += 1) k.add(box(0.016, 0.15, 0.012, 0.003, 0.003), "steel", { in: "bnc", at: [Math.sin(i * TAU / 18) * 0.147, 0.15, Math.cos(i * TAU / 18) * 0.147], rot: [0, i * TAU / 18, 0] });
  k.add(rod(0.016, 0.2, 0.004, 14), "gold", { in: "bnc", at: [0, 0.15, 0] });
  // ground lead with its clip
  k.add(tube([[0.3, 0.1, 0.1], [0.42, -0.12, 0.2], [0.3, -0.42, 0.24], [0.42, -0.62, 0.12], [0.62, -0.66, 0.04]], 0.017, 60, 8), "wax");
  k.part("clip", "", [0.78, -0.68, 0.03], [0, 0.2, -0.12]);
  for (const s of [1, -1]) {
    k.add(plate(poly([[-0.18, 0.02], [-0.12, 0.05], [0.02, 0.055], [0.2, 0.03], [0.22, 0.008], [0.19, 0.018], [0.17, 0.004], [0.14, 0.02], [0.12, 0.006], [0.09, 0.022], [0, 0.02]]), 0.07, 0.006), "steel", { in: "clip", scale: [1, s, 1], rot: [0, 0, s * 0.1] });
  }
  k.add(rod(0.028, 0.09, 0.006, 16).rotateX(PI / 2), "steel", { in: "clip", at: [-0.04, 0, 0] });
  const sleeve = k.groups.get("sleeve");
  return k.done((v) => { sleeve.position.y = -0.15 * smooth(v); });
}

// ---- 3 cutaway pin tumbler with pick and wrench ------------------------------------------------
function lock(mats) {
  const k = new Kit(mats);
  k.part("l", "", [0.62, -0.32, 0]);
  const L = { in: "l" };
  const sector = (r0, r1, a, b) => { const s = new Shape(); s.absarc(0, 0, r1, a, b, false); if (r0) s.absarc(0, 0, r0, b, a, true); else s.lineTo(0, 0); return s; };
  // Angles are measured so that the opening faces +z, where the reader is.
  const alongX = (shape, d, b) => plate(shape, d, b, 40).rotateY(PI / 2);
  k.add(alongX(sector(0.36, 0.56, PI * 1.42, PI * 2.62), 1.5, 0.014), "brass", { ...L, rot: [0, 0, 0] });
  k.add(box(1.5, 0.74, 0.3, 0.03, 0.018), "brass", { ...L, at: [0, 0.78, -0.2] });
  k.add(box(1.5, 0.09, 0.52, 0.03, 0.015), "brass", { ...L, at: [0, 1.14, -0.06] });
  k.add(box(0.08, 0.6, 0.36, 0.02, 0.012), "brass", { ...L, at: [-0.71, 0.8, 0.03] }).add(box(0.08, 0.6, 0.36, 0.02, 0.012), "brass", { ...L, at: [0.71, 0.8, 0.03] });
  screw(k, [-0.55, 1.19, 0.05], [-PI / 2, 0, 0], 0.05, "steel", "l"); screw(k, [0.55, 1.19, 0.05], [-PI / 2, 0, 0], 0.05, "steel", "l");
  k.part("plug", "l");
  k.add(alongX(sector(0, 0.345, PI * 1.35, PI * 2.5), 1.58, 0.01), "brass", { in: "plug" });
  k.add(plate(slot(hole(new Shape().absarc(0, 0, 0.44, 0, TAU), 0, 0, 0.001), 0, -0.08, 0.07, 0.36, 0.02), 0.07, 0.014, 40).rotateY(PI / 2), "brass", { in: "plug", at: [-0.83, 0, 0] });
  k.add(box(1.4, 0.12, 0.1, 0.02, 0.01), "dark", { in: "plug", at: [0, -0.16, 0.0] });
  const heights = [0.2, 0.28, 0.16, 0.24, 0.31];
  heights.forEach((h, i) => {
    const x = -0.5 + i * 0.25;
    k.part(`pin${i}`, "l", [x, 0, 0.03]);
    k.add(lathe([[0, -0.02], [0.03, 0], [0.062, 0.05], [0.062, h - 0.012], [0.05, h], [0, h]], 22), "gold", { in: `pin${i}`, at: [0, 0, 0] });
    k.add(rod(0.062, 0.2, 0.014, 22), "steel", { in: `pin${i}`, at: [0, h + 0.106, 0] });
    k.part(`spr${i}`, "l", [x, 1.09, 0.03]);
    k.add(spring(0.05, 0.6, 7, 0.011).translate(0, -0.3, 0), "steel", { in: `spr${i}` });
  });
  // pick
  k.part("pick", "l", [-0.9, -0.1, 0.02]);
  k.add(plate(poly([[-0.3, -0.03], [1.38, -0.022], [1.44, 0.06], [1.4, 0.07], [1.34, 0.008], [-0.3, 0.03]]), 0.026, 0.005), "steel", { in: "pick" });
  k.add(box(0.6, 0.15, 0.09, 0.05, 0.025), "leather", { in: "pick", at: [-0.36, 0, 0] });
  for (const x of [-0.55, -0.36, -0.17]) k.add(rod(0.022, 0.1, 0.005, 14).rotateX(PI / 2), "brass", { in: "pick", at: [x, 0, 0] });
  // tension wrench, turns with the plug
  k.add(tube([[-0.72, -0.29, 0.02], [-1.0, -0.29, 0.02], [-1.08, -0.31, 0.05], [-1.1, -0.36, 0.16], [-1.1, -0.42, 0.95]], 0.026, 50, 8), "steel", { in: "plug" });
  const g = k.groups;
  const shear = 0.36;
  return k.done((v) => {
    heights.forEach((h, i) => {
      const y = span(v, i * 0.13, i * 0.13 + 0.16) * (shear - h);
      g.get(`pin${i}`).position.y = y;
      const top = 1.09 - (y + h + 0.206);
      g.get(`spr${i}`).scale.y = top / 0.6;
    });
    const at = Math.min(4, v / 0.13);
    const pk = g.get("pick");
    pk.position.x = -1.9 + at * 0.25;
    pk.position.y = -0.12 + 0.05 * Math.abs(Math.sin(Math.min(v, 0.68) / 0.13 * PI));
    g.get("plug").rotation.x = -0.32 * span(v, 0.72, 1);
  });
}

// ---- 4 signet --------------------------------------------------------------------------------
function signet(mats) {
  const k = new Kit(mats);
  k.add(box(1.9, 1.3, 0.035, 0.03, 0.008).rotateX(-PI / 2), "paper", { at: [0, -0.86, 0] });
  k.add(box(1.9, 1.3, 0.03, 0.03, 0.008).rotateX(-PI / 2), "paper", { at: [0.05, -0.89, 0.04], rot: [0, 0.07, 0] });
  for (let i = 0; i < 5; i += 1) k.add(box([0.62, 0.5, 0.66, 0.4, 0.55][i], 0.004, 0.022, 0.001, 0.001), "dark", { at: [-0.52 + ([0.62, 0.5, 0.66, 0.4, 0.55][i] - 0.66) / 2, -0.841, -0.42 + i * 0.13] });
  // wax with an uneven rim
  const rim = new Shape(Array.from({ length: 60 }, (_, i) => { const a = i * TAU / 60; const r = 0.4 + 0.022 * Math.sin(a * 3 + 1) + 0.016 * Math.sin(a * 7) + 0.01 * Math.sin(a * 13 + 2); return new Vector2(Math.cos(a) * r, Math.sin(a) * r); }));
  k.add(new ExtrudeGeometry(rim, { depth: 0.012, bevelEnabled: true, bevelThickness: 0.03, bevelSize: 0.035, bevelSegments: 5, curveSegments: 4 }).rotateX(-PI / 2), "wax", { at: [0.32, -0.825, 0.12], crease: 1.2 });
  k.add(ring(0.29, 0.018, 60, 8).rotateX(-PI / 2), "wax", { at: [0.32, -0.782, 0.12] });
  for (const [x, z, w, d] of [[-0.12, 0, 0.03, 0.27], [0.12, 0, 0.03, 0.27], [0, -0.12, 0.27, 0.03], [0, 0.12, 0.27, 0.03], [-0.03, 0.02, 0.022, 0.13], [0.02, 0.07, 0.12, 0.022]]) k.add(box(w, 0.024, d, 0.004, 0.004), "wax", { at: [0.32 + x, -0.782, 0.12 + z] });
  // stamp
  k.part("s", "", [0.32, 0, 0.12]);
  const S = { in: "s" };
  k.add(lathe([[0, -0.36], [0.27, -0.36], [0.3, -0.33], [0.3, -0.27], [0.27, -0.24], [0.16, -0.2], [0.12, -0.12], [0.12, -0.06], [0.15, -0.04], [0.15, 0.02], [0.11, 0.04], [0, 0.04]], 56), "brass", S);
  for (let i = 0; i < 40; i += 1) k.add(box(0.022, 0.05, 0.014, 0.003, 0.003), "brass", { ...S, at: [Math.sin(i * TAU / 40) * 0.303, -0.3, Math.cos(i * TAU / 40) * 0.303], rot: [0, i * TAU / 40, 0] });
  k.add(lathe([[0, 0.02], [0.1, 0.02], [0.115, 0.08], [0.1, 0.2], [0.13, 0.42], [0.185, 0.62], [0.2, 0.76], [0.17, 0.9], [0.1, 0.98], [0, 1.0]], 56), "enamel", S);
  k.add(ring(0.112, 0.014, 40, 8).rotateX(PI / 2), "brass", { ...S, at: [0, 0.1, 0] });
  k.add(lathe([[0, 0.985], [0.05, 0.99], [0.055, 1.01], [0.03, 1.03], [0, 1.032]], 28), "brass", S);
  const s = k.groups.get("s");
  return k.done((v) => { const x = v % 1 || (v ? 1 : 0); const down = span(x, 0, 0.38) - span(x, 0.55, 1); s.position.y = -0.06 - 0.35 * down; s.rotation.z = -0.13 * (1 - down); s.position.x = 0.32 + 0.04 * (1 - down); });
}

// ---- 5 UV EPROM ------------------------------------------------------------------------------
function eprom(mats) {
  const k = new Kit(mats);
  const notch = (w, h) => { const s = new Shape(); const [a, b] = [w / 2, h / 2]; s.moveTo(-a, -b).lineTo(a, -b).lineTo(a, b).lineTo(-a, b).lineTo(-a, 0.09).absarc(-a, 0, 0.09, PI / 2, -PI / 2, true).lineTo(-a, -b); return s; };
  k.add(plate(hole(notch(2.1, 0.86), 0, 0, 0.27), 0.09, 0.014, 40).rotateX(-PI / 2), "ceramic", { at: [0, 0.075, 0] });
  k.add(plate(notch(2.09, 0.85), 0.022, 0.004, 20).rotateX(-PI / 2), "dark", { at: [0, 0.022, 0] });
  k.add(plate(notch(2.1, 0.86), 0.1, 0.014, 20).rotateX(-PI / 2), "ceramic", { at: [0, -0.04, 0] });
  k.add(ring(0.272, 0.016, 64, 8).rotateX(PI / 2), "gold", { at: [0, 0.12, 0] });
  // the die under the window
  k.add(box(0.36, 0.3, 0.02, 0.01, 0.004).rotateX(-PI / 2), "gold", { at: [0, 0.034, 0] });
  k.add(box(0.26, 0.2, 0.022, 0.004, 0.003).rotateX(-PI / 2), "die", { at: [0, 0.045, 0] });
  for (let i = 0; i < 4; i += 1) for (let j = 0; j < 3; j += 1) k.add(box(0.052, 0.05, 0.004, 0.002, 0.001).rotateX(-PI / 2), "steel", { at: [-0.09 + i * 0.06, 0.058, -0.06 + j * 0.06] });
  for (let i = 0; i < 14; i += 1) { const s = i < 7 ? 1 : -1; const x = -0.11 + (i % 7) * 0.037; k.add(tube([[x, 0.057, s * 0.09], [x * 1.2, 0.085, s * 0.13], [x * 1.45, 0.04, s * 0.19]], 0.0035, 10, 5), "gold"); }
  k.add(rod(0.262, 0.018, 0.004, 56), "glass", { at: [0, 0.112, 0] });
  for (let i = 0; i < 28; i += 1) {
    const s = i < 14 ? 1 : -1; const x = -0.93 + (i % 14) * 0.143;
    k.add(box(0.085, 0.022, 0.1, 0.006, 0.004), "gold", { at: [x, 0.0, s * 0.475] });
    k.add(plate(poly([[-0.042, 0.02], [0.042, 0.02], [0.042, -0.16], [0.02, -0.21], [0.018, -0.46], [0, -0.49], [-0.018, -0.46], [-0.02, -0.21], [-0.042, -0.16]]), 0.022, 0.004), "gold", { at: [x, -0.008, s * 0.525], rot: [s * -0.06, 0, 0] });
  }
  k.glyph(35, 0.44, 0.44, "chalk", { at: [0.68, 0.122, 0], rot: [-PI / 2, 0, 0] });
  k.part("label", "", [-0.36, 0.13, 0]);
  k.add(box(0.72, 0.62, 0.008, 0.03, 0.002).rotateX(-PI / 2).translate(0.36, 0, 0), "foil", { in: "label" });
  k.glyph(36, 0.52, 0.52, "ink", { at: [0.36, 0.0052, 0], rot: [-PI / 2, 0, 0], in: "label" });
  const label = k.groups.get("label");
  return k.done((v) => { const t = smooth(v); label.rotation.z = 2.35 * t; label.position.y = 0.13 + 0.03 * Math.sin(PI * t); label.position.x = -0.36 - 0.05 * t; });
}

// ---- 6 write blocker -------------------------------------------------------------------------
function blocker(mats) {
  const k = new Kit(mats);
  k.add(box(1.9, 0.44, 1.12, 0.05, 0.03), "enamel");
  k.add(box(1.94, 0.035, 1.16, 0.02, 0.01), "steel", { at: [0, 0.0, 0] });
  for (const x of [-0.95, 0.95]) for (const z of [-0.56, 0.56]) k.add(box(0.2, 0.52, 0.2, 0.08, 0.03).rotateX(0), "black", { at: [x * 0.94, 0, z * 0.9] });
  for (let i = 0; i < 9; i += 1) k.add(box(0.028, 0.006, 0.36, 0.002, 0.002), "dark", { at: [-0.72 + i * 0.075, 0.221, -0.25] });
  // front: host and device ports
  k.add(box(0.62, 0.2, 0.05, 0.02, 0.01), "steel", { at: [-0.5, 0.0, 0.56] }).add(box(0.54, 0.12, 0.052, 0.01, 0.004), "dark", { at: [-0.5, 0, 0.562] });
  k.add(box(0.48, 0.03, 0.06, 0.004, 0.003), "black", { at: [-0.5, 0.01, 0.566] });
  for (let i = 0; i < 11; i += 1) k.add(box(0.022, 0.006, 0.05, 0.002, 0.001), "gold", { at: [-0.71 + i * 0.042, -0.007, 0.575] });
  k.add(box(0.34, 0.16, 0.05, 0.02, 0.01), "steel", { at: [0.12, 0, 0.56] }).add(box(0.27, 0.095, 0.052, 0.01, 0.003), "dark", { at: [0.12, 0, 0.562] }).add(box(0.24, 0.03, 0.05, 0.004, 0.002), "gold", { at: [0.12, 0.012, 0.568] });
  for (const [i, m] of ["led", "ledRed", "ledRed"].entries()) { k.add(rod(0.03, 0.04, 0.008, 20).rotateX(PI / 2), "steel", { at: [0.42 + i * 0.12, 0.06, 0.56] }); k.add(new SphereGeometry(0.022, 16, 10), m, { at: [0.42 + i * 0.12, 0.06, 0.58] }); }
  k.glyph(37, 0.36, 0.36, "chalk", { at: [0.54, -0.06, 0.5625] });
  // top: guarded lever
  k.add(box(0.5, 0.36, 0.02, 0.03, 0.006).rotateX(-PI / 2), "steel", { at: [0.5, 0.228, 0.06] });
  screw(k, [0.31, 0.238, 0.06], [-PI / 2, 0, 0], 0.034); screw(k, [0.69, 0.238, 0.06], [-PI / 2, 0, 0], 0.034);
  k.add(rod(0.075, 0.05, 0.012, 6), "steel", { at: [0.5, 0.26, 0.06] }).add(lathe([[0, 0], [0.055, 0], [0.055, 0.05], [0.035, 0.075], [0, 0.075]], 28), "steel", { at: [0.5, 0.28, 0.06] });
  k.part("lever", "", [0.5, 0.33, 0.06]);
  k.add(lathe([[0, -0.03], [0.022, -0.02], [0.026, 0.1], [0.045, 0.24], [0.05, 0.28], [0.03, 0.31], [0, 0.315]], 24), "steel", { in: "lever" });
  for (const s of [-1, 1]) k.add(plate(poly([[-0.17, 0], [-0.15, 0.24], [-0.1, 0.3], [0.1, 0.3], [0.15, 0.24], [0.17, 0]]), 0.018, 0.005), "wax", { at: [0.5, 0.235, 0.06 + s * 0.15] });
  k.glyph(38, 0.62, 0.62, "chalk", { at: [-0.42, 0.2225, 0.2], rot: [-PI / 2, 0, 0] });
  for (const x of [-0.8, 0.8]) screw(k, [x, 0.222, -0.44], [-PI / 2, 0, 0], 0.042);
  for (const x of [-0.7, 0.7]) for (const z of [-0.36, 0.36]) k.add(rod(0.09, 0.05, 0.012, 24), "black", { at: [x, -0.24, z] });
  const lever = k.groups.get("lever");
  return k.done((v) => { lever.rotation.z = 0.42 - 0.84 * smooth(v); mats.ledRed.emissiveIntensity = 0.25 + 3.5 * smooth(v); });
}

// ---- 7 byte-span caliper ---------------------------------------------------------------------
function caliper(mats) {
  const k = new Kit(mats);
  k.part("c", "", [0, 0.12, 0], [0, 0, 0.28]);
  const C = { in: "c" };
  k.add(box(2.5, 0.24, 0.05, 0.015, 0.008), "steel", C);
  k.add(box(2.46, 0.05, 0.03, 0.004, 0.004), "dark", { ...C, at: [0.02, 0.0, 0.0155] });
  // fixed jaws, long below for outside spans, short above for inside ones
  k.add(plate(poly([[-1.25, 0.1], [-1.25, -0.5], [-1.17, -0.86], [-1.09, -0.92], [-1.06, -0.86], [-1.06, -0.12], [-0.9, -0.1], [-0.9, 0.1]]), 0.07, 0.01), "steel", C);
  k.add(plate(poly([[-1.22, 0.1], [-1.13, 0.34], [-1.065, 0.44], [-1.06, 0.1]]), 0.05, 0.008), "steel", C);
  for (let i = 0; i <= 64; i += 1) {
    const h = i % 8 === 0 ? 0.085 : i % 4 === 0 ? 0.062 : 0.04;
    k.add(box(0.006, h, 0.004, 0.0008, 0.0008), "dark", { ...C, at: [-0.98 + i * 0.03, -0.115 + h / 2, 0.026] });
  }
  for (let i = 0; i <= 8; i += 1) k.glyph(i, 0.075, 0.075, "ink", { ...C, at: [-0.98 + i * 0.24, 0.045, 0.0262] });
  // slider
  k.part("slide", "c");
  const S = { in: "slide" };
  k.add(plate(poly([[-1.05, 0.1], [-1.05, -0.86], [-1.02, -0.92], [-0.94, -0.86], [-0.86, -0.5], [-0.84, -0.22], [-0.34, -0.22], [-0.34, -0.1], [-1.0, -0.1]]), 0.07, 0.01), "steel", S);
  k.add(plate(slot(rrect(0.78, 0.46, 0.03), 0.02, 0.03, 0.56, 0.17, 0.012), 0.034, 0.008), "steel", { ...S, at: [-0.68, 0.0, 0.046] });
  k.add(plate(rrect(0.78, 0.46, 0.03), 0.02, 0.006), "steel", { ...S, at: [-0.68, 0.0, -0.036] });
  k.add(plate(poly([[-1.05, 0.12], [-1.045, 0.44], [-0.98, 0.34], [-0.89, 0.12]]), 0.05, 0.008), "steel", S);
  for (let i = 0; i <= 10; i += 1) k.add(box(0.005, i % 5 ? 0.035 : 0.055, 0.004, 0.0008, 0.0008), "dark", { ...S, at: [-0.93 + i * 0.05, -0.085 - (i % 5 ? 0.0175 : 0.0275), 0.064] });
  k.add(rod(0.075, 0.07, 0.01, 30).rotateX(PI / 2), "brass", { ...S, at: [-0.42, -0.265, 0.02] });
  for (let i = 0; i < 24; i += 1) k.add(box(0.008, 0.012, 0.07, 0.001, 0.001), "brass", { ...S, at: [-0.42 + Math.sin(i * TAU / 24) * 0.076, -0.265 + Math.cos(i * TAU / 24) * 0.076, 0.02], rot: [0, 0, -i * TAU / 24] });
  k.add(rod(0.04, 0.13, 0.01, 24), "brass", { ...S, at: [-0.6, 0.29, 0.02] });
  for (let i = 0; i < 4; i += 1) k.add(ring(0.041, 0.006, 24, 6).rotateX(PI / 2), "brass", { ...S, at: [-0.6, 0.26 + i * 0.022, 0.02] });
  k.add(rod(0.012, 1.7, 0.004, 10).rotateZ(PI / 2), "steel", { ...S, at: [0.6, 0.0, -0.012] });
  const slide = k.groups.get("slide");
  // v counts eighths of the beam: the opening is v bytes on a scale of 64.
  return k.done((v) => { slide.position.x = 0.012 + v * 0.03; });
}

// ---- 8 Faraday pouch -------------------------------------------------------------------------
function pouch(mats) {
  const k = new Kit(mats);
  k.part("b", "", [0, -0.2, 0]);
  const B = { in: "b" };
  const soft = (w, h, d, r, b) => new ExtrudeGeometry(rrect(w - 2 * b, h - 2 * b, r), { depth: d - 2 * b * 0.7, bevelEnabled: true, bevelThickness: b * 0.7, bevelSize: b, bevelSegments: 5, curveSegments: 10 }).translate(0, 0, -(d - 2 * b * 0.7) / 2);
  k.add(soft(1.5, 1.5, 0.26, 0.1, 0.09), "leather", { ...B, crease: 1.0 });
  k.add(box(1.2, 0.08, 0.15, 0.03, 0.01), "foil", { ...B, at: [0, 0.735, 0] });
  k.add(box(1.52, 1.52, 0.035, 0.12, 0.012), "leather", { ...B, at: [0, 0, -0.09] });
  const stitch = (x, y, a, part, z) => k.add(new CylinderGeometry(0.009, 0.009, 0.055, 6).rotateZ(a), "thread", { in: part, at: [x, y, z] });
  for (let i = 0; i < 17; i += 1) { const y = -0.62 + i * 0.075; stitch(-0.655, y, 0, "b", 0.118); stitch(0.655, y, 0, "b", 0.118); }
  for (let i = 0; i < 17; i += 1) stitch(-0.6 + i * 0.075, -0.66, PI / 2, "b", 0.118);
  // the phone it holds
  k.part("phone", "b", [0, 0.1, 0]);
  k.add(box(0.74, 1.3, 0.075, 0.1, 0.02), "black", { in: "phone" }).add(box(0.68, 1.24, 0.006, 0.08, 0.002), "die", { in: "phone", at: [0, 0, 0.0385] });
  k.add(ring(0.018, 0.006, 20, 6), "steel", { in: "phone", at: [0, 0.57, 0.042] });
  // flap, hinged on the back edge
  k.part("flap", "b", [0, 0.76, -0.08]);
  const flap = new Shape(); flap.moveTo(-0.76, 0).lineTo(0.76, 0).lineTo(0.76, -0.42).bezierCurveTo(0.7, -0.66, 0.3, -0.74, 0, -0.76).bezierCurveTo(-0.3, -0.74, -0.7, -0.66, -0.76, -0.42).lineTo(-0.76, 0);
  k.add(plate(flap, 0.04, 0.012, 20), "leather", { in: "flap", at: [0, 0.0, 0.25], crease: 1.0 });
  k.add(plate(flap, 0.008, 0.002, 20), "foil", { in: "flap", at: [0, 0.005, 0.226], scale: [0.93, 0.93, 1] });
  k.add(box(1.52, 0.05, 0.27, 0.02, 0.016), "leather", { in: "flap", at: [0, 0.005, 0.125] });
  k.add(lathe([[0, 0], [0.085, 0], [0.09, 0.012], [0.07, 0.03], [0.03, 0.036], [0, 0.03]], 36).rotateX(PI / 2), "brass", { in: "flap", at: [0, -0.62, 0.27] }).add(ring(0.055, 0.006, 32, 6), "brass", { in: "flap", at: [0, -0.62, 0.302] });
  for (let i = 0; i < 25; i += 1) { const t = i / 24; const q = new Vector2(-0.7 + 1.4 * t, -0.4 - 0.29 * Math.sin(PI * t) ** 0.7); stitch(q.x, q.y, PI / 2 + Math.cos(PI * t) * -0.9, "flap", 0.273); }
  k.add(ring(0.055, 0.02, 32, 8), "brass", { ...B, at: [-0.66, 0.6, -0.068] }).add(ring(0.055, 0.02, 32, 8), "brass", { ...B, at: [0.66, 0.6, -0.068] });
  k.add(tube([[-0.66, 0.6, -0.12], [-0.74, 0.95, -0.2], [-0.4, 1.28, -0.18], [0.1, 1.34, -0.12], [0.56, 1.16, -0.18], [0.74, 0.86, -0.2], [0.66, 0.6, -0.12]], 0.02, 70, 8), "black", B);
  const [f, p] = [k.groups.get("flap"), k.groups.get("phone")];
  return k.done((v) => { const t = smooth(v); f.rotation.x = -2.5 * t; p.position.y = 0.0 + 0.42 * span(v, 0.45, 1); });
}

// ---- 9 cipher rotor --------------------------------------------------------------------------
function rotor(mats) {
  const k = new Kit(mats);
  k.part("tilt", "", [0, 0, 0], [0, 0, 0]);
  k.part("r", "tilt");
  const R = { in: "r" };
  const gear = new Shape(); const n = 26;
  for (let i = 0; i < n; i += 1) { const a = i * TAU / n; const pt = (r, d) => [Math.cos(a + d) * r, Math.sin(a + d) * r]; const first = pt(1.06, 0); if (i === 0) gear.moveTo(...first); else gear.lineTo(...first); gear.lineTo(...pt(1.1, 0.03)); gear.lineTo(...pt(1.1, 0.15)); gear.lineTo(...pt(1.0, 0.2)); }
  gear.closePath(); hole(gear, 0, 0, 0.6);
  k.add(plate(gear, 0.09, 0.012, 24), "steel", { ...R, at: [0, 0, -0.26] });
  k.add(plate(hole(new Shape().absarc(0, 0, 0.96, 0, TAU), 0, 0, 0.17), 0.36, 0.02, 64), "black", { ...R, at: [0, 0, -0.02] });
  k.add(plate(hole(new Shape().absarc(0, 0, 1.0, 0, TAU), 0, 0, 0.8), 0.27, 0.014, 72), "brass", { ...R, at: [0, 0, 0.02] });
  k.add(plate(hole(new Shape().absarc(0, 0, 0.62, 0, TAU), 0, 0, 0.17), 0.04, 0.01, 56), "steel", { ...R, at: [0, 0, 0.17] });
  k.add(lathe([[0.12, -0.34], [0.2, -0.34], [0.2, -0.3], [0.17, -0.28], [0.17, 0.24], [0.21, 0.26], [0.21, 0.31], [0.12, 0.31], [0.12, -0.34]], 40).rotateX(PI / 2), "steel", R);
  for (let i = 0; i < n; i += 1) {
    const a = PI / 2 - i * TAU / n;
    k.add(lathe([[0, 0], [0.03, 0], [0.03, 0.03], [0.02, 0.055], [0.01, 0.065], [0, 0.066]], 14).rotateX(PI / 2), "gold", { ...R, at: [Math.cos(a) * 0.71, Math.sin(a) * 0.71, 0.155] });
    k.add(rod(0.034, 0.02, 0.004, 14).rotateX(PI / 2), "gold", { ...R, at: [Math.cos(a) * 0.5, Math.sin(a) * 0.5, -0.206] });
    // letters read from the rim, A at the top
    const q = new Quaternion().setFromEuler(new Euler(0, 0, a - PI / 2)).multiply(new Quaternion().setFromEuler(new Euler(-PI / 2, 0, 0)));
    k.glyph(letterCell(i), 0.17, 0.17, "ink", { ...R, at: [Math.cos(a) * 1.0015, Math.sin(a) * 1.0015, 0.02], quat: q });
  }
  for (let i = 0; i < 3; i += 1) { const a = i * TAU / 3 + 0.3; screw(k, [Math.cos(a) * 0.38, Math.sin(a) * 0.38, 0.19], [0, 0, 0], 0.045, "brass", "r"); }
  // the axle it sits on, and the pawl that steps it
  k.add(rod(0.112, 1.1, 0.02, 32).rotateX(PI / 2), "steel", { in: "tilt" });
  k.add(lathe([[0, 0], [0.18, 0], [0.18, 0.03], [0.15, 0.05], [0, 0.05]], 6).rotateX(PI / 2), "steel", { in: "tilt", at: [0, 0, 0.36] });
  const r = k.groups.get("r");
  return k.done((v) => { const whole = Math.floor(v); r.rotation.z = (whole + smooth(v - whole)) * TAU / n; });
}

// ---- 10 hex dice -----------------------------------------------------------------------------
// A 16-sided die is an octagonal trapezohedron: two apexes and a zigzag belt of 16 corners.
const D16 = (() => {
  const n = 8; const c = Math.cos(PI / n); const [H, r] = [0.92, 1]; const e = H * (1 - c) / (1 + c);
  const belt = Array.from({ length: 16 }, (_, i) => new Vector3(Math.cos(i * PI / n) * r, i % 2 ? e : -e, Math.sin(i * PI / n) * r));
  const faces = [];
  for (let i = 0; i < 16; i += 1) {
    const top = i % 2 === 0; // corner i is low, so its kite hangs from the upper apex
    const apex = new Vector3(0, top ? H : -H, 0);
    const [a, b, d] = [belt[(i + 15) % 16], belt[i], belt[(i + 1) % 16]];
    const corners = top ? [apex, d, b, a] : [apex, a, b, d];
    const normal = corners[1].clone().sub(corners[0]).cross(corners[2].clone().sub(corners[0])).normalize();
    const centre = corners.reduce((s, v) => s.add(v), new Vector3()).multiplyScalar(0.25).lerp(b, 0.18);
    const up = apex.clone().sub(b).addScaledVector(normal, -apex.clone().sub(b).dot(normal)).normalize();
    const quat = new Quaternion().setFromRotationMatrix(new Matrix4().makeBasis(up.clone().cross(normal), up, normal));
    faces.push({ corners, normal, centre, quat });
  }
  return faces;
})();
// With eight kites a side no face has an exact opposite, so each upper face is paired with the lower one
// just past its antipode, and the two add up to 15.
const FACE_VALUE = D16.map(() => 0);
for (let j = 0; j < 8; j += 1) {
  const low = (j * 5 + 3) % 8;
  const x = j % 2 ? low : 15 - low;
  FACE_VALUE[j * 2] = x;
  FACE_VALUE[(j * 2 + 7) % 16] = 15 - x;
}
function die(k, part, size, body, ink) {
  const quad = (corners, grow, lift, normal) => { const mid = corners.reduce((s, v) => s.add(v), new Vector3()).multiplyScalar(0.25); const p = corners.map((v) => v.clone().lerp(mid, grow).addScaledVector(normal, lift).multiplyScalar(size)); return [p[0], p[1], p[2], p[0], p[2], p[3]]; };
  const make = (points) => { const g = new BufferGeometry(); g.setAttribute("position", new Float32BufferAttribute(points.flatMap((p) => p.toArray()), 3)); g.computeVertexNormals(); return g; };
  D16.forEach((f, i) => {
    k.add(make(quad(f.corners, 0, 0, f.normal)), "brass", { in: part, crease: 0.01 });
    const [inner, outer] = [quad(f.corners, 0.07, 0.016, f.normal), quad(f.corners, 0.045, 0, f.normal)];
    k.add(make(inner), body, { in: part, crease: 0.01 });
    const [a, b] = [[inner[0], inner[1], inner[2], inner[5]], [outer[0], outer[1], outer[2], outer[5]]];
    for (let e = 0; e < 4; e += 1) { const j = (e + 1) % 4; k.add(make([b[e], b[j], a[j], b[e], a[j], a[e]]), body, { in: part, crease: 0.01 }); }
    k.glyph(FACE_VALUE[i], 0.36 * size, 0.36 * size, ink, { in: part, at: f.centre.clone().addScaledVector(f.normal, 0.019).multiplyScalar(size).toArray(), quat: f.quat });
  });
}
function dice(mats) {
  const k = new Kit(mats);
  k.part("a", "", [-0.12, 0.02, 0]); k.part("b", "", [0.86, -0.56, 0.42], [0.4, 0.6, 0.2]);
  die(k, "a", 0.88, "enamel", "chalk"); die(k, "b", 0.4, "steel", "ink");
  const g = k.groups;
  const face = (value) => D16[FACE_VALUE.indexOf(value)];
  const toward = new Vector3(0.12, 0.42, 0.9).normalize();
  const show = (value, out) => { const f = face(value); const up = new Vector3(0, 1, 0).addScaledVector(toward, -toward.y).normalize(); const target = new Quaternion().setFromRotationMatrix(new Matrix4().makeBasis(up.clone().cross(toward), up, toward)); return out.copy(target).multiply(f.quat.clone().invert()); };
  const [from, to, tumble] = [new Quaternion(), new Quaternion(), new Quaternion()];
  const built = k.done();
  // pose(v, [previous value, next value]) turns the large die from one face to the next.
  built.pose = (v, [prev, next] = [11, 11]) => {
    const t = v % 1 || (v ? 1 : 0); show(prev, from); show(next, to);
    const spin = 1 - (1 - t) ** 3;
    tumble.setFromEuler(new Euler(TAU * 2 * (1 - spin) * (t ? 1 : 0), TAU * (1 - spin) * (t ? 1 : 0), 0));
    g.get("a").quaternion.copy(t ? tumble.multiply(to) : from);
    g.get("a").position.y = 0.02 + (t ? Math.abs(Math.sin(PI * 2.5 * spin)) * 0.34 * (1 - t) : 0);
  };
  built.pose(0);
  return built;
}

// ---- 11 canary cage --------------------------------------------------------------------------
function canary(mats) {
  const k = new Kit(mats);
  k.add(lathe([[0, -1.06], [0.78, -1.06], [0.82, -1.03], [0.82, -0.98], [0.76, -0.94], [0.76, -0.9], [0.72, -0.88], [0, -0.88]], 64), "brass");
  k.add(rod(0.7, 0.02, 0.004, 48), "paper", { at: [0, -0.875, 0] });
  const n = 22; const R = 0.72;
  for (let i = 0; i < n; i += 1) {
    const a = i * TAU / n; const [c, s] = [Math.cos(a), Math.sin(a)];
    const p = (r, y) => [c * r, y, s * r];
    if (i >= 4 && i <= 7) { k.add(tube([p(R, 0.18), p(R, 0.4), p(R * 0.86, 0.68), p(R * 0.45, 0.9), p(0.08, 0.98)], 0.014, 26, 7), "brass"); continue; }
    k.add(tube([p(R, -0.94), p(R, -0.3), p(R, 0.38), p(R * 0.86, 0.68), p(R * 0.45, 0.9), p(0.08, 0.98)], 0.014, 36, 7), "brass");
  }
  for (const y of [-0.62, 0.18, 0.54]) k.add(ring(y > 0.5 ? R * 0.95 : R, 0.018, 80, 8).rotateX(PI / 2), "brass", { at: [0, y, 0] });
  k.add(lathe([[0, 0.94], [0.12, 0.94], [0.13, 0.97], [0.09, 1.01], [0.05, 1.03], [0.05, 1.07], [0, 1.08]], 36), "brass").add(ring(0.12, 0.018, 40, 8), "steel", { at: [0, 1.19, 0] });
  // door, a little open
  const a0 = 3.5 * TAU / n;
  k.part("door", "", [Math.cos(a0) * R, -0.22, Math.sin(a0) * R], [0, -a0 + PI * 0.12, 0]);
  for (let i = 0; i < 5; i += 1) k.add(rod(0.011, 0.74, 0.003, 8), "brass", { in: "door", at: [0, 0, 0.03 + i * 0.13] });
  for (const y of [-0.36, 0, 0.36]) k.add(rod(0.012, 0.56, 0.003, 8).rotateX(PI / 2), "brass", { in: "door", at: [0, y, 0.29] });
  k.add(ring(0.035, 0.008, 20, 6).rotateY(PI / 2), "steel", { in: "door", at: [0.01, 0, 0.57] });
  // swing and bird
  k.part("swing", "", [0, 0.9, 0]);
  for (const s of [-1, 1]) k.add(tube([[0, 0, 0], [s * 0.1, -0.12, 0], [s * 0.26, -0.5, 0], [s * 0.28, -1.04, 0]], 0.01, 26, 6), "steel", { in: "swing" });
  k.add(rod(0.026, 0.66, 0.008, 16).rotateZ(PI / 2), "leather", { in: "swing", at: [0, -1.05, 0] });
  k.part("bird", "swing", [0, -0.84, 0], [0, 0.95, 0]);
  const B = { in: "bird", crease: 1.4 };
  k.add(new SphereGeometry(0.17, 28, 20).scale(0.92, 1.05, 1.25).rotateX(-0.5), "feather", B);
  k.add(new SphereGeometry(0.115, 24, 18), "feather", { ...B, at: [0, 0.2, 0.13] });
  k.add(new CylinderGeometry(0.001, 0.04, 0.12, 12).rotateX(PI / 2), "copper", { ...B, at: [0, 0.195, 0.27] });
  for (const s of [-1, 1]) {
    k.add(new SphereGeometry(0.021, 12, 8), "dark", { ...B, at: [s * 0.078, 0.23, 0.205] });
    k.add(new SphereGeometry(0.14, 20, 14).scale(0.28, 0.72, 1.3).rotateX(-0.62), "wing", { ...B, at: [s * 0.15, 0.0, -0.06] });
    k.add(tube([[s * 0.05, -0.15, 0.03], [s * 0.05, -0.2, 0.05], [s * 0.05, -0.19, 0.0]], 0.009, 10, 5), "gold", B);
  }
  k.add(plate(poly([[-0.035, 0], [0.035, 0], [0.055, -0.3], [0, -0.27], [-0.055, -0.3]]), 0.02, 0.006), "wing", { ...B, at: [0, -0.06, -0.19], rot: [0.75, 0, 0] });
  const [s, b] = [k.groups.get("swing"), k.groups.get("bird")];
  return k.done((v) => { const t = v % 1 || (v ? 1 : 0); const w2 = Math.sin(t * TAU * 2.5) * 0.3 * (1 - t); s.rotation.x = w2; b.rotation.y = 0.95 + Math.sin(t * TAU * 1.5) * 0.7 * (1 - t); b.position.y = -0.84 + Math.abs(Math.sin(t * TAU * 3)) * 0.05 * (1 - t); });
}

// ---- 12 core memory --------------------------------------------------------------------------
function core(mats) {
  const k = new Kit(mats);
  k.part("f", "", [0, 0, 0]);
  const F = { in: "f" };
  const frame = slot(rrect(2.1, 2.1, 0.06), 0, 0, 1.56, 1.56, 0.03);
  k.add(plate(frame, 0.14, 0.02, 10), "enamel", F);
  k.add(plate(slot(rrect(1.72, 1.72, 0.03), 0, 0, 1.54, 1.54, 0.02), 0.17, 0.01, 8), "black", F);
  const [N, pitch] = [8, 0.18]; const at = (i) => (i - (N - 1) / 2) * pitch;
  for (let i = 0; i < N; i += 1) {
    k.add(new CylinderGeometry(0.0085, 0.0085, 1.86, 7), "copper", { ...F, at: [at(i), 0, 0.012] });
    k.add(new CylinderGeometry(0.0085, 0.0085, 1.86, 7).rotateZ(PI / 2), "copper", { ...F, at: [0, at(i), -0.012] });
    for (const s of [-1, 1]) {
      k.add(box(0.07, 0.11, 0.03, 0.01, 0.005), "gold", { ...F, at: [at(i), s * 0.93, 0.075] }).add(new SphereGeometry(0.026, 12, 8), "steel", { ...F, at: [at(i), s * 0.92, 0.095] });
      k.add(box(0.11, 0.07, 0.03, 0.01, 0.005), "gold", { ...F, at: [s * 0.93, at(i), 0.075] }).add(new SphereGeometry(0.026, 12, 8), "steel", { ...F, at: [s * 0.92, at(i), 0.095] });
    }
  }
  // the sense wire crosses every ring on the diagonal
  const sense = []; for (let d = -N + 2; d <= N - 2; d += 2) { const o = d * pitch; const h = (0.76 - Math.abs(o) / 2); const [p, q] = [[-h + o / 2, -h - o / 2, 0], [h + o / 2, h - o / 2, 0]]; sense.push(...(((d + N) / 2) % 2 ? [p, q] : [q, p])); }
  k.add(tube(sense, 0.0065, 320, 5), "wax", F);
  for (const x of [-0.97, 0.97]) for (const y of [-0.97, 0.97]) screw(k, [x, y, 0.072], [0, 0, 0], 0.045, "steel", "f");
  k.glyph(39, 0.42, 0.42, "chalk", { ...F, at: [0, -1.0, 0.0705] });
  const rings = new InstancedMesh(toCreasedNormals(boxUV(new TorusGeometry(0.066, 0.021, 10, 26).toNonIndexed(), 0.5), 1), mats.ferrite, N * N);
  rings.castShadow = true; k.groups.get("f").add(rings);
  const o = new Object3D();
  const built = k.done();
  // pose(v, [previous bits, next bits]): a stored one leans left, a zero leans right.
  built.pose = (v, [prev, next] = [null, null]) => {
    const t = v % 1 || (v ? 1 : 0);
    for (let y = 0; y < N; y += 1) for (let x = 0; x < N; x += 1) {
      const i = y * N + x; const bit = (b) => (b ? (b[y] >> (7 - x)) & 1 : (x + y) % 2);
      const local = span(t, (i / 64) * 0.7, (i / 64) * 0.7 + 0.3);
      const lean = bit(prev) * (1 - local) + bit(next) * local;
      o.position.set(at(x), at(N - 1 - y), 0); o.rotation.set(0, PI / 2, 0); o.rotateOnWorldAxis(new Vector3(0, 0, 1), -PI / 4 + lean * PI / 2); o.updateMatrix(); rings.setMatrixAt(i, o.matrix);
    }
    rings.instanceMatrix.needsUpdate = true;
  };
  built.pose(0);
  return built;
}

export const BUILDERS = { key, probe, lock, signet, eprom, blocker, caliper, pouch, rotor, dice, canary, core };
// Resting view of each tool: yaw, pitch, scale.
export const REST = {
  key: [-0.42, 0.5, 1.12], probe: [-0.3, 0.22, 1.0], lock: [0.3, 0.24, 0.78], signet: [-0.42, 0.36, 1.0], eprom: [-0.5, 0.72, 1.06], blocker: [-0.52, 0.5, 1.08],
  caliper: [-0.18, 0.16, 0.98], pouch: [-0.4, 0.16, 0.98], rotor: [-0.62, 0.3, 1.0], dice: [0, 0, 1.05], canary: [-0.35, 0.14, 0.92], core: [-0.5, 0.34, 0.96],
};
// A charm hangs from the end that has a loop, so a few tools turn on their side in the dock.
export const HANG = { key: -Math.PI / 2, caliper: -Math.PI / 2, probe: -0.96 };
export const SLOTS = {
  key: ["steel", "enamel"], probe: ["steel", "enamel", "brass"], lock: ["brass", "steel", "leather"], signet: ["brass", "enamel"], eprom: ["steel"], blocker: ["enamel", "steel"],
  caliper: ["steel", "brass"], pouch: ["leather", "brass", "steel", "enamel"], rotor: ["brass", "steel", "enamel"], dice: ["brass", "enamel", "steel"], canary: ["brass", "steel", "leather"], core: ["enamel", "steel"],
};

// The print atlas: 0-F, the mark, plate legends and the alphabet, drawn once on a canvas.
export function drawAtlas(ctx) {
  const { cell, cols, size } = ATLAS;
  ctx.clearRect(0, 0, size, size);
  ctx.fillStyle = "#f7f7f4"; ctx.strokeStyle = "#f7f7f4"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
  const text = (i, s, px, dy = 0) => { ctx.font = `500 ${px}px "Red Hat Mono", ui-monospace, monospace`; ctx.fillText(s, (i % cols + 0.5) * cell, (Math.floor(i / cols) + 0.5) * cell + dy); };
  [...HEX].forEach((c, i) => { text(i, c, 104, 6); if (c === "6" || c === "9") ctx.fillRect((i % cols + 0.3) * cell, (Math.floor(i / cols) + 0.93) * cell, cell * 0.4, 6); });
  const [x, y] = [(APERTURE % cols) * cell, Math.floor(APERTURE / cols) * cell];
  ctx.lineWidth = 10; ctx.strokeRect(x + 14, y + 14, 100, 100); ctx.lineWidth = 9; ctx.beginPath(); ctx.moveTo(x + 40, y + 36); ctx.lineTo(x + 40, y + 88); ctx.lineTo(x + 92, y + 88); ctx.stroke();
  text(35, "27C256", 30, -16); text(35, "32K x 8", 24, 16);
  text(36, "KEEP", 40, -20); text(36, "COVERED", 27, 18);
  text(37, "HOST  DRIVE", 18);
  text(38, "READ", 44, -22); text(38, "ONLY", 44, 22);
  text(39, "64 BIT", 26);
  [..."ABCDEFGHIJKLMNOPQRSTUVWXYZ"].forEach((c, i) => { text(letterCell(i), c, 104, 6); });
}
