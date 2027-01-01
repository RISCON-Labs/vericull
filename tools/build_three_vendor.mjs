// SPDX-License-Identifier: MIT OR Apache-2.0
// Bundles the parts of three.js the codex and the charm dock use into one self-hosted module.
//
//   node tools/build_three_vendor.mjs <dir>
//
// <dir> is a folder outside the repository that holds node_modules/three and node_modules/esbuild
// (npm i --ignore-scripts three@0.188.0 esbuild). The site itself keeps no npm dependency.
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, unlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const EXPECTED = "0.188.0";
const from = process.argv[2];
if (!from) throw new Error("Name the folder that holds node_modules/three and node_modules/esbuild");
const modules = join(resolve(from), "node_modules");
const version = JSON.parse(readFileSync(join(modules, "three/package.json"), "utf8")).version;
if (version !== EXPECTED) throw new Error(`three ${version} found, ${EXPECTED} expected`);
const esbuild = createRequire(join(modules, "x.js"))("esbuild");
const OUT = fileURLToPath(new URL("../public/vendor/", import.meta.url));
mkdirSync(OUT, { recursive: true });

const entry = `
export {
  WebGPURenderer, Scene, PerspectiveCamera, Group, Mesh, InstancedMesh, Object3D, BufferGeometry, BufferAttribute,
  Float32BufferAttribute, MeshStandardNodeMaterial, MeshBasicNodeMaterial, ShadowNodeMaterial, DirectionalLight,
  DataTexture, Texture, CanvasTexture, Color, Vector2, Vector3, Matrix4, Quaternion, Euler, Box3, Shape, Path, CatmullRomCurve3,
  ExtrudeGeometry, LatheGeometry, TubeGeometry, TorusGeometry, CylinderGeometry, SphereGeometry, PlaneGeometry, BoxGeometry, CircleGeometry,
  RepeatWrapping, MirroredRepeatWrapping, ClampToEdgeWrapping, LinearFilter, LinearMipmapLinearFilter,
  EquirectangularReflectionMapping, HalfFloatType, RGBAFormat, SRGBColorSpace, LinearSRGBColorSpace, NoColorSpace, NeutralToneMapping, PCFShadowMap, DoubleSide,
} from "three/webgpu";
export { pmremTexture } from "three/tsl";
export { mergeGeometries, toCreasedNormals } from "three/addons/utils/BufferGeometryUtils.js";
`;
const result = await esbuild.build({
  stdin: { contents: entry, resolveDir: resolve(from), loader: "js" },
  bundle: true, format: "esm", minify: true, target: "es2022", legalComments: "none", write: false,
  banner: { js: `/* three.js ${version}, MIT License, Copyright 2010-2026 three.js authors. /vendor/three-LICENSE.txt. Bundled by tools/build_three_vendor.mjs */` },
});
const code = result.outputFiles[0].contents;
const sha256 = createHash("sha256").update(code).digest("hex");
const name = `three-${version}.${sha256.slice(0, 10)}.min.js`;
for (const old of readdirSync(OUT)) if (/^three-.*\.min\.js$/.test(old) && old !== name) unlinkSync(join(OUT, old));
writeFileSync(join(OUT, name), code);
// The file is cached for a year, so its name carries its hash and the two modules that import it follow.
for (const file of ["charm-engine.js", "charm-models.js"]) {
  const path = join(OUT, "../scripts", file); const text = readFileSync(path, "utf8");
  writeFileSync(path, text.replace(/\/vendor\/three-[^"]+\.js/, `/vendor/${name}`));
}
copyFileSync(join(modules, "three/LICENSE"), join(OUT, "three-LICENSE.txt"));
console.log(`public/vendor/${name} ${(code.length / 1024).toFixed(0)} KB sha256 ${sha256}`);
