// Runs the wasm32-probe core module (see src/lib.rs). Exit 0 only if usize is 32 bits and every
// check holds. Usage: node run.mjs <q204 core module .wasm>
import { readFileSync } from 'node:fs';

const mod = new WebAssembly.Module(readFileSync(process.argv[2]));
const imports = {};
for (const i of WebAssembly.Module.imports(mod)) {
  imports[i.module] ??= {};
  imports[i.module][i.name] = () => {
    throw new Error(`import called: ${i.module}.${i.name}`);
  };
}
const { exports: x } = new WebAssembly.Instance(mod, imports);
let bad = 0;
const check = (ok, what) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) bad++;
};
check(x.usize_bits() === 32, `usize is 32 bits (got ${x.usize_bits()})`);
// Q2-04: a threshold above 32 bits is refused, not truncated
for (const [hi, lo] of [[1, 0], [1, 1], [1, 2], [0xffffffff, 0xffffffff]]) {
  check(x.refused(hi, lo) === 1, `Q2-04 t = ${hi} << 32 | ${lo} is refused`);
}
// controls: three members, so 1 <= t <= 3 is accepted and 0 and 4 are refused
for (const [t, want] of [[0, 1], [1, 0], [3, 0], [4, 1]]) {
  check(x.refused(0, t) === want, `control t = ${t} is ${want ? 'refused' : 'accepted'}`);
}
process.exit(bad ? 1 : 0);
