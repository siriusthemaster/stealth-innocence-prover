import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));

export const SNARK_SCALAR_FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const TREE_DEPTH = 16;
export const MAX_LEAVES = 1 << TREE_DEPTH; // 65,536

export const DEFAULT_ARTIFACTS_DIR = resolve(__dirname, "../../artifacts");
export const DEFAULT_WASM_PATH = resolve(DEFAULT_ARTIFACTS_DIR, "innocence_js/innocence.wasm");
export const DEFAULT_ZKEY_PATH = resolve(DEFAULT_ARTIFACTS_DIR, "innocence_final.zkey");
export const DEFAULT_VKEY_PATH = resolve(DEFAULT_ARTIFACTS_DIR, "verification_key.json");
