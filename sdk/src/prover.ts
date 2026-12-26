import { readFileSync } from "node:fs";
import * as snarkjs from "snarkjs";
import {
  DEFAULT_VKEY_PATH,
  DEFAULT_WASM_PATH,
  DEFAULT_ZKEY_PATH,
  TREE_DEPTH,
} from "./constants.js";
import { MerkleProof, PoseidonMerkleTree } from "./merkle.js";
import {
  computeContextHash,
  deriveStealthNote,
  StealthNoteInput,
  SweepContextInput,
} from "./poseidon.js";

export interface Groth16SolidityCalldata {
  pA: [string, string];
  pB: [[string, string], [string, string]];
  pC: [string, string];
  pubSignals: [string, string, string, string, string];
}

export interface InnocenceProofInput {
  note: StealthNoteInput;
  stateProof: MerkleProof;
  aspProof: MerkleProof;
  context: SweepContextInput;
}

export interface InnocenceProofResult {
  proof: snarkjs.Groth16Proof;
  publicSignals: string[];
  solidityCalldata: Groth16SolidityCalldata;
  stateRoot: bigint;
  aspRoot: bigint;
  nullifierHash: bigint;
  withdrawnValue: bigint;
  contextHash: bigint;
  commitment: bigint;
}

export interface ProverArtifactPaths {
  wasmPath?: string;
  zkeyPath?: string;
  vkeyPath?: string;
}

export interface ComplianceReceipt {
  schema: "stealth-innocence-receipt/v1";
  generatedAt: string;
  chainId: string;
  poolAddress: string;
  aspRoot: string;
  aspIpfsCid: string;
  stateRoot: string;
  nullifierHash: string;
  withdrawnValue: string;
  recipient: string;
  relayer: string;
  relayerFee: string;
  contextHash: string;
  proof: snarkjs.Groth16Proof;
  publicSignals: string[];
}

/**
 * Generates a real BN254 Groth16 non-interactive innocence proof client-side.
 * Proves the note commitment exists in both stateRoot and aspRoot without revealing leaf index or secrets.
 */
export async function generateInnocenceProof(
  input: InnocenceProofInput,
  artifacts: ProverArtifactPaths = {}
): Promise<InnocenceProofResult> {
  const wasmPath = artifacts.wasmPath ?? DEFAULT_WASM_PATH;
  const zkeyPath = artifacts.zkeyPath ?? DEFAULT_ZKEY_PATH;

  const derived = await deriveStealthNote(input.note);
  if (input.stateProof.leaf !== derived.commitment) {
    throw new Error("stateProof leaf does not match derived note commitment");
  }
  if (input.aspProof.leaf !== derived.commitment) {
    throw new Error("aspProof leaf does not match derived note commitment");
  }
  if (input.stateProof.pathElements.length !== TREE_DEPTH || input.aspProof.pathElements.length !== TREE_DEPTH) {
    throw new Error(`Merkle proofs must have depth ${TREE_DEPTH}`);
  }
  if (!(await PoseidonMerkleTree.verifyProof(input.stateProof))) {
    throw new Error("Invalid stateProof Merkle path");
  }
  if (!(await PoseidonMerkleTree.verifyProof(input.aspProof))) {
    throw new Error("Invalid aspProof Merkle path");
  }

  const contextHash = computeContextHash(input.context);

  const circuitInput = {
    stateRoot: input.stateProof.root.toString(),
    aspRoot: input.aspProof.root.toString(),
    nullifierHash: derived.nullifierHash.toString(),
    withdrawnValue: derived.value.toString(),
    contextHash: contextHash.toString(),
    nullifier: derived.nullifier.toString(),
    secret: derived.secret.toString(),
    value: derived.value.toString(),
    statePathElements: input.stateProof.pathElements.map((x) => x.toString()),
    statePathIndices: input.stateProof.pathIndices,
    aspPathElements: input.aspProof.pathElements.map((x) => x.toString()),
    aspPathIndices: input.aspProof.pathIndices,
  };

  const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);

  const rawCalldata = await snarkjs.groth16.exportSolidityCallData(proof, publicSignals);
  const parsed = JSON.parse("[" + rawCalldata + "]") as [
    [string, string],
    [[string, string], [string, string]],
    [string, string],
    [string, string, string, string, string],
  ];

  return {
    proof,
    publicSignals,
    solidityCalldata: {
      pA: parsed[0],
      pB: parsed[1],
      pC: parsed[2],
      pubSignals: parsed[3],
    },
    stateRoot: input.stateProof.root,
    aspRoot: input.aspProof.root,
    nullifierHash: derived.nullifierHash,
    withdrawnValue: derived.value,
    contextHash,
    commitment: derived.commitment,
  };
}

export async function verifyInnocenceProofOffchain(
  proof: snarkjs.Groth16Proof,
  publicSignals: string[],
  vkeyPath: string = DEFAULT_VKEY_PATH
): Promise<boolean> {
  const vkey = JSON.parse(readFileSync(vkeyPath, "utf8"));
  return snarkjs.groth16.verify(vkey, publicSignals, proof);
}

/**
 * Exports a shareable compliance / innocence receipt containing zero secret material and zero leaf index.
 */
export function createComplianceReceipt(
  result: InnocenceProofResult,
  context: SweepContextInput,
  aspIpfsCid: string
): ComplianceReceipt {
  if (!aspIpfsCid || aspIpfsCid.trim().length === 0) {
    throw new Error("aspIpfsCid must be non-empty");
  }
  return {
    schema: "stealth-innocence-receipt/v1",
    generatedAt: new Date().toISOString(),
    chainId: context.chainId.toString(),
    poolAddress: context.poolAddress,
    aspRoot: result.aspRoot.toString(),
    aspIpfsCid,
    stateRoot: result.stateRoot.toString(),
    nullifierHash: result.nullifierHash.toString(),
    withdrawnValue: result.withdrawnValue.toString(),
    recipient: context.recipient,
    relayer: context.relayer,
    relayerFee: context.relayerFee.toString(),
    contextHash: result.contextHash.toString(),
    proof: result.proof,
    publicSignals: result.publicSignals,
  };
}

/**
 * Verifies a ComplianceReceipt off-chain: checks contextHash recomputation, publicSignals binding,
 * and Groth16 BN254 proof validity.
 */
export async function verifyComplianceReceipt(
  receipt: ComplianceReceipt,
  vkeyPath: string = DEFAULT_VKEY_PATH
): Promise<boolean> {
  if (receipt.schema !== "stealth-innocence-receipt/v1") return false;
  const expectedContextHash = computeContextHash({
    chainId: BigInt(receipt.chainId),
    poolAddress: receipt.poolAddress,
    recipient: receipt.recipient,
    relayer: receipt.relayer,
    relayerFee: BigInt(receipt.relayerFee),
  });
  if (expectedContextHash.toString() !== receipt.contextHash) return false;
  const expectedSignals = [
    receipt.stateRoot,
    receipt.aspRoot,
    receipt.nullifierHash,
    receipt.withdrawnValue,
    receipt.contextHash,
  ];
  if (receipt.publicSignals.length !== 5) return false;
  for (let i = 0; i < 5; i++) {
    if (receipt.publicSignals[i] !== expectedSignals[i]) return false;
  }
  return verifyInnocenceProofOffchain(receipt.proof, receipt.publicSignals, vkeyPath);
}
