import { buildPoseidon } from "circomlibjs";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { SNARK_SCALAR_FIELD } from "./constants.js";

type PoseidonFn = {
  (inputs: (bigint | number | string)[]): Uint8Array;
  F: { toObject(val: Uint8Array): bigint };
};

let cachedPoseidon: PoseidonFn | null = null;

async function getPoseidon(): Promise<PoseidonFn> {
  if (!cachedPoseidon) {
    cachedPoseidon = (await buildPoseidon()) as unknown as PoseidonFn;
  }
  return cachedPoseidon;
}

export function assertInField(x: bigint, label: string): void {
  if (x < 0n || x >= SNARK_SCALAR_FIELD) {
    throw new RangeError(`${label} out of BN254 scalar field bounds`);
  }
}

export async function poseidon1(a: bigint): Promise<bigint> {
  assertInField(a, "poseidon1 input");
  const p = await getPoseidon();
  return p.F.toObject(p([a]));
}

export async function poseidon2(a: bigint, b: bigint): Promise<bigint> {
  assertInField(a, "poseidon2 left");
  assertInField(b, "poseidon2 right");
  const p = await getPoseidon();
  return p.F.toObject(p([a, b]));
}

export interface StealthNoteInput {
  nullifier: bigint;
  secret: bigint;
  value: bigint;
}

export interface DerivedStealthNote extends StealthNoteInput {
  precommitment: bigint;
  commitment: bigint;
  nullifierHash: bigint;
}

/**
 * Derives PrivacyPoolsSink-compatible precommitment, pool commitment, and nullifierHash
 * strictly in memory with zero outbound calls.
 */
export async function deriveStealthNote(input: StealthNoteInput): Promise<DerivedStealthNote> {
  assertInField(input.nullifier, "nullifier");
  assertInField(input.secret, "secret");
  assertInField(input.value, "value");
  if (input.nullifier === 0n) throw new RangeError("nullifier must be non-zero");
  if (input.value === 0n) throw new RangeError("value must be non-zero");

  const precommitment = await poseidon2(input.nullifier, input.secret);
  const commitment = await poseidon2(precommitment, input.value);
  const nullifierHash = await poseidon1(input.nullifier);

  return {
    nullifier: input.nullifier,
    secret: input.secret,
    value: input.value,
    precommitment,
    commitment,
    nullifierHash,
  };
}

function encodeUint256Word(v: bigint): Uint8Array {
  if (v < 0n || v >= 1n << 256n) {
    throw new RangeError("uint256 out of range");
  }
  const hex = v.toString(16).padStart(64, "0");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function encodeAddressWord(addr: string): Uint8Array {
  const clean = addr.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(clean)) {
    throw new Error(`Invalid EVM address: ${addr}`);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 20; i++) {
    out[12 + i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export interface SweepContextInput {
  chainId: bigint;
  poolAddress: string;
  recipient: string;
  relayer: string;
  relayerFee: bigint;
}

/**
 * Matches Solidity:
 * uint256(keccak256(abi.encode(chainId, poolAddress, recipient, relayer, relayerFee))) % SNARK_SCALAR_FIELD
 */
export function computeContextHash(ctx: SweepContextInput): bigint {
  const buf = new Uint8Array(32 * 5);
  buf.set(encodeUint256Word(ctx.chainId), 0);
  buf.set(encodeAddressWord(ctx.poolAddress), 32);
  buf.set(encodeAddressWord(ctx.recipient), 64);
  buf.set(encodeAddressWord(ctx.relayer), 96);
  buf.set(encodeUint256Word(ctx.relayerFee), 128);

  const digest = keccak_256(buf);
  let acc = 0n;
  for (const byte of digest) {
    acc = (acc << 8n) | BigInt(byte);
  }
  return acc % SNARK_SCALAR_FIELD;
}

/**
 * Encodes PrivacyPoolsSink / StealthInnocenceSink 64-byte params:
 * abi.encode(uint256 precommitment, address recovery)
 */
export function encodeSinkParams(precommitment: bigint, recovery: string): string {
  assertInField(precommitment, "precommitment");
  const cleanRecovery = recovery.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(cleanRecovery) || /^0{40}$/.test(cleanRecovery)) {
    throw new Error("recovery must be a valid non-zero EVM address");
  }
  return "0x" + precommitment.toString(16).padStart(64, "0") + cleanRecovery.padStart(64, "0");
}
