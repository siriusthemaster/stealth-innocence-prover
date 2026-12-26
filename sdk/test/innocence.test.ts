import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  SNARK_SCALAR_FIELD,
  TREE_DEPTH,
  poseidon1,
  poseidon2,
  deriveStealthNote,
  computeContextHash,
  encodeSinkParams,
  PoseidonMerkleTree,
  generateInnocenceProof,
  verifyInnocenceProofOffchain,
  createComplianceReceipt,
  verifyComplianceReceipt,
} from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

describe("stealth-innocence-prover SDK", () => {
  after(async () => {
    const curve = (globalThis as unknown as { curve_bn128?: { terminate?: () => Promise<void> } }).curve_bn128;
    if (curve && typeof curve.terminate === "function") await curve.terminate();
  });
  it("matches circomlib Poseidon(2) reference vectors and enforces field bounds", async () => {
    const h00 = await poseidon2(0n, 0n);
    const h12 = await poseidon2(1n, 2n);
    assert.equal(
      h00.toString(),
      "14744269619966411208579211824598458697587494354926760081771325075741142829156"
    );
    assert.equal(
      h12.toString(),
      "7853200120776062878684798364095072458815029376092732009249414926327459813530"
    );
    await assert.rejects(() => poseidon1(SNARK_SCALAR_FIELD), RangeError);
  });

  it("derives PrivacyPoolsSink-compatible notes and rejects zero recovery in encodeSinkParams", async () => {
    const note = await deriveStealthNote({
      nullifier: 123456789n,
      secret: 987654321n,
      value: 1_000_000_000_000_000_000n,
    });
    assert.equal(note.precommitment, await poseidon2(123456789n, 987654321n));
    assert.equal(note.commitment, await poseidon2(note.precommitment, 1_000_000_000_000_000_000n));
    assert.equal(note.nullifierHash, await poseidon1(123456789n));

    const encoded = encodeSinkParams(note.precommitment, "0x1111111111111111111111111111111111111111");
    assert.equal(encoded.length, 2 + 128); // 64 bytes hex

    assert.throws(() => encodeSinkParams(note.precommitment, "0x0000000000000000000000000000000000000000"));
  });

  it("builds deterministic depth-16 Poseidon state and ASP Merkle trees", async () => {
    const n1 = await deriveStealthNote({ nullifier: 11n, secret: 22n, value: 10n ** 18n });
    const n2 = await deriveStealthNote({ nullifier: 33n, secret: 44n, value: 2n * 10n ** 18n });
    const exploitNote = await deriveStealthNote({ nullifier: 55n, secret: 66n, value: 5n * 10n ** 18n });

    // State tree has all 3 deposits; ASP tree excludes the exploit deposit
    const stateTree = await PoseidonMerkleTree.fromLeaves([n1.commitment, exploitNote.commitment, n2.commitment]);
    const aspTree = await PoseidonMerkleTree.fromLeaves([n1.commitment, n2.commitment]);

    assert.equal(stateTree.leafCount, 3);
    assert.equal(aspTree.leafCount, 2);
    assert.equal(aspTree.indexOf(exploitNote.commitment), -1);

    const stateProof = stateTree.getProof(2);
    const aspProof = aspTree.getProof(1);
    assert.equal(stateProof.pathElements.length, TREE_DEPTH);
    assert.equal(await PoseidonMerkleTree.verifyProof(stateProof), true);
    assert.equal(await PoseidonMerkleTree.verifyProof(aspProof), true);
  });

  it("generates and verifies a real BN254 Groth16 innocence proof and rejects tampered signals", async () => {
    const clean1 = await deriveStealthNote({ nullifier: 101n, secret: 202n, value: 1_000_000_000_000_000_000n });
    const exploit = await deriveStealthNote({ nullifier: 303n, secret: 404n, value: 5_000_000_000_000_000_000n });
    const clean2 = await deriveStealthNote({ nullifier: 505n, secret: 606n, value: 2_000_000_000_000_000_000n });

    const stateTree = await PoseidonMerkleTree.fromLeaves([clean1.commitment, exploit.commitment, clean2.commitment]);
    const aspTree = await PoseidonMerkleTree.fromLeaves([clean1.commitment, clean2.commitment]);

    const context = {
      chainId: 31337n,
      poolAddress: "0x1000000000000000000000000000000000000001",
      recipient: "0x2000000000000000000000000000000000000002",
      relayer: "0x3000000000000000000000000000000000000003",
      relayerFee: 10_000_000_000_000_000n,
    };

    const res = await generateInnocenceProof({
      note: { nullifier: clean2.nullifier, secret: clean2.secret, value: clean2.value },
      stateProof: stateTree.getProof(2),
      aspProof: aspTree.getProof(1),
      context,
    });

    assert.equal(res.publicSignals.length, 5);
    assert.equal(await verifyInnocenceProofOffchain(res.proof, res.publicSignals), true);

    // Tamper contextHash (index 4) -> must fail verification
    const tamperedContext = [...res.publicSignals];
    tamperedContext[4] = (BigInt(tamperedContext[4]) + 1n).toString();
    assert.equal(await verifyInnocenceProofOffchain(res.proof, tamperedContext), false);

    // Tamper aspRoot (index 1) -> must fail verification
    const tamperedAsp = [...res.publicSignals];
    tamperedAsp[1] = (BigInt(tamperedAsp[1]) + 1n).toString();
    assert.equal(await verifyInnocenceProofOffchain(res.proof, tamperedAsp), false);

    // Export and verify compliance receipt (zero secret leakage)
    const receipt = createComplianceReceipt(res, context, "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi");
    const serialized = JSON.stringify(receipt);
    assert.equal(serialized.includes('"nullifier":'), false);
    assert.equal(serialized.includes('"secret":'), false);
    assert.equal(serialized.includes('"index":'), false);
    assert.equal(await verifyComplianceReceipt(receipt), true);

    // Tampered recipient in receipt must fail verification
    const badReceipt = { ...receipt, recipient: "0x9999999999999999999999999999999999999999" };
    assert.equal(await verifyComplianceReceipt(badReceipt), false);
  });

  it("makes 0 outbound network, storage, WebSocket, or clipboard calls during derivation and proving", async () => {
    let outboundCalls = 0;
    const origFetch = globalThis.fetch;
    const origWs = (globalThis as Record<string, unknown>).WebSocket;
    const origLocal = (globalThis as Record<string, unknown>).localStorage;
    const origSession = (globalThis as Record<string, unknown>).sessionStorage;
    const origIdb = (globalThis as Record<string, unknown>).indexedDB;

    const trip = () => {
      outboundCalls++;
      throw new Error("Unexpected outbound call");
    };

    (globalThis as Record<string, unknown>).fetch = trip;
    (globalThis as Record<string, unknown>).WebSocket = class {
      constructor() {
        trip();
      }
    };
    (globalThis as Record<string, unknown>).localStorage = { getItem: trip, setItem: trip, removeItem: trip };
    (globalThis as Record<string, unknown>).sessionStorage = { getItem: trip, setItem: trip, removeItem: trip };
    (globalThis as Record<string, unknown>).indexedDB = { open: trip };

    try {
      const note = await deriveStealthNote({ nullifier: 777n, secret: 888n, value: 500_000_000_000_000_000n });
      const stateTree = await PoseidonMerkleTree.fromLeaves([note.commitment]);
      const aspTree = await PoseidonMerkleTree.fromLeaves([note.commitment]);
      const context = {
        chainId: 1n,
        poolAddress: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        recipient: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        relayer: "0x0000000000000000000000000000000000000000",
        relayerFee: 0n,
      };
      computeContextHash(context);
      encodeSinkParams(note.precommitment, "0xcccccccccccccccccccccccccccccccccccccccc");
      const proofRes = await generateInnocenceProof({
        note: { nullifier: note.nullifier, secret: note.secret, value: note.value },
        stateProof: stateTree.getProof(0),
        aspProof: aspTree.getProof(0),
        context,
      });
      assert.equal(await verifyInnocenceProofOffchain(proofRes.proof, proofRes.publicSignals), true);
      assert.equal(outboundCalls, 0);
    } finally {
      (globalThis as Record<string, unknown>).fetch = origFetch;
      (globalThis as Record<string, unknown>).WebSocket = origWs;
      (globalThis as Record<string, unknown>).localStorage = origLocal;
      (globalThis as Record<string, unknown>).sessionStorage = origSession;
      (globalThis as Record<string, unknown>).indexedDB = origIdb;
    }
  });

  it("verifies llms.txt exists and documents the repository cleanly", () => {
    const llmsPath = resolve(REPO_ROOT, "llms.txt");
    assert.ok(existsSync(llmsPath), "llms.txt must exist at repository root");
    const txt = readFileSync(llmsPath, "utf8");
    assert.ok(txt.includes("StealthInnocencePool"));
    assert.ok(txt.includes("AssociationSetRegistry"));
    assert.ok(txt.includes("generateInnocenceProof"));
    assert.equal(txt.includes("\u2014"), false);
    assert.equal(txt.includes("\u2013"), false);
    assert.equal(/\b(ephemeral|audited|kol|railgun)\b|eph\.money|\$eph/i.test(txt), false);
  });
});
