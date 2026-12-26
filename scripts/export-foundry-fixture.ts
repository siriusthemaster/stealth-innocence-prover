import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  deriveStealthNote,
  PoseidonMerkleTree,
  generateInnocenceProof,
  verifyInnocenceProofOffchain,
} from "../sdk/src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

function computeCreateAddress(deployerHex: string, nonce: number): string {
  const clean = deployerHex.toLowerCase().replace(/^0x/, "");
  const addrBytes = new Uint8Array(20);
  for (let i = 0; i < 20; i++) addrBytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  // RLP([20-byte address, single-byte nonce 1..127])
  const rlp = new Uint8Array(23);
  rlp[0] = 0xd6;
  rlp[1] = 0x94;
  rlp.set(addrBytes, 2);
  rlp[22] = nonce === 0 ? 0x80 : nonce;
  const hash = keccak_256(rlp);
  return "0x" + Array.from(hash.slice(12)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function main() {
  const DEPLOYER = "0x000000000000000000000000000000000000d00d";
  // Nonce 0: Groth16Verifier, 1: Poseidon2, 2: AssociationSetRegistry, 3: StealthInnocencePool
  const poolAddress = computeCreateAddress(DEPLOYER, 3);
  const chainId = 31337n;

  const recipient1 = "0x000000000000000000000000000000000000beef";
  const relayer1 = "0x000000000000000000000000000000000000cafe";
  const relayerFee1 = 10_000_000_000_000_000n; // 0.01 ETH

  const recipient7702 = "0x0000000000000000000000000000000000007702";
  const relayerZero = "0x0000000000000000000000000000000000000000";

  const clean1 = await deriveStealthNote({
    nullifier: 111111111111111111n,
    secret: 222222222222222222n,
    value: 1_000_000_000_000_000_000n, // 1 ETH
  });
  const exploit = await deriveStealthNote({
    nullifier: 333333333333333333n,
    secret: 444444444444444444n,
    value: 5_000_000_000_000_000_000n, // 5 ETH (excluded from ASP)
  });
  const clean2 = await deriveStealthNote({
    nullifier: 555555555555555555n,
    secret: 666666666666666666n,
    value: 2_000_000_000_000_000_000n, // 2 ETH (via StealthInnocenceSink)
  });

  const stateTree = await PoseidonMerkleTree.fromLeaves([
    clean1.commitment,
    exploit.commitment,
    clean2.commitment,
  ]);
  const aspTree = await PoseidonMerkleTree.fromLeaves([
    clean1.commitment,
    clean2.commitment,
  ]);

  const proof1 = await generateInnocenceProof({
    note: { nullifier: clean1.nullifier, secret: clean1.secret, value: clean1.value },
    stateProof: stateTree.getProof(0),
    aspProof: aspTree.getProof(0),
    context: {
      chainId,
      poolAddress,
      recipient: recipient1,
      relayer: relayer1,
      relayerFee: relayerFee1,
    },
  });

  const proof2 = await generateInnocenceProof({
    note: { nullifier: clean2.nullifier, secret: clean2.secret, value: clean2.value },
    stateProof: stateTree.getProof(2),
    aspProof: aspTree.getProof(1),
    context: {
      chainId,
      poolAddress,
      recipient: recipient7702,
      relayer: relayerZero,
      relayerFee: 0n,
    },
  });

  if (!(await verifyInnocenceProofOffchain(proof1.proof, proof1.publicSignals))) {
    throw new Error("proof1 failed off-chain verification");
  }
  if (!(await verifyInnocenceProofOffchain(proof2.proof, proof2.publicSignals))) {
    throw new Error("proof2 failed off-chain verification");
  }

  const fixture = {
    deployer: DEPLOYER,
    poolAddress,
    chainId: chainId.toString(),
    stateRoot: stateTree.root.toString(),
    aspRoot: aspTree.root.toString(),
    deposits: [
      {
        label: "clean1",
        precommitment: clean1.precommitment.toString(),
        commitment: clean1.commitment.toString(),
        nullifierHash: clean1.nullifierHash.toString(),
        value: clean1.value.toString(),
      },
      {
        label: "exploit",
        precommitment: exploit.precommitment.toString(),
        commitment: exploit.commitment.toString(),
        nullifierHash: exploit.nullifierHash.toString(),
        value: exploit.value.toString(),
      },
      {
        label: "clean2",
        precommitment: clean2.precommitment.toString(),
        commitment: clean2.commitment.toString(),
        nullifierHash: clean2.nullifierHash.toString(),
        value: clean2.value.toString(),
      },
    ],
    sweep1: {
      recipient: recipient1,
      relayer: relayer1,
      relayerFee: relayerFee1.toString(),
      value: clean1.value.toString(),
      nullifierHash: clean1.nullifierHash.toString(),
      contextHash: proof1.contextHash.toString(),
      pA: proof1.solidityCalldata.pA,
      pB: proof1.solidityCalldata.pB,
      pC: proof1.solidityCalldata.pC,
    },
    sweep2: {
      recipient: recipient7702,
      relayer: relayerZero,
      relayerFee: "0",
      value: clean2.value.toString(),
      nullifierHash: clean2.nullifierHash.toString(),
      contextHash: proof2.contextHash.toString(),
      pA: proof2.solidityCalldata.pA,
      pB: proof2.solidityCalldata.pB,
      pC: proof2.solidityCalldata.pC,
    },
  };

  const outDir = resolve(REPO_ROOT, "contracts/test/fixtures");
  mkdirSync(outDir, { recursive: true });
  const outPath = resolve(outDir, "real_proof_fixture.json");
  writeFileSync(outPath, JSON.stringify(fixture, null, 2) + "\n", "utf8");
  console.log("Exported real Groth16 BN254 fixture to", outPath);
  console.log("poolAddress:", poolAddress);
  console.log("stateRoot:", stateTree.root.toString());
  console.log("aspRoot:", aspTree.root.toString());
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
