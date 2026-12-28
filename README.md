# stealth-innocence-prover

Non-interactive Zero-Knowledge Privacy Pools Association Set and Innocence Prover wired directly to `7702-receive` and `PrivacyPoolsSink` interfaces.

Author: Sirius (@siriusthemaster)

## Overview

`stealth-innocence-prover` lets stealth recipients (individuals and institutions) sweep stealth ETH deposits with a BN254 Groth16 proof that:

1. The deposit commitment exists in the on-chain Deposit State Tree (`stateRoot`).
2. The same deposit commitment exists in an approved Association Set Provider root (`aspRoot`), demonstrating non-membership in excluded exploit or sanctioned sets without revealing which deposit leaf belongs to the recipient.
3. The `nullifierHash` matches `Poseidon(nullifier)` and has not been spent.
4. The swept `withdrawnValue` equals the deposited note `value`.
5. The proof is bound to `contextHash = uint256(keccak256(abi.encode(chainId, poolAddress, recipient, relayer, relayerFee))) % SNARK_SCALAR_FIELD`, preventing frontrunning or fee/recipient tampering.

## Architecture

```
7702-receive Stealth Sweep
        |
        v  params = abi.encode(precommitment, recovery) [64 bytes, recovery != 0]
StealthInnocenceSink / PrivacyPoolsSink (IStealthSink)
        |
        v  IPPEntrypoint.deposit{value}(precommitment)
StealthInnocencePool (IPPEntrypoint, IPPPool)
  - On-chain depth-16 Poseidon(2) incremental Merkle tree (65,536 leaves, 64-root ring buffer)
  - Dual-root sweepWithInnocenceProof(proof, params):
      * checks stateRoot in pool history
      * checks aspRoot in AssociationSetRegistry (timelocked, IPFS CID bound, pausable)
      * checks nullifierSpent[nullifierHash] == false
      * verifies the innocence proof via an immutable IInnocenceVerifier bound at deploy time
      * Groth16InnocenceVerifierAdapter wraps Groth16Verifier (BN254 pairing, EVM precompile 0x08)
      * transfers ETH to standard EOA, EIP-7702 delegated EOA (0xef0100), or smart contract
```

## Circuit Specification

File: `circuits/innocence.circom` (Circom 2.1.6+, compiled with Circom 2.2.2)

- Curve: BN254 (`bn128`)
- Merkle depth: `16` (up to 65,536 leaves per pool)
- R1CS constraints: `18,090` (8,575 non-linear, 9,515 linear)
- Public inputs (5): `[stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]`
- Private inputs (67): `nullifier`, `secret`, `value`, `statePathElements[16]`, `statePathIndices[16]`, `aspPathElements[16]`, `aspPathIndices[16]`
- Precommitment formula: `precommitment = Poseidon(nullifier, secret)` (identical to `7702-receive` `PrivacyPoolsSink`)
- Commitment formula: `commitment = Poseidon(precommitment, value)`

## Measured On-Chain Gas Costs (Foundry EVM, Solc 0.8.28 Cancun)

| Operation | Measured Gas |
| --- | --- |
| `Groth16Verifier.verifyProof` (BN254 pairing check, 5 public inputs) | `222,271` |
| `StealthInnocencePool.sweepWithInnocenceProof` (end-to-end sweep + relayer payout, via Groth16 adapter) | `407,983` |
| `HashBasedInnocenceVerifierAdapter.verify` (Keccak-256 Merkle path, depth 3, including call overhead) | `9,662` |
| `StealthInnocencePool.sweepWithInnocenceProof` (end-to-end sweep + relayer payout, via hash-based adapter, depth 3) | `190,135` |

## Proof-System-Agnostic Verifier

`StealthInnocencePool` binds `IInnocenceVerifier public immutable VERIFIER`, chosen once in the constructor. There is no setter or admin path, so the trust model is unchanged: moving to another proof system means deploying a new pool.

- `contracts/src/interfaces/IInnocenceVerifier.sol`: `verify(bytes proof, uint256[5] pubSignals) view returns (bool)`.
- Public statement, identical for every proof system: `[stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]`.
- `contracts/src/verifiers/Groth16InnocenceVerifierAdapter.sol`: wraps the snarkjs `IGroth16Verifier`. The proof is exactly 256 bytes, eight words `pA[0], pA[1], pB[0][0], pB[0][1], pB[1][0], pB[1][1], pC[0], pC[1]` (snarkjs Solidity order). Any other length reverts with `InvalidProofLength`.
- `sweepWithInnocenceProof(bytes proof, SweepParams params)` is the generic entry point. The existing `sweepWithInnocenceProof(Groth16Proof proof, SweepParams params)` overload re-encodes the tuple into the same 256 bytes.
- The pool treats a verifier revert, empty return data, or return data other than one 32-byte word equal to 1 as `InvalidProof`.
- A future post-quantum verifier, for example a STARK verifier over the same Poseidon BN254 trees, can implement `IInnocenceVerifier` and prove the same statement against existing deposits. `contracts/test/GenericInnocenceVerifier.t.sol` binds a mock alternative verifier at deploy time without changing the pool.
- `contracts/src/verifiers/HashBasedInnocenceVerifierAdapter.sol`: a second, real, non-BN254 verifier. It uses only Keccak-256 and checks a transparent Merkle inclusion proof that the exact 5-field statement is a leaf of an immutable statement tree (`STATEMENT_ROOT`, `TREE_DEPTH`) fixed in its constructor. Leaf: `keccak256(0x00 || STATEMENT_DOMAIN || s0 || s1 || s2 || s3 || s4)`. Node: `keccak256(0x01 || left || right)`. The proof is exactly `32 + 32 * TREE_DEPTH` bytes: the leaf index, then one sibling per level. A wrong length or an index outside the tree returns false. No pairing or BN254 precompile is called.
- Scope of the hash-based adapter: it proves that the statement is in the statement set committed by `STATEMENT_ROOT`. It does not prove knowledge of a deposit secret, a nullifier preimage or an association-set path, and the statement set is curated off chain by whoever deploys the adapter. The proof is transparent. It shows that the pool is not locked to BN254 Groth16; it is not a zero-knowledge replacement for Groth16. `contracts/test/HashBasedInnocenceVerifierAdapter.t.sol` deploys the unchanged pool with this adapter and covers a successful sweep, double spend, tampered recipient, relayer fee and nullifier, wrong length, out-of-range index, mutated sibling, cross-rejection between the Groth16 and hash-based proofs, and fuzz tests that bind every public signal.

## #build

4-step quickstart:

```bash
# 1. Install TypeScript prover dependencies
npm install

# 2. Typecheck and run client-side Groth16 prover + zero-outbound-call tests
npm run typecheck && npm run test:sdk

# 3. Run Foundry unit, real on-chain BN254 Groth16 verification, and stateful invariant tests
npm run test:contracts

# 4. Run commit-SHA-seeded Foundry fuzzing and invariant suite
npm run test:fuzz
```

To recompile the Circom circuit and regenerate `contracts/src/Groth16Verifier.sol` from scratch:

```bash
npm run circuit:build
npm run fixture:export
```

## Compliance Receipts

`createComplianceReceipt(result, context, aspIpfsCid)` exports a portable JSON receipt containing the Groth16 proof, `publicSignals`, `aspRoot`, and `aspIpfsCid` without including `nullifier`, `secret`, or Merkle leaf indices. Counterparties can verify receipts offline using `verifyComplianceReceipt(receipt)`.

## What proofs and tests do not cover

1. **Trusted setup ceremony:** The bundled `artifacts/innocence_final.zkey` was produced with a single-party deterministic development Powers of Tau (`pot15`) and Phase 2 contribution for local verification. Production deployment requires a multi-party Perpetual Powers of Tau Phase 1 file and a public multi-party Phase 2 ceremony with verifiable transcript attestations.
2. **Association Set Provider governance and curation:** The circuit proves membership in an `aspRoot` registered on `AssociationSetRegistry`. It does not validate the legal, compliance, or screening methodology used by the ASP operator off-chain, nor does it prevent an ASP from excluding honest deposits if governance is compromised (mitigated operationally via timelock delays and IPFS metadata transparency).
3. **Network-level and relayer metadata privacy:** Client-side proving makes zero outbound network, storage, or clipboard calls, but submitting the sweep transaction to an RPC node or relayer can still leak IP addresses or timing metadata unless routed over privacy-preserving transport.
4. **Fixed tree capacity and native ETH scope:** The current circuit and pool use Merkle depth 16 (65,536 deposits maximum per pool instance) and support native ETH only (the ERC-20 `IPPEntrypoint.deposit` overload reverts with `UnsupportedAsset`).
5. **Formal verification and external security review:** While the repository includes Foundry unit tests, commit-SHA-seeded fuzzing, and stateful invariants, no symbolic execution (Halmos/SMT) proof of the full bytecode or independent third-party security review has been performed on these contracts.
