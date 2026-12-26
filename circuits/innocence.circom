pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/mux1.circom";

/// @notice Proves Merkle tree inclusion of a leaf using Poseidon(2) hashes.
template MerkleInclusionProof(levels) {
    signal input leaf;
    signal input pathElements[levels];
    signal input pathIndices[levels];
    signal output root;

    component hashers[levels];
    component mux[levels];

    signal hashes[levels + 1];
    hashes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        // Enforce pathIndices[i] is binary (0 or 1)
        pathIndices[i] * (1 - pathIndices[i]) === 0;

        mux[i] = MultiMux1(2);
        mux[i].c[0][0] <== hashes[i];
        mux[i].c[0][1] <== pathElements[i];
        mux[i].c[1][0] <== pathElements[i];
        mux[i].c[1][1] <== hashes[i];
        mux[i].s <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== mux[i].out[0];
        hashers[i].inputs[1] <== mux[i].out[1];

        hashes[i + 1] <== hashers[i].out;
    }

    root <== hashes[levels];
}

/// @notice Non-interactive Privacy Pools Innocence & Association Set circuit.
/// Proves knowledge of (nullifier, secret, value) such that:
///   1. precommitment = Poseidon(nullifier, secret)  (matches 7702-receive PrivacyPoolsSink)
///   2. commitment    = Poseidon(precommitment, value)
///   3. nullifierHash = Poseidon(nullifier)
///   4. value        == withdrawnValue
///   5. commitment is a leaf in stateRoot (on-chain deposit tree)
///   6. commitment is a leaf in aspRoot   (Association Set Provider approved set)
///   7. contextHash is bound into the R1CS so recipient, relayer, fee, chainId, and pool cannot be tampered with.
template StealthInnocence(levels) {
    // Public inputs
    signal input stateRoot;
    signal input aspRoot;
    signal input nullifierHash;
    signal input withdrawnValue;
    signal input contextHash;

    // Private inputs
    signal input nullifier;
    signal input secret;
    signal input value;
    signal input statePathElements[levels];
    signal input statePathIndices[levels];
    signal input aspPathElements[levels];
    signal input aspPathIndices[levels];

    // 1. Precommitment (matches PrivacyPoolsSink precommitment)
    component preHasher = Poseidon(2);
    preHasher.inputs[0] <== nullifier;
    preHasher.inputs[1] <== secret;

    // 2. Deposit commitment
    component commHasher = Poseidon(2);
    commHasher.inputs[0] <== preHasher.out;
    commHasher.inputs[1] <== value;

    // 3. Nullifier hash
    component nullHasher = Poseidon(1);
    nullHasher.inputs[0] <== nullifier;
    nullifierHash === nullHasher.out;

    // 4. Value binding
    withdrawnValue === value;

    // 5. State tree inclusion proof
    component stateProof = MerkleInclusionProof(levels);
    stateProof.leaf <== commHasher.out;
    for (var i = 0; i < levels; i++) {
        stateProof.pathElements[i] <== statePathElements[i];
        stateProof.pathIndices[i] <== statePathIndices[i];
    }
    stateRoot === stateProof.root;

    // 6. ASP Association Set inclusion proof
    component aspProof = MerkleInclusionProof(levels);
    aspProof.leaf <== commHasher.out;
    for (var i = 0; i < levels; i++) {
        aspProof.pathElements[i] <== aspPathElements[i];
        aspProof.pathIndices[i] <== aspPathIndices[i];
    }
    aspRoot === aspProof.root;

    // 7. Non-trivial context hash constraint preventing malleability
    signal contextSquared;
    contextSquared <== contextHash * contextHash;
}

component main {public [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]} = StealthInnocence(16);
