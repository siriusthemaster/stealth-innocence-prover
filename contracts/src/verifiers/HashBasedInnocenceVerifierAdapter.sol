// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IInnocenceVerifier} from "../interfaces/IInnocenceVerifier.sol";

/// @title HashBasedInnocenceVerifierAdapter
/// @notice Second, non-BN254 IInnocenceVerifier implementation for StealthInnocencePool.
///         It verifies a transparent Keccak-256 Merkle inclusion proof that the exact 5-field
///         public statement [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]
///         is a leaf of an immutable statement tree fixed at deployment.
/// @dev No elliptic curve, pairing or BN254 precompile is used. Verification is only Keccak-256
///      hashing, so the pool can be deployed with a proof system
///      that does not depend on BN254 Groth16 at all.
///
///      Leaf:  keccak256(abi.encodePacked(LEAF_DOMAIN, STATEMENT_DOMAIN, s0, s1, s2, s3, s4))
///      Node:  keccak256(abi.encodePacked(NODE_DOMAIN, left, right))
///      Distinct leaf and node domain bytes prevent a node hash from being passed off as a leaf.
///
///      Proof encoding: exactly 32 + 32 * TREE_DEPTH bytes.
///        word 0            leaf index (must be < 2^TREE_DEPTH)
///        words 1..depth    sibling hashes from the leaf level upward
///      Any other length, or an index outside the tree, returns false.
///
///      What this proves: the statement was included in the statement set whose root is
///      STATEMENT_ROOT. What it does not prove: knowledge of a deposit secret, nullifier
///      preimage or association-set membership path. The statement set is curated off chain by
///      whoever deploys the adapter (for example from statements already checked by another
///      verifier), and the proof is transparent: it reveals the statement, which is public
///      anyway, and the sibling hashes. It is a real, independent verifier for the same public
///      statement, not a zero-knowledge replacement for Groth16.
///
///      The adapter is immutable: STATEMENT_ROOT and TREE_DEPTH are immutable, with no owner or
///      setter.
contract HashBasedInnocenceVerifierAdapter is IInnocenceVerifier {
    bytes1 public constant LEAF_DOMAIN = 0x00;
    bytes1 public constant NODE_DOMAIN = 0x01;
    bytes32 public constant STATEMENT_DOMAIN = keccak256("HashBasedInnocenceVerifierAdapter.statement.v1");
    uint256 public constant MAX_TREE_DEPTH = 32;

    /// @notice Root of the Keccak-256 statement tree.
    bytes32 public immutable STATEMENT_ROOT;
    /// @notice Fixed depth of the statement tree; fixes the proof length.
    uint256 public immutable TREE_DEPTH;

    error ZeroRoot();
    error InvalidTreeDepth(uint256 depth);

    constructor(bytes32 statementRoot, uint256 treeDepth) {
        if (statementRoot == bytes32(0)) revert ZeroRoot();
        if (treeDepth == 0 || treeDepth > MAX_TREE_DEPTH) revert InvalidTreeDepth(treeDepth);
        STATEMENT_ROOT = statementRoot;
        TREE_DEPTH = treeDepth;
    }

    /// @notice Leaf hash of a 5-field public statement.
    function hashStatement(uint256[5] calldata pubSignals) external pure returns (bytes32) {
        return _hashStatement(pubSignals);
    }

    function _hashStatement(uint256[5] memory s) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_DOMAIN, STATEMENT_DOMAIN, s[0], s[1], s[2], s[3], s[4]));
    }

    /// @inheritdoc IInnocenceVerifier
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool) {
        uint256 depth = TREE_DEPTH;
        if (proof.length != 32 + 32 * depth) return false;

        uint256 index = uint256(bytes32(proof[0:32]));
        if (index >= (1 << depth)) return false;

        bytes32 node = _hashStatement(pubSignals);
        for (uint256 i = 0; i < depth; ++i) {
            bytes32 sibling = bytes32(proof[32 + 32 * i:64 + 32 * i]);
            if ((index >> i) & 1 == 0) {
                node = keccak256(abi.encodePacked(NODE_DOMAIN, node, sibling));
            } else {
                node = keccak256(abi.encodePacked(NODE_DOMAIN, sibling, node));
            }
        }
        return node == STATEMENT_ROOT;
    }
}
