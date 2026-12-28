// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IInnocenceVerifier
/// @notice Proof-system-agnostic verifier interface for StealthInnocencePool.
/// @dev The public statement is fixed and independent of the proof system:
///      pubSignals = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash].
///      `proof` is an opaque byte string whose encoding is defined by the concrete verifier
///      (for BN254 Groth16 see Groth16InnocenceVerifierAdapter, which expects 256 bytes).
///      A future post-quantum verifier, for example a STARK verifier over the same Poseidon
///      BN254 trees, can implement this interface and be bound by a pool at deploy time.
///
///      Implementations MUST:
///      - be view (verification must not write state),
///      - return false, or revert, for any proof that does not prove the statement,
///      - never return true for malformed or wrong-length proof bytes.
///      StealthInnocencePool treats both false and a revert as a failed sweep.
interface IInnocenceVerifier {
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool);
}
