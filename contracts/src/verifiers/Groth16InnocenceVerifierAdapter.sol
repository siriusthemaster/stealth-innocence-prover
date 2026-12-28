// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IInnocenceVerifier} from "../interfaces/IInnocenceVerifier.sol";
import {IGroth16Verifier} from "../interfaces/IStealthSink.sol";

/// @title Groth16InnocenceVerifierAdapter
/// @notice Adapts the snarkjs-generated BN254 Groth16 verifier (IGroth16Verifier) to the
///         proof-system-agnostic IInnocenceVerifier interface.
/// @dev Proof encoding: exactly 256 bytes, eight 32-byte big-endian words in the order
///      pA[0], pA[1], pB[0][0], pB[0][1], pB[1][0], pB[1][1], pC[0], pC[1].
///      This is identical to abi.encode(pA, pB, pC) and to the Groth16Proof struct encoding
///      used by StealthInnocencePool.sweepWithInnocenceProof(Groth16Proof, SweepParams).
///      The pB word order is the snarkjs Solidity order, unchanged from the raw verifier.
///
///      Any other length reverts with InvalidProofLength, so truncated proofs, proofs with
///      trailing bytes, and proofs from another proof system are rejected explicitly.
///      The adapter is immutable: it holds one Groth16 verifier and has no owner or setter.
contract Groth16InnocenceVerifierAdapter is IInnocenceVerifier {
    /// @notice Exact byte length of an encoded BN254 Groth16 proof (8 words).
    uint256 public constant GROTH16_PROOF_LENGTH = 256;

    /// @notice The wrapped snarkjs Groth16 verifier.
    IGroth16Verifier public immutable GROTH16_VERIFIER;

    error ZeroAddress();
    error InvalidProofLength(uint256 length);

    constructor(address groth16Verifier) {
        if (groth16Verifier == address(0)) revert ZeroAddress();
        GROTH16_VERIFIER = IGroth16Verifier(groth16Verifier);
    }

    /// @inheritdoc IInnocenceVerifier
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool) {
        if (proof.length != GROTH16_PROOF_LENGTH) revert InvalidProofLength(proof.length);

        uint256[2] memory pA;
        uint256[2][2] memory pB;
        uint256[2] memory pC;
        (pA, pB, pC) = abi.decode(proof, (uint256[2], uint256[2][2], uint256[2]));

        // Low-level staticcall: a reverting wrapped verifier, an address without code, or return
        // data other than one word equal to 1 all count as failure. (Solidity try/catch does not
        // catch the compiler's extcodesize check for an address without code.)
        (bool success, bytes memory ret) = address(GROTH16_VERIFIER).staticcall(
            abi.encodeCall(IGroth16Verifier.verifyProof, (pA, pB, pC, pubSignals))
        );
        return success && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    /// @notice Encodes a Groth16 proof into the canonical 256-byte IInnocenceVerifier format.
    function encodeProof(uint256[2] calldata pA, uint256[2][2] calldata pB, uint256[2] calldata pC)
        external
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(pA[0], pA[1], pB[0][0], pB[0][1], pB[1][0], pB[1][1], pC[0], pC[1]);
    }
}
