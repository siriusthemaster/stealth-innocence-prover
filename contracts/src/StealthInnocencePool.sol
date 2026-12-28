// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {
    IPPEntrypoint,
    IPPPool,
    IPoseidon2,
    IAssociationSetRegistry
} from "./interfaces/IStealthSink.sol";
import {IInnocenceVerifier} from "./interfaces/IInnocenceVerifier.sol";

/// @title StealthInnocencePool
/// @notice Privacy Pools ETH deposit and non-interactive innocence sweep contract wired to
/// 7702-receive / PrivacyPoolsSink interfaces. Maintains an on-chain depth-16 Poseidon(2)
/// incremental Merkle tree and verifies dual-root innocence proofs (stateRoot + aspRoot)
/// through a proof-system-agnostic IInnocenceVerifier bound immutably at deploy time.
contract StealthInnocencePool is IPPEntrypoint, IPPPool {
    uint256 public constant TREE_DEPTH = 16;
    uint256 public constant MAX_LEAVES = 1 << TREE_DEPTH; // 65,536
    uint256 public constant ROOT_HISTORY_SIZE = 64;
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    address public constant NATIVE_ASSET = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

    struct Groth16Proof {
        uint256[2] pA;
        uint256[2][2] pB;
        uint256[2] pC;
    }

    struct SweepParams {
        uint256 stateRoot;
        uint256 aspRoot;
        uint256 nullifierHash;
        uint256 value;
        address payable recipient;
        address payable relayer;
        uint256 relayerFee;
    }

    /// @notice Proof-system-agnostic verifier fixed at deployment. There is no setter: whoever
    /// could replace the verifier could drain the pool, so changing the proof system means
    /// deploying a new pool (which can read this pool's root history) rather than an admin swap.
    IInnocenceVerifier public immutable VERIFIER;
    IPoseidon2 public immutable POSEIDON;
    IAssociationSetRegistry public immutable ASP_REGISTRY;
    uint256 public immutable POOL_SCOPE;

    uint256 public nextLeafIndex;
    uint256 public currentRootIndex;
    uint256 public totalActiveDeposits;
    uint256 public totalDepositedCount;
    uint256 public totalSweptCount;

    mapping(uint256 => uint256) public stateRoots;
    mapping(uint256 => uint256) public filledSubtrees;
    mapping(uint256 => uint256) public zeros;
    mapping(uint256 => bool) public nullifierSpent;
    mapping(uint256 => bool) public commitmentExists;

    uint256 private _locked = 1;

    event StealthDeposit(
        address indexed depositor,
        uint256 indexed commitment,
        uint256 indexed precommitment,
        uint256 value,
        uint256 leafIndex,
        uint256 newStateRoot
    );

    event InnocenceSweep(
        uint256 indexed nullifierHash,
        address indexed recipient,
        address indexed relayer,
        uint256 value,
        uint256 relayerFee,
        uint256 aspRoot
    );

    error ZeroAddress();
    error ZeroValue();
    error InvalidPrecommitment();
    error InvalidNullifier();
    error TreeFull();
    error UnknownStateRoot();
    error InvalidAspRoot();
    error AspRegistryPaused();
    error NullifierAlreadySpent();
    error FeeExceedsValue();
    error ZeroRelayerWithFee();
    error InvalidProof();
    error TransferFailed();
    error Reentrancy();
    error UnsupportedAsset();

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    /// @param verifier An IInnocenceVerifier, for example Groth16InnocenceVerifierAdapter wrapping
    /// the snarkjs BN254 Groth16 verifier, or a future post-quantum verifier.
    constructor(address verifier, address poseidon, address aspRegistry) {
        if (verifier == address(0) || poseidon == address(0) || aspRegistry == address(0)) {
            revert ZeroAddress();
        }
        VERIFIER = IInnocenceVerifier(verifier);
        POSEIDON = IPoseidon2(poseidon);
        ASP_REGISTRY = IAssociationSetRegistry(aspRegistry);
        POOL_SCOPE = uint256(keccak256(abi.encodePacked(address(this), block.chainid, NATIVE_ASSET)))
            % SNARK_SCALAR_FIELD;

        uint256 currentZero = 0;
        zeros[0] = currentZero;
        filledSubtrees[0] = currentZero;
        for (uint256 i = 1; i < TREE_DEPTH; ++i) {
            currentZero = POSEIDON.poseidon([currentZero, currentZero]);
            zeros[i] = currentZero;
            filledSubtrees[i] = currentZero;
        }
        stateRoots[0] = POSEIDON.poseidon([currentZero, currentZero]);
    }

    function ASSET() external pure returns (address) {
        return NATIVE_ASSET;
    }

    function SCOPE() external view returns (uint256) {
        return POOL_SCOPE;
    }

    function scopeToPool(uint256 scope) external view returns (address) {
        return scope == POOL_SCOPE ? address(this) : address(0);
    }

    /// @notice Deposit ETH under a PrivacyPoolsSink-compatible precommitment = Poseidon(nullifier, secret).
    function deposit(uint256 precommitment) external payable nonReentrant returns (uint256 commitment) {
        if (msg.value == 0) revert ZeroValue();
        if (precommitment == 0 || precommitment >= SNARK_SCALAR_FIELD) revert InvalidPrecommitment();
        if (nextLeafIndex >= MAX_LEAVES) revert TreeFull();

        commitment = POSEIDON.poseidon([precommitment, msg.value]);
        uint256 leafIndex = nextLeafIndex;
        uint256 newRoot = _insertLeaf(commitment);

        commitmentExists[commitment] = true;
        totalActiveDeposits += msg.value;
        totalDepositedCount += 1;

        emit StealthDeposit(msg.sender, commitment, precommitment, msg.value, leafIndex, newRoot);
    }

    /// @notice IPPEntrypoint ERC-20 overload; this native ETH pool rejects non-native assets cleanly.
    function deposit(address, uint256, uint256) external pure returns (uint256) {
        revert UnsupportedAsset();
    }

    /// @notice Sweep a stealth deposit privately using a non-interactive Groth16 innocence proof.
    /// Compatible with standard EOAs, EIP-7702 delegated EOAs, and smart contract recipients.
    /// @dev Kept for callers that pass the Groth16 tuple. The proof is re-encoded as the
    /// canonical 256-byte IInnocenceVerifier proof and verified through the same path as
    /// sweepWithInnocenceProof(bytes, SweepParams).
    function sweepWithInnocenceProof(Groth16Proof calldata proof, SweepParams calldata params) external nonReentrant {
        _sweep(
            abi.encodePacked(
                proof.pA[0], proof.pA[1], proof.pB[0][0], proof.pB[0][1], proof.pB[1][0], proof.pB[1][1], proof.pC[0], proof.pC[1]
            ),
            params
        );
    }

    /// @notice Sweep a stealth deposit privately using a proof-system-agnostic innocence proof.
    /// @param proof Opaque proof bytes interpreted by the immutable VERIFIER.
    function sweepWithInnocenceProof(bytes calldata proof, SweepParams calldata params) external nonReentrant {
        _sweep(proof, params);
    }

    function _sweep(bytes memory proof, SweepParams calldata params) private {
        if (params.value == 0) revert ZeroValue();
        if (params.recipient == address(0)) revert ZeroAddress();
        if (params.nullifierHash == 0 || params.nullifierHash >= SNARK_SCALAR_FIELD) revert InvalidNullifier();
        if (params.relayerFee > params.value) revert FeeExceedsValue();
        if (params.relayerFee != 0 && params.relayer == address(0)) revert ZeroRelayerWithFee();
        if (nullifierSpent[params.nullifierHash]) revert NullifierAlreadySpent();
        if (!isKnownStateRoot(params.stateRoot)) revert UnknownStateRoot();
        if (ASP_REGISTRY.paused()) revert AspRegistryPaused();
        if (!ASP_REGISTRY.isValidRoot(params.aspRoot)) revert InvalidAspRoot();

        uint256 contextHash = computeContextHash(params.recipient, params.relayer, params.relayerFee);
        uint256[5] memory pubSignals = [
            params.stateRoot,
            params.aspRoot,
            params.nullifierHash,
            params.value,
            contextHash
        ];

        // The verifier is untrusted code chosen at deploy time. A revert, empty return data, or
        // return data other than exactly one word equal to 1 is treated as an invalid proof.
        (bool success, bytes memory ret) =
            address(VERIFIER).staticcall(abi.encodeCall(IInnocenceVerifier.verify, (proof, pubSignals)));
        if (!success || ret.length != 32 || abi.decode(ret, (uint256)) != 1) revert InvalidProof();

        nullifierSpent[params.nullifierHash] = true;
        totalActiveDeposits -= params.value;
        totalSweptCount += 1;

        emit InnocenceSweep(
            params.nullifierHash,
            params.recipient,
            params.relayer,
            params.value,
            params.relayerFee,
            params.aspRoot
        );

        uint256 recipientAmount = params.value - params.relayerFee;
        if (recipientAmount != 0) {
            // slither-disable-next-line arbitrary-send-eth -- recipient is cryptographically bound into contextHash verified by Groth16Verifier
            (bool sentRecipient,) = params.recipient.call{value: recipientAmount}("");
            if (!sentRecipient) revert TransferFailed();
        }
        if (params.relayerFee != 0) {
            // slither-disable-next-line arbitrary-send-eth -- relayer and relayerFee are cryptographically bound into contextHash verified by Groth16Verifier
            (bool sentRelayer,) = params.relayer.call{value: params.relayerFee}("");
            if (!sentRelayer) revert TransferFailed();
        }
    }

    /// @notice Computes the public contextHash bound inside the innocence circuit.
    function computeContextHash(address recipient, address relayer, uint256 relayerFee)
        public
        view
        returns (uint256)
    {
        return uint256(keccak256(abi.encode(block.chainid, address(this), recipient, relayer, relayerFee)))
            % SNARK_SCALAR_FIELD;
    }

    function latestStateRoot() external view returns (uint256) {
        return stateRoots[currentRootIndex];
    }

    function isKnownStateRoot(uint256 root) public view returns (bool) {
        if (root == 0) return false;
        uint256 idx = currentRootIndex;
        for (uint256 i = 0; i < ROOT_HISTORY_SIZE; ++i) {
            if (stateRoots[idx] == root) return true;
            idx = idx == 0 ? ROOT_HISTORY_SIZE - 1 : idx - 1;
        }
        return false;
    }

    /// @notice Returns true for standard EOAs (code.length == 0) and EIP-7702 delegated EOAs
    /// (23-byte delegation designator starting with 0xef0100).
    function isEoaOr7702Delegated(address account) external view returns (bool) {
        bytes memory code = account.code;
        if (code.length == 0) return true;
        return code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    function _insertLeaf(uint256 leaf) private returns (uint256 newRoot) {
        uint256 currentIndex = nextLeafIndex;
        uint256 currentHash = leaf;
        uint256 left;
        uint256 right;

        for (uint256 i = 0; i < TREE_DEPTH; ++i) {
            if ((currentIndex & 1) == 0) {
                left = currentHash;
                right = zeros[i];
                filledSubtrees[i] = currentHash;
            } else {
                left = filledSubtrees[i];
                right = currentHash;
            }
            currentHash = POSEIDON.poseidon([left, right]);
            currentIndex >>= 1;
        }

        uint256 newRootIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        currentRootIndex = newRootIndex;
        stateRoots[newRootIndex] = currentHash;
        nextLeafIndex += 1;
        return currentHash;
    }
}
