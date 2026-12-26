// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAssociationSetRegistry} from "./interfaces/IStealthSink.sol";

/// @title AssociationSetRegistry
/// @notice Association Set Provider (ASP) root registry with a monotonic 64-entry ring buffer,
/// timelocked root updates, IPFS metadata CID binding, emergency pause, and two-step governance.
contract AssociationSetRegistry is IAssociationSetRegistry {
    uint256 public constant ROOT_HISTORY_SIZE = 64;
    uint256 public constant MAX_TIMELOCK_DELAY = 30 days;
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct RootEntry {
        uint256 root;
        uint64 activatedAt;
        uint64 sequence;
        string ipfsCid;
    }

    struct PendingUpdate {
        uint256 root;
        uint64 readyAt;
        bool active;
        string ipfsCid;
    }

    address public governance;
    address public pendingGovernance;
    uint64 public timelockDelay;
    bool public paused;

    uint256 public currentRootIndex;
    uint64 public rootSequence;
    mapping(uint256 => RootEntry) public rootHistory;
    PendingUpdate public pendingUpdate;

    event RootProposed(uint256 indexed root, string ipfsCid, uint64 readyAt);
    event RootProposalCancelled(uint256 indexed root);
    event RootActivated(uint256 indexed root, uint64 indexed sequence, uint256 slotIndex, string ipfsCid);
    event TimelockDelayUpdated(uint64 oldDelay, uint64 newDelay);
    event EmergencyPaused(address indexed caller);
    event EmergencyUnpaused(address indexed caller);
    event GovernanceTransferStarted(address indexed currentGov, address indexed pendingGov);
    event GovernanceTransferred(address indexed oldGov, address indexed newGov);

    error OnlyGovernance();
    error OnlyPendingGovernance();
    error ZeroAddress();
    error InvalidRoot();
    error EmptyIpfsCid();
    error DelayTooLong();
    error RegistryPaused();
    error NoPendingUpdate();
    error TimelockNotElapsed(uint64 readyAt, uint64 currentTime);

    modifier onlyGovernance() {
        if (msg.sender != governance) revert OnlyGovernance();
        _;
    }

    constructor(address initialGovernance, uint64 initialDelay, uint256 genesisRoot, string memory genesisIpfsCid) {
        if (initialGovernance == address(0)) revert ZeroAddress();
        if (initialDelay > MAX_TIMELOCK_DELAY) revert DelayTooLong();
        governance = initialGovernance;
        timelockDelay = initialDelay;

        if (genesisRoot != 0) {
            if (genesisRoot >= SNARK_SCALAR_FIELD) revert InvalidRoot();
            if (bytes(genesisIpfsCid).length == 0) revert EmptyIpfsCid();
            _commitRoot(genesisRoot, genesisIpfsCid);
        }
    }

    /// @notice Propose a new ASP Merkle root bound to an IPFS metadata CID.
    /// When timelockDelay is 0, the root is activated immediately.
    function proposeRoot(uint256 newRoot, string calldata ipfsCid) external onlyGovernance {
        if (paused) revert RegistryPaused();
        if (newRoot == 0 || newRoot >= SNARK_SCALAR_FIELD) revert InvalidRoot();
        if (bytes(ipfsCid).length == 0) revert EmptyIpfsCid();

        if (timelockDelay == 0) {
            delete pendingUpdate;
            _commitRoot(newRoot, ipfsCid);
            return;
        }

        uint64 readyAt = uint64(block.timestamp) + timelockDelay;
        pendingUpdate = PendingUpdate({root: newRoot, readyAt: readyAt, active: true, ipfsCid: ipfsCid});
        emit RootProposed(newRoot, ipfsCid, readyAt);
    }

    /// @notice Activate a pending ASP root once its timelock has elapsed. Permissionless after delay.
    function activatePendingRoot() external {
        if (paused) revert RegistryPaused();
        PendingUpdate memory p = pendingUpdate;
        if (!p.active) revert NoPendingUpdate();
        if (uint64(block.timestamp) < p.readyAt) revert TimelockNotElapsed(p.readyAt, uint64(block.timestamp));

        delete pendingUpdate;
        _commitRoot(p.root, p.ipfsCid);
    }

    /// @notice Cancel an unactivated pending root proposal.
    function cancelPendingRoot() external onlyGovernance {
        PendingUpdate memory p = pendingUpdate;
        if (!p.active) revert NoPendingUpdate();
        delete pendingUpdate;
        emit RootProposalCancelled(p.root);
    }

    function setTimelockDelay(uint64 newDelay) external onlyGovernance {
        if (newDelay > MAX_TIMELOCK_DELAY) revert DelayTooLong();
        uint64 oldDelay = timelockDelay;
        timelockDelay = newDelay;
        emit TimelockDelayUpdated(oldDelay, newDelay);
    }

    function pause() external onlyGovernance {
        paused = true;
        emit EmergencyPaused(msg.sender);
    }

    function unpause() external onlyGovernance {
        paused = false;
        emit EmergencyUnpaused(msg.sender);
    }

    function transferGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        pendingGovernance = newGovernance;
        emit GovernanceTransferStarted(governance, newGovernance);
    }

    function acceptGovernance() external {
        if (msg.sender != pendingGovernance) revert OnlyPendingGovernance();
        address old = governance;
        governance = pendingGovernance;
        pendingGovernance = address(0);
        emit GovernanceTransferred(old, governance);
    }

    /// @notice Returns the most recently activated ASP root (0 if none activated yet).
    function latestRoot() external view returns (uint256) {
        if (rootSequence == 0) return 0;
        return rootHistory[currentRootIndex].root;
    }

    /// @notice Returns true if root is present in the 64-entry ring buffer.
    function isKnownRoot(uint256 root) public view returns (bool) {
        if (root == 0 || rootSequence == 0) return false;
        uint256 count = rootSequence < ROOT_HISTORY_SIZE ? uint256(rootSequence) : ROOT_HISTORY_SIZE;
        uint256 idx = currentRootIndex;
        for (uint256 i = 0; i < count; ++i) {
            // slither-disable-next-line incorrect-equality -- Poseidon Merkle root hash equality lookup
            if (rootHistory[idx].root == root) return true;
            idx = idx == 0 ? ROOT_HISTORY_SIZE - 1 : idx - 1;
        }
        return false;
    }

    /// @notice Returns true only when the registry is not paused and root is in the history buffer.
    function isValidRoot(uint256 root) external view returns (bool) {
        return !paused && isKnownRoot(root);
    }

    function _commitRoot(uint256 root, string memory ipfsCid) private {
        uint64 seq = ++rootSequence;
        uint256 nextIndex = seq == 1 ? 0 : (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        currentRootIndex = nextIndex;
        rootHistory[nextIndex] = RootEntry({
            root: root,
            activatedAt: uint64(block.timestamp),
            sequence: seq,
            ipfsCid: ipfsCid
        });
        emit RootActivated(root, seq, nextIndex, ipfsCid);
    }
}
