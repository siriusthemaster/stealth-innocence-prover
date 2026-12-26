// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {Poseidon2Deployer} from "../../src/Poseidon2Deployer.sol";
import {AssociationSetRegistry} from "../../src/AssociationSetRegistry.sol";
import {StealthInnocencePool} from "../../src/StealthInnocencePool.sol";
import {IGroth16Verifier} from "../../src/interfaces/IStealthSink.sol";

/// @notice Deterministic verifier used only in stateful invariant fuzzing so Foundry can fuzz
/// thousands of deposit/sweep/ASP-rotation sequences without generating 10,000 Groth16 proofs.
/// Real BN254 Groth16 pairing verification is tested end-to-end in StealthInnocencePool.t.sol.
contract FuzzAcceptVerifier is IGroth16Verifier {
    function verifyProof(
        uint256[2] calldata,
        uint256[2][2] calldata,
        uint256[2] calldata,
        uint256[5] calldata _pubSignals
    ) external pure returns (bool) {
        return _pubSignals[0] != 0 && _pubSignals[1] != 0 && _pubSignals[2] != 0 && _pubSignals[3] != 0;
    }
}

contract StealthInnocenceHandler is Test {
    StealthInnocencePool public immutable pool;
    AssociationSetRegistry public immutable aspRegistry;
    address public immutable governance;

    struct TrackedDeposit {
        uint256 value;
        uint256 nullifierHash;
        bool spent;
    }

    TrackedDeposit[] public deposits;
    uint256 public ghostTotalDeposited;
    uint256 public ghostTotalSwept;
    bool public ghostDoubleSpendObserved;

    constructor(StealthInnocencePool _pool, AssociationSetRegistry _asp, address _gov) {
        pool = _pool;
        aspRegistry = _asp;
        governance = _gov;
    }

    function deposit(uint256 preSeed, uint256 rawAmount) external {
        if (pool.nextLeafIndex() >= 64) return;
        uint256 amount = bound(rawAmount, 1 wei, 5 ether);
        uint256 pre = bound(preSeed, 1, pool.SNARK_SCALAR_FIELD() - 1);

        vm.deal(address(this), amount);
        pool.deposit{value: amount}(pre);

        uint256 nullifierHash =
            uint256(keccak256(abi.encodePacked("nullifier", deposits.length, pre))) % pool.SNARK_SCALAR_FIELD();
        if (nullifierHash == 0) nullifierHash = 1;

        deposits.push(TrackedDeposit({value: amount, nullifierHash: nullifierHash, spent: false}));
        ghostTotalDeposited += amount;
    }

    function sweep(uint256 depositIndexSeed, uint256 feeSeed, address payable recipient) external {
        if (deposits.length == 0) return;
        if (aspRegistry.paused()) return;
        uint256 idx = depositIndexSeed % deposits.length;
        TrackedDeposit storage dep = deposits[idx];

        if (recipient == address(0) || recipient.code.length != 0) {
            recipient = payable(address(0x0000000000000000000000000000000000005111));
        }
        uint256 fee = bound(feeSeed, 0, dep.value);
        address payable relayer = fee == 0 ? payable(address(0)) : payable(address(0x0000000000000000000000000000000000005222));

        StealthInnocencePool.Groth16Proof memory dummyProof;
        StealthInnocencePool.SweepParams memory params = StealthInnocencePool.SweepParams({
            stateRoot: pool.latestStateRoot(),
            aspRoot: aspRegistry.latestRoot(),
            nullifierHash: dep.nullifierHash,
            value: dep.value,
            recipient: recipient,
            relayer: relayer,
            relayerFee: fee
        });

        if (dep.spent) {
            try pool.sweepWithInnocenceProof(dummyProof, params) {
                ghostDoubleSpendObserved = true;
            } catch {}
            return;
        }

        pool.sweepWithInnocenceProof(dummyProof, params);
        dep.spent = true;
        ghostTotalSwept += dep.value;
    }

    function rotateAspRoot(uint256 rootSeed) external {
        if (aspRegistry.paused()) return;
        uint256 newRoot = bound(rootSeed, 1, aspRegistry.SNARK_SCALAR_FIELD() - 1);
        vm.prank(governance);
        aspRegistry.proposeRoot(newRoot, "bafyinvariantroot");
    }

    function togglePause() external {
        bool currentlyPaused = aspRegistry.paused();
        vm.prank(governance);
        if (currentlyPaused) {
            aspRegistry.unpause();
        } else {
            aspRegistry.pause();
        }
    }
}

contract StealthInnocencePoolInvariantTest is StdInvariant, Test {
    address internal constant GOVERNANCE = address(0x000000000000000000000000000000000000a11c);

    FuzzAcceptVerifier internal verifier;
    AssociationSetRegistry internal aspRegistry;
    StealthInnocencePool internal pool;
    StealthInnocenceHandler internal handler;

    function setUp() public {
        verifier = new FuzzAcceptVerifier();
        address poseidon = Poseidon2Deployer.deploy();
        aspRegistry = new AssociationSetRegistry(GOVERNANCE, 0, 123456789, "bafygenesis");
        pool = new StealthInnocencePool(address(verifier), poseidon, address(aspRegistry));
        handler = new StealthInnocenceHandler(pool, aspRegistry, GOVERNANCE);

        targetContract(address(handler));
    }

    function invariant_PoolBalanceCoversUnspentDeposits() public view {
        assertGe(address(pool).balance, pool.totalActiveDeposits());
    }

    function invariant_ExactDepositSweepAccounting() public view {
        assertEq(pool.totalActiveDeposits(), handler.ghostTotalDeposited() - handler.ghostTotalSwept());
    }

    function invariant_LeafCountMatchesDepositCount() public view {
        assertEq(pool.nextLeafIndex(), pool.totalDepositedCount());
    }

    function invariant_NoDoubleSpendNullifier() public view {
        assertFalse(handler.ghostDoubleSpendObserved());
    }

    function invariant_LatestStateRootAlwaysKnown() public view {
        assertTrue(pool.isKnownStateRoot(pool.latestStateRoot()));
    }

    function invariant_AspRootValidityRespectsPause() public view {
        uint256 latest = aspRegistry.latestRoot();
        if (aspRegistry.paused()) {
            assertFalse(aspRegistry.isValidRoot(latest));
        } else {
            assertTrue(aspRegistry.isValidRoot(latest));
        }
    }
}
