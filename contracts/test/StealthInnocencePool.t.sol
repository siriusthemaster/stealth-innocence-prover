// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {Groth16Verifier} from "../src/Groth16Verifier.sol";
import {Poseidon2Deployer} from "../src/Poseidon2Deployer.sol";
import {AssociationSetRegistry} from "../src/AssociationSetRegistry.sol";
import {StealthInnocencePool} from "../src/StealthInnocencePool.sol";
import {StealthInnocenceSink, StealthInnocenceForwarder} from "../src/StealthInnocenceSink.sol";
import {IPoseidon2} from "../src/interfaces/IStealthSink.sol";
import {Groth16InnocenceVerifierAdapter} from "../src/verifiers/Groth16InnocenceVerifierAdapter.sol";

contract StealthInnocencePoolTest is Test {
    using stdJson for string;

    address internal constant DEPLOYER = address(0x000000000000000000000000000000000000D00d);
    address internal constant GOVERNANCE = address(0x000000000000000000000000000000000000a11c);
    string internal constant GENESIS_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    Groth16Verifier internal verifier;
    Groth16InnocenceVerifierAdapter internal adapter;
    IPoseidon2 internal poseidon;
    AssociationSetRegistry internal aspRegistry;
    StealthInnocencePool internal pool;
    StealthInnocenceSink internal sink;

    string internal fixtureJson;
    uint256 internal expectedStateRoot;
    uint256 internal expectedAspRoot;

    struct ParsedSweep {
        address payable recipient;
        address payable relayer;
        uint256 relayerFee;
        uint256 value;
        uint256 nullifierHash;
        uint256 contextHash;
        StealthInnocencePool.Groth16Proof proof;
    }

    function setUp() public {
        vm.chainId(31337);
        fixtureJson = vm.readFile("./test/fixtures/real_proof_fixture.json");
        expectedStateRoot = vm.parseUint(fixtureJson.readString(".stateRoot"));
        expectedAspRoot = vm.parseUint(fixtureJson.readString(".aspRoot"));

        // Deploy in exact nonce order 0..3 from DEPLOYER so pool address matches fixture
        vm.startPrank(DEPLOYER);
        verifier = new Groth16Verifier(); // nonce 0
        poseidon = IPoseidon2(Poseidon2Deployer.deploy()); // nonce 1
        aspRegistry = new AssociationSetRegistry(GOVERNANCE, 0, expectedAspRoot, GENESIS_CID); // nonce 2
        // Predicted CREATE address of this test contract's next deployment (the adapter).
        adapter = Groth16InnocenceVerifierAdapter(
            vm.computeCreateAddress(address(this), vm.getNonce(address(this)))
        );
        pool = new StealthInnocencePool(address(adapter), address(poseidon), address(aspRegistry)); // nonce 3
        sink = new StealthInnocenceSink(address(pool)); // nonce 4
        vm.stopPrank();

        // Deployed by the test contract, so DEPLOYER nonces and the fixture pool address are unchanged.
        assertEq(address(new Groth16InnocenceVerifierAdapter(address(verifier))), address(adapter));

        address expectedPool = fixtureJson.readAddress(".poolAddress");
        assertEq(address(pool), expectedPool, "deterministic pool address mismatch");
    }

    function _loadSweep(string memory prefix) internal view returns (ParsedSweep memory s) {
        s.recipient = payable(fixtureJson.readAddress(string.concat(prefix, ".recipient")));
        s.relayer = payable(fixtureJson.readAddress(string.concat(prefix, ".relayer")));
        s.relayerFee = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".relayerFee")));
        s.value = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".value")));
        s.nullifierHash = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".nullifierHash")));
        s.contextHash = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".contextHash")));

        s.proof.pA[0] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pA[0]")));
        s.proof.pA[1] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pA[1]")));
        s.proof.pB[0][0] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[0][0]")));
        s.proof.pB[0][1] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[0][1]")));
        s.proof.pB[1][0] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[1][0]")));
        s.proof.pB[1][1] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[1][1]")));
        s.proof.pC[0] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pC[0]")));
        s.proof.pC[1] = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pC[1]")));
    }

    function _seedThreeDeposits() internal {
        uint256 pre0 = vm.parseUint(fixtureJson.readString(".deposits[0].precommitment"));
        uint256 val0 = vm.parseUint(fixtureJson.readString(".deposits[0].value"));
        uint256 comm0 = vm.parseUint(fixtureJson.readString(".deposits[0].commitment"));

        uint256 pre1 = vm.parseUint(fixtureJson.readString(".deposits[1].precommitment"));
        uint256 val1 = vm.parseUint(fixtureJson.readString(".deposits[1].value"));

        uint256 pre2 = vm.parseUint(fixtureJson.readString(".deposits[2].precommitment"));
        uint256 val2 = vm.parseUint(fixtureJson.readString(".deposits[2].value"));

        // Deposit 0: direct deposit (clean1)
        vm.deal(address(this), 20 ether);
        uint256 gotComm0 = pool.deposit{value: val0}(pre0);
        assertEq(gotComm0, comm0, "on-chain Poseidon commitment mismatch");

        // Deposit 1: exploit deposit (present in stateRoot, excluded from aspRoot)
        pool.deposit{value: val1}(pre1);

        // Deposit 2: swept via StealthInnocenceSink (7702-receive PrivacyPoolsSink compatible flow)
        bytes memory sinkParams = abi.encode(pre2, address(0x00000000000000000000000000000000000051eA));
        address forwarderAddr = sink.sinkAddress(sinkParams);
        (bool ok,) = forwarderAddr.call{value: val2}("");
        assertTrue(ok);
        address[] memory tokens = new address[](1);
        tokens[0] = address(0);
        sink.settle(sinkParams, tokens);

        assertEq(pool.latestStateRoot(), expectedStateRoot, "on-chain stateRoot must match TS PoseidonMerkleTree");
        assertEq(pool.totalActiveDeposits(), val0 + val1 + val2);
    }

    function test_OnChainPoseidonMatchesCircomlibVectors() public view {
        assertEq(
            poseidon.poseidon([uint256(0), uint256(0)]),
            14744269619966411208579211824598458697587494354926760081771325075741142829156
        );
        assertEq(
            poseidon.poseidon([uint256(1), uint256(2)]),
            7853200120776062878684798364095072458815029376092732009249414926327459813530
        );
    }

    function test_RealGroth16InnocenceSweepWithRelayerAndMeasureGas() public {
        _seedThreeDeposits();
        ParsedSweep memory s = _loadSweep(".sweep1");

        assertEq(pool.computeContextHash(s.recipient, s.relayer, s.relayerFee), s.contextHash);

        uint256[5] memory pubSignals = [
            expectedStateRoot,
            expectedAspRoot,
            s.nullifierHash,
            s.value,
            s.contextHash
        ];

        uint256 g0 = gasleft();
        bool verified = verifier.verifyProof(s.proof.pA, s.proof.pB, s.proof.pC, pubSignals);
        uint256 verifierGas = g0 - gasleft();
        assertTrue(verified, "real BN254 Groth16 proof must verify on-chain");
        console2.log("Groth16Verifier.verifyProof gas:", verifierGas);

        StealthInnocencePool.SweepParams memory params = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: s.value,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: s.relayerFee
        });

        uint256 recipientBefore = s.recipient.balance;
        uint256 relayerBefore = s.relayer.balance;

        uint256 g1 = gasleft();
        pool.sweepWithInnocenceProof(s.proof, params);
        uint256 sweepGas = g1 - gasleft();
        console2.log("StealthInnocencePool.sweepWithInnocenceProof gas:", sweepGas);

        assertEq(s.recipient.balance - recipientBefore, s.value - s.relayerFee);
        assertEq(s.relayer.balance - relayerBefore, s.relayerFee);
        assertTrue(pool.nullifierSpent(s.nullifierHash));
        assertEq(pool.totalSweptCount(), 1);
    }

    function test_RealGroth16SweepViaSinkToEip7702DelegatedEoa() public {
        _seedThreeDeposits();
        ParsedSweep memory s = _loadSweep(".sweep2");

        // Etch an EIP-7702 delegation designator (0xef0100 + 20-byte delegate) onto recipient7702
        // Note: in local EVM without a live delegate contract, test isEoaOr7702Delegated separately
        // and verify recipient receives ETH cleanly as an EOA, then verify 7702 code detection.
        assertTrue(pool.isEoaOr7702Delegated(s.recipient));

        StealthInnocencePool.SweepParams memory params = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: s.value,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: s.relayerFee
        });

        uint256 before = s.recipient.balance;
        pool.sweepWithInnocenceProof(s.proof, params);
        assertEq(s.recipient.balance - before, s.value);

        // Verify EIP-7702 delegation code check (0xef0100 + 20 bytes = 23 bytes)
        address delegatedEoa = address(0x0000000000000000000000000000000000007703);
        vm.etch(delegatedEoa, hex"ef01001111111111111111111111111111111111111111");
        assertTrue(pool.isEoaOr7702Delegated(delegatedEoa));
        assertFalse(pool.isEoaOr7702Delegated(address(pool)));
    }

    function test_RevertDoubleSpendNullifier() public {
        _seedThreeDeposits();
        ParsedSweep memory s = _loadSweep(".sweep1");
        StealthInnocencePool.SweepParams memory params = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: s.value,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: s.relayerFee
        });

        pool.sweepWithInnocenceProof(s.proof, params);
        vm.expectRevert(StealthInnocencePool.NullifierAlreadySpent.selector);
        pool.sweepWithInnocenceProof(s.proof, params);
    }

    function test_RevertWrongAspRoot() public {
        _seedThreeDeposits();
        ParsedSweep memory s = _loadSweep(".sweep1");
        StealthInnocencePool.SweepParams memory params = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot + 1,
            nullifierHash: s.nullifierHash,
            value: s.value,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: s.relayerFee
        });

        vm.expectRevert(StealthInnocencePool.InvalidAspRoot.selector);
        pool.sweepWithInnocenceProof(s.proof, params);
    }

    function test_RevertTamperedRecipientOrFeeOrValue() public {
        _seedThreeDeposits();
        ParsedSweep memory s = _loadSweep(".sweep1");

        // Tampered recipient
        StealthInnocencePool.SweepParams memory badRecipient = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: s.value,
            recipient: payable(address(0x9999)),
            relayer: s.relayer,
            relayerFee: s.relayerFee
        });
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(s.proof, badRecipient);

        // Tampered fee
        StealthInnocencePool.SweepParams memory badFee = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: s.value,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: s.relayerFee + 1
        });
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(s.proof, badFee);

        // Tampered value
        StealthInnocencePool.SweepParams memory badValue = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: s.value - 1,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: s.relayerFee
        });
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(s.proof, badValue);
    }

    function test_RevertGuardsZeroValueZeroRecipientUnknownRootPausedAsp() public {
        _seedThreeDeposits();
        ParsedSweep memory s = _loadSweep(".sweep1");

        vm.expectRevert(StealthInnocencePool.ZeroValue.selector);
        pool.deposit{value: 0}(12345);

        StealthInnocencePool.SweepParams memory p = StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: 0,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: 0
        });
        vm.expectRevert(StealthInnocencePool.ZeroValue.selector);
        pool.sweepWithInnocenceProof(s.proof, p);

        p.value = s.value;
        p.recipient = payable(address(0));
        vm.expectRevert(StealthInnocencePool.ZeroAddress.selector);
        pool.sweepWithInnocenceProof(s.proof, p);

        p.recipient = s.recipient;
        p.stateRoot = 999999;
        vm.expectRevert(StealthInnocencePool.UnknownStateRoot.selector);
        pool.sweepWithInnocenceProof(s.proof, p);

        p.stateRoot = expectedStateRoot;
        p.relayerFee = s.value + 1;
        vm.expectRevert(StealthInnocencePool.FeeExceedsValue.selector);
        pool.sweepWithInnocenceProof(s.proof, p);

        p.relayerFee = 1;
        p.relayer = payable(address(0));
        vm.expectRevert(StealthInnocencePool.ZeroRelayerWithFee.selector);
        pool.sweepWithInnocenceProof(s.proof, p);

        // Paused ASP registry blocks sweeps
        p.relayer = s.relayer;
        p.relayerFee = s.relayerFee;
        vm.prank(GOVERNANCE);
        aspRegistry.pause();
        vm.expectRevert(StealthInnocencePool.AspRegistryPaused.selector);
        pool.sweepWithInnocenceProof(s.proof, p);
    }

    function test_SinkMed04GuardAndForwarderRefund() public {
        // Zero recovery address -> BadParams
        vm.expectRevert(StealthInnocenceSink.BadParams.selector);
        sink.sinkAddress(abi.encode(uint256(12345), address(0)));

        // Wrong length -> BadParams
        vm.expectRevert(StealthInnocenceSink.BadParams.selector);
        sink.sinkAddress(hex"1234");

        // Recovery refund path
        address recovery = address(0x000000000000000000000000000000000000cafE);
        bytes memory params = abi.encode(uint256(99999), recovery);
        address fwd = sink.deploy(params);
        vm.deal(fwd, 1 ether);

        vm.expectRevert(StealthInnocenceForwarder.OnlyRecovery.selector);
        StealthInnocenceForwarder(payable(fwd)).refund(address(0));

        uint256 before = recovery.balance;
        vm.prank(recovery);
        StealthInnocenceForwarder(payable(fwd)).refund(address(0));
        assertEq(recovery.balance - before, 1 ether);
    }

    function test_AspRegistryTimelockAndRingBufferAndGovernance() public {
        vm.startPrank(GOVERNANCE);
        aspRegistry.setTimelockDelay(1 hours);
        aspRegistry.proposeRoot(777777, "bafynewcid1");
        vm.stopPrank();

        vm.expectRevert();
        aspRegistry.activatePendingRoot();

        vm.warp(block.timestamp + 1 hours);
        aspRegistry.activatePendingRoot();
        assertEq(aspRegistry.latestRoot(), 777777);
        assertTrue(aspRegistry.isValidRoot(777777));
        assertTrue(aspRegistry.isValidRoot(expectedAspRoot));

        // Cancel pending proposal
        vm.startPrank(GOVERNANCE);
        aspRegistry.proposeRoot(888888, "bafynewcid2");
        aspRegistry.cancelPendingRoot();
        aspRegistry.setTimelockDelay(0);

        // Fill 64 more roots so genesis root is evicted from ring buffer
        for (uint256 i = 1; i <= 64; ++i) {
            aspRegistry.proposeRoot(1000 + i, "bafyring");
        }
        vm.stopPrank();

        assertFalse(aspRegistry.isKnownRoot(expectedAspRoot), "oldest root must be evicted after 64 updates");
        assertTrue(aspRegistry.isKnownRoot(1064));

        // Two-step governance transfer
        address newGov = address(0x000000000000000000000000000000000000b0b0);
        vm.prank(GOVERNANCE);
        aspRegistry.transferGovernance(newGov);
        vm.prank(newGov);
        aspRegistry.acceptGovernance();
        assertEq(aspRegistry.governance(), newGov);
    }

    function test_PoolScopeAndAssetCompatibility() public view {
        assertEq(pool.ASSET(), pool.NATIVE_ASSET());
        assertEq(pool.scopeToPool(pool.SCOPE()), address(pool));
        assertEq(pool.scopeToPool(pool.SCOPE() + 1), address(0));
    }

    function testFuzz_SinkRejectsMalformedParams(bytes calldata rawParams) public {
        vm.assume(rawParams.length != 64);
        vm.expectRevert(StealthInnocenceSink.BadParams.selector);
        sink.sinkAddress(rawParams);
    }

    function testFuzz_ContextHashMatchesFormula(
        address recipient,
        address relayer,
        uint256 relayerFee
    ) public view {
        uint256 expected = uint256(
            keccak256(abi.encode(block.chainid, address(pool), recipient, relayer, relayerFee))
        ) % pool.SNARK_SCALAR_FIELD();
        assertEq(pool.computeContextHash(recipient, relayer, relayerFee), expected);
    }
}
