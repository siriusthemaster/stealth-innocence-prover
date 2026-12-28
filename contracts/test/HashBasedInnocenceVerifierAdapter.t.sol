// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {Groth16Verifier} from "../src/Groth16Verifier.sol";
import {Poseidon2Deployer} from "../src/Poseidon2Deployer.sol";
import {AssociationSetRegistry} from "../src/AssociationSetRegistry.sol";
import {StealthInnocencePool} from "../src/StealthInnocencePool.sol";
import {IPoseidon2} from "../src/interfaces/IStealthSink.sol";
import {IInnocenceVerifier} from "../src/interfaces/IInnocenceVerifier.sol";
import {Groth16InnocenceVerifierAdapter} from "../src/verifiers/Groth16InnocenceVerifierAdapter.sol";
import {HashBasedInnocenceVerifierAdapter} from "../src/verifiers/HashBasedInnocenceVerifierAdapter.sol";

/// @notice Deploys StealthInnocencePool with the Keccak-256 hash-based adapter instead of the
///         BN254 Groth16 adapter, without any change to the pool source.
contract HashBasedInnocenceVerifierAdapterTest is Test {
    using stdJson for string;

    address internal constant DEPLOYER = address(0x000000000000000000000000000000000000D00d);
    address internal constant GOVERNANCE = address(0x000000000000000000000000000000000000a11c);
    string internal constant GENESIS_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
    uint256 internal constant DEPTH = 3;

    Groth16Verifier internal groth16;
    Groth16InnocenceVerifierAdapter internal groth16Adapter;
    IPoseidon2 internal poseidon;
    AssociationSetRegistry internal aspRegistry;
    StealthInnocencePool internal pool;
    HashBasedInnocenceVerifierAdapter internal hashAdapter;

    string internal fixtureJson;
    uint256 internal expectedStateRoot;
    uint256 internal expectedAspRoot;

    bytes32[8] internal leaves;
    bytes32 internal statementRoot;
    uint256 internal sweepLeafIndex = 5;

    struct Sweep {
        address payable recipient;
        address payable relayer;
        uint256 relayerFee;
        uint256 value;
        uint256 nullifierHash;
    }

    function setUp() public {
        vm.chainId(31337);
        fixtureJson = vm.readFile("./test/fixtures/real_proof_fixture.json");
        expectedStateRoot = vm.parseUint(fixtureJson.readString(".stateRoot"));
        expectedAspRoot = vm.parseUint(fixtureJson.readString(".aspRoot"));

        vm.startPrank(DEPLOYER);
        groth16 = new Groth16Verifier();
        poseidon = IPoseidon2(Poseidon2Deployer.deploy());
        aspRegistry = new AssociationSetRegistry(GOVERNANCE, 0, expectedAspRoot, GENESIS_CID);
        vm.stopPrank();
        groth16Adapter = new Groth16InnocenceVerifierAdapter(address(groth16));
    }

    function _deployPool(address verifier) internal returns (StealthInnocencePool p) {
        vm.prank(DEPLOYER);
        p = new StealthInnocencePool(verifier, address(poseidon), address(aspRegistry));
    }

    function _seed() internal {
        vm.deal(address(this), 20 ether);
        for (uint256 i = 0; i < 3; ++i) {
            uint256 pre = vm.parseUint(fixtureJson.readString(string.concat(".deposits[", vm.toString(i), "].precommitment")));
            uint256 val = vm.parseUint(fixtureJson.readString(string.concat(".deposits[", vm.toString(i), "].value")));
            pool.deposit{value: val}(pre);
        }
        assertEq(pool.latestStateRoot(), expectedStateRoot);
    }

    function _load(string memory prefix) internal view returns (Sweep memory s) {
        s.recipient = payable(fixtureJson.readAddress(string.concat(prefix, ".recipient")));
        s.relayer = payable(fixtureJson.readAddress(string.concat(prefix, ".relayer")));
        s.relayerFee = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".relayerFee")));
        s.value = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".value")));
        s.nullifierHash = vm.parseUint(fixtureJson.readString(string.concat(prefix, ".nullifierHash")));
    }

    function _params(Sweep memory s) internal view returns (StealthInnocencePool.SweepParams memory) {
        return StealthInnocencePool.SweepParams({
            stateRoot: expectedStateRoot,
            aspRoot: expectedAspRoot,
            nullifierHash: s.nullifierHash,
            value: s.value,
            recipient: s.recipient,
            relayer: s.relayer,
            relayerFee: s.relayerFee
        });
    }

    function _statement(StealthInnocencePool p, Sweep memory s) internal view returns (uint256[5] memory) {
        return [
            expectedStateRoot,
            expectedAspRoot,
            s.nullifierHash,
            s.value,
            p.computeContextHash(s.recipient, s.relayer, s.relayerFee)
        ];
    }

    function _leaf(uint256[5] memory s) internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                bytes1(0x00), keccak256("HashBasedInnocenceVerifierAdapter.statement.v1"), s[0], s[1], s[2], s[3], s[4]
            )
        );
    }

    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), l, r));
    }

    /// @dev Builds a depth-3 tree with the sweep1 statement at index 5 and unrelated statements elsewhere.
    function _buildTree(uint256[5] memory sweepStatement) internal {
        for (uint256 i = 0; i < 8; ++i) {
            uint256[5] memory other = [uint256(i + 1), i + 100, i + 200, i + 300, i + 400];
            leaves[i] = _leaf(other);
        }
        leaves[sweepLeafIndex] = _leaf(sweepStatement);
        statementRoot = _root();
    }

    function _root() internal view returns (bytes32) {
        bytes32[4] memory l1;
        for (uint256 i = 0; i < 4; ++i) l1[i] = _node(leaves[2 * i], leaves[2 * i + 1]);
        return _node(_node(l1[0], l1[1]), _node(l1[2], l1[3]));
    }

    function _proof(uint256 index) internal view returns (bytes memory proof) {
        proof = abi.encodePacked(index);
        uint256 idx = index;
        bytes32[] memory level = new bytes32[](8);
        for (uint256 i = 0; i < 8; ++i) level[i] = leaves[i];
        uint256 n = 8;
        for (uint256 d = 0; d < DEPTH; ++d) {
            proof = abi.encodePacked(proof, level[idx ^ 1]);
            bytes32[] memory next = new bytes32[](n / 2);
            for (uint256 i = 0; i < n / 2; ++i) next[i] = _node(level[2 * i], level[2 * i + 1]);
            level = next;
            n /= 2;
            idx >>= 1;
        }
    }

    /// @dev Pool bound to the hash adapter, seeded, with the sweep1 statement in the tree.
    ///      The adapter is deployed by this test contract, so the pool deployed by DEPLOYER keeps
    ///      the fixture address and the fixture contextHash.
    function _setupHashPool() internal returns (Sweep memory s, bytes memory proof) {
        s = _load(".sweep1");
        address predicted = vm.computeCreateAddress(DEPLOYER, vm.getNonce(DEPLOYER));
        uint256[5] memory st = [
            expectedStateRoot,
            expectedAspRoot,
            s.nullifierHash,
            s.value,
            uint256(keccak256(abi.encode(block.chainid, predicted, s.recipient, s.relayer, s.relayerFee)))
                % 21888242871839275222246405745257275088548364400416034343698204186575808495617
        ];
        _buildTree(st);
        hashAdapter = new HashBasedInnocenceVerifierAdapter(statementRoot, DEPTH);
        pool = _deployPool(address(hashAdapter));
        assertEq(address(pool), predicted, "predicted pool address");
        assertEq(pool.computeContextHash(s.recipient, s.relayer, s.relayerFee), st[4], "contextHash");
        _seed();
        proof = _proof(sweepLeafIndex);
    }

    // ------------------------------------------------------------------ adapter

    function test_ConstructorStoresRootAndDepth() public {
        HashBasedInnocenceVerifierAdapter a = new HashBasedInnocenceVerifierAdapter(bytes32(uint256(7)), 4);
        assertEq(a.STATEMENT_ROOT(), bytes32(uint256(7)));
        assertEq(a.TREE_DEPTH(), 4);
    }

    function test_ConstructorRejectsZeroRootAndBadDepth() public {
        vm.expectRevert(HashBasedInnocenceVerifierAdapter.ZeroRoot.selector);
        new HashBasedInnocenceVerifierAdapter(bytes32(0), 3);
        vm.expectRevert(abi.encodeWithSelector(HashBasedInnocenceVerifierAdapter.InvalidTreeDepth.selector, uint256(0)));
        new HashBasedInnocenceVerifierAdapter(bytes32(uint256(1)), 0);
        vm.expectRevert(abi.encodeWithSelector(HashBasedInnocenceVerifierAdapter.InvalidTreeDepth.selector, uint256(33)));
        new HashBasedInnocenceVerifierAdapter(bytes32(uint256(1)), 33);
    }

    function test_LeafHashMatchesReference() public {
        HashBasedInnocenceVerifierAdapter a = new HashBasedInnocenceVerifierAdapter(bytes32(uint256(1)), 3);
        uint256[5] memory s = [uint256(1), 2, 3, 4, 5];
        assertEq(a.hashStatement(s), _leaf(s));
    }

    function test_HashPoolSweepSucceedsWithMerkleProof() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        assertEq(address(pool.VERIFIER()), address(hashAdapter));
        assertEq(proof.length, 32 + 32 * DEPTH);
        assertTrue(hashAdapter.verify(proof, _statement(pool, s)));

        uint256 before = s.recipient.balance;
        uint256 relayerBefore = s.relayer.balance;
        uint256 g = gasleft();
        pool.sweepWithInnocenceProof(proof, _params(s));
        emit log_named_uint("sweepWithInnocenceProof via hash adapter execution gas", g - gasleft());
        assertEq(s.recipient.balance - before, s.value - s.relayerFee);
        assertEq(s.relayer.balance - relayerBefore, s.relayerFee);
        assertTrue(pool.nullifierSpent(s.nullifierHash));
    }

    function test_Gas_HashAdapterVerify() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        uint256[5] memory st = _statement(pool, s);
        uint256 g = gasleft();
        bool ok = hashAdapter.verify(proof, st);
        emit log_named_uint("hash adapter verify gas (depth 3, incl. call overhead)", g - gasleft());
        assertTrue(ok);
    }

    function test_HashPoolRejectsDoubleSpend() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        pool.sweepWithInnocenceProof(proof, _params(s));
        vm.expectRevert(StealthInnocencePool.NullifierAlreadySpent.selector);
        pool.sweepWithInnocenceProof(proof, _params(s));
    }

    function test_HashPoolRejectsTamperedRecipient() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        StealthInnocencePool.SweepParams memory p = _params(s);
        p.recipient = payable(address(0x9999));
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(proof, p);
    }

    function test_HashPoolRejectsTamperedRelayerFee() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        StealthInnocencePool.SweepParams memory p = _params(s);
        p.relayerFee = s.relayerFee + 1;
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(proof, p);
    }

    function test_HashPoolRejectsStatementNotInTree() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        StealthInnocencePool.SweepParams memory p = _params(s);
        p.nullifierHash = s.nullifierHash ^ 1;
        vm.expectRevert();
        pool.sweepWithInnocenceProof(proof, p);
    }

    function test_HashPoolRejectsWrongLengthAndBadIndex() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(bytes.concat(proof, hex"00"), _params(s));
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(new bytes(proof.length - 1), _params(s));

        bytes memory badIndex = bytes.concat(abi.encodePacked(uint256(8)), _tail(proof));
        assertFalse(hashAdapter.verify(badIndex, _statement(pool, s)));
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(badIndex, _params(s));
    }

    function _tail(bytes memory proof) internal pure returns (bytes memory out) {
        out = new bytes(proof.length - 32);
        for (uint256 i = 32; i < proof.length; ++i) out[i - 32] = proof[i];
    }

    function test_HashPoolRejectsMutatedSibling() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        proof[40] ^= 0x01;
        assertFalse(hashAdapter.verify(proof, _statement(pool, s)));
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(proof, _params(s));
    }

    function test_HashPoolRejectsWrongLeafIndex() public {
        (Sweep memory s,) = _setupHashPool();
        bytes memory wrong = _proof(sweepLeafIndex);
        wrong = bytes.concat(abi.encodePacked(uint256(4)), _tail(wrong));
        assertFalse(hashAdapter.verify(wrong, _statement(pool, s)));
    }

    function test_CrossProofSystemsRejectEachOther() public {
        (Sweep memory s, bytes memory proof) = _setupHashPool();
        // Groth16 proof bytes are 256 bytes, not 128, so the hash adapter rejects them by length.
        bytes memory groth = new bytes(256);
        assertFalse(hashAdapter.verify(groth, _statement(pool, s)));

        // The hash proof is rejected by a pool bound to the Groth16 adapter.
        StealthInnocencePool gpool = _deployPool(address(groth16Adapter));
        vm.deal(address(this), 20 ether);
        for (uint256 i = 0; i < 3; ++i) {
            uint256 pre = vm.parseUint(fixtureJson.readString(string.concat(".deposits[", vm.toString(i), "].precommitment")));
            uint256 val = vm.parseUint(fixtureJson.readString(string.concat(".deposits[", vm.toString(i), "].value")));
            gpool.deposit{value: val}(pre);
        }
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        gpool.sweepWithInnocenceProof(proof, _params(s));
    }

    function test_Groth16PoolStillVerifiesRealProof() public {
        pool = _deployPool(address(groth16Adapter));
        _seed();
        Sweep memory s = _load(".sweep1");
        bytes memory proof = _groth16Proof(".sweep1");
        uint256 before = s.recipient.balance;
        pool.sweepWithInnocenceProof(proof, _params(s));
        assertEq(s.recipient.balance - before, s.value - s.relayerFee);
    }

    function _groth16Proof(string memory prefix) internal view returns (bytes memory) {
        return abi.encodePacked(
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pA[0]"))),
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pA[1]"))),
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[0][0]"))),
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[0][1]"))),
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[1][0]"))),
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pB[1][1]"))),
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pC[0]"))),
            vm.parseUint(fixtureJson.readString(string.concat(prefix, ".pC[1]")))
        );
    }

    function test_PoolCodeIsIdenticalAcrossVerifiers() public {
        _setupHashPool();
        StealthInnocencePool gpool = _deployPool(address(groth16Adapter));
        // The immutable VERIFIER address is embedded in runtime code, so compare code length.
        assertEq(address(pool).code.length, address(gpool).code.length, "same pool code length");
        assertTrue(address(pool.VERIFIER()) != address(gpool.VERIFIER()));
    }

    function testFuzz_HashAdapterBindsEveryPublicSignal(uint256[5] calldata statement, uint8 which, uint256 delta)
        public
    {
        vm.assume(delta != 0);
        // Single-leaf depth-1 tree: root = node(leaf, sibling). Use depth 1 with sibling 0? root computed below.
        bytes32 sibling = keccak256("sibling");
        bytes32 root = _node(_leaf(statement), sibling);
        HashBasedInnocenceVerifierAdapter a = new HashBasedInnocenceVerifierAdapter(root, 1);
        bytes memory proof = abi.encodePacked(uint256(0), sibling);
        assertTrue(a.verify(proof, statement));

        uint256[5] memory altered = statement;
        uint256 i = uint256(which) % 5;
        altered[i] = altered[i] ^ delta;
        assertFalse(a.verify(proof, altered));
    }

    function testFuzz_HashAdapterRejectsAnyWrongLength(bytes calldata proof) public {
        vm.assume(proof.length != 32 + 32 * DEPTH);
        HashBasedInnocenceVerifierAdapter a = new HashBasedInnocenceVerifierAdapter(bytes32(uint256(1)), DEPTH);
        uint256[5] memory s = [uint256(1), 2, 3, 4, 5];
        assertFalse(a.verify(proof, s));
    }

    function testFuzz_HashAdapterRejectsArbitraryProof(bytes32 index, bytes32 s0, bytes32 s1, bytes32 s2) public {
        (Sweep memory s, bytes memory good) = _setupHashPool();
        bytes memory proof = abi.encodePacked(index, s0, s1, s2);
        vm.assume(keccak256(proof) != keccak256(good));
        assertFalse(hashAdapter.verify(proof, _statement(pool, s)));
    }
}
