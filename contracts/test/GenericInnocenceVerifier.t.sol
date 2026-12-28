// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {Groth16Verifier} from "../src/Groth16Verifier.sol";
import {Poseidon2Deployer} from "../src/Poseidon2Deployer.sol";
import {AssociationSetRegistry} from "../src/AssociationSetRegistry.sol";
import {StealthInnocencePool} from "../src/StealthInnocencePool.sol";
import {IPoseidon2, IGroth16Verifier} from "../src/interfaces/IStealthSink.sol";
import {IInnocenceVerifier} from "../src/interfaces/IInnocenceVerifier.sol";
import {Groth16InnocenceVerifierAdapter} from "../src/verifiers/Groth16InnocenceVerifierAdapter.sol";

/// @dev Mock alternative proof system (stands in for a future post-quantum or STARK verifier).
///      Its proof encoding is deliberately different from Groth16: abi.encode(bytes32 tag, uint256[5] statement).
///      It accepts only its own tag and only when the statement inside the proof equals pubSignals.
contract MockStarkInnocenceVerifier is IInnocenceVerifier {
    bytes32 public constant TAG = keccak256("mock-stark-innocence-v1");

    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external pure returns (bool) {
        if (proof.length != 32 + 5 * 32) return false;
        (bytes32 tag, uint256[5] memory statement) = abi.decode(proof, (bytes32, uint256[5]));
        if (tag != TAG) return false;
        for (uint256 i = 0; i < 5; ++i) {
            if (statement[i] != pubSignals[i]) return false;
        }
        return true;
    }

    function encode(uint256[5] memory statement) external pure returns (bytes memory) {
        return abi.encode(TAG, statement);
    }
}

/// @dev Returns true with non-standard return data (64 bytes). The pool must reject it.
contract DirtyReturnVerifier is IInnocenceVerifier {
    function verify(bytes calldata, uint256[5] calldata) external pure returns (bool) {
        assembly ("memory-safe") {
            mstore(0, 1)
            mstore(32, 1)
            return(0, 64)
        }
    }
}

/// @dev Returns a single word that is not exactly 1 (value 2). Must be rejected.
contract NonCanonicalTrueVerifier is IInnocenceVerifier {
    function verify(bytes calldata, uint256[5] calldata) external pure returns (bool) {
        assembly ("memory-safe") {
            mstore(0, 2)
            return(0, 32)
        }
    }
}

/// @dev Always reverts.
contract RevertingVerifier is IInnocenceVerifier {
    function verify(bytes calldata, uint256[5] calldata) external pure returns (bool) {
        revert("nope");
    }
}

/// @dev Wrapped Groth16 verifier that reverts, to test adapter catch path.
contract RevertingGroth16 is IGroth16Verifier {
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[5] calldata)
        external
        pure
        returns (bool)
    {
        revert("inner");
    }
}

contract GenericInnocenceVerifierTest is Test {
    using stdJson for string;

    address internal constant DEPLOYER = address(0x000000000000000000000000000000000000D00d);
    address internal constant GOVERNANCE = address(0x000000000000000000000000000000000000a11c);
    string internal constant GENESIS_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    Groth16Verifier internal groth16;
    Groth16InnocenceVerifierAdapter internal adapter;
    IPoseidon2 internal poseidon;
    AssociationSetRegistry internal aspRegistry;
    StealthInnocencePool internal pool;

    string internal fixtureJson;
    uint256 internal expectedStateRoot;
    uint256 internal expectedAspRoot;

    struct Sweep {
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

        vm.startPrank(DEPLOYER);
        groth16 = new Groth16Verifier(); // nonce 0
        poseidon = IPoseidon2(Poseidon2Deployer.deploy()); // nonce 1
        aspRegistry = new AssociationSetRegistry(GOVERNANCE, 0, expectedAspRoot, GENESIS_CID); // nonce 2
        vm.stopPrank();

        adapter = new Groth16InnocenceVerifierAdapter(address(groth16));
        pool = _deployPool(address(adapter));
        assertEq(address(pool), fixtureJson.readAddress(".poolAddress"), "fixture pool address");
    }

    /// @dev Deploys a pool from DEPLOYER so its address (and contextHash) matches the fixture,
    ///      regardless of which IInnocenceVerifier is bound.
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

    function _encode(StealthInnocencePool.Groth16Proof memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(p.pA[0], p.pA[1], p.pB[0][0], p.pB[0][1], p.pB[1][0], p.pB[1][1], p.pC[0], p.pC[1]);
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

    function _signals(Sweep memory s) internal view returns (uint256[5] memory) {
        return [expectedStateRoot, expectedAspRoot, s.nullifierHash, s.value, s.contextHash];
    }

    // ---------------------------------------------------------------------
    // Valid Groth16 proof through the adapter
    // ---------------------------------------------------------------------

    function test_AdapterWrapsGroth16Verifier() public view {
        assertEq(address(adapter.GROTH16_VERIFIER()), address(groth16));
        assertEq(address(pool.VERIFIER()), address(adapter));
        assertEq(adapter.GROTH16_PROOF_LENGTH(), 256);
    }

    function test_AdapterEncodeProofMatchesPackedStruct() public view {
        Sweep memory s = _load(".sweep1");
        bytes memory enc = adapter.encodeProof(s.proof.pA, s.proof.pB, s.proof.pC);
        assertEq(enc.length, 256);
        assertEq(keccak256(enc), keccak256(_encode(s.proof)));
        assertEq(keccak256(enc), keccak256(abi.encode(s.proof.pA, s.proof.pB, s.proof.pC)));
    }

    function test_AdapterVerifiesRealProofAndAgreesWithRawVerifier() public view {
        Sweep memory s = _load(".sweep1");
        uint256[5] memory ps = _signals(s);
        assertEq(pool.computeContextHash(s.recipient, s.relayer, s.relayerFee), s.contextHash);
        bool raw = groth16.verifyProof(s.proof.pA, s.proof.pB, s.proof.pC, ps);
        bool viaAdapter = adapter.verify(_encode(s.proof), ps);
        assertTrue(raw);
        assertEq(viaAdapter, raw);
    }

    function test_ValidGroth16ProofBytesThroughAdapterIntoPool() public {
        _seed();
        Sweep memory s = _load(".sweep1");
        uint256 recipientBefore = s.recipient.balance;
        uint256 relayerBefore = s.relayer.balance;

        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));

        assertEq(s.recipient.balance - recipientBefore, s.value - s.relayerFee);
        assertEq(s.relayer.balance - relayerBefore, s.relayerFee);
        assertTrue(pool.nullifierSpent(s.nullifierHash));
        assertEq(pool.totalSweptCount(), 1);
    }

    function test_BytesAndTupleOverloadsBehaveIdentically() public {
        _seed();
        Sweep memory s = _load(".sweep2");
        uint256 before = s.recipient.balance;
        pool.sweepWithInnocenceProof(s.proof, _params(s));
        uint256 tuplePaid = s.recipient.balance - before;
        assertTrue(pool.nullifierSpent(s.nullifierHash));

        vm.expectRevert(StealthInnocencePool.NullifierAlreadySpent.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));
        assertEq(tuplePaid, s.value);
    }

    function test_BytesPathRejectsDoubleSpend() public {
        _seed();
        Sweep memory s = _load(".sweep1");
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));
        vm.expectRevert(StealthInnocencePool.NullifierAlreadySpent.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));
    }

    function test_BytesPathRejectsTamperedRecipient() public {
        _seed();
        Sweep memory s = _load(".sweep1");
        StealthInnocencePool.SweepParams memory p = _params(s);
        p.recipient = payable(address(0x9999));
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), p);
    }

    // ---------------------------------------------------------------------
    // Malformed proof bytes
    // ---------------------------------------------------------------------

    function test_AdapterRejectsEmptyTruncatedAndExtraBytes() public {
        Sweep memory s = _load(".sweep1");
        uint256[5] memory ps = _signals(s);
        bytes memory good = _encode(s.proof);

        vm.expectRevert(abi.encodeWithSelector(Groth16InnocenceVerifierAdapter.InvalidProofLength.selector, 0));
        adapter.verify("", ps);

        bytes memory truncated = new bytes(255);
        for (uint256 i = 0; i < 255; ++i) truncated[i] = good[i];
        vm.expectRevert(abi.encodeWithSelector(Groth16InnocenceVerifierAdapter.InvalidProofLength.selector, 255));
        adapter.verify(truncated, ps);

        vm.expectRevert(abi.encodeWithSelector(Groth16InnocenceVerifierAdapter.InvalidProofLength.selector, 257));
        adapter.verify(bytes.concat(good, hex"00"), ps);

        vm.expectRevert(abi.encodeWithSelector(Groth16InnocenceVerifierAdapter.InvalidProofLength.selector, 320));
        adapter.verify(abi.encode(good), ps); // ABI-wrapped bytes adds offset and length words
    }

    function test_PoolRejectsMalformedProofBytesAsInvalidProof() public {
        _seed();
        Sweep memory s = _load(".sweep1");
        bytes memory good = _encode(s.proof);
        StealthInnocencePool.SweepParams memory p = _params(s);

        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(bytes(""), p);

        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(bytes.concat(good, hex"00"), p);

        bytes memory truncated = new bytes(128);
        for (uint256 i = 0; i < 128; ++i) truncated[i] = good[i];
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(truncated, p);

        assertFalse(pool.nullifierSpent(s.nullifierHash));
        // The untouched proof still sweeps afterwards.
        pool.sweepWithInnocenceProof(good, p);
        assertTrue(pool.nullifierSpent(s.nullifierHash));
    }

    function test_AdapterReturnsFalseForWellFormedButInvalidProof() public view {
        Sweep memory s = _load(".sweep1");
        uint256[5] memory ps = _signals(s);
        bytes memory bad = _encode(s.proof);
        bad[31] ^= 0x01; // flip one bit of pA[0]
        assertFalse(adapter.verify(bad, ps));
        assertFalse(adapter.verify(new bytes(256), ps));
    }

    function test_AdapterReturnsFalseWhenPublicSignalOutOfField() public view {
        Sweep memory s = _load(".sweep1");
        uint256[5] memory ps = _signals(s);
        ps[2] = type(uint256).max;
        assertFalse(adapter.verify(_encode(s.proof), ps));
    }

    function test_AdapterReturnsFalseWhenWrappedVerifierReverts() public {
        Groth16InnocenceVerifierAdapter a = new Groth16InnocenceVerifierAdapter(address(new RevertingGroth16()));
        uint256[5] memory ps;
        assertFalse(a.verify(new bytes(256), ps));
    }

    function test_AdapterReturnsFalseWhenWrappedVerifierHasNoCode() public {
        Groth16InnocenceVerifierAdapter a = new Groth16InnocenceVerifierAdapter(address(0xBEEF));
        uint256[5] memory ps;
        assertFalse(a.verify(new bytes(256), ps));
    }

    function test_AdapterConstructorRejectsZeroAddress() public {
        vm.expectRevert(Groth16InnocenceVerifierAdapter.ZeroAddress.selector);
        new Groth16InnocenceVerifierAdapter(address(0));
    }

    function testFuzz_AdapterRejectsAnyWrongLength(bytes calldata proof) public {
        vm.assume(proof.length != 256);
        Sweep memory s = _load(".sweep1");
        vm.expectRevert(abi.encodeWithSelector(Groth16InnocenceVerifierAdapter.InvalidProofLength.selector, proof.length));
        adapter.verify(proof, _signals(s));
    }

    function testFuzz_AdapterAgreesWithRawVerifierOn256ByteProofs(bytes32[8] calldata words, uint256[5] calldata ps)
        public
        view
    {
        bytes memory proof = abi.encodePacked(words);
        uint256[2] memory pA = [uint256(words[0]), uint256(words[1])];
        uint256[2][2] memory pB = [[uint256(words[2]), uint256(words[3])], [uint256(words[4]), uint256(words[5])]];
        uint256[2] memory pC = [uint256(words[6]), uint256(words[7])];

        bool raw;
        try groth16.verifyProof(pA, pB, pC, ps) returns (bool ok) {
            raw = ok;
        } catch {
            raw = false;
        }
        assertEq(adapter.verify(proof, ps), raw);
    }

    function testFuzz_PoolRejectsWrongLengthProofs(bytes calldata proof) public {
        vm.assume(proof.length != 256);
        _seed();
        Sweep memory s = _load(".sweep1");
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(proof, _params(s));
        assertFalse(pool.nullifierSpent(s.nullifierHash));
    }

    function testFuzz_PoolRejectsMutatedRealProof(uint8 wordIndex, uint256 mask) public {
        vm.assume(mask != 0);
        _seed();
        Sweep memory s = _load(".sweep1");
        bytes memory proof = _encode(s.proof);
        uint256 idx = uint256(wordIndex) % 8;
        for (uint256 i = 0; i < 32; ++i) {
            proof[idx * 32 + i] ^= bytes1(uint8(mask >> (8 * (31 - i))));
        }
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(proof, _params(s));
        assertFalse(pool.nullifierSpent(s.nullifierHash));
    }

    // ---------------------------------------------------------------------
    // Swapping in an alternative verifier at deploy time
    // ---------------------------------------------------------------------

    function test_MockStarkVerifierAtDeployTimeWithoutChangingPool() public {
        MockStarkInnocenceVerifier stark = new MockStarkInnocenceVerifier();
        pool = _deployPool(address(stark));
        assertEq(address(pool.VERIFIER()), address(stark));
        _seed();

        Sweep memory s = _load(".sweep1");
        uint256[5] memory statement = _signals(s);
        statement[4] = pool.computeContextHash(s.recipient, s.relayer, s.relayerFee);
        bytes memory starkProof = stark.encode(statement);

        // A Groth16 proof is not a valid proof for the mock STARK verifier.
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));

        uint256 before = s.recipient.balance;
        pool.sweepWithInnocenceProof(starkProof, _params(s));
        assertEq(s.recipient.balance - before, s.value - s.relayerFee);
        assertTrue(pool.nullifierSpent(s.nullifierHash));
    }

    function test_MockStarkProofRejectedByGroth16AdapterPool() public {
        _seed();
        MockStarkInnocenceVerifier stark = new MockStarkInnocenceVerifier();
        Sweep memory s = _load(".sweep1");
        bytes memory starkProof = stark.encode(_signals(s));
        // 192 bytes, so the Groth16 adapter rejects it by length.
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(starkProof, _params(s));
    }

    function test_MockStarkRejectsTamperedStatement() public {
        MockStarkInnocenceVerifier stark = new MockStarkInnocenceVerifier();
        pool = _deployPool(address(stark));
        _seed();
        Sweep memory s = _load(".sweep1");
        bytes memory starkProof = stark.encode(_signals(s));
        StealthInnocencePool.SweepParams memory p = _params(s);
        p.recipient = payable(address(0x9999));
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(starkProof, p);
    }

    function testFuzz_MockStarkBindsEveryPublicSignal(uint256[5] calldata statement, uint8 which, uint256 delta)
        public
    {
        vm.assume(delta != 0);
        MockStarkInnocenceVerifier stark = new MockStarkInnocenceVerifier();
        bytes memory proof = stark.encode(statement);
        assertTrue(stark.verify(proof, statement));
        uint256[5] memory altered = statement;
        uint256 i = uint256(which) % 5;
        altered[i] = altered[i] ^ delta;
        assertFalse(stark.verify(proof, altered));
    }

    // ---------------------------------------------------------------------
    // Untrusted verifier return data and immutable binding
    // ---------------------------------------------------------------------

    function test_PoolRejectsDirtyOrNonCanonicalVerifierReturn() public {
        Sweep memory s = _load(".sweep1");

        pool = _deployPool(address(new DirtyReturnVerifier()));
        _seed();
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));

        pool = _deployPool(address(new NonCanonicalTrueVerifier()));
        _seed();
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));

        pool = _deployPool(address(new RevertingVerifier()));
        _seed();
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));
    }

    function test_RawGroth16VerifierWithoutAdapterFailsClosed() public {
        // A raw snarkjs verifier does not implement verify(bytes,uint256[5]); its fallback-less
        // revert is treated as an invalid proof, so funds cannot be swept.
        pool = _deployPool(address(groth16));
        _seed();
        Sweep memory s = _load(".sweep1");
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(_encode(s.proof), _params(s));
        vm.expectRevert(StealthInnocencePool.InvalidProof.selector);
        pool.sweepWithInnocenceProof(s.proof, _params(s));
    }

    function test_PoolConstructorRejectsZeroVerifier() public {
        vm.expectRevert(StealthInnocencePool.ZeroAddress.selector);
        new StealthInnocencePool(address(0), address(poseidon), address(aspRegistry));
    }

    function test_PoolExposesNoVerifierSetter() public {
        bytes4[6] memory setters = [
            bytes4(keccak256("setVerifier(address)")),
            bytes4(keccak256("updateVerifier(address)")),
            bytes4(keccak256("setVerifier(address,uint256)")),
            bytes4(keccak256("upgradeVerifier(address)")),
            bytes4(keccak256("transferOwnership(address)")),
            bytes4(keccak256("upgradeTo(address)"))
        ];
        for (uint256 i = 0; i < setters.length; ++i) {
            (bool ok,) = address(pool).call(abi.encodePacked(setters[i], bytes32(uint256(uint160(address(0xdead))))));
            assertFalse(ok, "pool must not expose a verifier setter");
        }
        assertEq(address(pool.VERIFIER()), address(adapter));
    }
}
