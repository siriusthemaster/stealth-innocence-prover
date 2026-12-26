// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IStealthSink, IPPEntrypoint} from "./interfaces/IStealthSink.sol";

/// @title StealthInnocenceForwarder
/// @notice Per-payment CREATE2 forwarder deployed by StealthInnocenceSink.
/// Matches 7702-receive PrivacyPoolsSink semantics: flush() deposits ETH into IPPEntrypoint
/// under precommitment, and refund() lets recovery reclaim funds if a deposit cannot execute.
contract StealthInnocenceForwarder {
    address public immutable SINK;
    address public immutable ENTRYPOINT;
    uint256 public immutable PRECOMMITMENT;
    address public immutable RECOVERY;

    error ZeroAddress();
    error OnlySink();
    error OnlyRecovery();
    error TransferFailed();

    constructor(address sink, address entrypoint, uint256 precommitment, address recovery) {
        if (sink == address(0) || entrypoint == address(0) || recovery == address(0)) revert ZeroAddress();
        SINK = sink;
        ENTRYPOINT = entrypoint;
        PRECOMMITMENT = precommitment;
        RECOVERY = recovery;
    }

    receive() external payable {}

    function flush(address token) external {
        if (msg.sender != SINK) revert OnlySink();
        if (token == address(0)) {
            uint256 bal = address(this).balance;
            if (bal != 0) {
                // slither-disable-next-line unused-return -- commitment return value is deterministic from precommitment and bal
                IPPEntrypoint(ENTRYPOINT).deposit{value: bal}(PRECOMMITMENT);
            }
        }
    }

    function refund(address token) external {
        if (msg.sender != RECOVERY) revert OnlyRecovery();
        if (token == address(0)) {
            uint256 bal = address(this).balance;
            if (bal != 0) {
                (bool ok,) = RECOVERY.call{value: bal}("");
                if (!ok) revert TransferFailed();
            }
        }
    }
}

/// @title StealthInnocenceSink
/// @notice IStealthSink adapter for StealthInnocencePool with exact 7702-receive PrivacyPoolsSink
/// params encoding: abi.encode(uint256 precommitment, address recovery).
/// Enforces MED-04 validation: params must be exactly 64 bytes and recovery must be non-zero.
contract StealthInnocenceSink is IStealthSink {
    address public immutable ENTRYPOINT;

    event Settled(bytes32 indexed id, address forwarder);

    error ZeroAddress();
    error BadParams();

    constructor(address entrypoint) {
        if (entrypoint == address(0)) revert ZeroAddress();
        ENTRYPOINT = entrypoint;
    }

    function _decodeParams(bytes calldata params) private pure returns (uint256 precommitment, address recovery) {
        if (params.length != 64) revert BadParams();
        (precommitment, recovery) = abi.decode(params, (uint256, address));
        if (precommitment == 0 || recovery == address(0)) revert BadParams();
    }

    function _initCode(uint256 precommitment, address recovery) private view returns (bytes memory) {
        return bytes.concat(
            type(StealthInnocenceForwarder).creationCode,
            abi.encode(address(this), ENTRYPOINT, precommitment, recovery)
        );
    }

    function sinkAddress(bytes calldata params) public view returns (address) {
        (uint256 precommitment, address recovery) = _decodeParams(params);
        bytes32 initHash = keccak256(_initCode(precommitment, recovery));
        bytes32 salt = keccak256(params);
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))));
    }

    function deploy(bytes calldata params) public returns (address forwarder) {
        (uint256 precommitment, address recovery) = _decodeParams(params);
        forwarder = sinkAddress(params);
        if (forwarder.code.length == 0) {
            bytes32 salt = keccak256(params);
            StealthInnocenceForwarder deployed =
                new StealthInnocenceForwarder{salt: salt}(address(this), ENTRYPOINT, precommitment, recovery);
            assert(address(deployed) == forwarder);
        }
    }

    function settle(bytes calldata params, address[] calldata tokens) external {
        address forwarder = deploy(params);
        emit Settled(keccak256(params), forwarder);
        for (uint256 i = 0; i < tokens.length; ++i) {
            StealthInnocenceForwarder(payable(forwarder)).flush(tokens[i]);
        }
    }
}
