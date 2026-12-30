// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Token} from "./Token.sol";

/// @title TokenProxyDeployerFactory
/// @notice CREATE2 deploy of ERC1967 proxy for `Token` with `initialize(governance, name, symbol)`; governance address comes from a prior `GovernanceProxyDeployerFactory` step.
/// @dev Only one successful deploy per factory. `DEPLOYER` is `msg.sender` of the factory constructor.
///      Link `GovernanceController` → token via `GovernanceProxyDeployerFactory.setToken` (EOA that deployed the governance factory).
contract TokenProxyDeployerFactory {
    /// @notice Account allowed to call `deployTokenWithProxy`.
    address public immutable DEPLOYER;
    /// @notice True once factory has successfully deployed implementation + proxy.
    bool public deployed;

    /// @dev Defaults for `encodeInitialize(address)` and `deployTokenProxy` init calldata (set at deploy time).
    string private _defaultTokenName;
    string private _defaultTokenSymbol;

    /// @notice Emitted after implementation and proxy are deployed.
    event Deployed(address indexed implementation, address indexed proxy);

    /// @notice Reverts when non-deployer tries to call restricted deploy method.
    error OnlyDeployer(address caller);
    /// @notice Reverts when deployment already happened once.
    error AlreadyDeployed();
    /// @notice Reverts when invalid governance address is provided.
    error InvalidGovernanceAddress();
    /// @notice Reverts when default token name or symbol is empty (constructor).
    error InvalidDefaultTokenMetadata();

    /// @param defaultTokenName_ ERC-20 name for `Token.initialize` (non-empty).
    /// @param defaultTokenSymbol_ ERC-20 symbol for `Token.initialize` (non-empty).
    constructor(string memory defaultTokenName_, string memory defaultTokenSymbol_) {
        DEPLOYER = msg.sender;
        if (bytes(defaultTokenName_).length == 0 || bytes(defaultTokenSymbol_).length == 0) {
            revert InvalidDefaultTokenMetadata();
        }
        _defaultTokenName = defaultTokenName_;
        _defaultTokenSymbol = defaultTokenSymbol_;
    }

    /// @dev Single-argument overload keeps the same selector as legacy tooling (`encodeInitialize(address)`).
    function encodeInitialize(address governance) public view returns (bytes memory params) {
        params = abi.encodeCall(Token.initialize, (governance, _defaultTokenName, _defaultTokenSymbol));
    }

    /// @notice Creation bytecode of `Token` (same as `type(Token).creationCode` used for CREATE2 implementation).
    function tokenCreationCode() external pure returns (bytes memory) {
        return type(Token).creationCode;
    }

    /// @notice Creation bytecode of `ERC1967Proxy` without constructor arguments.
    /// @dev In `deployTokenWithProxy`, args are appended: `abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(implementation, initData))`.
    function proxyCreationCode() external pure returns (bytes memory) {
        return type(ERC1967Proxy).creationCode;
    }

    /// @notice Deploys Token implementation and ERC1967 proxy via CREATE2 in one transaction.
    /// @param saltImplementation CREATE2 salt for implementation.
    /// @param saltProxy CREATE2 salt for proxy.
    /// @param governance Address of the GovernanceController to link to.
    function deployTokenProxy(bytes32 saltImplementation, bytes32 saltProxy, address governance)
        external
        returns (address implementation, address proxy)
    {
        if (msg.sender != DEPLOYER) {
            revert OnlyDeployer(msg.sender);
        }
        if (deployed) {
            revert AlreadyDeployed();
        }
        if (governance == address(0)) {
            revert InvalidGovernanceAddress();
        }
        deployed = true;

        implementation = Create2.deploy(0, saltImplementation, type(Token).creationCode);
        bytes memory initData = encodeInitialize(governance);
        bytes memory proxyBytecode =
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(implementation, initData));
        proxy = Create2.deploy(0, saltProxy, proxyBytecode);
        emit Deployed(implementation, proxy);
    }
}
