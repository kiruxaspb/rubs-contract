// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {ERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import {
    ERC20PermitUpgradeable
} from "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/ERC20PermitUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @title Token
/// @notice ERC-20 stablecoin with pause, blacklist, EIP-2612 permit, and UUPS upgrades; privileged operations only via `governance`.
/// @dev Built on OpenZeppelin `ERC20PermitUpgradeable` + `UUPSUpgradeable`; custom state in ERC-7201 namespace.
contract Token is ERC20PermitUpgradeable, UUPSUpgradeable {
    /// @custom:storage-location erc7201:token.storage.Token
    struct TokenStorageLayout {
        /// @notice Address of the governance controller (proxy).
        address governance;
        /// @notice True when global pause is enforced on all balance updates.
        bool paused;
        /// @notice Blacklist flags per account.
        mapping(address account => bool) blacklist;
    }

    // keccak256(abi.encode(uint256(keccak256("token.storage.Token")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant TOKEN_STORAGE_LOCATION =
        0xd033b9c6f7220b0cab7ea31786587098e628f06a97bbcca8bd0f6e566ca63300;

    /// @notice Emitted when the governance controller address is set or changed.
    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    /// @notice Emitted when global pause is enabled.
    event Paused(address indexed by);
    /// @notice Emitted when global pause is disabled.
    event Unpaused(address indexed by);
    /// @notice Emitted when blacklist membership changes.
    event BlacklistUpdated(address indexed account, bool indexed blacklisted);
    /// @notice Emitted when tokens are burned from a blacklisted account.
    event BlacklistedBurned(address indexed account, uint256 amount);

    /// @notice Reverts when an unauthorized account calls a restricted function.
    error AccessControlUnauthorizedAccount(address account);
    /// @notice Reverts when governance address is zero.
    error InvalidGovernance();
    /// @notice Reverts when ERC-20 name or symbol is empty.
    error InvalidTokenMetadata();
    /// @notice Reverts when a blacklisted account participates in a restricted operation.
    error AccountBlacklisted(address account);
    /// @notice Reverts when an account is not on the blacklist.
    error AccountNotBlacklisted(address account);
    /// @notice Reverts when an account is already blacklisted.
    error AccountAlreadyBlacklisted(address account);
    /// @notice Reverts when global pause is enforced.
    error EnforcedPause();
    /// @notice Reverts when `pause` is called while already paused.
    error AlreadyPaused();
    /// @notice Reverts when `unpause` is called while not paused.
    error NotPaused();

    /// @dev Reverts unless `msg.sender` is the governance controller.
    modifier onlyGovernance() {
        if (msg.sender != _getTokenStorage().governance) {
            revert AccessControlUnauthorizedAccount(msg.sender);
        }
        _;
    }

    /// @dev Reverts when `account` is blacklisted (transfers, `transferFrom`, governance mint/burn; not `burnBlacklisted`).
    modifier notBlacklisted(address account) {
        if (_getTokenStorage().blacklist[account]) {
            revert AccountBlacklisted(account);
        }
        _;
    }

    constructor() {
        _disableInitializers();
    }

    /// @notice Initializes proxy state: ERC-20 metadata, EIP-712 permit domain, and governance link.
    /// @param initialGovernance Address of the `GovernanceController` proxy.
    /// @param name_ ERC-20 name (non-empty); also used as EIP-712 domain name.
    /// @param symbol_ ERC-20 symbol (non-empty).
    function initialize(address initialGovernance, string calldata name_, string calldata symbol_)
        external
        initializer
    {
        if (initialGovernance == address(0)) {
            revert InvalidGovernance();
        }
        if (bytes(name_).length == 0 || bytes(symbol_).length == 0) {
            revert InvalidTokenMetadata();
        }
        __ERC20_init(name_, symbol_);
        __ERC20Permit_init(name_);
        _getTokenStorage().governance = initialGovernance;
        emit GovernanceUpdated(address(0), initialGovernance);
    }

    // --- Pausable ---

    /// @notice Enables global pause (blocks all balance updates including mint/burn).
    function pause() external onlyGovernance {
        TokenStorageLayout storage $ = _getTokenStorage();
        if ($.paused) revert AlreadyPaused();
        $.paused = true;
        emit Paused(msg.sender);
    }

    /// @notice Disables global pause.
    function unpause() external onlyGovernance {
        TokenStorageLayout storage $ = _getTokenStorage();
        if (!$.paused) revert NotPaused();
        $.paused = false;
        emit Unpaused(msg.sender);
    }

    // --- Blacklist ---

    /// @notice Adds an account to the blacklist.
    /// @param account Account to blacklist.
    function addToBlacklist(address account) external onlyGovernance {
        TokenStorageLayout storage $ = _getTokenStorage();
        if ($.blacklist[account]) {
            revert AccountAlreadyBlacklisted(account);
        }
        $.blacklist[account] = true;
        emit BlacklistUpdated(account, true);
    }

    /// @notice Removes an account from the blacklist.
    /// @param account Account to remove from the blacklist.
    function removeFromBlacklist(address account) external onlyGovernance {
        TokenStorageLayout storage $ = _getTokenStorage();
        if (!$.blacklist[account]) {
            revert AccountNotBlacklisted(account);
        }
        $.blacklist[account] = false;
        emit BlacklistUpdated(account, false);
    }

    /// @notice Burns tokens from a blacklisted account (not subject to `notBlacklisted`).
    /// @param account Blacklisted account to burn from.
    /// @param amount Amount to burn (must not exceed balance).
    function burnBlacklisted(address account, uint256 amount) external onlyGovernance {
        TokenStorageLayout storage $ = _getTokenStorage();
        if (!$.blacklist[account]) {
            revert AccountNotBlacklisted(account);
        }
        _burn(account, amount);
        emit BlacklistedBurned(account, amount);
    }

    // --- Mint/Burn (governance) ---

    /// @notice Mints tokens to `to` (called by governance).
    /// @param to Recipient (must not be blacklisted).
    /// @param amount Amount to mint.
    function mintByGovernance(address to, uint256 amount) external virtual onlyGovernance notBlacklisted(to) {
        _mint(to, amount);
    }

    /// @notice Burns tokens from `account` (called by governance).
    /// @param account Account to burn from (must not be blacklisted).
    /// @param amount Amount to burn.
    function burnByGovernance(address account, uint256 amount) external virtual onlyGovernance notBlacklisted(account) {
        _burn(account, amount);
    }

    // --- ERC-20 / Permit (blacklist guards on user paths) ---

    /// @inheritdoc ERC20PermitUpgradeable
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        public
        override
    {
        super.permit(owner, spender, value, deadline, v, r, s);
    }

    /// @inheritdoc ERC20Upgradeable
    function approve(address spender, uint256 value) public override returns (bool) {
        return super.approve(spender, value);
    }

    /// @inheritdoc ERC20Upgradeable
    function transfer(address to, uint256 value)
        public
        override
        notBlacklisted(_msgSender())
        notBlacklisted(to)
        returns (bool)
    {
        return super.transfer(to, value);
    }

    /// @inheritdoc ERC20Upgradeable
    function transferFrom(address from, address to, uint256 value)
        public
        override
        notBlacklisted(_msgSender())
        notBlacklisted(from)
        notBlacklisted(to)
        returns (bool)
    {
        return super.transferFrom(from, to, value);
    }

    // --- Views ---

    /// @notice Address of the governance controller.
    function governance() public view returns (address) {
        return _getTokenStorage().governance;
    }

    /// @notice Returns whether `account` is blacklisted.
    function isBlacklisted(address account) public view returns (bool) {
        return _getTokenStorage().blacklist[account];
    }

    /// @notice Returns whether global pause is active.
    function paused() public view returns (bool) {
        return _getTokenStorage().paused;
    }

    /// @inheritdoc ERC20Upgradeable
    function decimals() public pure override returns (uint8) {
        return 6;
    }

    // --- Internals ---

    /// @inheritdoc ERC20Upgradeable
    /// @dev Enforces global pause on every balance update (mint, burn, transfer).
    function _update(address from, address to, uint256 value) internal virtual override {
        if (_getTokenStorage().paused) {
            revert EnforcedPause();
        }
        super._update(from, to, value);
    }

    /// @inheritdoc ERC20Upgradeable
    /// @dev Blacklist on user-initiated approvals; skipped when `emitEvent == false` (`_spendAllowance`).
    function _approve(address owner, address spender, uint256 value, bool emitEvent) internal virtual override {
        if (emitEvent) {
            TokenStorageLayout storage $ = _getTokenStorage();
            if ($.blacklist[owner]) {
                revert AccountBlacklisted(owner);
            }
            if ($.blacklist[spender]) {
                revert AccountBlacklisted(spender);
            }
        }
        super._approve(owner, spender, value, emitEvent);
    }

    function _authorizeUpgrade(address) internal view override {
        if (msg.sender != _getTokenStorage().governance) {
            revert AccessControlUnauthorizedAccount(msg.sender);
        }
    }

    /// @dev Returns the ERC-7201 namespaced storage pointer.
    function _getTokenStorage() private pure returns (TokenStorageLayout storage $) {
        assembly {
            $.slot := TOKEN_STORAGE_LOCATION
        }
    }
}
