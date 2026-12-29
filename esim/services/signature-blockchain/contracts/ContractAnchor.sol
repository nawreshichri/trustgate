// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title ContractAnchor
/// @notice Anchors Merkle roots of signed contracts on-chain for immutable proof.
contract ContractAnchor {
    address public owner;
    string public lastMerkleRoot;

    struct AnchorRecord {
        string merkleRoot;
        uint256 timestamp;
        address anchoredBy;
    }

    AnchorRecord[] public history;

    event RootStored(string indexed root, uint256 timestamp, address indexed by);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice Store a new Merkle root on-chain
    function storeRoot(string memory root) public {
        lastMerkleRoot = root;
        history.push(AnchorRecord(root, block.timestamp, msg.sender));
        emit RootStored(root, block.timestamp, msg.sender);
    }

    /// @notice Get the total number of anchored roots
    function historyLength() public view returns (uint256) {
        return history.length;
    }

    /// @notice Get a specific historical anchor record
    function getRecord(uint256 index) public view returns (
        string memory merkleRoot,
        uint256 timestamp,
        address anchoredBy
    ) {
        AnchorRecord memory r = history[index];
        return (r.merkleRoot, r.timestamp, r.anchoredBy);
    }
}
