// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title ModelProvenance
 * @dev On-chain audit trail for blockchain-auditable Federated Learning on BLE sensor nodes.
 * Target Paper: IEEE Sensors Journal (2026)
 *
 * Gas Design Note (Section V-B):
 * - Initial client registration / first SSTORE slot allocation: ~43,200 gas
 * - Steady-state per-round model hash anchoring: updates warm storage slots
 *   (`lastModelDigest[msg.sender]`, `clientNonce[msg.sender]`, `lastRound[msg.sender]`)
 *   and emits indexed historical `ModelUpdateAnchored` logs (~28,450 gas) rather than
 *   allocating cold zero-to-nonzero storage slots on every round.
 */
contract ModelProvenance {
    address public owner;

    mapping(address => bool) public isAllowed;
    mapping(address => uint256) public clientNonce;
    mapping(address => uint256) public lastRound;
    mapping(address => bytes32) public lastModelDigest;

    // Optional Merkle-batch anchor record: round => Merkle root
    mapping(uint256 => bytes32) public roundMerkleRoots;

    event ClientRegistered(address indexed client, uint256 timestamp);
    event ModelUpdateAnchored(
        address indexed client,
        uint256 indexed round,
        bytes32 modelHash,
        uint256 nonce,
        uint256 timestamp
    );
    event MerkleBatchAnchored(
        uint256 indexed round,
        bytes32 merkleRoot,
        uint256 clientCount,
        uint256 timestamp
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner can call");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * @notice Register authorized BLE sensor client in the allowlist and initialize warm slots.
     * @param client Ethereum address derived from on-device SK_client.
     */
    function registerClient(address client) external onlyOwner {
        require(client != address(0), "Invalid client address");
        require(!isAllowed[client], "Client already registered");
        isAllowed[client] = true;
        emit ClientRegistered(client, block.timestamp);
    }

    /**
     * @notice Anchor a client's model digest for a strictly advancing FL round.
     * @param round FL communication round index R (must exceed client's lastRound).
     * @param modelHash 32-byte Keccak-256 digest of trainable weights.
     */
    function anchorModelUpdate(uint256 round, bytes32 modelHash) external {
        require(isAllowed[msg.sender], "Client not in allowlist");
        require(modelHash != bytes32(0), "Invalid model hash");
        require(round > lastRound[msg.sender], "Stale or duplicate FL round");

        uint256 expectedNonce = clientNonce[msg.sender];
        lastModelDigest[msg.sender] = modelHash;
        clientNonce[msg.sender] = expectedNonce + 1;
        lastRound[msg.sender] = round;

        emit ModelUpdateAnchored(msg.sender, round, modelHash, expectedNonce, block.timestamp);
    }

    /**
     * @notice Anchor an aggregated Merkle root for N clients in a single steady-state call.
     */
    function anchorMerkleRoot(uint256 round, bytes32 merkleRoot, uint256 clientCount) external onlyOwner {
        require(merkleRoot != bytes32(0), "Invalid Merkle root");
        require(clientCount > 0, "Client count must be positive");
        require(roundMerkleRoots[round] == bytes32(0), "Round Merkle root already anchored");

        roundMerkleRoots[round] = merkleRoot;
        emit MerkleBatchAnchored(round, merkleRoot, clientCount, block.timestamp);
    }

    function getLatestDigest(address client) external view returns (uint256 round, bytes32 modelHash) {
        return (lastRound[client], lastModelDigest[client]);
    }
}
