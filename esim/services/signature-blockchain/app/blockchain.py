from web3 import Web3
import os
import logging

logger = logging.getLogger(__name__)

ABI = [
    {
        "inputs": [{"internalType": "string", "name": "root", "type": "string"}],
        "name": "storeRoot",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [],
        "name": "lastMerkleRoot",
        "outputs": [{"internalType": "string", "name": "", "type": "string"}],
        "stateMutability": "view",
        "type": "function",
    },
]


def get_web3() -> Web3:
    rpc_url = os.getenv("RPC_URL", "")
    return Web3(Web3.HTTPProvider(rpc_url))


def store_root(root: str) -> str:
    """
    Anchor the Merkle root on-chain.
    Falls back to a mock tx hash if the blockchain is not configured.
    """
    rpc_url = os.getenv("RPC_URL", "")
    contract_address = os.getenv("CONTRACT_ADDRESS", "")
    wallet = os.getenv("WALLET", "")
    private_key = os.getenv("PRIVATE_KEY", "")

    if not all([rpc_url, contract_address, wallet, private_key]):
        logger.warning("Blockchain not fully configured — returning mock tx hash.")
        import hashlib
        mock_hash = "0x" + hashlib.sha256(root.encode()).hexdigest()
        return mock_hash

    try:
        w3 = get_web3()
        if not w3.is_connected():
            raise ConnectionError("Cannot connect to RPC endpoint")

        contract = w3.eth.contract(
            address=Web3.to_checksum_address(contract_address), abi=ABI
        )

        tx = contract.functions.storeRoot(root).build_transaction(
            {
                "from": Web3.to_checksum_address(wallet),
                "nonce": w3.eth.get_transaction_count(
                    Web3.to_checksum_address(wallet)
                ),
                "gas": 200000,
                "gasPrice": w3.to_wei("10", "gwei"),
            }
        )

        signed = w3.eth.account.sign_transaction(tx, private_key)
        tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
        return tx_hash.hex()

    except Exception as e:
        logger.error(f"Blockchain anchoring failed: {e}")
        import hashlib
        mock_hash = "0x" + hashlib.sha256(root.encode()).hexdigest()
        return mock_hash
