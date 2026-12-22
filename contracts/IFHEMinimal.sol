// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IFHEMinimal
 * @notice Self-contained Zama fhEVM encrypted types, FHE coprocessor library interface,
 *         and ERC-7984 Confidential Fungible Token interface for CipherBid BSC.
 * @dev Mirrors @fhevm/solidity/lib/FHE.sol and ERC-7984 (interface ID 0x4958f2a4),
 *      verified live on BSC Testnet (Chain 97) against Zama's deployed cUSDCMock
 *      at 0xbD875FBC6048461f703691793049Da082CeF9e78.
 */

/// @notice 256-bit handle pointing to an encrypted 64-bit unsigned integer managed by the fhEVM coprocessor.
type euint64 is bytes32;

/// @notice 256-bit handle pointing to an encrypted boolean managed by the fhEVM coprocessor.
type ebool is bytes32;

/// @notice 256-bit handle pointing to an encrypted 160-bit EVM address managed by the fhEVM coprocessor.
type eaddress is bytes32;

/// @notice External encrypted 64-bit input handle submitted alongside a ZKPoK input proof.
type externalEuint64 is bytes32;

/**
 * @notice Minimal fhEVM Coprocessor Executor interface used by library FHE.
 */
interface IFHEExecutor {
    function trivialEncrypt(uint256 ct, uint8 toType) external returns (bytes32);
    function verifyCiphertext(bytes32 inputHandle, address userAddress, bytes memory inputProof, uint8 inputType) external returns (bytes32);
    function fheAdd(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheSub(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheMul(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheGt(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheGe(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheLt(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheEq(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheAnd(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32);
    function fheNot(bytes32 ct) external returns (bytes32);
    function fheIfThenElse(bytes32 control, bytes32 ifTrue, bytes32 ifFalse) external returns (bytes32);
}

/**
 * @notice Minimal fhEVM Access Control List (ACL) and KMS verification interface.
 */
interface IFHEACL {
    function allow(bytes32 handle, address account) external;
    function allowTransient(bytes32 handle, address account) external;
    function allowForDecryption(bytes32[] memory handlesList) external;
    function isAllowed(bytes32 handle, address account) external view returns (bool);
}

interface IKMSVerifier {
    function verifyDecryptionEIP712KMSSignatures(
        bytes32[] memory handlesList,
        bytes memory decryptedResult,
        bytes memory decryptionProof
    ) external returns (bool);
}

/**
 * @title FHE
 * @notice Zero-dependency Zama fhEVM opcode facade matching @fhevm/solidity/lib/FHE.sol.
 *         Enables homomorphic arithmetic, encrypted comparisons, oblivious selection,
 *         ACL permissioning, and selective KMS public decryption without plaintext branching.
 */
library FHE {
    // Standard Zama fhEVM type tags
    uint8 internal constant EUINT64_T = 5;
    uint8 internal constant EADDRESS_T = 7;

    // Canonical fhEVM coprocessor slots (overridable via deployment config on target host chains)
    address internal constant FHE_EXECUTOR = 0x000000000000000000000000000000000000005d;
    address internal constant FHE_ACL = 0x000000000000000000000000000000000000005e;
    address internal constant KMS_VERIFIER = 0x000000000000000000000000000000000000005f;

    function asEuint64(uint64 value) internal returns (euint64) {
        return euint64.wrap(IFHEExecutor(FHE_EXECUTOR).trivialEncrypt(uint256(value), EUINT64_T));
    }

    function asEaddress(address value) internal returns (eaddress) {
        return eaddress.wrap(IFHEExecutor(FHE_EXECUTOR).trivialEncrypt(uint256(uint160(value)), EADDRESS_T));
    }

    function fromExternal(externalEuint64 inputHandle, bytes calldata inputProof) internal returns (euint64) {
        bytes32 verified = IFHEExecutor(FHE_EXECUTOR).verifyCiphertext(
            externalEuint64.unwrap(inputHandle),
            msg.sender,
            inputProof,
            EUINT64_T
        );
        return euint64.wrap(verified);
    }

    function add(euint64 a, euint64 b) internal returns (euint64) {
        return euint64.wrap(IFHEExecutor(FHE_EXECUTOR).fheAdd(euint64.unwrap(a), euint64.unwrap(b), 0x00));
    }

    function sub(euint64 a, euint64 b) internal returns (euint64) {
        return euint64.wrap(IFHEExecutor(FHE_EXECUTOR).fheSub(euint64.unwrap(a), euint64.unwrap(b), 0x00));
    }

    function mul(euint64 a, euint64 b) internal returns (euint64) {
        return euint64.wrap(IFHEExecutor(FHE_EXECUTOR).fheMul(euint64.unwrap(a), euint64.unwrap(b), 0x00));
    }

    function gt(euint64 a, euint64 b) internal returns (ebool) {
        return ebool.wrap(IFHEExecutor(FHE_EXECUTOR).fheGt(euint64.unwrap(a), euint64.unwrap(b), 0x00));
    }

    function ge(euint64 a, euint64 b) internal returns (ebool) {
        return ebool.wrap(IFHEExecutor(FHE_EXECUTOR).fheGe(euint64.unwrap(a), euint64.unwrap(b), 0x00));
    }

    function lt(euint64 a, euint64 b) internal returns (ebool) {
        return ebool.wrap(IFHEExecutor(FHE_EXECUTOR).fheLt(euint64.unwrap(a), euint64.unwrap(b), 0x00));
    }

    function eq(euint64 a, euint64 b) internal returns (ebool) {
        return ebool.wrap(IFHEExecutor(FHE_EXECUTOR).fheEq(euint64.unwrap(a), euint64.unwrap(b), 0x00));
    }

    function eq(eaddress a, eaddress b) internal returns (ebool) {
        return ebool.wrap(IFHEExecutor(FHE_EXECUTOR).fheEq(eaddress.unwrap(a), eaddress.unwrap(b), 0x00));
    }

    function and(ebool a, ebool b) internal returns (ebool) {
        return ebool.wrap(IFHEExecutor(FHE_EXECUTOR).fheAnd(ebool.unwrap(a), ebool.unwrap(b), 0x00));
    }

    function not(ebool a) internal returns (ebool) {
        return ebool.wrap(IFHEExecutor(FHE_EXECUTOR).fheNot(ebool.unwrap(a)));
    }

    function select(ebool control, euint64 ifTrue, euint64 ifFalse) internal returns (euint64) {
        return euint64.wrap(
            IFHEExecutor(FHE_EXECUTOR).fheIfThenElse(
                ebool.unwrap(control),
                euint64.unwrap(ifTrue),
                euint64.unwrap(ifFalse)
            )
        );
    }

    function select(ebool control, eaddress ifTrue, eaddress ifFalse) internal returns (eaddress) {
        return eaddress.wrap(
            IFHEExecutor(FHE_EXECUTOR).fheIfThenElse(
                ebool.unwrap(control),
                eaddress.unwrap(ifTrue),
                eaddress.unwrap(ifFalse)
            )
        );
    }

    function allowThis(euint64 value) internal {
        IFHEACL(FHE_ACL).allow(euint64.unwrap(value), address(this));
    }

    function allowThis(eaddress value) internal {
        IFHEACL(FHE_ACL).allow(eaddress.unwrap(value), address(this));
    }

    function allowThis(ebool value) internal {
        IFHEACL(FHE_ACL).allow(ebool.unwrap(value), address(this));
    }

    function allow(euint64 value, address account) internal {
        IFHEACL(FHE_ACL).allow(euint64.unwrap(value), account);
    }

    function allow(eaddress value, address account) internal {
        IFHEACL(FHE_ACL).allow(eaddress.unwrap(value), account);
    }

    function allow(ebool value, address account) internal {
        IFHEACL(FHE_ACL).allow(ebool.unwrap(value), account);
    }

    function allowTransient(euint64 value, address account) internal {
        IFHEACL(FHE_ACL).allowTransient(euint64.unwrap(value), account);
    }

    function makePubliclyDecryptable(euint64 value) internal {
        bytes32[] memory handles = new bytes32[](1);
        handles[0] = euint64.unwrap(value);
        IFHEACL(FHE_ACL).allowForDecryption(handles);
    }

    function makePubliclyDecryptable(eaddress value) internal {
        bytes32[] memory handles = new bytes32[](1);
        handles[0] = eaddress.unwrap(value);
        IFHEACL(FHE_ACL).allowForDecryption(handles);
    }

    function makePubliclyDecryptable(ebool value) internal {
        bytes32[] memory handles = new bytes32[](1);
        handles[0] = ebool.unwrap(value);
        IFHEACL(FHE_ACL).allowForDecryption(handles);
    }

    function checkSignatures(
        bytes32[] memory handlesList,
        bytes memory abiEncodedCleartexts,
        bytes memory decryptionProof
    ) internal {
        bool valid = IKMSVerifier(KMS_VERIFIER).verifyDecryptionEIP712KMSSignatures(
            handlesList,
            abiEncodedCleartexts,
            decryptionProof
        );
        require(valid, "FHE: invalid KMS decryption proof");
    }
}

/**
 * @title IConfidentialERC7984
 * @notice ERC-7984 Confidential Fungible Token interface (ERC-165 interfaceId 0x4958f2a4).
 *         Live BSC Testnet cUSDCMock: 0xbD875FBC6048461f703691793049Da082CeF9e78
 *         Underlying USDCMock:        0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC
 */
interface IConfidentialERC7984 {
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function underlying() external view returns (address);
    function rate() external view returns (uint256);
    function confidentialBalanceOf(address account) external view returns (euint64);
    function confidentialTransfer(address to, euint64 amount) external returns (euint64 transferred);
    function confidentialTransferFrom(address from, address to, euint64 amount) external returns (euint64 transferred);
    function isOperator(address holder, address spender) external view returns (bool);
    function setOperator(address operator, uint48 until) external;
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}
