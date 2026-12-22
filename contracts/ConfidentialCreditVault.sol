// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {FHE, euint64, ebool, externalEuint64, IConfidentialERC7984} from "./IFHEMinimal.sol";

/**
 * @title ConfidentialCreditVault
 * @notice Zama fhEVM confidential collateral & credit health-factor verifier on BNB Smart Chain.
 * @dev Evaluates solvency homomorphically (`collateral * ltvBps >= debt * 10_000`) via `FHE.mul`
 *      and `FHE.ge` without ever exposing borrower position size, collateral balance, or exact
 *      liquidation price to MEV liquidation hunters.
 */
contract ConfidentialCreditVault {
    /// @notice Live Zama ERC-7984 Confidential USDC on BSC Testnet (Chain 97).
    address public constant BSC_TESTNET_CUSDC = 0xbD875FBC6048461f703691793049Da082CeF9e78;
    bytes4 public constant ERC7984_INTERFACE_ID = 0x4958f2a4;

    uint64 public constant BPS_DENOMINATOR = 10_000;

    IConfidentialERC7984 public immutable collateralToken;
    address public immutable riskAdmin;
    uint64 public immutable maxBorrowLtvBps;     // e.g. 7500 (75.00%)
    uint64 public immutable liquidationLtvBps;   // e.g. 8200 (82.00%)

    struct EncryptedPosition {
        euint64 collateral;
        euint64 debt;
        ebool lastHealthCheck;
        bool initialized;
    }

    mapping(address => EncryptedPosition) private _positions;

    event CollateralDeposited(address indexed borrower);
    event ConfidentialBorrowEvaluated(address indexed borrower, bytes32 healthHandle);
    event ConfidentialRepaid(address indexed borrower);
    event HealthPredicateEvaluated(address indexed borrower, bytes32 encryptedIsHealthyHandle, bool publiclyDecryptable);

    error InvalidLtvConfig();
    error UnsupportedToken();
    error PositionNotInitialized();
    error UnauthorizedRiskAudit();

    constructor(address tokenAddr, uint64 _maxBorrowLtvBps, uint64 _liquidationLtvBps) {
        if (_maxBorrowLtvBps == 0 || _maxBorrowLtvBps >= _liquidationLtvBps || _liquidationLtvBps >= BPS_DENOMINATOR) {
            revert InvalidLtvConfig();
        }
        address resolved = tokenAddr == address(0) ? BSC_TESTNET_CUSDC : tokenAddr;
        IConfidentialERC7984 token = IConfidentialERC7984(resolved);
        if (!token.supportsInterface(ERC7984_INTERFACE_ID)) revert UnsupportedToken();

        collateralToken = token;
        riskAdmin = msg.sender;
        maxBorrowLtvBps = _maxBorrowLtvBps;
        liquidationLtvBps = _liquidationLtvBps;
    }

    /**
     * @notice Deposits encrypted ERC-7984 cUSDCMock collateral into the caller's confidential vault.
     */
    function depositConfidentialCollateral(
        externalEuint64 encryptedAmount,
        bytes calldata inputProof
    ) external {
        euint64 amount = FHE.fromExternal(encryptedAmount, inputProof);
        FHE.allowThis(amount);
        FHE.allowTransient(amount, address(collateralToken));

        euint64 received = collateralToken.confidentialTransferFrom(msg.sender, address(this), amount);
        FHE.allowThis(received);

        EncryptedPosition storage pos = _positions[msg.sender];
        if (!pos.initialized) {
            euint64 zeroDebt = FHE.asEuint64(0);
            pos.collateral = received;
            pos.debt = zeroDebt;
            pos.initialized = true;
            FHE.allowThis(zeroDebt);
            FHE.allow(zeroDebt, msg.sender);
        } else {
            pos.collateral = FHE.add(pos.collateral, received);
        }

        FHE.allowThis(pos.collateral);
        FHE.allow(pos.collateral, msg.sender);

        emit CollateralDeposited(msg.sender);
    }

    /**
     * @notice Requests an encrypted credit draw. Uses branchless `FHE.ge` + `FHE.select` so an
     *         excessive borrow request silently evaluates to 0 transferred rather than reverting
     *         with a plaintext side-channel that would reveal the borrower's collateral ceiling!
     */
    function borrowConfidential(
        externalEuint64 encryptedBorrowAmount,
        bytes calldata inputProof
    ) external {
        EncryptedPosition storage pos = _positions[msg.sender];
        if (!pos.initialized) revert PositionNotInitialized();

        euint64 requested = FHE.fromExternal(encryptedBorrowAmount, inputProof);
        FHE.allowThis(requested);

        euint64 candidateDebt = FHE.add(pos.debt, requested);

        // Homomorphic LTV check: collateral * maxBorrowLtvBps >= candidateDebt * 10_000
        euint64 scaledCollateral = FHE.mul(pos.collateral, FHE.asEuint64(maxBorrowLtvBps));
        euint64 scaledCandidateDebt = FHE.mul(candidateDebt, FHE.asEuint64(BPS_DENOMINATOR));
        ebool withinCreditLimit = FHE.ge(scaledCollateral, scaledCandidateDebt);

        // Oblivious credit disbursement: zero leaked if over limit
        euint64 approvedDraw = FHE.select(withinCreditLimit, requested, FHE.asEuint64(0));
        euint64 updatedDebt = FHE.select(withinCreditLimit, candidateDebt, pos.debt);

        pos.debt = updatedDebt;
        pos.lastHealthCheck = withinCreditLimit;

        FHE.allowThis(updatedDebt);
        FHE.allow(updatedDebt, msg.sender);
        FHE.allowThis(withinCreditLimit);
        FHE.allow(withinCreditLimit, msg.sender);
        FHE.allowThis(approvedDraw);
        FHE.allow(approvedDraw, msg.sender);

        FHE.allowTransient(approvedDraw, address(collateralToken));
        collateralToken.confidentialTransfer(msg.sender, approvedDraw);

        emit ConfidentialBorrowEvaluated(msg.sender, ebool.unwrap(withinCreditLimit));
    }

    /**
     * @notice Homomorphically repays encrypted debt, clamping overpayment via `FHE.select`.
     */
    function repayConfidential(
        externalEuint64 encryptedRepayAmount,
        bytes calldata inputProof
    ) external {
        EncryptedPosition storage pos = _positions[msg.sender];
        if (!pos.initialized) revert PositionNotInitialized();

        euint64 repay = FHE.fromExternal(encryptedRepayAmount, inputProof);
        FHE.allowThis(repay);

        ebool exceedsDebt = FHE.gt(repay, pos.debt);
        euint64 actualRepay = FHE.select(exceedsDebt, pos.debt, repay);
        euint64 remainingDebt = FHE.sub(pos.debt, actualRepay);

        FHE.allowThis(actualRepay);
        FHE.allowTransient(actualRepay, address(collateralToken));
        collateralToken.confidentialTransferFrom(msg.sender, address(this), actualRepay);

        pos.debt = remainingDebt;
        FHE.allowThis(remainingDebt);
        FHE.allow(remainingDebt, msg.sender);

        emit ConfidentialRepaid(msg.sender);
    }

    /**
     * @notice Homomorphically evaluates whether a vault remains solvent against `liquidationLtvBps`.
     * @dev Only a 1-bit `ebool` health status is computed; collateral & debt stay permanently encrypted.
     *      When `exposeHealthBit` is true (authorized risk check), ONLY the 1-bit boolean is opened.
     */
    function verifyHealthStatus(address borrower, bool exposeHealthBit) external returns (ebool isHealthy) {
        EncryptedPosition storage pos = _positions[borrower];
        if (!pos.initialized) revert PositionNotInitialized();
        if (exposeHealthBit && msg.sender != borrower && msg.sender != riskAdmin) {
            revert UnauthorizedRiskAudit();
        }

        // collateral * liquidationLtvBps >= debt * 10_000
        euint64 maxToleratedScaled = FHE.mul(pos.collateral, FHE.asEuint64(liquidationLtvBps));
        euint64 currentDebtScaled = FHE.mul(pos.debt, FHE.asEuint64(BPS_DENOMINATOR));
        isHealthy = FHE.ge(maxToleratedScaled, currentDebtScaled);

        pos.lastHealthCheck = isHealthy;
        FHE.allowThis(isHealthy);
        FHE.allow(isHealthy, borrower);

        if (exposeHealthBit) {
            FHE.makePubliclyDecryptable(isHealthy);
        }

        emit HealthPredicateEvaluated(borrower, ebool.unwrap(isHealthy), exposeHealthBit);
    }

    /**
     * @notice Returns encrypted position handles for ACL-authorized off-chain decryption by the borrower.
     */
    function getMyEncryptedPosition()
        external
        view
        returns (euint64 collateralHandle, euint64 debtHandle, ebool lastHealthHandle)
    {
        EncryptedPosition storage pos = _positions[msg.sender];
        return (pos.collateral, pos.debt, pos.lastHealthCheck);
    }
}
