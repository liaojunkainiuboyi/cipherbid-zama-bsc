// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {FHE, euint64, ebool, eaddress, externalEuint64, IConfidentialERC7984} from "./IFHEMinimal.sol";

/**
 * @title CipherBidAuction
 * @notice Zama fhEVM sealed-bid institutional auction settling in BSC Testnet ERC-7984 cUSDCMock.
 * @dev Eliminates MEV front-running and bid sniping by keeping every bid encrypted as `euint64`
 *      on-chain and updating the running leader, highest bid, and second-highest (Vickrey) price
 *      purely through branchless `FHE.gt` + `FHE.select` operations.
 *
 *      CRITICAL PRIVACY INVARIANT:
 *      At auction close, ONLY the winning bidder handle, clearing price handle, and reserve-met
 *      predicate are marked `FHE.makePubliclyDecryptable`. All losing bids remain permanently
 *      encrypted and ACL-restricted to each individual bidder forever.
 */
contract CipherBidAuction {
    /// @notice Live Zama ERC-7984 Confidential USDC deployed on BNB Smart Chain Testnet (Chain 97).
    address public constant BSC_TESTNET_CUSDC = 0xbD875FBC6048461f703691793049Da082CeF9e78;

    /// @notice ERC-7984 interface identifier verified on BSC Testnet cUSDCMock.
    bytes4 public constant ERC7984_INTERFACE_ID = 0x4958f2a4;

    enum PricingMode {
        FIRST_PRICE,
        SECOND_PRICE_VICKREY
    }

    enum AuctionPhase {
        OPEN,
        REVEAL_REQUESTED,
        FINALIZED
    }

    struct Auction {
        address seller;
        IConfidentialERC7984 settlementToken;
        string assetTitle;
        uint64 biddingDeadline;
        PricingMode pricingMode;
        AuctionPhase phase;
        uint32 bidCount;
        // Encrypted auction state (never exposed in plaintext during bidding)
        euint64 encryptedReservePrice;
        euint64 highestBid;
        euint64 secondHighestBid;
        eaddress highestBidder;
        euint64 encryptedBidPoolTotal;
        euint64 clearingPrice;
        ebool reserveMet;
        // Selectively revealed settlement fields (populated strictly after KMS proof verification)
        address revealedWinner;
        uint64 revealedClearingPrice;
        bool revealedReserveMet;
    }

    uint256 public nextAuctionId;
    mapping(uint256 => Auction) private _auctions;
    mapping(uint256 => mapping(address => euint64)) private _encryptedBids;
    mapping(uint256 => mapping(address => bool)) public hasSubmittedBid;
    mapping(uint256 => mapping(address => bool)) public hasClaimedRefund;

    event AuctionCreated(
        uint256 indexed auctionId,
        address indexed seller,
        address indexed settlementToken,
        string assetTitle,
        uint64 biddingDeadline,
        PricingMode pricingMode
    );
    event EncryptedBidSubmitted(uint256 indexed auctionId, address indexed bidder, uint32 bidIndex);
    event RevealRequested(
        uint256 indexed auctionId,
        bytes32 winnerHandle,
        bytes32 clearingPriceHandle,
        bytes32 reserveMetHandle
    );
    event AuctionFinalized(
        uint256 indexed auctionId,
        address indexed winner,
        uint64 clearingPrice,
        bool reserveMet
    );
    event ConfidentialRefundClaimed(uint256 indexed auctionId, address indexed bidder);

    error InvalidDeadline();
    error UnsupportedToken();
    error AuctionNotOpen();
    error BiddingStillActive();
    error DuplicateBid();
    error InvalidPhase();
    error NoBidSubmitted();
    error RefundAlreadyClaimed();

    /**
     * @notice Creates a new confidential sealed-bid auction with an encrypted reserve price.
     * @param settlementToken ERC-7984 confidential token (defaults to BSC Testnet cUSDCMock if zero).
     * @param assetTitle Human-readable title of the institutional lot or RWA tranche.
     * @param durationSeconds Bidding window duration in seconds.
     * @param pricingMode FIRST_PRICE or SECOND_PRICE_VICKREY.
     * @param encryptedReserve External encrypted reserve price handle (`externalEuint64`).
     * @param reserveProof ZKPoK input proof verifying encrypted reserve ownership.
     */
    function createAuction(
        address settlementToken,
        string calldata assetTitle,
        uint64 durationSeconds,
        PricingMode pricingMode,
        externalEuint64 encryptedReserve,
        bytes calldata reserveProof
    ) external returns (uint256 auctionId) {
        if (durationSeconds < 60) revert InvalidDeadline();

        address tokenAddr = settlementToken == address(0) ? BSC_TESTNET_CUSDC : settlementToken;
        IConfidentialERC7984 token = IConfidentialERC7984(tokenAddr);
        if (!token.supportsInterface(ERC7984_INTERFACE_ID)) revert UnsupportedToken();

        auctionId = nextAuctionId++;
        euint64 reserve = FHE.fromExternal(encryptedReserve, reserveProof);
        euint64 zero64 = FHE.asEuint64(0);
        eaddress zeroAddr = FHE.asEaddress(address(0));

        FHE.allowThis(reserve);
        FHE.allow(reserve, msg.sender);
        FHE.allowThis(zero64);
        FHE.allowThis(zeroAddr);

        Auction storage a = _auctions[auctionId];
        a.seller = msg.sender;
        a.settlementToken = token;
        a.assetTitle = assetTitle;
        a.biddingDeadline = uint64(block.timestamp) + durationSeconds;
        a.pricingMode = pricingMode;
        a.phase = AuctionPhase.OPEN;
        a.encryptedReservePrice = reserve;
        a.highestBid = zero64;
        a.secondHighestBid = zero64;
        a.highestBidder = zeroAddr;
        a.encryptedBidPoolTotal = zero64;
        a.clearingPrice = zero64;

        emit AuctionCreated(auctionId, msg.sender, tokenAddr, assetTitle, a.biddingDeadline, pricingMode);
    }

    /**
     * @notice Submits an encrypted sealed bid and updates running first & second prices homomorphically.
     * @dev Zero plaintext branching occurs: even validators and MEV searchers inspecting BSC
     *      mempool calldata and storage slots cannot tell whether this bid beat the current leader.
     */
    function submitEncryptedBid(
        uint256 auctionId,
        externalEuint64 encryptedBidInput,
        bytes calldata inputProof
    ) external {
        Auction storage a = _auctions[auctionId];
        if (a.phase != AuctionPhase.OPEN || block.timestamp >= a.biddingDeadline) {
            revert AuctionNotOpen();
        }
        if (hasSubmittedBid[auctionId][msg.sender]) {
            revert DuplicateBid();
        }

        // 1. Verify ciphertext input proof & grant ACL strictly to contract + bidder
        euint64 bid = FHE.fromExternal(encryptedBidInput, inputProof);
        FHE.allowThis(bid);
        FHE.allow(bid, msg.sender);

        // 2. Escrow confidential ERC-7984 bid deposit without revealing bid value
        FHE.allowTransient(bid, address(a.settlementToken));
        euint64 escrowedBid = a.settlementToken.confidentialTransferFrom(msg.sender, address(this), bid);
        FHE.allowThis(escrowedBid);
        FHE.allow(escrowedBid, msg.sender);

        _encryptedBids[auctionId][msg.sender] = escrowedBid;
        hasSubmittedBid[auctionId][msg.sender] = true;
        a.bidCount += 1;

        // 3. Homomorphic running-max and second-highest (Vickrey) update (100% branchless)
        euint64 prevHighest = a.highestBid;
        euint64 prevSecond = a.secondHighestBid;
        eaddress prevLeader = a.highestBidder;

        ebool isNewHighest = FHE.gt(escrowedBid, prevHighest);
        ebool isNewSecond = FHE.and(FHE.not(isNewHighest), FHE.gt(escrowedBid, prevSecond));

        euint64 nextHighest = FHE.select(isNewHighest, escrowedBid, prevHighest);
        euint64 nextSecond = FHE.select(
            isNewHighest,
            prevHighest,
            FHE.select(isNewSecond, escrowedBid, prevSecond)
        );
        eaddress nextLeader = FHE.select(isNewHighest, FHE.asEaddress(msg.sender), prevLeader);

        // 4. Homomorphic aggregate pool update: Enc(pool) = Enc(pool) + Enc(bid)
        euint64 nextPoolTotal = FHE.add(a.encryptedBidPoolTotal, escrowedBid);

        // 5. Refresh contract ACL permissions on newly produced ciphertext handles
        FHE.allowThis(nextHighest);
        FHE.allowThis(nextSecond);
        FHE.allowThis(nextLeader);
        FHE.allowThis(nextPoolTotal);

        a.highestBid = nextHighest;
        a.secondHighestBid = nextSecond;
        a.highestBidder = nextLeader;
        a.encryptedBidPoolTotal = nextPoolTotal;

        emit EncryptedBidSubmitted(auctionId, msg.sender, a.bidCount);
    }

    /**
     * @notice Closes bidding after deadline, computes encrypted clearing price homomorphically,
     *         and selectively enables KMS public decryption ONLY for winner + clearing price.
     * @dev Losing bids in `_encryptedBids[auctionId][bidder]` are NEVER marked decryptable.
     */
    function closeAndRequestReveal(uint256 auctionId) external {
        Auction storage a = _auctions[auctionId];
        if (a.phase != AuctionPhase.OPEN) revert InvalidPhase();
        if (block.timestamp < a.biddingDeadline) revert BiddingStillActive();

        ebool reserveMet = FHE.ge(a.highestBid, a.encryptedReservePrice);
        euint64 rawClearing;

        if (a.pricingMode == PricingMode.SECOND_PRICE_VICKREY) {
            // Vickrey clearing price = max(secondHighestBid, reservePrice) when reserve is met
            ebool secondExceedsReserve = FHE.gt(a.secondHighestBid, a.encryptedReservePrice);
            rawClearing = FHE.select(secondExceedsReserve, a.secondHighestBid, a.encryptedReservePrice);
        } else {
            rawClearing = a.highestBid;
        }

        euint64 finalClearing = FHE.select(reserveMet, rawClearing, FHE.asEuint64(0));
        eaddress finalWinner = FHE.select(reserveMet, a.highestBidder, FHE.asEaddress(address(0)));

        FHE.allowThis(finalClearing);
        FHE.allowThis(finalWinner);
        FHE.allowThis(reserveMet);

        a.clearingPrice = finalClearing;
        a.highestBidder = finalWinner;
        a.reserveMet = reserveMet;
        a.phase = AuctionPhase.REVEAL_REQUESTED;

        // Selective public decryption: ONLY settlement outcome handles are opened; losing bids stay sealed!
        FHE.makePubliclyDecryptable(finalWinner);
        FHE.makePubliclyDecryptable(finalClearing);
        FHE.makePubliclyDecryptable(reserveMet);

        emit RevealRequested(
            auctionId,
            eaddress.unwrap(finalWinner),
            euint64.unwrap(finalClearing),
            ebool.unwrap(reserveMet)
        );
    }

    /**
     * @notice Finalizes settlement after verifying Zama KMS EIP-712 decryption signatures.
     */
    function finalizeSettlement(
        uint256 auctionId,
        address revealedWinner,
        uint64 revealedClearingPrice,
        bool revealedReserveMet,
        bytes calldata decryptionProof
    ) external {
        Auction storage a = _auctions[auctionId];
        if (a.phase != AuctionPhase.REVEAL_REQUESTED) revert InvalidPhase();

        bytes32[] memory handles = new bytes32[](3);
        handles[0] = eaddress.unwrap(a.highestBidder);
        handles[1] = euint64.unwrap(a.clearingPrice);
        handles[2] = ebool.unwrap(a.reserveMet);

        bytes memory cleartexts = abi.encode(revealedWinner, revealedClearingPrice, revealedReserveMet);
        FHE.checkSignatures(handles, cleartexts, decryptionProof);

        a.revealedWinner = revealedWinner;
        a.revealedClearingPrice = revealedClearingPrice;
        a.revealedReserveMet = revealedReserveMet;
        a.phase = AuctionPhase.FINALIZED;

        // Transfer confidential clearing proceeds to seller if reserve was met
        if (revealedReserveMet && revealedWinner != address(0)) {
            FHE.allowTransient(a.clearingPrice, address(a.settlementToken));
            a.settlementToken.confidentialTransfer(a.seller, a.clearingPrice);
        }

        emit AuctionFinalized(auctionId, revealedWinner, revealedClearingPrice, revealedReserveMet);
    }

    /**
     * @notice Allows losing bidders (and Vickrey winners claiming surplus bid - clearingPrice)
     *         to withdraw their exact confidential ERC-7984 balance without revealing their bid.
     */
    function claimConfidentialRefund(uint256 auctionId) external {
        Auction storage a = _auctions[auctionId];
        if (a.phase != AuctionPhase.FINALIZED) revert InvalidPhase();
        if (!hasSubmittedBid[auctionId][msg.sender]) revert NoBidSubmitted();
        if (hasClaimedRefund[auctionId][msg.sender]) revert RefundAlreadyClaimed();

        hasClaimedRefund[auctionId][msg.sender] = true;
        euint64 myBid = _encryptedBids[auctionId][msg.sender];

        euint64 refundAmount;
        if (a.revealedReserveMet && msg.sender == a.revealedWinner) {
            // Winner receives encrypted surplus (0 for first-price; bid - clearingPrice for Vickrey)
            refundAmount = FHE.sub(myBid, a.clearingPrice);
        } else {
            // Non-winner receives 100% of their encrypted deposit; bid size never becomes public!
            refundAmount = myBid;
        }

        FHE.allowThis(refundAmount);
        FHE.allow(refundAmount, msg.sender);
        FHE.allowTransient(refundAmount, address(a.settlementToken));
        a.settlementToken.confidentialTransfer(msg.sender, refundAmount);

        emit ConfidentialRefundClaimed(auctionId, msg.sender);
    }

    /**
     * @notice Returns the caller's own encrypted bid handle (readable only via bidder's ACL key).
     */
    function getMyEncryptedBidHandle(uint256 auctionId) external view returns (euint64) {
        return _encryptedBids[auctionId][msg.sender];
    }

    /**
     * @notice Returns public metadata and settled clearing outcome (never exposes losing bids).
     */
    function getAuctionSummary(uint256 auctionId)
        external
        view
        returns (
            address seller,
            address settlementToken,
            string memory assetTitle,
            uint64 biddingDeadline,
            PricingMode pricingMode,
            AuctionPhase phase,
            uint32 bidCount,
            address revealedWinner,
            uint64 revealedClearingPrice,
            bool revealedReserveMet
        )
    {
        Auction storage a = _auctions[auctionId];
        return (
            a.seller,
            address(a.settlementToken),
            a.assetTitle,
            a.biddingDeadline,
            a.pricingMode,
            a.phase,
            a.bidCount,
            a.revealedWinner,
            a.revealedClearingPrice,
            a.revealedReserveMet
        );
    }
}
