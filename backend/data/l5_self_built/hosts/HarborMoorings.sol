// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

contract HarborMoorings {
    struct Berth {
        uint16 lengthMeters;
        address boat;
        uint64 paidUntil;
    }

    address public harbormaster;
    uint256 public nightlyRate;
    uint256 public berthCount;
    mapping(uint256 => Berth) public berths;
    mapping(address => uint256) public berthOf;

    event BerthAdded(uint256 indexed id, uint16 lengthMeters);
    event Moored(uint256 indexed id, address indexed boat, uint64 paidUntil);
    event Departed(uint256 indexed id, address indexed boat);

    constructor(uint256 rate) {
        harbormaster = msg.sender;
        nightlyRate = rate;
    }

    function addBerth(uint16 lengthMeters) external returns (uint256 id) {
        require(msg.sender == harbormaster, "harbormaster only");
        id = ++berthCount;
        berths[id].lengthMeters = lengthMeters;
        emit BerthAdded(id, lengthMeters);
    }

    function moor(uint256 id, uint16 boatLength, uint16 nights) external payable {
        Berth storage berth = berths[id];
        require(berth.lengthMeters >= boatLength, "berth too short");
        require(berth.boat == address(0) || berth.paidUntil < block.timestamp, "berth taken");
        require(berthOf[msg.sender] == 0, "already moored");
        require(nights > 0 && msg.value == nightlyRate * nights, "wrong payment");
        berth.boat = msg.sender;
        berth.paidUntil = uint64(block.timestamp) + uint64(nights) * 1 days;
        berthOf[msg.sender] = id;
        emit Moored(id, msg.sender, berth.paidUntil);
    }

    function depart() external {
        uint256 id = berthOf[msg.sender];
        require(id != 0, "not moored");
        delete berthOf[msg.sender];
        berths[id].boat = address(0);
        berths[id].paidUntil = 0;
        emit Departed(id, msg.sender);
    }

    function setRate(uint256 rate) external {
        require(msg.sender == harbormaster, "harbormaster only");
        nightlyRate = rate;
    }

    function freeBerths() external view returns (uint256 free) {
        for (uint256 id = 1; id <= berthCount; id++) {
            if (berths[id].boat == address(0) || berths[id].paidUntil < block.timestamp) {
                free++;
            }
        }
    }

}
