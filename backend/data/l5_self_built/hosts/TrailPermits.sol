// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

contract TrailPermits {
    struct Trail {
        uint16 dailyCap;
        uint16 issuedToday;
        uint32 dayIndex;
        bool open;
    }

    address public ranger;
    uint256 public permitFee;
    mapping(bytes32 => Trail) public trails;
    mapping(bytes32 => mapping(address => uint32)) public permitDay;

    event TrailConfigured(bytes32 indexed trail, uint16 dailyCap, bool open);
    event PermitIssued(bytes32 indexed trail, address indexed hiker, uint32 day);

    constructor(uint256 fee) {
        ranger = msg.sender;
        permitFee = fee;
    }

    function configure(bytes32 trail, uint16 dailyCap, bool open) external {
        require(msg.sender == ranger, "ranger only");
        Trail storage t = trails[trail];
        t.dailyCap = dailyCap;
        t.open = open;
        emit TrailConfigured(trail, dailyCap, open);
    }

    function requestPermit(bytes32 trail) external payable {
        require(msg.value == permitFee, "wrong fee");
        Trail storage t = trails[trail];
        require(t.open, "trail closed");
        uint32 today = uint32(block.timestamp / 1 days);
        if (t.dayIndex != today) {
            t.dayIndex = today;
            t.issuedToday = 0;
        }
        require(t.issuedToday < t.dailyCap, "sold out today");
        require(permitDay[trail][msg.sender] != today, "already holding a permit");
        t.issuedToday += 1;
        permitDay[trail][msg.sender] = today;
        emit PermitIssued(trail, msg.sender, today);
    }

    function hasPermitToday(bytes32 trail, address hiker) external view returns (bool) {
        return permitDay[trail][hiker] == uint32(block.timestamp / 1 days);
    }

    function setFee(uint256 fee) external {
        require(msg.sender == ranger, "ranger only");
        permitFee = fee;
    }

    function handOver(address nextRanger) external {
        require(msg.sender == ranger, "ranger only");
        require(nextRanger != address(0), "no ranger");
        ranger = nextRanger;
    }

}
