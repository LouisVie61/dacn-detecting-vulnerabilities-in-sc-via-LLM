// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SeedLibrary {
    enum Status {
        Available,
        Lent,
        Retired
    }

    struct Packet {
        string variety;
        uint32 grams;
        Status status;
        address holder;
        uint64 dueBy;
    }

    address public curator;
    uint64 public loanPeriod = 30 days;
    Packet[] private packets;
    mapping(address => uint256) public activeLoans;

    event PacketAdded(uint256 indexed id, string variety, uint32 grams);
    event PacketLent(uint256 indexed id, address indexed holder, uint64 dueBy);
    event PacketReturned(uint256 indexed id, address indexed holder, bool late);

    constructor() {
        curator = msg.sender;
    }

    function addPacket(string calldata variety, uint32 grams) external returns (uint256 id) {
        require(msg.sender == curator, "curator only");
        require(grams > 0, "empty packet");
        packets.push(Packet(variety, grams, Status.Available, address(0), 0));
        id = packets.length - 1;
        emit PacketAdded(id, variety, grams);
    }

    function borrow(uint256 id) external {
        Packet storage packet = packets[id];
        require(packet.status == Status.Available, "not available");
        require(activeLoans[msg.sender] < 3, "too many loans");
        packet.status = Status.Lent;
        packet.holder = msg.sender;
        packet.dueBy = uint64(block.timestamp) + loanPeriod;
        activeLoans[msg.sender] += 1;
        emit PacketLent(id, msg.sender, packet.dueBy);
    }

    function giveBack(uint256 id) external {
        Packet storage packet = packets[id];
        require(packet.status == Status.Lent && packet.holder == msg.sender, "not your loan");
        bool late = block.timestamp > packet.dueBy;
        packet.status = Status.Available;
        packet.holder = address(0);
        packet.dueBy = 0;
        activeLoans[msg.sender] -= 1;
        emit PacketReturned(id, msg.sender, late);
    }

    function retire(uint256 id) external {
        require(msg.sender == curator, "curator only");
        require(packets[id].status == Status.Available, "packet is out");
        packets[id].status = Status.Retired;
    }

    function setLoanPeriod(uint64 period) external {
        require(msg.sender == curator, "curator only");
        require(period >= 1 days && period <= 120 days, "period out of range");
        loanPeriod = period;
    }

    function packetCount() external view returns (uint256) {
        return packets.length;
    }

}
