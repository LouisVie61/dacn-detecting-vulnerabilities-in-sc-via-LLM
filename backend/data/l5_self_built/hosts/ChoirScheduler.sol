// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

contract ChoirScheduler {
    enum Part {
        Soprano,
        Alto,
        Tenor,
        Bass
    }

    struct Rehearsal {
        uint64 at;
        bytes32 venue;
        uint16 attending;
        bool cancelled;
    }

    address public director;
    mapping(address => bool) public members;
    mapping(address => Part) public partOf;
    Rehearsal[] public rehearsals;
    mapping(uint256 => mapping(address => bool)) public confirmed;

    event MemberJoined(address indexed member, Part part);
    event RehearsalPlanned(uint256 indexed id, uint64 at, bytes32 venue);
    event Confirmed(uint256 indexed id, address indexed member);

    constructor() {
        director = msg.sender;
    }

    function admit(address member, Part part) external {
        require(msg.sender == director, "director only");
        members[member] = true;
        partOf[member] = part;
        emit MemberJoined(member, part);
    }

    function plan(uint64 at, bytes32 venue) external returns (uint256 id) {
        require(msg.sender == director, "director only");
        require(at > block.timestamp, "date passed");
        rehearsals.push(Rehearsal(at, venue, 0, false));
        id = rehearsals.length - 1;
        emit RehearsalPlanned(id, at, venue);
    }

    function confirm(uint256 id) external {
        require(members[msg.sender], "members only");
        Rehearsal storage r = rehearsals[id];
        require(!r.cancelled && r.at > block.timestamp, "not upcoming");
        require(!confirmed[id][msg.sender], "already confirmed");
        confirmed[id][msg.sender] = true;
        r.attending += 1;
        emit Confirmed(id, msg.sender);
    }

    function cancel(uint256 id) external {
        require(msg.sender == director, "director only");
        rehearsals[id].cancelled = true;
    }

    function upcoming() external view returns (uint256 count) {
        for (uint256 i = 0; i < rehearsals.length; i++) {
            if (!rehearsals[i].cancelled && rehearsals[i].at > block.timestamp) {
                count++;
            }
        }
    }

}
