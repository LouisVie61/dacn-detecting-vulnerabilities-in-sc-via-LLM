// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract ShiftRoster {
    struct Shift {
        address worker;
        uint64 startsAt;
        uint64 endsAt;
        uint128 hourlyRate;
        bool closed;
    }

    address public immutable manager;
    uint256 public shiftCount;
    mapping(uint256 => Shift) public shifts;
    mapping(address => uint256) public earned;

    event ShiftOpened(uint256 indexed id, address indexed worker, uint64 startsAt, uint64 endsAt);
    event ShiftClosed(uint256 indexed id, uint256 pay);

    modifier onlyManager() {
        require(msg.sender == manager, "manager only");
        _;
    }

    constructor() {
        manager = msg.sender;
    }

    function openShift(address worker, uint64 startsAt, uint64 endsAt, uint128 hourlyRate)
        external
        onlyManager
        returns (uint256 id)
    {
        require(worker != address(0), "no worker");
        require(endsAt > startsAt, "bad window");
        id = ++shiftCount;
        shifts[id] = Shift(worker, startsAt, endsAt, hourlyRate, false);
        emit ShiftOpened(id, worker, startsAt, endsAt);
    }

    function closeShift(uint256 id) external onlyManager {
        Shift storage shift = shifts[id];
        require(shift.worker != address(0), "unknown shift");
        require(!shift.closed, "already closed");
        shift.closed = true;
        uint256 hoursWorked = (uint256(shift.endsAt) - uint256(shift.startsAt)) / 1 hours;
        uint256 pay = hoursWorked * shift.hourlyRate;
        earned[shift.worker] += pay;
        emit ShiftClosed(id, pay);
    }

    function hoursOf(uint256 id) external view returns (uint256) {
        Shift storage shift = shifts[id];
        return (uint256(shift.endsAt) - uint256(shift.startsAt)) / 1 hours;
    }

    function isOpen(uint256 id) external view returns (bool) {
        Shift storage shift = shifts[id];
        return shift.worker != address(0) && !shift.closed;
    }

}
