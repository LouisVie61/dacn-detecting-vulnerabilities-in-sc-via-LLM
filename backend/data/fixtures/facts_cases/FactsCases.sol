// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

// Control cases for the Facts adapter (C2b). Written by hand, not a real deployment: each function
// isolates one structural situation whose correct answer is known.
contract FactsCases {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public total;
    bool public flag;

    // Case 1: the write comes AFTER the call (call-then-write), and the reverse order below.
    function callThenWrite() external {
        (bool ok, ) = msg.sender.call{value: 1}("");
        require(ok);
        total = 1;
    }

    function writeThenCall() external {
        total = 1;
        (bool ok, ) = msg.sender.call{value: 1}("");
        require(ok);
    }

    // Case 2: call and write sit in exclusive branches, so no path leads from one to the other.
    function exclusiveBranches(bool pick) external {
        if (pick) {
            (bool ok, ) = msg.sender.call{value: 1}("");
            require(ok);
        } else {
            total = 2;
        }
    }

    // Case 3: the caller check is in one branch only, so it does not dominate the later write.
    function checkInOneBranch(bool pick) external {
        if (pick) {
            require(msg.sender == owner, "not owner");
        }
        total = 3;
    }

    // Control for case 3: the check runs on every path before the write.
    function checkOnEveryPath() external {
        require(msg.sender == owner, "not owner");
        total = 4;
    }

    // Case 5: the call and the write live in internal helpers.
    function viaHelpers() external {
        _send();
        _record();
    }

    function _send() internal {
        (bool ok, ) = msg.sender.call{value: 1}("");
        require(ok);
    }

    function _record() internal {
        total = 5;
    }

    // One situation per remaining kind.
    function loopCall(address[] calldata who) external {
        for (uint256 i = 0; i < who.length; i++) {
            (bool ok, ) = who[i].call{value: 1}("");
            require(ok);
        }
    }

    function origin() external view returns (bool) {
        return tx.origin == owner;
    }

    function stamp() external view returns (uint256) {
        return block.timestamp / 7;
    }

    function delegate(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok);
    }

    function raw() external view returns (uint256 size) {
        assembly {
            size := extcodesize(sload(0))
        }
    }

    // A function with no body in the contract: an abstract one is not "unreadable".
    receive() external payable {}
}
