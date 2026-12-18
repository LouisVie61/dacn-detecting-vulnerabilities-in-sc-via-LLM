// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

// Sample contract for tests: randomness guessable from block data, the payout loop
// can be blocked. Not a real deployment.
contract Lottery {
    address[] public players;
    address public manager;

    constructor() {
        manager = msg.sender;
    }

    function enter() external payable {
        require(msg.value == 0.1 ether, "wrong price");
        players.push(msg.sender);
    }

    function pickWinner() external {
        require(msg.sender == manager, "only manager");
        uint256 index = uint256(
            keccak256(abi.encodePacked(block.timestamp, block.difficulty, players.length))
        ) % players.length;
        payable(players[index]).transfer(address(this).balance);
        delete players;
    }

    function refundAll() external {
        require(msg.sender == manager, "only manager");
        for (uint256 i = 0; i < players.length; i++) {
            payable(players[i]).transfer(0.1 ether);
        }
        delete players;
    }
}
