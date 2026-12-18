// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

// Sample contract for tests: intentional vulnerabilities (reentrancy in withdrawAll,
// missing access check in setOwner, tx.origin authentication). Not a real deployment.
contract SimpleVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdrawAll() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] = 0;
    }

    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    function emergencyWithdraw() external {
        require(tx.origin == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }
}
