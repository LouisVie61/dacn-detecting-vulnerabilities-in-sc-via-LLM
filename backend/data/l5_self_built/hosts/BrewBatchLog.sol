// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract BrewBatchLog {
    struct Batch {
        bytes32 recipe;
        uint32 litres;
        uint16 gravity;
        uint64 brewedAt;
        uint64 bottledAt;
    }

    address public brewer;
    mapping(address => bool) public tasters;
    Batch[] public batches;
    mapping(uint256 => mapping(address => uint8)) public scores;
    mapping(uint256 => uint256) public scoreTotal;
    mapping(uint256 => uint256) public scoreCount;

    event BatchStarted(uint256 indexed id, bytes32 recipe, uint32 litres);
    event BatchBottled(uint256 indexed id, uint64 at);
    event Scored(uint256 indexed id, address indexed taster, uint8 score);

    constructor() {
        brewer = msg.sender;
    }

    function addTaster(address taster) external {
        require(msg.sender == brewer, "brewer only");
        tasters[taster] = true;
    }

    function startBatch(bytes32 recipe, uint32 litres, uint16 gravity) external returns (uint256 id) {
        require(msg.sender == brewer, "brewer only");
        require(litres > 0, "no volume");
        batches.push(Batch(recipe, litres, gravity, uint64(block.timestamp), 0));
        id = batches.length - 1;
        emit BatchStarted(id, recipe, litres);
    }

    function bottle(uint256 id) external {
        require(msg.sender == brewer, "brewer only");
        Batch storage batch = batches[id];
        require(batch.bottledAt == 0, "already bottled");
        require(block.timestamp >= batch.brewedAt + 14 days, "still fermenting");
        batch.bottledAt = uint64(block.timestamp);
        emit BatchBottled(id, batch.bottledAt);
    }

    function score(uint256 id, uint8 value) external {
        require(tasters[msg.sender], "taster only");
        require(value >= 1 && value <= 10, "score 1-10");
        require(batches[id].bottledAt != 0, "not bottled");
        require(scores[id][msg.sender] == 0, "already scored");
        scores[id][msg.sender] = value;
        scoreTotal[id] += value;
        scoreCount[id] += 1;
        emit Scored(id, msg.sender, value);
    }

    function averageScore(uint256 id) external view returns (uint256) {
        uint256 count = scoreCount[id];
        return count == 0 ? 0 : scoreTotal[id] / count;
    }

}
