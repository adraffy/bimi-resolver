// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {BIMIResolver, IENSRegistry} from "../src/BIMIResolver.sol";

/// GATEWAY_URL=https://.../{sender}/{data}.json forge script script/Deploy.s.sol --rpc-url $RPC --broadcast
contract Deploy is Script {
    function run() external returns (BIMIResolver r) {
        address ens = vm.envOr("ENS_REGISTRY", 0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e);
        string[] memory gateways = new string[](1);
        gateways[0] = vm.envString("GATEWAY_URL");
        bytes[] memory roots = new bytes[](3);
        roots[0] = vm.readFileBinary("roots/digicert.der");
        roots[1] = vm.readFileBinary("roots/globalsign-r42.der");
        roots[2] = vm.readFileBinary("roots/sslcom-2024.der");
        vm.startBroadcast();
        r = new BIMIResolver(IENSRegistry(ens), gateways, roots);
        vm.stopBroadcast();
    }
}
