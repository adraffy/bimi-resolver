// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {BIMIResolver, IENSRegistry, IBIMIGateway, ITextResolver, OffchainLookup} from "../src/BIMIResolver.sol";
import {SHA384} from "../src/SHA384.sol";

contract MockENS is IENSRegistry {
    mapping(bytes32 => address) public resolver;

    function setResolver(bytes32 node, address r) external {
        resolver[node] = r;
    }
}

contract BIMIResolverTest is Test {
    uint256 constant NOW = 1797552000; // 2026-12-18T00:00:00Z
    string constant F = "test/fixtures/";

    MockENS ens;
    BIMIResolver r;

    function setUp() public {
        vm.warp(NOW);
        ens = new MockENS();
        bytes[] memory roots = new bytes[](3);
        roots[0] = vm.readFileBinary(string.concat("roots/digicert.der"));
        roots[1] = vm.readFileBinary(string.concat("roots/globalsign-r42.der"));
        roots[2] = vm.readFileBinary(string.concat("roots/sslcom-2024.der"));
        string[] memory gw = new string[](1);
        gw[0] = "https://bimi.example/{sender}/{data}.json";
        r = new BIMIResolver(ens, gw, roots);
        ens.setResolver(_namehash("raffy.eth"), address(r));
    }

    // ------------------------------------------------------------ helpers

    function _chain(string memory domain) internal view returns (bytes[] memory chain) {
        string memory dir = string.concat(F, domain, "/");
        uint256 n = 2;
        while (vm.exists(string.concat(dir, "int", vm.toString(n), ".der"))) n++;
        chain = new bytes[](n);
        chain[0] = vm.readFileBinary(string.concat(dir, "leaf.der"));
        for (uint256 i = 1; i < n; i++) {
            chain[i] = vm.readFileBinary(string.concat(dir, "int", vm.toString(i), ".der"));
        }
    }

    function _svg(string memory domain) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat(F, domain, "/logo.svg"));
    }

    function _dns(string memory name) internal pure returns (bytes memory out) {
        bytes memory s = bytes(name);
        uint256 start;
        for (uint256 i; i <= s.length; i++) {
            if (i == s.length || s[i] == ".") {
                out = bytes.concat(out, bytes1(uint8(i - start)), _slice(s, start, i));
                start = i + 1;
            }
        }
        out = bytes.concat(out, bytes1(0));
    }

    function _slice(bytes memory b, uint256 s, uint256 e) internal pure returns (bytes memory r_) {
        r_ = new bytes(e - s);
        for (uint256 i; i < r_.length; i++) {
            r_[i] = b[s + i];
        }
    }

    function _namehash(string memory name) internal pure returns (bytes32) {
        return _nh(_dns(name), 0);
    }

    function _nh(bytes memory d, uint256 off) internal pure returns (bytes32) {
        uint256 len = uint8(d[off]);
        if (len == 0) return 0;
        return keccak256(abi.encode(_nh(d, off + 1 + len), keccak256(_slice(d, off + 1, off + 1 + len))));
    }

    // ------------------------------------------------------------ SHA-384

    function test_sha384_vectors() public pure {
        assertEq(
            SHA384.hash("", 0, 0),
            hex"38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assertEq(
            SHA384.hash("abc", 0, 3),
            hex"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        bytes memory two =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assertEq(
            SHA384.hash(two, 0, two.length),
            hex"09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );
    }

    // ------------------------------------------------------------ verification

    function test_verify_allValidVMCs() public view {
        string[36] memory domains = [
            "1password.com", "adobe.com", "amazon.com", "americanexpress.com", "apple.com", "atlassian.com",
            "bankofamerica.com", "bbc.co.uk", "bestbuy.com", "binance.com", "bnpparibas.com", "chase.com",
            "cloudflare.com", "cnn.com", "dhl.com", "docusign.com", "dropbox.com", "ebay.com", "ikea.com",
            "klarna.com", "kraken.com", "linkedin.com", "mastercard.com", "metamask.io", "notion.so", "paypal.com",
            "revolut.com", "robinhood.com", "shopify.com", "ups.com", "vanguard.com", "venmo.com", "visa.com",
            "wellsfargo.com", "wise.com", "x.com"
        ];
        for (uint256 i; i < domains.length; i++) {
            uint256 g = gasleft();
            BIMIResolver.Mark memory m = r.verifyMark(domains[i], _chain(domains[i]), _svg(domains[i]));
            console.log(string.concat(domains[i], " | ", m.org, " | ", m.markType, " ", m.trademarkCountry, " #", m.trademarkId, " | gas"), g - gasleft());
            assertEq(m.domain, domains[i]);
        }
    }

    function test_reject_cmc() public {
        vm.expectRevert(abi.encodeWithSelector(BIMIResolver.NotTrademark.selector, "Prior Use Mark"));
        r.verifyMark("expedia.com", _chain("expedia.com"), _svg("expedia.com"));
    }

    function test_reject_expired() public {
        vm.expectRevert(abi.encodeWithSelector(BIMIResolver.Expired.selector, 0));
        r.verifyMark("capitalone.com", _chain("capitalone.com"), _svg("capitalone.com"));
        vm.expectRevert(abi.encodeWithSelector(BIMIResolver.Expired.selector, 0));
        r.verifyMark("booking.com", _chain("booking.com"), _svg("booking.com"));
        vm.expectRevert(abi.encodeWithSelector(BIMIResolver.Expired.selector, 0));
        r.verifyMark("zoom.us", _chain("zoom.us"), _svg("zoom.us"));
    }

    function test_reject_wrongDomain() public {
        vm.expectRevert(BIMIResolver.DomainMismatch.selector);
        r.verifyMark("paypa1.com", _chain("paypal.com"), _svg("paypal.com"));
        // a cert for paypal.com doesn't cover its subdomains
        vm.expectRevert(BIMIResolver.DomainMismatch.selector);
        r.verifyMark("www.paypal.com", _chain("paypal.com"), _svg("paypal.com"));
    }

    function test_accept_otherSANs_caseInsensitive() public view {
        assertEq(r.verifyMark("PayPal.DE", _chain("paypal.com"), _svg("paypal.com")).org, "PayPal, Inc.");
    }

    function test_reject_wrongLogo() public {
        vm.expectRevert(BIMIResolver.LogoMismatch.selector);
        r.verifyMark("paypal.com", _chain("paypal.com"), _svg("cloudflare.com"));
    }

    function test_reject_tamperedCert() public {
        bytes[] memory chain = _chain("paypal.com");
        // flip a byte inside the subject's organizationName ("PayPal, Inc." -> "PayPaL, Inc.")
        bytes memory leaf = chain[0];
        bytes memory needle = "PayPal, Inc.";
        uint256 at = _find(leaf, needle);
        leaf[at + 5] = "L";
        vm.expectRevert(abi.encodeWithSelector(BIMIResolver.BadSignature.selector, 0));
        r.verifyMark("paypal.com", chain, _svg("paypal.com"));
    }

    function test_reject_unknownRoot() public {
        bytes32 id = keccak256(_subjectOfDigiCertRoot());
        assertTrue(r.isRoot(id));
        r.removeRoot(id);
        vm.expectRevert(abi.encodeWithSelector(BIMIResolver.UnknownRoot.selector, id));
        r.verifyMark("paypal.com", _chain("paypal.com"), _svg("paypal.com"));
    }

    function test_reject_leafAsIntermediate() public {
        // chain of [leaf, leaf]: issuer/subject mismatch
        bytes[] memory chain = new bytes[](2);
        chain[0] = chain[1] = _chain("paypal.com")[0];
        vm.expectRevert(BIMIResolver.BadChain.selector);
        r.verifyMark("paypal.com", chain, _svg("paypal.com"));
    }

    function test_onlyOwner() public {
        vm.prank(address(0xbad));
        vm.expectRevert(BIMIResolver.Unauthorized.selector);
        r.removeRoot(bytes32(0));
    }

    // ------------------------------------------------------------ resolution

    function test_dnsName() public {
        assertEq(r.dnsName(_dns("amazon.com.raffy.eth")), "amazon.com");
        assertEq(r.dnsName(_dns("a.b.paypal.co.uk.raffy.eth")), "a.b.paypal.co.uk");
        assertEq(r.dnsName(_dns("raffy.eth")), "raffy.eth");
        assertEq(r.dnsName(_dns("cloudflare.com")), "cloudflare.com"); // resolver set elsewhere / directly
        // if set deeper too, the closest ancestor wins
        ens.setResolver(_namehash("sub.raffy.eth"), address(r));
        assertEq(r.dnsName(_dns("x.com.sub.raffy.eth")), "x.com");
    }

    function test_resolve_offchainLookup() public {
        bytes memory name = _dns("amazon.com.raffy.eth");
        bytes memory data = abi.encodeCall(ITextResolver.text, (_namehash("amazon.com.raffy.eth"), "avatar"));
        string[] memory gw = new string[](1);
        gw[0] = r.gateways(0);
        vm.expectRevert(
            abi.encodeWithSelector(
                OffchainLookup.selector,
                address(r),
                gw,
                abi.encodeCall(IBIMIGateway.fetchMark, ("amazon.com")),
                BIMIResolver.resolveCallback.selector,
                abi.encode("amazon.com", "avatar")
            )
        );
        r.resolve(name, data);
    }

    function test_resolve_unknownKeyIsEmpty() public view {
        bytes memory data = abi.encodeCall(ITextResolver.text, (bytes32(0), "com.twitter"));
        assertEq(abi.decode(r.resolve(_dns("amazon.com.raffy.eth"), data), (string)), "");
        assertEq(r.resolve(_dns("amazon.com.raffy.eth"), abi.encodeWithSelector(0x3b3b57de, bytes32(0))), abi.encode(address(0)));
    }

    function test_callback_records() public view {
        bytes memory resp = abi.encode(_chain("paypal.com"), _svg("paypal.com"));
        string[11] memory keys = [
            "avatar", "url", "name", "description", "location", "bimi.mark_type", "bimi.trademark_country",
            "bimi.trademark_office", "bimi.trademark_id", "bimi.issuer", "bimi.expiry"
        ];
        for (uint256 i; i < keys.length; i++) {
            string memory v = abi.decode(r.resolveCallback(resp, abi.encode("paypal.com", keys[i])), (string));
            console.log(string.concat(keys[i], " = ", bytes(v).length > 120 ? string.concat(string(_slice(bytes(v), 0, 120)), "...") : v));
        }
        assertEq(
            abi.decode(r.resolveCallback(resp, abi.encode("paypal.com", "avatar")), (string)),
            string.concat("data:image/svg+xml;base64,", vm.toBase64(_svg("paypal.com")))
        );
        assertEq(abi.decode(r.resolveCallback(resp, abi.encode("paypal.com", "name")), (string)), "PayPal, Inc.");
        assertEq(abi.decode(r.resolveCallback(resp, abi.encode("paypal.com", "bimi.trademark_id")), (string)), "1510250");
        assertEq(abi.decode(r.resolveCallback(resp, abi.encode("paypal.com", "location")), (string)), "San Jose, California, US");
    }

    function test_callback_failuresAreEmpty() public view {
        // gateway found nothing
        assertEq(abi.decode(r.resolveCallback("", abi.encode("nope.com", "avatar")), (string)), "");
        // gateway lies: PayPal's cert served for paypa1.com
        bytes memory resp = abi.encode(_chain("paypal.com"), _svg("paypal.com"));
        assertEq(abi.decode(r.resolveCallback(resp, abi.encode("paypa1.com", "avatar")), (string)), "");
        // CMC
        resp = abi.encode(_chain("expedia.com"), _svg("expedia.com"));
        assertEq(abi.decode(r.resolveCallback(resp, abi.encode("expedia.com", "avatar")), (string)), "");
    }

    // ------------------------------------------------------------ misc

    function _find(bytes memory h, bytes memory n) internal pure returns (uint256) {
        for (uint256 i; i + n.length <= h.length; i++) {
            if (keccak256(_slice(h, i, i + n.length)) == keccak256(n)) return i;
        }
        revert("not found");
    }

    function _subjectOfDigiCertRoot() internal view returns (bytes memory) {
        // subject Name TLV == issuer Name TLV of the intermediate; read it from the intermediate's DER
        bytes memory root = vm.readFileBinary(string.concat("roots/digicert.der"));
        // cert(30 82 xx xx) tbs(30 82 xx xx) [0](a0 03 02 01 02) serial(02 len ..) alg(30 len ..) issuer
        uint256 p = 8 + 5;
        p += 2 + uint8(root[p + 1]); // serial
        p += 2 + uint8(root[p + 1]); // alg
        uint256 len = uint8(root[p + 1]);
        uint256 hl = 2;
        if (len & 0x80 != 0) {
            uint256 k = len & 0x7f;
            len = 0;
            for (uint256 i; i < k; i++) len = (len << 8) | uint8(root[p + 2 + i]);
            hl += k;
        }
        return _slice(root, p, p + hl + len);
    }
}
