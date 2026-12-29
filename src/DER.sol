// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal DER (ASN.1) reader over a `bytes memory` buffer.
/// A node is addressed by offsets into the buffer: `header` is where the tag
/// byte sits, `[start, end)` is the content.
library DER {
    struct Node {
        uint8 tag;
        uint256 header;
        uint256 start;
        uint256 end;
    }

    error DERMalformed(uint256 offset);
    error DERUnexpectedTag(uint256 offset, uint8 expected, uint8 actual);

    function at(bytes memory b, uint256 p) internal pure returns (Node memory n) {
        n.header = p;
        (n.tag, n.start, n.end) = read(b, p);
    }

    /// @dev Tag and content range of the TLV at `p`, without allocating a Node.
    function read(bytes memory b, uint256 p) internal pure returns (uint8 tag, uint256 s, uint256 e) {
        if (p + 2 > b.length) revert DERMalformed(p);
        tag = uint8(b[p]);
        uint256 len = uint8(b[p + 1]);
        s = p + 2;
        if (len & 0x80 != 0) {
            uint256 k = len & 0x7f;
            if (k == 0 || k > 4 || s + k > b.length) revert DERMalformed(p);
            len = 0;
            for (uint256 i; i < k; i++) {
                len = (len << 8) | uint8(b[s + i]);
            }
            s += k;
        }
        e = s + len;
        if (e > b.length) revert DERMalformed(p);
    }

    /// @dev First child of a constructed node.
    function first(bytes memory b, Node memory parent) internal pure returns (Node memory n) {
        if (parent.start >= parent.end) revert DERMalformed(parent.header);
        n = at(b, parent.start);
        if (n.end > parent.end) revert DERMalformed(n.header);
    }

    /// @dev Next sibling of `n` inside `parent`.
    function next(bytes memory b, Node memory n, Node memory parent) internal pure returns (Node memory m) {
        if (n.end >= parent.end) revert DERMalformed(n.header);
        m = at(b, n.end);
        if (m.end > parent.end) revert DERMalformed(m.header);
    }

    function hasNext(Node memory n, Node memory parent) internal pure returns (bool) {
        return n.end < parent.end;
    }

    function expect(Node memory n, uint8 tag) internal pure returns (Node memory) {
        if (n.tag != tag) revert DERUnexpectedTag(n.header, tag, n.tag);
        return n;
    }

    /// @dev keccak256 of the whole TLV.
    function hashTLV(bytes memory b, Node memory n) internal pure returns (bytes32 h) {
        uint256 p = n.header;
        uint256 len = n.end - p;
        assembly {
            h := keccak256(add(add(b, 32), p), len)
        }
    }

    /// @dev keccak256 of the content only.
    function hashContent(bytes memory b, Node memory n) internal pure returns (bytes32 h) {
        uint256 p = n.start;
        uint256 len = n.end - p;
        assembly {
            h := keccak256(add(add(b, 32), p), len)
        }
    }

    function contentEq(bytes memory b, Node memory n, bytes memory v) internal pure returns (bool) {
        return n.end - n.start == v.length && hashContent(b, n) == keccak256(v);
    }

    function content(bytes memory b, Node memory n) internal pure returns (bytes memory) {
        return slice(b, n.start, n.end);
    }

    function slice(bytes memory b, uint256 s, uint256 e) internal pure returns (bytes memory r) {
        if (e < s || e > b.length) revert DERMalformed(s);
        uint256 len = e - s;
        r = new bytes(len);
        assembly {
            mcopy(add(r, 32), add(add(b, 32), s), len)
        }
    }
}
