// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DER} from "./DER.sol";
import {RSA} from "./RSA.sol";
import {SHA384} from "./SHA384.sol";

/// @notice Just enough X.509 to verify a BIMI Mark Certificate chain.
library X509 {
    using DER for bytes;
    using DER for DER.Node;

    // OIDs (content bytes only)
    bytes constant OID_RSA = hex"2a864886f70d010101";
    bytes constant OID_SHA256_RSA = hex"2a864886f70d01010b";
    bytes constant OID_SHA384_RSA = hex"2a864886f70d01010c";
    bytes constant OID_EKU = hex"551d25";
    bytes constant OID_SAN = hex"551d11";
    bytes constant OID_BASIC_CONSTRAINTS = hex"551d13";
    bytes constant OID_CRL_DP = hex"551d1f";
    bytes constant OID_LOGOTYPE = hex"2b0601050507010c";
    bytes constant OID_EKU_BIMI = hex"2b0601050507031f";

    struct Cert {
        DER.Node tbs; // whole tbsCertificate TLV is [tbs.header, tbs.end)
        bytes32 sigAlg; // keccak(OID)
        DER.Node sig; // BIT STRING
        DER.Node serial;
        DER.Node issuer;
        DER.Node subject;
        uint64 notBefore;
        uint64 notAfter;
        uint256 modStart;
        uint256 modEnd;
        uint256 expStart;
        uint256 expEnd;
        bool isCA;
        bool bimiEKU;
        DER.Node san; // SEQUENCE OF GeneralName (tag 0 if absent)
        DER.Node logotype; // LogotypeExtn SEQUENCE (tag 0 if absent)
        DER.Node crlDP; // cRLDistributionPoints SEQUENCE (tag 0 if absent)
    }

    error X509UnsupportedKey();

    function parse(bytes memory der) internal pure returns (Cert memory c) {
        DER.Node memory cert = der.at(0).expect(0x30);
        c.tbs = der.first(cert).expect(0x30);
        DER.Node memory alg = der.next(c.tbs, cert).expect(0x30);
        c.sigAlg = der.hashContent(der.first(alg).expect(0x06));
        c.sig = der.next(alg, cert).expect(0x03);

        DER.Node memory n = der.first(c.tbs);
        if (n.tag == 0xa0) n = der.next(n, c.tbs); // version
        c.serial = n.expect(0x02);
        n = der.next(n, c.tbs).expect(0x30); // signature AlgorithmIdentifier
        c.issuer = n = der.next(n, c.tbs).expect(0x30);
        n = der.next(n, c.tbs).expect(0x30); // validity
        {
            DER.Node memory t0 = der.first(n);
            c.notBefore = parseTime(der, t0);
            c.notAfter = parseTime(der, der.next(t0, n));
        }
        c.subject = n = der.next(n, c.tbs).expect(0x30);
        n = der.next(n, c.tbs).expect(0x30); // subjectPublicKeyInfo
        _parseKey(der, n, c);
        while (n.hasNext(c.tbs)) {
            n = der.next(n, c.tbs);
            if (n.tag == 0xa3) _parseExtensions(der, der.first(n).expect(0x30), c);
        }
    }

    /// @dev Only RSA keys are needed: they are the issuers' keys. A leaf's own key may be
    /// anything (x.com's is P-256), so an unsupported key is recorded as empty, not rejected.
    function _parseKey(bytes memory der, DER.Node memory spki, Cert memory c) private pure {
        DER.Node memory alg = der.first(spki).expect(0x30);
        if (!der.contentEq(der.first(alg), OID_RSA)) return;
        DER.Node memory bits = der.next(alg, spki).expect(0x03);
        DER.Node memory key = der.at(bits.start + 1).expect(0x30);
        DER.Node memory mod = der.first(key).expect(0x02);
        DER.Node memory exp = der.next(mod, key).expect(0x02);
        uint256 s = mod.start;
        while (s < mod.end && der[s] == 0) s++;
        (c.modStart, c.modEnd, c.expStart, c.expEnd) = (s, mod.end, exp.start, exp.end);
    }

    function _parseExtensions(bytes memory der, DER.Node memory seq, Cert memory c) private pure {
        DER.Node memory ext = der.first(seq);
        while (true) {
            DER.Node memory oid = der.first(ext).expect(0x06);
            DER.Node memory v = der.next(oid, ext);
            if (v.tag == 0x01) v = der.next(v, ext); // critical
            v.expect(0x04);
            DER.Node memory inner = der.at(v.start);
            bytes32 h = der.hashContent(oid);
            if (h == keccak256(OID_EKU)) {
                DER.Node memory p = der.first(inner);
                while (true) {
                    if (der.contentEq(p, OID_EKU_BIMI)) c.bimiEKU = true;
                    if (!p.hasNext(inner)) break;
                    p = der.next(p, inner);
                }
            } else if (h == keccak256(OID_SAN)) {
                c.san = inner;
            } else if (h == keccak256(OID_LOGOTYPE)) {
                c.logotype = inner;
            } else if (h == keccak256(OID_CRL_DP)) {
                c.crlDP = inner;
            } else if (h == keccak256(OID_BASIC_CONSTRAINTS)) {
                if (inner.end > inner.start) {
                    DER.Node memory ca = der.first(inner);
                    c.isCA = ca.tag == 0x01 && ca.end == ca.start + 1 && der[ca.start] != 0;
                }
            }
            if (!ext.hasNext(seq)) break;
            ext = der.next(ext, seq);
        }
    }

    // ---- signatures ----

    /// @notice Verify that `c` (parsed from `der`) is signed by the RSA key (modulus, exponent).
    function verifySignature(bytes memory der, Cert memory c, bytes memory mod, bytes memory exp)
        internal
        view
        returns (bool)
    {
        return verifySigned(der, c.tbs, c.sigAlg, c.sig, mod, exp);
    }

    /// @notice Verify an X.509 SIGNED{} structure (certificate or CRL).
    /// @param sigAlg keccak256 of the signature algorithm OID
    /// @param sig the signature BIT STRING
    function verifySigned(
        bytes memory der,
        DER.Node memory tbs,
        bytes32 sigAlg,
        DER.Node memory sig,
        bytes memory mod,
        bytes memory exp
    ) internal view returns (bool) {
        if (sig.end == sig.start || der[sig.start] != 0) return false; // unused bits
        uint256 len = tbs.end - tbs.header;
        bytes memory digest;
        bytes memory prefix;
        if (sigAlg == keccak256(OID_SHA256_RSA)) {
            digest = abi.encodePacked(_sha256(der, tbs.header, len));
            prefix = RSA.SHA256_PREFIX;
        } else if (sigAlg == keccak256(OID_SHA384_RSA)) {
            digest = SHA384.hash(der, tbs.header, len);
            prefix = RSA.SHA384_PREFIX;
        } else {
            return false;
        }
        return RSA.verify(der.slice(sig.start + 1, sig.end), mod, exp, prefix, digest);
    }

    function modulus(bytes memory der, Cert memory c) internal pure returns (bytes memory) {
        if (c.modEnd == 0) revert X509UnsupportedKey();
        return der.slice(c.modStart, c.modEnd);
    }

    function exponent(bytes memory der, Cert memory c) internal pure returns (bytes memory) {
        if (c.modEnd == 0) revert X509UnsupportedKey();
        return der.slice(c.expStart, c.expEnd);
    }

    function _sha256(bytes memory b, uint256 offset, uint256 len) private view returns (bytes32 h) {
        assembly {
            if iszero(staticcall(gas(), 0x02, add(add(b, 32), offset), len, 0, 32)) { revert(0, 0) }
            h := mload(0)
        }
    }

    // ---- names ----

    /// @notice Value of the first attribute with OID `oid` in an X.500 Name, or "".
    function nameAttribute(bytes memory der, DER.Node memory name, bytes memory oid)
        internal
        pure
        returns (string memory)
    {
        if (name.end == name.start) return "";
        DER.Node memory rdn = der.first(name);
        while (true) {
            DER.Node memory atv = der.first(rdn.expect(0x31)).expect(0x30);
            DER.Node memory o = der.first(atv);
            if (der.contentEq(o, oid)) return string(der.content(der.next(o, atv)));
            if (!rdn.hasNext(name)) return "";
            rdn = der.next(rdn, name);
        }
    }

    /// @notice True if `domain` equals one of the SAN dNSName entries (ASCII case-insensitive).
    function hasDNSName(bytes memory der, Cert memory c, bytes memory domain) internal pure returns (bool) {
        if (c.san.tag != 0x30 || c.san.end == c.san.start) return false;
        DER.Node memory g = der.first(c.san);
        while (true) {
            if (g.tag == 0x82 && _eqIgnoreCase(der, g.start, g.end, domain)) return true;
            if (!g.hasNext(c.san)) return false;
            g = der.next(g, c.san);
        }
    }

    function _eqIgnoreCase(bytes memory der, uint256 s, uint256 e, bytes memory v) private pure returns (bool) {
        if (e - s != v.length) return false;
        for (uint256 i; i < v.length; i++) {
            if (_lower(der[s + i]) != _lower(v[i])) return false;
        }
        return true;
    }

    function _lower(bytes1 x) private pure returns (bytes1) {
        return (x >= "A" && x <= "Z") ? bytes1(uint8(x) + 32) : x;
    }

    // ---- logotype (RFC 3709) ----

    /// @notice The subject logo's media type, hash algorithm OID and hash value.
    /// LogotypeExtn -> subjectLogo [2] -> direct [0] LogotypeData -> image SEQ OF
    ///   -> LogotypeImage -> LogotypeDetails { mediaType, SEQ OF HashAlgAndValue, SEQ OF URI }
    function subjectLogo(bytes memory der, Cert memory c)
        internal
        pure
        returns (bytes memory mediaType, bytes memory hashAlg, bytes memory hashValue)
    {
        if (c.logotype.tag != 0x30) return ("", "", "");
        DER.Node memory n = der.first(c.logotype);
        while (n.tag != 0xa2) {
            if (!n.hasNext(c.logotype)) return ("", "", "");
            n = der.next(n, c.logotype);
        }
        n = der.first(n).expect(0xa0); // direct
        n = der.first(n).expect(0x30); // image SEQUENCE OF
        n = der.first(n).expect(0x30); // LogotypeImage
        DER.Node memory details = der.first(n).expect(0x30);
        DER.Node memory mt = der.first(details).expect(0x16);
        DER.Node memory hashes = der.next(mt, details).expect(0x30);
        DER.Node memory hv = der.first(hashes).expect(0x30);
        DER.Node memory alg = der.first(hv).expect(0x30);
        mediaType = der.content(mt);
        hashAlg = der.content(der.first(alg).expect(0x06));
        hashValue = der.content(der.next(alg, hv).expect(0x04));
    }

    // ---- time ----

    function parseTime(bytes memory der, DER.Node memory t) internal pure returns (uint64) {
        uint256 p = t.start;
        uint256 y;
        if (t.tag == 0x17) {
            // UTCTime YYMMDDHHMMSSZ
            y = _num(der, p, 2);
            y += y >= 50 ? 1900 : 2000;
            p += 2;
        } else {
            t.expect(0x18); // GeneralizedTime YYYYMMDDHHMMSSZ
            y = _num(der, p, 4);
            p += 4;
        }
        uint256 mo = _num(der, p, 2);
        uint256 d = _num(der, p + 2, 2);
        uint256 secs = _num(der, p + 4, 2) * 3600 + _num(der, p + 6, 2) * 60 + _num(der, p + 8, 2);
        return uint64(_days(y, mo, d) * 86400 + secs);
    }

    function _num(bytes memory b, uint256 p, uint256 n) private pure returns (uint256 v) {
        for (uint256 i; i < n; i++) {
            uint8 ch = uint8(b[p + i]);
            require(ch >= 0x30 && ch <= 0x39, "X509: bad time");
            v = v * 10 + (ch - 0x30);
        }
    }

    /// @dev Days since 1970-01-01 (Howard Hinnant's days_from_civil), valid for y >= 1970.
    function _days(uint256 y, uint256 m, uint256 d) private pure returns (uint256) {
        if (m <= 2) y -= 1;
        uint256 era = y / 400;
        uint256 yoe = y - era * 400;
        uint256 doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
        uint256 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        return era * 146097 + doe - 719468;
    }
}
