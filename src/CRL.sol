// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DER} from "./DER.sol";
import {X509} from "./X509.sol";

/// @notice Certificate revocation lists (RFC 5280 section 5), complete CRLs only.
/// Anything this library can't fully interpret reverts instead of reporting "not revoked".
library CRL {
    using DER for bytes;
    using DER for DER.Node;

    bytes constant OID_ISSUING_DISTRIBUTION_POINT = hex"551d1c";

    error CRLWrongIssuer();
    error CRLNotCurrent();
    error CRLBadSignature();
    error CRLUnsupportedExtension();
    error CRLOutOfScope();

    /// @notice Whether `cert` is listed in `crl`, which must be current and signed by the
    /// key that issued `cert` (`mod`, `exp`).
    function isRevoked(
        bytes memory crl,
        bytes memory cert,
        X509.Cert memory c,
        bytes memory mod,
        bytes memory exp
    ) internal view returns (bool) {
        DER.Node memory tbs = _verify(crl, mod, exp);

        DER.Node memory n = crl.first(tbs);
        if (n.tag == 0x02) n = crl.next(n, tbs); // version
        n = crl.next(n.expect(0x30), tbs).expect(0x30); // signature AlgorithmIdentifier, then issuer
        if (crl.hashTLV(n) != cert.hashTLV(c.issuer)) revert CRLWrongIssuer();
        n = crl.next(n, tbs); // thisUpdate
        if (block.timestamp < X509.parseTime(crl, n)) revert CRLNotCurrent();
        // nextUpdate is OPTIONAL in ASN.1 but required by RFC 5280; without it freshness is unknown
        if (!n.hasNext(tbs)) revert CRLNotCurrent();
        n = crl.next(n, tbs);
        if (n.tag != 0x17 && n.tag != 0x18) revert CRLNotCurrent();
        if (block.timestamp > X509.parseTime(crl, n)) revert CRLNotCurrent();

        bool revoked;
        while (n.hasNext(tbs)) {
            n = crl.next(n, tbs);
            if (n.tag == 0x30) revoked = _contains(crl, n, cert, c.serial);
            else if (n.tag == 0xa0) _checkExtensions(crl, crl.first(n).expect(0x30), cert, c);
            else revert CRLUnsupportedExtension();
        }
        return revoked;
    }

    function _verify(bytes memory crl, bytes memory mod, bytes memory exp)
        private
        view
        returns (DER.Node memory tbs)
    {
        DER.Node memory list = crl.at(0).expect(0x30);
        tbs = crl.first(list).expect(0x30);
        DER.Node memory alg = crl.next(tbs, list).expect(0x30);
        DER.Node memory sig = crl.next(alg, list).expect(0x03);
        bytes32 oid = crl.hashContent(crl.first(alg).expect(0x06));
        if (!X509.verifySigned(crl, tbs, oid, sig, mod, exp)) revert CRLBadSignature();
    }

    /// @dev Scans revokedCertificates without allocating: these lists run to hundreds of entries.
    function _contains(bytes memory crl, DER.Node memory list, bytes memory cert, DER.Node memory serial)
        private
        pure
        returns (bool)
    {
        bytes32 want = cert.hashContent(serial);
        uint256 wantLen = serial.end - serial.start;
        for (uint256 p = list.start; p < list.end;) {
            (uint8 tag, uint256 s, uint256 e) = crl.read(p);
            if (tag != 0x30 || e > list.end) revert DER.DERMalformed(p);
            (uint8 tag2, uint256 s2, uint256 e2) = crl.read(s);
            if (tag2 != 0x02 || e2 > e) revert DER.DERMalformed(s);
            if (e2 - s2 == wantLen) {
                bytes32 h;
                assembly {
                    h := keccak256(add(add(crl, 32), s2), wantLen)
                }
                if (h == want) return true;
            }
            p = e;
        }
        return false;
    }

    /// @dev The only critical extension understood is IssuingDistributionPoint. Others, such as
    /// deltaCRLIndicator, change what the list means.
    function _checkExtensions(bytes memory crl, DER.Node memory seq, bytes memory cert, X509.Cert memory c)
        private
        pure
    {
        DER.Node memory ext = crl.first(seq);
        while (true) {
            DER.Node memory oid = crl.first(ext).expect(0x06);
            DER.Node memory v = crl.next(oid, ext);
            bool critical;
            if (v.tag == 0x01) {
                critical = true;
                v = crl.next(v, ext);
            }
            v.expect(0x04);
            if (crl.contentEq(oid, OID_ISSUING_DISTRIBUTION_POINT)) {
                _checkScope(crl, crl.at(v.start).expect(0x30), cert, c);
            } else if (critical) {
                revert CRLUnsupportedExtension();
            }
            if (!ext.hasNext(seq)) break;
            ext = crl.next(ext, seq);
        }
    }

    /// @dev IssuingDistributionPoint may only carry distributionPoint [0] fullName [0], and one of
    /// its names must be in the certificate's cRLDistributionPoints. That rejects lists limited to
    /// some reasons or certificate kinds, indirect CRLs, and a different partition's CRL.
    function _checkScope(bytes memory crl, DER.Node memory idp, bytes memory cert, X509.Cert memory c) private pure {
        if (idp.end == idp.start) return;
        DER.Node memory dp = crl.first(idp);
        if (dp.tag != 0xa0 || dp.hasNext(idp)) revert CRLOutOfScope();
        DER.Node memory names = crl.first(dp);
        if (names.tag != 0xa0) revert CRLOutOfScope();
        DER.Node memory name = crl.first(names);
        while (true) {
            if (_hasDistributionPoint(cert, c.crlDP, crl.hashTLV(name))) return;
            if (!name.hasNext(names)) revert CRLOutOfScope();
            name = crl.next(name, names);
        }
    }

    function _hasDistributionPoint(bytes memory cert, DER.Node memory points, bytes32 want)
        private
        pure
        returns (bool)
    {
        if (points.tag != 0x30 || points.end == points.start) return false;
        DER.Node memory point = cert.first(points);
        while (true) {
            DER.Node memory dp = cert.first(point.expect(0x30));
            // only points without [1] reasons or [2] cRLIssuer
            if (dp.tag == 0xa0 && !dp.hasNext(point)) {
                DER.Node memory names = cert.first(dp);
                if (names.tag == 0xa0) {
                    DER.Node memory name = cert.first(names);
                    while (true) {
                        if (cert.hashTLV(name) == want) return true;
                        if (!name.hasNext(names)) break;
                        name = cert.next(name, names);
                    }
                }
            }
            if (!point.hasNext(points)) return false;
            point = cert.next(point, points);
        }
    }
}
