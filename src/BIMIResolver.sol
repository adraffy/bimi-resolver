// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SHA1} from "@ensdomains/ens-contracts/contracts/dnssec-oracle/SHA1.sol";
import {DER} from "./DER.sol";
import {X509} from "./X509.sol";
import {CRL} from "./CRL.sol";
import {Base64} from "./Base64.sol";

interface IExtendedResolver {
    function resolve(bytes memory name, bytes memory data) external view returns (bytes memory);
}

interface ITextResolver {
    function text(bytes32 node, string calldata key) external view returns (string memory);
}

interface IENSRegistry {
    function resolver(bytes32 node) external view returns (address);
}

/// @notice What the CCIP-Read gateway is asked for. The gateway is untrusted:
/// it returns the BIMI certificate chain (leaf first, root excluded), the CRL covering
/// each of those certificates, and the uncompressed SVG from the leaf's logotype
/// extension; all of it is verified here.
interface IBIMIGateway {
    function fetchMark(string calldata domain)
        external
        view
        returns (bytes[] memory chain, bytes[] memory crls, bytes memory svg);
}

error OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData);

/// @title BIMIResolver
/// @notice Wildcard (ENSIP-10) resolver: set it on `base.eth` and `<dns-name>.base.eth`
/// resolves text records from <dns-name>'s BIMI Verified Mark Certificate, e.g.
/// `amazon.com.raffy.eth` -> avatar = Amazon's trademarked logo.
/// If the resolver is set on a DNS name directly (or no ancestor has it), the whole
/// name is used as the DNS name.
contract BIMIResolver is IExtendedResolver {
    using DER for bytes;

    // Subject attribute OIDs, from the AuthIndicators Working Group arc 1.3.6.1.4.1.53087.1
    bytes constant OID_ORG = hex"55040a";
    bytes constant OID_LOCALITY = hex"550407";
    bytes constant OID_STATE = hex"550408";
    bytes constant OID_COUNTRY = hex"550406";
    bytes constant OID_TM_OFFICE = hex"2b06010401839e5f0102";
    bytes constant OID_TM_COUNTRY = hex"2b06010401839e5f0103";
    bytes constant OID_TM_ID = hex"2b06010401839e5f0104";
    bytes constant OID_MARK_TYPE = hex"2b06010401839e5f010d";
    bytes constant OID_SHA1 = hex"2b0e03021a";
    bytes constant OID_SHA256 = hex"608648016503040201";

    struct RootKey {
        bytes modulus;
        bytes exponent;
    }

    struct Mark {
        string domain;
        string org;
        string locality;
        string state;
        string country;
        string markType;
        string trademarkCountry;
        string trademarkOffice;
        string trademarkId;
        string issuer;
        uint64 notAfter;
        bytes svg;
    }

    IENSRegistry public immutable ens;
    address public owner;
    string[] public gateways;
    /// @notice Trusted Mark Certificate roots, keyed by keccak256(subject Name DER).
    mapping(bytes32 => RootKey) internal _roots;

    event RootAdded(bytes32 indexed id);
    event RootRemoved(bytes32 indexed id);
    event GatewaysChanged(string[] urls);
    event OwnerChanged(address owner);

    error Unauthorized();
    error BadChain();
    error NotYetValid(uint256 index);
    error Expired(uint256 index);
    error NotCA(uint256 index);
    error BadSignature(uint256 index);
    error Revoked(uint256 index);
    error UnknownRoot(bytes32 id);
    error NotBIMI();
    error DomainMismatch();
    error NotTrademark(string markType);
    error UnsupportedLogo();
    error LogoMismatch();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    constructor(IENSRegistry _ens, string[] memory _gateways, bytes[] memory roots) {
        ens = _ens;
        owner = msg.sender;
        gateways = _gateways;
        for (uint256 i; i < roots.length; i++) {
            _addRoot(roots[i]);
        }
    }

    // ---------------------------------------------------------------- admin

    function setOwner(address o) external onlyOwner {
        owner = o;
        emit OwnerChanged(o);
    }

    function setGateways(string[] memory urls) external onlyOwner {
        gateways = urls;
        emit GatewaysChanged(urls);
    }

    function addRoot(bytes memory der) external onlyOwner returns (bytes32) {
        return _addRoot(der);
    }

    function removeRoot(bytes32 id) external onlyOwner {
        delete _roots[id];
        emit RootRemoved(id);
    }

    function isRoot(bytes32 id) external view returns (bool) {
        return _roots[id].modulus.length > 0;
    }

    /// @dev Root must be self-issued and self-signed with RSA.
    function _addRoot(bytes memory der) internal returns (bytes32 id) {
        X509.Cert memory c = X509.parse(der);
        id = der.hashTLV(c.subject);
        if (id != der.hashTLV(c.issuer)) revert BadChain();
        bytes memory m = X509.modulus(der, c);
        bytes memory e = X509.exponent(der, c);
        if (!X509.verifySignature(der, c, m, e)) revert BadSignature(0);
        _roots[id] = RootKey(m, e);
        emit RootAdded(id);
    }

    // ---------------------------------------------------------------- resolution

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 // ERC-165
            || id == type(IExtendedResolver).interfaceId || id == type(ITextResolver).interfaceId;
    }

    function resolve(bytes calldata name, bytes calldata data) external view returns (bytes memory) {
        bytes4 sel = bytes4(data);
        if (sel == ITextResolver.text.selector) {
            (, string memory key) = abi.decode(data[4:], (bytes32, string));
            if (!isKey(key)) return abi.encode("");
            string memory domain = dnsName(name);
            revert OffchainLookup(
                address(this),
                gateways,
                abi.encodeCall(IBIMIGateway.fetchMark, (domain)),
                this.resolveCallback.selector,
                abi.encode(domain, key)
            );
        }
        if (sel == 0x3b3b57de) return abi.encode(address(0)); // addr(bytes32)
        if (sel == 0xf1cb7e06 || sel == 0xbc1c58d1) return abi.encode(bytes("")); // addr(bytes32,uint256), contenthash
        return "";
    }

    /// @notice CCIP-Read callback. Anything that fails verification resolves to "".
    function resolveCallback(bytes calldata response, bytes calldata extraData) external view returns (bytes memory) {
        (string memory domain, string memory key) = abi.decode(extraData, (string, string));
        if (response.length == 0) return abi.encode("");
        (bytes[] memory chain, bytes[] memory crls, bytes memory svg) =
            abi.decode(response, (bytes[], bytes[], bytes));
        try this.verifyMark(domain, chain, crls, svg) returns (Mark memory m) {
            return abi.encode(textOf(m, key));
        } catch {
            return abi.encode("");
        }
    }

    function isKey(string memory key) public pure returns (bool) {
        bytes32 k = keccak256(bytes(key));
        return k == keccak256("avatar") || k == keccak256("url") || k == keccak256("name")
            || k == keccak256("description") || k == keccak256("location") || k == keccak256("bimi.mark_type")
            || k == keccak256("bimi.trademark_country") || k == keccak256("bimi.trademark_office")
            || k == keccak256("bimi.trademark_id") || k == keccak256("bimi.issuer") || k == keccak256("bimi.expiry");
    }

    function textOf(Mark memory m, string memory key) public pure returns (string memory) {
        bytes32 k = keccak256(bytes(key));
        if (k == keccak256("avatar")) return string.concat("data:image/svg+xml;base64,", Base64.encode(m.svg));
        if (k == keccak256("url")) return string.concat("https://", m.domain);
        if (k == keccak256("name")) return m.org;
        if (k == keccak256("description")) {
            return string.concat(
                m.org,
                unicode" · ",
                m.markType,
                " ",
                m.trademarkCountry,
                bytes(m.trademarkOffice).length > 0 ? string.concat(" ", m.trademarkOffice) : "",
                " #",
                m.trademarkId,
                unicode" · verified by ",
                m.issuer
            );
        }
        if (k == keccak256("location")) return _join(_join(m.locality, m.state), m.country);
        if (k == keccak256("bimi.mark_type")) return m.markType;
        if (k == keccak256("bimi.trademark_country")) return m.trademarkCountry;
        if (k == keccak256("bimi.trademark_office")) return m.trademarkOffice;
        if (k == keccak256("bimi.trademark_id")) return m.trademarkId;
        if (k == keccak256("bimi.issuer")) return m.issuer;
        if (k == keccak256("bimi.expiry")) return _itoa(m.notAfter);
        return "";
    }

    // ---------------------------------------------------------------- verification

    /// @notice Verify a Verified Mark Certificate chain for `domain` and the logo it certifies.
    /// @param chain DER certificates, leaf first, each signed by the next; the last is signed by a trusted root.
    /// @param crls DER CRLs: `crls[i]` is the issuer's current list, and covers `chain[i]`.
    /// @param svg the uncompressed SVG, checked against the hash in the leaf's logotype extension.
    function verifyMark(string memory domain, bytes[] memory chain, bytes[] memory crls, bytes memory svg)
        public
        view
        returns (Mark memory m)
    {
        uint256 n = chain.length;
        if (n < 2 || n > 4 || crls.length != n) revert BadChain();
        X509.Cert[] memory certs = new X509.Cert[](n);
        for (uint256 i; i < n; i++) {
            certs[i] = X509.parse(chain[i]);
            if (block.timestamp < certs[i].notBefore) revert NotYetValid(i);
            if (block.timestamp > certs[i].notAfter) revert Expired(i);
        }
        for (uint256 i; i < n; i++) {
            bytes32 issuer = chain[i].hashTLV(certs[i].issuer);
            bytes memory mod;
            bytes memory exp;
            if (i + 1 < n) {
                if (issuer != chain[i + 1].hashTLV(certs[i + 1].subject)) revert BadChain();
                if (!certs[i + 1].isCA) revert NotCA(i + 1);
                mod = X509.modulus(chain[i + 1], certs[i + 1]);
                exp = X509.exponent(chain[i + 1], certs[i + 1]);
            } else {
                RootKey storage root = _roots[issuer];
                (mod, exp) = (root.modulus, root.exponent);
                if (mod.length == 0) revert UnknownRoot(issuer);
            }
            if (!X509.verifySignature(chain[i], certs[i], mod, exp)) revert BadSignature(i);
            if (CRL.isRevoked(crls[i], chain[i], certs[i], mod, exp)) revert Revoked(i);
        }

        bytes memory leaf = chain[0];
        X509.Cert memory c = certs[0];
        if (!c.bimiEKU) revert NotBIMI();
        if (!X509.hasDNSName(leaf, c, bytes(domain))) revert DomainMismatch();

        m.markType = X509.nameAttribute(leaf, c.subject, OID_MARK_TYPE);
        // VMCs only: "Prior Use Mark" (a CMC) means no trademark registration was verified.
        bytes32 mt = keccak256(bytes(m.markType));
        if (mt != keccak256("Registered Mark") && mt != keccak256("Government Mark")) revert NotTrademark(m.markType);

        _checkLogo(leaf, c, svg);

        m.domain = domain;
        m.svg = svg;
        m.notAfter = c.notAfter;
        m.org = X509.nameAttribute(leaf, c.subject, OID_ORG);
        m.locality = X509.nameAttribute(leaf, c.subject, OID_LOCALITY);
        m.state = X509.nameAttribute(leaf, c.subject, OID_STATE);
        m.country = X509.nameAttribute(leaf, c.subject, OID_COUNTRY);
        m.trademarkCountry = X509.nameAttribute(leaf, c.subject, OID_TM_COUNTRY);
        m.trademarkOffice = X509.nameAttribute(leaf, c.subject, OID_TM_OFFICE);
        m.trademarkId = X509.nameAttribute(leaf, c.subject, OID_TM_ID);
        m.issuer = X509.nameAttribute(leaf, c.issuer, OID_ORG);
    }

    function _checkLogo(bytes memory leaf, X509.Cert memory c, bytes memory svg) internal pure {
        (bytes memory mediaType, bytes memory alg, bytes memory value) = X509.subjectLogo(leaf, c);
        if (keccak256(mediaType) != keccak256("image/svg+xml")) revert UnsupportedLogo();
        if (keccak256(alg) == keccak256(OID_SHA1)) {
            if (value.length != 20 || SHA1.sha1(svg) != bytes20(value)) revert LogoMismatch();
        } else if (keccak256(alg) == keccak256(OID_SHA256)) {
            if (value.length != 32 || sha256(svg) != bytes32(value)) revert LogoMismatch();
        } else {
            revert UnsupportedLogo();
        }
    }

    // ---------------------------------------------------------------- names

    /// @notice The DNS name a query is for: the labels in front of the closest ancestor
    /// that uses this resolver (`amazon.com.raffy.eth` -> `amazon.com`), else the whole name.
    function dnsName(bytes calldata name) public view returns (string memory) {
        uint256 end;
        while (end < name.length && name[end] != 0) {
            end += 1 + uint8(name[end]);
        }
        for (uint256 off; off < end; off += 1 + uint8(name[off])) {
            if (ens.resolver(_namehash(name, off)) == address(this)) {
                if (off > 0) end = off;
                break;
            }
        }
        bytes memory out;
        for (uint256 p; p < end;) {
            uint256 len = uint8(name[p]);
            out = bytes.concat(out, p == 0 ? bytes("") : bytes("."), name[p + 1:p + 1 + len]);
            p += 1 + len;
        }
        return string(out);
    }

    function _namehash(bytes calldata name, uint256 off) internal pure returns (bytes32) {
        uint256 len = uint8(name[off]);
        if (len == 0) return bytes32(0);
        return keccak256(abi.encode(_namehash(name, off + 1 + len), keccak256(name[off + 1:off + 1 + len])));
    }

    // ---------------------------------------------------------------- utils

    function _join(string memory a, string memory b) internal pure returns (string memory) {
        if (bytes(a).length == 0) return b;
        if (bytes(b).length == 0) return a;
        return string.concat(a, ", ", b);
    }

    function _itoa(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        bytes memory b;
        while (v > 0) {
            b = bytes.concat(bytes1(uint8(48 + (v % 10))), b);
            v /= 10;
        }
        return string(b);
    }
}
