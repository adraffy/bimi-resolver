// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice RSASSA-PKCS1-v1_5 verification using the modexp precompile (0x05).
library RSA {
    bytes constant SHA256_PREFIX = hex"3031300d060960864801650304020105000420";
    bytes constant SHA384_PREFIX = hex"3041300d060960864801650304020205000430";

    /// @param prefix DigestInfo DER prefix for the hash algorithm
    /// @param digest hash of the signed message
    function verify(bytes memory sig, bytes memory modulus, bytes memory exponent, bytes memory prefix, bytes memory digest)
        internal
        view
        returns (bool)
    {
        uint256 k = modulus.length;
        uint256 tLen = prefix.length + digest.length;
        if (sig.length > k || k < tLen + 11) return false;
        bytes memory em = modexp(sig, exponent, modulus);
        if (em.length != k) return false;
        // EM = 0x00 || 0x01 || PS (0xff..) || 0x00 || DigestInfo
        bytes memory expected = new bytes(k);
        expected[1] = 0x01;
        uint256 psEnd = k - tLen - 1;
        for (uint256 i = 2; i < psEnd; i++) {
            expected[i] = 0xff;
        }
        bytes memory t = bytes.concat(prefix, digest);
        assembly {
            mcopy(add(add(expected, 32), add(psEnd, 1)), add(t, 32), tLen)
        }
        return keccak256(em) == keccak256(expected);
    }

    function modexp(bytes memory base, bytes memory exponent, bytes memory modulus)
        internal
        view
        returns (bytes memory out)
    {
        bytes memory input =
            abi.encodePacked(uint256(base.length), uint256(exponent.length), uint256(modulus.length), base, exponent, modulus);
        out = new bytes(modulus.length);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x05, add(input, 32), mload(input), add(out, 32), mload(modulus))
        }
        if (!ok) out = "";
    }
}
