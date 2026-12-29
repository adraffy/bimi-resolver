// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice SHA-384 (FIPS 180-4), needed for chains signed with sha384WithRSAEncryption
/// (e.g. GlobalSign's Verified Mark CA). Gas-heavy but only used inside eth_call.
library SHA384 {
    bytes constant K = hex"428a2f98d728ae227137449123ef65cdb5c0fbcfec4d3b2fe9b5dba58189dbbc3956c25bf348b53859f111f1b605d019923f82a4af194f9bab1c5ed5da6d8118d807aa98a303024212835b0145706fbe243185be4ee4b28c550c7dc3d5ffb4e272be5d74f27b896f80deb1fe3b1696b19bdc06a725c71235c19bf174cf692694e49b69c19ef14ad2efbe4786384f25e30fc19dc68b8cd5b5240ca1cc77ac9c652de92c6f592b02754a7484aa6ea6e4835cb0a9dcbd41fbd476f988da831153b5983e5152ee66dfaba831c66d2db43210b00327c898fb213fbf597fc7beef0ee4c6e00bf33da88fc2d5a79147930aa72506ca6351e003826f142929670a0e6e7027b70a8546d22ffc2e1b21385c26c9264d2c6dfc5ac42aed53380d139d95b3df650a73548baf63de766a0abb3c77b2a881c2c92e47edaee692722c851482353ba2bfe8a14cf10364a81a664bbc423001c24b8b70d0f89791c76c51a30654be30d192e819d6ef5218d69906245565a910f40e35855771202a106aa07032bbd1b819a4c116b8d2d0c81e376c085141ab532748774cdf8eeb9934b0bcb5e19b48a8391c0cb3c5c95a634ed8aa4ae3418acb5b9cca4f7763e373682e6ff3d6b2b8a3748f82ee5defb2fc78a5636f43172f6084c87814a1f0ab728cc702081a6439ec90befffa23631e28a4506cebde82bde9bef9a3f7b2c67915c67178f2e372532bca273eceea26619cd186b8c721c0c207eada7dd6cde0eb1ef57d4f7fee6ed17806f067aa72176fba0a637dc5a2c898a6113f9804bef90dae1b710b35131c471b28db77f523047d8432caab7b40c724933c9ebe0a15c9bebc431d67c49c100d4c4cc5d4becb3e42b6597f299cfc657e2a5fcb6fab3ad6faec6c44198c4a475817";

    /// @dev Hash `len` bytes of `data` starting at `offset`.
    function hash(bytes memory data, uint256 offset, uint256 len) internal pure returns (bytes memory out) {
        // padded message: data || 0x80 || 0.. || uint128(bitlen), multiple of 128 bytes
        uint256 total = ((len + 17 + 127) / 128) * 128;
        bytes memory m = new bytes(total);
        assembly {
            mcopy(add(m, 32), add(add(data, 32), offset), len)
        }
        m[len] = 0x80;
        uint256 bits = len * 8;
        for (uint256 i; i < 16; i++) {
            m[total - 1 - i] = bytes1(uint8(bits >> (8 * i)));
        }

        uint64[8] memory h = [
            uint64(0xcbbb9d5dc1059ed8),
            0x629a292a367cd507,
            0x9159015a3070dd17,
            0x152fecd8f70e5939,
            0x67332667ffc00b31,
            0x8eb44a8768581511,
            0xdb0c2e0d64f98fa7,
            0x47b5481dbefa4fa4
        ];
        bytes memory k = K;
        uint64[80] memory w;
        for (uint256 blk; blk < total; blk += 128) {
            _compress(h, w, m, blk, k);
        }

        out = new bytes(48);
        for (uint256 i; i < 6; i++) {
            uint64 v = h[i];
            assembly {
                mstore(add(add(out, 32), mul(i, 8)), shl(192, v))
            }
        }
    }

    function _compress(uint64[8] memory h, uint64[80] memory w, bytes memory m, uint256 blk, bytes memory k)
        private
        pure
    {
        unchecked {
            for (uint256 t; t < 16; t++) {
                uint64 x;
                assembly {
                    x := shr(192, mload(add(add(m, 32), add(blk, mul(t, 8)))))
                }
                w[t] = x;
            }
            for (uint256 t = 16; t < 80; t++) {
                uint64 a = w[t - 15];
                uint64 b = w[t - 2];
                uint64 s0 = _rotr(a, 1) ^ _rotr(a, 8) ^ (a >> 7);
                uint64 s1 = _rotr(b, 19) ^ _rotr(b, 61) ^ (b >> 6);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }
            uint64[8] memory v = [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]];
            for (uint256 t; t < 80; t++) {
                uint64 kt;
                assembly {
                    kt := shr(192, mload(add(add(k, 32), mul(t, 8))))
                }
                uint64 e = v[4];
                uint64 t1 = v[7] + (_rotr(e, 14) ^ _rotr(e, 18) ^ _rotr(e, 41)) + ((e & v[5]) ^ (~e & v[6])) + kt + w[t];
                uint64 a = v[0];
                uint64 t2 = (_rotr(a, 28) ^ _rotr(a, 34) ^ _rotr(a, 39)) + ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
                v[7] = v[6];
                v[6] = v[5];
                v[5] = e;
                v[4] = v[3] + t1;
                v[3] = v[2];
                v[2] = v[1];
                v[1] = a;
                v[0] = t1 + t2;
            }
            for (uint256 i; i < 8; i++) {
                h[i] += v[i];
            }
        }
    }

    function _rotr(uint64 x, uint256 n) private pure returns (uint64) {
        unchecked {
            return (x >> n) | (x << uint64(64 - n));
        }
    }
}
