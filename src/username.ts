import { ristretto255_hasher } from "@noble/curves/ed25519.js";
import { bytesToNumberLE, numberToBytesBE, type TRet } from "@noble/curves/utils.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { BASE_POINTS, MAX_NICKNAME_LENGTH } from "./const.js";
import { mod } from "@noble/curves/abstract/modular.js";
import { pippenger } from "@noble/curves/abstract/curve.js";

const L = ristretto255_hasher.Point.Fn.ORDER;

const charToByte = (ch: string): number => {
    if (ch === '_') return 1;
    if (ch >= 'a' && ch <= 'z') return ch.charCodeAt(0) - 97 + 2;
    if (ch >= '0' && ch <= '9') return ch.charCodeAt(0) - 48 + 28;
    throw new Error("Invalid symbol");
}

const toBase37Scalar = (bytes: number[]): bigint => {
    if (bytes.length > MAX_NICKNAME_LENGTH) throw new Error("may not fit in a Scalar");

    let scalar = 0n;
    for (let i = bytes.length - 1; i >= 1; i--)
        scalar = mod(scalar * 37n + BigInt(bytes[i]), L);
    scalar = mod(scalar * 27n + BigInt(bytes[0]), L);

    return scalar;
}

export const computeUsernameHash = (u: string): TRet<Uint8Array> => {
    const splitted = u.split(".");
    if(splitted.length != 2) throw new Error("Invalid username. Missing separator \".\"");
    const username = splitted[0], discriminator = BigInt(splitted[1]);

    const username_sha_scalar = mod(bytesToNumberLE(sha512.create()
        .update(new TextEncoder("utf-8").encode(username))
        .update(new Uint8Array([0]))
        .update(numberToBytesBE(discriminator, 8))
        .digest()
    ), L);

    const username_scalar = toBase37Scalar(username.split("").map(charToByte));

    return pippenger(ristretto255_hasher.Point, BASE_POINTS, [
        username_sha_scalar,
        username_scalar,
        mod(discriminator, ristretto255_hasher.Point.Fn.ORDER)
    ]).toBytes();
}
